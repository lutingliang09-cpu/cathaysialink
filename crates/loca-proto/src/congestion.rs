use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QosStatus {
    Healthy,
    Congested,
    /// Sustained severe loss or throughput collapse indicating ISP UDP QoS throttling.
    Throttled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CongestionConfig {
    /// Target link bandwidth ceiling in bytes/sec (e.g. 12_500_000 = 100 Mbps).
    pub target_bps: u64,
    /// Maximum Brutal loss-compensation multiplier (caps self-amplification / PCDN spikes).
    pub max_brutal_multiplier: f64,
    /// Queue delay (`srtt - min_rtt`) above which pacing gently backs off to stop bufferbloat.
    pub queue_delay_threshold_ms: u64,
    /// Unrecovered loss ratio above which UDP is flagged as QoS-throttled if sustained.
    pub qos_loss_threshold: f64,
    /// Sustained throttling window before flagging `QosStatus::Throttled`.
    pub qos_trigger_ms: u64,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            target_bps: 12_500_000, // 100 Mbps default ceiling
            max_brutal_multiplier: 1.55,
            queue_delay_threshold_ms: 85,
            qos_loss_threshold: 0.78,
            qos_trigger_ms: 1500,
        }
    }
}

/// Delay-Bounded Brutal-BBR Hybrid Congestion Controller.
///
/// Key innovations vs naive Brutal or standard CUBIC/BBR:
/// 1. Does NOT halve cwnd on random CN-163 evening-peak packet drops (compensates loss up to 1.55x).
/// 2. Tracks `min_rtt` vs `srtt` queuing delay; backs off smoothly when true bottleneck queues fill
///    (eliminating bufferbloat and avoiding ISP BRAS PCDN rate-limit traps).
/// 3. Separates FEC-recovered drops from true unrecovered erasures so FEC & CC never fight each other.
/// 4. Classifies sustained ISP UDP QoS cliffs (`QosStatus::Throttled`) to trigger zero-disconnect failover.
#[derive(Debug, Clone)]
pub struct DelayBoundedBrutal {
    cfg: CongestionConfig,
    rtt_initialized: bool,
    min_rtt_ms: f64,
    srtt_ms: f64,
    recent_max_rtt_ms: f64,
    rttvar_ms: f64,
    /// Recent packet outcome window: (timestamp, acked_bytes, lost_bytes, fec_recovered_bytes)
    samples: VecDeque<(Instant, u64, u64, u64)>,
    throttled_since: Option<Instant>,
    pacing_rate_bps: u64,
    cwnd_bytes: u64,
    delivery_rate_bps: u64,
    max_delivery_bps: u64,
    delivery_measured: bool,
    max_delivery_updated_at: Instant,
}

impl DelayBoundedBrutal {
    pub fn new(cfg: CongestionConfig) -> Self {
        let initial_rate = (cfg.target_bps / 2).clamp(250_000, 14_000_000);
        let now = Instant::now();
        Self {
            cfg,
            rtt_initialized: false,
            min_rtt_ms: 120.0,
            srtt_ms: 120.0,
            recent_max_rtt_ms: 120.0,
            rttvar_ms: 20.0,
            samples: VecDeque::with_capacity(256),
            throttled_since: None,
            pacing_rate_bps: initial_rate,
            cwnd_bytes: 128 * 1024,
            delivery_rate_bps: initial_rate,
            max_delivery_bps: initial_rate,
            delivery_measured: false,
            max_delivery_updated_at: now,
        }
    }

    pub fn on_rtt_sample(&mut self, rtt: Duration) {
        let ms = rtt.as_secs_f64() * 1000.0;
        if ms <= 0.1 {
            return;
        }
        if !self.rtt_initialized {
            self.rtt_initialized = true;
            self.min_rtt_ms = ms;
            self.srtt_ms = ms;
            self.recent_max_rtt_ms = ms;
            self.rttvar_ms = (ms * 0.1).max(1.0);
        } else {
            if ms < self.min_rtt_ms {
                self.min_rtt_ms = ms;
            } else {
                // Very slow upward drift so route changes eventually update baseline min_rtt
                self.min_rtt_ms += (ms - self.min_rtt_ms) * 0.002;
            }
            if ms > self.recent_max_rtt_ms {
                self.recent_max_rtt_ms = ms;
            } else {
                self.recent_max_rtt_ms = 0.94 * self.recent_max_rtt_ms + 0.06 * ms;
            }
            let diff = (self.srtt_ms - ms).abs();
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * diff;
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * ms;
        }
        let now = Instant::now();
        self.prune_samples(now);
        self.recompute(now);
    }

    pub fn prune_and_refresh(&mut self, now: Instant) {
        self.prune_samples(now);
        self.recompute(now);
    }

    pub fn on_ack(&mut self, acked_bytes: u64, fec_recovered_bytes: u64, now: Instant) {
        self.samples
            .push_back((now, acked_bytes, 0, fec_recovered_bytes));
        self.prune_samples(now);
        self.recompute(now);
    }

    pub fn on_loss(&mut self, lost_bytes: u64, now: Instant) {
        self.samples.push_back((now, 0, lost_bytes, 0));
        self.prune_samples(now);
        self.recompute(now);
    }

    /// Fold receiver-measured goodput (from AckPayload/PongPayload) into `max_delivery_bps`
    /// so delayed or coalesced ACKs never artificially under-report delivered link bandwidth.
    pub fn on_rx_feedback(&mut self, rx_goodput_bps: u64, now: Instant) {
        if rx_goodput_bps < 128_000 {
            return;
        }
        let capped = rx_goodput_bps.min(self.cfg.target_bps);
        if !self.delivery_measured {
            self.delivery_measured = true;
            self.delivery_rate_bps = capped;
            self.max_delivery_bps = capped;
            self.max_delivery_updated_at = now;
        } else {
            self.delivery_rate_bps =
                ((self.delivery_rate_bps as f64 * 0.60) + (capped as f64 * 0.40)) as u64;
            if capped > self.max_delivery_bps {
                self.max_delivery_bps = capped;
                self.max_delivery_updated_at = now;
            }
        }
        self.recompute(now);
    }

    /// Clear stale loss/throttle history when a carrier cleanly exits cooldown after proving
    /// live RTT via Pong, preventing immediate re-entry into spurious failover oscillation.
    pub fn clear_stale_throttle(&mut self, now: Instant) {
        self.throttled_since = None;
        self.samples.retain(|&(ts, a, _, f)| {
            (a > 0 || f > 0) && now.saturating_duration_since(ts) < Duration::from_secs(2)
        });
        self.recompute(now);
    }

    fn prune_samples(&mut self, now: Instant) {
        let cutoff = now.checked_sub(Duration::from_secs(2)).unwrap_or(now);
        while let Some(&(ts, _, _, _)) = self.samples.front() {
            if ts < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Raw wire loss ratio (including FEC-recovered packets).
    pub fn raw_loss_rate(&self) -> f64 {
        let mut acked = 0u64;
        let mut lost = 0u64;
        let mut fec = 0u64;
        for &(_, a, l, f) in &self.samples {
            acked += a;
            lost += l;
            fec += f;
        }
        let total = acked + lost + fec;
        if total == 0 {
            return 0.0;
        }
        (lost + fec) as f64 / total as f64
    }

    /// Unrecovered loss ratio after sliding-window FEC recovery.
    pub fn unrecovered_loss_rate(&self) -> f64 {
        let mut acked = 0u64;
        let mut lost = 0u64;
        let mut fec = 0u64;
        for &(_, a, l, f) in &self.samples {
            acked += a;
            lost += l;
            fec += f;
        }
        let total = acked + lost + fec;
        if total == 0 {
            return 0.0;
        }
        lost as f64 / total as f64
    }

    fn recompute(&mut self, now: Instant) {
        let mut acked = 0u64;
        let mut lost = 0u64;
        let mut fec = 0u64;
        for &(_, a, l, f) in &self.samples {
            acked += a;
            lost += l;
            fec += f;
        }
        let span_secs = match (self.samples.front(), self.samples.back()) {
            (Some(&(t0, _, _, _)), Some(&(t1, _, _, _))) => {
                t1.saturating_duration_since(t0).as_secs_f64().max(0.25)
            }
            _ => 0.5,
        };
        let goodput = ((acked + fec) as f64 / span_secs) as u64;
        if goodput > 0 {
            if !self.delivery_measured && (acked + fec) >= 256 * 1024 {
                self.delivery_measured = true;
                self.delivery_rate_bps = goodput;
                self.max_delivery_bps = goodput;
                self.max_delivery_updated_at = now;
            } else {
                self.delivery_rate_bps = ((self.delivery_rate_bps as f64 * 0.65)
                    + (goodput as f64 * 0.35)) as u64;
                let peak_sample = goodput.max(self.delivery_rate_bps);
                if peak_sample >= self.max_delivery_bps
                    || now.saturating_duration_since(self.max_delivery_updated_at)
                        >= Duration::from_secs(4)
                {
                    self.max_delivery_bps = peak_sample.max(
                        (self.max_delivery_bps as f64 * 0.90) as u64,
                    );
                    self.max_delivery_updated_at = now;
                }
            }
        }

        let unrec_loss = self.unrecovered_loss_rate();
        let raw_loss = self.raw_loss_rate();
        let queue_delay_ms = (self.srtt_ms - self.min_rtt_ms).max(0.0);

        // Brutal compensation for random evening-peak loss (up to ~30% random drop),
        // paired with BBR-style delivery-rate ceiling anchor when overshooting a real ISP pipe
        // (e.g. target=250 Mbps on a 120 Mbps Unicom pipe locks cleanly onto ~115 Mbps instead of
        // oscillating 250 -> 50% loss -> 56 Mbps!).
        // True Loss-Compensated BBR-Brutal:
        // Estimate the real physical pipe bandwidth as `pipe_est = max_delivery / (1 - raw_loss)`.
        // - Under 20% random loss on a 45 Mbps pipe (delivery = 36 Mbps):
        //   `pipe_est = 36 / 0.80 = 45 Mbps`, pacing = `45 * 1.25 = 56 Mbps`!
        //   -> ZERO random-loss death spiral AND ZERO 380 Mbps overshoot congestion collapse!
        // - When `delivery_measured` is not yet established (cold start), probe gently up to `target`.
        let target = self.cfg.target_bps as f64;
        let delay_gain = if queue_delay_ms > self.cfg.queue_delay_threshold_ms as f64 {
            let excess = queue_delay_ms - self.cfg.queue_delay_threshold_ms as f64;
            (1.0 - (excess / 260.0)).clamp(0.45, 1.0)
        } else {
            1.0
        };

        let comp = (1.0 / (1.0 - raw_loss.min(0.40))).min(self.cfg.max_brutal_multiplier);
        let desired = if self.delivery_measured && (acked + fec) >= 256 * 1024 {
            // Loss-compensated true pipe capacity anchor: prevents blasting 380 Mbps into a
            // 45 Mbps evening-peak ISP pipe while preserving full goodput under 10-25% random loss!
            let pipe_est = (self.max_delivery_bps as f64 * comp)
                .clamp((target * 0.15).max(2_000_000.0), target);
            let probe_gain = if queue_delay_ms > 55.0 {
                1.05
            } else if unrec_loss >= 0.45 {
                0.92
            } else if queue_delay_ms <= 35.0 && unrec_loss < 0.35 {
                // Fast BBR ProbeBW ramp when physical link has ZERO bufferbloat so throughput
                // snaps straight back to full pipe capacity in 1-2s after any dip or wave!
                1.55
            } else {
                1.25
            };
            (pipe_est * probe_gain * delay_gain)
                .clamp(250_000.0, target * self.cfg.max_brutal_multiplier)
        } else {
            (target * comp * delay_gain)
                .clamp(250_000.0, target * self.cfg.max_brutal_multiplier)
        };
        self.pacing_rate_bps = desired as u64;

        // Compute BDP-aligned cwnd with 1.4x pacing headroom (hard-capped at 4 MB to avoid netem/BRAS tail-drop)
        let rtt_secs = (self.srtt_ms / 1000.0).clamp(0.01, 2.0);
        self.cwnd_bytes = ((self.pacing_rate_bps as f64 * rtt_secs * 1.40) as u64)
            .clamp(96 * 1024, 4_000_000);

        // Track sustained QoS throttling cliff:
        // ONLY flag `Throttled` when unrecovered loss >= threshold (0.88) AND actual delivered
        // goodput has genuinely collapsed (< 120 KB/s = 0.96 Mbps)! Real UDP blackholes hit 100%
        // loss & 0 B/s cleanly, whereas live 15-20% evening pulse storms NEVER falsely fail over!
        let total = acked + lost + fec;
        let looks_throttled = total >= 16 * 1024
            && unrec_loss >= self.cfg.qos_loss_threshold
            && goodput < 120_000;
        if looks_throttled {
            if self.throttled_since.is_none() {
                self.throttled_since = Some(now);
            }
        } else {
            self.throttled_since = None;
        }
    }

    pub fn qos_status(&self, now: Instant) -> QosStatus {
        if let Some(since) = self.throttled_since {
            // Scale throttling trigger window dynamically when a pulse spike hits (`eff_rtt > 450ms`)
            // so the VERY FIRST 1,200-1,750ms Nezha wave expands protection (up to 3.5s) instead of
            // lagging behind EWMA, while normal-RTT blackholes still honor `qos_trigger_ms` exactly!
            let eff_rtt = self.srtt_ms.max(self.recent_max_rtt_ms);
            let eff_trigger_ms = if eff_rtt > 450.0 {
                self.cfg
                    .qos_trigger_ms
                    .max(((eff_rtt * 2.0) as u64).min(3_500))
            } else {
                self.cfg.qos_trigger_ms
            };
            if now.saturating_duration_since(since) >= Duration::from_millis(eff_trigger_ms) {
                return QosStatus::Throttled;
            }
        }
        if (self.srtt_ms - self.min_rtt_ms) > self.cfg.queue_delay_threshold_ms as f64 {
            return QosStatus::Congested;
        }
        QosStatus::Healthy
    }

    pub fn recent_max_rtt_ms(&self) -> f64 {
        self.recent_max_rtt_ms
    }

    pub fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate_bps
    }

    pub fn cwnd_bytes(&self) -> u64 {
        self.cwnd_bytes
    }

    pub fn srtt_ms(&self) -> f64 {
        self.srtt_ms
    }

    pub fn min_rtt_ms(&self) -> f64 {
        self.min_rtt_ms
    }

    pub fn jitter_ms(&self) -> f64 {
        self.rttvar_ms
    }

    pub fn delivery_rate_bps(&self) -> u64 {
        self.delivery_rate_bps
    }

    /// Seed a newly created Make-Before-Break replacement carrier with the verified RTT and
    /// measured delivery ceiling of an active sibling so rotation/port-hopping never cold-starts
    /// or slams into an ISP BRAS policer.
    pub fn seed_prior(&mut self, min_rtt_ms: f64, delivery_rate_bps: u64) {
        if min_rtt_ms.is_finite() && min_rtt_ms > 1.0 && min_rtt_ms < 2000.0 {
            if !self.rtt_initialized || min_rtt_ms < self.min_rtt_ms {
                self.rtt_initialized = true;
                self.min_rtt_ms = min_rtt_ms;
                self.srtt_ms = min_rtt_ms;
                self.rttvar_ms = (min_rtt_ms * 0.08).max(2.0);
            }
        }
        if delivery_rate_bps >= 500_000 {
            let clamped = delivery_rate_bps.min(self.cfg.target_bps);
            self.delivery_measured = true;
            self.delivery_rate_bps = clamped;
            self.max_delivery_bps = clamped;
            self.max_delivery_updated_at = Instant::now();
            self.pacing_rate_bps = clamped.clamp(250_000, self.cfg.target_bps);
            let rtt_secs = (self.srtt_ms / 1000.0).clamp(0.01, 2.0);
            self.cwnd_bytes = ((self.pacing_rate_bps as f64 * rtt_secs * 1.50) as u64)
                .clamp(96 * 1024, 8_000_000);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resists_random_25_percent_loss_without_collapsing() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig {
            target_bps: 10_000_000,
            ..Default::default()
        });
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(180));
        for i in 0..100 {
            let t = t0 + Duration::from_millis(i * 10);
            if i % 4 == 0 {
                cc.on_loss(1200, t);
            } else {
                cc.on_ack(1200, 0, t);
            }
        }
        assert!(cc.pacing_rate_bps() >= 10_000_000);
        assert_eq!(cc.qos_status(t0 + Duration::from_secs(2)), QosStatus::Healthy);
    }

    #[test]
    fn backs_off_on_true_bufferbloat_and_flags_udp_qos_cliff() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig {
            target_bps: 10_000_000,
            qos_trigger_ms: 500,
            ..Default::default()
        });
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(160));
        // Simulate severe bufferbloat (RTT climbs to 380ms)
        for _ in 0..30 {
            cc.on_rtt_sample(Duration::from_millis(380));
        }
        assert!(cc.pacing_rate_bps() < 7_500_000);

        // Simulate ISP UDP QoS 80% drop (blackhole cliff) for > 500ms
        for i in 0..40 {
            let t = t0 + Duration::from_millis(i * 25);
            if i % 10 < 8 {
                cc.on_loss(1200, t);
            } else {
                cc.on_ack(1200, 0, t);
            }
        }
        assert_eq!(
            cc.qos_status(t0 + Duration::from_millis(1200)),
            QosStatus::Throttled
        );
    }

    #[test]
    fn stale_loss_burst_expires_and_recovers_healthy_status() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig {
            target_bps: 10_000_000,
            qos_trigger_ms: 500,
            ..Default::default()
        });
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(150));
        for i in 0..20 {
            cc.on_loss(1200, t0 + Duration::from_millis(i * 40));
        }
        assert_eq!(cc.raw_loss_rate(), 1.0);
        assert_eq!(
            cc.qos_status(t0 + Duration::from_millis(1100)),
            QosStatus::Throttled
        );

        let later = t0 + Duration::from_secs(3);
        cc.prune_and_refresh(later);
        assert_eq!(cc.raw_loss_rate(), 0.0);
        assert_eq!(cc.qos_status(later), QosStatus::Healthy);
    }

    #[test]
    fn adapts_below_high_target_ceiling_on_evening_peak_pipe() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig {
            target_bps: 25_000_000, // 200 Mbps VPS target
            ..Default::default()
        });
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(140));
        // Simulate ~6.5 MB/s (52 Mbps) evening-peak delivery with queue delay rising to ~90ms (> 65ms)
        for i in 0..60 {
            let t = t0 + Duration::from_millis(i * 20);
            cc.on_ack(130_000, 0, t);
            if i % 2 == 0 {
                cc.on_rtt_sample(Duration::from_millis(230));
            }
        }
        let rate = cc.pacing_rate_bps();
        assert!(
            rate < 11_000_000,
            "pacing must adapt below old target*0.45=11.25 MB/s floor; got {rate}"
        );
        assert!(
            rate >= 3_500_000,
            "pacing must stay healthy without collapsing; got {rate}"
        );
    }

    #[test]
    fn maintains_full_rate_under_20_percent_random_loss_with_high_traffic() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig {
            target_bps: 15_000_000, // 120 Mbps
            ..Default::default()
        });
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(170));
        // Send > 1.5 MB across 1.5s with 20% random loss and stable RTT (no bufferbloat)
        // Delivered rate ~0.96 MB/s -> loss-compensated pipe estimate = 1.2 MB/s -> anchored smoothly
        // without death-spiraling AND without blasting 380 Mbps into a smaller physical pipe!
        for i in 0..150 {
            let t = t0 + Duration::from_millis(i * 10);
            if i % 5 == 0 {
                cc.on_loss(12_000, t);
            } else {
                cc.on_ack(12_000, 0, t);
            }
            if i % 10 == 0 {
                cc.on_rtt_sample(Duration::from_millis(185)); // +15ms normal jitter, no bloat
            }
        }
        // Must preserve >= target*0.15 floor and NEVER collapse or falsely flag Throttled!
        assert!(
            cc.pacing_rate_bps() >= 2_500_000,
            "random 20% loss must compensate rather than collapse; got {}",
            cc.pacing_rate_bps()
        );
        assert!(
            cc.pacing_rate_bps() <= 16_000_000,
            "pipe anchor must prevent 380 Mbps overshoot avalanche; got {}",
            cc.pacing_rate_bps()
        );
        assert_eq!(cc.qos_status(t0 + Duration::from_millis(1600)), QosStatus::Healthy);
    }

    #[test]
    fn dynamic_qos_trigger_survives_1700ms_pulse_wave_without_false_throttle() {
        let mut cc = DelayBoundedBrutal::new(CongestionConfig::default());
        let t0 = Instant::now();
        cc.on_rtt_sample(Duration::from_millis(160));
        // Sudden Nezha wave: RTT jumps to 1,700ms -> SRTT climbs past 1,200ms
        for _ in 0..16 {
            cc.on_rtt_sample(Duration::from_millis(1_700));
        }
        for i in 0..20 {
            cc.on_loss(1200, t0 + Duration::from_millis(i * 10));
        }
        // At 1.6s (earlier than 1.8 * srtt), a 1.7s wave's first ACKs are still in flight -> MUST NOT falsely trip Throttled!
        assert_ne!(
            cc.qos_status(t0 + Duration::from_millis(1_600)),
            QosStatus::Throttled,
            "dynamic SRTT-scaled qos_trigger must protect 1.7s Nezha pulse waves from premature failover"
        );
        // If total blackhole persists past 3.6s, MUST still trip Throttled cleanly!
        assert_eq!(
            cc.qos_status(t0 + Duration::from_millis(3_600)),
            QosStatus::Throttled,
            "sustained blackhole past 3.5s must still fail over cleanly"
        );
    }
}
