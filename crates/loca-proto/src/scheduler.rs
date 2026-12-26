use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::carrier::{Carrier, CarrierHealth, CarrierKind, CarrierMetrics};
use crate::config::EngineMode;
use crate::congestion::{CongestionConfig, DelayBoundedBrutal, QosStatus};
use crate::priority::Priority;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerConfig {
    pub mode: EngineMode,
    pub congestion: CongestionConfig,
    /// Evict a carrier silently if it stays unresponsive while carrying traffic for this long.
    pub dead_timeout_ms: u64,
    /// Enable tail-chunk hedging across alternate healthy carriers.
    pub tail_hedging: bool,
    /// Maximum fraction of frames allowed to be hedged (default 0.05 = 5%).
    pub max_hedge_ratio: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            mode: EngineMode::AutoAdaptive,
            congestion: CongestionConfig::default(),
            dead_timeout_ms: 3_000,
            tail_hedging: true,
            max_hedge_ratio: 0.05,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarrierSnapshot {
    pub active_engine: String,
    pub udp_failover_active: bool,
    pub failover_count: u64,
    pub carriers: Vec<CarrierMetrics>,
}

pub struct CarrierSlot {
    pub carrier: Arc<dyn Carrier>,
    pub cc: DelayBoundedBrutal,
    pub health: CarrierHealth,
    pub inflight_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub fec_recovered: u64,
    pub last_tx_at: Instant,
    pub last_rx_at: Instant,
    /// Consecutive send/recv silence start while frames were sent.
    pub unacked_since: Option<Instant>,
    pub rr_penalty: u64,
}

impl CarrierSlot {
    fn new(carrier: Arc<dyn Carrier>, cc_cfg: CongestionConfig) -> Self {
        let now = Instant::now();
        Self {
            carrier,
            cc: DelayBoundedBrutal::new(cc_cfg),
            health: CarrierHealth::Active,
            inflight_bytes: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            fec_recovered: 0,
            last_tx_at: now,
            last_rx_at: now,
            unacked_since: None,
            rr_penalty: 0,
        }
    }

    pub fn metrics(&self) -> CarrierMetrics {
        let srtt = self
            .carrier
            .transport_rtt_ms()
            .unwrap_or_else(|| self.cc.srtt_ms());
        CarrierMetrics {
            id: self.carrier.id(),
            kind: self.carrier.kind(),
            label: self.carrier.label(),
            health: self.health,
            srtt_ms: srtt,
            min_rtt_ms: self.cc.min_rtt_ms(),
            jitter_ms: self.cc.jitter_ms(),
            loss_rate: self.cc.raw_loss_rate(),
            goodput_bps: self.cc.delivery_rate_bps(),
            inflight_bytes: self.inflight_bytes,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            fec_recovered: self.fec_recovered,
            age_secs: self.carrier.created_at().elapsed().as_secs(),
        }
    }

    /// Estimated time-to-arrival (ms) for sending `frame_bytes` on this carrier.
    fn estimated_eta_ms(&self, frame_bytes: u64) -> f64 {
        let srtt = self
            .carrier
            .transport_rtt_ms()
            .unwrap_or_else(|| self.cc.srtt_ms())
            .max(1.0);
        let rate_bps = self
            .cc
            .delivery_rate_bps()
            .max(self.cc.pacing_rate_bps() / 2)
            .max(125_000) as f64;
        let queue_ms = ((self.inflight_bytes + frame_bytes) as f64 / rate_bps) * 1000.0;
        let loss_penalty = 1.0 + self.cc.unrecovered_loss_rate() * 4.0;
        let health_penalty = match self.health {
            CarrierHealth::Active => 1.0,
            CarrierHealth::Warming => 1.15,
            CarrierHealth::Degraded => 2.5,
            CarrierHealth::Throttled => 10.0,
            CarrierHealth::Draining | CarrierHealth::Dead => 1_000_000.0,
        };
        (srtt + queue_ms) * loss_penalty * health_penalty
    }
}

struct PoolInner {
    cfg: SchedulerConfig,
    slots: HashMap<u32, CarrierSlot>,
    udp_failover_active: bool,
    failover_count: u64,
    last_failover_at: Option<Instant>,
}

/// Heterogeneous Carrier Pool with Min-ETA scheduling, zero-disconnect UDP->TCP failover,
/// and 3-second dead-carrier detection.
pub struct CarrierPool {
    inner: RwLock<PoolInner>,
}

impl CarrierPool {
    pub fn new(cfg: SchedulerConfig) -> Self {
        Self {
            inner: RwLock::new(PoolInner {
                cfg,
                slots: HashMap::new(),
                udp_failover_active: false,
                failover_count: 0,
                last_failover_at: None,
            }),
        }
    }

    pub fn set_mode(&self, mode: EngineMode) {
        let mut g = self.inner.write();
        g.cfg.mode = mode;
        if mode == EngineMode::UdpTurbo {
            g.udp_failover_active = false;
        }
    }

    pub fn mode(&self) -> EngineMode {
        self.inner.read().cfg.mode
    }

    pub fn add_carrier(&self, carrier: Arc<dyn Carrier>) {
        let mut g = self.inner.write();
        let id = carrier.id();
        let cc_cfg = g.cfg.congestion.clone();
        g.slots.insert(id, CarrierSlot::new(carrier, cc_cfg));
    }

    pub fn mark_draining(&self, carrier_id: u32) {
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            if slot.health != CarrierHealth::Dead {
                slot.health = CarrierHealth::Draining;
            }
        }
    }

    pub fn mark_dead(&self, carrier_id: u32) -> Option<Arc<dyn Carrier>> {
        let mut g = self.inner.write();
        if let Some(slot) = g.slots.get_mut(&carrier_id) {
            slot.health = CarrierHealth::Dead;
            slot.carrier.close();
            let c = slot.carrier.clone();
            return Some(c);
        }
        None
    }

    pub fn remove_dead(&self) -> Vec<u32> {
        let mut g = self.inner.write();
        let dead_ids: Vec<u32> = g
            .slots
            .iter()
            .filter(|(_, s)| s.health == CarrierHealth::Dead)
            .map(|(&id, _)| id)
            .collect();
        for id in &dead_ids {
            g.slots.remove(id);
        }
        dead_ids
    }

    pub fn get_carrier(&self, carrier_id: u32) -> Option<Arc<dyn Carrier>> {
        self.inner
            .read()
            .slots
            .get(&carrier_id)
            .map(|s| s.carrier.clone())
    }

    pub fn all_alive_carriers(&self) -> Vec<(u32, CarrierKind, Arc<dyn Carrier>)> {
        self.inner
            .read()
            .slots
            .iter()
            .filter(|(_, s)| !matches!(s.health, CarrierHealth::Dead))
            .map(|(&id, s)| (id, s.carrier.kind(), s.carrier.clone()))
            .collect()
    }

    pub fn record_tx(&self, carrier_id: u32, bytes: u64) {
        self.record_tx_tracked(carrier_id, bytes, true);
    }

    pub fn record_tx_tracked(&self, carrier_id: u32, bytes: u64, track_inflight: bool) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.tx_bytes += bytes;
            if track_inflight {
                slot.inflight_bytes = slot.inflight_bytes.saturating_add(bytes);
            }
            slot.last_tx_at = now;
            if slot.unacked_since.is_none() {
                slot.unacked_since = Some(now);
            }
        }
    }

    pub fn release_inflight(&self, carrier_id: u32, bytes: u64) {
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.inflight_bytes = slot.inflight_bytes.saturating_sub(bytes);
        }
    }

    pub fn has_alive_udp(&self) -> bool {
        self.inner.read().slots.values().any(|s| {
            s.carrier.kind() == CarrierKind::TurboUdp
                && !matches!(s.health, CarrierHealth::Dead)
        })
    }

    /// Return the alive carrier with the lowest measured RTT (ideal for fast ACK/control return).
    pub fn lowest_rtt_carrier(&self) -> Option<(u32, CarrierKind, Arc<dyn Carrier>)> {
        let g = self.inner.read();
        g.slots
            .values()
            .filter(|s| !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining))
            .min_by(|a, b| {
                let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|s| (s.carrier.id(), s.carrier.kind(), s.carrier.clone()))
    }

    pub fn record_rx(&self, carrier_id: u32, bytes: u64) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.rx_bytes += bytes;
            slot.last_rx_at = now;
            // CRITICAL: DO NOT clear `slot.unacked_since` on arbitrary incoming packets (e.g. peer Pings)!
            // Under asymmetric ISP downlink UDP QoS (like China Unicom), inbound Pings keep arriving
            // while 100% of our outbound data frames are blackholed. Only `record_ack` or `record_rtt`
            // (Pong echoing OUR ping) proves outbound liveness!
            if slot.health == CarrierHealth::Warming {
                slot.health = CarrierHealth::Active;
            }
        }
    }

    pub fn record_ack(&self, carrier_id: u32, acked_bytes: u64, fec_recovered_bytes: u64) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.inflight_bytes = slot.inflight_bytes.saturating_sub(acked_bytes);
            if fec_recovered_bytes > 0 {
                slot.fec_recovered += 1;
            }
            slot.last_rx_at = now;
            slot.unacked_since = if slot.inflight_bytes > 0 {
                Some(now)
            } else {
                None
            };
            slot.cc.on_ack(acked_bytes, fec_recovered_bytes, now);
            Self::refresh_slot_health(slot, now);
        }
    }

    pub fn record_loss(&self, carrier_id: u32, lost_bytes: u64) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.inflight_bytes = slot.inflight_bytes.saturating_sub(lost_bytes);
            slot.cc.on_loss(lost_bytes, now);
            Self::refresh_slot_health(slot, now);
        }
    }

    pub fn record_rtt(&self, carrier_id: u32, rtt: Duration) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.last_rx_at = now;
            slot.unacked_since = None;
            slot.cc.on_rtt_sample(rtt);
            Self::refresh_slot_health(slot, now);
        }
    }

    fn refresh_slot_health(slot: &mut CarrierSlot, now: Instant) {
        if matches!(slot.health, CarrierHealth::Dead | CarrierHealth::Draining) {
            return;
        }
        slot.health = match slot.cc.qos_status(now) {
            QosStatus::Healthy => CarrierHealth::Active,
            QosStatus::Congested => CarrierHealth::Degraded,
            QosStatus::Throttled => CarrierHealth::Throttled,
        };
    }

    /// Periodic maintenance: detects dead silent carriers (3s timeout) and evaluates
    /// zero-disconnect UDP <-> Multi-TCP failover state transitions.
    /// Returns list of newly evicted dead carrier IDs.
    pub fn tick_health(&self) -> Vec<u32> {
        let now = Instant::now();
        let mut g = self.inner.write();
        let dead_timeout = Duration::from_millis(g.cfg.dead_timeout_ms);
        let mut newly_dead = Vec::new();

        for (&id, slot) in g.slots.iter_mut() {
            if slot.health == CarrierHealth::Dead {
                continue;
            }
            // Asymmetric blackhole detection: if outbound frames sent on this carrier receive
            // ZERO ACKs or Pongs for `eff_timeout`, evict immediately even if inbound Pings arrive!
            let eff_timeout = if slot.carrier.kind() == CarrierKind::TurboUdp {
                dead_timeout.min(Duration::from_millis(2_000))
            } else {
                dead_timeout
            };
            if let Some(since) = slot.unacked_since {
                if now.saturating_duration_since(since) >= eff_timeout {
                    slot.health = CarrierHealth::Dead;
                    slot.carrier.close();
                    newly_dead.push(id);
                    continue;
                }
            }
            Self::refresh_slot_health(slot, now);
        }

        // Evaluate UDP -> Multi-TCP zero-disconnect failover in adaptive modes
        if matches!(
            g.cfg.mode,
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
        ) {
            let has_healthy_udp = g.slots.values().any(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
            });
            let has_healthy_tcp = g.slots.values().any(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && matches!(
                        s.health,
                        CarrierHealth::Active | CarrierHealth::Warming | CarrierHealth::Degraded
                    )
            });

            if !has_healthy_udp && has_healthy_tcp && !g.udp_failover_active {
                g.udp_failover_active = true;
                g.failover_count += 1;
                g.last_failover_at = Some(now);
            } else if has_healthy_udp && g.udp_failover_active {
                // Require 3 seconds hysteresis before switching back to UDP to avoid flapping
                let ok_to_recover = g
                    .last_failover_at
                    .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(3))
                    .unwrap_or(true);
                if ok_to_recover {
                    g.udp_failover_active = false;
                }
            }
        }

        newly_dead
    }

    /// Choose the best carrier for a frame of given priority & size using Min-ETA scheduling.
    pub fn pick_carrier(
        &self,
        priority: Priority,
        frame_bytes: u64,
        exclude_id: Option<u32>,
    ) -> Option<(u32, CarrierKind, Arc<dyn Carrier>, f64)> {
        self.pick_carrier_where(priority, frame_bytes, exclude_id, |_, _| true)
    }

    /// Choose the best READY carrier matching `is_ready(carrier_id, kind)` (prevents a single
    /// paused/slow ECMP TCP stripe from stalling parallel stripes or P0 frames!).
    pub fn pick_carrier_where<F>(
        &self,
        priority: Priority,
        frame_bytes: u64,
        exclude_id: Option<u32>,
        is_ready: F,
    ) -> Option<(u32, CarrierKind, Arc<dyn Carrier>, f64)>
    where
        F: Fn(u32, CarrierKind) -> bool,
    {
        let g = self.inner.read();
        let prefer_kind = match g.cfg.mode {
            EngineMode::MultiTcpStealth => Some(CarrierKind::StealthTcp),
            EngineMode::UdpTurbo => Some(CarrierKind::TurboUdp),
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority => {
                if g.udp_failover_active {
                    Some(CarrierKind::StealthTcp)
                } else {
                    Some(CarrierKind::TurboUdp)
                }
            }
        };

        // Precompute fastest alive TCP RTT to suppress slow ECMP straggler stripes (MPTCP BLEST/ECF rule!)
        let min_tcp_rtt = g
            .slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .map(|s| s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms()))
            .fold(f64::INFINITY, f64::min);
        let fast_tcp_count = g
            .slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                    && s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms())
                        <= min_tcp_rtt * 1.55 + 45.0
            })
            .count();

        let is_ecmp_straggler = |s: &CarrierSlot| -> bool {
            if s.carrier.kind() != CarrierKind::StealthTcp
                || fast_tcp_count == 0
                || !min_tcp_rtt.is_finite()
            {
                return false;
            }
            let rtt = s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms());
            rtt > min_tcp_rtt * 1.65 + 60.0
        };

        // Soft-reserve the single lowest-RTT active TCP stripe for P0 critical traffic when >= 3
        // healthy TCP stripes are active (keeps its kernel Send-Q at 0 bytes AND 0.00% packet loss,
        // completely immune to ISP evening-peak UDP QoS blackholes!).
        let reserved_p0_tcp_id: Option<u32> = if fast_tcp_count >= 3 {
            g.slots
                .values()
                .filter(|s| {
                    s.carrier.kind() == CarrierKind::StealthTcp
                        && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                        && !is_ecmp_straggler(s)
                })
                .min_by(|a, b| {
                    let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                    let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                    ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| s.carrier.id())
        } else {
            None
        };

        let is_reserved_for_p0 = |s: &CarrierSlot| -> bool {
            priority == Priority::P2 && reserved_p0_tcp_id == Some(s.carrier.id())
        };

        let pick_best = |filter: &dyn Fn(&CarrierSlot) -> bool| {
            g.slots
                .values()
                .filter(|s| {
                    !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                        && Some(s.carrier.id()) != exclude_id
                        && is_ready(s.carrier.id(), s.carrier.kind())
                        && filter(s)
                })
                .min_by(|a, b| {
                    let ea = a.estimated_eta_ms(frame_bytes);
                    let eb = b.estimated_eta_ms(frame_bytes);
                    ea.partial_cmp(&eb).unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| {
                    (
                        s.carrier.id(),
                        s.carrier.kind(),
                        s.carrier.clone(),
                        s.cc.raw_loss_rate(),
                    )
                })
        };

        // For P0 critical control/handshake/API frames (OpenStream, TLS ClientHello/ServerHello,
        // TikTok webcast APIs, CloseStream):
        // ALWAYS prefer the dedicated zero-SendQ, 0%-loss StealthTCP P0 express lane FIRST!
        // This completely shields new live-room/video handshakes from China ISP UDP QoS blackholes
        // (eliminating the exact intermittent 15-20s black screens that plague pure-UDP Hysteria2!),
        // while P1/P2 video bursts still harness TurboUDP + 3x StealthTCP dual-engine speed!
        if priority == Priority::P0 {
            if g.cfg.mode != EngineMode::UdpTurbo {
                if let Some(res_id) = reserved_p0_tcp_id {
                    if let Some(clean_tcp) = pick_best(&|s| s.carrier.id() == res_id) {
                        return Some(clean_tcp);
                    }
                }
                if let Some(fast_tcp) = pick_best(&|s| {
                    s.carrier.kind() == CarrierKind::StealthTcp
                        && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
                        && !is_ecmp_straggler(s)
                }) {
                    return Some(fast_tcp);
                }
            }
            if matches!(
                g.cfg.mode,
                EngineMode::TikTokLivePriority | EngineMode::AutoAdaptive | EngineMode::UdpTurbo
            ) {
                if let Some(best_udp) = pick_best(&|s| {
                    s.carrier.kind() == CarrierKind::TurboUdp
                        && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
                }) {
                    return Some(best_udp);
                }
            }
        }

        if let Some(target_kind) = prefer_kind {
            if let Some(best) = pick_best(&|s| {
                // In Dual-Engine adaptive modes, divert P2 bulk frames off TurboUDP immediately when
                // unrecovered UDP loss >= 18% or congested while clean StealthTCP stripes are ready!
                let udp_p2_lossy = priority == Priority::P2
                    && matches!(
                        g.cfg.mode,
                        EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
                    )
                    && s.carrier.kind() == CarrierKind::TurboUdp
                    && fast_tcp_count > 0
                    && (s.cc.unrecovered_loss_rate() >= 0.18
                        || matches!(s.health, CarrierHealth::Degraded | CarrierHealth::Throttled));

                s.carrier.kind() == target_kind
                    && !matches!(s.health, CarrierHealth::Throttled)
                    && !udp_p2_lossy
                    && !is_ecmp_straggler(s)
                    && !is_reserved_for_p0(s)
            }) {
                return Some(best);
            }
        }

        // In Dual-Engine adaptive modes (AutoAdaptive / TikTokLivePriority), if preferred TurboUDP
        // is temporarily at its pacing ceiling or degraded, spill excess ready frames smoothly
        // onto fast non-straggler StealthTCP stripes for maximum aggregate throughput!
        if matches!(
            g.cfg.mode,
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
        ) {
            if let Some(best) = pick_best(&|s| {
                !matches!(s.health, CarrierHealth::Throttled)
                    && !is_ecmp_straggler(s)
                    && !is_reserved_for_p0(s)
            }) {
                return Some(best);
            }
        }

        // For P2 bulk striping: DO NOT dump frames onto a slow ECMP straggler or the clean P0 lane
        // when faster bulk peers exist!
        if priority == Priority::P2 && fast_tcp_count > 0 {
            match g.cfg.mode {
                EngineMode::MultiTcpStealth => {
                    return pick_best(&|s| {
                        s.carrier.kind() == CarrierKind::StealthTcp
                            && !is_ecmp_straggler(s)
                            && !is_reserved_for_p0(s)
                    });
                }
                EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority => {
                    return pick_best(&|s| !is_ecmp_straggler(s) && !is_reserved_for_p0(s));
                }
                _ => {}
            }
        }

        // Fallback to any alive ready carrier (only within allowed mode for pure TCP / pure UDP)
        match g.cfg.mode {
            EngineMode::MultiTcpStealth => {
                pick_best(&|s| s.carrier.kind() == CarrierKind::StealthTcp)
            }
            EngineMode::UdpTurbo => pick_best(&|s| s.carrier.kind() == CarrierKind::TurboUdp),
            _ => pick_best(&|_| true),
        }
    }

    /// Return IDs of StealthTCP stripes that got hashed onto a severely congested slow ECMP path
    /// (`srtt > min_tcp_rtt * 1.75 + 70ms` after >= 4s warmup) so the supervisor can re-dial a fresh 5-tuple!
    pub fn slow_tcp_stragglers(&self) -> Vec<u32> {
        let g = self.inner.read();
        let active_tcps: Vec<&CarrierSlot> = g
            .slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .collect();
        if active_tcps.len() < 2 {
            return Vec::new();
        }
        let min_rtt = active_tcps
            .iter()
            .map(|s| s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms()))
            .fold(f64::INFINITY, f64::min);
        if !min_rtt.is_finite() {
            return Vec::new();
        }
        active_tcps
            .iter()
            .filter(|s| {
                s.carrier.created_at().elapsed() >= Duration::from_secs(4)
                    && s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms())
                        > min_rtt * 1.75 + 70.0
            })
            .map(|s| s.carrier.id())
            .collect()
    }

    pub fn fastest_srtt_ms(&self) -> f64 {
        let g = self.inner.read();
        g.slots
            .values()
            .filter(|s| matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming))
            .map(|s| {
                s.carrier
                    .transport_rtt_ms()
                    .unwrap_or_else(|| s.cc.srtt_ms())
            })
            .fold(f64::INFINITY, f64::min)
            .min(500.0)
    }

    pub fn snapshot(&self) -> CarrierSnapshot {
        let g = self.inner.read();
        let carriers: Vec<CarrierMetrics> = g.slots.values().map(|s| s.metrics()).collect();
        let active_engine = match g.cfg.mode {
            EngineMode::MultiTcpStealth => "Multi-TCP Stealth".into(),
            EngineMode::UdpTurbo => "TurboUDP".into(),
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority => {
                if g.udp_failover_active {
                    "Multi-TCP Failover".into()
                } else if carriers
                    .iter()
                    .any(|c| c.kind == CarrierKind::TurboUdp && c.health == CarrierHealth::Active)
                {
                    "TurboUDP + TCP Warm".into()
                } else if carriers
                    .iter()
                    .any(|c| c.kind == CarrierKind::StealthTcp && c.health == CarrierHealth::Active)
                {
                    "Multi-TCP Striped".into()
                } else {
                    "Connecting".into()
                }
            }
        };
        CarrierSnapshot {
            active_engine,
            udp_failover_active: g.udp_failover_active,
            failover_count: g.failover_count,
            carriers,
        }
    }
}
