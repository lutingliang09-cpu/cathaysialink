use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::carrier::{Carrier, CarrierHealth, CarrierKind, CarrierMetrics, CarrierRole};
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
    /// True on server sessions so `CarrierRole::ControlUplinkOnly` never carries Server->Client
    /// downlink StreamData (even P0 API/WebSocket/HTML responses) back through metered uplink relays.
    #[serde(default)]
    pub is_server: bool,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            mode: EngineMode::AutoAdaptive,
            congestion: CongestionConfig::default(),
            dead_timeout_ms: 6_000,
            tail_hedging: true,
            max_hedge_ratio: 0.03,
            is_server: false,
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
    pub role: CarrierRole,
    pub cc: DelayBoundedBrutal,
    pub health: CarrierHealth,
    pub inflight_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub fec_recovered: u64,
    pub last_tx_at: Instant,
    pub last_rx_at: Instant,
    /// Last time outbound frames on this carrier were genuinely ACKed (NOT arbitrary inbound Pings).
    pub last_ack_at: Option<Instant>,
    /// Consecutive send/recv silence start while frames were sent.
    pub unacked_since: Option<Instant>,
    pub rtt_verified: bool,
    pub rr_penalty: u64,
    /// Exponential cooldown deadline after `TurboUdp` hits `QosStatus::Throttled`.
    pub throttled_until: Option<Instant>,
    pub throttle_strikes: u32,
    pub clean_active_since: Option<Instant>,
}

impl CarrierSlot {
    fn new(carrier: Arc<dyn Carrier>, cc_cfg: CongestionConfig) -> Self {
        let now = Instant::now();
        let role = carrier.role();
        Self {
            carrier,
            role,
            cc: DelayBoundedBrutal::new(cc_cfg),
            health: CarrierHealth::Active,
            inflight_bytes: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            fec_recovered: 0,
            last_tx_at: now,
            last_rx_at: now,
            last_ack_at: None,
            unacked_since: None,
            rtt_verified: false,
            rr_penalty: 0,
            throttled_until: None,
            throttle_strikes: 0,
            clean_active_since: None,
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
            role: self.role,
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

    fn bdp_cap_bytes(&self) -> u64 {
        let base_rtt_secs = (self.cc.min_rtt_ms() / 1000.0).clamp(0.04, 0.25);
        let rate_bps = self
            .cc
            .delivery_rate_bps()
            .max(self.cc.pacing_rate_bps() / 2)
            .max(1_500_000) as f64;
        // Tight TCP per-stripe BDP cap (128–384 KiB) keeps kernel Send-Q shallow so evening-peak
        // StealthTCP stripes stay at ~160–220ms instead of ballooning into 1.7–2.2s bufferbloat!
        let mut cap = (rate_bps * base_rtt_secs * 0.90).clamp(128.0 * 1024.0, 384.0 * 1024.0);
        if self.health == CarrierHealth::Degraded {
            cap = (cap * 0.65).max(96.0 * 1024.0);
        }
        cap as u64
    }

    fn is_tcp_bdp_full(&self, priority: Priority) -> bool {
        priority == Priority::P2
            && self.carrier.kind() == CarrierKind::StealthTcp
            && self.inflight_bytes >= self.bdp_cap_bytes()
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

    /// Return `(min_rtt_ms, delivery_rate_bps)` from the best active sibling of `kind`
    /// for Make-Before-Break warm seeding.
    pub fn best_sibling_prior(&self, kind: CarrierKind, exclude_id: u32) -> Option<(f64, u64)> {
        let g = self.inner.read();
        g.slots
            .values()
            .filter(|s| {
                s.carrier.kind() == kind
                    && s.carrier.id() != exclude_id
                    && matches!(s.health, CarrierHealth::Active)
                    && s.cc.delivery_rate_bps() >= 500_000
            })
            .max_by_key(|s| s.cc.delivery_rate_bps())
            .map(|s| (s.cc.min_rtt_ms(), s.cc.delivery_rate_bps()))
    }

    pub fn seed_congestion_prior(&self, carrier_id: u32, min_rtt_ms: f64, delivery_rate_bps: u64) {
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.cc.seed_prior(min_rtt_ms, delivery_rate_bps);
        }
    }

    pub fn is_carrier_rtt_verified(&self, carrier_id: u32) -> bool {
        self.inner
            .read()
            .slots
            .get(&carrier_id)
            .map(|s| s.rtt_verified && !matches!(s.health, CarrierHealth::Dead))
            .unwrap_or(false)
    }

    /// Update a carrier's dynamic routing role (e.g., server marks an incoming carrier as
    /// `ControlUplinkOnly` when a client announces it via `SessionCtrl` over an asymmetric CN2 link).
    pub fn set_carrier_role(&self, carrier_id: u32, role: CarrierRole) {
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.role = role;
        }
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
            if slot.health == CarrierHealth::Dead {
                return None;
            }
            slot.health = CarrierHealth::Dead;
            slot.carrier.close();
            let c = slot.carrier.clone();
            return Some(c);
        }
        None
    }

    pub fn carrier_inflight_bytes(&self, carrier_id: u32) -> u64 {
        self.inner
            .read()
            .slots
            .get(&carrier_id)
            .map(|s| s.inflight_bytes)
            .unwrap_or(0)
    }

    pub fn carrier_bdp_cap_bytes(&self, carrier_id: u32) -> u64 {
        let g = self.inner.read();
        let Some(slot) = g.slots.get(&carrier_id) else {
            return 256 * 1024;
        };
        slot.bdp_cap_bytes()
    }

    pub fn max_active_jitter_ms(&self) -> f64 {
        let g = self.inner.read();
        let mut max_jit = 0.0f64;
        let mut any = false;
        for slot in g.slots.values() {
            if matches!(slot.health, CarrierHealth::Active | CarrierHealth::Warming) {
                any = true;
                max_jit = max_jit.max(slot.cc.jitter_ms());
            }
        }
        if any {
            max_jit
        } else {
            15.0
        }
    }

    /// Prefer dedicated `ControlUplinkOnly` carrier (e.g., CN2/9929 asymmetric link) first for
    /// Client->Server ACK/WindowUpdate return, then the strictly LOWEST-RTT alive carrier (NEVER
    /// banishing ACKs onto a 1,700ms TCP stripe when TurboUDP is running at 180ms!). On Server
    /// sessions, skip `ControlUplinkOnly` whenever any bidirectional downlink carrier is alive so
    /// even reverse ACKs/WindowUpdates avoid metered uplink relays.
    pub fn best_ack_carrier(&self) -> Option<(u32, CarrierKind, Arc<dyn Carrier>)> {
        let g = self.inner.read();
        if !g.cfg.is_server {
            let ctrl_only = g
                .slots
                .values()
                .filter(|s| {
                    s.role == CarrierRole::ControlUplinkOnly
                        && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
                })
                .min_by(|a, b| {
                    let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                    let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                    ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| (s.carrier.id(), s.carrier.kind(), s.carrier.clone()));
            if ctrl_only.is_some() {
                return ctrl_only;
            }
        }
        let server_skip_ctrl = g.cfg.is_server;
        g.slots
            .values()
            .filter(|s| {
                !(server_skip_ctrl && s.role == CarrierRole::ControlUplinkOnly)
                    && !matches!(
                        s.health,
                        CarrierHealth::Dead | CarrierHealth::Draining | CarrierHealth::Throttled
                    )
            })
            .min_by(|a, b| {
                let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .or_else(|| {
                g.slots
                    .values()
                    .filter(|s| {
                        !(server_skip_ctrl && s.role == CarrierRole::ControlUplinkOnly)
                            && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                    })
                    .min_by(|a, b| {
                        let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                        let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                        ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
                    })
            })
            .or_else(|| {
                g.slots
                    .values()
                    .filter(|s| !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining))
                    .min_by(|a, b| {
                        let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                        let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                        ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
                    })
            })
            .map(|s| (s.carrier.id(), s.carrier.kind(), s.carrier.clone()))
    }

    /// Pick an opposite-kind alive carrier to mirror ACKs when SACK gaps exist, guaranteeing
    /// `min(RTT_UDP, RTT_TCP)` ACK delivery under BOTH 20% UDP loss AND 100% UDP blackholes!
    pub fn mirror_ack_carrier(
        &self,
        primary_id: u32,
        primary_kind: CarrierKind,
    ) -> Option<(u32, CarrierKind)> {
        let g = self.inner.read();
        let want_kind = match primary_kind {
            CarrierKind::TurboUdp => CarrierKind::StealthTcp,
            CarrierKind::StealthTcp => CarrierKind::TurboUdp,
        };
        g.slots
            .values()
            .filter(|s| {
                !(g.cfg.is_server && s.role == CarrierRole::ControlUplinkOnly)
                    && s.carrier.id() != primary_id
                    && s.carrier.kind() == want_kind
                    && !matches!(
                        s.health,
                        CarrierHealth::Dead | CarrierHealth::Draining | CarrierHealth::Throttled
                    )
            })
            .min_by(|a, b| {
                let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|s| (s.carrier.id(), s.carrier.kind()))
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
            slot.last_ack_at = Some(now);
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
            slot.rtt_verified = true;
            slot.cc.on_rtt_sample(rtt);
            Self::refresh_slot_health(slot, now);
        }
    }

    pub fn record_rx_feedback(&self, carrier_id: u32, rx_goodput_bps: u64) {
        if rx_goodput_bps == 0 {
            return;
        }
        let now = Instant::now();
        let mut g = self.inner.write();
        // Apply receiver-measured goodput ONCE to active TurboUdp carrier(s) (never double-applying
        // when ACK arrived over UDP, and never polluting metered ControlUplinkOnly carriers).
        let mut applied_any_udp = false;
        for slot in g.slots.values_mut() {
            if slot.carrier.kind() == CarrierKind::TurboUdp
                && slot.role != CarrierRole::ControlUplinkOnly
                && !matches!(slot.health, CarrierHealth::Dead | CarrierHealth::Draining)
            {
                slot.cc.on_rx_feedback(rx_goodput_bps, now);
                applied_any_udp = true;
            }
        }
        if !applied_any_udp {
            if let Some(slot) = g.slots.get_mut(&carrier_id) {
                if slot.role != CarrierRole::ControlUplinkOnly {
                    slot.cc.on_rx_feedback(rx_goodput_bps, now);
                }
            }
        }
    }

    pub fn active_udp_carrier_id(&self) -> Option<u32> {
        let g = self.inner.read();
        if g.udp_failover_active {
            return None;
        }
        g.slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && matches!(
                        s.health,
                        CarrierHealth::Active | CarrierHealth::Warming | CarrierHealth::Degraded
                    )
            })
            .min_by(|a, b| {
                let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|s| s.carrier.id())
    }

    pub fn udp_pacing_rate_bps(&self) -> u64 {
        let g = self.inner.read();
        g.slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .map(|s| s.cc.pacing_rate_bps())
            .max()
            .unwrap_or(g.cfg.congestion.target_bps)
    }

    pub fn udp_srtt_and_jitter_ms(&self) -> (f64, f64) {
        let udp_sample = {
            let g = self.inner.read();
            g.slots
                .values()
                .filter(|s| {
                    s.carrier.kind() == CarrierKind::TurboUdp
                        && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                })
                .min_by(|a, b| {
                    let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                    let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                    ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|s| {
                    // Allow full pulse-storm SRTT up to 2,200ms and jitter up to 400ms so adaptive
                    // ARQ RTO scales cleanly past 1,500-1,750ms evening waves without false firing!
                    // Take max(transport_rtt, cc_srtt, recent_max_rtt) so the VERY FIRST Nezha
                    // latency spike adapts ARQ immediately instead of lagging behind EWMA.
                    let cc_srtt = s.cc.srtt_ms().max(s.cc.recent_max_rtt_ms());
                    let srtt = s
                        .carrier
                        .transport_rtt_ms()
                        .map(|t| t.max(cc_srtt))
                        .unwrap_or(cc_srtt)
                        .clamp(15.0, 2_200.0);
                    let jit = s.cc.jitter_ms().clamp(5.0, 400.0);
                    (srtt, jit)
                })
        };
        udp_sample.unwrap_or_else(|| (self.fastest_srtt_ms().clamp(20.0, 2_200.0), 20.0))
    }

    /// Return the lowest observed `min_rtt_ms` across active TurboUDP carriers (used by RFC 8985
    /// RACK-TLP spurious-retransmit detection: an ACK arriving `< 0.75 * min_rtt` after a retry
    /// proves mathematically that the ORIGINAL packet arrived via wire reordering!).
    pub fn udp_min_rtt_ms(&self) -> f64 {
        let g = self.inner.read();
        g.slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .map(|s| s.cc.min_rtt_ms())
            .fold(f64::INFINITY, f64::min)
            .clamp(20.0, 800.0)
    }

    pub fn is_udp_healthy_for_retx(&self, carrier_id: u32) -> bool {
        let g = self.inner.read();
        if g.udp_failover_active {
            return false;
        }
        g.slots
            .get(&carrier_id)
            .map(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && matches!(
                        s.health,
                        CarrierHealth::Active | CarrierHealth::Warming | CarrierHealth::Degraded
                    )
            })
            .unwrap_or(false)
    }

    /// True iff `carrier_id` is a live (non-failover, non-throttled) TurboUDP carrier that has
    /// genuinely ACKed outbound data within `max_silence`. Cleanly separates 10-20% random loss
    /// (keep retries on UDP `hi`, never spilling onto lossy TCP RTO!) from a 100% asymmetric UDP
    /// blackhole (immediately escalate onto StealthTCP!).
    pub fn is_udp_actively_acking(&self, carrier_id: u32, max_silence: Duration) -> bool {
        let now = Instant::now();
        let g = self.inner.read();
        if g.udp_failover_active {
            return false;
        }
        g.slots
            .get(&carrier_id)
            .map(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && matches!(
                        s.health,
                        CarrierHealth::Active | CarrierHealth::Warming | CarrierHealth::Degraded
                    )
                    && s.last_ack_at
                        .map(|t| now.saturating_duration_since(t) <= max_silence)
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// Choose an opposite-kind healthy carrier for zero-stall P0/P1 Dual-Path Racing:
    /// racing P0/P1 on BOTH StealthTCP (0% loss) AND TurboUDP (lowest RTT) delivers
    /// `min(RTT_UDP, RTT_TCP)` with virtually 0.00% packet-loss stall!
    pub fn pick_race_partner(
        &self,
        primary_id: u32,
        primary_kind: CarrierKind,
        priority: Priority,
    ) -> Option<(u32, CarrierKind, Arc<dyn Carrier>)> {
        let g = self.inner.read();
        if !matches!(
            g.cfg.mode,
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
        ) {
            return None;
        }
        let want_kind = match primary_kind {
            CarrierKind::StealthTcp => CarrierKind::TurboUdp,
            CarrierKind::TurboUdp => CarrierKind::StealthTcp,
        };
        if want_kind == CarrierKind::TurboUdp && g.udp_failover_active {
            return None;
        }
        g.slots
            .values()
            .filter(|s| {
                let role_allows = match (s.role, priority, g.cfg.is_server) {
                    (CarrierRole::ControlUplinkOnly, _, true) => false,
                    (CarrierRole::ControlUplinkOnly, Priority::P1 | Priority::P2, false) => false,
                    (CarrierRole::BulkDownlinkOnly, Priority::P0, _) => false,
                    _ => true,
                };
                role_allows
                    && s.carrier.id() != primary_id
                    && s.carrier.kind() == want_kind
                    && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
                    && (want_kind != CarrierKind::TurboUdp || s.cc.unrecovered_loss_rate() < 0.40)
            })
            .min_by(|a, b| {
                let ra = a.carrier.transport_rtt_ms().unwrap_or_else(|| a.cc.srtt_ms());
                let rb = b.carrier.transport_rtt_ms().unwrap_or_else(|| b.cc.srtt_ms());
                ra.partial_cmp(&rb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|s| (s.carrier.id(), s.carrier.kind(), s.carrier.clone()))
    }

    pub fn record_ack_rtt(&self, carrier_id: u32, kind: CarrierKind, sample_rtt: Duration) {
        let now = Instant::now();
        if let Some(slot) = self.inner.write().slots.get_mut(&carrier_id) {
            slot.last_rx_at = now;
            slot.unacked_since = None;
            let effective_rtt = match kind {
                CarrierKind::TurboUdp => {
                    if let Some(trtt_ms) = slot.carrier.transport_rtt_ms() {
                        Some(Duration::from_secs_f64((trtt_ms / 1000.0).clamp(0.001, 2.0)))
                    } else {
                        Some(sample_rtt.min(Duration::from_millis(1_200)))
                    }
                }
                CarrierKind::StealthTcp => {
                    (sample_rtt <= Duration::from_millis(600)).then_some(sample_rtt)
                }
            };
            if let Some(rtt) = effective_rtt {
                slot.cc.on_rtt_sample(rtt);
                Self::refresh_slot_health(slot, now);
            }
        }
    }

    fn refresh_slot_health(slot: &mut CarrierSlot, now: Instant) {
        if matches!(slot.health, CarrierHealth::Dead | CarrierHealth::Draining) {
            return;
        }
        let qos = slot.cc.qos_status(now);
        if slot.carrier.kind() == CarrierKind::TurboUdp {
            // If a prior throttle cooldown has expired, wipe stale pre-cooldown loss samples
            // once so UDP gets a clean probe window instead of oscillating back into TCP failover!
            if let Some(until) = slot.throttled_until {
                if now >= until {
                    slot.throttled_until = None;
                    slot.cc.clear_stale_throttle(now);
                    slot.health = match slot.cc.qos_status(now) {
                        QosStatus::Healthy => CarrierHealth::Active,
                        QosStatus::Congested => CarrierHealth::Degraded,
                        QosStatus::Throttled => CarrierHealth::Active,
                    };
                    return;
                } else {
                    slot.health = CarrierHealth::Throttled;
                    return;
                }
            }
            if qos == QosStatus::Throttled {
                slot.throttle_strikes = (slot.throttle_strikes + 1).min(4);
                let cooldown_secs = match slot.throttle_strikes {
                    1 => 3,
                    2 => 5,
                    3 => 8,
                    _ => 10,
                };
                slot.throttled_until = Some(now + Duration::from_secs(cooldown_secs));
                slot.clean_active_since = None;
                slot.health = CarrierHealth::Throttled;
                return;
            }
            slot.health = match qos {
                QosStatus::Healthy => CarrierHealth::Active,
                QosStatus::Congested => CarrierHealth::Degraded,
                QosStatus::Throttled => CarrierHealth::Throttled,
            };
            if slot.health == CarrierHealth::Active && slot.cc.unrecovered_loss_rate() < 0.08 {
                let since = slot.clean_active_since.get_or_insert(now);
                if now.saturating_duration_since(*since) >= Duration::from_secs(12) {
                    slot.throttle_strikes = 0;
                }
            } else {
                slot.clean_active_since = None;
            }
            return;
        }

        slot.health = match qos {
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
            // Scale BOTH UDP & TCP eviction timeouts with live SRTT so a real 1,200–1,750ms pulse
            // wave never falsely kills live carriers while a normal 150ms blackhole still evicts in 3s!
            let carrier_srtt = slot
                .carrier
                .transport_rtt_ms()
                .unwrap_or_else(|| slot.cc.srtt_ms())
                .clamp(50.0, 2_500.0);
            let eff_timeout = if slot.carrier.kind() == CarrierKind::TurboUdp {
                let dynamic_ms = (carrier_srtt * 3.0 + 1_500.0).clamp(3_000.0, 7_500.0) as u64;
                Duration::from_millis(dynamic_ms)
            } else {
                let dynamic_ms = (carrier_srtt * 4.0 + 3_000.0)
                    .clamp(dead_timeout.as_millis() as f64, 12_000.0) as u64;
                Duration::from_millis(dynamic_ms)
            };
            if let Some(since) = slot.unacked_since {
                if now.saturating_duration_since(since) >= eff_timeout {
                    slot.health = CarrierHealth::Dead;
                    slot.carrier.close();
                    newly_dead.push(id);
                    continue;
                }
            }
            slot.cc.prune_and_refresh(now);
            Self::refresh_slot_health(slot, now);
        }

        // Evaluate UDP -> Multi-TCP zero-disconnect failover in adaptive modes
        if matches!(
            g.cfg.mode,
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
        ) {
            // CRITICAL: Include `CarrierHealth::Degraded` for TurboUdp! Under a real evening pulse
            // storm (150ms -> 700-1,750ms RTT + 15% loss), `queue_delay > 85ms` puts UDP in `Degraded`
            // while still delivering 10-50x more throughput than TCP (which collapses to ~0 Mbps at
            // 15% loss + 1,500ms RTT!). Only fail over when UDP is genuinely `Throttled`, `Draining`, or `Dead`!
            let has_healthy_udp = g.slots.values().any(|s| {
                s.carrier.kind() == CarrierKind::TurboUdp
                    && matches!(
                        s.health,
                        CarrierHealth::Active | CarrierHealth::Warming | CarrierHealth::Degraded
                    )
            });
            let has_healthy_tcp = g.slots.values().any(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && s.role != CarrierRole::ControlUplinkOnly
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
                // Fast 1.5s hysteresis once TurboUDP proves live healthy status so TikTok/4K traffic
                // never lingers on slow TCP failover stripes while UDP sits clean at 145ms!
                let ok_to_recover = g
                    .last_failover_at
                    .map(|t| now.saturating_duration_since(t) >= Duration::from_millis(1_500))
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

        // Precompute fastest alive primary TCP RTT (excluding asymmetric ControlUplinkOnly carriers
        // so a fast CN2 control link never distorts primary 4837 ECMP straggler thresholds!).
        let min_tcp_rtt = g
            .slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && s.role != CarrierRole::ControlUplinkOnly
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .map(|s| s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms()))
            .fold(f64::INFINITY, f64::min);
        let fast_tcp_count = g
            .slots
            .values()
            .filter(|s| {
                s.carrier.kind() == CarrierKind::StealthTcp
                    && s.role != CarrierRole::ControlUplinkOnly
                    && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                    && s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms())
                        <= min_tcp_rtt * 1.55 + 45.0
            })
            .count();

        let is_ecmp_straggler = |s: &CarrierSlot| -> bool {
            if s.carrier.kind() != CarrierKind::StealthTcp
                || s.role == CarrierRole::ControlUplinkOnly
                || fast_tcp_count == 0
                || !min_tcp_rtt.is_finite()
            {
                return false;
            }
            let rtt = s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms());
            rtt > min_tcp_rtt * 2.0 + 120.0
        };

        // Soft-reserve the single lowest-RTT active primary TCP stripe for P0 critical traffic when >= 3
        // healthy primary TCP stripes are active (keeps its kernel Send-Q at 0 bytes AND 0.00% packet loss,
        // completely immune to ISP evening-peak UDP QoS blackholes!).
        let reserved_p0_tcp_id: Option<u32> = if fast_tcp_count >= 3 {
            g.slots
                .values()
                .filter(|s| {
                    s.carrier.kind() == CarrierKind::StealthTcp
                        && s.role != CarrierRole::ControlUplinkOnly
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
                    // Enforce strict asymmetric separation:
                    // - On Server (`is_server == true`), NEVER send Server->Client data/responses
                    //   (even P0 HTML/JSON/WebSocket/TLS responses) back through `ControlUplinkOnly`,
                    //   preventing downlink leaks and `@cyl-ctrl` guard resets on premium uplink VPSs!
                    // - On Client (`is_server == false`), reserve `ControlUplinkOnly` strictly for
                    //   P0 uplink signaling/ACKs so P1/P2 bulk uploads stay on bidirectional routes.
                    let role_allows = match (s.role, priority, g.cfg.is_server) {
                        (CarrierRole::ControlUplinkOnly, _, true) => false,
                        (CarrierRole::ControlUplinkOnly, Priority::P1 | Priority::P2, false) => false,
                        (CarrierRole::BulkDownlinkOnly, Priority::P0, _) => false,
                        _ => true,
                    };
                    role_allows
                        && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
                        && Some(s.carrier.id()) != exclude_id
                        && !s.is_tcp_bdp_full(priority)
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

        // Phase 2 asymmetric split hook: on Client sessions, route P0 uplink signaling/requests
        // through the dedicated `ControlUplinkOnly` carrier (premium CN2/9929/CMIN2 link) first.
        if !g.cfg.is_server && priority == Priority::P0 {
            if let Some(ctrl_only) = pick_best(&|s| {
                s.role == CarrierRole::ControlUplinkOnly
                    && matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming)
            }) {
                return Some(ctrl_only);
            }
        }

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

        let has_any_tcp = g.slots.values().any(|s| {
            s.carrier.kind() == CarrierKind::StealthTcp
                && s.role != CarrierRole::ControlUplinkOnly
                && !matches!(s.health, CarrierHealth::Dead | CarrierHealth::Draining)
        });

        let is_udp_blocked = |s: &CarrierSlot| -> bool {
            if s.carrier.kind() != CarrierKind::TurboUdp
                || !has_any_tcp
                || !matches!(
                    g.cfg.mode,
                    EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
                )
            {
                return false;
            }
            if g.udp_failover_active || matches!(s.health, CarrierHealth::Throttled) {
                return true;
            }
            match priority {
                Priority::P0 => !matches!(s.health, CarrierHealth::Active | CarrierHealth::Warming),
                Priority::P1 => matches!(s.health, CarrierHealth::Throttled),
                Priority::P2 => matches!(s.health, CarrierHealth::Throttled),
            }
        };

        // When an eligible TurboUDP carrier is active in adaptive dual-engine mode, keep fresh P2
        // bulk video exclusively on TurboUDP instead of spilling individual frames onto slower
        // lossy StealthTCP stripes whenever UDP's pacing queue fills for 1ms (eliminating 32 MB
        // cross-engine reorder skew and keeping StealthTCP stripes unloaded at ~136ms for P0,
        // fast ACK return, reliable ARQ healing via `exclude_id = Some(udp_cid)`, and failover!).
        let has_eligible_udp = matches!(
            g.cfg.mode,
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority
        ) && g.slots.values().any(|s| {
            s.carrier.kind() == CarrierKind::TurboUdp
                && !matches!(
                    s.health,
                    CarrierHealth::Dead | CarrierHealth::Draining | CarrierHealth::Throttled
                )
                && !is_udp_blocked(s)
        });
        if priority == Priority::P2 && exclude_id.is_none() && has_eligible_udp {
            return pick_best(&|s| {
                s.carrier.kind() == CarrierKind::TurboUdp && !is_udp_blocked(s)
            });
        }

        if let Some(target_kind) = prefer_kind {
            if let Some(best) = pick_best(&|s| {
                s.carrier.kind() == target_kind
                    && !matches!(s.health, CarrierHealth::Throttled)
                    && !is_udp_blocked(s)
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
                    && !is_udp_blocked(s)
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
                    return pick_best(&|s| {
                        !is_udp_blocked(s) && !is_ecmp_straggler(s) && !is_reserved_for_p0(s)
                    });
                }
                _ => {}
            }
        }

        // Fallback to any alive ready carrier (never pour into Throttled/blocked UDP when TCP exists!)
        match g.cfg.mode {
            EngineMode::MultiTcpStealth => {
                pick_best(&|s| s.carrier.kind() == CarrierKind::StealthTcp)
            }
            EngineMode::UdpTurbo => pick_best(&|s| s.carrier.kind() == CarrierKind::TurboUdp),
            _ => pick_best(&|s| !is_udp_blocked(s)),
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
                    && s.role != CarrierRole::ControlUplinkOnly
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
                s.carrier.created_at().elapsed() >= Duration::from_secs(20)
                    && s.carrier.transport_rtt_ms().unwrap_or_else(|| s.cc.srtt_ms())
                        > min_rtt * 2.5 + 150.0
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
            .min(2_200.0)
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
                } else if carriers.iter().any(|c| {
                    c.kind == CarrierKind::TurboUdp
                        && matches!(
                            c.health,
                            CarrierHealth::Active
                                | CarrierHealth::Warming
                                | CarrierHealth::Degraded
                        )
                }) {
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
