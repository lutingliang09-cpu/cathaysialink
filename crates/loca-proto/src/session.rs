use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

use crate::carrier::{Carrier, CarrierKind, CarrierMetrics, CarrierRole};
use crate::config::{EngineMode, ProtocolTuning};
use crate::error::{ProtoError, Result};
use crate::fec::{SlidingWindowFecDecoder, SlidingWindowFecEncoder};
use crate::frame::{
    AckPayload, Frame, FrameFlags, FrameType, OpenStreamPayload, PingPayload, PongPayload,
    SessionCtrlPayload, TargetAddr, TargetKind, WindowUpdatePayload, MAX_DATAGRAM_FRAME_PAYLOAD,
    MAX_PAYLOAD_LEN,
};
use crate::priority::{classify_traffic, Priority, PriorityQueue};
use crate::reorder::StreamReorderBuffer;
use crate::scheduler::{CarrierPool, SchedulerConfig};

const PER_STREAM_REORDER_MAX_BYTES: usize = 32 * 1024 * 1024; // 32 MB cap per stream (absorbs 1.2s ECMP jitter cleanly)
/// Per-stream non-blocking receive buffer hard safety cap (24 MB).
const PER_STREAM_RX_MAX_BYTES: usize = 24 * 1024 * 1024;
/// Initial per-stream receive window (8 MiB absorbs 1.4s of 45 Mbps reorder jitter without stalling).
const STREAM_INITIAL_WINDOW: u64 = 8 * 1024 * 1024;
/// Replenish monotonic RFC-9000-style MAX_STREAM_DATA after consuming 512 KiB.
const STREAM_WINDOW_UPDATE_STEP: u64 = 512 * 1024;
/// Maximum initial application payload piggybacked directly inside 0-RTT `OpenStream`.
pub const MAX_OPEN_STREAM_INITIAL_DATA: usize = MAX_PAYLOAD_LEN - 128;
const TX_QUEUE_MAX_FRAMES: usize = 768; // Compact P2 user-space queue (~920 KB) prevents multi-second tail bloat!
const MAX_TCP_INFLIGHT_TRACKED: usize = 65_536; // Tracks ~78 MB unacked TCP frames before eviction!

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Client,
    Server,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTelemetry {
    pub session_id: u64,
    pub active_engine: String,
    pub udp_failover_active: bool,
    pub failover_count: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_total: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub p0_latency_ms: f64,
    pub avg_rtt_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_pct: f64,
    pub fec_recovered_frames: u64,
    pub fec_emitted_frames: u64,
    pub hedged_frames: u64,
    pub active_streams: usize,
    pub p0_frames_sent: u64,
    pub p1_frames_sent: u64,
    pub p2_frames_sent: u64,
    pub carriers: Vec<CarrierMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamDiagSnapshot {
    pub stream_id: u32,
    pub host_hint: Option<String>,
    pub target_port: u16,
    pub next_expected_seq: u32,
    pub reorder_buffered_bytes: usize,
    pub head_stall_ms: Option<u64>,
    pub rx_queued_bytes: usize,
    pub tx_bytes_transferred: u64,
    pub tx_closed: bool,
    pub rx_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDiagnostics {
    pub telemetry: SessionTelemetry,
    pub tx_queue_p0: usize,
    pub tx_queue_p1: usize,
    pub tx_queue_p2: usize,
    pub inflight_total: usize,
    pub inflight_udp: usize,
    pub inflight_tcp: usize,
    pub early_frames_streams: usize,
    pub ack_cumulative_seq: u64,
    pub ack_largest_seq: u64,
    pub ack_gap_count: usize,
    pub tx_queue_drops: u64,
    pub rescue_frames_total: u64,
    pub rescue_frames_dropped: u64,
    pub tcp_inflight_evictions: u64,
    pub reorder_limit_rejects: u64,
    pub rx_cap_resets: u64,
    pub arq_retransmits: u64,
    pub fast_retransmits: u64,
    pub carrier_kills: u64,
    pub carrier_dead_evictions: u64,
    pub rescue_queue_len: usize,
    pub stalled_streams: Vec<StreamDiagSnapshot>,
}

#[derive(Debug, Clone)]
pub struct LocaDatagram {
    pub stream_id: u32,
    pub target: TargetAddr,
    pub payload: Bytes,
}

struct InflightEntry {
    frame: Frame,
    carrier_id: u32,
    carrier_kind: CarrierKind,
    /// Per-session monotonic ordinal assigned ONLY on `TurboUdp` transmissions (immune to TCP
    /// frame interleaving and immune to sudden 150ms -> 1500ms RTT pulse-wave swelling!).
    udp_ordinal: u64,
    sent_at: Instant,
    last_retx_at: Instant,
    hedged: bool,
    retries: u8,
}

struct InflightState {
    map: HashMap<u64, InflightEntry>,
    tcp_order: VecDeque<u64>,
    udp_count: usize,
    /// RACK-TLP (RFC 8985) adaptive wire-reordering tracker: automatically learns real ISP /
    /// normal-jitter reordering span (both packet count and time spread) so jittery paths NEVER
    /// trigger spurious fast-retransmit storms while clean paths heal drops quickly!
    max_acked_udp_ord: u64,
    max_acked_udp_sent_at: Option<Instant>,
    observed_reorder_pkts: u64,
    observed_reorder_ms: u64,
    reorder_decay_at: Instant,
}

impl InflightState {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(2048),
            tcp_order: VecDeque::with_capacity(MAX_TCP_INFLIGHT_TRACKED + 64),
            udp_count: 0,
            max_acked_udp_ord: 0,
            max_acked_udp_sent_at: None,
            observed_reorder_pkts: 0,
            observed_reorder_ms: 0,
            reorder_decay_at: Instant::now(),
        }
    }

    fn insert(&mut self, seq: u64, entry: InflightEntry) -> Option<(u32, u64)> {
        let mut evicted = None;
        if entry.carrier_kind == CarrierKind::TurboUdp {
            self.udp_count += 1;
        } else {
            self.tcp_order.push_back(seq);
            while self.tcp_order.len() > MAX_TCP_INFLIGHT_TRACKED {
                if let Some(old_seq) = self.tcp_order.pop_front() {
                    if let Some(old) = self.map.remove(&old_seq) {
                        if old.carrier_kind == CarrierKind::TurboUdp {
                            self.udp_count = self.udp_count.saturating_sub(1);
                        }
                        evicted = Some((old.carrier_id, old.frame.encoded_len() as u64));
                        break;
                    }
                }
            }
        }
        if let Some(prev) = self.map.insert(seq, entry) {
            if prev.carrier_kind == CarrierKind::TurboUdp {
                self.udp_count = self.udp_count.saturating_sub(1);
            }
        }
        evicted
    }

    fn remove(&mut self, seq: u64) -> Option<InflightEntry> {
        let e = self.map.remove(&seq)?;
        if e.carrier_kind == CarrierKind::TurboUdp {
            self.udp_count = self.udp_count.saturating_sub(1);
        }
        Some(e)
    }

    fn reassign_carrier(&mut self, seq: u64, new_cid: u32, new_kind: CarrierKind) {
        if let Some(e) = self.map.get_mut(&seq) {
            if e.carrier_kind != new_kind {
                if e.carrier_kind == CarrierKind::TurboUdp {
                    self.udp_count = self.udp_count.saturating_sub(1);
                }
                if new_kind == CarrierKind::TurboUdp {
                    self.udp_count += 1;
                } else {
                    self.tcp_order.push_back(seq);
                }
            }
            e.carrier_id = new_cid;
            e.carrier_kind = new_kind;
        }
    }
}

struct StreamState {
    /// Async mutex guarantees `reorder.push()` + `rx_tx.send()` execute atomically in exact
    /// `stream_seq` order even when 4+ parallel TCP/UDP carrier RX tasks deliver chunks simultaneously!
    reorder: tokio::sync::Mutex<StreamReorderBuffer>,
    /// Non-blocking unbounded channel bounded by `rx_queued_bytes <= PER_STREAM_RX_MAX_BYTES` so
    /// a paused/slow video socket NEVER deadlocks a shared carrier's RX loop!
    rx_tx: Mutex<Option<mpsc::UnboundedSender<Bytes>>>,
    rx_queued_bytes: AtomicUsize,
    tx_closed: AtomicBool,
    rx_closed: AtomicBool,
    tx_stream_seq: AtomicU32,
    tx_bytes_transferred: AtomicU64,
    /// Monotonic RFC-9000-style MAX_STREAM_DATA limit advertised by remote peer.
    tx_max_stream_data: AtomicU64,
    /// Total application bytes consumed locally on this stream (drives WindowUpdate).
    rx_consumed_total: AtomicU64,
    /// Highest MAX_STREAM_DATA offset advertised to remote peer so far.
    rx_advertised_max: AtomicU64,
    tx_window_waker: Mutex<Option<Waker>>,
    tx_window_notify: Notify,
    target_port: u16,
    host_hint: Option<String>,
}

impl StreamState {
    fn close_rx(&self) {
        self.rx_closed.store(true, Ordering::SeqCst);
        let _ = self.rx_tx.lock().take();
        self.wake_tx_window();
    }

    fn wake_tx_window(&self) {
        self.tx_window_notify.notify_waiters();
        if let Some(w) = self.tx_window_waker.lock().take() {
            w.wake();
        }
    }

    fn rx_sender(&self) -> Option<mpsc::UnboundedSender<Bytes>> {
        self.rx_tx.lock().clone()
    }
}

/// Incoming accepted TCP stream delivered to the server (or peer).
pub struct IncomingStream {
    pub target: TargetAddr,
    pub stream: LocaStream,
}

/// Receiver-side smoothed FEC-recovery wire-loss estimator (parts per million).
/// Reports `fec_recovered / (udp_direct + fec_recovered)` back to the sender via
/// `AckPayload.rx_loss_ppm` so FEC redundancy and Loss-Compensated BBR-Brutal stay
/// locked onto true wire loss even when GF(2^8) FEC heals 95% of drops with zero ARQ!
struct RxLossMeter {
    window_start: Instant,
    udp_direct_frames: u64,
    fec_recovered_frames: u64,
    smoothed_ppm: u32,
}

impl RxLossMeter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            udp_direct_frames: 0,
            fec_recovered_frames: 0,
            smoothed_ppm: 0,
        }
    }

    fn record_udp_direct(&mut self) {
        self.udp_direct_frames += 1;
    }

    fn record_fec_recovered(&mut self, count: u64) {
        self.fec_recovered_frames += count;
    }

    fn sample(&mut self) -> u32 {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.window_start);
        let total = self.udp_direct_frames + self.fec_recovered_frames;
        if (elapsed >= Duration::from_millis(400) && total > 0)
            || (elapsed >= Duration::from_millis(120) && total >= 96)
        {
            let cur_ppm = ((self.fec_recovered_frames * 1_000_000) / total).min(450_000) as u32;
            self.smoothed_ppm = if cur_ppm == 0 && self.smoothed_ppm < 4_000 {
                0
            } else {
                ((self.smoothed_ppm as u64 * 3 + cur_ppm as u64 * 5) / 8) as u32
            };
            self.udp_direct_frames = 0;
            self.fec_recovered_frames = 0;
            self.window_start = now;
        } else if elapsed >= Duration::from_millis(1_500) && total == 0 {
            self.smoothed_ppm = 0;
            self.window_start = now;
        }
        self.smoothed_ppm
    }
}

/// Exact compressed-interval SACK tracker (QUIC RFC 9000 style).
/// Stores contiguous received spans `[start..=end]` in a `BTreeMap<start, end>`, so even
/// 100,000 received frames after 1 missing packet consume only 16 bytes — and NEVER falsely
/// advances `cumulative_seq` past a missing frame!
struct AckTracker {
    cumulative_seq: u64,
    largest_seq: u64,
    /// Disjoint merged intervals `(start -> end)` strictly `> cumulative_seq + 1`.
    intervals: BTreeMap<u64, u64>,
    /// Rotating cursor across omitted middle ranges when `intervals.len() > MAX_ENCODED_RANGES`
    /// so middle-band TCP/UDP frames NEVER stay permanently un-ACKed and deadlock TCP BDP!
    middle_cursor: usize,
    pending_count: u32,
}

impl AckTracker {
    fn new() -> Self {
        Self {
            cumulative_seq: 0,
            largest_seq: 0,
            intervals: BTreeMap::new(),
            middle_cursor: 0,
            pending_count: 0,
        }
    }

    /// Advance `cumulative_seq` to `floor` when the remote sender explicitly certifies that NO
    /// live reliable frames with `frame_seq <= floor` remain in its queues or inflight map
    /// (e.g. purged closed-stream frames). Instantly collapses zombie SACK gaps back to 0!
    fn advance_floor(&mut self, floor: u64) {
        if floor <= self.cumulative_seq {
            return;
        }
        self.cumulative_seq = floor;
        if floor > self.largest_seq {
            self.largest_seq = floor;
        }
        // Drop or trim any intervals overlapping `..=floor`
        let overlapping: Vec<(u64, u64)> = self
            .intervals
            .range(..=floor)
            .map(|(&s, &e)| (s, e))
            .collect();
        for (s, e) in overlapping {
            self.intervals.remove(&s);
            if e > floor {
                self.intervals.insert(floor + 1, e);
            }
        }
        // Absorb any contiguous interval immediately starting at `cumulative_seq + 1`
        while let Some((&next_s, &next_e)) = self.intervals.iter().next() {
            if next_s <= self.cumulative_seq + 1 {
                self.intervals.remove(&next_s);
                if next_e > self.cumulative_seq {
                    self.cumulative_seq = next_e;
                }
            } else {
                break;
            }
        }
        self.pending_count += 1;
    }

    fn record(&mut self, seq: u64) {
        if seq == 0 {
            return;
        }
        if seq > self.largest_seq {
            self.largest_seq = seq;
        }
        if seq <= self.cumulative_seq {
            self.pending_count += 1;
            return;
        }

        if seq == self.cumulative_seq + 1 {
            self.cumulative_seq = seq;
            // Absorb any immediately adjacent interval `[cumulative+1 ..= end]`
            while let Some((&next_s, &next_e)) = self.intervals.iter().next() {
                if next_s <= self.cumulative_seq + 1 {
                    self.intervals.remove(&next_s);
                    if next_e > self.cumulative_seq {
                        self.cumulative_seq = next_e;
                    }
                } else {
                    break;
                }
            }
            self.pending_count += 1;
            return;
        }

        // Insert `seq` into disjoint merged interval map in O(log R)
        let mut new_start = seq;
        let mut new_end = seq;

        // Check predecessor interval (`start <= seq`)
        if let Some((&prev_s, &prev_e)) = self.intervals.range(..=seq).next_back() {
            if prev_e >= seq {
                // Already recorded
                self.pending_count += 1;
                return;
            }
            if prev_e + 1 == seq {
                new_start = prev_s;
                self.intervals.remove(&prev_s);
            }
        }

        // Merge with successor interval (`start == seq + 1`)
        if let Some(&next_e) = self.intervals.get(&(seq + 1)) {
            self.intervals.remove(&(seq + 1));
            new_end = next_e;
        }

        self.intervals.insert(new_start, new_end);

        // Hard OOM bound on disjoint gaps: 4,096 intervals (~64 KB RAM) ensures high-speed 10-20%
        // loss bursts NEVER evict received spans right after `cumulative_seq` and permanently freeze
        // cumulative ACK progression!
        while self.intervals.len() > 4096 {
            if let Some((&first_s, _)) = self.intervals.iter().next() {
                self.intervals.remove(&first_s);
            } else {
                break;
            }
        }
        self.pending_count += 1;
    }

    fn take_if_ready(
        &mut self,
        force: bool,
        carrier_id: u32,
        rx_goodput_bps: u64,
        rx_loss_ppm: u32,
    ) -> Option<AckPayload> {
        if self.largest_seq == 0 || (!force && self.pending_count < 16) {
            return None;
        }
        if force && self.pending_count == 0 && self.intervals.is_empty() {
            return None;
        }
        self.pending_count = 0;

        let mut ranges: Vec<(u64, u64)> = self
            .intervals
            .iter()
            .map(|(&s, &e)| (s, e))
            .collect();
        // Compact sparse SACK (8 oldest + 21 rotating middle + 101 newest <= 130 ranges):
        // Keeps dual-path mirrored ACKs tiny & fast (zero 1 KB ACK uplink bloat under loss!)
        // while `sender_ack_floor` Ping sync collapses dead closed-stream gaps in 100ms!
        if ranges.len() > AckPayload::MAX_ENCODED_RANGES {
            let keep_oldest = 8usize;
            let keep_middle = 21usize;
            let keep_newest = AckPayload::MAX_ENCODED_RANGES - keep_oldest - keep_middle;
            let mid_start_bound = keep_oldest;
            let mid_end_bound = ranges.len() - keep_newest;
            let mid_len = mid_end_bound.saturating_sub(mid_start_bound);
            let mut selected = Vec::with_capacity(AckPayload::MAX_ENCODED_RANGES);
            selected.extend_from_slice(&ranges[..keep_oldest]);
            if mid_len > 0 {
                let offset = self.middle_cursor % mid_len;
                let take = keep_middle.min(mid_len);
                let first_end = (offset + take).min(mid_len);
                selected.extend_from_slice(
                    &ranges[mid_start_bound + offset..mid_start_bound + first_end],
                );
                if first_end - offset < take {
                    let rem = take - (first_end - offset);
                    selected.extend_from_slice(&ranges[mid_start_bound..mid_start_bound + rem]);
                }
                self.middle_cursor = (offset + take) % mid_len;
            }
            selected.extend_from_slice(&ranges[mid_end_bound..]);
            selected.sort_unstable_by_key(|&(s, _)| s);
            ranges = selected;
        }

        Some(AckPayload {
            cumulative_acked_seq: self.cumulative_seq,
            largest_acked_seq: self.largest_seq,
            carrier_id,
            rx_loss_ppm,
            rx_goodput_bps,
            ranges,
        })
    }
}

struct RateMeter {
    last_ts: Instant,
    last_tx: u64,
    last_rx: u64,
    tx_bps: u64,
    rx_bps: u64,
}

impl RateMeter {
    fn new() -> Self {
        Self {
            last_ts: Instant::now(),
            last_tx: 0,
            last_rx: 0,
            tx_bps: 0,
            rx_bps: 0,
        }
    }

    fn sample(&mut self, cur_tx: u64, cur_rx: u64) -> (u64, u64) {
        let dt = self.last_ts.elapsed().as_secs_f64();
        if dt >= 0.4 {
            let dtx = cur_tx.saturating_sub(self.last_tx);
            let drx = cur_rx.saturating_sub(self.last_rx);
            self.tx_bps = (dtx as f64 / dt) as u64;
            self.rx_bps = (drx as f64 / dt) as u64;
            self.last_tx = cur_tx;
            self.last_rx = cur_rx;
            self.last_ts = Instant::now();
        }
        (self.tx_bps, self.rx_bps)
    }
}

struct CarrierTx {
    /// Dedicated control lane (`Ack`, `Ping`, `Pong`) — NEVER starved or dropped by ARQ retransmit bursts!
    ctrl: mpsc::Sender<Frame>,
    /// High-priority lane (P0 API/control + P1 WebSocket + ARQ retransmits) — strictly preempts P2
    hi: mpsc::Sender<Frame>,
    /// Low-priority lane (P2 bulk live video) — sized for coalesced 14KB TCP records / paced UDP headroom
    lo: mpsc::Sender<Frame>,
}

struct SessionInner {
    session_id: u64,
    role: SessionRole,
    pool: Arc<CarrierPool>,
    tuning: Mutex<ProtocolTuning>,
    tx_queue: Mutex<PriorityQueue<Frame>>,
    /// Unbounded priority-preserving ascending rescue queues (NEVER drop and NEVER promote P2 to P0!).
    rescue_hi: Mutex<BTreeMap<u64, Frame>>,
    rescue_lo: Mutex<BTreeMap<u64, Frame>>,
    /// Unbounded reliable control queue for CloseStream (FIN/RST) frames (NEVER drops!).
    ctrl_reliable_queue: Mutex<VecDeque<Frame>>,
    tx_notify: Notify,
    tx_space_notify: Notify,
    tx_carrier_ready: Notify,
    tx_space_wakers: Mutex<Vec<Waker>>,
    next_frame_seq: AtomicU64,
    next_udp_ordinal: AtomicU64,
    next_stream_id: AtomicU32,
    streams: DashMap<u32, Arc<StreamState>>,
    /// Recently closed/reset streams so late in-flight frames are ACKed cleanly (zero permanent SACK holes).
    closed_streams: DashMap<u32, Instant>,
    /// Frames arriving over a faster carrier milliseconds before `OpenStream` arrives on another carrier.
    early_frames: DashMap<u32, (Instant, Vec<Frame>)>,
    inflight: Mutex<InflightState>,
    udp_inflight_approx: AtomicUsize,
    max_udp_inflight_frames: AtomicUsize,
    fec_encoder: Mutex<SlidingWindowFecEncoder>,
    fec_decoder: Mutex<SlidingWindowFecDecoder>,
    ack_tracker: Mutex<AckTracker>,
    incoming_streams_tx: mpsc::Sender<IncomingStream>,
    incoming_datagrams_tx: mpsc::Sender<LocaDatagram>,
    closed: AtomicBool,

    /// Per-carrier dual-lane TX queues: parallel N-way striping + zero P2-induced P0 bufferbloat!
    carrier_tx: DashMap<u32, CarrierTx>,
    has_received_ack: AtomicBool,
    // Telemetry counters
    tx_bytes_total: AtomicU64,
    rx_bytes_total: AtomicU64,
    hedged_frames: AtomicU64,
    total_data_frames_sent: AtomicU64,
    p0_frames_sent: AtomicU64,
    p1_frames_sent: AtomicU64,
    p2_frames_sent: AtomicU64,
    p0_rtt_samples: Mutex<VecDeque<f64>>,
    rate_meter: Mutex<RateMeter>,
    rx_loss_meter: Mutex<RxLossMeter>,
    peer_rx_loss_ppm: AtomicU32,
    peer_sack_truncated: AtomicBool,
    peer_ack_cumulative: AtomicU64,
    peer_ack_largest: AtomicU64,
    next_ping_id: AtomicU64,
    // Read-only diagnostic counters (zero behavioral change)
    tx_queue_drops: AtomicU64,
    rescue_frames_total: AtomicU64,
    rescue_frames_dropped: AtomicU64,
    tcp_inflight_evictions: AtomicU64,
    reorder_limit_rejects: AtomicU64,
    rx_cap_resets: AtomicU64,
    arq_retransmits: AtomicU64,
    fast_retransmits: AtomicU64,
    carrier_kills: AtomicU64,
    carrier_dead_evictions: AtomicU64,
}

/// Core LocaProto v1 Microkernel Session.
/// Shared symmetrically by Client and Server.
#[derive(Clone)]
pub struct LocaSession {
    inner: Arc<SessionInner>,
}

impl LocaSession {
    pub fn new(
        session_id: u64,
        role: SessionRole,
        tuning: ProtocolTuning,
    ) -> (
        Self,
        mpsc::Receiver<IncomingStream>,
        mpsc::Receiver<LocaDatagram>,
    ) {
        let sched_cfg = SchedulerConfig {
            mode: tuning.engine_mode,
            congestion: tuning.congestion.clone(),
            dead_timeout_ms: 6_000,
            tail_hedging: tuning.tail_hedging,
            max_hedge_ratio: 0.03,
            is_server: role == SessionRole::Server,
        };
        let pool = Arc::new(CarrierPool::new(sched_cfg));
        let (inc_stream_tx, inc_stream_rx) = mpsc::channel(1024);
        let (inc_dgram_tx, inc_dgram_rx) = mpsc::channel(512);

        let initial_stream_id = match role {
            SessionRole::Client => 1,
            SessionRole::Server => 2,
        };

        let max_udp_inflight_frames =
            ((tuning.congestion.target_bps as f64 * 0.25) / MAX_PAYLOAD_LEN as f64)
                .clamp(768.0, 4096.0) as usize;
        let inner = Arc::new(SessionInner {
            session_id,
            role,
            pool,
            fec_encoder: Mutex::new(SlidingWindowFecEncoder::new(tuning.fec.clone())),
            fec_decoder: Mutex::new(SlidingWindowFecDecoder::new(1024)),
            tuning: Mutex::new(tuning),
            tx_queue: Mutex::new(PriorityQueue::new(TX_QUEUE_MAX_FRAMES)),
            rescue_hi: Mutex::new(BTreeMap::new()),
            rescue_lo: Mutex::new(BTreeMap::new()),
            ctrl_reliable_queue: Mutex::new(VecDeque::with_capacity(32)),
            tx_notify: Notify::new(),
            tx_space_notify: Notify::new(),
            tx_carrier_ready: Notify::new(),
            tx_space_wakers: Mutex::new(Vec::with_capacity(16)),
            next_frame_seq: AtomicU64::new(1),
            next_udp_ordinal: AtomicU64::new(1),
            next_stream_id: AtomicU32::new(initial_stream_id),
            streams: DashMap::new(),
            closed_streams: DashMap::new(),
            early_frames: DashMap::new(),
            inflight: Mutex::new(InflightState::new()),
            udp_inflight_approx: AtomicUsize::new(0),
            max_udp_inflight_frames: AtomicUsize::new(max_udp_inflight_frames),
            ack_tracker: Mutex::new(AckTracker::new()),
            incoming_streams_tx: inc_stream_tx,
            incoming_datagrams_tx: inc_dgram_tx,
            closed: AtomicBool::new(false),
            carrier_tx: DashMap::new(),
            has_received_ack: AtomicBool::new(false),
            tx_bytes_total: AtomicU64::new(0),
            rx_bytes_total: AtomicU64::new(0),
            hedged_frames: AtomicU64::new(0),
            total_data_frames_sent: AtomicU64::new(0),
            p0_frames_sent: AtomicU64::new(0),
            p1_frames_sent: AtomicU64::new(0),
            p2_frames_sent: AtomicU64::new(0),
            p0_rtt_samples: Mutex::new(VecDeque::with_capacity(32)),
            rate_meter: Mutex::new(RateMeter::new()),
            rx_loss_meter: Mutex::new(RxLossMeter::new()),
            peer_rx_loss_ppm: AtomicU32::new(0),
            peer_sack_truncated: AtomicBool::new(false),
            peer_ack_cumulative: AtomicU64::new(0),
            peer_ack_largest: AtomicU64::new(0),
            next_ping_id: AtomicU64::new(1),
            tx_queue_drops: AtomicU64::new(0),
            rescue_frames_total: AtomicU64::new(0),
            rescue_frames_dropped: AtomicU64::new(0),
            tcp_inflight_evictions: AtomicU64::new(0),
            reorder_limit_rejects: AtomicU64::new(0),
            rx_cap_resets: AtomicU64::new(0),
            arq_retransmits: AtomicU64::new(0),
            fast_retransmits: AtomicU64::new(0),
            carrier_kills: AtomicU64::new(0),
            carrier_dead_evictions: AtomicU64::new(0),
        });

        let session = Self { inner };
        session.spawn_background_loops();
        (session, inc_stream_rx, inc_dgram_rx)
    }

    pub fn session_id(&self) -> u64 {
        self.inner.session_id
    }

    pub fn pool(&self) -> &Arc<CarrierPool> {
        &self.inner.pool
    }

    /// Cleanly detach/kill a carrier and immediately rescue all its unacked frames onto healthy carriers.
    /// Idempotent: duplicate calls for an already-dead carrier are safe no-ops.
    pub fn kill_carrier(&self, carrier_id: u32) {
        if self.inner.pool.mark_dead(carrier_id).is_none() {
            return;
        }
        self.inner.carrier_kills.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            session_id = self.inner.session_id,
            carrier_id,
            "kill_carrier invoked"
        );
        self.inner.carrier_tx.remove(&carrier_id);
        self.rescue_carrier_inflight(carrier_id);
    }

    /// Gracefully notify the peer via `MigrateHint` and stop routing new traffic to `carrier_id`.
    pub fn drain_carrier_gracefully(&self, carrier_id: u32) {
        let hint = Frame::new(
            FrameType::MigrateHint,
            Priority::P0,
            self.inner.session_id,
            0,
            0,
            0,
            Bytes::new(),
        );
        self.send_control_frame_fast(carrier_id, hint);
        self.inner.pool.mark_draining(carrier_id);
        tracing::info!(
            session_id = self.inner.session_id,
            carrier_id,
            "drain_carrier_gracefully sent MigrateHint"
        );
    }

    pub fn set_engine_mode(&self, mode: EngineMode) {
        self.inner.tuning.lock().engine_mode = mode;
        self.inner.pool.set_mode(mode);
        // Reliably propagate engine mode to peer so server-side carrier scheduler aligns even under UDP loss.
        if self.inner.role == SessionRole::Client {
            let ctrl = SessionCtrlPayload {
                engine_mode: mode.to_u8(),
                carrier_role: 0,
            };
            let frame_seq = self.alloc_frame_seq();
            let f = Frame::new(
                FrameType::SessionCtrl,
                Priority::P0,
                self.inner.session_id,
                0,
                frame_seq,
                0,
                ctrl.encode(),
            );
            self.inner.ctrl_reliable_queue.lock().push_back(f);
            self.inner.tx_notify.notify_one();
        }
    }

    /// Announce a carrier's asymmetric routing role (`ControlUplinkOnly` / `BulkDownlinkOnly`)
    /// directly onto `carrier_id` so the remote server aligns its scheduler immediately.
    pub fn announce_carrier_role(&self, carrier_id: u32, role: CarrierRole) {
        self.inner.pool.set_carrier_role(carrier_id, role);
        let ctrl = SessionCtrlPayload {
            engine_mode: 0xFF, // sentinel: role-only update, do not overwrite engine_mode
            carrier_role: role.to_u8(),
        };
        let f = Frame::new(
            FrameType::SessionCtrl,
            Priority::P0,
            self.inner.session_id,
            0,
            0,
            0,
            ctrl.encode(),
        );
        self.send_control_frame_fast(carrier_id, f);
    }

    /// Make-Before-Break warm-up helper: probes a newly attached carrier with an immediate Ping,
    /// waits until bidirectional RTT Pong is verified (within `timeout`), and seeds its congestion
    /// prior from the best active sibling so rotation/port-hopping causes zero throughput dip.
    pub async fn warm_and_verify_carrier(
        &self,
        carrier_id: u32,
        kind: CarrierKind,
        timeout: Duration,
    ) -> bool {
        if let Some((min_rtt, delivery_bps)) = self.inner.pool.best_sibling_prior(kind, carrier_id) {
            self.inner
                .pool
                .seed_congestion_prior(carrier_id, min_rtt, delivery_bps);
        }
        let ping_id = self.inner.next_ping_id.fetch_add(1, Ordering::Relaxed);
        let ping = PingPayload {
            ping_id,
            sent_ms: unix_millis(),
            carrier_id,
        };
        let f = Frame::new(
            FrameType::Ping,
            Priority::P0,
            self.inner.session_id,
            0,
            0,
            0,
            ping.encode(),
        );
        if !self.send_control_frame_fast(carrier_id, f) {
            return false;
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_closed() {
                return false;
            }
            if self.inner.pool.is_carrier_rtt_verified(carrier_id) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        self.inner.pool.is_carrier_rtt_verified(carrier_id)
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.carrier_tx.clear();
        for r in self.inner.streams.iter() {
            r.value().close_rx();
        }
        self.inner.tx_notify.notify_waiters();
        self.inner.tx_space_notify.notify_waiters();
        self.inner.tx_carrier_ready.notify_waiters();
        self.wake_tx_writers();
        for (_, _, c) in self.inner.pool.all_alive_carriers() {
            c.close();
        }
    }

    fn wake_tx_writers(&self) {
        self.inner.tx_space_notify.notify_one();
        let wakers: Vec<Waker> = {
            let mut g = self.inner.tx_space_wakers.lock();
            if g.is_empty() {
                return;
            }
            std::mem::take(&mut *g)
        };
        for w in wakers {
            w.wake();
        }
    }

    fn max_udp_inflight(&self) -> usize {
        self.inner.max_udp_inflight_frames.load(Ordering::Relaxed)
    }

    /// Lock-free readiness check (DashMap + atomics ONLY; NEVER acquires `pool` or `tuning` locks)
    /// so it is safe to call from inside `CarrierPool::pick_carrier_where()`.
    /// TCP per-stripe BDP cap is enforced directly inside `CarrierPool::pick_carrier_where()`.
    fn is_carrier_ready_for(&self, cid: u32, kind: CarrierKind, prio: Priority) -> bool {
        let Some(entry) = self.inner.carrier_tx.get(&cid) else {
            return false;
        };
        if prio == Priority::P2 {
            if entry.lo.capacity() == 0 {
                return false;
            }
            if kind == CarrierKind::TurboUdp
                && self.inner.udp_inflight_approx.load(Ordering::Relaxed) >= self.max_udp_inflight()
            {
                return false;
            }
            true
        } else {
            entry.hi.capacity() > 0
        }
    }

    fn has_ready_hi_carrier(&self) -> bool {
        self.inner
            .pool
            .pick_carrier_where(Priority::P0, MAX_PAYLOAD_LEN as u64, None, |cid, k| {
                self.is_carrier_ready_for(cid, k, Priority::P0)
            })
            .is_some()
    }

    fn has_ready_p2_carrier(&self) -> bool {
        self.inner
            .pool
            .pick_carrier_where(Priority::P2, MAX_PAYLOAD_LEN as u64, None, |cid, k| {
                self.is_carrier_ready_for(cid, k, Priority::P2)
            })
            .is_some()
    }

    /// Attach a physical transport carrier (TurboUDP, StealthTCP, or benchmark carrier)
    /// into this session's pool with dedicated biased dual-lane TX (with 14KB TCP record coalescing)
    /// and RX loops (parallel N-way striping + zero P2 video bufferbloat on P0 TikTok scraping APIs!).
    pub fn attach_carrier(&self, carrier: Arc<dyn Carrier>) {
        let carrier_id = carrier.id();
        let carrier_kind = carrier.kind();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(64);
        let (hi_tx, mut hi_rx) = mpsc::channel::<Frame>(256);
        // UDP gets 128-frame pacing headroom; TCP gets 32-frame coalescing buffer (~38KB = 12-frame 14KB TLS batches!)
        let lo_cap = if carrier_kind == CarrierKind::TurboUdp { 128 } else { 32 };
        let (lo_tx, mut lo_rx) = mpsc::channel::<Frame>(lo_cap);
        self.inner.carrier_tx.insert(
            carrier_id,
            CarrierTx {
                ctrl: ctrl_tx,
                hi: hi_tx,
                lo: lo_tx,
            },
        );
        self.inner.pool.add_carrier(carrier.clone());
        self.inner.tx_carrier_ready.notify_one();

        // Dedicated per-carrier biased priority TX writer task (ctrl > hi > lo)
        // On TurboUDP, true Earliest-Departure-Time (EDT) pacing on `lo` smooths micro-bursts
        // across all speeds (2–500 Mbps) while `select!` lets `ctrl`/`hi` preempt with 0ms delay!
        let sess_tx = self.clone();
        let c_tx = carrier.clone();
        tokio::spawn(async move {
            let mut batch: Vec<Frame> = Vec::with_capacity(14);
            let mut next_lo_send_at = Instant::now();
            loop {
                if sess_tx.is_closed() {
                    break;
                }
                let next_item = if carrier_kind == CarrierKind::TurboUdp {
                    let now = Instant::now();
                    if now >= next_lo_send_at {
                        tokio::select! {
                            biased;
                            Some(f) = ctrl_rx.recv() => Some((true, f)),
                            Some(f) = hi_rx.recv() => Some((true, f)),
                            Some(f) = lo_rx.recv() => {
                                sess_tx.inner.tx_carrier_ready.notify_one();
                                Some((false, f))
                            }
                            else => None,
                        }
                    } else {
                        let wake = tokio::time::Instant::from_std(next_lo_send_at);
                        tokio::select! {
                            biased;
                            Some(f) = ctrl_rx.recv() => Some((true, f)),
                            Some(f) = hi_rx.recv() => Some((true, f)),
                            _ = tokio::time::sleep_until(wake) => continue,
                            else => None,
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        Some(f) = ctrl_rx.recv() => Some((true, f)),
                        Some(f) = hi_rx.recv() => Some((true, f)),
                        Some(f) = lo_rx.recv() => {
                            sess_tx.inner.tx_carrier_ready.notify_one();
                            Some((false, f))
                        }
                        else => None,
                    }
                };
                let Some((is_urgent, frame)) = next_item else {
                    break;
                };

                if carrier_kind == CarrierKind::StealthTcp {
                    // Non-blocking opportunistic coalescing: packs up to 12 queued frames (~14.4 KB)
                    // into ONE TLS 1.3 record & ONE syscall; sends immediately with 0ms delay if alone!
                    batch.clear();
                    let mut batch_bytes = frame.encoded_len();
                    batch.push(frame);
                    while batch.len() < 12 && batch_bytes < 14_400 {
                        if let Ok(f) = ctrl_rx.try_recv() {
                            batch_bytes += f.encoded_len();
                            batch.push(f);
                        } else if let Ok(f) = hi_rx.try_recv() {
                            batch_bytes += f.encoded_len();
                            batch.push(f);
                        } else if let Ok(f) = lo_rx.try_recv() {
                            sess_tx.inner.tx_carrier_ready.notify_one();
                            batch_bytes += f.encoded_len();
                            batch.push(f);
                        } else {
                            break;
                        }
                    }
                    if let Err(err) = c_tx.send_frames(&batch).await {
                        if matches!(err, ProtoError::PayloadTooLarge(_, _)) {
                            tracing::warn!("Skipped oversized frame batch on carrier {carrier_id}: {err}");
                            continue;
                        }
                        sess_tx.kill_carrier(carrier_id);
                        break;
                    }
                } else {
                    // Advance continuous virtual EDT clock for BOTH bulk (`lo`) datagrams AND `P2`
                    // retransmissions on `hi` (so `P2` retries STILL strictly preempt fresh `P2`
                    // for 0ms gap-healing latency, while `lo` automatically yields bandwidth so
                    // total `P2` wire rate NEVER exceeds `1.18x` pacing_rate and NEVER causes
                    // self-inflicted router tail-drops!). `ctrl` and `P0`/`P1` stay 100% unpaced!
                    if !is_urgent || frame.priority == Priority::P2 {
                        let now = Instant::now();
                        let rate_bps =
                            (sess_tx.inner.pool.udp_pacing_rate_bps().max(2_500_000) as f64) * 1.18;
                        // Time-based burst slack exceeds OS/Tokio timer-wheel granularity
                        // (6ms on Linux 1ms tick; 20ms on Windows 15.6ms default tick) so pacing
                        // smooths bursts without ever truncating credit or capping 100–500 Mbps speed!
                        let burst_slack = if cfg!(windows) {
                            Duration::from_millis(20)
                        } else {
                            Duration::from_millis(6)
                        };
                        let floor = now.checked_sub(burst_slack).unwrap_or(now);
                        let cap = now + Duration::from_millis(40);
                        let cost_secs = (frame.encoded_len() as f64 / rate_bps).min(0.008);
                        next_lo_send_at = (next_lo_send_at.max(floor)
                            + Duration::from_secs_f64(cost_secs))
                        .min(cap);
                    }
                    // Stamp exact wire-departure ordinal & timestamp on FIRST departure (and keep
                    // them immutable across retries so RFC 8985 RACK-TLP can detect spurious
                    // fast-retransmits when the jitter-delayed original arrives < 0.75 * min_rtt
                    // after a retry!). Always update `last_retx_at` to exact departure time!
                    if frame.frame_seq > 0 && frame.frame_type != FrameType::FecRepair {
                        let wire_ord = sess_tx
                            .inner
                            .next_udp_ordinal
                            .fetch_add(1, Ordering::Relaxed);
                        let wire_now = Instant::now();
                        if let Some(e) = sess_tx.inner.inflight.lock().map.get_mut(&frame.frame_seq)
                        {
                            if e.carrier_id == carrier_id && e.carrier_kind == CarrierKind::TurboUdp
                            {
                                if e.udp_ordinal == 0 {
                                    e.udp_ordinal = wire_ord;
                                    e.sent_at = wire_now;
                                }
                                e.last_retx_at = wire_now;
                            }
                        }
                    }
                    if let Err(err) = c_tx.send_frame(frame).await {
                        if matches!(err, ProtoError::PayloadTooLarge(_, _)) {
                            tracing::warn!("Skipped oversized frame on carrier {carrier_id}: {err}");
                            continue;
                        }
                        sess_tx.kill_carrier(carrier_id);
                        break;
                    }
                }
            }
        });

        let session = self.clone();
        tokio::spawn(async move {
            loop {
                if session.is_closed() {
                    break;
                }
                match carrier.recv_frame().await {
                    Ok(frame) => {
                        session.on_incoming_frame(carrier_id, carrier_kind, frame).await;
                    }
                    Err(_) => {
                        session.kill_carrier(carrier_id);
                        break;
                    }
                }
            }
        });
    }

    /// Open a new logical TCP proxy stream to `target`.
    pub async fn open_tcp_stream(&self, target: TargetAddr) -> Result<LocaStream> {
        self.open_tcp_stream_with_initial_data(target, Bytes::new())
            .await
    }

    /// Open a new logical TCP proxy stream with optional 0-RTT piggybacked initial payload
    /// (e.g., TLS ClientHello / HTTP request) carried directly inside the `OpenStream` frame.
    pub async fn open_tcp_stream_with_initial_data(
        &self,
        target: TargetAddr,
        initial_data: Bytes,
    ) -> Result<LocaStream> {
        if self.is_closed() {
            return Err(ProtoError::SessionClosed);
        }
        let stream_id = self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (rx_tx, rx_rx) = mpsc::unbounded_channel();
        let host_hint = match &target {
            TargetAddr::Domain(d, _) => Some(d.clone()),
            _ => None,
        };
        // Compute exact target wire overhead (`kind:1B` + `TargetAddr`) so long domains (up to 255B)
        // never overflow Frame::encode's `MAX_PAYLOAD_LEN + 64` cap.
        let target_overhead = 1 + match &target {
            TargetAddr::Ipv4(_, _) => 7,
            TargetAddr::Ipv6(_, _) => 19,
            TargetAddr::Domain(d, _) => 4 + d.len(),
        };
        let max_inline = MAX_PAYLOAD_LEN
            .saturating_sub(target_overhead + 8)
            .min(MAX_OPEN_STREAM_INITIAL_DATA);
        let (inline_init, overflow_init) = if initial_data.len() <= max_inline {
            (initial_data, Bytes::new())
        } else {
            (
                initial_data.slice(..max_inline),
                initial_data.slice(max_inline..),
            )
        };
        let inline_len = inline_init.len() as u64;
        let state = Arc::new(StreamState {
            reorder: tokio::sync::Mutex::new(StreamReorderBuffer::new(PER_STREAM_REORDER_MAX_BYTES)),
            rx_tx: Mutex::new(Some(rx_tx)),
            rx_queued_bytes: AtomicUsize::new(0),
            tx_closed: AtomicBool::new(false),
            rx_closed: AtomicBool::new(false),
            tx_stream_seq: AtomicU32::new(0),
            tx_bytes_transferred: AtomicU64::new(inline_len),
            tx_max_stream_data: AtomicU64::new(STREAM_INITIAL_WINDOW),
            rx_consumed_total: AtomicU64::new(0),
            rx_advertised_max: AtomicU64::new(STREAM_INITIAL_WINDOW),
            tx_window_waker: Mutex::new(None),
            tx_window_notify: Notify::new(),
            target_port: target.port(),
            host_hint,
        });
        self.inner.streams.insert(stream_id, state.clone());

        let open_payload = OpenStreamPayload {
            kind: TargetKind::Tcp,
            target,
            initial_data: inline_init,
        }
        .encode()?;
        let frame_seq = self.alloc_frame_seq();
        let frame = Frame::new(
            FrameType::OpenStream,
            Priority::P0,
            self.inner.session_id,
            stream_id,
            frame_seq,
            0,
            open_payload,
        );
        self.enqueue_frame(frame).await?;

        if !overflow_init.is_empty() {
            self.send_stream_chunk(stream_id, &state, overflow_init)
                .await?;
        }

        Ok(LocaStream {
            session: self.clone(),
            stream_id,
            state,
            rx_rx,
            read_buf: Bytes::new(),
        })
    }

    /// Send a UDP datagram through the unified micro-frame engine (P1 priority).
    pub async fn send_datagram(&self, stream_id: u32, target: TargetAddr, payload: Bytes) -> Result<()> {
        if self.is_closed() {
            return Err(ProtoError::SessionClosed);
        }
        let open_like = OpenStreamPayload {
            kind: TargetKind::Udp,
            target,
            initial_data: payload,
        }
        .encode()?;
        if open_like.len() > MAX_DATAGRAM_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge(
                open_like.len(),
                MAX_DATAGRAM_FRAME_PAYLOAD,
            ));
        }
        // Unreliable Datagram is never tracked in `inflight` or retransmitted: frame_seq=0 avoids
        // creating permanent session-wide gaps in `AckTracker` when UDP drops a datagram.
        let frame = Frame::new(
            FrameType::Datagram,
            Priority::P1,
            self.inner.session_id,
            stream_id,
            0,
            0,
            open_like,
        );
        self.enqueue_frame(frame).await
    }

    pub fn telemetry(&self) -> SessionTelemetry {
        let snap = self.inner.pool.snapshot();
        let tx_total = self.inner.tx_bytes_total.load(Ordering::Relaxed);
        let rx_total = self.inner.rx_bytes_total.load(Ordering::Relaxed);
        let (tx_bps, rx_bps) = self.inner.rate_meter.lock().sample(tx_total, rx_total);

        let alive: Vec<&CarrierMetrics> = snap
            .carriers
            .iter()
            .filter(|c| c.health != crate::carrier::CarrierHealth::Dead)
            .collect();
        let (avg_rtt, jitter, loss) = if alive.is_empty() {
            (0.0, 0.0, 0.0)
        } else {
            let n = alive.len() as f64;
            let r = alive.iter().map(|c| c.srtt_ms).sum::<f64>() / n;
            let j = alive.iter().map(|c| c.jitter_ms).sum::<f64>() / n;
            let l = alive.iter().map(|c| c.loss_rate).sum::<f64>() / n;
            (r, j, l * 100.0)
        };

        let p0_lat = {
            let s = self.inner.p0_rtt_samples.lock();
            if s.is_empty() {
                avg_rtt
            } else {
                s.iter().sum::<f64>() / s.len() as f64
            }
        };

        let fec_rec = self.inner.fec_decoder.lock().frames_recovered;
        let fec_emit = self.inner.fec_encoder.lock().repair_frames_emitted;

        SessionTelemetry {
            session_id: self.inner.session_id,
            active_engine: snap.active_engine,
            udp_failover_active: snap.udp_failover_active,
            failover_count: snap.failover_count,
            tx_bytes_total: tx_total,
            rx_bytes_total: rx_total,
            tx_bps,
            rx_bps,
            p0_latency_ms: p0_lat,
            avg_rtt_ms: avg_rtt,
            jitter_ms: jitter,
            packet_loss_pct: loss,
            fec_recovered_frames: fec_rec,
            fec_emitted_frames: fec_emit,
            hedged_frames: self.inner.hedged_frames.load(Ordering::Relaxed),
            active_streams: self.inner.streams.len(),
            p0_frames_sent: self.inner.p0_frames_sent.load(Ordering::Relaxed),
            p1_frames_sent: self.inner.p1_frames_sent.load(Ordering::Relaxed),
            p2_frames_sent: self.inner.p2_frames_sent.load(Ordering::Relaxed),
            carriers: snap.carriers,
        }
    }

    /// Non-blocking deep diagnostic snapshot of queues, inflight windows, drop counters,
    /// and any streams exhibiting reorder gaps / head-of-line stalls or large RX backlog.
    pub fn diagnostics(&self) -> SessionDiagnostics {
        let telemetry = self.telemetry();
        let (tx_queue_p0, tx_queue_p1, tx_queue_p2) = self.inner.tx_queue.lock().len_by_priority();
        let (inflight_total, inflight_udp) = {
            let inf = self.inner.inflight.lock();
            (inf.map.len(), inf.udp_count)
        };
        let inflight_tcp = inflight_total.saturating_sub(inflight_udp);
        let early_frames_streams = self.inner.early_frames.len();
        let (ack_cumulative_seq, ack_largest_seq, ack_gap_count) = {
            let ack = self.inner.ack_tracker.lock();
            (ack.cumulative_seq, ack.largest_seq, ack.intervals.len())
        };

        let mut stalled_streams: Vec<StreamDiagSnapshot> = Vec::new();
        for entry in self.inner.streams.iter() {
            let sid = *entry.key();
            let st = entry.value();
            let rx_queued_bytes = st.rx_queued_bytes.load(Ordering::Relaxed);
            let (next_expected_seq, reorder_buffered_bytes, head_stall_ms) =
                match st.reorder.try_lock() {
                    Ok(rb) => (
                        rb.next_expected_seq(),
                        rb.buffered_bytes(),
                        rb.head_stall().map(|(_, d)| d.as_millis() as u64),
                    ),
                    Err(_) => (0, 0, None),
                };
            let is_notable = head_stall_ms.map(|ms| ms >= 500).unwrap_or(false)
                || reorder_buffered_bytes > 0
                || rx_queued_bytes > 1024 * 1024;
            if is_notable {
                stalled_streams.push(StreamDiagSnapshot {
                    stream_id: sid,
                    host_hint: st.host_hint.clone(),
                    target_port: st.target_port,
                    next_expected_seq,
                    reorder_buffered_bytes,
                    head_stall_ms,
                    rx_queued_bytes,
                    tx_bytes_transferred: st.tx_bytes_transferred.load(Ordering::Relaxed),
                    tx_closed: st.tx_closed.load(Ordering::Relaxed),
                    rx_closed: st.rx_closed.load(Ordering::Relaxed),
                });
            }
        }
        stalled_streams.sort_by(|a, b| {
            b.head_stall_ms
                .unwrap_or(0)
                .cmp(&a.head_stall_ms.unwrap_or(0))
                .then_with(|| b.reorder_buffered_bytes.cmp(&a.reorder_buffered_bytes))
        });
        stalled_streams.truncate(32);

        SessionDiagnostics {
            telemetry,
            tx_queue_p0,
            tx_queue_p1,
            tx_queue_p2,
            inflight_total,
            inflight_udp,
            inflight_tcp,
            early_frames_streams,
            ack_cumulative_seq,
            ack_largest_seq,
            ack_gap_count,
            tx_queue_drops: self.inner.tx_queue_drops.load(Ordering::Relaxed),
            rescue_frames_total: self.inner.rescue_frames_total.load(Ordering::Relaxed),
            rescue_frames_dropped: self.inner.rescue_frames_dropped.load(Ordering::Relaxed),
            tcp_inflight_evictions: self.inner.tcp_inflight_evictions.load(Ordering::Relaxed),
            reorder_limit_rejects: self.inner.reorder_limit_rejects.load(Ordering::Relaxed),
            rx_cap_resets: self.inner.rx_cap_resets.load(Ordering::Relaxed),
            arq_retransmits: self.inner.arq_retransmits.load(Ordering::Relaxed),
            fast_retransmits: self.inner.fast_retransmits.load(Ordering::Relaxed),
            carrier_kills: self.inner.carrier_kills.load(Ordering::Relaxed),
            carrier_dead_evictions: self.inner.carrier_dead_evictions.load(Ordering::Relaxed),
            rescue_queue_len: self.inner.rescue_hi.lock().len() + self.inner.rescue_lo.lock().len(),
            stalled_streams,
        }
    }

    fn alloc_frame_seq(&self) -> u64 {
        self.inner.next_frame_seq.fetch_add(1, Ordering::Relaxed)
    }

    async fn enqueue_frame(&self, frame: Frame) -> Result<()> {
        let mut pending = Some(frame);
        loop {
            if self.is_closed() {
                return Err(ProtoError::SessionClosed);
            }
            let f = pending.take().unwrap();
            let prio = f.priority;
            let push_res = self.inner.tx_queue.lock().push(prio, f);
            match push_res {
                Ok(()) => {
                    self.inner.tx_notify.notify_one();
                    return Ok(());
                }
                Err(returned) => {
                    pending = Some(returned);
                    // Bounded backpressure instead of OOM
                    self.inner.tx_space_notify.notified().await;
                }
            }
        }
    }

    fn enqueue_frame_nonblocking_with_reason(&self, frame: Frame, reason: &'static str) -> bool {
        let prio = frame.priority;
        match self.inner.tx_queue.lock().push(prio, frame) {
            Ok(()) => {
                self.inner.tx_notify.notify_one();
                true
            }
            Err(dropped) => {
                let total_drops = self.inner.tx_queue_drops.fetch_add(1, Ordering::Relaxed) + 1;
                if total_drops <= 32 || total_drops % 50 == 0 {
                    tracing::warn!(
                        session_id = self.inner.session_id,
                        reason,
                        total_drops,
                        frame_type = ?dropped.frame_type,
                        stream_id = dropped.stream_id,
                        frame_seq = dropped.frame_seq,
                        stream_seq = dropped.stream_seq,
                        "tx_queue full: silently dropped frame"
                    );
                }
                false
            }
        }
    }

    fn park_in_rescue(&self, frame: Frame) {
        if frame.priority != Priority::P2 {
            self.inner.rescue_hi.lock().insert(frame.frame_seq, frame);
        } else {
            self.inner.rescue_lo.lock().insert(frame.frame_seq, frame);
        }
        self.inner.tx_notify.notify_one();
    }

    fn mark_stream_closed_and_purge(&self, stream_id: u32) {
        self.inner.closed_streams.insert(stream_id, Instant::now());
        // Immediately evict unsent queued frames for the cancelled/closed stream so stale
        // video chunks never stall newly opened streams behind them.
        let purged_q = self
            .inner
            .tx_queue
            .lock()
            .retain(|f| !(f.stream_id == stream_id && f.frame_type == FrameType::StreamData));
        if purged_q > 0 {
            self.wake_tx_writers();
        }
        self.inner
            .rescue_hi
            .lock()
            .retain(|_, f| !(f.stream_id == stream_id && f.frame_type == FrameType::StreamData));
        self.inner
            .rescue_lo
            .lock()
            .retain(|_, f| !(f.stream_id == stream_id && f.frame_type == FrameType::StreamData));

        let released: Vec<(u32, u64)> = {
            let mut inf = self.inner.inflight.lock();
            let keys: Vec<u64> = inf
                .map
                .iter()
                .filter(|(_, e)| {
                    e.frame.stream_id == stream_id && e.frame.frame_type == FrameType::StreamData
                })
                .map(|(&k, _)| k)
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(e) = inf.remove(k) {
                    out.push((e.carrier_id, e.frame.encoded_len() as u64));
                }
            }
            self.inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
            out
        };
        for (cid, len) in released {
            self.inner.pool.release_inflight(cid, len);
        }
    }

    fn spawn_background_loops(&self) {
        // 1. Strict Priority Zero-Stall TX Dispatcher loop:
        //    - P0/P1 ALWAYS dispatch immediately (never blocked behind saturated P2 carriers!)
        //    - P2 ONLY pops when an eligible carrier has free queue/BDP headroom, preventing
        //      any single stalled ECMP TCP stripe from blocking parallel fast stripes!
        //    - Rescued P2 frames stay P2 in `rescue_lo` (ascending frame_seq heals gaps first
        //      WITHOUT promoting bulk video onto the clean P0 lane or bypassing TCP BDP caps!).
        let s_tx = self.clone();
        tokio::spawn(async move {
            let mut p2_blocked_since: Option<Instant> = None;
            let mut last_deadlock_probe_at: Option<Instant> = None;
            loop {
                if s_tx.is_closed() {
                    break;
                }
                // Fast path 0a: Zero-drop ascending rescue queue for P0/P1 frames
                if s_tx.has_ready_hi_carrier() {
                    let rescue_next = s_tx
                        .inner
                        .rescue_hi
                        .lock()
                        .pop_first()
                        .map(|(_, f)| f);
                    if let Some(frame) = rescue_next {
                        let prio = frame.priority;
                        s_tx.dispatch_outbound_frame(prio, frame).await;
                        continue;
                    }
                }
                // Fast path 1: High-priority P0 / P1 frames (incl. OpenStream) strictly preempt everything
                let hi_next = s_tx.inner.tx_queue.lock().pop_hi();
                if let Some((prio, frame)) = hi_next {
                    s_tx.wake_tx_writers();
                    s_tx.dispatch_outbound_frame(prio, frame).await;
                    continue;
                }
                // Fast path 1.5: Reliable CloseStream (FIN/RST) ONLY after OpenStream & P0/P1 data
                if s_tx.has_ready_hi_carrier() {
                    let ctrl_next = s_tx.inner.ctrl_reliable_queue.lock().pop_front();
                    if let Some(frame) = ctrl_next {
                        s_tx.dispatch_outbound_frame(Priority::P0, frame).await;
                        continue;
                    }
                }
                // Fast path 2a & 2b: P2 bulk frames pop ONLY when at least one eligible carrier is ready
                if s_tx.has_ready_p2_carrier() {
                    p2_blocked_since = None;
                    last_deadlock_probe_at = None;
                    let rescue_lo_next = s_tx
                        .inner
                        .rescue_lo
                        .lock()
                        .pop_first()
                        .map(|(_, f)| f);
                    if let Some(frame) = rescue_lo_next {
                        s_tx.dispatch_outbound_frame(Priority::P2, frame).await;
                        continue;
                    }
                    let next = s_tx.inner.tx_queue.lock().pop();
                    if let Some((prio, frame)) = next {
                        s_tx.wake_tx_writers();
                        s_tx.dispatch_outbound_frame(prio, frame).await;
                        continue;
                    }
                    // All queues completely empty: wait for new outbound frame
                    let all_empty = s_tx.inner.rescue_hi.lock().is_empty()
                        && s_tx.inner.rescue_lo.lock().is_empty()
                        && s_tx.inner.ctrl_reliable_queue.lock().is_empty()
                        && s_tx.inner.tx_queue.lock().is_empty();
                    if all_empty {
                        s_tx.inner.tx_notify.notified().await;
                    } else {
                        tokio::select! {
                            biased;
                            _ = s_tx.inner.tx_notify.notified() => {}
                            _ = s_tx.inner.tx_carrier_ready.notified() => {}
                            _ = tokio::time::sleep(Duration::from_millis(8)) => {}
                        }
                    }
                } else {
                    // PACED DEADLOCK BREAKER: If ALL carriers stay P2-blocked for >= 180ms
                    // (e.g., TCP stripes at BDP cap waiting on ACKs while UDP is cooling down)
                    // AND `rescue_lo` holds the oldest missing gap frames that must arrive to
                    // advance `cumulative_seq`, trickle at most 1 oldest gap frame every 120ms
                    // using P1 carrier eligibility (bypasses `is_tcp_bdp_full` without flooding
                    // TCP or bloating RTT, and keeps ControlUplinkOnly isolated).
                    let has_rescue_lo = !s_tx.inner.rescue_lo.lock().is_empty();
                    if has_rescue_lo && s_tx.has_ready_hi_carrier() {
                        let blocked_at = *p2_blocked_since.get_or_insert_with(Instant::now);
                        let probe_due = last_deadlock_probe_at
                            .map(|t| t.elapsed() >= Duration::from_millis(120))
                            .unwrap_or(true);
                        if blocked_at.elapsed() >= Duration::from_millis(180) && probe_due {
                            let gap_frame =
                                s_tx.inner.rescue_lo.lock().pop_first().map(|(_, f)| f);
                            if let Some(frame) = gap_frame {
                                last_deadlock_probe_at = Some(Instant::now());
                                s_tx.dispatch_outbound_frame(Priority::P1, frame).await;
                                continue;
                            }
                        }
                    } else {
                        p2_blocked_since = None;
                    }
                    // Check if all queues are actually empty so we don't spin on 8ms timer when idle
                    let all_empty = s_tx.inner.rescue_hi.lock().is_empty()
                        && s_tx.inner.rescue_lo.lock().is_empty()
                        && s_tx.inner.ctrl_reliable_queue.lock().is_empty()
                        && s_tx.inner.tx_queue.lock().is_empty();
                    if all_empty {
                        s_tx.inner.tx_notify.notified().await;
                        continue;
                    }
                    tokio::select! {
                        biased;
                        _ = s_tx.inner.tx_notify.notified() => {}
                        _ = s_tx.inner.tx_carrier_ready.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(8)) => {}
                    }
                }
            }
        });

        // 2. 20ms Maintenance Loop: Tail-Chunk Hedging, ARQ Rescue, Dead-Carrier Eviction, ACK flush
        let s_maint = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            let mut ping_ticks: u32 = 0;
            loop {
                tick.tick().await;
                if s_maint.is_closed() {
                    break;
                }
                // Evict silent/dead carriers (3s timeout) and rescue their inflight frames
                let dead_ids = s_maint.inner.pool.tick_health();
                for id in dead_ids {
                    s_maint
                        .inner
                        .carrier_dead_evictions
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        session_id = s_maint.inner.session_id,
                        carrier_id = id,
                        "tick_health evicted silent carrier"
                    );
                    s_maint.rescue_carrier_inflight(id);
                }
                s_maint.inner.pool.remove_dead();

                // Tail-Chunk Hedging + Selective ARQ rescue for stalled/lost frames
                s_maint.run_hedging_and_arq().await;

                // Flush pending ACKs every 20ms; when SACK ranges are truncated (>130 gaps), flush
                // EVERY 20ms so rotating middle-band ranges sweep in <200ms (preventing false ARQ)!
                ping_ticks = ping_ticks.wrapping_add(1);
                let has_pending_or_gap = {
                    let ack = s_maint.inner.ack_tracker.lock();
                    ack.pending_count > 0
                        || ack.intervals.len() > AckPayload::MAX_ENCODED_RANGES
                        || (ping_ticks % 4 == 0 && !ack.intervals.is_empty())
                };
                if has_pending_or_gap {
                    s_maint.flush_ack(true).await;
                }
                // Send carrier latency/goodput probe Ping every 500ms + refresh active stream windows.
                // Also fast-sync `sender_ack_floor` every 100ms whenever peer SACK is truncated or
                // lagging >64 frames behind our oldest live frame so zombie closed-stream gaps vanish in 1 RTT!
                if ping_ticks % 25 == 0 {
                    s_maint.send_carrier_pings().await;
                    s_maint.refresh_active_stream_windows();
                } else if ping_ticks % 5 == 0 {
                    let floor = s_maint.sender_ack_floor();
                    let peer_cum = s_maint.inner.peer_ack_cumulative.load(Ordering::Relaxed);
                    let truncated = s_maint.inner.peer_sack_truncated.load(Ordering::Relaxed);
                    if floor > peer_cum && (truncated || floor > peer_cum.saturating_add(64)) {
                        s_maint.send_ack_floor_ping(floor);
                    }
                }
                // Periodically prune expired closed_streams & stale early_frames (every 5s)
                if ping_ticks % 250 == 0 {
                    let now = Instant::now();
                    if s_maint.inner.closed_streams.len() > 4096 {
                        s_maint
                            .inner
                            .closed_streams
                            .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(15));
                    } else {
                        s_maint
                            .inner
                            .closed_streams
                            .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(60));
                    }
                    s_maint
                        .inner
                        .early_frames
                        .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(5));
                }
            }
        });
    }

    async fn dispatch_outbound_frame(&self, prio: Priority, frame: Frame) {
        let encoded_len = frame.encoded_len() as u64;
        // Prefer ready carrier (lo/hi queue has free capacity -> zero cross-stripe HoL stall!)
        let picked = self
            .inner
            .pool
            .pick_carrier_where(prio, encoded_len, None, |cid, k| {
                self.is_carrier_ready_for(cid, k, prio)
            })
            .or_else(|| {
                // For P0/P1 control/API frames, always fall back to best alive carrier even if busy
                (prio != Priority::P2)
                    .then(|| self.inner.pool.pick_carrier(prio, encoded_len, None))
                    .flatten()
            });
        let Some((carrier_id, kind, _carrier, measured_loss)) = picked else {
            // Zero-drop guarantee: reliable frames go into priority-preserving rescue queues!
            if matches!(
                frame.frame_type,
                FrameType::OpenStream | FrameType::StreamData | FrameType::CloseStream
            ) {
                self.park_in_rescue(frame);
            } else {
                let _ = self.enqueue_frame_nonblocking_with_reason(frame, "no_ready_carrier");
            }
            if self.inner.pool.all_alive_carriers().is_empty() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            return;
        };

        let is_reliable_tracked = matches!(
            frame.frame_type,
            FrameType::OpenStream | FrameType::StreamData | FrameType::CloseStream
        );

        match prio {
            Priority::P0 => {
                self.inner.p0_frames_sent.fetch_add(1, Ordering::Relaxed);
            }
            Priority::P1 => {
                self.inner.p1_frames_sent.fetch_add(1, Ordering::Relaxed);
            }
            Priority::P2 => {
                self.inner.p2_frames_sent.fetch_add(1, Ordering::Relaxed);
            }
        }

        let now = Instant::now();
        // `udp_ordinal` starts at 0 for TurboUdp and is stamped in exact wire-departure order
        // inside the carrier TX loop right at `c_tx.send_frame(frame)`, so frames queued in `lo`
        // can NEVER trigger spurious fast-retransmits when `hi` preempts `lo`!
        let udp_ordinal = 0u64;
        if is_reliable_tracked {
            self.inner
                .total_data_frames_sent
                .fetch_add(1, Ordering::Relaxed);
            let evicted = {
                let mut inf = self.inner.inflight.lock();
                let ev = inf.insert(
                    frame.frame_seq,
                    InflightEntry {
                        frame: frame.clone(),
                        carrier_id,
                        carrier_kind: kind,
                        udp_ordinal,
                        sent_at: now,
                        last_retx_at: now,
                        hedged: false,
                        retries: 0,
                    },
                );
                self.inner
                    .udp_inflight_approx
                    .store(inf.udp_count, Ordering::Relaxed);
                ev
            };
            if let Some((ev_cid, ev_len)) = evicted {
                let ev_count = self
                    .inner
                    .tcp_inflight_evictions
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if ev_count <= 10 || ev_count % 200 == 0 {
                    tracing::warn!(
                        session_id = self.inner.session_id,
                        evicted_carrier_id = ev_cid,
                        evicted_bytes = ev_len,
                        ev_count,
                        "MAX_TCP_INFLIGHT_TRACKED evicted oldest unacked TCP frame"
                    );
                }
                self.inner.pool.release_inflight(ev_cid, ev_len);
            }
        }

        // Sliding-Window FEC only on TurboUDP:
        // Combine sender loss with peer-reported `rx_loss_ppm` (FEC recovery rate) so FEC stays
        // steady under 10-20% loss even when FEC recovers 95% of drops with minimal ARQ!
        let repairs = if is_reliable_tracked && kind == CarrierKind::TurboUdp {
            let peer_fec_loss =
                (self.inner.peer_rx_loss_ppm.load(Ordering::Relaxed) as f32) / 1_000_000.0;
            let effective_loss = if self.inner.has_received_ack.load(Ordering::Relaxed) {
                (measured_loss as f32).max(peer_fec_loss)
            } else {
                0.06
            };
            let mut enc = self.inner.fec_encoder.lock();
            enc.on_source_frame(&frame, effective_loss, &mut || 0)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        // Zero-Stall P0 / P1 Dual-Path Racing:
        // Simultaneously race ALL P0 signaling (OpenStream/TLS/API) AND the first 128 KiB of
        // P1 stream startup (TikTok room info, FLV/HLS headers & first keyframe) across both
        // StealthTCP and TurboUDP for `min(RTT_UDP, RTT_TCP)` with 0% drop stall — without
        // loading full 1 MiB bulk startups onto the clean TCP P0 lane!
        let p1_startup_eligible = prio == Priority::P1
            && self
                .inner
                .streams
                .get(&frame.stream_id)
                .map(|st| st.tx_bytes_transferred.load(Ordering::Relaxed) <= 128 * 1024)
                .unwrap_or(false);
        let race_partner = if is_reliable_tracked
            && self.inner.tuning.lock().tail_hedging
            && (prio == Priority::P0 || p1_startup_eligible)
        {
            self.inner
                .pool
                .pick_race_partner(carrier_id, kind, prio)
                .map(|(alt_cid, _, _)| {
                    let mut f = frame.clone();
                    f.flags = f.flags.with(FrameFlags::HEDGE);
                    (alt_cid, f)
                })
        } else {
            None
        };

        // On pure-UDP (no TCP race partner), still double-send tiny OpenStream control frames
        let proactive_open_dup = race_partner.is_none()
            && frame.frame_type == FrameType::OpenStream
            && kind == CarrierKind::TurboUdp;
        let open_dup_frame = proactive_open_dup.then(|| {
            let mut f = frame.clone();
            f.flags = f.flags.with(FrameFlags::HEDGE);
            f
        });

        self.inner
            .pool
            .record_tx_tracked(carrier_id, encoded_len, is_reliable_tracked);
        self.inner
            .tx_bytes_total
            .fetch_add(encoded_len, Ordering::Relaxed);

        if !self.send_via_carrier_queue(carrier_id, frame).await {
            self.kill_carrier(carrier_id);
            return;
        }
        if let Some((alt_cid, raced)) = race_partner {
            let rlen = raced.encoded_len() as u64;
            if self.try_send_via_carrier_queue(alt_cid, raced).is_ok() {
                self.inner.hedged_frames.fetch_add(1, Ordering::Relaxed);
                self.inner.pool.record_tx_tracked(alt_cid, rlen, false);
                self.inner.tx_bytes_total.fetch_add(rlen, Ordering::Relaxed);
            }
        } else if let Some(dup) = open_dup_frame {
            let _ = self.send_via_carrier_queue(carrier_id, dup).await;
        }

        for rep in repairs {
            let rlen = rep.encoded_len() as u64;
            self.inner.pool.record_tx_tracked(carrier_id, rlen, false);
            self.inner.tx_bytes_total.fetch_add(rlen, Ordering::Relaxed);
            let _ = self.send_via_carrier_queue(carrier_id, rep).await;
        }
    }

    async fn send_via_carrier_queue(&self, carrier_id: u32, frame: Frame) -> bool {
        let tx_opt = self.inner.carrier_tx.get(&carrier_id).map(|r| {
            if frame.priority == Priority::P2 {
                r.value().lo.clone()
            } else {
                r.value().hi.clone()
            }
        });
        let Some(tx) = tx_opt else {
            return false;
        };
        match tx.try_send(frame) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(f)) => tx.send(f).await.is_ok(),
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Returns `Ok(())` on enqueue, `Err((true, frame))` if channel closed, or `Err((false, frame))` if full.
    fn try_send_via_carrier_queue(
        &self,
        carrier_id: u32,
        frame: Frame,
    ) -> std::result::Result<(), (bool, Frame)> {
        let tx_opt = self.inner.carrier_tx.get(&carrier_id).map(|r| {
            if frame.priority == Priority::P2 {
                r.value().lo.clone()
            } else {
                r.value().hi.clone()
            }
        });
        let Some(tx) = tx_opt else {
            return Err((true, frame));
        };
        match tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(f)) => Err((false, f)),
            Err(mpsc::error::TrySendError::Closed(f)) => Err((true, f)),
        }
    }

    /// Send an urgent retransmission directly onto `carrier_id`'s `hi` lane (bypasses `lo` pacing
    /// so lost-packet repairs leap ahead of fresh P2 traffic and heal reorder gaps immediately).
    fn try_send_via_carrier_hi(
        &self,
        carrier_id: u32,
        frame: Frame,
    ) -> std::result::Result<(), (bool, Frame)> {
        let Some(tx) = self.inner.carrier_tx.get(&carrier_id).map(|r| r.value().hi.clone()) else {
            return Err((true, frame));
        };
        match tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(f)) => Err((false, f)),
            Err(mpsc::error::TrySendError::Closed(f)) => Err((true, f)),
        }
    }

    /// Non-blocking control frame send (`Ack`, `Ping`, `Pong`, `MigrateHint`) onto dedicated `ctrl` lane:
    /// NEVER blocked or dropped by ARQ retransmit bursts on `hi` or bulk traffic on `lo`!
    fn send_control_frame_fast(&self, carrier_id: u32, frame: Frame) -> bool {
        let Some(r) = self.inner.carrier_tx.get(&carrier_id) else {
            return false;
        };
        let _ = r.value().ctrl.try_send(frame);
        true
    }

    fn rescue_carrier_inflight(&self, dead_carrier_id: u32) {
        let mut total_lost_bytes = 0u64;
        let to_rescue: Vec<Frame> = {
            let mut inf = self.inner.inflight.lock();
            let keys: Vec<u64> = inf
                .map
                .iter()
                .filter(|(_, e)| e.carrier_id == dead_carrier_id)
                .map(|(&k, _)| k)
                .collect();
            let mut frames = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(e) = inf.remove(k) {
                    total_lost_bytes = total_lost_bytes.saturating_add(e.frame.encoded_len() as u64);
                    // Skip frames belonging to streams that are already completely removed/closed
                    if e.frame.frame_type == FrameType::StreamData
                        && !self.inner.streams.contains_key(&e.frame.stream_id)
                    {
                        continue;
                    }
                    frames.push(e.frame);
                }
            }
            self.inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
            frames
        };
        if total_lost_bytes > 0 {
            self.inner.pool.record_loss(dead_carrier_id, total_lost_bytes);
        }
        let rescued_total = to_rescue.len() as u64;
        if rescued_total > 0 {
            self.inner
                .rescue_frames_total
                .fetch_add(rescued_total, Ordering::Relaxed);
            let mut hi_cnt = 0usize;
            let mut lo_cnt = 0usize;
            {
                let mut rhi = self.inner.rescue_hi.lock();
                let mut rlo = self.inner.rescue_lo.lock();
                for f in to_rescue {
                    if f.priority != Priority::P2 {
                        rhi.insert(f.frame_seq, f);
                        hi_cnt += 1;
                    } else {
                        rlo.insert(f.frame_seq, f);
                        lo_cnt += 1;
                    }
                }
            }
            let total_q = self.inner.rescue_hi.lock().len() + self.inner.rescue_lo.lock().len();
            tracing::info!(
                session_id = self.inner.session_id,
                dead_carrier_id,
                rescued = rescued_total,
                hi = hi_cnt,
                lo = lo_cnt,
                rescue_queue_len = total_q,
                "rescue_carrier_inflight queued inflight frames into priority-preserving rescue queues"
            );
            self.inner.tx_notify.notify_one();
            self.inner.tx_carrier_ready.notify_one();
        }
    }

    async fn run_hedging_and_arq(&self) {
        let now = Instant::now();
        let (udp_srtt, udp_jit) = self.inner.pool.udp_srtt_and_jitter_ms();
        let fastest_srtt = self.inner.pool.fastest_srtt_ms().clamp(20.0, 500.0);
        let hedge_threshold = Duration::from_millis((fastest_srtt * 1.8).max(160.0) as u64);

        // Dynamically scale max UDP inflight window to live BDP * 1.85 (clamped 512..=3200)
        // so 40-100 Mbps evening-peak pipes stay full under 10-20% loss without stalling!
        let udp_rate = self.inner.pool.udp_pacing_rate_bps();
        let bdp_frames = ((udp_rate as f64 * (udp_srtt / 1000.0).clamp(0.08, 0.70) * 1.85)
            / MAX_PAYLOAD_LEN as f64)
            .clamp(512.0, 3200.0) as usize;
        self.inner
            .max_udp_inflight_frames
            .store(bdp_frames, Ordering::Relaxed);

        // Flush any staggered FEC repair frames that have waited >= 4ms onto an Active/Warming
        // TurboUDP carrier (never Draining/Throttled or during active failover).
        let staggered_repairs = self
            .inner
            .fec_encoder
            .lock()
            .flush_staggered_repairs(Duration::from_millis(4));
        if !staggered_repairs.is_empty() {
            if let Some(udp_cid) = self.inner.pool.active_udp_carrier_id() {
                for rep in staggered_repairs {
                    let rlen = rep.encoded_len() as u64;
                    if self.try_send_via_carrier_queue(udp_cid, rep).is_ok() {
                        self.inner.pool.record_tx_tracked(udp_cid, rlen, false);
                        self.inner.tx_bytes_total.fetch_add(rlen, Ordering::Relaxed);
                    }
                }
            }
        }

        // Pulse-storm safe adaptive ARQ RTO: scales with real UDP SRTT/recent-max & jitter up to
        // 2,800ms (min 500ms) so sudden 150ms -> 1,500ms ISP pulse waves do NOT trigger false
        // retransmission storms, while real drops heal via FEC (0 RTT) + RACK-TLP fast-retx (1 RTT)!
        let arq_timeout = Duration::from_millis(
            (udp_srtt * 2.2 + udp_jit * 3.0 + 180.0).clamp(500.0, 2_800.0) as u64,
        );

        let hedging_enabled = self.inner.tuning.lock().tail_hedging;
        let total_sent = self.inner.total_data_frames_sent.load(Ordering::Relaxed).max(1);
        let hedged_so_far = self.inner.hedged_frames.load(Ordering::Relaxed);
        let hedge_budget_ok = (hedged_so_far as f64 / total_sent as f64) < 0.08;

        let mut to_hedge: Vec<(u32, Frame)> = Vec::new();
        let mut to_udp_escape: Vec<(u32, u64, Frame)> = Vec::new();
        let mut to_retransmit: Vec<(u32, u64, u8, Frame)> = Vec::new();
        let mut to_tcp_safety_retx: Vec<(u32, u64, Frame)> = Vec::new();
        let mut stale_closed_releases: Vec<(u32, u64)> = Vec::new();

        let live_udp_cid = self.inner.pool.active_udp_carrier_id();
        let udp_ack_silence = Duration::from_millis((udp_srtt * 3.5).clamp(800.0, 2_500.0) as u64);
        let tcp_to_udp_escape_rto =
            Duration::from_millis((udp_srtt * 1.8).clamp(300.0, 1_200.0) as u64);
        let peer_truncated = self.inner.peer_sack_truncated.load(Ordering::Relaxed);
        let truncated_middle_rto = (arq_timeout * 2).max(Duration::from_millis(900));

        {
            let mut inf = self.inner.inflight.lock();
            let mut seqs: Vec<u64> = inf.map.keys().copied().collect();
            seqs.sort_unstable();
            let oldest_live_seq = seqs.first().copied().unwrap_or(0);

            for seq in seqs {
                let Some(entry) = inf.map.get_mut(&seq) else {
                    continue;
                };
                let age = now.saturating_duration_since(entry.last_retx_at);

                // Prune stale un-ACKed StreamData frames whose logical stream is already closed
                // so they NEVER leak carrier `inflight_bytes` and jam TCP BDP caps!
                if entry.frame.frame_type == FrameType::StreamData
                    && age >= Duration::from_secs(3)
                    && !self.inner.streams.contains_key(&entry.frame.stream_id)
                {
                    if let Some(removed) = inf.remove(seq) {
                        stale_closed_releases
                            .push((removed.carrier_id, removed.frame.encoded_len() as u64));
                    }
                    continue;
                }

                if entry.carrier_kind == CarrierKind::TurboUdp {
                    // Frames still peacefully waiting inside `udp.lo` have `udp_ordinal == 0`;
                    // skip premature ARQ until wire departure (with a 3s safety net).
                    if entry.udp_ordinal == 0 && age < Duration::from_secs(3) {
                        continue;
                    }
                    // When peer SACK is truncated (>130 gaps), heal the ACTUAL oldest live frames
                    // (`oldest_live_seq + 160`) immediately at `arq_timeout`, while giving middle-band
                    // frames extra margin (`truncated_middle_rto`) for their rotating SACK turn!
                    let eff_rto = if peer_truncated && seq > oldest_live_seq.saturating_add(160) {
                        truncated_middle_rto
                    } else {
                        arq_timeout
                    };
                    if age >= eff_rto {
                        let old_cid = entry.carrier_id;
                        let len = entry.frame.encoded_len() as u64;
                        entry.last_retx_at = now;
                        entry.retries = entry.retries.saturating_add(1);
                        to_retransmit.push((old_cid, len, entry.retries, entry.frame.clone()));
                        if to_retransmit.len() >= 96 {
                            break;
                        }
                    }
                } else if entry.carrier_kind == CarrierKind::StealthTcp
                    && live_udp_cid.is_some()
                    && age >= tcp_to_udp_escape_rto
                    && self.inner.streams.contains_key(&entry.frame.stream_id)
                    && to_udp_escape.len() < 64
                {
                    // TCP-RTO ESCAPE HATCH: Under 10-20% loss, Linux kernel TCP RTO backs off
                    // 1s -> 2s -> 4s, holding StreamReorderBuffer & cumulative_seq hostage for 3.6s!
                    // Whenever TurboUDP is alive, immediately hedge stalled TCP frames onto UDP `hi`
                    // after ~320ms instead of waiting 4,500ms!
                    let udp_cid = live_udp_cid.unwrap();
                    let len = entry.frame.encoded_len() as u64;
                    entry.last_retx_at = now;
                    entry.retries = entry.retries.saturating_add(1);
                    let mut cloned = entry.frame.clone();
                    cloned.flags = cloned.flags.with(FrameFlags::HEDGE);
                    to_udp_escape.push((udp_cid, len, cloned));
                } else if entry.carrier_kind == CarrierKind::StealthTcp
                    && age >= Duration::from_millis(4_500)
                    && self.inner.streams.contains_key(&entry.frame.stream_id)
                    && to_tcp_safety_retx.len() < 8
                {
                    let old_cid = entry.carrier_id;
                    let len = entry.frame.encoded_len() as u64;
                    entry.last_retx_at = now;
                    entry.retries = entry.retries.saturating_add(1);
                    to_tcp_safety_retx.push((old_cid, len, entry.frame.clone()));
                } else if hedging_enabled
                    && hedge_budget_ok
                    && !entry.hedged
                    && age >= hedge_threshold
                    && entry.carrier_kind == CarrierKind::StealthTcp
                    && matches!(entry.frame.priority, Priority::P0 | Priority::P1)
                {
                    // ONLY hedge P0/P1 latency-critical frames! Never flood the clean P0 TCP lane
                    // with P2 bulk video duplicates (TCP delivers P2 reliably; dead stripes use rescue_queue).
                    entry.hedged = true;
                    let mut cloned = entry.frame.clone();
                    cloned.flags = cloned.flags.with(FrameFlags::HEDGE);
                    to_hedge.push((entry.carrier_id, cloned));
                    if to_hedge.len() >= 8 {
                        break;
                    }
                }
            }
            if !stale_closed_releases.is_empty() {
                self.inner
                    .udp_inflight_approx
                    .store(inf.udp_count, Ordering::Relaxed);
            }
        }
        for (cid, len) in stale_closed_releases {
            self.inner.pool.release_inflight(cid, len);
        }

        for (slow_cid, mut frame) in to_hedge {
            let len = frame.encoded_len() as u64;
            frame.priority = Priority::P0;
            if let Some((alt_cid, _, _, _)) =
                self.inner
                    .pool
                    .pick_carrier_where(Priority::P0, len, Some(slow_cid), |cid, k| {
                        self.is_carrier_ready_for(cid, k, Priority::P0)
                    })
            {
                if self.try_send_via_carrier_queue(alt_cid, frame).is_ok() {
                    self.inner.hedged_frames.fetch_add(1, Ordering::Relaxed);
                    self.inner.pool.record_tx_tracked(alt_cid, len, false);
                    self.inner.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                }
            }
        }

        for (udp_cid, len, frame) in to_udp_escape {
            if self.try_send_via_carrier_hi(udp_cid, frame).is_ok() {
                self.inner.hedged_frames.fetch_add(1, Ordering::Relaxed);
                self.inner.pool.record_tx_tracked(udp_cid, len, false);
                self.inner.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
        }

        for (old_cid, len, retries, frame) in to_retransmit {
            let prio = frame.priority;
            // Hybrid Active-ACK-gated ARQ retry policy:
            // - Keep 1st P1/P2 ARQ retry (`retries <= 1`) on actively-acking TurboUDP `hi`
            // - Escalate `retries >= 2` to StealthTCP for dual-path diversity (backed by our
            //   320ms TCP->UDP escape hedge if TCP ever hits an RTO!)
            // - Under 100% asymmetric UDP blackhole (`!is_udp_actively_acking`), escalate to
            //   StealthTCP on the VERY FIRST ARQ timeout (`retries >= 1`)!
            let udp_direct_target = (matches!(prio, Priority::P1 | Priority::P2)
                && retries <= 1
                && self
                    .inner
                    .pool
                    .is_udp_actively_acking(old_cid, udp_ack_silence)
                && self.is_carrier_ready_for(old_cid, CarrierKind::TurboUdp, Priority::P1))
            .then_some((old_cid, CarrierKind::TurboUdp));
            let picked = udp_direct_target.or_else(|| {
                self.inner
                    .pool
                    .pick_carrier_where(prio, len, Some(old_cid), |cid, k| {
                        self.is_carrier_ready_for(cid, k, prio)
                    })
                    .or_else(|| {
                        (prio != Priority::P2)
                            .then(|| {
                                self.inner
                                    .pool
                                    .pick_carrier_where(prio, len, None, |cid, k| {
                                        self.is_carrier_ready_for(cid, k, prio)
                                    })
                            })
                            .flatten()
                    })
                    .map(|(cid, k, _, _)| (cid, k))
            });
            if let Some((new_cid, new_kind)) = picked {
                let seq = frame.frame_seq;
                let send_res = if new_kind == CarrierKind::TurboUdp {
                    self.try_send_via_carrier_hi(new_cid, frame)
                } else {
                    self.try_send_via_carrier_queue(new_cid, frame)
                };
                match send_res {
                    Ok(()) => {
                        self.inner.arq_retransmits.fetch_add(1, Ordering::Relaxed);
                        // Count loss into CC exact once per lost frame (`retries == 1`) while
                        // releasing the old inflight byte accounting.
                        if retries == 1 {
                            self.inner.pool.record_loss(old_cid, len);
                        } else {
                            self.inner.pool.release_inflight(old_cid, len);
                        }
                        {
                            let mut inf = self.inner.inflight.lock();
                            inf.reassign_carrier(seq, new_cid, new_kind);
                            if let Some(e) = inf.map.get_mut(&seq) {
                                if new_kind != CarrierKind::TurboUdp {
                                    e.udp_ordinal = 0;
                                }
                                e.last_retx_at = Instant::now();
                            }
                            self.inner
                                .udp_inflight_approx
                                .store(inf.udp_count, Ordering::Relaxed);
                        }
                        self.inner.pool.record_tx_tracked(new_cid, len, true);
                        self.inner.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                    }
                    Err((closed, returned)) => {
                        if closed {
                            self.inner.pool.release_inflight(old_cid, len);
                            let mut inf = self.inner.inflight.lock();
                            inf.remove(seq);
                            self.inner
                                .udp_inflight_approx
                                .store(inf.udp_count, Ordering::Relaxed);
                            drop(inf);
                            self.park_in_rescue(returned);
                            self.kill_carrier(new_cid);
                        } else {
                            // Channel momentarily full: leave frame cleanly in `inflight` without
                            // resetting retries or inflating loss counters!
                            let mut inf = self.inner.inflight.lock();
                            if let Some(e) = inf.map.get_mut(&seq) {
                                e.retries = e.retries.saturating_sub(1);
                            }
                        }
                    }
                }
            } else {
                // No ready carrier right now: release old accounting & park in rescue queue!
                self.inner.arq_retransmits.fetch_add(1, Ordering::Relaxed);
                if retries == 1 {
                    self.inner.pool.record_loss(old_cid, len);
                } else {
                    self.inner.pool.release_inflight(old_cid, len);
                }
                let seq = frame.frame_seq;
                let mut inf = self.inner.inflight.lock();
                inf.remove(seq);
                self.inner
                    .udp_inflight_approx
                    .store(inf.udp_count, Ordering::Relaxed);
                drop(inf);
                self.park_in_rescue(frame);
            }
        }

        // Conservative 4.5s TCP safety-net retransmit (keeps TCP CC untouched; heals any frame
        // previously rejected by a peer StreamReorderBuffer cap without losing it permanently!).
        for (old_cid, len, frame) in to_tcp_safety_retx {
            let prio = frame.priority;
            let picked = self
                .inner
                .pool
                .pick_carrier_where(prio, len, Some(old_cid), |cid, k| {
                    self.is_carrier_ready_for(cid, k, prio)
                })
                .or_else(|| {
                    self.inner
                        .pool
                        .pick_carrier_where(prio, len, None, |cid, k| {
                            self.is_carrier_ready_for(cid, k, prio)
                        })
                });
            if let Some((new_cid, new_kind, _, _)) = picked {
                let seq = frame.frame_seq;
                match self.try_send_via_carrier_queue(new_cid, frame) {
                    Ok(()) => {
                        self.inner.pool.release_inflight(old_cid, len);
                        let mut inf = self.inner.inflight.lock();
                        inf.reassign_carrier(seq, new_cid, new_kind);
                        self.inner
                            .udp_inflight_approx
                            .store(inf.udp_count, Ordering::Relaxed);
                        drop(inf);
                        self.inner.pool.record_tx_tracked(new_cid, len, true);
                        self.inner.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                        self.inner.arq_retransmits.fetch_add(1, Ordering::Relaxed);
                    }
                    Err((closed, _returned)) => {
                        if closed {
                            self.kill_carrier(new_cid);
                        }
                    }
                }
            }
        }
    }

    /// Compute the highest safe `frame_seq` floor strictly below EVERY live tracked frame across
    /// all outbound queues (`inflight`, `rescue_hi`, `rescue_lo`, `tx_queue`, `ctrl_reliable_queue`),
    /// clamped `<= peer_ack_largest` so the receiver can safely collapse zombie closed-stream gaps!
    fn sender_ack_floor(&self) -> u64 {
        let peer_largest = self.inner.peer_ack_largest.load(Ordering::Relaxed);
        if peer_largest == 0 {
            return 0;
        }
        let mut min_live: Option<u64> = None;
        let mut fold = |seq: u64| {
            if seq > 0 {
                min_live = Some(min_live.map_or(seq, |m| m.min(seq)));
            }
        };
        if let Some(&m) = self.inner.inflight.lock().map.keys().min() {
            fold(m);
        }
        if let Some((&m, _)) = self.inner.rescue_hi.lock().iter().next() {
            fold(m);
        }
        if let Some((&m, _)) = self.inner.rescue_lo.lock().iter().next() {
            fold(m);
        }
        if let Some(m) = self
            .inner
            .tx_queue
            .lock()
            .min_key(|f| (f.frame_seq > 0).then_some(f.frame_seq))
        {
            fold(m);
        }
        if let Some(m) = self
            .inner
            .ctrl_reliable_queue
            .lock()
            .iter()
            .filter_map(|f| (f.frame_seq > 0).then_some(f.frame_seq))
            .min()
        {
            fold(m);
        }
        match min_live {
            Some(m) => m.saturating_sub(1).min(peer_largest),
            None => peer_largest,
        }
    }

    fn send_ack_floor_ping(&self, floor: u64) {
        let Some((cid, _, _)) = self.inner.pool.best_ack_carrier() else {
            return;
        };
        let ping = PingPayload {
            ping_id: self.inner.next_ping_id.fetch_add(1, Ordering::Relaxed),
            sent_ms: unix_millis(),
            carrier_id: cid,
        };
        let f = Frame::new(
            FrameType::Ping,
            Priority::P0,
            self.inner.session_id,
            0,
            floor,
            0,
            ping.encode(),
        );
        self.send_control_frame_fast(cid, f);
    }

    async fn send_carrier_pings(&self) {
        let now_ms = unix_millis();
        let ack_floor = self.sender_ack_floor();
        for (cid, _, _) in self.inner.pool.all_alive_carriers() {
            let ping_id = self.inner.next_ping_id.fetch_add(1, Ordering::Relaxed);
            let ping = PingPayload {
                ping_id,
                sent_ms: now_ms,
                carrier_id: cid,
            };
            let f = Frame::new(
                FrameType::Ping,
                Priority::P0,
                self.inner.session_id,
                0,
                ack_floor,
                0,
                ping.encode(),
            );
            self.send_control_frame_fast(cid, f);
        }
    }

    fn send_window_update(&self, stream_id: u32, max_stream_data: u64) {
        let Some((cid, _, _)) = self.inner.pool.best_ack_carrier() else {
            return;
        };
        let f = Frame::new(
            FrameType::WindowUpdate,
            Priority::P0,
            self.inner.session_id,
            stream_id,
            0,
            0,
            WindowUpdatePayload { max_stream_data }.encode(),
        );
        self.send_control_frame_fast(cid, f);
    }

    fn maybe_send_window_update(&self, stream_id: u32, st: &StreamState, consumed_delta: usize) {
        if consumed_delta == 0 || st.rx_closed.load(Ordering::Relaxed) {
            return;
        }
        let consumed = st
            .rx_consumed_total
            .fetch_add(consumed_delta as u64, Ordering::Relaxed)
            + consumed_delta as u64;
        let desired_max = consumed.saturating_add(STREAM_INITIAL_WINDOW);
        let prev_adv = st.rx_advertised_max.load(Ordering::Relaxed);
        if desired_max >= prev_adv.saturating_add(STREAM_WINDOW_UPDATE_STEP) {
            if st
                .rx_advertised_max
                .compare_exchange(prev_adv, desired_max, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                self.send_window_update(stream_id, desired_max);
            }
        }
    }

    /// Periodic idempotent MAX_STREAM_DATA refresh for active streams that have consumed data
    /// (guarantees loss recovery even on pure-UDP links if a WindowUpdate packet was dropped).
    fn refresh_active_stream_windows(&self) {
        for entry in self.inner.streams.iter() {
            let sid = *entry.key();
            let st = entry.value();
            if st.rx_closed.load(Ordering::Relaxed) {
                continue;
            }
            let consumed = st.rx_consumed_total.load(Ordering::Relaxed);
            if consumed >= STREAM_WINDOW_UPDATE_STEP
                && st.rx_queued_bytes.load(Ordering::Relaxed) < (STREAM_INITIAL_WINDOW as usize / 2)
            {
                let adv = st.rx_advertised_max.load(Ordering::Relaxed);
                self.send_window_update(sid, adv);
            }
        }
    }

    async fn flush_ack(&self, force: bool) {
        let Some((cid, ckind, _)) = self.inner.pool.best_ack_carrier() else {
            return;
        };
        let tx_total = self.inner.tx_bytes_total.load(Ordering::Relaxed);
        let rx_total = self.inner.rx_bytes_total.load(Ordering::Relaxed);
        let (_, rx_goodput_bps) = self.inner.rate_meter.lock().sample(tx_total, rx_total);
        let rx_loss_ppm = self.inner.rx_loss_meter.lock().sample();
        let ack_opt = self
            .inner
            .ack_tracker
            .lock()
            .take_if_ready(force, cid, rx_goodput_bps, rx_loss_ppm);
        if let Some(ack) = ack_opt {
            let has_gaps = !ack.ranges.is_empty();
            let payload = ack.encode();
            let f = Frame::new(
                FrameType::Ack,
                Priority::P0,
                self.inner.session_id,
                0,
                0,
                0,
                payload.clone(),
            );
            self.send_control_frame_fast(cid, f);
            // Dual-path ACK delivery whenever SACK gaps exist: mirror the tiny ACK onto the
            // opposite-kind carrier (UDP <-> TCP) so ACKs ALWAYS reach the sender in min(RTT_UDP,
            // RTT_TCP) even under 20% UDP loss OR 100% UDP blackholes OR bloated TCP RTOs!
            if has_gaps {
                if let Some((mirror_cid, _)) = self.inner.pool.mirror_ack_carrier(cid, ckind) {
                    let mirror_f = Frame::new(
                        FrameType::Ack,
                        Priority::P0,
                        self.inner.session_id,
                        0,
                        0,
                        0,
                        payload,
                    );
                    self.send_control_frame_fast(mirror_cid, mirror_f);
                }
            }
        }
    }

    async fn on_incoming_frame(&self, carrier_id: u32, carrier_kind: CarrierKind, frame: Frame) {
        let len = frame.encoded_len() as u64;
        self.inner.pool.record_rx(carrier_id, len);
        self.inner.rx_bytes_total.fetch_add(len, Ordering::Relaxed);

        match frame.frame_type {
            FrameType::Ping => {
                // Piggybacked zero-overhead `sender_ack_floor`: collapses zombie closed-stream SACK gaps!
                if frame.frame_seq > 0 {
                    self.inner.ack_tracker.lock().advance_floor(frame.frame_seq);
                }
                if let Ok(ping) = PingPayload::decode(frame.payload) {
                    let pong = PongPayload {
                        ping_id: ping.ping_id,
                        echo_sent_ms: ping.sent_ms,
                        carrier_id: ping.carrier_id,
                        rx_goodput_bps: 0,
                        rx_loss_ppm: 0,
                    };
                    let resp = Frame::new(
                        FrameType::Pong,
                        Priority::P0,
                        self.inner.session_id,
                        0,
                        0,
                        0,
                        pong.encode(),
                    );
                    self.send_control_frame_fast(carrier_id, resp);
                }
            }
            FrameType::Pong => {
                if let Ok(pong) = PongPayload::decode(frame.payload) {
                    let now_ms = unix_millis();
                    let rtt_ms = now_ms.saturating_sub(pong.echo_sent_ms).clamp(1, 2500);
                    self.inner
                        .pool
                        .record_rtt(carrier_id, Duration::from_millis(rtt_ms));
                }
            }
            FrameType::Ack => {
                if let Ok(ack) = AckPayload::decode(frame.payload) {
                    self.handle_ack(ack).await;
                }
            }
            FrameType::FecRepair => {
                let recovered = self
                    .inner
                    .fec_decoder
                    .lock()
                    .on_repair_frame(&frame)
                    .unwrap_or_default();
                if !recovered.is_empty() {
                    self.inner
                        .rx_loss_meter
                        .lock()
                        .record_fec_recovered(recovered.len() as u64);
                }
                for rec_frame in recovered {
                    let seq = rec_frame.frame_seq;
                    if self.handle_data_frame(rec_frame).await && seq > 0 {
                        self.inner.ack_tracker.lock().record(seq);
                    }
                }
            }
            FrameType::OpenStream
            | FrameType::StreamData
            | FrameType::CloseStream
            | FrameType::Datagram => {
                let seq = frame.frame_seq;
                // Feed FEC decoder ONLY when TurboUDP is active!
                // On pure StealthTCP, FEC is never emitted -> skips 100% of BLAKE3 + re-encode CPU cost!
                let extra_recovered = if seq > 0
                    && carrier_kind == CarrierKind::TurboUdp
                    && matches!(
                        frame.frame_type,
                        FrameType::OpenStream | FrameType::StreamData | FrameType::CloseStream
                    ) {
                    self.inner.rx_loss_meter.lock().record_udp_direct();
                    let rec = self
                        .inner
                        .fec_decoder
                        .lock()
                        .on_source_frame(&frame)
                        .unwrap_or_default();
                    if !rec.is_empty() {
                        self.inner
                            .rx_loss_meter
                            .lock()
                            .record_fec_recovered(rec.len() as u64);
                    }
                    rec
                } else {
                    Vec::new()
                };

                // ONLY ACK a frame AFTER it has been genuinely accepted (never ACK a dropped early frame!)
                if self.handle_data_frame(frame).await && seq > 0 {
                    self.inner.ack_tracker.lock().record(seq);
                }
                for rec in extra_recovered {
                    let rseq = rec.frame_seq;
                    if self.handle_data_frame(rec).await && rseq > 0 {
                        self.inner.ack_tracker.lock().record(rseq);
                    }
                }
                self.flush_ack(false).await;
            }
            FrameType::MigrateHint => {
                // Smooth drain hint from peer
                self.inner.pool.mark_draining(carrier_id);
            }
            FrameType::WindowUpdate => {
                if let Ok(wu) = WindowUpdatePayload::decode(frame.payload) {
                    if let Some(st) = self.inner.streams.get(&frame.stream_id) {
                        st.tx_max_stream_data
                            .fetch_max(wu.max_stream_data, Ordering::SeqCst);
                        st.wake_tx_window();
                    }
                }
            }
            FrameType::SessionCtrl => {
                if let Ok(ctrl) = SessionCtrlPayload::decode(frame.payload) {
                    if self.inner.role == SessionRole::Server && ctrl.engine_mode != 0xFF {
                        let mode = EngineMode::from_u8(ctrl.engine_mode);
                        self.inner.tuning.lock().engine_mode = mode;
                        self.inner.pool.set_mode(mode);
                    }
                    if ctrl.carrier_role != 0 {
                        let role = CarrierRole::from_u8(ctrl.carrier_role);
                        self.inner.pool.set_carrier_role(carrier_id, role);
                        tracing::info!(
                            session_id = self.inner.session_id,
                            carrier_id,
                            role = ?role,
                            "Peer announced asymmetric carrier role"
                        );
                    }
                }
            }
        }
    }

    async fn handle_ack(&self, ack: AckPayload) {
        self.inner.has_received_ack.store(true, Ordering::Relaxed);
        let peer_ppm = ack.rx_loss_ppm.min(450_000);
        self.inner
            .peer_rx_loss_ppm
            .store(peer_ppm, Ordering::Relaxed);
        if ack.rx_goodput_bps > 0 {
            self.inner
                .pool
                .record_rx_feedback(ack.carrier_id, ack.rx_goodput_bps);
        }
        let now = Instant::now();
        let (udp_srtt, udp_jit) = self.inner.pool.udp_srtt_and_jitter_ms();
        // Strictly > 1 RTT cooldown so a retransmitted frame can NEVER be re-retransmitted
        // before its own ACK can physically return across the network!
        let retx_cooldown =
            Duration::from_millis((udp_srtt * 1.15 + udp_jit * 2.0).clamp(120.0, 1_200.0) as u64);
        // Base FEC-span-aware thresholds (past interleaved staggered FEC horizon), dynamically
        // expanded by RFC 8985 RACK-TLP (including spurious-retransmit learning!) up to
        // 320 pkts / 220ms while keeping clean 0-jitter links crisp at 36 pkts / 55ms!
        let base_reorder_ms = (udp_jit * 2.0).clamp(55.0, 150.0) as u64;
        let base_reorder_pkts: u64 = if udp_jit >= 60.0 { 48 } else { 36 };
        let min_udp_rtt = Duration::from_millis(self.inner.pool.udp_min_rtt_ms() as u64);
        let spurious_rtt_cutoff = (min_udp_rtt * 3) / 4;
        let truncated_sack = ack.ranges.len() >= AckPayload::MAX_ENCODED_RANGES - 10;
        let udp_ack_silence = Duration::from_millis((udp_srtt * 3.5).clamp(800.0, 2_500.0) as u64);
        self.inner
            .peer_sack_truncated
            .store(truncated_sack, Ordering::Relaxed);
        self.inner
            .peer_ack_cumulative
            .fetch_max(ack.cumulative_acked_seq, Ordering::Relaxed);
        self.inner
            .peer_ack_largest
            .fetch_max(ack.largest_acked_seq, Ordering::Relaxed);
        let mut acked_entries = Vec::new();
        let mut fast_retransmit: Vec<(u32, u64, u8, Frame)> = Vec::new();

        {
            let mut inf = self.inner.inflight.lock();
            if now.saturating_duration_since(inf.reorder_decay_at) >= Duration::from_secs(4) {
                inf.observed_reorder_pkts = (inf.observed_reorder_pkts * 15) / 16;
                inf.observed_reorder_ms = (inf.observed_reorder_ms * 15) / 16;
                inf.reorder_decay_at = now;
            }
            let oldest_safe_ceiling = if truncated_sack {
                ack.ranges.get(7).map(|&(_, e)| e).unwrap_or(u64::MAX)
            } else {
                u64::MAX
            };
            let newest_safe_floor = if truncated_sack {
                ack.ranges
                    .len()
                    .checked_sub(101)
                    .and_then(|idx| ack.ranges.get(idx))
                    .map(|&(s, _)| s)
                    .unwrap_or(0)
            } else {
                0
            };
            let acked_seqs: Vec<u64> = inf
                .map
                .keys()
                .copied()
                .filter(|&seq| ack.acks_seq(seq))
                .collect();
            let prev_max_acked_ord = inf.max_acked_udp_ord;
            let prev_max_acked_sent = inf.max_acked_udp_sent_at;
            let mut max_acked_udp: Option<(u64, Instant)> = None;
            for seq in acked_seqs {
                if let Some(e) = inf.remove(seq) {
                    if e.carrier_kind == CarrierKind::TurboUdp && e.udp_ordinal > 0 {
                        let in_exact_sack =
                            !truncated_sack || seq <= oldest_safe_ceiling || seq >= newest_safe_floor;
                        let is_spurious_retx = e.retries > 0
                            && now.saturating_duration_since(e.last_retx_at) < spurious_rtt_cutoff;
                        if in_exact_sack
                            && (e.retries == 0 || is_spurious_retx)
                            && e.udp_ordinal < prev_max_acked_ord
                        {
                            let extra_pkts = if is_spurious_retx { 24 } else { 0 };
                            let extra_ms = if is_spurious_retx { 20 } else { 0 };
                            let gap_pkts = (prev_max_acked_ord - e.udp_ordinal)
                                .saturating_add(extra_pkts)
                                .min(300);
                            if gap_pkts > inf.observed_reorder_pkts {
                                inf.observed_reorder_pkts = gap_pkts;
                                inf.reorder_decay_at = now;
                            }
                            if let Some(max_sent) = prev_max_acked_sent {
                                let gap_ms = (max_sent
                                    .saturating_duration_since(e.sent_at)
                                    .as_millis() as u64)
                                    .saturating_add(extra_ms)
                                    .min(180);
                                if gap_ms > inf.observed_reorder_ms {
                                    inf.observed_reorder_ms = gap_ms;
                                    inf.reorder_decay_at = now;
                                }
                            }
                        }
                        if e.udp_ordinal > inf.max_acked_udp_ord {
                            inf.max_acked_udp_ord = e.udp_ordinal;
                            inf.max_acked_udp_sent_at = Some(e.sent_at);
                        }
                        if max_acked_udp
                            .map(|(mord, _)| e.udp_ordinal > mord)
                            .unwrap_or(true)
                        {
                            max_acked_udp = Some((e.udp_ordinal, e.sent_at));
                        }
                    }
                    acked_entries.push(e);
                }
            }
            let reorder_pkts = base_reorder_pkts
                .max(inf.observed_reorder_pkts.saturating_add(24))
                .min(320);
            let reorder_time_thresh = Duration::from_millis(
                base_reorder_ms
                    .max(inf.observed_reorder_ms.saturating_add(35))
                    .min(220),
            );

            // True RTT-immune QUIC RFC 9002 / RACK-TLP fast retransmit:
            // Bounded to 24 frames/ACK so retransmissions heal real drops in 1 RTT without
            // unleashing self-inflicted micro-bursts!
            if let Some((max_udp_ord, max_udp_sent_at)) = max_acked_udp {
                let mut gap_seqs: Vec<u64> = inf
                    .map
                    .iter()
                    .filter(|(&seq, e)| {
                        let in_safe_sack =
                            !truncated_sack || seq <= oldest_safe_ceiling || seq >= newest_safe_floor;
                        e.carrier_kind == CarrierKind::TurboUdp
                            && e.udp_ordinal > 0
                            && in_safe_sack
                            && max_udp_ord >= e.udp_ordinal.saturating_add(reorder_pkts)
                            && max_udp_sent_at.saturating_duration_since(e.sent_at)
                                >= reorder_time_thresh
                            && now.saturating_duration_since(e.last_retx_at) >= retx_cooldown
                    })
                    .map(|(&seq, _)| seq)
                    .collect();
                gap_seqs.sort_unstable();
                for seq in gap_seqs.into_iter().take(24) {
                    if let Some(e) = inf.map.get_mut(&seq) {
                        e.last_retx_at = now;
                        e.retries = e.retries.saturating_add(1);
                        fast_retransmit.push((
                            e.carrier_id,
                            e.frame.encoded_len() as u64,
                            e.retries,
                            e.frame.clone(),
                        ));
                    }
                }
            }
            self.inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
        }

        if !acked_entries.is_empty() {
            self.inner.tx_carrier_ready.notify_one();
        }

        let mut min_batch_rtt: HashMap<u32, (CarrierKind, Duration)> = HashMap::new();
        let mut min_p0_rtt: Option<Duration> = None;
        for e in acked_entries {
            let rtt = now.saturating_duration_since(e.sent_at);
            let len = e.frame.encoded_len() as u64;
            if e.carrier_kind == CarrierKind::TurboUdp && peer_ppm > 0 {
                // Split ACKed bytes into direct + FEC-recovered portions (conserving exact total
                // goodput `direct + fec == len`) so CC sees true wire loss without false throttling!
                let fec_part = (len * peer_ppm as u64) / 1_000_000;
                let direct_part = len.saturating_sub(fec_part);
                self.inner
                    .pool
                    .record_ack(e.carrier_id, direct_part, fec_part);
            } else {
                self.inner.pool.record_ack(e.carrier_id, len, 0);
            }
            if e.retries == 0 {
                min_batch_rtt
                    .entry(e.carrier_id)
                    .and_modify(|(_, prev)| {
                        if rtt < *prev {
                            *prev = rtt;
                        }
                    })
                    .or_insert((e.carrier_kind, rtt));
                if e.frame.priority == Priority::P0 {
                    min_p0_rtt = Some(min_p0_rtt.map_or(rtt, |prev| prev.min(rtt)));
                }
            }
        }
        for (cid, (kind, min_rtt)) in min_batch_rtt {
            self.inner.pool.record_ack_rtt(cid, kind, min_rtt);
        }
        if let Some(p0_rtt) = min_p0_rtt {
            let mut samples = self.inner.p0_rtt_samples.lock();
            if samples.len() >= 32 {
                samples.pop_front();
            }
            samples.push_back(p0_rtt.as_secs_f64() * 1000.0);
        }

        for (old_cid, len, retries, frame) in fast_retransmit {
            let prio = frame.priority;
            // Hybrid Active-ACK-gated fast-retransmit policy:
            // Keep first 2 fast-retries (`retries <= 2`) on actively-acking TurboUDP `hi`, then
            // escalate `retries >= 3` to StealthTCP (backed by our 320ms TCP->UDP escape hedge)!
            let udp_direct_target = (matches!(prio, Priority::P1 | Priority::P2)
                && retries <= 2
                && self
                    .inner
                    .pool
                    .is_udp_actively_acking(old_cid, udp_ack_silence)
                && self.is_carrier_ready_for(old_cid, CarrierKind::TurboUdp, Priority::P1))
            .then_some((old_cid, CarrierKind::TurboUdp));
            let picked = udp_direct_target.or_else(|| {
                self.inner
                    .pool
                    .pick_carrier_where(prio, len, Some(old_cid), |cid, k| {
                        self.is_carrier_ready_for(cid, k, prio)
                    })
                    .or_else(|| {
                        (prio != Priority::P2)
                            .then(|| {
                                self.inner
                                    .pool
                                    .pick_carrier_where(prio, len, None, |cid, k| {
                                        self.is_carrier_ready_for(cid, k, prio)
                                    })
                            })
                            .flatten()
                    })
                    .map(|(cid, k, _, _)| (cid, k))
            });
            if let Some((new_cid, new_kind)) = picked {
                let seq = frame.frame_seq;
                let send_res = if new_kind == CarrierKind::TurboUdp {
                    self.try_send_via_carrier_hi(new_cid, frame)
                } else {
                    self.try_send_via_carrier_queue(new_cid, frame)
                };
                match send_res {
                    Ok(()) => {
                        self.inner.fast_retransmits.fetch_add(1, Ordering::Relaxed);
                        if retries == 1 {
                            self.inner.pool.record_loss(old_cid, len);
                        } else {
                            self.inner.pool.release_inflight(old_cid, len);
                        }
                        {
                            let mut inf = self.inner.inflight.lock();
                            inf.reassign_carrier(seq, new_cid, new_kind);
                            if let Some(e) = inf.map.get_mut(&seq) {
                                if new_kind != CarrierKind::TurboUdp {
                                    e.udp_ordinal = 0;
                                }
                                e.last_retx_at = Instant::now();
                            }
                            self.inner
                                .udp_inflight_approx
                                .store(inf.udp_count, Ordering::Relaxed);
                        }
                        self.inner.pool.record_tx_tracked(new_cid, len, true);
                        self.inner.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                    }
                    Err((closed, returned)) => {
                        if closed {
                            self.inner.pool.release_inflight(old_cid, len);
                            let mut inf = self.inner.inflight.lock();
                            inf.remove(seq);
                            self.inner
                                .udp_inflight_approx
                                .store(inf.udp_count, Ordering::Relaxed);
                            drop(inf);
                            self.park_in_rescue(returned);
                            self.kill_carrier(new_cid);
                        } else {
                            // `hi` momentarily full: leave frame cleanly in `inflight` untouched
                            // (never reset retries via `rescue_lo` or inflate false loss!).
                            let mut inf = self.inner.inflight.lock();
                            if let Some(e) = inf.map.get_mut(&seq) {
                                e.retries = e.retries.saturating_sub(1);
                            }
                        }
                    }
                }
            } else {
                // No ready carrier: skip this ACK tick cleanly instead of parking in `rescue_lo`!
                let seq = frame.frame_seq;
                let mut inf = self.inner.inflight.lock();
                if let Some(e) = inf.map.get_mut(&seq) {
                    e.retries = e.retries.saturating_sub(1);
                }
            }
        }
    }

    async fn handle_data_frame(&self, frame: Frame) -> bool {
        match frame.frame_type {
            FrameType::OpenStream => {
                if self.inner.streams.contains_key(&frame.stream_id)
                    || self.inner.closed_streams.contains_key(&frame.stream_id)
                {
                    // Duplicate hedged/FEC OpenStream for active or already-closed stream: ACK & ignore!
                    return true;
                }
                let Ok(open) = OpenStreamPayload::decode(frame.payload) else {
                    return false;
                };
                let (rx_tx, rx_rx) = mpsc::unbounded_channel();
                let host_hint = match &open.target {
                    TargetAddr::Domain(d, _) => Some(d.clone()),
                    _ => None,
                };
                let state = Arc::new(StreamState {
                    reorder: tokio::sync::Mutex::new(StreamReorderBuffer::new(PER_STREAM_REORDER_MAX_BYTES)),
                    rx_tx: Mutex::new(Some(rx_tx.clone())),
                    rx_queued_bytes: AtomicUsize::new(0),
                    tx_closed: AtomicBool::new(false),
                    rx_closed: AtomicBool::new(false),
                    tx_stream_seq: AtomicU32::new(0),
                    tx_bytes_transferred: AtomicU64::new(0),
                    tx_max_stream_data: AtomicU64::new(STREAM_INITIAL_WINDOW),
                    rx_consumed_total: AtomicU64::new(0),
                    rx_advertised_max: AtomicU64::new(STREAM_INITIAL_WINDOW),
                    tx_window_waker: Mutex::new(None),
                    tx_window_notify: Notify::new(),
                    target_port: open.target.port(),
                    host_hint,
                });
                // Atomic DashMap entry claim eliminates TOCTOU race when dual-path raced
                // OpenStream copies arrive simultaneously on TCP and UDP carrier RX tasks!
                match self.inner.streams.entry(frame.stream_id) {
                    dashmap::mapref::entry::Entry::Occupied(_) => return true,
                    dashmap::mapref::entry::Entry::Vacant(v) => {
                        if self.inner.closed_streams.contains_key(&frame.stream_id) {
                            return true;
                        }
                        v.insert(state.clone());
                    }
                }
                if !open.initial_data.is_empty() {
                    state
                        .rx_queued_bytes
                        .fetch_add(open.initial_data.len(), Ordering::Relaxed);
                    let _ = rx_tx.send(open.initial_data);
                }
                // Replay any frames that arrived over a faster parallel carrier before OpenStream
                if let Some((_, (_, queued))) = self.inner.early_frames.remove(&frame.stream_id) {
                    for early in queued {
                        let _ = Box::pin(self.handle_data_frame(early)).await;
                    }
                }
                let stream = LocaStream {
                    session: self.clone(),
                    stream_id: frame.stream_id,
                    state,
                    rx_rx,
                    read_buf: Bytes::new(),
                };
                // Non-blocking try_send so carrier RX NEVER deadlocks on slow accept loop!
                if let Err(e) = self.inner.incoming_streams_tx.try_send(IncomingStream {
                    target: open.target,
                    stream,
                }) {
                    e.into_inner().stream.state.tx_closed.store(true, Ordering::SeqCst);
                    if let Some((_, st)) = self.inner.streams.remove(&frame.stream_id) {
                        st.close_rx();
                    }
                    return false;
                }
                true
            }
            FrameType::StreamData => {
                let Some(st) = self.inner.streams.get(&frame.stream_id).map(|r| r.clone()) else {
                    // Late in-flight frame for a closed/reset stream -> ACK cleanly so no permanent SACK hole forms!
                    if self.inner.closed_streams.contains_key(&frame.stream_id) {
                        return true;
                    }
                    // May have arrived ahead of OpenStream across parallel carriers; buffer boundedly!
                    if self.inner.early_frames.len() < 512 {
                        let mut entry = self
                            .inner
                            .early_frames
                            .entry(frame.stream_id)
                            .or_insert_with(|| (Instant::now(), Vec::new()));
                        if entry.1.len() < 512 {
                            entry.1.push(frame);
                            return true;
                        }
                    }
                    // Not accepted -> return false so sender does NOT receive a false ACK!
                    return false;
                };
                if st.rx_closed.load(Ordering::Relaxed) {
                    return true;
                }
                let mut rb = st.reorder.lock().await;
                let chunks = match rb.push(frame.stream_seq, frame.payload) {
                    Ok(chunks) => chunks,
                    Err(_) => {
                        let cnt = self
                            .inner
                            .reorder_limit_rejects
                            .fetch_add(1, Ordering::Relaxed)
                            + 1;
                        let stalled_too_long = rb
                            .head_stall()
                            .map(|(_, d)| d >= Duration::from_secs(12))
                            .unwrap_or(false);
                        if stalled_too_long {
                            tracing::warn!(
                                session_id = self.inner.session_id,
                                stream_id = frame.stream_id,
                                stream_seq = frame.stream_seq,
                                cnt,
                                "StreamReorderBuffer stalled >= 12s at cap; isolating & resetting wedged stream"
                            );
                            drop(rb);
                            st.close_rx();
                            self.inner.streams.remove(&frame.stream_id);
                            self.send_stream_rst(frame.stream_id, &st);
                            return true;
                        }
                        if cnt <= 10 || cnt % 100 == 0 {
                            tracing::warn!(
                                session_id = self.inner.session_id,
                                stream_id = frame.stream_id,
                                stream_seq = frame.stream_seq,
                                cnt,
                                "StreamReorderBuffer limit exceeded; withheld ACK"
                            );
                        }
                        // NEVER suicide the stream on temporary ECMP reorder pressure!
                        // Reject ONLY this future out-of-order frame (returning `false` withholds its ACK
                        // so the sender rescues/hedges the missing head naturally).
                        return false;
                    }
                };
                if frame.flags.has(FrameFlags::FIN) {
                    rb.set_fin(frame.stream_seq.wrapping_add(1));
                }
                let finished = rb.is_finished();
                let Some(tx) = st.rx_sender() else {
                    drop(rb);
                    if st.tx_closed.load(Ordering::Relaxed) {
                        self.inner.streams.remove(&frame.stream_id);
                    }
                    return true;
                };
                for chunk in chunks {
                    let clen = chunk.len();
                    let new_q = st.rx_queued_bytes.fetch_add(clen, Ordering::Relaxed) + clen;
                    if new_q > PER_STREAM_RX_MAX_BYTES {
                        self.inner.rx_cap_resets.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            session_id = self.inner.session_id,
                            stream_id = frame.stream_id,
                            rx_queued_bytes = new_q,
                            "PER_STREAM_RX_MAX_BYTES exceeded; resetting stream"
                        );
                        // Runaway unread stream exceeded 24MB cap: isolate & reset ONLY this stream
                        // without blocking the carrier RX loop or harming any other stream!
                        drop(rb);
                        st.close_rx();
                        self.inner.streams.remove(&frame.stream_id);
                        self.send_stream_rst(frame.stream_id, &st);
                        return true;
                    }
                    if tx.send(chunk).is_err() {
                        drop(rb);
                        st.close_rx();
                        self.inner.streams.remove(&frame.stream_id);
                        return true;
                    }
                }
                drop(rb);
                if finished {
                    st.close_rx();
                    if st.tx_closed.load(Ordering::Relaxed) {
                        self.inner.streams.remove(&frame.stream_id);
                        self.inner
                            .closed_streams
                            .insert(frame.stream_id, Instant::now());
                    }
                }
                true
            }
            FrameType::CloseStream => {
                if let Some(st) = self.inner.streams.get(&frame.stream_id).map(|r| r.clone()) {
                    let is_rst = frame.flags.has(FrameFlags::RST);
                    let finished = {
                        let mut rb = st.reorder.lock().await;
                        if is_rst {
                            true
                        } else {
                            rb.set_fin(frame.stream_seq);
                            rb.is_finished()
                        }
                    };
                    if finished {
                        st.close_rx();
                        if is_rst {
                            st.tx_closed.store(true, Ordering::SeqCst);
                            self.inner.streams.remove(&frame.stream_id);
                            self.mark_stream_closed_and_purge(frame.stream_id);
                        } else if st.tx_closed.load(Ordering::Relaxed) {
                            self.inner.streams.remove(&frame.stream_id);
                            self.inner
                                .closed_streams
                                .insert(frame.stream_id, Instant::now());
                        }
                    }
                }
                true
            }
            FrameType::Datagram => {
                if let Ok(open) = OpenStreamPayload::decode(frame.payload) {
                    let _ = self
                        .inner
                        .incoming_datagrams_tx
                        .try_send(LocaDatagram {
                            stream_id: frame.stream_id,
                            target: open.target,
                            payload: open.initial_data,
                        });
                }
                true
            }
            _ => true,
        }
    }

    async fn send_stream_chunk(&self, stream_id: u32, state: &StreamState, data: Bytes) -> Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            loop {
                if self.is_closed() || state.tx_closed.load(Ordering::Relaxed) {
                    return Err(ProtoError::SessionClosed);
                }
                let sent = state.tx_bytes_transferred.load(Ordering::Relaxed);
                let limit = state.tx_max_stream_data.load(Ordering::Relaxed);
                if sent < limit {
                    break;
                }
                // Register waiter BEFORE re-checking `tx_max_stream_data` to eliminate lost-wakeup race.
                let notified = state.tx_window_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.is_closed() || state.tx_closed.load(Ordering::Relaxed) {
                    return Err(ProtoError::SessionClosed);
                }
                if state.tx_bytes_transferred.load(Ordering::Relaxed)
                    < state.tx_max_stream_data.load(Ordering::Relaxed)
                {
                    break;
                }
                notified.await;
            }
            let end = (offset + MAX_PAYLOAD_LEN).min(data.len());
            let slice = data.slice(offset..end);
            let stream_seq = state.tx_stream_seq.fetch_add(1, Ordering::Relaxed);
            let transferred = state
                .tx_bytes_transferred
                .fetch_add(slice.len() as u64, Ordering::Relaxed);
            let prio = classify_traffic(
                stream_seq == 0,
                state.target_port,
                state.host_hint.as_deref(),
                &slice,
                transferred,
            );
            let frame_seq = self.alloc_frame_seq();
            let frame = Frame::new(
                FrameType::StreamData,
                prio,
                self.inner.session_id,
                stream_id,
                frame_seq,
                stream_seq,
                slice,
            );
            self.enqueue_frame(frame).await?;
            offset = end;
        }
        Ok(())
    }

    fn send_stream_rst(&self, stream_id: u32, st: &StreamState) {
        self.mark_stream_closed_and_purge(stream_id);
        if !st.tx_closed.swap(true, Ordering::SeqCst) {
            let frame_seq = self.alloc_frame_seq();
            let frame = Frame::new(
                FrameType::CloseStream,
                Priority::P0,
                self.inner.session_id,
                stream_id,
                frame_seq,
                st.tx_stream_seq.load(Ordering::Relaxed),
                Bytes::new(),
            )
            .with_flags(FrameFlags::new(FrameFlags::RST));
            self.inner.ctrl_reliable_queue.lock().push_back(frame);
            self.inner.tx_notify.notify_one();
        }
    }

    /// TCP half-close (write direction FIN): notifies remote peer without killing incoming response!
    fn shutdown_stream_tx(&self, stream_id: u32, st: &StreamState) {
        if !st.tx_closed.swap(true, Ordering::SeqCst) {
            let frame_seq = self.alloc_frame_seq();
            let frame = Frame::new(
                FrameType::CloseStream,
                Priority::P0,
                self.inner.session_id,
                stream_id,
                frame_seq,
                st.tx_stream_seq.load(Ordering::Relaxed),
                Bytes::new(),
            )
            .with_flags(FrameFlags::new(FrameFlags::FIN));
            self.inner.ctrl_reliable_queue.lock().push_back(frame);
            self.inner.tx_notify.notify_one();
        }
        if st.rx_closed.load(Ordering::Relaxed) {
            self.inner.streams.remove(&stream_id);
            self.inner
                .closed_streams
                .insert(stream_id, Instant::now());
        }
    }

    fn has_pending_tx_for_stream(&self, stream_id: u32) -> bool {
        let in_q = {
            let q = self.inner.tx_queue.lock();
            q.any(|f| f.stream_id == stream_id && f.frame_type == FrameType::StreamData)
        };
        if in_q {
            return true;
        }
        let in_rhi = self
            .inner
            .rescue_hi
            .lock()
            .values()
            .any(|f| f.stream_id == stream_id && f.frame_type == FrameType::StreamData);
        if in_rhi {
            return true;
        }
        let in_rlo = self
            .inner
            .rescue_lo
            .lock()
            .values()
            .any(|f| f.stream_id == stream_id && f.frame_type == FrameType::StreamData);
        if in_rlo {
            return true;
        }
        self.inner
            .inflight
            .lock()
            .map
            .values()
            .any(|e| e.frame.stream_id == stream_id && e.frame.frame_type == FrameType::StreamData)
    }

    /// Full stream teardown on `LocaStream::drop`: always removes from `streams` and closes `rx_tx`
    /// so zero tasks or memory ever leak.
    /// - If abandoning an unfinished inbound stream with no pending outbound data (e.g. browser/App
    ///   closed a live stream tab mid-download), sends `CloseStream(RST)` so the peer immediately
    ///   purges all stale queued frames for this stream!
    /// - If outbound data is still queued (e.g. handler wrote a final response and dropped), sends
    ///   graceful `CloseStream(FIN)` WITHOUT purging `tx_queue`/`inflight` so every byte is delivered!
    fn drop_stream(&self, stream_id: u32, st: &StreamState) {
        let was_rx_closed = st.rx_closed.load(Ordering::Relaxed);
        st.close_rx();
        self.inner.streams.remove(&stream_id);
        let was_tx_closed = st.tx_closed.swap(true, Ordering::SeqCst);
        if !was_tx_closed {
            let has_active_tx = st.tx_stream_seq.load(Ordering::Relaxed) > 0
                && self.has_pending_tx_for_stream(stream_id);
            let send_rst = !was_rx_closed && !has_active_tx;
            if send_rst {
                self.mark_stream_closed_and_purge(stream_id);
            } else {
                self.inner.closed_streams.insert(stream_id, Instant::now());
            }
            let frame_seq = self.alloc_frame_seq();
            let flag = if send_rst {
                FrameFlags::RST
            } else {
                FrameFlags::FIN
            };
            let frame = Frame::new(
                FrameType::CloseStream,
                Priority::P0,
                self.inner.session_id,
                stream_id,
                frame_seq,
                st.tx_stream_seq.load(Ordering::Relaxed),
                Bytes::new(),
            )
            .with_flags(FrameFlags::new(flag));
            self.inner.ctrl_reliable_queue.lock().push_back(frame);
            self.inner.tx_notify.notify_one();
        } else {
            self.inner
                .closed_streams
                .insert(stream_id, Instant::now());
        }
    }
}

/// Full-duplex logical stream over `LocaSession` implementing `AsyncRead` + `AsyncWrite`.
pub struct LocaStream {
    session: LocaSession,
    stream_id: u32,
    state: Arc<StreamState>,
    rx_rx: mpsc::UnboundedReceiver<Bytes>,
    read_buf: Bytes,
}

impl LocaStream {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Async convenience write with bounded backpressure.
    pub async fn write_bytes(&self, data: Bytes) -> Result<()> {
        self.session
            .send_stream_chunk(self.stream_id, &self.state, data)
            .await
    }

    pub async fn read_chunk(&mut self) -> Option<Bytes> {
        if !self.read_buf.is_empty() {
            return Some(std::mem::take(&mut self.read_buf));
        }
        let chunk = self.rx_rx.recv().await?;
        let clen = chunk.len();
        self.state
            .rx_queued_bytes
            .fetch_sub(clen, Ordering::Relaxed);
        self.session
            .maybe_send_window_update(self.stream_id, &self.state, clen);
        Some(chunk)
    }
}

impl Drop for LocaStream {
    fn drop(&mut self) {
        self.session.drop_stream(self.stream_id, &self.state);
    }
}

impl AsyncRead for LocaStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            let take = self.read_buf.split_to(n);
            buf.put_slice(&take);
            return Poll::Ready(Ok(()));
        }
        match self.rx_rx.poll_recv(cx) {
            Poll::Ready(Some(mut chunk)) => {
                let clen = chunk.len();
                self.state
                    .rx_queued_bytes
                    .fetch_sub(clen, Ordering::Relaxed);
                self.session
                    .maybe_send_window_update(self.stream_id, &self.state, clen);
                let n = chunk.len().min(buf.remaining());
                let take = chunk.split_to(n);
                buf.put_slice(&take);
                if !chunk.is_empty() {
                    self.read_buf = chunk;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for LocaStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.session.is_closed() || self.state.tx_closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "loca stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Per-stream RFC-9000-style receive window flow control: pause ONLY this stream when
        // remote peer stops reading, preventing a single paused video from starving other streams!
        let cur_transferred = self.state.tx_bytes_transferred.load(Ordering::Relaxed);
        let max_stream_data = self.state.tx_max_stream_data.load(Ordering::Relaxed);
        if cur_transferred >= max_stream_data {
            *self.state.tx_window_waker.lock() = Some(cx.waker().clone());
            // Re-check after registering waker to avoid lost wakeup race
            if self.state.tx_bytes_transferred.load(Ordering::Relaxed)
                >= self.state.tx_max_stream_data.load(Ordering::Relaxed)
            {
                return Poll::Pending;
            }
        }
        let avail_window = (self.state.tx_max_stream_data.load(Ordering::Relaxed)
            .saturating_sub(cur_transferred)) as usize;
        // Slice up to 32 * MAX_PAYLOAD_LEN (~38 KB) per poll_write for high-throughput batching
        let take = buf.len().min(MAX_PAYLOAD_LEN * 32).min(avail_window.max(1));
        let data = Bytes::copy_from_slice(&buf[..take]);
        let mut offset = 0usize;
        let mut queued = 0usize;
        while offset < data.len() {
            let end = (offset + MAX_PAYLOAD_LEN).min(data.len());
            let slice = data.slice(offset..end);
            let stream_seq = self.state.tx_stream_seq.load(Ordering::Relaxed);
            let transferred = self.state.tx_bytes_transferred.load(Ordering::Relaxed);
            let prio = classify_traffic(
                stream_seq == 0,
                self.state.target_port,
                self.state.host_hint.as_deref(),
                &slice,
                transferred,
            );
            let frame = Frame::new(
                FrameType::StreamData,
                prio,
                self.session.inner.session_id,
                self.stream_id,
                self.session.alloc_frame_seq(),
                stream_seq,
                slice.clone(),
            );
            if self
                .session
                .inner
                .tx_queue
                .lock()
                .push(prio, frame)
                .is_err()
            {
                if queued > 0 {
                    break;
                }
                // Register waker for instant microsecond wakeup as soon as dispatcher drains tx_queue!
                {
                    let mut wakers = self.session.inner.tx_space_wakers.lock();
                    if wakers.len() < 64 {
                        wakers.push(cx.waker().clone());
                    }
                }
                return Poll::Pending;
            }
            self.state.tx_stream_seq.fetch_add(1, Ordering::Relaxed);
            self.state
                .tx_bytes_transferred
                .fetch_add(slice.len() as u64, Ordering::Relaxed);
            queued += slice.len();
            offset = end;
        }
        if queued > 0 {
            self.session.inner.tx_notify.notify_one();
        }
        Poll::Ready(Ok(queued))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.session.shutdown_stream_tx(self.stream_id, &self.state);
        Poll::Ready(Ok(()))
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct MemCarrier {
        id: u32,
        kind: CarrierKind,
        created: Instant,
        tx: mpsc::Sender<Frame>,
        rx: tokio::sync::Mutex<mpsc::Receiver<Frame>>,
        closed: AtomicBool,
    }

    impl MemCarrier {
        fn pair(id: u32, kind: CarrierKind) -> (Arc<Self>, Arc<Self>) {
            let (tx_a, rx_b) = mpsc::channel(1024);
            let (tx_b, rx_a) = mpsc::channel(1024);
            let now = Instant::now();
            (
                Arc::new(Self {
                    id,
                    kind,
                    created: now,
                    tx: tx_a,
                    rx: tokio::sync::Mutex::new(rx_a),
                    closed: AtomicBool::new(false),
                }),
                Arc::new(Self {
                    id,
                    kind,
                    created: now,
                    tx: tx_b,
                    rx: tokio::sync::Mutex::new(rx_b),
                    closed: AtomicBool::new(false),
                }),
            )
        }
    }

    #[async_trait]
    impl Carrier for MemCarrier {
        fn id(&self) -> u32 {
            self.id
        }
        fn kind(&self) -> CarrierKind {
            self.kind
        }
        fn label(&self) -> String {
            format!("mem-{}", self.id)
        }
        fn created_at(&self) -> Instant {
            self.created
        }
        async fn send_frame(&self, frame: Frame) -> Result<()> {
            if self.closed.load(Ordering::Relaxed) {
                return Err(ProtoError::SessionClosed);
            }
            self.tx
                .send(frame)
                .await
                .map_err(|_| ProtoError::SessionClosed)
        }
        async fn recv_frame(&self) -> Result<Frame> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or(ProtoError::SessionClosed)
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn zero_disconnect_failover_from_udp_to_multi_tcp_preserves_exact_stream() {
        let (client, _, _) = LocaSession::new(
            0x1234,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x1234,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );

        let (c_udp, s_udp) = MemCarrier::pair(1, CarrierKind::TurboUdp);
        let (c_tcp1, s_tcp1) = MemCarrier::pair(2, CarrierKind::StealthTcp);
        let (c_tcp2, s_tcp2) = MemCarrier::pair(3, CarrierKind::StealthTcp);

        client.attach_carrier(c_udp.clone());
        client.attach_carrier(c_tcp1);
        client.attach_carrier(c_tcp2);

        server.attach_carrier(s_udp.clone());
        server.attach_carrier(s_tcp1);
        server.attach_carrier(s_tcp2);

        let payload: Vec<u8> = (0..120_000).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        // Server echo task
        let srv_task = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            assert_eq!(
                inc.target,
                TargetAddr::Domain("tiktok.com".into(), 443)
            );
            let mut received = Vec::with_capacity(expected.len());
            let mut buf = [0u8; 4096];
            while received.len() < expected.len() {
                let n = inc.stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            assert_eq!(received, expected);
            inc.stream.write_all(b"OK-ALL-RECEIVED").await.unwrap();
        });

        let mut stream = client
            .open_tcp_stream(TargetAddr::Domain("tiktok.com".into(), 443))
            .await
            .unwrap();

        // Send first half while UDP is alive
        stream.write_all(&payload[..50_000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // KILL UDP mid-stream (simulating sudden ISP UDP QoS blackout!)
        c_udp.close();
        s_udp.close();
        client.kill_carrier(1);
        server.kill_carrier(1);

        // Send remaining 70KB — MUST migrate seamlessly over StealthTcpPool with ZERO error!
        stream.write_all(&payload[50_000..]).await.unwrap();

        let mut ack_buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut ack_buf))
            .await
            .expect("failover stream read timed out")
            .unwrap();
        assert_eq!(&ack_buf[..n], b"OK-ALL-RECEIVED");
        tokio::time::timeout(Duration::from_secs(5), srv_task)
            .await
            .expect("server task timed out")
            .unwrap();
    }

    #[test]
    fn ack_tracker_handles_50k_frames_past_single_gap_without_false_ack() {
        let mut t = AckTracker::new();
        for seq in 1..=100 {
            t.record(seq);
        }
        // Drop seq = 101, then receive 50,000 subsequent frames (e.g. 200 Mbps cross-carrier burst!)
        for seq in 102..=50_101 {
            t.record(seq);
        }
        let ack = t.take_if_ready(true, 1, 0, 0).unwrap();
        assert_eq!(ack.cumulative_acked_seq, 100);
        assert!(!ack.acks_seq(101), "missing seq 101 must NEVER be falsely ACKed!");
        assert!(ack.acks_seq(50_101));
        assert_eq!(ack.ranges, vec![(102, 50_101)]);

        // Now missing seq 101 finally arrives -> cumulative collapses cleanly to 50_101!
        t.record(101);
        let ack2 = t.take_if_ready(true, 1, 0, 0).unwrap();
        assert_eq!(ack2.cumulative_acked_seq, 50_101);
        assert!(ack2.ranges.is_empty());
    }

    #[tokio::test]
    async fn paused_background_video_stream_never_deadlocks_new_stream_or_carriers() {
        let (client, _, _) = LocaSession::new(
            0x2222,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x2222,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, s_udp) = MemCarrier::pair(1, CarrierKind::TurboUdp);
        let (c_tcp, s_tcp) = MemCarrier::pair(2, CarrierKind::StealthTcp);
        client.attach_carrier(c_udp);
        client.attach_carrier(c_tcp);
        server.attach_carrier(s_udp);
        server.attach_carrier(s_tcp);

        // Open Stream A (simulating iOS paused HDR short-video socket that stops reading!)
        let _paused_stream_a = client
            .open_tcp_stream(TargetAddr::Domain("v16m-webapp.tiktokcdn-us.com".into(), 443))
            .await
            .unwrap();
        let mut srv_a = inc_streams.recv().await.unwrap().stream;

        // Server blasts 3 MB (2.5x old 1024-frame channel limit!) into paused Stream A
        let big = vec![0x5Au8; 3 * 1024 * 1024];
        srv_a.write_all(&big).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Immediately open Stream B (simulating swiping to next short video!)
        let mut stream_b = client
            .open_tcp_stream(TargetAddr::Domain("v19-webapp-prime.tiktok.com".into(), 443))
            .await
            .unwrap();
        let mut srv_b = tokio::time::timeout(Duration::from_secs(2), inc_streams.recv())
            .await
            .expect("Stream B open stalled behind paused Stream A!")
            .unwrap()
            .stream;

        srv_b.write_all(b"FAST-START-VIDEO-B").await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), stream_b.read(&mut buf))
            .await
            .expect("Stream B read deadlocked behind paused Stream A!")
            .unwrap();
        assert_eq!(&buf[..n], b"FAST-START-VIDEO-B");
        assert_eq!(client.telemetry().failover_count, 0);
    }

    #[tokio::test]
    async fn half_close_delivers_full_response_and_leaks_zero_streams() {
        let (client, _, _) = LocaSession::new(
            0x3333,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x3333,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, s_udp) = MemCarrier::pair(1, CarrierKind::TurboUdp);
        let (c_tcp, s_tcp) = MemCarrier::pair(2, CarrierKind::StealthTcp);
        client.attach_carrier(c_udp);
        client.attach_carrier(c_tcp);
        server.attach_carrier(s_udp);
        server.attach_carrier(s_tcp);

        let srv = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            let mut req = Vec::new();
            inc.stream.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"GET /ping HTTP/1.1");
            inc.stream.write_all(b"HTTP/1.1 200 OK").await.unwrap();
            inc.stream.shutdown().await.unwrap();
        });

        let mut s = client
            .open_tcp_stream(TargetAddr::Domain("webcast.tiktok.com".into(), 443))
            .await
            .unwrap();
        s.write_all(b"GET /ping HTTP/1.1").await.unwrap();
        s.shutdown().await.unwrap(); // TCP half-close!

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("half-close response timed out")
            .unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK");
        drop(s);
        srv.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(client.telemetry().active_streams, 0);
        assert_eq!(server.telemetry().active_streams, 0);
    }

    /// Reproduces China Unicom's signature asymmetric downlink UDP QoS blackhole
    /// (Client->Server UDP pings still arrive, while Server->Client UDP drops 100%):
    /// MUST deliver a brand-new stream + 100 KB response in < 1.5s via StealthTCP!
    #[tokio::test]
    async fn asymmetric_udp_downlink_blackhole_recovers_fast_via_tcp() {
        struct AsymmetricBlackholeCarrier {
            id: u32,
            created: Instant,
            tx: Option<mpsc::Sender<Frame>>, // None = silently drops 100% of outbound packets!
            rx: tokio::sync::Mutex<mpsc::Receiver<Frame>>,
            closed: AtomicBool,
        }

        #[async_trait]
        impl Carrier for AsymmetricBlackholeCarrier {
            fn id(&self) -> u32 {
                self.id
            }
            fn kind(&self) -> CarrierKind {
                CarrierKind::TurboUdp
            }
            fn label(&self) -> String {
                format!("asym-udp-{}", self.id)
            }
            fn created_at(&self) -> Instant {
                self.created
            }
            async fn send_frame(&self, frame: Frame) -> Result<()> {
                if self.closed.load(Ordering::Relaxed) {
                    return Err(ProtoError::SessionClosed);
                }
                if let Some(tx) = &self.tx {
                    let _ = tx.send(frame).await;
                }
                Ok(())
            }
            async fn recv_frame(&self) -> Result<Frame> {
                self.rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(ProtoError::SessionClosed)
            }
            fn close(&self) {
                self.closed.store(true, Ordering::SeqCst);
            }
        }

        let (client, _, _) = LocaSession::new(
            0x4444,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x4444,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );

        // Asymmetric UDP: Client->Server works, Server->Client silently drops 100%!
        let (c2s_tx, c2s_rx) = mpsc::channel(256);
        let (_s2c_tx, s2c_rx) = mpsc::channel(256);
        let c_udp = Arc::new(AsymmetricBlackholeCarrier {
            id: 1,
            created: Instant::now(),
            tx: Some(c2s_tx),
            rx: tokio::sync::Mutex::new(s2c_rx),
            closed: AtomicBool::new(false),
        });
        let s_udp = Arc::new(AsymmetricBlackholeCarrier {
            id: 1,
            created: Instant::now(),
            tx: None, // 100% downlink blackhole!
            rx: tokio::sync::Mutex::new(c2s_rx),
            closed: AtomicBool::new(false),
        });

        let (c_tcp1, s_tcp1) = MemCarrier::pair(2, CarrierKind::StealthTcp);
        let (c_tcp2, s_tcp2) = MemCarrier::pair(3, CarrierKind::StealthTcp);
        let (c_tcp3, s_tcp3) = MemCarrier::pair(4, CarrierKind::StealthTcp);
        client.attach_carrier(c_udp);
        client.attach_carrier(c_tcp1);
        client.attach_carrier(c_tcp2);
        client.attach_carrier(c_tcp3);
        server.attach_carrier(s_udp);
        server.attach_carrier(s_tcp1);
        server.attach_carrier(s_tcp2);
        server.attach_carrier(s_tcp3);

        let expected: Vec<u8> = (0..100_000).map(|i| (i % 239) as u8).collect();
        let expected_srv = expected.clone();
        let srv = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            let mut req = [0u8; 4];
            inc.stream.read_exact(&mut req).await.unwrap();
            inc.stream.write_all(&expected_srv).await.unwrap();
            inc.stream.shutdown().await.unwrap();
        });

        let t0 = Instant::now();
        let mut s = client
            .open_tcp_stream(TargetAddr::Domain("pull-flv-f1.tiktokcdn.com".into(), 443))
            .await
            .unwrap();
        s.write_all(b"LIVE").await.unwrap();
        let mut got = Vec::with_capacity(expected.len());
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut got))
            .await
            .expect("asymmetric UDP blackhole caused black-screen stall!")
            .unwrap();
        assert_eq!(got, expected);
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "recovery took {:?}, expected < 1.5s",
            t0.elapsed()
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn rescue_carrier_inflight_never_drops_frames_when_tx_queue_is_full() {
        let (session, _, _) = LocaSession::new(
            0x5555,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c99, _s99) = MemCarrier::pair(99, CarrierKind::TurboUdp);
        session.attach_carrier(c99);

        // 1. Simulate a stream missing stream_seq=0 while stream_seq=1..=3 arrive -> head stall!
        let _s = session
            .open_tcp_stream(TargetAddr::Domain("rr1---sn.googlevideo.com".into(), 443))
            .await
            .unwrap();
        let sid = _s.stream_id();
        for seq in 1..=3u32 {
            let f = Frame::new(
                FrameType::StreamData,
                Priority::P2,
                0x5555,
                sid,
                seq as u64 + 10,
                seq,
                Bytes::from_static(b"video-chunk"),
            );
            assert!(session.handle_data_frame(f).await);
        }

        // 2. Pre-fill tx_queue to capacity and inject 300 inflight frames on carrier 99, then kill it twice!
        for i in 0..TX_QUEUE_MAX_FRAMES {
            let f = Frame::new(
                FrameType::StreamData,
                Priority::P2,
                0x5555,
                sid,
                i as u64 + 1000,
                i as u32 + 10,
                Bytes::from_static(b"bulk"),
            );
            let _ = session.inner.tx_queue.lock().push(Priority::P2, f);
        }
        {
            let mut inf = session.inner.inflight.lock();
            let now = Instant::now();
            for i in 0..300u64 {
                let seq = 5000 + i;
                inf.insert(
                    seq,
                    InflightEntry {
                        frame: Frame::new(
                            FrameType::StreamData,
                            Priority::P2,
                            0x5555,
                            sid,
                            seq,
                            i as u32 + 2000,
                            Bytes::from_static(b"lost"),
                        ),
                        carrier_id: 99,
                        carrier_kind: CarrierKind::TurboUdp,
                        udp_ordinal: seq,
                        sent_at: now,
                        last_retx_at: now,
                        hedged: false,
                        retries: 0,
                    },
                );
            }
        }
        session.kill_carrier(99);
        // Second kill_carrier must be an idempotent no-op!
        session.kill_carrier(99);

        let diag = session.diagnostics();
        assert_eq!(diag.carrier_kills, 1, "kill_carrier must be idempotent");
        assert_eq!(diag.rescue_frames_total, 300);
        assert_eq!(
            diag.rescue_frames_dropped, 0,
            "zero-drop rescue_queue must NEVER drop frames even when tx_queue is saturated"
        );
        assert_eq!(diag.rescue_queue_len, 300);
        assert!(
            diag.stalled_streams
                .iter()
                .any(|s| s.stream_id == sid && s.reorder_buffered_bytes == 33),
            "expected stalled stream with 33 buffered bytes, got {:?}",
            diag.stalled_streams
        );
    }

    #[tokio::test]
    async fn tcp_stripe_bdp_cap_blocks_p2_but_allows_p0_and_drain_sends_migrate_hint() {
        let (session, _, _) = LocaSession::new(
            0x6666,
            SessionRole::Client,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let (c1, s1) = MemCarrier::pair(1, CarrierKind::StealthTcp);
        session.attach_carrier(c1);

        // Push inflight above BDP cap on TCP stripe 1 -> P2 must become unready via CarrierPool, P0 stays ready!
        let cap = session.inner.pool.carrier_bdp_cap_bytes(1);
        session.inner.pool.record_tx_tracked(1, cap + 1024, true);
        assert!(
            session
                .inner
                .pool
                .pick_carrier_where(Priority::P2, 1200, None, |cid, k| {
                    session.is_carrier_ready_for(cid, k, Priority::P2)
                })
                .is_none(),
            "TCP BDP cap must block P2 dispatch inside pick_carrier_where"
        );
        assert!(
            session
                .inner
                .pool
                .pick_carrier_where(Priority::P0, 1200, None, |cid, k| {
                    session.is_carrier_ready_for(cid, k, Priority::P0)
                })
                .is_some(),
            "TCP BDP cap must NEVER block P0 dispatch"
        );

        // drain_carrier_gracefully must emit FrameType::MigrateHint to the peer!
        session.drain_carrier_gracefully(1);
        let got = tokio::time::timeout(Duration::from_secs(2), s1.recv_frame())
            .await
            .expect("MigrateHint timed out")
            .unwrap();
        assert_eq!(got.frame_type, FrameType::MigrateHint);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_p2_tcp_bdp_dispatch_and_pool_writes_never_deadlock() {
        let (client, _, _) = LocaSession::new(
            0x7777,
            SessionRole::Client,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x7777,
            SessionRole::Server,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        for cid in 1..=3u32 {
            let (c, s) = MemCarrier::pair(cid, CarrierKind::StealthTcp);
            client.attach_carrier(c);
            server.attach_carrier(s);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut pool_writers = Vec::new();
        for w in 0..3u32 {
            let sess = client.clone();
            let stop_c = stop.clone();
            pool_writers.push(tokio::spawn(async move {
                let cid = (w % 3) + 1;
                while !stop_c.load(Ordering::Relaxed) {
                    sess.pool().record_rx(cid, 1200);
                    sess.pool().record_ack(cid, 600, 0);
                    sess.pool().record_rtt(cid, Duration::from_millis(120));
                    let _ = sess.pool().tick_health();
                    let _ = sess.diagnostics();
                    tokio::task::yield_now().await;
                }
            }));
        }

        let total_bytes = 2 * 1024 * 1024usize;
        let srv_task = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            let mut got = 0usize;
            let mut buf = vec![0u8; 32 * 1024];
            while got < total_bytes {
                let n = inc.stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });

        let payload = vec![0xABu8; 64 * 1024];
        let work = async {
            let mut stream = client
                .open_tcp_stream(TargetAddr::Domain("rr1---sn.googlevideo.com".into(), 443))
                .await
                .unwrap();
            let mut sent = 0usize;
            while sent < total_bytes {
                let chunk = (total_bytes - sent).min(payload.len());
                stream.write_all(&payload[..chunk]).await.unwrap();
                sent += chunk;
            }
            let got = srv_task.await.unwrap();
            assert_eq!(got, total_bytes);
        };

        tokio::time::timeout(Duration::from_secs(6), work)
            .await
            .expect("concurrent P2 TCP BDP dispatch deadlocked with CarrierPool writers!");

        stop.store(true, Ordering::SeqCst);
        for t in pool_writers {
            let _ = t.await;
        }
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn throttled_udp_never_receives_p2_even_when_tcp_bdp_is_full() {
        let (session, _, _) = LocaSession::new(
            0x8801,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (udp_c, _udp_s) = MemCarrier::pair(10, CarrierKind::TurboUdp);
        let (tcp1_c, _tcp1_s) = MemCarrier::pair(11, CarrierKind::StealthTcp);
        let (tcp2_c, _tcp2_s) = MemCarrier::pair(12, CarrierKind::StealthTcp);
        session.attach_carrier(udp_c);
        session.attach_carrier(tcp1_c);
        session.attach_carrier(tcp2_c);

        // Push UDP into sustained Throttled state (100% loss > 1500ms)
        for _ in 0..20 {
            session.pool().record_loss(10, 1200);
        }
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let _ = session.pool().tick_health();

        // Saturate both TCP stripes past their BDP caps
        let cap1 = session.pool().carrier_bdp_cap_bytes(11);
        let cap2 = session.pool().carrier_bdp_cap_bytes(12);
        session.pool().record_tx_tracked(11, cap1 + 4096, true);
        session.pool().record_tx_tracked(12, cap2 + 4096, true);

        let picked = session
            .pool()
            .pick_carrier_where(Priority::P2, 1200, None, |cid, k| {
                session.is_carrier_ready_for(cid, k, Priority::P2)
            });
        assert!(
            picked.is_none(),
            "Throttled UDP must NEVER receive P2 frames even when every TCP stripe is BDP-full; got {:?}",
            picked.map(|x| (x.0, x.1))
        );
        session.close();
    }

    #[tokio::test]
    async fn rescued_p2_frames_keep_p2_priority_and_respect_tcp_bdp_cap() {
        let (session, _, _) = LocaSession::new(
            0x8802,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (dead_udp, _s_udp) = MemCarrier::pair(20, CarrierKind::TurboUdp);
        let (tcp1, _s_tcp1) = MemCarrier::pair(21, CarrierKind::StealthTcp);
        session.attach_carrier(dead_udp);
        session.attach_carrier(tcp1);

        let st = session
            .open_tcp_stream(TargetAddr::Domain("rr1---sn.googlevideo.com".into(), 443))
            .await
            .unwrap();
        let sid = st.stream_id();
        {
            let mut inf = session.inner.inflight.lock();
            let now = Instant::now();
            inf.insert(
                9001,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P2,
                        0x8802,
                        sid,
                        9001,
                        50,
                        Bytes::from_static(b"bulk-video"),
                    ),
                    carrier_id: 20,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 1,
                    sent_at: now,
                    last_retx_at: now,
                    hedged: false,
                    retries: 0,
                },
            );
            inf.insert(
                9002,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P0,
                        0x8802,
                        sid,
                        9002,
                        0,
                        Bytes::from_static(b"api-p0"),
                    ),
                    carrier_id: 20,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 1,
                    sent_at: now,
                    last_retx_at: now,
                    hedged: false,
                    retries: 0,
                },
            );
        }
        // Saturate TCP stripe 21 past BDP cap so rescued P2 must wait in rescue_lo while P0 drains via rescue_hi!
        let cap = session.pool().carrier_bdp_cap_bytes(21);
        session.pool().record_tx_tracked(21, cap + 4096, true);
        // Kill dead_udp (20) so its inflight frames are rescued onto the remaining BDP-full TCP stripe 21
        session.kill_carrier(20);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            session.inner.rescue_hi.lock().is_empty(),
            "rescued P0 must drain immediately even when TCP BDP cap is full"
        );
        assert!(
            session.inner.rescue_lo.lock().contains_key(&9001),
            "rescued P2 must stay P2 in rescue_lo and respect TCP BDP cap"
        );
        assert_eq!(
            session.inner.rescue_lo.lock().get(&9001).unwrap().priority,
            Priority::P2
        );
        session.close();
    }

    #[tokio::test]
    async fn closed_stream_purges_inflight_and_acks_late_frames_without_sack_hole() {
        let (session, _, _) = LocaSession::new(
            0x8803,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (tcp1, _s1) = MemCarrier::pair(30, CarrierKind::StealthTcp);
        session.attach_carrier(tcp1);

        let st = session
            .open_tcp_stream(TargetAddr::Domain("rr2---sn.googlevideo.com".into(), 443))
            .await
            .unwrap();
        let sid = st.stream_id();
        {
            let mut inf = session.inner.inflight.lock();
            let now = Instant::now();
            for i in 0..10u64 {
                let seq = 8000 + i;
                let frame = Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    0x8803,
                    sid,
                    seq,
                    i as u32,
                    Bytes::from_static(b"zombie"),
                );
                let flen = frame.encoded_len() as u64;
                inf.insert(
                    seq,
                    InflightEntry {
                        frame,
                        carrier_id: 30,
                        carrier_kind: CarrierKind::StealthTcp,
                        udp_ordinal: 0,
                        sent_at: now,
                        last_retx_at: now,
                        hedged: false,
                        retries: 0,
                    },
                );
                session.pool().record_tx_tracked(30, flen, true);
            }
        }
        // Drop stream -> MUST purge all 10 zombie inflight frames and release carrier inflight_bytes!
        let inflight_before = session.inner.inflight.lock().map.len();
        assert_eq!(inflight_before, 10);
        drop(st);
        assert_eq!(session.inner.inflight.lock().map.len(), 0);
        assert_eq!(session.pool().carrier_inflight_bytes(30), 0);

        // Late frame arriving after stream closed MUST return true (ACKed cleanly, zero SACK hole!)
        let late = Frame::new(
            FrameType::StreamData,
            Priority::P2,
            0x8803,
            sid,
            9999,
            99,
            Bytes::from_static(b"late"),
        );
        assert!(session.handle_data_frame(late).await);
        session.close();
    }

    #[test]
    fn ack_tracker_never_drops_newest_ranges_under_3000_disjoint_gaps() {
        let mut t = AckTracker::new();
        for i in 1..=3000u64 {
            t.record(i * 2); // 2, 4, 6, ..., 6000 (all odd seqs missing -> 3000 disjoint gaps)
        }
        let ack = t.take_if_ready(true, 1, 0, 0).unwrap();
        assert_eq!(ack.cumulative_acked_seq, 0);
        assert!(!ack.acks_seq(1), "missing seq 1 must never be falsely ACKed");
        assert!(
            !ack.acks_seq(5999),
            "missing seq 5999 must never be falsely ACKed"
        );
        assert!(ack.acks_seq(6000), "newest seq 6000 must be ACKed");
        assert!(ack.acks_seq(5998), "newest seq 5998 must be ACKed");
        assert!(
            ack.acks_seq(5800),
            "recent seq 5800 must remain inside newest SACK window"
        );
    }

    #[tokio::test]
    async fn throttled_udp_cooldown_prevents_2s_flapping_oscillation() {
        let (session, _, _) = LocaSession::new(
            0x8804,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (udp_c, _udp_s) = MemCarrier::pair(40, CarrierKind::TurboUdp);
        let (tcp_c, _tcp_s) = MemCarrier::pair(41, CarrierKind::StealthTcp);
        session.attach_carrier(udp_c);
        session.attach_carrier(tcp_c);

        // Trigger sustained UDP throttling (> 1500ms)
        for _ in 0..20 {
            session.pool().record_loss(40, 1200);
        }
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let _ = session.pool().tick_health();
        let h1 = session
            .pool()
            .snapshot()
            .carriers
            .into_iter()
            .find(|c| c.id == 40)
            .unwrap()
            .health;
        assert_eq!(h1, crate::carrier::CarrierHealth::Throttled);

        // Wait past 2s CongestionController sample expiry -> MUST STILL be Throttled due to 5s cooldown!
        tokio::time::sleep(Duration::from_millis(2200)).await;
        let _ = session.pool().tick_health();
        let h2 = session
            .pool()
            .snapshot()
            .carriers
            .into_iter()
            .find(|c| c.id == 40)
            .unwrap()
            .health;
        assert_eq!(
            h2,
            crate::carrier::CarrierHealth::Throttled,
            "throttled UDP must stay on cooldown hysteresis instead of flapping back Active after 2s!"
        );
        session.close();
    }

    #[tokio::test]
    async fn udp_stays_active_for_p2_under_20pct_evening_peak_loss() {
        let (session, _, _) = LocaSession::new(
            0x8805,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (udp_c, _udp_s) = MemCarrier::pair(50, CarrierKind::TurboUdp);
        let (tcp_c, _tcp_s) = MemCarrier::pair(51, CarrierKind::StealthTcp);
        session.attach_carrier(udp_c);
        session.attach_carrier(tcp_c);

        for round in 0..18 {
            for i in 0..10 {
                if i < 2 {
                    session.pool().record_loss(50, 1200);
                } else {
                    session.pool().record_ack(50, 1200, 0);
                }
            }
            if round < 17 {
                tokio::time::sleep(Duration::from_millis(105)).await;
            }
        }
        let _ = session.pool().tick_health();
        let h = session
            .pool()
            .snapshot()
            .carriers
            .into_iter()
            .find(|c| c.id == 50)
            .unwrap()
            .health;
        assert_eq!(
            h,
            crate::carrier::CarrierHealth::Active,
            "20% evening-peak random loss must keep TurboUdp Active instead of jailing it"
        );
        let picked = session
            .pool()
            .pick_carrier_where(Priority::P2, 1200, None, |cid, k| {
                session.is_carrier_ready_for(cid, k, Priority::P2)
            })
            .expect("P2 carrier must be picked");
        assert_eq!(
            picked.0, 50,
            "TurboUdp must stay selected for P2 under 20% evening-peak loss"
        );
        session.close();
    }

    #[tokio::test]
    async fn stealth_tcp_delayed_bulk_ack_does_not_poison_srtt_to_multi_seconds() {
        let (session, _, _) = LocaSession::new(
            0x8806,
            SessionRole::Server,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let (tcp_c, _tcp_s) = MemCarrier::pair(60, CarrierKind::StealthTcp);
        session.attach_carrier(tcp_c);
        session.pool().record_rtt(60, Duration::from_millis(140));

        let stale_sent = Instant::now() - Duration::from_secs(15);
        {
            let mut inf = session.inner.inflight.lock();
            for seq in 1..=200u64 {
                inf.insert(
                    seq,
                    InflightEntry {
                        frame: Frame::new(
                            FrameType::StreamData,
                            Priority::P2,
                            0x8806,
                            1,
                            seq,
                            seq as u32,
                            Bytes::from_static(b"bulk"),
                        ),
                        carrier_id: 60,
                        carrier_kind: CarrierKind::StealthTcp,
                        udp_ordinal: 0,
                        sent_at: stale_sent,
                        last_retx_at: stale_sent,
                        hedged: false,
                        retries: 0,
                    },
                );
            }
        }
        let ack = AckPayload {
            cumulative_acked_seq: 200,
            largest_acked_seq: 200,
            carrier_id: 60,
            rx_loss_ppm: 0,
            rx_goodput_bps: 0,
            ranges: Vec::new(),
        };
        session.handle_ack(ack).await;

        let metrics = session
            .pool()
            .snapshot()
            .carriers
            .into_iter()
            .find(|c| c.id == 60)
            .unwrap();
        assert!(
            metrics.srtt_ms < 500.0,
            "delayed bulk TCP ACK must not poison srtt_ms; got {}",
            metrics.srtt_ms
        );
        assert_eq!(
            metrics.health,
            crate::carrier::CarrierHealth::Active,
            "StealthTcp must remain Active after delayed bulk ACK"
        );
        session.close();
    }

    #[tokio::test]
    async fn p2_does_not_spill_to_slow_tcp_while_active_udp_is_temporarily_busy() {
        let (session, _, _) = LocaSession::new(
            0x8807,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (udp_c, _udp_s) = MemCarrier::pair(70, CarrierKind::TurboUdp);
        let (tcp_c, _tcp_s) = MemCarrier::pair(71, CarrierKind::StealthTcp);
        session.attach_carrier(udp_c);
        session.attach_carrier(tcp_c);

        // Fresh P2 frame (exclude_id = None) must NOT spill to slow TCP while eligible UDP is temporarily busy
        let spilled = session
            .pool()
            .pick_carrier_where(Priority::P2, 1200, None, |cid, _| cid != 70);
        assert!(
            spilled.is_none(),
            "fresh P2 must not spill onto StealthTcp while eligible TurboUdp is active; got {:?}",
            spilled.map(|x| (x.0, x.1))
        );

        // ARQ healing (exclude_id = Some(70)) MUST still be able to use clean StealthTcp!
        let arq_pick = session
            .pool()
            .pick_carrier_where(Priority::P2, 1200, Some(70), |_, _| true)
            .expect("ARQ healing must fall back to StealthTcp when UDP is excluded");
        assert_eq!(arq_pick.0, 71);
        assert_eq!(arq_pick.1, CarrierKind::StealthTcp);
        session.close();
    }

    #[tokio::test]
    async fn stalled_reorder_buffer_at_cap_resets_only_wedged_stream_without_deadlocking_session() {
        let (session, _, _) = LocaSession::new(
            0x8808,
            SessionRole::Client,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let (tcp_c, tcp_s) = MemCarrier::pair(80, CarrierKind::StealthTcp);
        session.attach_carrier(tcp_c);

        let st_a = session
            .open_tcp_stream(TargetAddr::Domain("rr1---sn.googlevideo.com".into(), 443))
            .await
            .unwrap();
        let sid_a = st_a.stream_id();
        let st_b = session
            .open_tcp_stream(TargetAddr::Domain("webcast.tiktok.com".into(), 443))
            .await
            .unwrap();
        let sid_b = st_b.stream_id();

        // Replace stream A's reorder buffer with a small 1024B cap, fill it leaving seq 0 missing, and age gap > 12s
        {
            let state_a = session.inner.streams.get(&sid_a).unwrap().clone();
            let mut rb = state_a.reorder.lock().await;
            *rb = StreamReorderBuffer::new(1024);
            rb.push(1, Bytes::from(vec![0x11u8; 512])).unwrap();
            rb.push(2, Bytes::from(vec![0x22u8; 512])).unwrap();
            rb.force_gap_age(Duration::from_secs(15));
        }

        let overflowing = Frame::new(
            FrameType::StreamData,
            Priority::P2,
            0x8808,
            sid_a,
            500,
            3,
            Bytes::from(vec![0x33u8; 64]),
        );
        let acked = session.handle_data_frame(overflowing).await;
        assert!(acked, "wedged stream reset must return true so ACKs advance and TCP never deadlocks");
        assert!(
            !session.inner.streams.contains_key(&sid_a),
            "wedged stream A must be removed"
        );
        assert!(
            session.inner.closed_streams.contains_key(&sid_a),
            "wedged stream A must be marked closed"
        );
        assert!(
            session.inner.streams.contains_key(&sid_b),
            "healthy stream B must remain completely untouched"
        );

        // Verify CloseStream(RST) was emitted (or queued in ctrl_reliable_queue) for stream A
        let mut saw_rst = session
            .inner
            .ctrl_reliable_queue
            .lock()
            .iter()
            .any(|f| f.stream_id == sid_a && f.frame_type == FrameType::CloseStream && f.flags.has(FrameFlags::RST));
        if !saw_rst {
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if let Ok(Ok(f)) = tokio::time::timeout(Duration::from_millis(200), tcp_s.recv_frame()).await {
                    if f.stream_id == sid_a
                        && f.frame_type == FrameType::CloseStream
                        && f.flags.has(FrameFlags::RST)
                    {
                        saw_rst = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_rst, "CloseStream(RST) must be queued or sent for wedged stream A");
        session.close();
    }

    #[tokio::test]
    async fn zero_rtt_open_stream_piggybacks_initial_data_and_delivers_immediately() {
        let (client, _, _) = LocaSession::new(
            0x7101,
            SessionRole::Client,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x7101,
            SessionRole::Server,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (c_tcp, s_tcp) = MemCarrier::pair(1, CarrierKind::StealthTcp);
        client.attach_carrier(c_tcp);
        server.attach_carrier(s_tcp);

        let hello = Bytes::from_static(b"\x16\x03\x01\x00\x05HELLO-0RTT-CLIENTHELLO");
        let mut s_cli = client
            .open_tcp_stream_with_initial_data(
                TargetAddr::Domain("example.com".into(), 443),
                hello.clone(),
            )
            .await
            .unwrap();
        let mut inc = tokio::time::timeout(Duration::from_secs(2), inc_streams.recv())
            .await
            .expect("0-RTT OpenStream timed out")
            .unwrap();
        let mut buf = vec![0u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(2), inc.stream.read_exact(&mut buf))
            .await
            .expect("0-RTT initial_data read timed out")
            .unwrap();
        assert_eq!(&buf[..], &hello[..]);

        // Subsequent writes must still arrive cleanly in order after inline initial_data
        s_cli.write_all(b"-FOLLOWUP").await.unwrap();
        let mut buf2 = [0u8; 9];
        inc.stream.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"-FOLLOWUP");

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn per_stream_window_flow_control_backpressures_paused_stream_and_resumes_on_read() {
        let (client, _, _) = LocaSession::new(
            0x7102,
            SessionRole::Client,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x7102,
            SessionRole::Server,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (c_tcp, s_tcp) = MemCarrier::pair(1, CarrierKind::StealthTcp);
        client.attach_carrier(c_tcp);
        server.attach_carrier(s_tcp);

        let mut s_cli = client
            .open_tcp_stream(TargetAddr::Domain("stream.example.com".into(), 443))
            .await
            .unwrap();
        let mut s_srv = inc_streams.recv().await.unwrap().stream;

        // Try writing 6 MiB (> 4 MiB initial stream window) while client is NOT reading yet:
        // writer must cleanly backpressure at ~4 MiB without triggering rx_cap_resets!
        let payload = vec![0xA5u8; 6 * 1024 * 1024];
        let writer = tokio::spawn(async move {
            s_srv.write_all(&payload).await.unwrap();
            s_srv.shutdown().await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            !writer.is_finished(),
            "6 MiB write into unread stream must block on 4 MiB per-stream receive window"
        );
        assert_eq!(client.diagnostics().rx_cap_resets, 0);

        // Once client drains, WindowUpdate frames replenish credits and full 6 MiB completes!
        let mut got = Vec::with_capacity(6 * 1024 * 1024);
        tokio::time::timeout(Duration::from_secs(5), s_cli.read_to_end(&mut got))
            .await
            .expect("flow-controlled 6 MiB transfer timed out after reader resumed")
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got.len(), 6 * 1024 * 1024);
        assert!(got.iter().all(|&b| b == 0xA5));
        assert_eq!(client.diagnostics().rx_cap_resets, 0);

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn closed_stream_purges_queued_frames_from_tx_queue_immediately() {
        let (session, _, _) = LocaSession::new(
            0x7103,
            SessionRole::Server,
            ProtocolTuning::preset_evening_balanced(),
        );
        // No carriers attached -> queued frames remain parked inside tx_queue
        for seq in 0..20u32 {
            let f_old = Frame::new(
                FrameType::StreamData,
                Priority::P2,
                0x7103,
                101,
                session.alloc_frame_seq(),
                seq,
                Bytes::from(vec![0x11; 1024]),
            );
            session.inner.tx_queue.lock().push(Priority::P2, f_old).unwrap();
        }
        let f_new = Frame::new(
            FrameType::StreamData,
            Priority::P1,
            0x7103,
            202,
            session.alloc_frame_seq(),
            0,
            Bytes::from(vec![0x22; 1024]),
        );
        session.inner.tx_queue.lock().push(Priority::P1, f_new).unwrap();
        assert_eq!(session.inner.tx_queue.lock().len(), 21);

        session.mark_stream_closed_and_purge(101);
        assert_eq!(
            session.inner.tx_queue.lock().len(),
            1,
            "all 20 stale frames for closed stream 101 must be purged immediately, leaving stream 202 untouched"
        );
        session.close();
    }

    #[tokio::test]
    async fn zero_rtt_open_stream_handles_max_length_domain_and_overflow_initial_data() {
        let (client, _, _) = LocaSession::new(
            0x7104,
            SessionRole::Client,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x7104,
            SessionRole::Server,
            ProtocolTuning::preset_evening_balanced(),
        );
        let (c, s) = MemCarrier::pair(1, CarrierKind::StealthTcp);
        client.attach_carrier(c);
        server.attach_carrier(s);

        // 240-byte domain + 2048-byte initial payload must split cleanly without PayloadTooLarge
        let long_domain = format!("{}.example.com", "a".repeat(228));
        assert_eq!(long_domain.len(), 240);
        let init_payload: Vec<u8> = (0..2048).map(|i| (i % 251) as u8).collect();
        let mut s_cli = client
            .open_tcp_stream_with_initial_data(
                TargetAddr::Domain(long_domain.clone(), 443),
                Bytes::from(init_payload.clone()),
            )
            .await
            .expect("0-RTT open with 240-byte domain must not fail with PayloadTooLarge");
        s_cli.shutdown().await.unwrap();

        let mut inc = tokio::time::timeout(Duration::from_secs(3), inc_streams.recv())
            .await
            .expect("incoming stream timed out")
            .unwrap();
        assert_eq!(inc.target, TargetAddr::Domain(long_domain, 443));

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), inc.stream.read_to_end(&mut received))
            .await
            .expect("reading initial + overflow data timed out")
            .unwrap();
        assert_eq!(received, init_payload);

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn asymmetric_control_carrier_isolates_p2_and_survives_control_drop() {
        let (client, _, _) = LocaSession::new(
            0x7201,
            SessionRole::Client,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x7201,
            SessionRole::Server,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );

        let (ctrl_c, ctrl_s) = MemCarrier::pair(99, CarrierKind::StealthTcp);
        let (bulk1_c, bulk1_s) = MemCarrier::pair(1, CarrierKind::StealthTcp);
        let (bulk2_c, bulk2_s) = MemCarrier::pair(2, CarrierKind::StealthTcp);
        client.attach_carrier(ctrl_c);
        server.attach_carrier(ctrl_s);
        client.attach_carrier(bulk1_c);
        server.attach_carrier(bulk1_s);
        client.attach_carrier(bulk2_c);
        server.attach_carrier(bulk2_s);

        // Announce asymmetric ControlUplinkOnly role over the wire to the server
        client.announce_carrier_role(99, CarrierRole::ControlUplinkOnly);
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Verify server dynamically updated carrier 99's role via SessionCtrl
        let srv_snap = server.pool().snapshot();
        let srv_ctrl = srv_snap.carriers.iter().find(|c| c.id == 99).unwrap();
        assert_eq!(
            srv_ctrl.role,
            CarrierRole::ControlUplinkOnly,
            "server must update carrier role via SessionCtrl wire announcement"
        );

        // Verify Client prefers ControlUplinkOnly for P0 uplink & ACKs, while Server NEVER
        // spills P0, P1, P2 downlink data or reverse ACKs back onto ControlUplinkOnly!
        let p0_pick = client.pool().pick_carrier(Priority::P0, 128, None).unwrap();
        assert_eq!(p0_pick.0, 99, "Client P0 must prefer ControlUplinkOnly carrier");
        let ack_pick = client.pool().best_ack_carrier().unwrap();
        assert_eq!(ack_pick.0, 99, "Client ACKs must prefer ControlUplinkOnly carrier");
        let srv_ack_pick = server.pool().best_ack_carrier().unwrap();
        assert_ne!(
            srv_ack_pick.0, 99,
            "Server reverse ACKs must avoid ControlUplinkOnly when bidirectional carriers exist"
        );
        for prio in [Priority::P0, Priority::P1, Priority::P2] {
            for _ in 0..8 {
                let srv_pick = server.pool().pick_carrier(prio, 1200, None).unwrap();
                assert_ne!(
                    srv_pick.0, 99,
                    "Server {prio:?} downlink must NEVER spill onto ControlUplinkOnly carrier"
                );
            }
        }

        // Send 30 small P0 API/WebSocket-sized Server->Client responses across separate streams
        // (simulating TikTok Live room switching + WS gift bursts) and verify ZERO downlink bytes
        // leak onto ControlUplinkOnly carrier 99!
        let ctrl_tx_before_p0 = server
            .pool()
            .snapshot()
            .carriers
            .iter()
            .find(|c| c.id == 99)
            .unwrap()
            .tx_bytes;
        let small_resp = vec![0x77u8; 8 * 1024]; // 8 KiB each = 240 KiB total P0 responses
        for idx in 0..30u32 {
            let mut sc = client
                .open_tcp_stream(TargetAddr::Domain(format!("api-{idx}.example.com"), 443))
                .await
                .unwrap();
            let mut ss = tokio::time::timeout(Duration::from_secs(3), inc_streams.recv())
                .await
                .expect("api stream timed out")
                .unwrap()
                .stream;
            let payload = small_resp.clone();
            let w = tokio::spawn(async move {
                ss.write_all(&payload).await.unwrap();
                ss.shutdown().await.unwrap();
            });
            let mut buf = Vec::with_capacity(small_resp.len());
            tokio::time::timeout(Duration::from_secs(3), sc.read_to_end(&mut buf))
                .await
                .expect("api resp timed out")
                .unwrap();
            w.await.unwrap();
            assert_eq!(buf.len(), small_resp.len());
        }
        let ctrl_tx_after_p0 = server
            .pool()
            .snapshot()
            .carriers
            .iter()
            .find(|c| c.id == 99)
            .unwrap()
            .tx_bytes;
        assert!(
            ctrl_tx_after_p0.saturating_sub(ctrl_tx_before_p0) <= 2048,
            "Server P0 API/WS responses leaked onto ControlUplinkOnly carrier: delta={}B",
            ctrl_tx_after_p0.saturating_sub(ctrl_tx_before_p0)
        );

        // Stream 1.5 MiB server->client downlink (1 MiB P1 + 512 KiB P2), then kill CN2 control
        // carrier mid-stream and stream another 512 KiB -> zero-disconnect automatic fallback!
        let mut s_cli = client
            .open_tcp_stream(TargetAddr::Domain("media.example.com".into(), 443))
            .await
            .unwrap();
        let mut s_srv = tokio::time::timeout(Duration::from_secs(3), inc_streams.recv())
            .await
            .expect("incoming stream timed out")
            .unwrap()
            .stream;

        let part1 = vec![0x5Au8; 1536 * 1024];
        let part2 = vec![0xA5u8; 512 * 1024];
        let p1_clone = part1.clone();
        let p2_clone = part2.clone();
        let client_for_kill = client.clone();
        let writer = tokio::spawn(async move {
            s_srv.write_all(&p1_clone).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            client_for_kill.kill_carrier(99);
            s_srv.write_all(&p2_clone).await.unwrap();
            s_srv.shutdown().await.unwrap();
        });

        let mut got = Vec::with_capacity(part1.len() + part2.len());
        tokio::time::timeout(Duration::from_secs(6), s_cli.read_to_end(&mut got))
            .await
            .expect("asymmetric split + fallback transfer timed out")
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got.len(), part1.len() + part2.len());
        assert!(got[..part1.len()].iter().all(|&b| b == 0x5A));
        assert!(got[part1.len()..].iter().all(|&b| b == 0xA5));

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn server_control_uplink_only_never_starves_throttled_udp_when_no_primary_tcp() {
        let (server, _, _) = LocaSession::new(
            0x7202,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (ctrl_s, _ctrl_c) = MemCarrier::pair(99, CarrierKind::StealthTcp);
        let (udp_s, _udp_c) = MemCarrier::pair(50, CarrierKind::TurboUdp);
        server.attach_carrier(ctrl_s);
        server.attach_carrier(udp_s);
        server.pool().set_carrier_role(99, CarrierRole::ControlUplinkOnly);
        server.pool().record_rtt(99, Duration::from_millis(180));
        server.pool().record_rtt(50, Duration::from_millis(160));

        // Drive TurboUdp into sustained Throttled state while ControlUplinkOnly TCP is the ONLY TCP
        for _ in 0..40 {
            server.pool().record_loss(50, 1200);
        }
        server.pool().tick_health();

        let snap = server.pool().snapshot();
        assert!(
            !snap.udp_failover_active,
            "ControlUplinkOnly TCP must never count as a failover TCP stripe"
        );
        assert!(
            server
                .pool()
                .pick_race_partner(50, CarrierKind::TurboUdp, Priority::P0)
                .is_none(),
            "Server must never race P0 onto ControlUplinkOnly"
        );
        for prio in [Priority::P0, Priority::P1, Priority::P2] {
            let picked = server
                .pool()
                .pick_carrier(prio, 1200, None)
                .expect("TurboUdp must stay usable instead of starving when only ControlUplinkOnly TCP exists");
            assert_eq!(
                picked.0, 50,
                "Server {prio:?} must use TurboUdp (50) and never spill onto ControlUplinkOnly (99)"
            );
        }
        server.close();
    }

    #[tokio::test]
    async fn ordinal_fast_retransmit_heals_udp_drop_without_waiting_arq_or_bloating_tcp() {
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.fec.enabled = false; // isolate ordinal fast-retransmit
        let (session, _, _) = LocaSession::new(0x9901, SessionRole::Server, tuning);

        let (c_udp, _p_udp) = MemCarrier::pair(201, CarrierKind::TurboUdp);
        let (c_tcp, _p_tcp) = MemCarrier::pair(202, CarrierKind::StealthTcp);
        session.attach_carrier(c_udp);
        session.attach_carrier(c_tcp);
        session.pool().record_rtt(201, Duration::from_millis(160));
        session.pool().record_rtt(202, Duration::from_millis(220));

        // Seed 56 in-flight P2 frames on TurboUdp with monotonic udp_ordinal 1..=56
        let base_t = Instant::now() - Duration::from_millis(450);
        {
            let mut inf = session.inner.inflight.lock();
            for seq in 1..=56u64 {
                let sent_at = base_t + Duration::from_millis(seq * 5);
                let frame = Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    0x9901,
                    1,
                    seq,
                    seq as u32,
                    Bytes::from_static(b"video-chunk-data"),
                );
                inf.insert(
                    seq,
                    InflightEntry {
                        frame,
                        carrier_id: 201,
                        carrier_kind: CarrierKind::TurboUdp,
                        udp_ordinal: seq,
                        sent_at,
                        last_retx_at: sent_at,
                        hedged: false,
                        retries: 0,
                    },
                );
            }
            session
                .inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
        }

        // ACK frames 1 and 3..=56 (leaving seq 2 missing: gap of 54 ordinals >= 48 and 270ms >= 75ms!)
        let ack = AckPayload {
            cumulative_acked_seq: 1,
            largest_acked_seq: 56,
            carrier_id: 201,
            rx_loss_ppm: 0,
            rx_goodput_bps: 12_000_000,
            ranges: vec![(3, 56)],
        };
        session.handle_ack(ack).await;

        let diag = session.diagnostics();
        assert_eq!(
            diag.fast_retransmits, 1,
            "missing seq 2 must trigger RFC-9002 ordinal fast-retransmit immediately"
        );
        // Verify first P2 retry stayed on healthy TurboUDP (carrier 201) rather than polluting TCP 202!
        let retried_cid = session
            .inner
            .inflight
            .lock()
            .map
            .get(&2)
            .map(|e| e.carrier_id);
        assert_eq!(
            retried_cid,
            Some(201),
            "first P2 fast-retry must remain on healthy TurboUdp to avoid TCP bufferbloat"
        );

        session.close();
    }

    #[tokio::test]
    async fn p0_p1_dual_path_racing_dispatches_across_both_udp_and_tcp() {
        let (client, _, _) = LocaSession::new(
            0x9902,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, p_udp) = MemCarrier::pair(301, CarrierKind::TurboUdp);
        let (c_tcp, p_tcp) = MemCarrier::pair(302, CarrierKind::StealthTcp);
        client.attach_carrier(c_udp);
        client.attach_carrier(c_tcp);
        client.pool().record_rtt(301, Duration::from_millis(145));
        client.pool().record_rtt(302, Duration::from_millis(210));

        let _stream = client
            .open_tcp_stream_with_initial_data(
                TargetAddr::Domain("live.tiktok.com".into(), 443),
                Bytes::from_static(b"TLS-CLIENT-HELLO"),
            )
            .await
            .unwrap();

        // Both the UDP peer and the TCP peer must receive the raced OpenStream frame!
        let mut saw_udp = false;
        let mut saw_tcp = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (!saw_udp || !saw_tcp) {
            tokio::select! {
                Ok(f) = p_udp.recv_frame() => {
                    if f.frame_type == FrameType::OpenStream {
                        saw_udp = true;
                    }
                }
                Ok(f) = p_tcp.recv_frame() => {
                    if f.frame_type == FrameType::OpenStream {
                        saw_tcp = true;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
        assert!(
            saw_udp && saw_tcp,
            "P0 OpenStream must race across BOTH TurboUDP and StealthTCP (saw_udp={saw_udp}, saw_tcp={saw_tcp})"
        );
        assert!(client.telemetry().hedged_frames >= 1);

        client.close();
    }

    #[tokio::test]
    async fn concurrent_raced_open_stream_creates_exactly_one_incoming_stream() {
        let (client, _, _) = LocaSession::new(
            0x9903,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (server, mut inc_streams, _) = LocaSession::new(
            0x9903,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, s_udp) = MemCarrier::pair(311, CarrierKind::TurboUdp);
        let (c_tcp, s_tcp) = MemCarrier::pair(312, CarrierKind::StealthTcp);
        client.attach_carrier(c_udp);
        client.attach_carrier(c_tcp);
        server.attach_carrier(s_udp);
        server.attach_carrier(s_tcp);
        client.pool().record_rtt(311, Duration::from_millis(145));
        client.pool().record_rtt(312, Duration::from_millis(150));

        // Open 12 streams concurrently while P0 dual-path racing delivers duplicates over BOTH carriers
        let mut cli_streams = Vec::new();
        for i in 0..12u32 {
            let s = client
                .open_tcp_stream_with_initial_data(
                    TargetAddr::Domain(format!("room-{i}.tiktok.com"), 443),
                    Bytes::from_static(b"HELLO"),
                )
                .await
                .unwrap();
            cli_streams.push(s);
        }

        let mut accepted = Vec::new();
        for _ in 0..12 {
            let inc = tokio::time::timeout(Duration::from_secs(3), inc_streams.recv())
                .await
                .expect("expected incoming stream")
                .unwrap();
            accepted.push(inc);
        }
        // Wait briefly to confirm ZERO duplicate IncomingStreams are emitted for raced copies!
        let extra = tokio::time::timeout(Duration::from_millis(200), inc_streams.recv()).await;
        assert!(
            extra.is_err(),
            "raced dual-path OpenStream copies must NEVER spawn duplicate IncomingStreams"
        );
        assert_eq!(accepted.len(), 12);

        drop(cli_streams);
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn pulse_storm_degraded_udp_never_fails_over_to_slow_tcp() {
        let (session, _, _) = LocaSession::new(
            0x9904,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (udp_c, _udp_s) = MemCarrier::pair(401, CarrierKind::TurboUdp);
        let (tcp_c, _tcp_s) = MemCarrier::pair(402, CarrierKind::StealthTcp);
        session.attach_carrier(udp_c);
        session.attach_carrier(tcp_c);

        // Establish 150ms baseline, then hit a Nezha-style 1,100ms pulse wave (queue_delay > 85ms)
        session.pool().record_rtt(401, Duration::from_millis(150));
        session.pool().record_rtt(402, Duration::from_millis(160));
        for _ in 0..25 {
            session.pool().record_rtt(401, Duration::from_millis(1_100));
            session.pool().record_rtt(402, Duration::from_millis(1_600));
        }
        let _ = session.pool().tick_health();

        let snap = session.pool().snapshot();
        let udp_m = snap.carriers.iter().find(|c| c.id == 401).unwrap();
        assert_eq!(
            udp_m.health,
            crate::carrier::CarrierHealth::Degraded,
            "high queue delay should classify UDP as Degraded (not Throttled)"
        );
        assert!(
            !snap.udp_failover_active,
            "Degraded UDP under high-RTT pulse wave must NEVER fail over to slow TCP!"
        );
        assert_eq!(snap.active_engine, "TurboUDP + TCP Warm");
        assert_eq!(session.pool().active_udp_carrier_id(), Some(401));
        assert!(session.pool().is_udp_healthy_for_retx(401));

        session.close();
    }

    #[test]
    fn rotating_middle_sack_acknowledges_all_middle_band_frames_under_300_gaps() {
        let mut t = AckTracker::new();
        // Create 260 disjoint received ranges (even numbers 2, 4, ..., 520) -> exceeds MAX_ENCODED_RANGES (130)
        for i in 1..=260u64 {
            t.record(i * 2);
        }
        // Target a middle-band received frame (seq = 240, range index 119 -> previously omitted forever!)
        let mut acked_middle = false;
        for _ in 0..16 {
            let ack = t.take_if_ready(true, 1, 0, 0).unwrap();
            assert!(!ack.acks_seq(1), "missing seq 1 must never be falsely ACKed");
            assert!(ack.acks_seq(520), "newest seq 520 must always be ACKed");
            if ack.acks_seq(240) {
                acked_middle = true;
                break;
            }
        }
        assert!(
            acked_middle,
            "rotating middle SACK window must acknowledge middle-band received frames within a few flushes"
        );
    }

    #[tokio::test]
    async fn hi_lane_preemption_never_triggers_spurious_fast_retransmit_on_paced_lo_frames() {
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.fec.enabled = false;
        let (session, _, _) = LocaSession::new(0x9911, SessionRole::Server, tuning);

        let (c_udp, _p_udp) = MemCarrier::pair(251, CarrierKind::TurboUdp);
        session.attach_carrier(c_udp);
        session.pool().record_rtt(251, Duration::from_millis(160));

        // Simulate 40 P2 frames queued in `udp.lo` (udp_ordinal == 0, not yet departed NIC!)
        // plus 1 P1 frame (`seq = 100`) that preempted them via `udp.hi` (wire_ord = 100).
        let base_t = Instant::now() - Duration::from_millis(250);
        {
            let mut inf = session.inner.inflight.lock();
            for seq in 1..=40u64 {
                let frame = Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    0x9911,
                    1,
                    seq,
                    seq as u32,
                    Bytes::from_static(b"paced-lo"),
                );
                inf.insert(
                    seq,
                    InflightEntry {
                        frame,
                        carrier_id: 251,
                        carrier_kind: CarrierKind::TurboUdp,
                        udp_ordinal: 0,
                        sent_at: base_t,
                        last_retx_at: base_t,
                        hedged: false,
                        retries: 0,
                    },
                );
            }
            let hi_frame = Frame::new(
                FrameType::StreamData,
                Priority::P1,
                0x9911,
                2,
                100,
                1,
                Bytes::from_static(b"urgent-hi"),
            );
            inf.insert(
                100,
                InflightEntry {
                    frame: hi_frame,
                    carrier_id: 251,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 100,
                    sent_at: base_t + Duration::from_millis(120),
                    last_retx_at: base_t + Duration::from_millis(120),
                    hedged: false,
                    retries: 0,
                },
            );
            session
                .inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
        }

        // ACK ONLY the preempting `hi` frame (`seq = 100`) -> MUST NOT trigger any fast-retransmit
        // on the 40 `lo` frames still waiting in the pacer queue!
        let ack = AckPayload {
            cumulative_acked_seq: 0,
            largest_acked_seq: 100,
            carrier_id: 251,
            rx_loss_ppm: 0,
            rx_goodput_bps: 10_000_000,
            ranges: vec![(100, 100)],
        };
        session.handle_ack(ack).await;

        let diag = session.diagnostics();
        assert_eq!(
            diag.fast_retransmits, 0,
            "hi-lane preemption must NEVER trigger spurious fast-retransmit on queued lo-lane frames"
        );
        session.close();
    }

    #[tokio::test]
    async fn dual_path_ack_reaches_server_via_fast_udp_and_mirrors_on_tcp_when_gaps_exist() {
        let (session, _, _) = LocaSession::new(
            0x9912,
            SessionRole::Client,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, p_udp) = MemCarrier::pair(261, CarrierKind::TurboUdp);
        let (c_tcp, p_tcp) = MemCarrier::pair(262, CarrierKind::StealthTcp);
        session.attach_carrier(c_udp);
        session.attach_carrier(c_tcp);
        // Simulate bloated TCP (900ms) vs fast UDP (180ms) with 15% loss
        session.pool().record_rtt(261, Duration::from_millis(180));
        session.pool().record_rtt(262, Duration::from_millis(900));
        for _ in 0..3 {
            session.pool().record_loss(261, 1200);
        }
        for _ in 0..17 {
            session.pool().record_ack(261, 1200, 0);
        }

        // Record a SACK gap (seq 1 and seq 3 received, seq 2 missing) and flush ACK
        {
            let mut tracker = session.inner.ack_tracker.lock();
            tracker.record(1);
            tracker.record(3);
        }
        session.flush_ack(true).await;

        let mut got_udp_ack = false;
        let mut got_tcp_ack = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && (!got_udp_ack || !got_tcp_ack) {
            tokio::select! {
                Ok(f) = p_udp.recv_frame() => {
                    if f.frame_type == FrameType::Ack { got_udp_ack = true; }
                }
                Ok(f) = p_tcp.recv_frame() => {
                    if f.frame_type == FrameType::Ack { got_tcp_ack = true; }
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
        assert!(
            got_udp_ack && got_tcp_ack,
            "SACK with gaps must transmit on BOTH fast TurboUdp AND mirrored StealthTcp (udp={got_udp_ack}, tcp={got_tcp_ack})"
        );
        session.close();
    }

    #[tokio::test]
    async fn rack_tlp_adapts_reorder_window_under_normal_jitter_preventing_spurious_fast_retx() {
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.fec.enabled = false;
        let (session, _, _) = LocaSession::new(0x9913, SessionRole::Server, tuning);
        let (c_udp, _p_udp) = MemCarrier::pair(271, CarrierKind::TurboUdp);
        session.attach_carrier(c_udp);
        session.pool().record_rtt(271, Duration::from_millis(160));

        // Seed 200 in-flight P2 frames spaced 1ms apart (simulating 10 Mbps under ±20ms normal jitter)
        let base_t = Instant::now() - Duration::from_millis(400);
        {
            let mut inf = session.inner.inflight.lock();
            for seq in 1..=200u64 {
                let sent_at = base_t + Duration::from_millis(seq);
                let frame = Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    0x9913,
                    1,
                    seq,
                    seq as u32,
                    Bytes::from_static(b"jitter-pkt"),
                );
                inf.insert(
                    seq,
                    InflightEntry {
                        frame,
                        carrier_id: 271,
                        carrier_kind: CarrierKind::TurboUdp,
                        udp_ordinal: seq,
                        sent_at,
                        last_retx_at: sent_at,
                        hedged: false,
                        retries: 0,
                    },
                );
            }
            session
                .inner
                .udp_inflight_approx
                .store(inf.udp_count, Ordering::Relaxed);
        }

        // First ACK reports seq 120 arriving ahead of seq 10 (simulating normal jitter reordering),
        // then second ACK reports delayed seq 10 arriving 110 ordinals / 110ms out of order!
        session
            .handle_ack(AckPayload {
                cumulative_acked_seq: 0,
                largest_acked_seq: 120,
                carrier_id: 271,
                rx_loss_ppm: 0,
                rx_goodput_bps: 10_000_000,
                ranges: vec![(120, 120)],
            })
            .await;
        session
            .handle_ack(AckPayload {
                cumulative_acked_seq: 0,
                largest_acked_seq: 120,
                carrier_id: 271,
                rx_loss_ppm: 0,
                rx_goodput_bps: 10_000_000,
                ranges: vec![(10, 10)],
            })
            .await;
        let fast_before = session.diagnostics().fast_retransmits;

        // Now seq 195 arrives while seq 105 is still 90 packets / 90ms delayed by normal jitter ->
        // RACK-TLP adapted threshold (~130 pkts / ~145ms) MUST prevent spurious fast-retransmit!
        session
            .handle_ack(AckPayload {
                cumulative_acked_seq: 0,
                largest_acked_seq: 195,
                carrier_id: 271,
                rx_loss_ppm: 0,
                rx_goodput_bps: 10_000_000,
                ranges: vec![(195, 195)],
            })
            .await;
        assert_eq!(
            session.diagnostics().fast_retransmits,
            fast_before,
            "RACK-TLP adaptive reordering window must suppress spurious fast-retransmit on jitter-delayed seq 105"
        );
        session.close();
    }

    #[test]
    fn ack_tracker_advance_floor_collapses_zombie_closed_stream_gaps_instantly() {
        let mut t = AckTracker::new();
        t.record(1);
        // Simulate 300 zombie closed-stream gaps (even seqs 4..=602) plus live stream frames 1000..=1050
        for i in 2..=301u64 {
            t.record(i * 2);
        }
        for seq in 1000..=1050u64 {
            t.record(seq);
        }
        assert_eq!(t.cumulative_seq, 1);
        assert!(t.intervals.len() > 200);

        // Sender certifies oldest live frame_seq is 1000 -> floor = 999
        t.advance_floor(999);
        assert_eq!(
            t.cumulative_seq, 1050,
            "advancing floor past zombie gaps must collapse all zombie intervals and absorb contiguous live frames 1000..=1050"
        );
        assert!(
            t.intervals.is_empty(),
            "zero zombie gaps must remain after advance_floor"
        );
    }

    #[tokio::test]
    async fn stalled_tcp_frame_hedges_onto_live_udp_within_400ms_instead_of_waiting_4500ms() {
        let (session, _, _) = LocaSession::new(
            0x9914,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );
        let (c_udp, p_udp) = MemCarrier::pair(281, CarrierKind::TurboUdp);
        let (c_tcp, _p_tcp) = MemCarrier::pair(282, CarrierKind::StealthTcp);
        session.attach_carrier(c_udp);
        session.attach_carrier(c_tcp);
        session.pool().record_rtt(281, Duration::from_millis(160));
        session.pool().record_rtt(282, Duration::from_millis(220));

        let st = session
            .open_tcp_stream(TargetAddr::Domain("fsn1-speed.hetzner.com".into(), 443))
            .await
            .unwrap();
        let sid = st.stream_id();
        let stalled_at = Instant::now() - Duration::from_millis(400);
        {
            let mut inf = session.inner.inflight.lock();
            inf.insert(
                7777,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P2,
                        0x9914,
                        sid,
                        7777,
                        100,
                        Bytes::from_static(b"trapped-in-tcp-rto"),
                    ),
                    carrier_id: 282,
                    carrier_kind: CarrierKind::StealthTcp,
                    udp_ordinal: 0,
                    sent_at: stalled_at,
                    last_retx_at: stalled_at,
                    hedged: false,
                    retries: 0,
                },
            );
        }

        session.run_hedging_and_arq().await;

        let mut got_udp_hedge = false;
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if let Ok(Ok(f)) =
                tokio::time::timeout(Duration::from_millis(100), p_udp.recv_frame()).await
            {
                if f.frame_seq == 7777 && f.flags.has(FrameFlags::HEDGE) {
                    got_udp_hedge = true;
                    break;
                }
            }
        }
        assert!(
            got_udp_hedge,
            "stalled StealthTcp P2 frame must escape via TurboUdp hedge at ~320ms instead of waiting 4,500ms"
        );
        session.close();
    }

    #[tokio::test]
    async fn active_ack_gated_udp_retx_isolates_random_loss_from_tcp_and_escapes_blackhole() {
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.fec.enabled = false;
        let (session, _, _) = LocaSession::new(0x9915, SessionRole::Server, tuning);

        let (c_udp, mut p_udp) = MemCarrier::pair(291, CarrierKind::TurboUdp);
        let (c_tcp, mut p_tcp) = MemCarrier::pair(292, CarrierKind::StealthTcp);
        session.attach_carrier(c_udp);
        session.attach_carrier(c_tcp);
        session.pool().record_rtt(291, Duration::from_millis(160));
        session.pool().record_rtt(292, Duration::from_millis(180));

        // 1. Before any UDP ACK (`last_ack_at == None` -> simulates asymmetric UDP blackhole):
        //    `is_udp_actively_acking` MUST be false so retries immediately escape to StealthTcp!
        assert!(
            !session
                .pool()
                .is_udp_actively_acking(291, Duration::from_millis(900))
        );

        let old_ts = Instant::now() - Duration::from_secs(2);
        {
            let mut inf = session.inner.inflight.lock();
            inf.insert(
                8801,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P2,
                        0x9915,
                        1,
                        8801,
                        1,
                        Bytes::from_static(b"blackhole-escape"),
                    ),
                    carrier_id: 291,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 1,
                    sent_at: old_ts,
                    last_retx_at: old_ts,
                    hedged: false,
                    retries: 0,
                },
            );
        }
        session.run_hedging_and_arq().await;
        let f_tcp = tokio::time::timeout(Duration::from_millis(500), p_tcp.recv_frame())
            .await
            .expect("blackholed UDP frame must escape to TCP immediately")
            .unwrap();
        assert_eq!(f_tcp.frame_seq, 8801);

        // 2. Now prove TurboUDP is actively ACKing outbound data (`record_ack`):
        //    the 1st P2 ARQ retry (`retries == 0 -> 1`) MUST stay strictly on TurboUdp `hi`!
        session.pool().record_ack(291, 1200, 0);
        assert!(
            session
                .pool()
                .is_udp_actively_acking(291, Duration::from_millis(900))
        );
        {
            let mut inf = session.inner.inflight.lock();
            inf.insert(
                8802,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P2,
                        0x9915,
                        1,
                        8802,
                        2,
                        Bytes::from_static(b"stay-on-live-udp"),
                    ),
                    carrier_id: 291,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 2,
                    sent_at: old_ts,
                    last_retx_at: old_ts,
                    hedged: false,
                    retries: 0,
                },
            );
        }
        session.run_hedging_and_arq().await;
        let f_udp = tokio::time::timeout(Duration::from_millis(500), p_udp.recv_frame())
            .await
            .expect("actively-acking UDP P2 retry must stay strictly on TurboUdp hi")
            .unwrap();
        assert_eq!(f_udp.frame_seq, 8802);
        assert!(
            tokio::time::timeout(Duration::from_millis(120), p_tcp.recv_frame())
                .await
                .is_err(),
            "live-UDP P2 retry must NEVER spill onto lossy StealthTcp"
        );
        session.close();
    }

    #[tokio::test]
    async fn spurious_fast_retransmit_updates_rack_tlp_reordering_window() {
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.fec.enabled = false;
        let (session, _, _) = LocaSession::new(0x9916, SessionRole::Server, tuning);

        let (c_udp, _p_udp) = MemCarrier::pair(295, CarrierKind::TurboUdp);
        session.attach_carrier(c_udp);
        session.pool().record_rtt(295, Duration::from_millis(160));
        session.pool().record_ack(295, 1200, 0);

        let now = Instant::now();
        // Frame 1 departed at t0-120ms (ord=10), was falsely fast-retransmitted 20ms ago (`retries=1`).
        // Frame 2 departed at t0-20ms (ord=260) and was ALREADY ACKed (`prev_max_acked_ord = 260`).
        {
            let mut inf = session.inner.inflight.lock();
            inf.max_acked_udp_ord = 260;
            inf.max_acked_udp_sent_at = Some(now - Duration::from_millis(20));
            inf.insert(
                10,
                InflightEntry {
                    frame: Frame::new(
                        FrameType::StreamData,
                        Priority::P2,
                        0x9916,
                        1,
                        10,
                        10,
                        Bytes::from_static(b"jitter-delayed-original"),
                    ),
                    carrier_id: 295,
                    carrier_kind: CarrierKind::TurboUdp,
                    udp_ordinal: 10,
                    sent_at: now - Duration::from_millis(120),
                    last_retx_at: now - Duration::from_millis(20), // < 0.75 * 160ms = 120ms -> SPURIOUS!
                    hedged: false,
                    retries: 1,
                },
            );
        }

        // Now ACK for frame 10 arrives only 20ms after the retry -> proves original packet arrived!
        let ack = AckPayload {
            cumulative_acked_seq: 10,
            largest_acked_seq: 260,
            carrier_id: 295,
            rx_loss_ppm: 0,
            rx_goodput_bps: 6_000_000,
            ranges: vec![(260, 260)],
        };
        session.handle_ack(ack).await;

        let (obs_pkts, obs_ms) = {
            let inf = session.inner.inflight.lock();
            (inf.observed_reorder_pkts, inf.observed_reorder_ms)
        };
        assert!(
            obs_pkts >= 250,
            "spurious retx detection must ratchet observed_reorder_pkts >= 250; got {obs_pkts}"
        );
        assert!(
            obs_ms >= 100,
            "spurious retx detection must ratchet observed_reorder_ms >= 100ms; got {obs_ms}"
        );
        session.close();
    }
}
