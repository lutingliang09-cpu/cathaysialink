use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

/// Guard policy applied to an individual `--relay-map` forwarding rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayGuardPolicy {
    /// Plain bidirectional L4 TCP splice (no downlink-leak enforcement).
    None,
    /// Strict XHTTP asymmetric uplink guard (`@xhttp-uplink`):
    /// In real XHTTP split (`packet-up`/`stream-up` + `downloadSettings`), server-to-client (`s2c`)
    /// traffic on the uplink relay contains ONLY the initial TLS+REALITY handshake (~4-12 KiB) and
    /// tiny empty HTTP/2 `200 OK` / `WINDOW_UPDATE` frames — strictly smaller than `c2s` uploads.
    /// Any client that ignores `downloadSettings` (e.g. legacy Shadowrocket falling back to full
    /// tunnel over the premium relay) produces sustained `s2c >> c2s` excess debt and is reset
    /// immediately without false-positiving legitimate large uploads or rapid API bursts.
    XhttpUplink,
    /// CYL-Proto v2 `ControlUplinkOnly` guard (`@cyl-ctrl`):
    /// Tolerates bursts of P0 control/signaling responses while blocking bulk downlink spill.
    CylControl,
}

impl RelayGuardPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::XhttpUplink => "xhttp-uplink",
            Self::CylControl => "cyl-ctrl",
        }
    }
}

/// Tunable thresholds for a `RelayGuardPolicy`.
#[derive(Debug, Clone, Copy)]
pub struct GuardParams {
    /// Initial `s2c` bytes ignored for TLS 1.3 + REALITY cert chain + HTTP/2 SETTINGS.
    pub tls_grace_bytes: u64,
    /// Maximum negative credit accumulated from `c2s` uploads (prevents an earlier 500 MiB upload
    /// from granting unbounded allowance for a subsequent downlink leak on the same connection).
    pub max_c2s_credit_bytes: i64,
    /// Credit numerator/denominator per `c2s` byte (e.g. `3/2` = 1.5x credit per uploaded byte).
    pub c2s_credit_num: i64,
    pub c2s_credit_den: i64,
    /// Post-grace asymmetric `s2c` debt threshold that triggers immediate TCP RST disconnect.
    pub max_debt_bytes: i64,
    /// Tightened per-connection threshold applied to a client IP that repeatedly leaks smaller
    /// chunks across short-lived connections (NAT-safe: healthy sibling connections have debt <= 0).
    pub tightened_debt_bytes: i64,
    /// Minimum positive excess on a closing connection to count toward per-IP adaptive tightening.
    pub ip_excess_min_conn_debt: u64,
    /// 60-second cumulative positive leak excess from an IP that activates adaptive tightening.
    pub ip_tighten_trigger_bytes: u64,
    /// Duration for which adaptive tightening stays active on a leaking client IP.
    pub ip_tighten_duration: Duration,
}

impl GuardParams {
    pub fn for_policy(policy: RelayGuardPolicy, xhttp_max_s2c_kb_override: Option<u64>) -> Option<Self> {
        match policy {
            RelayGuardPolicy::None => None,
            RelayGuardPolicy::XhttpUplink => {
                let max_debt = xhttp_max_s2c_kb_override
                    .unwrap_or(256)
                    .clamp(64, 65536) as i64
                    * 1024;
                let tightened = (max_debt / 4).clamp(64 * 1024, max_debt);
                Some(Self {
                    tls_grace_bytes: 32 * 1024,
                    max_c2s_credit_bytes: 64 * 1024,
                    c2s_credit_num: 3,
                    c2s_credit_den: 2,
                    max_debt_bytes: max_debt,
                    tightened_debt_bytes: tightened,
                    ip_excess_min_conn_debt: 32 * 1024,
                    ip_tighten_trigger_bytes: (max_debt as u64).saturating_mul(2),
                    ip_tighten_duration: Duration::from_secs(120),
                })
            }
            RelayGuardPolicy::CylControl => Some(Self {
                tls_grace_bytes: 64 * 1024,
                max_c2s_credit_bytes: 256 * 1024,
                c2s_credit_num: 3,
                c2s_credit_den: 1,
                max_debt_bytes: 2 * 1024 * 1024,
                tightened_debt_bytes: 512 * 1024,
                ip_excess_min_conn_debt: 128 * 1024,
                ip_tighten_trigger_bytes: 4 * 1024 * 1024,
                ip_tighten_duration: Duration::from_secs(120),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayMapSpec {
    pub listen: String,
    pub upstream: String,
    pub guard: RelayGuardPolicy,
}

/// Parse `LISTEN=UPSTREAM[@GUARD]` where `@GUARD` is optional (`@xhttp-uplink`, `@uplink`,
/// `@cyl-ctrl`, or `@none`). Validates non-empty host and valid 1..=65535 port on both sides.
pub fn parse_relay_map_spec(raw: &str) -> anyhow::Result<RelayMapSpec> {
    let Some((listen, rest)) = raw.split_once('=') else {
        anyhow::bail!(
            "Invalid --relay-map '{raw}'; expected LISTEN=UPSTREAM[@xhttp-uplink|@cyl-ctrl|@none]"
        );
    };
    let listen = listen.trim();
    let rest = rest.trim();
    let (upstream, guard) = if let Some((up, tag)) = rest.rsplit_once('@') {
        let g = match tag.trim().to_ascii_lowercase().as_str() {
            "xhttp-uplink" | "xhttp" | "uplink" | "guard" => RelayGuardPolicy::XhttpUplink,
            "cyl-ctrl" | "ctrl" | "control" => RelayGuardPolicy::CylControl,
            "none" | "off" | "raw" => RelayGuardPolicy::None,
            other => anyhow::bail!(
                "Invalid relay guard tag '@{other}' in '{raw}'; expected @xhttp-uplink, @cyl-ctrl, or @none"
            ),
        };
        (up.trim(), g)
    } else {
        (rest, RelayGuardPolicy::None)
    };
    validate_host_port(listen, "listen", raw)?;
    validate_host_port(upstream, "upstream", raw)?;
    Ok(RelayMapSpec {
        listen: listen.to_string(),
        upstream: upstream.to_string(),
        guard,
    })
}

fn validate_host_port(ep: &str, label: &str, raw: &str) -> anyhow::Result<()> {
    let (host, port_str) = if let Some(rest) = ep.strip_prefix('[') {
        let Some((h, after)) = rest.split_once("]:") else {
            anyhow::bail!("Invalid --relay-map '{raw}'; IPv6 {label} must be [HOST]:PORT");
        };
        (h, after)
    } else {
        let Some((h, p)) = ep.rsplit_once(':') else {
            anyhow::bail!("Invalid --relay-map '{raw}'; {label} missing :PORT");
        };
        if h.contains(':') {
            anyhow::bail!("Invalid --relay-map '{raw}'; bare IPv6 {label} must be bracketed as [HOST]:PORT");
        }
        (h, p)
    };
    if host.trim().is_empty() {
        anyhow::bail!("Invalid --relay-map '{raw}'; {label} host must be non-empty");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid --relay-map '{raw}'; {label} port '{port_str}' must be 1..=65535"))?;
    if port == 0 {
        anyhow::bail!("Invalid --relay-map '{raw}'; {label} port must be >= 1");
    }
    Ok(())
}

/// Decision returned when the directional downlink-leak detector trips on an `s2c` read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeakVerdict {
    pub c2s_bytes: u64,
    pub s2c_bytes: u64,
    pub debt_bytes: i64,
    pub limit_bytes: i64,
    pub tightened: bool,
}

/// Per-connection bounded-credit directional asymmetry tracker.
///
/// Physics invariant for XHTTP split (`packet-up` / `stream-up` + `downloadSettings`):
/// - Initial `tls_grace_bytes` of `s2c` are free (TLS 1.3 + REALITY cert + HTTP/2 SETTINGS).
/// - Every `c2s` upload byte grants `c2s_credit_num / c2s_credit_den` credit (empirically calibrated
///   at `1.5x` because real Xray 26.12.22 `packet-up` tiny POSTs with `xPaddingBytes` measure
///   `s2c/c2s ≈ 0.65`), clamped to `[-max_c2s_credit_bytes, +inf)` so legitimate large uploads or
///   thousands of tiny padded POSTs stay at negative/zero debt, yet cannot accumulate unbounded
///   credit to mask a subsequent downlink leak on the same connection.
/// - Every post-grace `s2c` byte adds to `debt`. Once `debt >= active_limit` (256 KiB normal,
///   64 KiB when IP is tightened), the connection is definitively pulling downlink through the
///   premium uplink relay and is immediately terminated.
/// - Note on L4 encrypted boundary: simultaneous full-duplex traffic where `c2s >= (2/3) * s2c`
///   stays net-credited at L4 by design to guarantee zero false positives on legitimate bursts.
#[derive(Debug)]
pub struct DirectionalDebtGuard {
    params: GuardParams,
    active_limit: i64,
    tightened: bool,
    c2s_bytes: AtomicU64,
    s2c_bytes: AtomicU64,
    /// Signed bounded debt; updated lock-free by both halves.
    debt: AtomicI64,
}

impl DirectionalDebtGuard {
    pub fn new(params: GuardParams, tightened: bool) -> Self {
        let active_limit = if tightened {
            params.tightened_debt_bytes
        } else {
            params.max_debt_bytes
        };
        Self {
            params,
            active_limit,
            tightened,
            c2s_bytes: AtomicU64::new(0),
            s2c_bytes: AtomicU64::new(0),
            debt: AtomicI64::new(0),
        }
    }

    /// Record `n` bytes forwarded from client -> upstream (uplink).
    pub fn on_c2s(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.c2s_bytes.fetch_add(n, Ordering::Relaxed);
        let credit = ((n as i128 * self.params.c2s_credit_num as i128)
            / self.params.c2s_credit_den as i128)
            .min(i64::MAX as i128) as i64;
        let floor = -self.params.max_c2s_credit_bytes;
        let _ = self
            .debt
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(credit).max(floor))
            });
    }

    /// Inspect `n` bytes about to be forwarded from upstream -> client (downlink).
    /// Returns `Err(LeakVerdict)` BEFORE forwarding if the downlink-leak threshold is breached.
    pub fn on_s2c(&self, n: u64) -> Result<(), LeakVerdict> {
        if n == 0 {
            return Ok(());
        }
        let prev_s2c = self.s2c_bytes.fetch_add(n, Ordering::Relaxed);
        let new_s2c = prev_s2c.saturating_add(n);
        if new_s2c <= self.params.tls_grace_bytes {
            return Ok(());
        }
        let chargeable = if prev_s2c < self.params.tls_grace_bytes {
            new_s2c - self.params.tls_grace_bytes
        } else {
            n
        };
        let new_debt = self
            .debt
            .fetch_add(chargeable.min(i64::MAX as u64) as i64, Ordering::Relaxed)
            .saturating_add(chargeable.min(i64::MAX as u64) as i64);

        if new_debt >= self.active_limit {
            return Err(LeakVerdict {
                c2s_bytes: self.c2s_bytes.load(Ordering::Relaxed),
                s2c_bytes: new_s2c,
                debt_bytes: new_debt,
                limit_bytes: self.active_limit,
                tightened: self.tightened,
            });
        }
        Ok(())
    }

    /// Roll back `n` bytes from `s2c`/`debt` if `write_all` to the client failed after `on_s2c`
    /// passed, preventing unforwarded bytes from inflating `ClosedClean.final_debt`.
    pub fn rollback_unforwarded_s2c(&self, n: u64) {
        if n == 0 {
            return;
        }
        let prev = self.s2c_bytes.fetch_sub(n, Ordering::Relaxed);
        let after = prev.saturating_sub(n);
        if prev <= self.params.tls_grace_bytes {
            return;
        }
        let uncharged = prev - after.max(self.params.tls_grace_bytes);
        if uncharged > 0 {
            let floor = -self.params.max_c2s_credit_bytes;
            let dec = uncharged.min(i64::MAX as u64) as i64;
            let _ = self
                .debt
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_sub(dec).max(floor))
                });
        }
    }

    pub fn current_positive_debt(&self) -> u64 {
        self.debt.load(Ordering::Relaxed).max(0) as u64
    }

    #[cfg(test)]
    pub fn snapshot(&self) -> (u64, u64, i64) {
        (
            self.c2s_bytes.load(Ordering::Relaxed),
            self.s2c_bytes.load(Ordering::Relaxed),
            self.debt.load(Ordering::Relaxed),
        )
    }
}

/// Per-source-IP 60-second rolling tracker for adaptive tightening (NAT-safe).
/// Only records connections with positive downlink-leak debt (`>= ip_excess_min_conn_debt`), so
/// healthy split clients behind the same office NAT contribute zero debt and stay unaffected.
#[derive(Debug, Default)]
struct IpRollingWindow {
    samples: VecDeque<(Instant, u64)>,
    rolling_excess: u64,
    tightened_until: Option<Instant>,
    total_blocks: u64,
    last_seen: Option<Instant>,
}

const MAX_TRACKED_IPS: usize = 65_536;
const MAX_SAMPLES_PER_IP: usize = 256;

pub struct IpLeakTracker {
    entries: DashMap<IpAddr, Mutex<IpRollingWindow>>,
}

impl IpLeakTracker {
    pub fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    pub fn is_tightened(&self, ip: IpAddr, now: Instant) -> bool {
        let Some(entry) = self.entries.get(&ip) else {
            return false;
        };
        let guard = entry.value().lock();
        guard.tightened_until.map(|u| now < u).unwrap_or(false)
    }

    /// Record positive leak excess from a closed or blocked connection. Returns `true` if the IP
    /// is now in adaptive tightened mode. Bounded to `MAX_TRACKED_IPS` to prevent memory growth
    /// under distributed scanner floods.
    pub fn record_excess(
        &self,
        ip: IpAddr,
        excess_bytes: u64,
        was_blocked: bool,
        params: &GuardParams,
        now: Instant,
    ) -> bool {
        if !was_blocked && excess_bytes < params.ip_excess_min_conn_debt {
            return self.is_tightened(ip, now);
        }
        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_TRACKED_IPS {
            self.prune_stale(now);
            if self.entries.len() >= MAX_TRACKED_IPS {
                return false;
            }
        }
        let entry = self
            .entries
            .entry(ip)
            .or_insert_with(|| Mutex::new(IpRollingWindow::default()));
        let mut w = entry.value().lock();
        w.last_seen = Some(now);
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        while let Some(&(ts, amt)) = w.samples.front() {
            if ts < cutoff {
                w.samples.pop_front();
                w.rolling_excess = w.rolling_excess.saturating_sub(amt);
            } else {
                break;
            }
        }
        if w.samples.len() >= MAX_SAMPLES_PER_IP {
            if let Some((_, old_amt)) = w.samples.pop_front() {
                w.rolling_excess = w.rolling_excess.saturating_sub(old_amt);
            }
        }
        w.samples.push_back((now, excess_bytes));
        w.rolling_excess = w.rolling_excess.saturating_add(excess_bytes);
        if was_blocked {
            w.total_blocks = w.total_blocks.saturating_add(1);
        }
        if w.rolling_excess >= params.ip_tighten_trigger_bytes {
            w.tightened_until = Some(now + params.ip_tighten_duration);
        }
        w.tightened_until.map(|u| now < u).unwrap_or(false)
    }

    pub fn prune_stale(&self, now: Instant) {
        self.entries.retain(|_, v| {
            let w = v.lock();
            let active_tight = w.tightened_until.map(|u| now < u).unwrap_or(false);
            let recent = w
                .last_seen
                .map(|t| now.saturating_duration_since(t) < Duration::from_secs(300))
                .unwrap_or(false);
            active_tight || recent
        });
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LeakBlockRecord {
    pub ts_unix: u64,
    pub peer_ip: String,
    pub c2s_bytes: u64,
    pub s2c_bytes: u64,
    pub debt_bytes: i64,
    pub limit_bytes: i64,
    pub tightened: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelayMappingSnapshot {
    pub listen: String,
    pub upstream: String,
    pub guard: RelayGuardPolicy,
    pub active_conns: usize,
    pub total_conns: u64,
    pub c2s_bytes: u64,
    pub s2c_bytes: u64,
    pub leak_blocks: u64,
    pub recent_blocks: Vec<LeakBlockRecord>,
}

pub struct RelayMappingStats {
    pub spec: RelayMapSpec,
    pub active_conns: AtomicUsize,
    pub total_conns: AtomicU64,
    pub c2s_bytes: AtomicU64,
    pub s2c_bytes: AtomicU64,
    pub leak_blocks: AtomicU64,
    pub recent_blocks: Mutex<VecDeque<LeakBlockRecord>>,
}

impl RelayMappingStats {
    pub fn new(spec: RelayMapSpec) -> Self {
        Self {
            spec,
            active_conns: AtomicUsize::new(0),
            total_conns: AtomicU64::new(0),
            c2s_bytes: AtomicU64::new(0),
            s2c_bytes: AtomicU64::new(0),
            leak_blocks: AtomicU64::new(0),
            recent_blocks: Mutex::new(VecDeque::with_capacity(32)),
        }
    }

    fn record_block(&self, peer_ip: IpAddr, v: LeakVerdict) {
        self.leak_blocks.fetch_add(1, Ordering::Relaxed);
        let ts_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut q = self.recent_blocks.lock();
        if q.len() >= 32 {
            q.pop_front();
        }
        q.push_back(LeakBlockRecord {
            ts_unix,
            peer_ip: peer_ip.to_string(),
            c2s_bytes: v.c2s_bytes,
            s2c_bytes: v.s2c_bytes,
            debt_bytes: v.debt_bytes,
            limit_bytes: v.limit_bytes,
            tightened: v.tightened,
        });
    }

    pub fn snapshot(&self) -> RelayMappingSnapshot {
        RelayMappingSnapshot {
            listen: self.spec.listen.clone(),
            upstream: self.spec.upstream.clone(),
            guard: self.spec.guard,
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            c2s_bytes: self.c2s_bytes.load(Ordering::Relaxed),
            s2c_bytes: self.s2c_bytes.load(Ordering::Relaxed),
            leak_blocks: self.leak_blocks.load(Ordering::Relaxed),
            recent_blocks: self.recent_blocks.lock().iter().cloned().collect(),
        }
    }
}

fn configure_relay_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = SockRef::from(stream);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(25))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&ka);
}

fn send_rst_on_drop(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let _ = sock.set_linger(Some(Duration::ZERO));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayConnOutcome {
    ClosedClean { c2s: u64, s2c: u64, final_debt: u64 },
    BlockedLeak(LeakVerdict),
}

/// Bidirectional TCP splice with optional zero-false-positive downlink-leak guard.
/// When a leak is detected on `s2c`, the offending chunk is NOT forwarded, both halves abort
/// immediately, and the client socket is reset (`SO_LINGER(0)`) so broken clients (e.g. legacy
/// Shadowrocket ignoring XHTTP `downloadSettings`) fail fast instead of draining the premium relay.
pub async fn splice_connection_guarded(
    inbound: TcpStream,
    outbound: TcpStream,
    guard: Option<Arc<DirectionalDebtGuard>>,
    stats: Arc<RelayMappingStats>,
) -> RelayConnOutcome {
    configure_relay_tcp_socket(&inbound);
    configure_relay_tcp_socket(&outbound);

    let (mut in_r, mut in_w) = inbound.into_split();
    let (mut out_r, mut out_w) = outbound.into_split();

    let abort = Arc::new(AtomicBool::new(false));
    let leak_verdict: Arc<Mutex<Option<LeakVerdict>>> = Arc::new(Mutex::new(None));

    let c2s_total = Arc::new(AtomicU64::new(0));
    let s2c_total = Arc::new(AtomicU64::new(0));

    let abort_up = abort.clone();
    let guard_up = guard.clone();
    let stats_up = stats.clone();
    let c2s_up = c2s_total.clone();

    let abort_dn = abort.clone();
    let guard_dn = guard.clone();
    let stats_dn = stats.clone();
    let s2c_dn = s2c_total.clone();
    let verdict_dn = leak_verdict.clone();

    let up_fut = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if abort_up.load(Ordering::Acquire) {
                break;
            }
            match in_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = out_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if abort_up.load(Ordering::Acquire) {
                        break;
                    }
                    if out_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let n64 = n as u64;
                    c2s_up.fetch_add(n64, Ordering::Relaxed);
                    stats_up.c2s_bytes.fetch_add(n64, Ordering::Relaxed);
                    if let Some(g) = &guard_up {
                        g.on_c2s(n64);
                    }
                }
                Err(_) => break,
            }
        }
        (in_r, out_w)
    };

    let dn_fut = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if abort_dn.load(Ordering::Acquire) {
                break;
            }
            match out_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = in_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let n64 = n as u64;
                    if let Some(g) = &guard_dn {
                        if let Err(v) = g.on_s2c(n64) {
                            *verdict_dn.lock() = Some(v);
                            abort_dn.store(true, Ordering::Release);
                            break;
                        }
                    }
                    if in_w.write_all(&buf[..n]).await.is_err() {
                        if let Some(g) = &guard_dn {
                            g.rollback_unforwarded_s2c(n64);
                        }
                        break;
                    }
                    s2c_dn.fetch_add(n64, Ordering::Relaxed);
                    stats_dn.s2c_bytes.fetch_add(n64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
        (out_r, in_w)
    };

    // Race cancellation cleanly: if downlink detects a leak, stop waiting on client uplink read!
    tokio::pin!(up_fut);
    tokio::pin!(dn_fut);

    let mut up_parts = None;
    let mut dn_parts = None;

    tokio::select! {
        res = &mut dn_fut => {
            dn_parts = Some(res);
            if abort.load(Ordering::Acquire) {
                // Leak detected: don't block waiting for idle client read; drop & RST immediately.
            } else {
                // Normal server EOF: wait briefly for client half-close to finish cleanly.
                if let Ok(u) = tokio::time::timeout(Duration::from_secs(5), &mut up_fut).await {
                    up_parts = Some(u);
                }
            }
        }
        res = &mut up_fut => {
            up_parts = Some(res);
            if !abort.load(Ordering::Acquire) {
                if let Ok(d) = tokio::time::timeout(Duration::from_secs(15), &mut dn_fut).await {
                    dn_parts = Some(d);
                }
            }
        }
    }

    if let Some(v) = *leak_verdict.lock() {
        // Trigger immediate TCP RST via SO_LINGER(0) on both client and upstream sockets so the
        // broken client fails fast and the upstream Xray session tears down immediately.
        match (up_parts, dn_parts) {
            (Some((ir, ow)), Some((or, iw))) => {
                if let Ok(orig_in) = ir.reunite(iw) {
                    send_rst_on_drop(&orig_in);
                }
                if let Ok(orig_out) = or.reunite(ow) {
                    send_rst_on_drop(&orig_out);
                }
            }
            (None, Some((or, iw))) => {
                send_rst_on_drop(iw.as_ref());
                send_rst_on_drop(or.as_ref());
            }
            _ => {}
        }
        return RelayConnOutcome::BlockedLeak(v);
    }

    RelayConnOutcome::ClosedClean {
        c2s: c2s_total.load(Ordering::Relaxed),
        s2c: s2c_total.load(Ordering::Relaxed),
        final_debt: guard.map(|g| g.current_positive_debt()).unwrap_or(0),
    }
}

/// High-speed zero-DB L4 TCP relay for Dual-VPS Asymmetric Uplink/Control
/// with optional zero-false-positive Downlink-Leak Guard (`@xhttp-uplink` / `@cyl-ctrl`)
/// and optional local JSON status endpoint (`--relay-status-addr`).
pub async fn run_relay_mode(
    relay_maps: &[String],
    max_s2c_kb_override: Option<u64>,
    status_addr: Option<&str>,
) -> anyhow::Result<()> {
    let mut specs: Vec<RelayMapSpec> = Vec::with_capacity(relay_maps.len());
    for raw in relay_maps {
        specs.push(parse_relay_map_spec(raw)?);
    }

    let conn_limit = Arc::new(Semaphore::new(4096));
    let mut all_stats: Vec<Arc<RelayMappingStats>> = Vec::with_capacity(specs.len());
    let mut all_trackers: Vec<Arc<IpLeakTracker>> = Vec::with_capacity(specs.len());
    let mut handles = Vec::with_capacity(specs.len() + 2);

    struct ActiveConnGuard(Arc<RelayMappingStats>);
    impl Drop for ActiveConnGuard {
        fn drop(&mut self) {
            self.0.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }

    for spec in specs {
        let listener = TcpListener::bind(&spec.listen).await?;
        let guard_params = GuardParams::for_policy(spec.guard, max_s2c_kb_override);
        if let Some(gp) = guard_params {
            info!(
                "CYL Dual-VPS Relay v{} listening on {} -> {} [guard={}, grace={}KiB, max_debt={}KiB, tightened={}KiB]",
                env!("CARGO_PKG_VERSION"),
                spec.listen,
                spec.upstream,
                spec.guard.as_str(),
                gp.tls_grace_bytes / 1024,
                gp.max_debt_bytes / 1024,
                gp.tightened_debt_bytes / 1024
            );
        } else {
            info!(
                "CYL Dual-VPS Relay v{} listening on {} -> {} [guard=none]",
                env!("CARGO_PKG_VERSION"),
                spec.listen,
                spec.upstream
            );
        }

        let stats = Arc::new(RelayMappingStats::new(spec.clone()));
        all_stats.push(stats.clone());
        let ip_tracker = Arc::new(IpLeakTracker::new());
        all_trackers.push(ip_tracker.clone());
        let sem = conn_limit.clone();

        handles.push(tokio::spawn(async move {
            loop {
                let (inbound, peer) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!("Relay accept error on {}: {e}", spec.listen);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    debug!(
                        "Relay {} reached 4096 concurrent connection cap; dropping {peer}",
                        spec.listen
                    );
                    continue;
                };
                let up = spec.upstream.clone();
                let listen_lbl = spec.listen.clone();
                let stats_c = stats.clone();
                let tracker_c = ip_tracker.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    stats_c.total_conns.fetch_add(1, Ordering::Relaxed);
                    stats_c.active_conns.fetch_add(1, Ordering::Relaxed);
                    let _active_guard = ActiveConnGuard(stats_c.clone());

                    let connect_res =
                        tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&up)).await;
                    match connect_res {
                        Ok(Ok(outbound)) => {
                            let peer_ip = peer.ip();
                            let guard = guard_params.map(|gp| {
                                let tightened = tracker_c.is_tightened(peer_ip, Instant::now());
                                Arc::new(DirectionalDebtGuard::new(gp, tightened))
                            });
                            let outcome =
                                splice_connection_guarded(inbound, outbound, guard, stats_c.clone())
                                    .await;
                            match outcome {
                                RelayConnOutcome::BlockedLeak(v) => {
                                    stats_c.record_block(peer_ip, v);
                                    let now_tight = if let Some(gp) = guard_params {
                                        tracker_c.record_excess(
                                            peer_ip,
                                            v.debt_bytes.max(0) as u64,
                                            true,
                                            &gp,
                                            Instant::now(),
                                        )
                                    } else {
                                        false
                                    };
                                    warn!(
                                        "DOWNLINK_LEAK_BLOCKED [{} -> {}] peer={} c2s={}B s2c={}B debt={}B limit={}B tightened={} ip_tightened_now={} — disconnected client pulling downlink through premium uplink relay",
                                        listen_lbl,
                                        up,
                                        peer_ip,
                                        v.c2s_bytes,
                                        v.s2c_bytes,
                                        v.debt_bytes,
                                        v.limit_bytes,
                                        v.tightened,
                                        now_tight,
                                    );
                                }
                                RelayConnOutcome::ClosedClean { final_debt, .. } => {
                                    if let Some(gp) = guard_params {
                                        if final_debt >= gp.ip_excess_min_conn_debt {
                                            let now_tight = tracker_c.record_excess(
                                                peer_ip,
                                                final_debt,
                                                false,
                                                &gp,
                                                Instant::now(),
                                            );
                                            if now_tight {
                                                warn!(
                                                    "DOWNLINK_LEAK_TIGHTENED [{} -> {}] peer={} accumulated repeated short-conn downlink excess; tightening per-conn kill threshold to {}KiB",
                                                    listen_lbl,
                                                    up,
                                                    peer_ip,
                                                    gp.tightened_debt_bytes / 1024
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Err(e)) => debug!("Relay {peer} -> {up} connect failed: {e}"),
                        Err(_) => debug!("Relay {peer} -> {up} connect timeout"),
                    }
                });
            }
        }));
    }

    // Periodic 60s stale IP pruning + traffic & leak-block telemetry summary.
    let stats_log = all_stats.clone();
    let trackers_prune = all_trackers;
    handles.push(tokio::spawn(async move {
        let mut prev: Vec<(u64, u64, u64)> = vec![(0, 0, 0); stats_log.len()];
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let now = Instant::now();
            for tr in &trackers_prune {
                tr.prune_stale(now);
            }
            for (idx, st) in stats_log.iter().enumerate() {
                let c2s = st.c2s_bytes.load(Ordering::Relaxed);
                let s2c = st.s2c_bytes.load(Ordering::Relaxed);
                let blk = st.leak_blocks.load(Ordering::Relaxed);
                if (c2s, s2c, blk) != prev[idx] {
                    prev[idx] = (c2s, s2c, blk);
                    let tot = c2s.saturating_add(s2c).max(1);
                    let s2c_pct = (s2c as f64 * 100.0) / tot as f64;
                    info!(
                        "Relay stats [{} -> {} @{}]: active={} total={} c2s={:.2}MiB s2c={:.2}MiB (s2c={:.1}%) leak_blocks={}",
                        st.spec.listen,
                        st.spec.upstream,
                        st.spec.guard.as_str(),
                        st.active_conns.load(Ordering::Relaxed),
                        st.total_conns.load(Ordering::Relaxed),
                        c2s as f64 / (1024.0 * 1024.0),
                        s2c as f64 / (1024.0 * 1024.0),
                        s2c_pct,
                        blk,
                    );
                }
            }
        }
    }));

    // Optional lightweight local JSON status API (`--relay-status-addr 127.0.0.1:19100`).
    if let Some(addr_str) = status_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let bind_addr: SocketAddr = addr_str.parse().map_err(|e| {
            anyhow::anyhow!("Invalid --relay-status-addr '{addr_str}': {e}")
        })?;
        let listener = TcpListener::bind(bind_addr).await?;
        let stats_api = Arc::new(all_stats.clone());
        info!("CYL Dual-VPS Relay JSON status endpoint listening on http://{bind_addr}/status");
        let app = axum::Router::new().route(
            "/status",
            axum::routing::get(move || {
                let s = stats_api.clone();
                async move {
                    let mappings: Vec<RelayMappingSnapshot> =
                        s.iter().map(|m| m.snapshot()).collect();
                    axum::Json(serde_json::json!({ "mappings": mappings }))
                }
            }),
        );
        handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
    }

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    info!("Shutting down CYL Dual-VPS Relay...");
    for h in handles {
        h.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parse_relay_map_spec_handles_ipv4_ipv6_and_guard_tags() {
        let a = parse_relay_map_spec("0.0.0.0:8443=dl.example.com:8443@xhttp-uplink").unwrap();
        assert_eq!(a.listen, "0.0.0.0:8443");
        assert_eq!(a.upstream, "dl.example.com:8443");
        assert_eq!(a.guard, RelayGuardPolicy::XhttpUplink);

        let b = parse_relay_map_spec("[::]:443=[2001:db8::1]:443@cyl-ctrl").unwrap();
        assert_eq!(b.listen, "[::]:443");
        assert_eq!(b.upstream, "[2001:db8::1]:443");
        assert_eq!(b.guard, RelayGuardPolicy::CylControl);

        let c = parse_relay_map_spec("0.0.0.0:8443=45.90.99.38:8443").unwrap();
        assert_eq!(c.guard, RelayGuardPolicy::None);

        assert!(parse_relay_map_spec("0.0.0.0:8443=45.90.99.38:8443@bogus").is_err());
        assert!(parse_relay_map_spec("0.0.0.0:0=45.90.99.38:8443@xhttp-uplink").is_err());
        assert!(parse_relay_map_spec("0.0.0.0:8443=2001:db8::1:8443@xhttp-uplink").is_err());
    }

    #[test]
    fn xhttp_guard_survives_2000_padded_tiny_posts_under_tightened_mode() {
        // Real Xray 26.12.22 measured ratio across 180 tiny packet-up POSTs with xPaddingBytes:
        // ds2c/dc2s = 0.6505. Stress-test an even harsher 0.79 ratio under tightened 64 KiB limit.
        let gp = GuardParams::for_policy(RelayGuardPolicy::XhttpUplink, None).unwrap();
        let g = DirectionalDebtGuard::new(gp, true);
        g.on_c2s(2048);
        assert!(g.on_s2c(12 * 1024).is_ok());
        for _ in 0..2000 {
            g.on_c2s(1200);
            assert!(g.on_s2c(950).is_ok());
        }
        assert_eq!(g.current_positive_debt(), 0);
    }

    #[test]
    fn xhttp_guard_allows_heavy_upload_and_rapid_tiny_post_flood() {
        let gp = GuardParams::for_policy(RelayGuardPolicy::XhttpUplink, None).unwrap();
        let g = DirectionalDebtGuard::new(gp, false);

        // 1. TLS + REALITY handshake (12 KiB s2c, 2 KiB c2s) -> within 32 KiB grace
        g.on_c2s(2048);
        assert!(g.on_s2c(12 * 1024).is_ok());

        // 2. Heavy 100 MiB video upload burst (1000 x 100 KiB POSTs, each getting 120B H2 200 OK)
        for _ in 0..1000 {
            g.on_c2s(100 * 1024);
            assert!(g.on_s2c(120).is_ok());
        }

        // 3. 5,000 rapid small interactive API POSTs (250B c2s, 110B s2c each)
        for _ in 0..5000 {
            g.on_c2s(250);
            assert!(g.on_s2c(110).is_ok());
        }

        let (c2s, s2c, debt) = g.snapshot();
        assert_eq!(c2s, 2048 + 1000 * 100 * 1024 + 5000 * 250);
        assert_eq!(s2c, 12 * 1024 + 1000 * 120 + 5000 * 110);
        assert!(debt <= 0);
        assert_eq!(g.current_positive_debt(), 0);
    }

    #[test]
    fn xhttp_guard_blocks_downlink_leak_immediately_even_after_large_upload() {
        let gp = GuardParams::for_policy(RelayGuardPolicy::XhttpUplink, None).unwrap();
        let g = DirectionalDebtGuard::new(gp, false);

        // Case A: Classic broken Shadowrocket ignoring downloadSettings (4 KiB GET -> video flood)
        g.on_c2s(4096);
        // 32 KiB TLS grace
        assert!(g.on_s2c(32 * 1024).is_ok());
        // Downlink starts pouring in (16 KiB chunks): must kill right around 256-262 KiB post-grace
        let mut blocked_at = None;
        for i in 1..=30 {
            if let Err(v) = g.on_s2c(16 * 1024) {
                blocked_at = Some((i, v));
                break;
            }
        }
        let (chunks, verdict) = blocked_at.expect("must block downlink leak");
        assert!(chunks <= 18, "blocked too slowly: chunks={chunks}");
        assert!(verdict.s2c_bytes <= 320 * 1024);

        // Case B: Huge 50 MiB upload FIRST, then client starts leaking downlink on same TCP conn!
        // Because credit is bounded to -64 KiB, leak must STILL be killed within ~320 KiB!
        let g2 = DirectionalDebtGuard::new(gp, false);
        g2.on_c2s(50 * 1024 * 1024);
        assert!(g2.on_s2c(32 * 1024).is_ok()); // grace
        let mut blocked2 = None;
        for _ in 0..40 {
            if let Err(v) = g2.on_s2c(16 * 1024) {
                blocked2 = Some(v);
                break;
            }
        }
        let v2 = blocked2.expect("must block post-upload downlink leak thanks to bounded credit");
        assert!(
            v2.s2c_bytes <= 384 * 1024,
            "bounded credit must cap leaked bytes: s2c={}",
            v2.s2c_bytes
        );
    }

    #[test]
    fn short_connection_leaks_trigger_nat_safe_adaptive_tightening() {
        let gp = GuardParams::for_policy(RelayGuardPolicy::XhttpUplink, None).unwrap();
        let tracker = IpLeakTracker::new();
        let office_nat_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let now = Instant::now();

        assert!(!tracker.is_tightened(office_nat_ip, now));

        // 1 broken iPhone behind office NAT makes 6 short 150 KiB fetches (~110 KiB excess each)
        for _ in 0..6 {
            tracker.record_excess(office_nat_ip, 110 * 1024, false, &gp, now);
        }
        assert!(tracker.is_tightened(office_nat_ip, now));

        // Healthy sibling iPhone behind the SAME office NAT (real XHTTP split: 20 MiB upload + tiny 200 OKs)
        // stays 100% unaffected even under tightened threshold!
        let healthy = DirectionalDebtGuard::new(gp, true);
        healthy.on_c2s(2048);
        assert!(healthy.on_s2c(10 * 1024).is_ok());
        for _ in 0..200 {
            healthy.on_c2s(100 * 1024);
            assert!(healthy.on_s2c(120).is_ok());
        }

        // Broken iPhone behind the SAME office NAT now gets killed at 64 KiB post-grace (instead of 256 KiB)!
        let broken = DirectionalDebtGuard::new(gp, true);
        broken.on_c2s(1024);
        assert!(broken.on_s2c(32 * 1024).is_ok());
        let mut killed_fast = false;
        for _ in 0..6 {
            if broken.on_s2c(16 * 1024).is_err() {
                killed_fast = true;
                break;
            }
        }
        assert!(killed_fast, "tightened mode must kill leaking conn at ~64 KiB");
    }

    #[tokio::test]
    async fn live_tcp_splice_blocks_downlink_flood_and_passes_uplink_burst() {
        let gp = GuardParams::for_policy(RelayGuardPolicy::XhttpUplink, Some(128)).unwrap();
        let spec = RelayMapSpec {
            listen: "127.0.0.1:0".into(),
            upstream: "127.0.0.1:0".into(),
            guard: RelayGuardPolicy::XhttpUplink,
        };
        let stats = Arc::new(RelayMappingStats::new(spec));

        // 1. Test leaking downlink flood (server blasts 2 MiB to client) -> must abort quickly
        let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = up_ln.accept().await.unwrap();
            let chunk = vec![0xABu8; 16 * 1024];
            for _ in 0..128 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let cli_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_ln.local_addr().unwrap();
        let client_reader = tokio::spawn(async move {
            let mut c = TcpStream::connect(cli_addr).await.unwrap();
            let mut sink = vec![0u8; 16 * 1024];
            let mut got = 0usize;
            while let Ok(n) = c.read(&mut sink).await {
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });

        let (inbound, _) = cli_ln.accept().await.unwrap();
        let outbound = TcpStream::connect(up_addr).await.unwrap();
        let guard = Arc::new(DirectionalDebtGuard::new(gp, false));
        let outcome = splice_connection_guarded(inbound, outbound, Some(guard), stats.clone()).await;
        let client_got = client_reader.await.unwrap();

        match outcome {
            RelayConnOutcome::BlockedLeak(v) => {
                assert!(v.s2c_bytes <= 192 * 1024, "leaked too much: {}", v.s2c_bytes);
                assert!(client_got < 200 * 1024, "client received too much: {client_got}");
            }
            other => panic!("expected BlockedLeak, got {other:?}"),
        }

        // 2. Test legitimate 1 MiB uplink burst with tiny 200 OK acks -> must complete cleanly
        let up_ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr2 = up_ln2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut s, _) = up_ln2.accept().await.unwrap();
            let mut buf = vec![0u8; 32 * 1024];
            let mut total = 0usize;
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n;
                let _ = s.write_all(b"OK").await;
            }
            total
        });

        let cli_ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cli_addr2 = cli_ln2.local_addr().unwrap();
        let cli2 = tokio::spawn(async move {
            let mut c = TcpStream::connect(cli_addr2).await.unwrap();
            let chunk = vec![0x55u8; 32 * 1024];
            for _ in 0..32 {
                c.write_all(&chunk).await.unwrap();
            }
            c.shutdown().await.unwrap();
            let mut drain = Vec::new();
            let _ = c.read_to_end(&mut drain).await;
            drain.len()
        });

        let (inbound2, _) = cli_ln2.accept().await.unwrap();
        let outbound2 = TcpStream::connect(up_addr2).await.unwrap();
        let guard2 = Arc::new(DirectionalDebtGuard::new(gp, false));
        let outcome2 =
            splice_connection_guarded(inbound2, outbound2, Some(guard2), stats.clone()).await;
        let srv_got = srv2.await.unwrap();
        let _cli_acks = cli2.await.unwrap();

        assert_eq!(srv_got, 1024 * 1024);
        match outcome2 {
            RelayConnOutcome::ClosedClean { c2s, .. } => assert_eq!(c2s, 1024 * 1024),
            other => panic!("expected ClosedClean for valid uplink burst, got {other:?}"),
        }
    }
}
