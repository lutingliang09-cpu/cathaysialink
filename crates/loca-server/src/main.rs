mod orchestrator;
mod outbound;
mod panel;
mod relay;
mod store;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::Parser;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{lookup_host, TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use loca_proto::congestion::CongestionConfig;
use loca_proto::logging::{init_logging, tail_lines, JsonlRecorder};
use loca_proto::{
    Carrier, LocaSession, ProtocolTuning, SessionRole, TargetAddr, UpstreamProxyConfig,
};
use loca_transport::{
    accept_server_quic_multi, accept_server_tcp_multi, build_quic_server_endpoint,
    build_server_tls_config, generate_self_signed_cert, load_pem_cert_and_key, AcceptedQuic,
    AcceptedTcp, ReplayGuard, TenantStatus,
};

use crate::orchestrator::Orchestrator;
use crate::panel::{build_panel_router, LineLiveStats, PanelSharedState};
use crate::store::{
    domain_matches_rules, hash_password, random_urlsafe, unix_now_secs, PanelDb,
};

#[derive(Parser, Debug)]
#[command(
    name = "loca-server",
    version,
    about = "CathaysiaLink Server (CYL-Proto v2 + Panel + Xray/Hysteria2 Orchestrator)"
)]
struct Args {
    /// Directory containing `panel_db.json` and managed `runtime/` configs
    #[arg(long, default_value = "/etc/locaproxy")]
    data_dir: PathBuf,

    /// Optional explicit path to `panel_db.json` (overrides `<data_dir>/panel_db.json`)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Initialize `panel_db.json`, print panel URL & initial admin credentials, and exit
    #[arg(long)]
    init: bool,

    /// Backward-compatible alias for `--init`
    #[arg(long)]
    gen_config: bool,

    /// Override public IP/host when initializing or updating
    #[arg(long)]
    public_host: Option<String>,

    /// Configure OwnCert mode with a real domain & ACME/CA PEM cert/key (first-class default)
    #[arg(long)]
    domain: Option<String>,

    /// Path to PEM fullchain TLS certificate (paired with `--domain` and `--key`)
    #[arg(long)]
    cert: Option<PathBuf>,

    /// Path to PEM TLS private key (paired with `--domain` and `--cert`)
    #[arg(long)]
    key: Option<PathBuf>,

    /// Override panel listen port (default 20530)
    #[arg(long)]
    panel_port: Option<u16>,

    /// Set or update panel administrator username
    #[arg(long)]
    admin_user: Option<String>,

    /// Set or update panel administrator password
    #[arg(long)]
    admin_pass: Option<String>,

    /// Enable or disable stateless BLAKE3 UDP obfuscation (`true` / `false`)
    #[arg(long)]
    udp_obfs: Option<bool>,

    /// Print panel login URL, base path, and configured lines, then exit
    #[arg(long)]
    panel_info: bool,

    /// Reset the panel admin password from CLI and exit
    #[arg(long)]
    reset_admin: Option<String>,

    /// Print the first active line's `loca://` share URI and exit
    #[arg(long)]
    print_uri: bool,

    /// Print the first active line's `vless://` share URI (including XHTTP split `downloadSettings` when configured) and exit
    #[arg(long)]
    print_vless_uri: bool,

    /// Print Dual-VPS asymmetric split status and ready-to-run optimized relay VPS one-liner, then exit
    #[arg(long)]
    print_split_cmd: bool,

    /// Configure Dual-VPS optimized uplink relay host (`DOMAIN` or `IP`) from CLI, save DB, and exit
    #[arg(long = "set-split-uplink", value_name = "HOST")]
    set_split_uplink: Option<String>,

    /// Optional VLESS XHTTP uplink port on the relay VPS (paired with `--set-split-uplink`; defaults to `vless_port`)
    #[arg(long = "set-split-vless-port", value_name = "PORT")]
    set_split_vless_port: Option<u16>,

    /// Optional CYL-Proto v2 control uplink port on the relay VPS (paired with `--set-split-uplink`; `0` disables CYL control split)
    #[arg(long = "set-split-cyl-port", value_name = "PORT")]
    set_split_cyl_port: Option<u16>,

    /// Optional VLESS XHTTP uplink mode (`packet-up`, `stream-up`, or `auto`)
    #[arg(long = "set-split-xhttp-mode", value_name = "MODE")]
    set_split_xhttp_mode: Option<String>,

    /// Disable Dual-VPS split (revert to single-VPS mode), save DB, and exit
    #[arg(long)]
    clear_split: bool,

    /// Run headless without starting the Panel HTTP Web UI
    #[arg(long)]
    no_panel: bool,

    /// Standalone Dual-VPS asymmetric uplink/control L4 TCP relay mode (`LISTEN=UPSTREAM[@GUARD]`, repeatable).
    /// Supports `@xhttp-uplink` (auto-disconnects broken clients pulling downlink through the premium relay),
    /// `@cyl-ctrl` (CYL-Proto v2 control uplink), or `@none` (raw bidirectional splice).
    /// Example on a CN2/9929/CMIN2 VPS:
    /// `--relay-map 0.0.0.0:443=dl.example.com:443@cyl-ctrl --relay-map 0.0.0.0:8443=dl.example.com:8443@xhttp-uplink`
    #[arg(long = "relay-map", value_name = "LISTEN=UPSTREAM[@GUARD]")]
    relay_maps: Vec<String>,

    /// Override per-connection downlink-leak kill threshold in KiB for `@xhttp-uplink` relay maps (default: 256).
    #[arg(long = "relay-max-s2c-kb", value_name = "KIB")]
    relay_max_s2c_kb: Option<u64>,

    /// Optional local HTTP JSON status bind address in `--relay-map` mode (e.g. `127.0.0.1:19100`).
    #[arg(long = "relay-status-addr", value_name = "IP:PORT")]
    relay_status_addr: Option<String>,
}

struct LineTrafficCounter {
    up: AtomicU64,
    down: AtomicU64,
}

/// Real-time zero-overhead byte-counting wrapper around outbound `TcpStream`.
/// Guarantees accurate live traffic accounting even on 2-hour TikTok Live streams or abrupt client resets!
struct CountingTcpStream {
    inner: TcpStream,
    counter: Arc<LineTrafficCounter>,
}

impl AsyncRead for CountingTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.counter.down.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl AsyncWrite for CountingTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.counter.up.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl LineTrafficCounter {
    fn new() -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        }
    }

    fn drain(&self) -> (u64, u64) {
        (
            self.up.swap(0, Ordering::Relaxed),
            self.down.swap(0, Ordering::Relaxed),
        )
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

struct ManagedSession {
    line_id: String,
    peer_ip: Mutex<IpAddr>,
    session: LocaSession,
    last_activity: Mutex<Instant>,
}

struct ServerRuntime {
    panel: Arc<PanelSharedState>,
    replay_guard: Arc<ReplayGuard>,
    sessions: Arc<DashMap<u64, Arc<ManagedSession>>>,
    line_counters: Arc<DashMap<String, Arc<LineTrafficCounter>>>,
    device_admit_lock: Mutex<()>,
    next_cid: AtomicU32,
}

impl ServerRuntime {
    fn counter_for(&self, line_id: &str) -> Arc<LineTrafficCounter> {
        if let Some(c) = self.line_counters.get(line_id) {
            return c.clone();
        }
        let c = Arc::new(LineTrafficCounter::new());
        self.line_counters.insert(line_id.to_string(), c.clone());
        c
    }

    #[allow(dead_code)]
    fn resolve_line_outbound(&self, line_id: &str) -> Result<UpstreamProxyConfig, TenantStatus> {
        let now = unix_now_secs();
        let db = self.panel.db.read();
        let Some(line) = db.find_line(line_id) else {
            return Err(TenantStatus::Disabled);
        };
        let st = line.evaluate_status(now);
        if st != TenantStatus::Active {
            return Err(st);
        }
        Ok(line.outbound.clone())
    }

    /// Admit an authenticated carrier onto an existing session (exempting IP roaming and Dual-VPS
    /// CN2 control carriers!) or atomically enforce `line.max_devices` distinct-IP limits for new
    /// sessions without TOCTOU races.
    fn try_get_or_create_session(
        &self,
        line_id: String,
        session_id: u64,
        raw_peer_ip: IpAddr,
        is_direct_udp: bool,
    ) -> Result<LocaSession, TenantStatus> {
        let peer_ip = canonical_ip(raw_peer_ip);
        if let Some(existing) = self.sessions.get(&session_id) {
            *existing.last_activity.lock() = Instant::now();
            // Refresh peer IP on direct carriers (UDP always arrives direct, never via TCP CN2 relay)
            // or roaming so active sessions never get pinned to a CN2 relay IP or stale Wi-Fi IP.
            if is_direct_udp {
                *existing.peer_ip.lock() = peer_ip;
            }
            return Ok(existing.session.clone());
        }

        let _admit_guard = self.device_admit_lock.lock();
        if let Some(existing) = self.sessions.get(&session_id) {
            *existing.last_activity.lock() = Instant::now();
            if is_direct_udp {
                *existing.peer_ip.lock() = peer_ip;
            }
            return Ok(existing.session.clone());
        }

        let (target_mbps, max_devices, line_outbound) = {
            let now = unix_now_secs();
            let db = self.panel.db.read();
            let Some(line) = db.find_line(&line_id) else {
                return Err(TenantStatus::Disabled);
            };
            let st = line.evaluate_status(now);
            if st != TenantStatus::Active {
                return Err(st);
            }
            (
                db.server.target_bandwidth_mbps,
                line.max_devices,
                line.outbound.clone(),
            )
        };

        if max_devices > 0 {
            let mut active_ips: HashSet<IpAddr> = HashSet::new();
            for entry in self.sessions.iter() {
                let m = entry.value();
                if m.line_id == line_id
                    && !m.session.is_closed()
                    && m.last_activity.lock().elapsed() <= Duration::from_secs(600)
                {
                    active_ips.insert(*m.peer_ip.lock());
                }
            }
            if !active_ips.contains(&peer_ip) && (active_ips.len() as u32) >= max_devices {
                return Err(TenantStatus::DeviceLimitExceeded);
            }
        }

        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.congestion.target_bps = (target_mbps.max(10) * 1_000_000) / 8;
        let (session, mut inc_streams, mut inc_dgrams) =
            LocaSession::new(session_id, SessionRole::Server, tuning);

        let managed = Arc::new(ManagedSession {
            line_id: line_id.clone(),
            peer_ip: Mutex::new(peer_ip),
            session: session.clone(),
            last_activity: Mutex::new(Instant::now()),
        });
        self.sessions.insert(session_id, managed.clone());
        drop(_admit_guard);

        // Proactively warm upstream residential SOCKS5 pool on session connect so initial page/media
        // bursts never pay 3-4 extra SOCKS5 handshake RTTs.
        outbound::prewarm_upstream(&line_outbound);

        // Spawn outbound TCP stream handler: resolves `line.outbound` LIVE on every dial so
        // editing a Country Line's residential IP in LocaPanel hot-applies with ZERO reconnects!
        let panel_ref = self.panel.clone();
        let counter = self.counter_for(&line_id);
        let lid_tcp = line_id.clone();
        let managed_tcp = managed.clone();
        tokio::spawn(async move {
            while let Some(mut inc) = inc_streams.recv().await {
                *managed_tcp.last_activity.lock() = Instant::now();
                let p = panel_ref.clone();
                let c = counter.clone();
                let lid = lid_tcp.clone();
                let m = managed_tcp.clone();
                tokio::spawn(async move {
                    let outbound_cfg = {
                        let now = unix_now_secs();
                        let db = p.db.read();
                        match db.find_line(&lid) {
                            Some(line) if line.evaluate_status(now) == TenantStatus::Active => {
                                let host_str = inc.target.host_string();
                                if domain_matches_rules(&host_str, &line.blocked_domains) {
                                    debug!("Blocked TCP stream {host_str} by line {lid} domain rule");
                                    return;
                                }
                                if domain_matches_rules(&host_str, &line.direct_domains) {
                                    UpstreamProxyConfig::default()
                                } else {
                                    line.outbound.clone()
                                }
                            }
                            _ => {
                                debug!("Rejected new TCP stream on inactive line {lid}");
                                return;
                            }
                        }
                    };
                    debug!("Line {lid} session {session_id:#x} dial TCP -> {}", inc.target);
                    match outbound::dial_outbound_tcp(&inc.target, &outbound_cfg).await {
                        Ok(remote) => {
                            let mut counted = CountingTcpStream {
                                inner: remote,
                                counter: c,
                            };
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut inc.stream,
                                &mut counted,
                                64 * 1024,
                                64 * 1024,
                            )
                            .await;
                            *m.last_activity.lock() = Instant::now();
                        }
                        Err(e) => {
                            debug!("Line {lid} outbound TCP dial {} failed: {e}", inc.target);
                        }
                    }
                });
            }
        });

        // Spawn residential-safe UDP datagram handler:
        // - When the Country Line uses a dedicated residential SOCKS5/HTTP outbound:
        //   * Port 53 (DNS): resolve via RFC 1035 DNS-over-TCP through the Country Line's residential
        //     proxy (100% localized DNS, zero VPS IP leak!), falling back to VPS UDP :53 only if
        //     the upstream residential proxy filters port 53.
        //   * Non-53 UDP (e.g. QUIC UDP :443): dropped cleanly so TikTok iOS/Android Apps NEVER leak
        //     the Germany VPS datacenter IP and instantaneously fall back to HTTP/2 over TCP :443!
        // - When the Country Line is VPS direct egress (`!outbound.enabled`): Full-Cone UDP NAT.
        let panel_udp = self.panel.clone();
        let session_udp = session.clone();
        let counter_udp = self.counter_for(&line_id);
        let lid_udp = line_id.clone();
        let managed_udp = managed;
        tokio::spawn(async move {
            let udp_nat: Arc<DashMap<u32, Arc<UdpSocket>>> = Arc::new(DashMap::new());
            while let Some(dg) = inc_dgrams.recv().await {
                *managed_udp.last_activity.lock() = Instant::now();
                counter_udp
                    .up
                    .fetch_add(dg.payload.len() as u64, Ordering::Relaxed);

                let outbound_cfg = {
                    let now = unix_now_secs();
                    let db = panel_udp.db.read();
                    match db.find_line(&lid_udp) {
                        Some(line) if line.evaluate_status(now) == TenantStatus::Active => {
                            let host_str = dg.target.host_string();
                            if domain_matches_rules(&host_str, &line.blocked_domains) {
                                debug!("Blocked UDP datagram {host_str} by line {lid_udp} domain rule");
                                continue;
                            }
                            if domain_matches_rules(&host_str, &line.direct_domains) {
                                UpstreamProxyConfig::default()
                            } else {
                                line.outbound.clone()
                            }
                        }
                        _ => continue,
                    }
                };

                if outbound_cfg.enabled && !outbound_cfg.host.is_empty() {
                    if dg.target.port() == 53 {
                        let reply_sess = session_udp.clone();
                        let c_reply = counter_udp.clone();
                        let target_dns = dg.target.clone();
                        let query = dg.payload.clone();
                        let sid = dg.stream_id;
                        let cache_line = lid_udp.clone();
                        tokio::spawn(async move {
                            let resp = query_dns_residential_cached(
                                &cache_line,
                                &target_dns,
                                &outbound_cfg,
                                &query,
                            )
                            .await;
                            if let Ok(ans) = resp {
                                c_reply.down.fetch_add(ans.len() as u64, Ordering::Relaxed);
                                let _ = reply_sess
                                    .send_datagram(sid, target_dns, Bytes::from(ans))
                                    .await;
                            }
                        });
                    } else {
                        debug!(
                            "Line {lid_udp}: dropped non-DNS UDP {} on residential outbound (prevents VPS IP leak / forces HTTP/2 TCP)",
                            dg.target
                        );
                    }
                    continue;
                }

                let sock = if let Some(s) = udp_nat.get(&dg.stream_id) {
                    s.clone()
                } else {
                    match UdpSocket::bind("0.0.0.0:0").await {
                        Ok(s) => {
                            let arc_s = Arc::new(s);
                            udp_nat.insert(dg.stream_id, arc_s.clone());
                            let read_s = arc_s.clone();
                            let reply_sess = session_udp.clone();
                            let nat_map = udp_nat.clone();
                            let c_reply = counter_udp.clone();
                            let sid = dg.stream_id;
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 2048];
                                loop {
                                    match tokio::time::timeout(
                                        Duration::from_secs(60),
                                        read_s.recv_from(&mut buf),
                                    )
                                    .await
                                    {
                                        Ok(Ok((n, src))) => {
                                            c_reply.down.fetch_add(n as u64, Ordering::Relaxed);
                                            let addr = match src {
                                                SocketAddr::V4(v4) => {
                                                    TargetAddr::Ipv4(*v4.ip(), v4.port())
                                                }
                                                SocketAddr::V6(v6) => {
                                                    TargetAddr::Ipv6(*v6.ip(), v6.port())
                                                }
                                            };
                                            if reply_sess
                                                .send_datagram(
                                                    sid,
                                                    addr,
                                                    Bytes::copy_from_slice(&buf[..n]),
                                                )
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                                nat_map.remove(&sid);
                            });
                            arc_s
                        }
                        Err(_) => continue,
                    }
                };

                let target_str = dg.target.to_string();
                tokio::spawn(async move {
                    if let Ok(mut addrs) = lookup_host(&target_str).await {
                        if let Some(dest) = addrs.next() {
                            let _ = sock.send_to(&dg.payload, dest).await;
                        }
                    }
                });
            }
        });

        info!("Created multi-tenant LocaSession {session_id:#x} for line={line_id} (peer={peer_ip})");
        Ok(session)
    }
}

/// Per-line & per-upstream isolated RFC 1035 DNS cache for chained residential outbounds.
/// Keyed by `(line_id, upstream_endpoint, qname_lower, qtype)` so countries and edited
/// residential proxies NEVER cross-contaminate, while repeat lookups return in <0.1ms!
fn residential_dns_cache() -> &'static DashMap<(String, String, String, u16), (Vec<u8>, Instant, Duration)> {
    static CACHE: OnceLock<DashMap<(String, String, String, u16), (Vec<u8>, Instant, Duration)>> =
        OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16)> {
    if pkt.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || pos + len > pkt.len() || labels.len() > 64 {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((labels.join("."), qtype))
}

fn rewrite_dns_txid(cached: &[u8], query: &[u8]) -> Vec<u8> {
    let mut out = cached.to_vec();
    if out.len() >= 2 && query.len() >= 2 {
        out[0] = query[0];
        out[1] = query[1];
    }
    out
}

fn extract_dns_cache_ttl(resp: &[u8]) -> Option<Duration> {
    if resp.len() < 12 {
        return None;
    }
    // Must be a valid NOERROR (rcode == 0) response with at least 1 answer
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if rcode != 0 || ancount == 0 {
        return None;
    }
    // Skip question section cleanly to inspect first answer RR TTL
    let mut pos = 12usize;
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    for _ in 0..qdcount {
        while pos < resp.len() {
            let l = resp[pos];
            if l == 0 {
                pos += 1;
                break;
            }
            if (l & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + l as usize;
        }
        pos += 4; // qtype + qclass
    }
    // Parse first answer RR NAME + TYPE(2) + CLASS(2) + TTL(4)
    if pos < resp.len() {
        while pos < resp.len() {
            let l = resp[pos];
            if l == 0 {
                pos += 1;
                break;
            }
            if (l & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + l as usize;
        }
        if pos + 8 <= resp.len() {
            let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
            if ttl == 0 {
                return None;
            }
            return Some(Duration::from_secs(ttl.clamp(30, 300) as u64));
        }
    }
    Some(Duration::from_secs(60))
}

async fn query_dns_residential_cached(
    line_id: &str,
    target: &TargetAddr,
    upstream: &UpstreamProxyConfig,
    query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let upstream_key = format!("{}:{}:{}", upstream.protocol, upstream.host, upstream.port);
    let cache_key = parse_dns_question(query)
        .map(|(qname, qtype)| (line_id.to_string(), upstream_key, qname, qtype));
    if let Some(ref key) = cache_key {
        let cache = residential_dns_cache();
        if let Some(entry) = cache.get(key) {
            let (resp_bytes, cached_at, ttl) = entry.value();
            if cached_at.elapsed() < *ttl {
                return Ok(rewrite_dns_txid(resp_bytes, query));
            }
            drop(entry);
            cache.remove(key);
        }
    }

    let (ans, from_residential) = match query_dns_over_tcp_via_outbound(target, upstream, query).await {
        Ok(ans) => (ans, true),
        Err(e) => {
            debug!("Residential DNS-over-TCP to {target} failed ({e}); falling back to VPS UDP :53");
            (query_dns_over_udp_direct(target, query).await?, false)
        }
    };

    // Never poison the residential cache with direct VPS fallback answers!
    if from_residential {
        if let (Some(key), Some(ttl)) = (cache_key, extract_dns_cache_ttl(&ans)) {
            let cache = residential_dns_cache();
            if cache.len() >= 4096 {
                cache.retain(|_, (_, ts, t)| ts.elapsed() < *t);
            }
            cache.insert(key, (ans.clone(), Instant::now(), ttl));
        }
    }
    Ok(ans)
}

/// RFC 1035 DNS-over-TCP over the Country Line's residential SOCKS5/HTTP proxy.
/// Guarantees localized DNS answers from the target country's residential IP with zero VPS DNS leak!
async fn query_dns_over_tcp_via_outbound(
    target: &TargetAddr,
    upstream: &UpstreamProxyConfig,
    query: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        anyhow::bail!("DNS query too large");
    }
    tokio::time::timeout(Duration::from_secs(4), async {
        let mut s = outbound::dial_outbound_tcp(target, upstream).await?;
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);
        s.write_all(&frame).await?;
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf).await?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len == 0 || resp_len > 3800 {
            anyhow::bail!("invalid DNS-over-TCP response len {resp_len}");
        }
        let mut resp = vec![0u8; resp_len];
        s.read_exact(&mut resp).await?;
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow::anyhow!("DNS-over-TCP timeout"))?
}

/// Direct overseas VPS UDP :53 fallback (only used if residential SOCKS5 proxy blocks TCP :53).
async fn query_dns_over_udp_direct(target: &TargetAddr, query: &[u8]) -> anyhow::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let dest = lookup_host(target.to_string())
            .await?
            .next()
            .ok_or_else(|| anyhow::anyhow!("DNS target unresolved"))?;
        let bind = if dest.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = UdpSocket::bind(bind).await?;
        sock.send_to(query, dest).await?;
        let mut buf = vec![0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    })
    .await
    .map_err(|_| anyhow::anyhow!("direct UDP DNS timeout"))?
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Standalone Dual-VPS Asymmetric Relay Mode (`--relay-map LISTEN=UPSTREAM[@GUARD]`)
    if !args.relay_maps.is_empty() {
        let _ = init_logging(
            &args.data_dir.join("logs"),
            "loca-relay",
            "loca_server=info",
        );
        return relay::run_relay_mode(
            &args.relay_maps,
            args.relay_max_s2c_kb,
            args.relay_status_addr.as_deref(),
        )
        .await;
    }

    let db_path = args
        .config
        .clone()
        .unwrap_or_else(|| args.data_dir.join("panel_db.json"));
    let data_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| args.data_dir.clone());
    std::fs::create_dir_all(&data_dir)?;

    let is_oneshot_cli = args.init
        || args.gen_config
        || args.panel_info
        || args.print_uri
        || args.print_vless_uri
        || args.print_split_cmd
        || args.set_split_uplink.is_some()
        || args.set_split_vless_port.is_some()
        || args.set_split_cyl_port.is_some()
        || args.set_split_xhttp_mode.is_some()
        || args.clear_split
        || args.reset_admin.is_some();
    let requires_existing_db = !args.init && !args.gen_config && is_oneshot_cli;
    if requires_existing_db && !db_path.exists() {
        anyhow::bail!(
            "Panel database not found at {} (check --data-dir or run with --init first)",
            db_path.display()
        );
    }
    let log_dir = data_dir.join("logs");
    if !is_oneshot_cli {
        let _ = init_logging(
            &log_dir,
            "loca-server",
            "loca_server=info,loca_transport=info,loca_proto=info",
        );
    }

    let orchestrator = Arc::new(Orchestrator::new(&data_dir));
    let (mut db, initial_pw) = PanelDb::load_or_create(&db_path, args.public_host.clone())?;
    let mut dirty = false;
    let mut custom_pass_applied = false;

    if let Some(host) = &args.public_host {
        if db.admin.public_host != *host {
            db.admin.public_host = host.clone();
            dirty = true;
        }
    }
    if let Some(domain) = &args.domain {
        let dom = domain.trim().to_string();
        if !dom.is_empty() {
            db.server.domain = Some(dom.clone());
            db.server.hy2_sni = dom.clone();
            db.admin.public_host = dom;
            if let (Some(cert), Some(key)) = (&args.cert, &args.key) {
                db.server.camo_mode = "own_cert".into();
                db.server.cert_path = Some(cert.to_string_lossy().to_string());
                db.server.key_path = Some(key.to_string_lossy().to_string());
            }
            dirty = true;
        }
    }
    if let Some(pp) = args.panel_port {
        let listen = format!("0.0.0.0:{pp}");
        if db.admin.listen_addr != listen {
            db.admin.listen_addr = listen;
            dirty = true;
        }
    }
    if let Some(user) = &args.admin_user {
        let u = user.trim();
        if !u.is_empty() && db.admin.username != u {
            db.admin.username = u.to_string();
            dirty = true;
        }
    }
    if let Some(pass) = &args.admin_pass {
        if !pass.is_empty() {
            let salt = random_urlsafe(16);
            db.admin.password_hash = hash_password(pass, &salt);
            db.admin.password_salt = salt;
            custom_pass_applied = true;
            dirty = true;
        }
    }
    if let Some(obfs) = args.udp_obfs {
        if db.server.udp_obfs_enabled != obfs {
            db.server.udp_obfs_enabled = obfs;
            dirty = true;
        }
    }
    if db.server.udp_obfs_enabled && db.server.udp_obfs_key.is_empty() {
        db.server.udp_obfs_key = random_urlsafe(24);
        dirty = true;
    }
    if orchestrator.ensure_crypto_materials(&mut db) {
        dirty = true;
    }

    // Handle `--reset-admin <NEW_PW>`
    if let Some(new_pw) = args.reset_admin {
        let salt = random_urlsafe(16);
        db.admin.password_hash = hash_password(&new_pw, &salt);
        db.admin.password_salt = salt;
        db.save_atomic(&db_path)?;
        println!("Admin password updated successfully.");
        println!("Panel URL : {}", db.admin.login_url());
        println!("Username  : {}", db.admin.username);
        return Ok(());
    }

    // Handle `--clear-split` / `--set-split-uplink` / `--set-split-xhttp-mode`
    if args.clear_split {
        db.server.asymmetric_control_endpoint = None;
        db.server.vless_uplink_host = None;
        db.server.vless_uplink_port = None;
        db.save_atomic(&db_path)?;
        println!("Dual-VPS asymmetric split cleared (reverted to single-VPS mode).");
        println!("Restart `loca-server` (or let panel reload) to broadcast updated subscriptions.");
        return Ok(());
    }
    if args.set_split_uplink.is_some()
        || args.set_split_vless_port.is_some()
        || args.set_split_cyl_port.is_some()
        || args.set_split_xhttp_mode.is_some()
    {
        if let Some(raw_host) = args.set_split_uplink.as_deref() {
            let clean = parse_clean_split_host(raw_host)?;
            db.server.vless_uplink_host = Some(clean.clone());
            if let Some(vp) = args.set_split_vless_port {
                db.server.vless_uplink_port = (vp > 0).then_some(vp);
            }
            let cyl_port = args
                .set_split_cyl_port
                .unwrap_or(db.server.loca_tcp_port);
            if cyl_port == 0 {
                db.server.asymmetric_control_endpoint = None;
            } else {
                db.server.asymmetric_control_endpoint = Some(fmt_host_port_cli(&clean, cyl_port));
            }
        } else {
            if let Some(vp) = args.set_split_vless_port {
                db.server.vless_uplink_port = (vp > 0).then_some(vp);
            }
            if let Some(cyl_port) = args.set_split_cyl_port {
                if cyl_port == 0 {
                    db.server.asymmetric_control_endpoint = None;
                } else {
                    let base_host = db
                        .server
                        .vless_uplink_host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            db.server
                                .asymmetric_control_endpoint
                                .as_deref()
                                .map(extract_host_only_cli)
                                .filter(|s| !s.is_empty())
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "--set-split-cyl-port requires an existing uplink host or --set-split-uplink <HOST>"
                            )
                        })?;
                    db.server.asymmetric_control_endpoint =
                        Some(fmt_host_port_cli(&base_host, cyl_port));
                }
            }
        }
        if let Some(mode) = args.set_split_xhttp_mode.as_deref() {
            db.server.vless_xhttp_mode = match mode.trim() {
                "stream-up" => "stream-up".into(),
                "auto" => "auto".into(),
                "packet-up" => "packet-up".into(),
                other => anyhow::bail!(
                    "Invalid --set-split-xhttp-mode '{other}'; expected packet-up, stream-up, or auto"
                ),
            };
        }
        db.save_atomic(&db_path)?;
        print_dual_vps_split_summary(&db);
        return Ok(());
    }

    if args.print_split_cmd {
        print_dual_vps_split_summary(&db);
        return Ok(());
    }

    if dirty {
        db.save_atomic(&db_path)?;
    }

    // Handle `--init` / `--gen-config`
    if args.init || args.gen_config {
        println!("================================================================");
        println!("  CathaysiaLink 服务端初始化完成");
        println!("================================================================");
        println!("  数据库文件 : {}", db_path.display());
        println!("  面板地址   : {}", db.admin.login_url());
        println!("  管理员账号 : {}", db.admin.username);
        if custom_pass_applied {
            println!("  初始密码   : (已按 --admin-pass 参数更新为指定密码)");
        } else if let Some(pw) = initial_pw {
            println!("  初始密码   : {pw}");
        } else {
            println!("  初始密码   : (已存在旧数据库，如需重置请运行 --reset-admin <新密码>)");
        }
        if let Some(first) = db.lines.first() {
            if let Ok(uri) = db.build_loca_uri(first) {
                println!("  默认线路   : {uri}");
            }
        }
        return Ok(());
    }

    if args.panel_info {
        let now = unix_now_secs();
        println!("Panel URL : {}", db.admin.login_url());
        println!("Base Path : {}", db.admin.base_path);
        println!("Username  : {}", db.admin.username);
        println!("PublicHost: {}", db.admin.public_host);
        println!(
            "Ports     : LocaProto TCP/UDP :{} | VLESS TCP :{} | Hy2 UDP :{}",
            db.server.loca_tcp_port, db.server.vless_port, db.server.hy2_port
        );
        if let Some(up_host) = db
            .server
            .vless_uplink_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let up_port = db.server.vless_uplink_port.unwrap_or(db.server.vless_port);
            let mode = match db.server.vless_xhttp_mode.trim() {
                "stream-up" => "stream-up",
                "auto" => "auto",
                _ => "packet-up",
            };
            println!(
                "Dual-VPS  : ENABLED | VLESS Uplink {}:{} ({}) -> Downlink {}:{} | CYL Ctrl {}",
                up_host,
                up_port,
                mode,
                db.effective_host(),
                db.server.vless_port,
                db.server
                    .asymmetric_control_endpoint
                    .as_deref()
                    .unwrap_or("(single-VPS)")
            );
        } else if let Some(ctrl) = db
            .server
            .asymmetric_control_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            println!("Dual-VPS  : CYL Ctrl ONLY -> {ctrl} (VLESS single-VPS)");
        } else {
            println!("Dual-VPS  : Single-VPS mode (not split)");
        }
        println!("Lines ({}):", db.lines.len());
        for l in &db.lines {
            println!(
                "  - [{}] {} {} ({}) | used={:.2}GB | desktop_sub={}",
                l.status_label(now),
                l.flag,
                l.name,
                l.id,
                l.used_total_bytes() as f64 / (1024.0 * 1024.0 * 1024.0),
                db.build_desktop_sub_url(l)
            );
        }
        return Ok(());
    }

    if args.print_uri {
        let now = unix_now_secs();
        let line = db
            .lines
            .iter()
            .find(|l| l.evaluate_status(now) == TenantStatus::Active)
            .or_else(|| db.lines.first())
            .ok_or_else(|| anyhow::anyhow!("no country lines configured"))?;
        println!("{}", db.build_loca_uri(line)?);
        return Ok(());
    }

    if args.print_vless_uri {
        let now = unix_now_secs();
        let line = db
            .lines
            .iter()
            .find(|l| l.evaluate_status(now) == TenantStatus::Active)
            .or_else(|| db.lines.first())
            .ok_or_else(|| anyhow::anyhow!("no country lines configured"))?;
        let uri = db
            .build_vless_uri(line)
            .ok_or_else(|| anyhow::anyhow!("VLESS+XHTTP+REALITY is disabled or missing keys"))?;
        println!("{uri}");
        return Ok(());
    }

    if let Some(pw) = initial_pw {
        info!("================================================================");
        info!("  FIRST BOOT — LocaPanel Credentials (save securely!)");
        info!("  Panel URL : {}", db.admin.login_url());
        info!("  Username  : {}", db.admin.username);
        info!("  Password  : {pw}");
        info!("================================================================");
    }

    // Load certificates for LocaProto TCP + QUIC
    let (udp_certs, udp_key, tcp_tls_acceptor) = if db.server.camo_mode == "own_cert" {
        let cert_path = db
            .server
            .cert_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("camo_mode=own_cert requires cert_path"))?;
        let key_path = db
            .server
            .key_path
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("camo_mode=own_cert requires key_path"))?;
        let (certs, key, pin) = load_pem_cert_and_key(Path::new(cert_path), Path::new(key_path))?;
        db.server.udp_cert_pin_sha256 = Some(pin.clone());
        let tcp_tls = build_server_tls_config(
            certs.clone(),
            key.clone_key(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        info!("Loaded OwnCert PEM from {cert_path} (SHA256 pin: {pin})");
        (certs, key, Some(TlsAcceptor::from(Arc::new(tcp_tls))))
    } else {
        let sni = db
            .server
            .decoy_host
            .split(':')
            .next()
            .unwrap_or("www.microsoft.com");
        let rt_dir = data_dir.join("runtime");
        let _ = std::fs::create_dir_all(&rt_dir);
        let loca_cert_pem = rt_dir.join("loca_udp_cert.pem");
        let loca_key_pem = rt_dir.join("loca_udp_key.pem");
        if !loca_cert_pem.exists() || !loca_key_pem.exists() {
            if let Ok(certified) = rcgen::generate_simple_self_signed(vec![sni.to_string()]) {
                let _ = std::fs::write(&loca_cert_pem, certified.cert.pem());
                let _ = std::fs::write(&loca_key_pem, certified.key_pair.serialize_pem());
            }
        }
        let (certs, key, pin) = if loca_cert_pem.exists() && loca_key_pem.exists() {
            load_pem_cert_and_key(&loca_cert_pem, &loca_key_pem)?
        } else {
            let (c, k, p) = generate_self_signed_cert(sni)?;
            (vec![c], k, p)
        };
        if db.server.udp_cert_pin_sha256.as_deref() != Some(pin.as_str()) {
            db.server.udp_cert_pin_sha256 = Some(pin.clone());
            let _ = db.save_atomic(&db_path);
        }
        info!(
            "Running BorrowDecoy mode (decoy={}) | Persistent UDP Cert Pin: {pin}",
            db.server.decoy_host
        );
        (certs, key, None)
    };

    let sessions: Arc<DashMap<u64, Arc<ManagedSession>>> = Arc::new(DashMap::new());
    let line_counters: Arc<DashMap<String, Arc<LineTrafficCounter>>> = Arc::new(DashMap::new());

    let sessions_for_live = sessions.clone();
    let live_sessions_fn: Arc<dyn Fn() -> HashMap<String, LineLiveStats> + Send + Sync> =
        Arc::new(move || {
            let mut stats: HashMap<String, (usize, HashSet<IpAddr>)> = HashMap::new();
            for entry in sessions_for_live.iter() {
                let m = entry.value();
                if !m.session.is_closed()
                    && m.last_activity.lock().elapsed() <= Duration::from_secs(600)
                {
                    let e = stats.entry(m.line_id.clone()).or_default();
                    e.0 += 1;
                    e.1.insert(*m.peer_ip.lock());
                }
            }
            stats
                .into_iter()
                .map(|(lid, (cnt, ips))| {
                    let mut ip_list: Vec<String> = ips.into_iter().map(|ip| ip.to_string()).collect();
                    ip_list.sort();
                    (
                        lid,
                        LineLiveStats {
                            sessions: cnt,
                            active_ips: ip_list.len(),
                            ip_list,
                        },
                    )
                })
                .collect()
        });

    let sessions_for_kick = sessions.clone();
    let kick_line_fn: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |target_line_id: &str| {
        let sids: Vec<u64> = sessions_for_kick
            .iter()
            .filter(|e| e.value().line_id == target_line_id)
            .map(|e| *e.key())
            .collect();
        for sid in sids {
            if let Some((_, m)) = sessions_for_kick.remove(&sid) {
                m.session.close();
                info!("Kicked active session {sid:#x} for line {target_line_id}");
            }
        }
    });

    let reload_notify = Arc::new(Notify::new());
    let panel_state = Arc::new(PanelSharedState {
        db: RwLock::new(db.clone()),
        db_path: db_path.clone(),
        orchestrator: orchestrator.clone(),
        reload_notify: reload_notify.clone(),
        live_sessions_fn,
        kick_line_fn,
    });

    // Initial sync of Xray + Hysteria2 + Linux UDP port hopping!
    orchestrator.sync(&db).await;

    let runtime = Arc::new(ServerRuntime {
        panel: panel_state.clone(),
        replay_guard: Arc::new(ReplayGuard::new()),
        sessions: sessions.clone(),
        line_counters: line_counters.clone(),
        device_admit_lock: Mutex::new(()),
        next_cid: AtomicU32::new(1),
    });

    // Background Task 1: 10s Unified 3-Protocol Traffic Accounting + Expiry/Quota Enforcer
    {
        let rt = runtime.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            let mut prev_active: HashMap<String, bool> = HashMap::new();
            loop {
                tick.tick().await;
                let db_snap = rt.panel.db.read().clone();
                let sidecar_deltas = rt.panel.orchestrator.poll_sidecar_traffic(&db_snap).await;

                // Drain LocaProto per-line atomic counters
                let mut loca_deltas: HashMap<String, (u64, u64)> = HashMap::new();
                for entry in rt.line_counters.iter() {
                    let (u, d) = entry.value().drain();
                    if u > 0 || d > 0 {
                        loca_deltas.insert(entry.key().clone(), (u, d));
                    }
                }

                let now = unix_now_secs();
                let mut mutated_traffic = false;
                let mut newly_inactive: Vec<String> = Vec::new();
                let mut need_orchestrator_sync = false;

                {
                    let mut db_w = rt.panel.db.write();
                    for line in &mut db_w.lines {
                        if let Some((u, d)) = loca_deltas.get(&line.id) {
                            line.used_up_bytes = line.used_up_bytes.saturating_add(*u);
                            line.used_down_bytes = line.used_down_bytes.saturating_add(*d);
                            mutated_traffic = true;
                        }
                        if let Some((u, d)) = sidecar_deltas.get(&line.id) {
                            line.used_up_bytes = line.used_up_bytes.saturating_add(*u);
                            line.used_down_bytes = line.used_down_bytes.saturating_add(*d);
                            mutated_traffic = true;
                        }
                        let is_act = line.evaluate_status(now) == TenantStatus::Active;
                        let was_act = prev_active.insert(line.id.clone(), is_act).unwrap_or(is_act);
                        if was_act && !is_act {
                            newly_inactive.push(line.id.clone());
                            need_orchestrator_sync = true;
                        }
                    }
                    if mutated_traffic {
                        if let Err(e) = db_w.save_atomic(&rt.panel.db_path) {
                            warn!("Failed saving traffic accounting DB: {e}");
                        }
                    }
                }

                for lid in newly_inactive {
                    warn!("CountryLine {lid} expired or exceeded quota -> revoking across all 3 protocols!");
                    (rt.panel.kick_line_fn)(&lid);
                }
                if need_orchestrator_sync {
                    let snap = rt.panel.db.read().clone();
                    rt.panel.orchestrator.sync(&snap).await;
                }
            }
        });
    }

    // Background Task 2: Idle Session Reaper (7x24 zero leak)
    {
        let sess_map = sessions.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let stale: Vec<u64> = sess_map
                    .iter()
                    .filter(|e| e.value().last_activity.lock().elapsed() > Duration::from_secs(600))
                    .map(|e| *e.key())
                    .collect();
                for sid in stale {
                    if let Some((_, m)) = sess_map.remove(&sid) {
                        m.session.close();
                        info!("Reaped idle LocaSession {sid:#x}");
                    }
                }
            }
        });
    }

    // Background Task 3: 1s Server JSONL Telemetry Recorder (`<data_dir>/logs/telemetry.jsonl`)
    {
        let sess_rec = sessions.clone();
        let rec_dir = log_dir.clone();
        tokio::spawn(async move {
            let Ok(recorder) = JsonlRecorder::open(&rec_dir, "telemetry") else {
                warn!("Failed to open server telemetry.jsonl in {}", rec_dir.display());
                return;
            };
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if sess_rec.is_empty() {
                    continue;
                }
                let ts_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                for entry in sess_rec.iter() {
                    let sid = *entry.key();
                    let m = entry.value();
                    let d = m.session.diagnostics();
                    recorder.record(&serde_json::json!({
                        "ts_ms": ts_ms,
                        "role": "server",
                        "session_id_hex": format!("{sid:#x}"),
                        "line_id": m.line_id,
                        "idle_secs": m.last_activity.lock().elapsed().as_secs(),
                        "rx_bps": d.telemetry.rx_bps,
                        "tx_bps": d.telemetry.tx_bps,
                        "avg_rtt_ms": d.telemetry.avg_rtt_ms,
                        "p0_latency_ms": d.telemetry.p0_latency_ms,
                        "packet_loss_pct": d.telemetry.packet_loss_pct,
                        "failover_count": d.telemetry.failover_count,
                        "active_streams": d.telemetry.active_streams,
                        "tx_queue": [d.tx_queue_p0, d.tx_queue_p1, d.tx_queue_p2],
                        "inflight": { "total": d.inflight_total, "udp": d.inflight_udp, "tcp": d.inflight_tcp },
                        "drops": {
                            "tx_queue_drops": d.tx_queue_drops,
                            "rescue_total": d.rescue_frames_total,
                            "rescue_dropped": d.rescue_frames_dropped,
                            "tcp_inflight_evictions": d.tcp_inflight_evictions,
                            "reorder_limit_rejects": d.reorder_limit_rejects,
                            "rx_cap_resets": d.rx_cap_resets,
                        },
                        "retx": {
                            "arq": d.arq_retransmits,
                            "fast": d.fast_retransmits,
                            "hedged": d.telemetry.hedged_frames,
                            "fec_recovered": d.telemetry.fec_recovered_frames,
                        },
                        "carrier_events": {
                            "kills": d.carrier_kills,
                            "dead_evictions": d.carrier_dead_evictions,
                        },
                        "stalled_streams": d.stalled_streams,
                        "carriers": d.telemetry.carriers,
                    }));
                }
            }
        });
    }

    // Localhost-only read-only diagnostics API (default 127.0.0.1:19091)
    {
        #[derive(Clone)]
        struct ServerDebugState {
            sessions: Arc<DashMap<u64, Arc<ManagedSession>>>,
            log_dir: PathBuf,
        }
        #[derive(serde::Deserialize)]
        struct LogQuery {
            lines: Option<usize>,
        }
        async fn dbg_health(State(st): State<ServerDebugState>) -> impl IntoResponse {
            Json(serde_json::json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "log_dir": st.log_dir.to_string_lossy(),
                "active_sessions": st.sessions.len(),
            }))
        }
        async fn dbg_sessions(State(st): State<ServerDebugState>) -> impl IntoResponse {
            let mut out = Vec::new();
            for e in st.sessions.iter() {
                let sid = *e.key();
                let m = e.value();
                out.push(serde_json::json!({
                    "session_id_hex": format!("{sid:#x}"),
                    "line_id": m.line_id,
                    "idle_secs": m.last_activity.lock().elapsed().as_secs(),
                    "diag": m.session.diagnostics(),
                }));
            }
            Json(out)
        }
        async fn dbg_logs(
            State(st): State<ServerDebugState>,
            Query(q): Query<LogQuery>,
        ) -> impl IntoResponse {
            let max_lines = q.lines.unwrap_or(200).clamp(1, 2000);
            let p = st.log_dir.join("loca-server.log");
            match tail_lines(&p, max_lines) {
                Ok(text) => (StatusCode::OK, text).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            }
        }

        let bind_str = std::env::var("CYL_SERVER_DEBUG_LISTEN")
            .unwrap_or_else(|_| "127.0.0.1:19091".into());
        let bind_addr: SocketAddr = bind_str
            .parse()
            .unwrap_or_else(|_| "127.0.0.1:19091".parse().unwrap());
        if bind_addr.ip().is_loopback() {
            let dbg_state = ServerDebugState {
                sessions: sessions.clone(),
                log_dir: log_dir.clone(),
            };
            let dbg_router = Router::new()
                .route("/debug/health", get(dbg_health))
                .route("/debug/sessions", get(dbg_sessions))
                .route("/debug/logs", get(dbg_logs))
                .with_state(dbg_state);
            match TcpListener::bind(bind_addr).await {
                Ok(listener) => {
                    info!("Server debug API listening on {bind_addr}");
                    tokio::spawn(async move {
                        if let Err(e) = axum::serve(listener, dbg_router).await {
                            warn!("Server debug API error: {e}");
                        }
                    });
                }
                Err(e) => warn!("Failed to bind server debug API {bind_addr}: {e}"),
            }
        } else {
            warn!("Refusing to bind server debug API to non-loopback address {bind_addr}");
        }
    }

    // Listener 1: CYL-Proto v2 Multi-Tenant TCP
    let tcp_addr = format!("0.0.0.0:{}", db.server.loca_tcp_port);
    let tcp_listener = TcpListener::bind(&tcp_addr).await?;
    info!("CYL-Proto v2 TCP listening on {tcp_addr}");
    let rt_tcp = runtime.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((sock, peer)) = tcp_listener.accept().await else {
                break;
            };
            let rt = rt_tcp.clone();
            let acc = tcp_tls_acceptor.clone();
            let cid = rt.next_cid.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let (tenants, decoy, fallback, pad) = {
                    let g = rt.panel.db.read();
                    (
                        g.tenant_keys(),
                        g.server.decoy_host.clone(),
                        g.server.fallback_web_addr.clone(),
                        g.server.anytls_padding,
                    )
                };
                match accept_server_tcp_multi(
                    cid,
                    sock,
                    peer,
                    &tenants,
                    rt.replay_guard.clone(),
                    acc,
                    decoy,
                    fallback,
                    pad,
                )
                .await
                {
                    Ok(AcceptedTcp::Authenticated {
                        line_id,
                        session_id,
                        carrier,
                    }) => {
                        match rt.try_get_or_create_session(
                            line_id.clone(),
                            session_id,
                            peer.ip(),
                            false,
                        ) {
                            Ok(sess) => {
                                sess.attach_carrier(carrier);
                                debug!("Attached StealthTCP carrier {cid} for line={line_id} session={session_id:#x}");
                            }
                            Err(st) => {
                                carrier.close();
                                info!("Rejected StealthTCP from {peer} on line={line_id}: {:?}", st);
                            }
                        }
                    }
                    Ok(AcceptedTcp::Rejected { line_id, status }) => {
                        info!("Rejected StealthTCP from {peer} on line={line_id}: {:?}", status);
                    }
                    Ok(AcceptedTcp::RelayedToDecoy) => {}
                    Err(e) => debug!("TCP accept from {peer} failed: {e}"),
                }
            });
        }
    });

    // Listener 2: CYL-Proto v2 Multi-Tenant QUIC/UDP (with optional stateless BLAKE3 obfuscation)
    let udp_bind: SocketAddr = format!("0.0.0.0:{}", db.server.loca_udp_port).parse()?;
    let cc_cfg = CongestionConfig {
        target_bps: (db.server.target_bandwidth_mbps.max(10) * 1_000_000) / 8,
        ..Default::default()
    };
    let udp_obfs_key = db.server.effective_udp_obfs_key();
    let quic_endpoint =
        build_quic_server_endpoint(udp_bind, udp_certs, udp_key, cc_cfg, udp_obfs_key)?;
    info!(
        "CYL-Proto v2 QUIC/UDP listening on {udp_bind} (udp_obfs={})",
        udp_obfs_key.is_some()
    );
    let rt_udp = runtime.clone();
    let udp_task = tokio::spawn(async move {
        while let Some(incoming) = quic_endpoint.accept().await {
            let rt = rt_udp.clone();
            let cid = rt.next_cid.fetch_add(1, Ordering::Relaxed);
            let peer_ip = incoming.remote_address().ip();
            tokio::spawn(async move {
                let tenants = rt.panel.db.read().tenant_keys();
                match accept_server_quic_multi(cid, incoming, &tenants, rt.replay_guard.clone())
                    .await
                {
                    Ok(AcceptedQuic::Authenticated {
                        line_id,
                        session_id,
                        carrier,
                    }) => {
                        match rt.try_get_or_create_session(
                            line_id.clone(),
                            session_id,
                            peer_ip,
                            true,
                        ) {
                            Ok(sess) => {
                                sess.attach_carrier(carrier);
                                debug!("Attached TurboUDP carrier {cid} for line={line_id} session={session_id:#x}");
                            }
                            Err(st) => {
                                carrier.close();
                                info!("Rejected TurboUDP from {peer_ip} on line={line_id}: {:?}", st);
                            }
                        }
                    }
                    Ok(AcceptedQuic::Rejected { line_id, status }) => {
                        info!("Rejected TurboUDP on line={line_id}: {:?}", status);
                    }
                    Err(e) => debug!("QUIC accept failed: {e}"),
                }
            });
        }
    });

    // Listener 3: LocaPanel Embedded Web UI & Subscription Server
    let panel_listen = db.admin.listen_addr.clone();
    let panel_url = db.admin.login_url();
    let panel_task = if !args.no_panel {
        let router = build_panel_router(panel_state.clone());
        let listener = TcpListener::bind(&panel_listen).await?;
        info!("LocaPanel Web UI listening on {panel_listen} -> {panel_url}");
        Some(tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                warn!("LocaPanel HTTP server error: {e}");
            }
        }))
    } else {
        info!("Running in --no-panel mode");
        None
    };

    #[cfg(unix)]
    let shutdown_sig = async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    };
    #[cfg(not(unix))]
    let shutdown_sig = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    tokio::select! {
        _ = tcp_task => {}
        _ = udp_task => {}
        _ = async {
            if let Some(t) = panel_task {
                let _ = t.await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
        _ = shutdown_sig => {
            info!("Shutting down loca-server & managed Xray/Hysteria2...");
        }
    }

    orchestrator.shutdown().await;
    Ok(())
}

fn parse_clean_split_host(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let clean = trimmed.trim_start_matches('[').trim_end_matches(']');
    if clean.is_empty() {
        anyhow::bail!("--set-split-uplink host must not be empty");
    }
    if clean.chars().any(char::is_whitespace) {
        anyhow::bail!("--set-split-uplink host '{raw}' must not contain whitespace");
    }
    if clean.contains(':') && clean.parse::<std::net::Ipv6Addr>().is_err() {
        anyhow::bail!(
            "--set-split-uplink expects a bare hostname or IP (without :port), got '{raw}'; pass ports via --set-split-vless-port / --set-split-cyl-port"
        );
    }
    Ok(clean.to_string())
}

fn extract_host_only_cli(ep: &str) -> String {
    let s = ep.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return h.to_string();
        }
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return s.to_string();
    }
    s.rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| s.to_string())
}

fn fmt_host_port_cli(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn extract_port_from_endpoint(ep: &str, default_port: u16) -> u16 {
    let s = ep.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((_, p)) = rest.split_once("]:") {
            if let Ok(port) = p.parse::<u16>() {
                if port > 0 {
                    return port;
                }
            }
        }
        return default_port;
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return default_port;
    }
    s.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port)
}

fn build_relay_install_oneliner(db: &PanelDb) -> String {
    let dl_host = db.effective_host();
    let vless_up_port = db.server.vless_uplink_port.unwrap_or(db.server.vless_port);
    let ctrl_port = db
        .server
        .asymmetric_control_endpoint
        .as_deref()
        .map(|ep| extract_port_from_endpoint(ep, db.server.loca_tcp_port))
        .unwrap_or(db.server.loca_tcp_port);
    let cyl_map = format!(
        "0.0.0.0:{}={}@cyl-ctrl",
        ctrl_port,
        fmt_host_port_cli(&dl_host, db.server.loca_tcp_port)
    );
    let vless_map = format!(
        "0.0.0.0:{}={}@xhttp-uplink",
        vless_up_port,
        fmt_host_port_cli(&dl_host, db.server.vless_port)
    );
    format!(
        "curl -fsSL https://raw.githubusercontent.com/lutingliang09-cpu/cathaysialink/main/deploy/install.sh | bash -s -- --non-interactive --relay-map {} --relay-map {}",
        shell_single_quote(&cyl_map),
        shell_single_quote(&vless_map),
    )
}

fn print_dual_vps_split_summary(db: &PanelDb) {
    let dl_host = db.effective_host();
    let mode = match db.server.vless_xhttp_mode.trim() {
        "stream-up" => "stream-up",
        "auto" => "auto",
        _ => "packet-up",
    };
    println!("================================================================");
    println!("  CathaysiaLink 双机上下行分离状态");
    println!("================================================================");
    println!("  主落地(下行)主机 : {dl_host} (CYL :{} | VLESS :{})", db.server.loca_tcp_port, db.server.vless_port);
    println!(
        "  CYL 控制上行     : {}",
        db.server
            .asymmetric_control_endpoint
            .as_deref()
            .unwrap_or("(未启用，走单机)")
    );
    if let Some(up) = db.server.vless_uplink_host.as_deref().filter(|s| !s.trim().is_empty()) {
        let up_port = db.server.vless_uplink_port.unwrap_or(db.server.vless_port);
        println!("  VLESS XHTTP 上行 : {} ({mode})", fmt_host_port_cli(up, up_port));
    } else {
        println!("  VLESS XHTTP 上行 : (未启用，走单机)");
    }
    println!();
    println!("  优化线中转机一键部署命令（在精品 CN2/9929/CMIN2 VPS 上直接粘贴执行）：");
    println!("  {}", build_relay_install_oneliner(db));
    println!("================================================================");
}

#[cfg(test)]
mod dns_cache_tests {
    use super::*;

    fn build_sample_dns_query(txid: [u8; 2], host: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&txid);
        p.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in host.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0x00);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        p
    }

    fn build_sample_dns_answer(txid: [u8; 2], host: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut p = build_sample_dns_query(txid, host);
        p[2] = 0x81;
        p[3] = 0x80; // QR=1, RCODE=0
        p[7] = 0x01; // ANCOUNT=1
        p.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE=A, CLASS=IN
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x04]); // RDLENGTH=4
        p.extend_from_slice(&ip);
        p
    }

    #[test]
    fn residential_dns_cache_parses_question_ttl_and_rewrites_txid() {
        let q1 = build_sample_dns_query([0x12, 0x34], "Edge.Example.COM");
        let (qname, qtype) = parse_dns_question(&q1).expect("valid question");
        assert_eq!(qname, "edge.example.com");
        assert_eq!(qtype, 1);

        let a1 = build_sample_dns_answer([0x12, 0x34], "Edge.Example.COM", [1, 2, 3, 4], 120);
        assert_eq!(extract_dns_cache_ttl(&a1), Some(Duration::from_secs(120)));

        let q2 = build_sample_dns_query([0xAB, 0xCD], "edge.example.com");
        let a2 = rewrite_dns_txid(&a1, &q2);
        assert_eq!(&a2[0..2], &[0xAB, 0xCD]);
        assert_eq!(&a2[2..], &a1[2..]);

        // TTL=0 records must never be cached
        let a_zero = build_sample_dns_answer([0x12, 0x34], "edge.example.com", [1, 2, 3, 4], 0);
        assert_eq!(extract_dns_cache_ttl(&a_zero), None);

        // Device limit TenantStatus round-trip
        assert_eq!(
            TenantStatus::from_code(TenantStatus::DeviceLimitExceeded as u8),
            Some(TenantStatus::DeviceLimitExceeded)
        );
    }

    #[test]
    fn dual_vps_split_cli_helpers_handle_ipv4_ipv6_and_custom_ports() {
        assert_eq!(fmt_host_port_cli("datalixde.cathaysiacloud.pro", 8443), "datalixde.cathaysiacloud.pro:8443");
        assert_eq!(fmt_host_port_cli("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(fmt_host_port_cli("[2001:db8::1]", 443), "[2001:db8::1]:443");

        assert_eq!(parse_clean_split_host("191.40.26.104").unwrap(), "191.40.26.104");
        assert_eq!(parse_clean_split_host("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert!(parse_clean_split_host("191.40.26.104:443").is_err());

        assert_eq!(extract_port_from_endpoint("191.40.26.104:2443", 443), 2443);
        assert_eq!(extract_port_from_endpoint("[2001:db8::1]:3443", 443), 3443);
        assert_eq!(extract_port_from_endpoint("2001:db8::1", 443), 443);
        assert_eq!(extract_port_from_endpoint("191.40.26.104:0", 443), 443);

        let (mut db, _) = PanelDb::init_default("45.90.99.38".into());
        db.server.camo_mode = "own_cert".into();
        db.server.domain = Some("datalixde.cathaysiacloud.pro".into());
        db.server.asymmetric_control_endpoint = Some("191.40.26.104:443".into());
        db.server.vless_uplink_host = Some("191.40.26.104".into());
        db.server.vless_uplink_port = Some(9443);
        let cmd = build_relay_install_oneliner(&db);
        assert!(cmd.contains("--relay-map '0.0.0.0:443=datalixde.cathaysiacloud.pro:443@cyl-ctrl'"));
        assert!(cmd.contains("--relay-map '0.0.0.0:9443=datalixde.cathaysiacloud.pro:8443@xhttp-uplink'"));
    }
}
