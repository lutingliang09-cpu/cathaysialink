use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info};

use loca_proto::{LocaDatagram, LocaSession, TargetAddr};

use crate::router::{RouteAction, Router};
use crate::sidecar::dial_via_local_socks5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDeviceSnapshot {
    pub ip: String,
    pub connections: u64,
    pub bytes_transferred: u64,
}

pub struct LanTracker {
    devices: DashMap<IpAddr, (AtomicU64, AtomicU64)>,
}

impl LanTracker {
    pub fn new() -> Self {
        Self {
            devices: DashMap::new(),
        }
    }

    pub fn record_conn(&self, ip: IpAddr) {
        if ip.is_loopback() {
            return;
        }
        let entry = self
            .devices
            .entry(ip)
            .or_insert_with(|| (AtomicU64::new(0), AtomicU64::new(0)));
        entry.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bytes(&self, ip: IpAddr, n: u64) {
        if ip.is_loopback() {
            return;
        }
        if let Some(entry) = self.devices.get(&ip) {
            entry.1.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> Vec<LanDeviceSnapshot> {
        self.devices
            .iter()
            .map(|e| LanDeviceSnapshot {
                ip: e.key().to_string(),
                connections: e.value().0.load(Ordering::Relaxed),
                bytes_transferred: e.value().1.load(Ordering::Relaxed),
            })
            .collect()
    }
}

impl Default for LanTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Real-time byte-counting wrapper for LAN/local client streams so the UI shows live MB
/// immediately even on long-lived HTTP/2 or live video connections!
struct LanCountingStream<'a> {
    inner: &'a mut TcpStream,
    peer_ip: IpAddr,
    tracker: &'a LanTracker,
}

impl<'a> AsyncRead for LanCountingStream<'a> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.tracker.record_bytes(self.peer_ip, delta);
            }
        }
        res
    }
}

impl<'a> AsyncWrite for LanCountingStream<'a> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.tracker.record_bytes(self.peer_ip, *n as u64);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Unified hybrid proxy backend shared by local HTTP+SOCKS5 inbound.
/// Supports zero-copy native `LocaProto` primary AND seamless hot-failover to a managed local
/// `xray` (VLESS+XHTTP+REALITY) or `hysteria` (Hysteria2) SOCKS5 sidecar without breaking local ports!
#[derive(Clone)]
pub struct ProxyBackend {
    pub primary: Option<LocaSession>,
    pub fallback_socks_port: Arc<AtomicU16>,
    pub use_fallback: Arc<AtomicBool>,
    pub active_label: Arc<Mutex<String>>,
}

impl ProxyBackend {
    pub fn loca_primary(session: LocaSession) -> Self {
        Self {
            primary: Some(session),
            fallback_socks_port: Arc::new(AtomicU16::new(0)),
            use_fallback: Arc::new(AtomicBool::new(false)),
            active_label: Arc::new(Mutex::new("CYL v2".into())),
        }
    }

    pub fn sidecar_only(socks_port: u16, label: String) -> Self {
        Self {
            primary: None,
            fallback_socks_port: Arc::new(AtomicU16::new(socks_port)),
            use_fallback: Arc::new(AtomicBool::new(true)),
            active_label: Arc::new(Mutex::new(label)),
        }
    }

    pub fn activate_fallback(&self, socks_port: u16, label: String) {
        self.fallback_socks_port.store(socks_port, Ordering::SeqCst);
        self.use_fallback.store(true, Ordering::SeqCst);
        *self.active_label.lock() = label;
    }

    pub fn restore_primary(&self) {
        self.use_fallback.store(false, Ordering::SeqCst);
        *self.active_label.lock() = "CYL v2".into();
    }

    pub fn is_fallback_active(&self) -> bool {
        self.use_fallback.load(Ordering::Relaxed)
    }

    pub fn label(&self) -> String {
        self.active_label.lock().clone()
    }

    async fn proxy_tcp<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client_stream: &mut S,
        target: TargetAddr,
        initial_bytes: Option<&[u8]>,
    ) -> anyhow::Result<u64> {
        let fb_port = self.fallback_socks_port.load(Ordering::Relaxed);
        let prefer_fb = self.use_fallback.load(Ordering::Relaxed) || self.primary.is_none();

        if prefer_fb && fb_port > 0 {
            let mut remote = dial_via_local_socks5(fb_port, &target).await?;
            if let Some(init) = initial_bytes {
                remote.write_all(init).await?;
            }
            let (a, b) = tokio::io::copy_bidirectional_with_sizes(
                client_stream,
                &mut remote,
                64 * 1024,
                64 * 1024,
            )
            .await?;
            return Ok(a + b);
        }

        if let Some(sess) = &self.primary {
            // 0-RTT OpenStream piggyback: carry already-buffered initial bytes OR grab the
            // immediate TLS ClientHello (arriving within <1ms over loopback/LAN) in the same
            // P0 OpenStream frame so server flushes ClientHello the instant outbound connects!
            let mut init_payload = match initial_bytes {
                Some(b) if !b.is_empty() => Bytes::copy_from_slice(b),
                _ => {
                    let mut peek_buf = [0u8; 1024];
                    match tokio::time::timeout(
                        Duration::from_millis(4),
                        client_stream.read(&mut peek_buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => return Ok(0),
                        Ok(Ok(n)) => Bytes::copy_from_slice(&peek_buf[..n]),
                        Ok(Err(e)) => return Err(e.into()),
                        Err(_) => Bytes::new(),
                    }
                }
            };
            let init_len = init_payload.len() as u64;
            let mut loca_stream = sess
                .open_tcp_stream_with_initial_data(target, std::mem::take(&mut init_payload))
                .await?;
            let (a, b) = tokio::io::copy_bidirectional_with_sizes(
                client_stream,
                &mut loca_stream,
                64 * 1024,
                64 * 1024,
            )
            .await?;
            return Ok(init_len + a + b);
        }

        anyhow::bail!("no active proxy backend available")
    }
}

/// Handle to stop the running mixed HTTP+SOCKS5 inbound listener cleanly.
pub struct InboundHandle {
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    accept_task: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub lan_tracker: Arc<LanTracker>,
    pub bound_addr: SocketAddr,
}

impl InboundHandle {
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        if let Some(h) = self.accept_task.lock().take() {
            h.abort();
        }
    }

    /// Stop the listener and wait until its bound `TcpListener` socket is fully released.
    pub async fn stop_and_wait(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        let handle = self.accept_task.lock().take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }
    }
}

impl Drop for InboundHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start mixed HTTP/HTTPS CONNECT + SOCKS5 (TCP + UDP ASSOCIATE) proxy listener.
pub async fn start_mixed_inbound(
    port: u16,
    lan_share: bool,
    session: LocaSession,
    incoming_dgrams: mpsc::Receiver<LocaDatagram>,
    router: Arc<Router>,
) -> anyhow::Result<InboundHandle> {
    start_mixed_inbound_backend(
        port,
        lan_share,
        ProxyBackend::loca_primary(session),
        Some(incoming_dgrams),
        router,
    )
    .await
}

/// Start mixed HTTP/HTTPS CONNECT + SOCKS5 listener backed by a hybrid `ProxyBackend`.
pub async fn start_mixed_inbound_backend(
    port: u16,
    lan_share: bool,
    backend: ProxyBackend,
    incoming_dgrams: Option<mpsc::Receiver<LocaDatagram>>,
    router: Arc<Router>,
) -> anyhow::Result<InboundHandle> {
    let bind_ip = if lan_share { "0.0.0.0" } else { "127.0.0.1" };
    let mut last_bind_err = None;
    let mut listener_opt = None;
    for attempt in 0..12 {
        match TcpListener::bind((bind_ip, port)).await {
            Ok(l) => {
                listener_opt = Some(l);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempt < 11 => {
                last_bind_err = Some(e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let listener = match listener_opt {
        Some(l) => l,
        None => {
            return Err(last_bind_err
                .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrInUse, "port busy"))
                .into())
        }
    };
    let bound_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let lan_tracker = Arc::new(LanTracker::new());

    let udp_routes: Arc<DashMap<u32, (Arc<UdpSocket>, SocketAddr)>> = Arc::new(DashMap::new());
    let next_udp_sid = Arc::new(AtomicU32::new(50_000));

    if let Some(mut inc_dg) = incoming_dgrams {
        let routes = udp_routes.clone();
        let sd = shutdown.clone();
        tokio::spawn(async move {
            while !sd.load(Ordering::Relaxed) {
                let Some(dg) = inc_dg.recv().await else {
                    break;
                };
                if let Some(entry) = routes.get(&dg.stream_id) {
                    let (sock, client_peer) = entry.value();
                    let pkt = encode_socks5_udp_packet(&dg.target, &dg.payload);
                    let _ = sock.send_to(&pkt, *client_peer).await;
                }
            }
        });
    }

    let sd_loop = shutdown.clone();
    let sd_notify_loop = shutdown_notify.clone();
    let tracker_loop = lan_tracker.clone();
    let accept_task = tokio::spawn(async move {
        info!("Mixed HTTP/SOCKS5 inbound listening on {bound_addr} (lan_share={lan_share})");
        loop {
            if sd_loop.load(Ordering::Relaxed) {
                break;
            }
            let accept_res = tokio::select! {
                biased;
                _ = sd_notify_loop.notified() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, peer)) = accept_res else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            tracker_loop.record_conn(peer.ip());

            let bk = backend.clone();
            let rtr = router.clone();
            let trk = tracker_loop.clone();
            let ur = udp_routes.clone();
            let nsid = next_udp_sid.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    handle_mixed_client(stream, peer, bk, rtr, trk, ur, nsid).await
                {
                    debug!("Inbound client {peer} ended: {e}");
                }
            });
        }
    });

    Ok(InboundHandle {
        shutdown,
        shutdown_notify,
        accept_task: parking_lot::Mutex::new(Some(accept_task)),
        lan_tracker,
        bound_addr,
    })
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    backend: ProxyBackend,
    router: Arc<Router>,
    tracker: Arc<LanTracker>,
    udp_routes: Arc<DashMap<u32, (Arc<UdpSocket>, SocketAddr)>>,
    next_udp_sid: Arc<AtomicU32>,
) -> anyhow::Result<()> {
    let mut peek = [0u8; 1];
    stream.read_exact(&mut peek).await?;
    if peek[0] == 0x05 {
        handle_socks5(stream, peer, backend, router, tracker, udp_routes, next_udp_sid).await
    } else {
        handle_http(stream, peek[0], peer, backend, router, tracker).await
    }
}

async fn handle_socks5(
    mut stream: TcpStream,
    peer: SocketAddr,
    backend: ProxyBackend,
    router: Arc<Router>,
    tracker: Arc<LanTracker>,
    udp_routes: Arc<DashMap<u32, (Arc<UdpSocket>, SocketAddr)>>,
    next_udp_sid: Arc<AtomicU32>,
) -> anyhow::Result<()> {
    let mut nmethods = [0u8; 1];
    stream.read_exact(&mut nmethods).await?;
    let mut methods = vec![0u8; nmethods[0] as usize];
    stream.read_exact(&mut methods).await?;

    // Accept No-Auth (0x00) preferentially, or RFC 1929 Username/Password (0x02) cleanly if
    // a mobile client (e.g. Shadowrocket imported with empty `:@`) only offers 0x02!
    if methods.contains(&0x00) {
        stream.write_all(&[0x05, 0x00]).await?;
    } else if methods.contains(&0x02) {
        stream.write_all(&[0x05, 0x02]).await?;
        let mut ver = [0u8; 1];
        stream.read_exact(&mut ver).await?;
        let mut ulen = [0u8; 1];
        stream.read_exact(&mut ulen).await?;
        let mut ubuf = vec![0u8; ulen[0] as usize];
        stream.read_exact(&mut ubuf).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pbuf).await?;
        stream.write_all(&[0x01, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0xFF]).await?;
        anyhow::bail!("no acceptable socks5 auth method");
    }

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        anyhow::bail!("bad socks5 version");
    }
    let cmd = hdr[1];
    let target = read_socks5_addr(&mut stream, hdr[3]).await?;
    let is_lan = !peer.ip().is_loopback();

    match cmd {
        0x01 => {
            let action = router.decide_for_client(&target, is_lan);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut counted = LanCountingStream {
                inner: &mut stream,
                peer_ip: peer.ip(),
                tracker: &tracker,
            };
            match action {
                RouteAction::Direct => {
                    let mut remote = TcpStream::connect(target.to_string()).await?;
                    let _ = remote.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut counted, &mut remote).await?;
                }
                RouteAction::Proxy => {
                    let _ = backend.proxy_tcp(&mut counted, target, None).await?;
                }
            }
        }
        0x03 => {
            let Some(sess_c) = backend.primary.clone() else {
                stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(());
            };
            let bind_ip = stream.local_addr()?.ip();
            let udp_sock = Arc::new(UdpSocket::bind((bind_ip, 0)).await?);
            let udp_local = udp_sock.local_addr()?;

            let mut reply = vec![0x05, 0x00, 0x00];
            match udp_local {
                SocketAddr::V4(v4) => {
                    reply.push(0x01);
                    reply.extend_from_slice(&v4.ip().octets());
                    reply.extend_from_slice(&v4.port().to_be_bytes());
                }
                SocketAddr::V6(v6) => {
                    reply.push(0x04);
                    reply.extend_from_slice(&v6.ip().octets());
                    reply.extend_from_slice(&v6.port().to_be_bytes());
                }
            }
            stream.write_all(&reply).await?;

            let udp_sid = next_udp_sid.fetch_add(1, Ordering::Relaxed);
            let sock_rx = udp_sock.clone();
            let routes_c = udp_routes.clone();
            let udp_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((n, client_addr)) = sock_rx.recv_from(&mut buf).await else {
                        break;
                    };
                    if let Some((dst, payload)) = decode_socks5_udp_packet(&buf[..n]) {
                        // Drop QUIC/HTTP3 UDP :443 cleanly! Forces TikTok iOS/Android Apps on
                        // Shadowrocket to fall back instantaneously (<50ms) to HTTP/2 over TCP :443,
                        // preventing QUIC-in-QUIC MTU stalls and residential-proxy UDP IP leaks.
                        if dst.port() == 443 || payload.len() > 3800 {
                            continue;
                        }
                        routes_c.insert(udp_sid, (sock_rx.clone(), client_addr));
                        let _ = sess_c
                            .send_datagram(udp_sid, dst, Bytes::copy_from_slice(payload))
                            .await;
                    }
                }
            });

            let mut drain = [0u8; 16];
            while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
            udp_task.abort();
            udp_routes.remove(&udp_sid);
        }
        _ => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
        }
    }
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    first_byte: u8,
    peer: SocketAddr,
    backend: ProxyBackend,
    router: Arc<Router>,
    tracker: Arc<LanTracker>,
) -> anyhow::Result<()> {
    // Buffered chunk read (1 syscall per request instead of 1-byte-at-a-time read_exact loop)
    let mut header_buf = Vec::with_capacity(2048);
    header_buf.push(first_byte);
    let mut chunk = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if header_buf.len() >= 16384 {
            anyhow::bail!("HTTP proxy header too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("unexpected EOF reading HTTP proxy header");
        }
        header_buf.extend_from_slice(&chunk[..n]);
    };

    let trailing = header_buf[hdr_end..].to_vec();
    header_buf.truncate(hdr_end);

    let req_str = String::from_utf8_lossy(&header_buf);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    let is_lan = !peer.ip().is_loopback();
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port(uri, 443)?;
        let action = router.decide_for_client(&target, is_lan);
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: CathaysiaLink/2.2\r\n\r\n")
            .await?;

        let mut counted = LanCountingStream {
            inner: &mut stream,
            peer_ip: peer.ip(),
            tracker: &tracker,
        };
        let init_opt = (!trailing.is_empty()).then_some(trailing.as_slice());
        match action {
            RouteAction::Direct => {
                let mut remote = TcpStream::connect(target.to_string()).await?;
                let _ = remote.set_nodelay(true);
                if let Some(init) = init_opt {
                    remote.write_all(init).await?;
                }
                let _ = tokio::io::copy_bidirectional(&mut counted, &mut remote).await?;
            }
            RouteAction::Proxy => {
                let _ = backend.proxy_tcp(&mut counted, target, init_opt).await?;
            }
        }
    } else {
        let host_hdr = req_str
            .lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .unwrap_or("");
        let target = if let Some(rest) = uri.strip_prefix("http://") {
            let authority = rest.split('/').next().unwrap_or(host_hdr);
            parse_host_port(authority, 80)?
        } else {
            parse_host_port(host_hdr, 80)?
        };

        let action = router.decide_for_client(&target, is_lan);
        let mut forward_buf = rewrite_proxy_http_request(&header_buf);
        if !trailing.is_empty() {
            forward_buf.extend_from_slice(&trailing);
        }
        let mut counted = LanCountingStream {
            inner: &mut stream,
            peer_ip: peer.ip(),
            tracker: &tracker,
        };
        match action {
            RouteAction::Direct => {
                let mut remote = TcpStream::connect(target.to_string()).await?;
                let _ = remote.set_nodelay(true);
                remote.write_all(&forward_buf).await?;
                let _ = tokio::io::copy_bidirectional(&mut counted, &mut remote).await?;
            }
            RouteAction::Proxy => {
                let _ = backend
                    .proxy_tcp(&mut counted, target, Some(&forward_buf))
                    .await?;
            }
        }
    }

    Ok(())
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> anyhow::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ipv4(ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut buf).await?;
            let dom = String::from_utf8(buf[..len[0] as usize].to_vec())?;
            let port = u16::from_be_bytes([buf[len[0] as usize], buf[len[0] as usize + 1]]);
            Ok(TargetAddr::Domain(dom, port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ipv6(Ipv6Addr::from(oct), port))
        }
        other => anyhow::bail!("unsupported socks5 atyp {other:#x}"),
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> anyhow::Result<TargetAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty target host");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip_s, port_s)) = rest.split_once("]:") {
            let ip: Ipv6Addr = ip_s.parse()?;
            let port: u16 = port_s.parse().unwrap_or(default_port);
            return Ok(TargetAddr::Ipv6(ip, port));
        }
    }
    let (host, port) = match trimmed.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(default_port)),
        None => (trimmed, default_port),
    };
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        Ok(TargetAddr::Ipv4(ip, port))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

fn decode_socks5_udp_packet(pkt: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if pkt.len() < 10 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((TargetAddr::Ipv4(ip, port), &pkt[10..]))
        }
        0x03 => {
            let len = pkt[4] as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let dom = std::str::from_utf8(&pkt[5..5 + len]).ok()?.to_string();
            let port = u16::from_be_bytes([pkt[5 + len], pkt[5 + len + 1]]);
            Some((TargetAddr::Domain(dom, port), &pkt[5 + len + 2..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((TargetAddr::Ipv6(Ipv6Addr::from(oct), port), &pkt[22..]))
        }
        _ => None,
    }
}

fn encode_socks5_udp_packet(addr: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match addr {
        TargetAddr::Ipv4(ip, port) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(dom, port) => {
            let b = dom.as_bytes();
            out.push(0x03);
            out.push(b.len().min(255) as u8);
            out.extend_from_slice(&b[..b.len().min(255)]);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ipv6(ip, port) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn rewrite_proxy_http_request(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let Some((first_line, rest)) = text.split_once("\r\n") else {
        return raw.to_vec();
    };
    let mut parts = first_line.splitn(3, ' ');
    let (Some(method), Some(uri), Some(ver)) = (parts.next(), parts.next(), parts.next()) else {
        return raw.to_vec();
    };
    let new_uri = if let Some(after_scheme) = uri.strip_prefix("http://") {
        match after_scheme.find('/') {
            Some(pos) => &after_scheme[pos..],
            None => "/",
        }
    } else {
        uri
    };
    let mut out = String::with_capacity(raw.len());
    out.push_str(&format!("{method} {new_uri} {ver}\r\n"));
    for line in rest.split("\r\n") {
        if line.to_ascii_lowercase().starts_with("proxy-connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    // Remove extra trailing \r\n added by loop when `rest` ended with \r\n\r\n
    if out.ends_with("\r\n\r\n\r\n") {
        out.truncate(out.len() - 2);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rapid_stop_and_rebind_same_port_succeeds() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let (sess, _, _) = loca_proto::LocaSession::new(
            0x9999,
            loca_proto::SessionRole::Client,
            loca_proto::ProtocolTuning::preset_tiktok_live(),
        );
        let router = Arc::new(Router::new(Default::default(), "127.0.0.1".into()));

        for i in 0..5 {
            let handle = start_mixed_inbound_backend(
                port,
                false,
                ProxyBackend::loca_primary(sess.clone()),
                None,
                router.clone(),
            )
            .await
            .unwrap_or_else(|e| panic!("cycle {i} failed to bind port {port}: {e}"));
            assert_eq!(handle.bound_addr.port(), port);
            handle.stop_and_wait().await;
        }
        sess.close();
    }
}
