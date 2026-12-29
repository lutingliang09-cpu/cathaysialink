use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

use loca_proto::{TargetAddr, UpstreamProxyConfig};

const SOCKS5_POOL_TARGET: usize = 16;
const SOCKS5_POOL_MAX_IDLE: usize = 24;
const SOCKS5_POOL_MAX_AGE: Duration = Duration::from_secs(25);
const DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const DNS_CACHE_MAX_ENTRIES: usize = 4096;

struct Socks5PoolEntry {
    idle: Mutex<VecDeque<(TcpStream, Instant)>>,
    refilling: AtomicUsize,
}

fn socks5_pool_map() -> &'static DashMap<String, Arc<Socks5PoolEntry>> {
    static POOL: OnceLock<DashMap<String, Arc<Socks5PoolEntry>>> = OnceLock::new();
    POOL.get_or_init(DashMap::new)
}

fn dns_cache_map() -> &'static DashMap<(String, u16), (SocketAddr, Instant)> {
    static CACHE: OnceLock<DashMap<(String, u16), (SocketAddr, Instant)>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Connect to `target` either directly from the VPS OR chained through an upstream
/// static residential / dual-ISP SOCKS5 or HTTP CONNECT proxy (eliminating TikTok risk control).
pub async fn dial_outbound_tcp(
    target: &TargetAddr,
    upstream: &UpstreamProxyConfig,
) -> anyhow::Result<TcpStream> {
    let stream = if upstream.enabled && !upstream.host.is_empty() {
        tokio::time::timeout(Duration::from_secs(10), async {
            match upstream.protocol.to_ascii_lowercase().as_str() {
                "http" | "https" => dial_via_http_connect(target, upstream).await,
                _ => dial_via_socks5(target, upstream).await,
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("upstream proxy handshake timeout ({}:{})", upstream.host, upstream.port))??
    } else {
        dial_direct(target).await?
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn dial_direct(target: &TargetAddr) -> anyhow::Result<TcpStream> {
    match target {
        TargetAddr::Ipv4(ip, p) => {
            let addr = SocketAddr::from((*ip, *p));
            Ok(tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("direct connect timeout to {addr}"))??)
        }
        TargetAddr::Ipv6(ip, p) => {
            let addr = SocketAddr::from((*ip, *p));
            Ok(tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("direct connect timeout to {addr}"))??)
        }
        TargetAddr::Domain(d, p) => {
            let cache = dns_cache_map();
            let key = (d.to_ascii_lowercase(), *p);
            if let Some(entry) = cache.get(&key) {
                let (cached_addr, cached_at) = *entry.value();
                drop(entry);
                if cached_at.elapsed() < DNS_CACHE_TTL {
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(cached_addr))
                            .await
                    {
                        return Ok(stream);
                    }
                    cache.remove(&key);
                } else {
                    cache.remove(&key);
                }
            }

            let resolved: Vec<SocketAddr> =
                tokio::time::timeout(Duration::from_secs(5), lookup_host((d.as_str(), *p)))
                    .await
                    .map_err(|_| anyhow::anyhow!("DNS lookup timeout for {d}:{p}"))??
                    .collect();
            if resolved.is_empty() {
                anyhow::bail!("DNS returned no addresses for {d}:{p}");
            }
            let mut last_err = None;
            for addr in resolved.into_iter().take(4) {
                match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        if cache.len() >= DNS_CACHE_MAX_ENTRIES {
                            cache.retain(|_, (_, ts)| ts.elapsed() < DNS_CACHE_TTL);
                        }
                        cache.insert(key, (addr, Instant::now()));
                        return Ok(stream);
                    }
                    Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
                    Err(_) => last_err = Some(anyhow::anyhow!("direct connect timeout to {addr}")),
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("direct connect failed for {d}:{p}")))
        }
    }
}

fn socks5_pool_key(up: &UpstreamProxyConfig) -> String {
    format!(
        "{}:{}:{}:{}",
        up.host,
        up.port,
        up.username.as_deref().unwrap_or(""),
        up.password.as_deref().unwrap_or("")
    )
}

fn get_or_create_socks5_entry(key: &str) -> Arc<Socks5PoolEntry> {
    socks5_pool_map()
        .entry(key.to_string())
        .or_insert_with(|| {
            Arc::new(Socks5PoolEntry {
                idle: Mutex::new(VecDeque::with_capacity(SOCKS5_POOL_MAX_IDLE)),
                refilling: AtomicUsize::new(0),
            })
        })
        .clone()
}

/// Proactively warm the authenticated SOCKS5 upstream pool when a session attaches so the very
/// first burst of connections pays zero extra TCP+SOCKS5 auth RTTs.
pub fn prewarm_upstream(up: &UpstreamProxyConfig) {
    if !up.enabled || up.host.is_empty() {
        return;
    }
    if !matches!(up.protocol.to_ascii_lowercase().as_str(), "socks5" | "socks" | "") {
        return;
    }
    let key = socks5_pool_key(up);
    let entry = get_or_create_socks5_entry(&key);
    let current_len = {
        let mut g = entry.idle.lock();
        g.retain(|(_, ts)| ts.elapsed() < SOCKS5_POOL_MAX_AGE);
        g.len()
    };
    spawn_socks5_refill(entry, up.clone(), current_len);
}

fn pop_prewarmed_socks5(entry: &Socks5PoolEntry) -> (Option<TcpStream>, usize) {
    let mut g = entry.idle.lock();
    let mut picked = None;
    while let Some((sock, created_at)) = g.pop_front() {
        if created_at.elapsed() < SOCKS5_POOL_MAX_AGE {
            picked = Some(sock);
            break;
        }
    }
    (picked, g.len())
}

fn spawn_socks5_refill(entry: Arc<Socks5PoolEntry>, up: UpstreamProxyConfig, current_len: usize) {
    let inflight = entry.refilling.load(Ordering::Relaxed);
    let total_planned = current_len + inflight;
    if total_planned >= SOCKS5_POOL_TARGET {
        return;
    }
    let need = SOCKS5_POOL_TARGET - total_planned;
    for _ in 0..need {
        let prev = entry.refilling.fetch_add(1, Ordering::Relaxed);
        if prev >= SOCKS5_POOL_TARGET {
            entry.refilling.fetch_sub(1, Ordering::Relaxed);
            break;
        }
        let e_c = entry.clone();
        let up_c = up.clone();
        tokio::spawn(async move {
            if let Ok(sock) = connect_and_auth_socks5(&up_c).await {
                let mut g = e_c.idle.lock();
                if g.len() < SOCKS5_POOL_MAX_IDLE {
                    g.push_back((sock, Instant::now()));
                }
            }
            e_c.refilling.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

async fn connect_and_auth_socks5(up: &UpstreamProxyConfig) -> anyhow::Result<TcpStream> {
    let proxy_addr = format!("{}:{}", up.host, up.port);
    let mut s = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&proxy_addr))
        .await
        .map_err(|_| anyhow::anyhow!("upstream SOCKS5 connect timeout ({proxy_addr})"))??;
    // Set TCP_NODELAY BEFORE the 3-step SOCKS5 handshake to avoid Nagle + Delayed ACK (+40-80ms)!
    let _ = s.set_nodelay(true);

    let has_auth = up
        .username
        .as_deref()
        .map(|u| !u.is_empty())
        .unwrap_or(false);

    // 1. Greeting
    if has_auth {
        s.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await?;
    if rep[0] != 0x05 {
        anyhow::bail!("invalid SOCKS5 server version {}", rep[0]);
    }

    // 2. Username/Password auth (RFC 1929) if selected
    match rep[1] {
        0x00 => {}
        0x02 => {
            let user = up.username.as_deref().unwrap_or("").as_bytes();
            let pass = up.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                anyhow::bail!("SOCKS5 credentials too long");
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            s.write_all(&auth).await?;

            let mut auth_rep = [0u8; 2];
            s.read_exact(&mut auth_rep).await?;
            if auth_rep[1] != 0x00 {
                anyhow::bail!("upstream SOCKS5 authentication failed");
            }
        }
        other => anyhow::bail!("upstream SOCKS5 unsupported auth method {other:#x}"),
    }
    Ok(s)
}

async fn send_socks5_connect(s: &mut TcpStream, target: &TargetAddr) -> anyhow::Result<()> {
    // 3. CONNECT request (passes Domain verbatim so residential exit resolves DNS!)
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ipv4(ip, port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let b = domain.as_bytes();
            if b.len() > 255 {
                anyhow::bail!("domain too long for SOCKS5");
            }
            req.push(0x03);
            req.push(b.len() as u8);
            req.extend_from_slice(b);
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ipv6(ip, port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    s.write_all(&req).await?;

    // 4. Read reply header
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        anyhow::bail!("upstream SOCKS5 CONNECT rejected (rep={:#x})", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            s.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            s.read_exact(&mut dlen).await?;
            let mut skip = vec![0u8; dlen[0] as usize + 2];
            s.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            s.read_exact(&mut skip).await?;
        }
        other => anyhow::bail!("invalid SOCKS5 BND atyp {other:#x}"),
    }
    Ok(())
}

/// Full RFC 1928 + RFC 1929 SOCKS5 client with domain-level remote DNS (zero DNS leak)
/// and pre-warmed authenticated socket pooling (saves 3 full RTTs per new TikTok Live stream!).
async fn dial_via_socks5(
    target: &TargetAddr,
    up: &UpstreamProxyConfig,
) -> anyhow::Result<TcpStream> {
    let key = socks5_pool_key(up);
    let entry = get_or_create_socks5_entry(&key);
    let (pooled_opt, remaining) = pop_prewarmed_socks5(&entry);
    spawn_socks5_refill(entry, up.clone(), remaining);

    if let Some(mut pooled) = pooled_opt {
        if send_socks5_connect(&mut pooled, target).await.is_ok() {
            return Ok(pooled);
        }
    }

    let mut fresh = connect_and_auth_socks5(up).await?;
    send_socks5_connect(&mut fresh, target).await?;
    Ok(fresh)
}

/// HTTP CONNECT upstream client (with optional Basic Proxy-Authorization).
async fn dial_via_http_connect(
    target: &TargetAddr,
    up: &UpstreamProxyConfig,
) -> anyhow::Result<TcpStream> {
    let proxy_addr = format!("{}:{}", up.host, up.port);
    let mut s = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(&proxy_addr))
        .await
        .map_err(|_| anyhow::anyhow!("upstream HTTP proxy connect timeout ({proxy_addr})"))??;
    let _ = s.set_nodelay(true);

    let authority = target.to_string();
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(user) = up.username.as_deref().filter(|u| !u.is_empty()) {
        let pass = up.password.as_deref().unwrap_or("");
        let cred = STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    s.write_all(req.as_bytes()).await?;

    let mut resp = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while resp.len() < 4096 {
        s.read_exact(&mut byte).await?;
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&resp);
    let status_line = header_str.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        anyhow::bail!("upstream HTTP CONNECT failed: {status_line}");
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_prewarm_pool_serves_and_recovers_from_closed_idle_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let kill_first_connect = Arc::new(AtomicBool::new(false));
        let kill_flag = kill_first_connect.clone();
        let srv_hits = Arc::new(AtomicUsize::new(0));
        let hits_c = srv_hits.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                hits_c.fetch_add(1, Ordering::Relaxed);
                let kf = kill_flag.clone();
                tokio::spawn(async move {
                    let mut greet = [0u8; 4];
                    let n = s.read(&mut greet).await.unwrap_or(0);
                    if n < 3 {
                        return;
                    }
                    // No-auth greeting reply
                    if s.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut hdr = [0u8; 4];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if kf.swap(false, Ordering::SeqCst) {
                        // Drop pooled socket right after receiving CONNECT to simulate idle server close
                        drop(s);
                        return;
                    }
                    if hdr[3] == 0x01 {
                        let mut rest = [0u8; 6];
                        let _ = s.read_exact(&mut rest).await;
                    } else if hdr[3] == 0x03 {
                        let mut len = [0u8; 1];
                        let _ = s.read_exact(&mut len).await;
                        let mut rest = vec![0u8; len[0] as usize + 2];
                        let _ = s.read_exact(&mut rest).await;
                    }
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                        .await;
                    let mut buf = [0u8; 16];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n > 0 {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let up = UpstreamProxyConfig {
            enabled: true,
            protocol: "socks5".into(),
            host: "127.0.0.1".into(),
            port,
            username: None,
            password: None,
        };
        let target = TargetAddr::Domain("live.tiktok.com".into(), 443);

        // First call dials fresh and triggers background prewarm refill
        let mut s1 = dial_via_socks5(&target, &up).await.unwrap();
        s1.write_all(b"ping1").await.unwrap();
        let mut r1 = [0u8; 5];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"ping1");

        // Wait for background prewarm pool to fill
        tokio::time::sleep(Duration::from_millis(150)).await;
        let entry = get_or_create_socks5_entry(&socks5_pool_key(&up));
        assert!(entry.idle.lock().len() >= 1, "expected prewarmed SOCKS5 sockets");

        // Next call reuses prewarmed socket (should NOT open a new server connection before reply)
        let hits_before = srv_hits.load(Ordering::Relaxed);
        let mut s2 = dial_via_socks5(&target, &up).await.unwrap();
        s2.write_all(b"ping2").await.unwrap();
        let mut r2 = [0u8; 5];
        s2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"ping2");
        assert!(hits_before >= 2);

        // Next pooled socket gets closed mid-CONNECT -> MUST transparently retry fresh socket!
        kill_first_connect.store(true, Ordering::SeqCst);
        let mut s3 = dial_via_socks5(&target, &up).await.unwrap();
        s3.write_all(b"ping3").await.unwrap();
        let mut r3 = [0u8; 5];
        s3.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3, b"ping3");

        srv.abort();
    }
}
