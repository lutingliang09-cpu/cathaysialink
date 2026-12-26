use std::net::SocketAddr;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use loca_proto::{TargetAddr, UpstreamProxyConfig};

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
    let addr_str = match target {
        TargetAddr::Ipv4(ip, p) => SocketAddr::from((*ip, *p)).to_string(),
        TargetAddr::Ipv6(ip, p) => SocketAddr::from((*ip, *p)).to_string(),
        TargetAddr::Domain(d, p) => format!("{d}:{p}"),
    };
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr_str))
        .await
        .map_err(|_| anyhow::anyhow!("direct connect timeout to {addr_str}"))??;
    Ok(stream)
}

/// Full RFC 1928 + RFC 1929 SOCKS5 client with domain-level remote DNS (zero DNS leak).
async fn dial_via_socks5(
    target: &TargetAddr,
    up: &UpstreamProxyConfig,
) -> anyhow::Result<TcpStream> {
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

    Ok(s)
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
