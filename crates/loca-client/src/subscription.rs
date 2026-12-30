use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use loca_proto::{decode_loca_uri, NodeConfig};

/// Masked MCN Country Line subscription fetched from LocaPanel (`GET /sub/<token>?client=locaproxy`).
/// Hides raw VPS IP and residential proxy credentials in the staff UI while carrying live expiry,
/// unified traffic counters, primary LocaProto node, and VLESS/Hysteria2 failover URIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamSubscription {
    pub id: String,
    pub sub_url: String,
    pub name: String,
    pub flag: String,
    pub country_code: String,
    pub status: String,
    pub status_message: String,
    pub expires_at: Option<u64>,
    pub remaining_days: Option<i64>,
    pub quota_bytes: u64,
    pub used_up_bytes: u64,
    pub used_down_bytes: u64,
    pub masked_endpoint: String,
    pub outbound_mode: String,
    pub loca_node: NodeConfig,
    pub vless_uri: Option<String>,
    pub hy2_uri: Option<String>,
    #[serde(default)]
    pub min_client_version: Option<String>,
    pub last_synced_at: u64,
}

/// Standalone legacy 3x-ui / third-party VLESS or Hysteria2 node (replaces v2rayN completely).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyNode {
    pub id: String,
    pub name: String,
    /// "vless" or "hysteria2"
    pub protocol: String,
    pub server_display: String,
    pub raw_uri: String,
}

#[derive(Debug, Deserialize)]
struct RemoteSubPayload {
    line_id: String,
    name: String,
    flag: String,
    country_code: String,
    status: String,
    status_message: String,
    expires_at: Option<u64>,
    remaining_days: Option<i64>,
    quota_bytes: u64,
    used_up_bytes: u64,
    used_down_bytes: u64,
    masked_endpoint: String,
    outbound_mode: String,
    loca_uri: String,
    vless_uri: Option<String>,
    hy2_uri: Option<String>,
    #[serde(default)]
    min_client_version: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse a standalone `vless://` or `hysteria2://` / `hy2://` URI for direct v2rayN-compatible import.
pub fn parse_legacy_uri(uri: &str) -> anyhow::Result<LegacyNode> {
    let trimmed = uri.trim();
    let parsed = Url::parse(trimmed)?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let protocol = match scheme.as_str() {
        "vless" => "vless",
        "hysteria2" | "hy2" => "hysteria2",
        other => anyhow::bail!("不支持的协议前缀: {other}:// (支持 cyl://, loca://, vless://, hysteria2:// 或订阅 URL)"),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("节点链接缺少服务器地址"))?;
    let port = parsed.port().unwrap_or(443);
    let fmt_ep = |h: &str, p: u16| -> String {
        let clean = h.trim_start_matches('[').trim_end_matches(']');
        if clean.contains(':') {
            format!("[{clean}]:{p}")
        } else {
            format!("{clean}:{p}")
        }
    };
    let server_display = if protocol == "vless" {
        if let Some(split) = crate::sidecar::extract_vless_split_info(&parsed) {
            if let (Some(dl_h), Some(dl_p)) = (split.downlink_host, split.downlink_port) {
                format!("{} ⇄ {}", fmt_ep(host, port), fmt_ep(&dl_h, dl_p))
            } else {
                fmt_ep(host, port)
            }
        } else {
            fmt_ep(host, port)
        }
    } else {
        fmt_ep(host, port)
    };
    let frag = parsed
        .fragment()
        .map(|f| url_decode(f))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}-{host}", protocol.to_ascii_uppercase()));
    let id = format!(
        "{}_{:08x}",
        protocol,
        blake3::hash(trimmed.as_bytes()).as_bytes()[0..4]
            .iter()
            .fold(0u32, |acc, &b| (acc << 8) | b as u32)
    );
    Ok(LegacyNode {
        id,
        name: frag,
        protocol: protocol.into(),
        server_display,
        raw_uri: trimmed.to_string(),
    })
}

pub fn url_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("v={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_string())
}

/// Zero-dependency HTTP/HTTPS GET client for fetching LocaPanel team subscriptions cleanly.
pub async fn fetch_team_subscription(raw_url: &str) -> anyhow::Result<TeamSubscription> {
    let mut normalized = raw_url.trim().to_string();
    if !normalized.contains("client=") {
        if normalized.contains('?') {
            normalized.push_str("&client=cathaysialink");
        } else {
            normalized.push_str("?client=cathaysialink");
        }
    }
    let parsed = Url::parse(&normalized)?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        anyhow::bail!("订阅地址必须以 http:// 或 https:// 开头");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("订阅地址缺少主机名"))?
        .to_string();
    let port = parsed
        .port()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let mut path_and_query = parsed.path().to_string();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: CathaysiaLink/2.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );

    let tcp = tokio::time::timeout(
        Duration::from_secs(8),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("连接订阅服务器超时 ({host}:{port})"))??;

    let resp_bytes = if scheme == "https" {
        let tls_cfg = loca_transport::tls_camo::build_client_tls_config_pinned(
            None,
            vec![b"http/1.1".to_vec()],
        )?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone())
            .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).unwrap());
        let mut tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("HTTPS 握手超时"))??;
        tls.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(8192);
        tokio::time::timeout(Duration::from_secs(8), tls.read_to_end(&mut buf)).await??;
        buf
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(8192);
        tokio::time::timeout(Duration::from_secs(8), tcp.read_to_end(&mut buf)).await??;
        buf
    };

    let resp_text = String::from_utf8_lossy(&resp_bytes);
    let (hdrs, raw_body) = resp_text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("订阅服务器返回格式异常"))?;
    let status_line = hdrs.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        anyhow::bail!("拉取订阅失败 ({status_line})");
    }

    // Handle chunked transfer encoding if present
    let body_str = if hdrs.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(raw_body)
    } else {
        raw_body.trim().to_string()
    };

    let payload: RemoteSubPayload = serde_json::from_str(&body_str)
        .map_err(|e| anyhow::anyhow!("解析团队订阅 JSON 失败: {e}"))?;
    let mut loca_node = decode_loca_uri(&payload.loca_uri)?;
    loca_node.id = format!("sub_{}", payload.line_id);
    loca_node.name = format!("{} {}", payload.flag, payload.name);

    Ok(TeamSubscription {
        id: payload.line_id,
        sub_url: raw_url.trim().to_string(),
        name: payload.name,
        flag: payload.flag,
        country_code: payload.country_code,
        status: payload.status,
        status_message: payload.status_message,
        expires_at: payload.expires_at,
        remaining_days: payload.remaining_days,
        quota_bytes: payload.quota_bytes,
        used_up_bytes: payload.used_up_bytes,
        used_down_bytes: payload.used_down_bytes,
        masked_endpoint: payload.masked_endpoint,
        outbound_mode: payload.outbound_mode,
        loca_node,
        vless_uri: payload.vless_uri,
        hy2_uri: payload.hy2_uri,
        min_client_version: payload.min_client_version,
        last_synced_at: unix_now(),
    })
}

fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((len_hex, after)) = rest.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(len_hex.trim(), 16) else {
            break;
        };
        if len == 0 || after.len() < len {
            break;
        }
        out.push_str(&after[..len]);
        rest = after[len..].trim_start_matches("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_and_hy2_uris() {
        let v = parse_legacy_uri(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:8443?encryption=none&security=reality&sni=www.microsoft.com&pbk=abc&sid=0102&type=xhttp&path=%2Ftest#Saudi-VLESS"
        ).unwrap();
        assert_eq!(v.protocol, "vless");
        assert_eq!(v.name, "Saudi-VLESS");

        let h = parse_legacy_uri(
            "hysteria2://sa_01:secret@198.51.100.10:8443/?insecure=1&sni=www.bing.com&mport=40000-49999#Saudi-Hy2"
        ).unwrap();
        assert_eq!(h.protocol, "hysteria2");
        assert_eq!(h.name, "Saudi-Hy2");
    }
}
