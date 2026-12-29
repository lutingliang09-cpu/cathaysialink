use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use url::Url;

use crate::config::{CamouflageMode, EngineMode, NodeConfig, ProtocolTuning};
use crate::error::{ProtoError, Result};

/// Encode a `NodeConfig` into a compact, copy-pasteable `loca://` share URI.
///
/// Format: `loca://<psk>@<host>:<tcp_port>?udp=<udp_port>&mode=<mode>&camo=<borrow|cert>&sni=<host>&hop=<start-end>&pin=<sha256>&bw=<mbps>&stripes=<n>#<name>`
pub fn encode_loca_uri(node: &NodeConfig) -> Result<String> {
    let mut url = Url::parse(&format!(
        "loca://{}:{}",
        node.server_host, node.tcp_port
    ))
    .map_err(|e| ProtoError::InvalidUri(e.to_string()))?;

    url.set_username(&URL_SAFE_NO_PAD.encode(node.psk.as_bytes()))
        .map_err(|_| ProtoError::InvalidUri("invalid psk encoding".into()))?;

    {
        let mut q = url.query_pairs_mut();
        q.append_pair("udp", &node.udp_port.to_string());
        let mode_str = match node.tuning.engine_mode {
            EngineMode::AutoAdaptive => "auto",
            EngineMode::TikTokLivePriority => "tiktok",
            EngineMode::MultiTcpStealth => "tcp",
            EngineMode::UdpTurbo => "udp",
        };
        q.append_pair("mode", mode_str);
        q.append_pair("stripes", &node.tuning.tcp_stripe_count.to_string());
        let bw_mbps = (node.tuning.congestion.target_bps * 8) / 1_000_000;
        q.append_pair("bw", &bw_mbps.max(10).to_string());
        match &node.camouflage {
            CamouflageMode::BorrowDecoy {
                decoy_host,
                udp_cert_pin_sha256,
            } => {
                q.append_pair("camo", "borrow");
                q.append_pair("decoy", decoy_host);
                if let Some(pin) = udp_cert_pin_sha256 {
                    q.append_pair("pin", pin);
                }
            }
            CamouflageMode::OwnCert { domain } => {
                q.append_pair("camo", "cert");
                q.append_pair("sni", domain);
            }
        }
        if let Some((start, end)) = node.tuning.udp_hop_range {
            q.append_pair("hop", &format!("{start}-{end}"));
        }
        q.append_pair("obfs", if node.tuning.udp_obfs { "1" } else { "0" });
        if let Some(k) = node.tuning.udp_obfs_key.as_deref().filter(|s| !s.is_empty()) {
            q.append_pair("obfs_key", k);
        }
        if let Some(ctrl) = node
            .tuning
            .asymmetric_control_endpoint
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            q.append_pair("ctrl", ctrl);
        }
        if let Some(tag) = &node.region_tag {
            q.append_pair("tag", tag);
        }
    }

    if !node.name.is_empty() {
        url.set_fragment(Some(&node.name));
    }
    Ok(url.to_string())
}

/// Decode a `cyl://` or `loca://` share URI into a `NodeConfig`.
pub fn decode_loca_uri(uri: &str) -> Result<NodeConfig> {
    let trimmed = uri.trim();
    let normalized = if let Some(rest) = trimmed.strip_prefix("cyl://") {
        format!("loca://{rest}")
    } else if trimmed.starts_with("loca://") {
        trimmed.to_string()
    } else {
        return Err(ProtoError::InvalidUri(
            "URI must start with cyl:// or loca://".into(),
        ));
    };
    let url = Url::parse(&normalized).map_err(|e| ProtoError::InvalidUri(e.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| ProtoError::InvalidUri("missing host".into()))?
        .to_string();
    let tcp_port = url.port().unwrap_or(443);

    let psk_raw = url.username();
    if psk_raw.is_empty() {
        return Err(ProtoError::InvalidUri("missing psk".into()));
    }
    let psk = match URL_SAFE_NO_PAD.decode(psk_raw) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| psk_raw.to_string()),
        Err(_) => psk_raw.to_string(),
    };

    let mut udp_port = tcp_port;
    let mut tuning = ProtocolTuning::default();
    let mut camo_type = "borrow".to_string();
    let mut decoy_host = "www.microsoft.com:443".to_string();
    let mut sni_domain = host.clone();
    let mut cert_pin: Option<String> = None;
    let mut region_tag: Option<String> = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "udp" => {
                if let Ok(p) = v.parse::<u16>() {
                    udp_port = p;
                }
            }
            "mode" => {
                tuning.engine_mode = match v.as_ref() {
                    "auto" => EngineMode::AutoAdaptive,
                    "tiktok" => EngineMode::TikTokLivePriority,
                    "tcp" => EngineMode::MultiTcpStealth,
                    "udp" => EngineMode::UdpTurbo,
                    _ => EngineMode::AutoAdaptive,
                };
            }
            "stripes" => {
                if let Ok(n) = v.parse::<usize>() {
                    tuning.tcp_stripe_count = n.clamp(1, 8);
                }
            }
            "bw" => {
                if let Ok(mbps) = v.parse::<u64>() {
                    tuning.congestion.target_bps = (mbps.clamp(5, 2000) * 1_000_000) / 8;
                }
            }
            "camo" => camo_type = v.to_string(),
            "decoy" => decoy_host = v.to_string(),
            "sni" => sni_domain = v.to_string(),
            "pin" => cert_pin = Some(v.to_string()),
            "hop" => {
                if let Some((a, b)) = v.split_once('-') {
                    if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>()) {
                        if s < e {
                            tuning.udp_hop_range = Some((s, e));
                        }
                    }
                }
            }
            "obfs" => {
                tuning.udp_obfs = v != "0" && !v.eq_ignore_ascii_case("false");
            }
            "obfs_key" => {
                if !v.is_empty() {
                    tuning.udp_obfs_key = Some(v.to_string());
                }
            }
            "ctrl" => {
                if !v.is_empty() {
                    tuning.asymmetric_control_endpoint = Some(v.to_string());
                }
            }
            "tag" => region_tag = Some(v.to_string()),
            _ => {}
        }
    }

    let camouflage = if camo_type == "cert" {
        CamouflageMode::OwnCert { domain: sni_domain }
    } else {
        CamouflageMode::BorrowDecoy {
            decoy_host,
            udp_cert_pin_sha256: cert_pin,
        }
    };

    let name = url
        .fragment()
        .map(|f| {
            percent_decode_simple(f)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{tcp_port}"));

    let id = format!(
        "node-{:08x}",
        u32::from_le_bytes(
            blake3::hash(trimmed.as_bytes()).as_bytes()[..4]
                .try_into()
                .unwrap()
        )
    );

    Ok(NodeConfig {
        id,
        name,
        server_host: host,
        tcp_port,
        udp_port,
        psk,
        camouflage,
        tuning,
        region_tag,
    })
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_loca_uri_both_camo_modes() {
        let mut node = NodeConfig {
            id: "test".into(),
            name: "US-TikTok-163".into(),
            server_host: "203.0.113.10".into(),
            tcp_port: 443,
            udp_port: 8443,
            psk: "super-secret-token-2026".into(),
            camouflage: CamouflageMode::BorrowDecoy {
                decoy_host: "www.microsoft.com:443".into(),
                udp_cert_pin_sha256: Some("abcdef123456".into()),
            },
            tuning: ProtocolTuning::preset_tiktok_live(),
            region_tag: Some("US-ISP".into()),
        };
        node.tuning.udp_hop_range = Some((30000, 40000));

        let uri = encode_loca_uri(&node).unwrap();
        assert!(uri.starts_with("loca://"));
        let decoded = decode_loca_uri(&uri).unwrap();
        assert_eq!(decoded.server_host, node.server_host);
        assert_eq!(decoded.tcp_port, 443);
        assert_eq!(decoded.udp_port, 8443);
        assert_eq!(decoded.psk, node.psk);
        assert_eq!(decoded.tuning.udp_hop_range, Some((30000, 40000)));
        assert_eq!(decoded.camouflage, node.camouflage);
        assert_eq!(decoded.name, "US-TikTok-163");
    }
}
