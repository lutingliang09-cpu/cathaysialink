use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tracing::{info, warn};
use url::Url;

use loca_proto::TargetAddr;

use crate::subscription::url_decode;

/// Running local managed sidecar (`xray` for VLESS+XHTTP+REALITY or `hysteria` for Hy2 port hopping)
/// exposing a local loopback SOCKS5 port for seamless failover or legacy 3x-ui node support!
pub struct SidecarHandle {
    pub protocol: String,
    pub socks_port: u16,
    child: Option<Child>,
    cfg_path: PathBuf,
}

impl SidecarHandle {
    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.start_kill();
        }
        let _ = std::fs::remove_file(&self.cfg_path);
    }
}

impl Drop for SidecarHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn find_client_sidecar_binary(name: &str) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cur_exe) = std::env::current_exe() {
        if let Some(dir) = cur_exe.parent() {
            candidates.push(dir.join(&exe_name));
            candidates.push(dir.join("bin").join(&exe_name));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        candidates.push(PathBuf::from(&appdata).join("CathaysiaLink").join("bin").join(&exe_name));
        candidates.push(PathBuf::from(appdata).join("LocaProxy").join("bin").join(&exe_name));
    }
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(
            PathBuf::from(&home)
                .join(".config")
                .join("cathaysialink")
                .join("bin")
                .join(&exe_name),
        );
        candidates.push(
            PathBuf::from(home)
                .join(".config")
                .join("locaproxy")
                .join("bin")
                .join(&exe_name),
        );
    }
    candidates.push(PathBuf::from(format!("/usr/local/bin/{exe_name}")));

    for c in candidates {
        if c.exists() {
            return Some(c);
        }
    }

    // Fallback: search PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(&exe_name);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

pub fn sidecar_availability() -> (bool, bool) {
    (
        find_client_sidecar_binary("xray").is_some(),
        find_client_sidecar_binary("hysteria").is_some(),
    )
}

fn alloc_free_loopback_port() -> anyhow::Result<u16> {
    let l = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

/// Start managed `xray` or `hysteria` client sidecar from a `vless://` or `hysteria2://` URI.
pub async fn start_sidecar_for_uri(uri: &str, work_dir: &Path) -> anyhow::Result<SidecarHandle> {
    let parsed = Url::parse(uri.trim())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    std::fs::create_dir_all(work_dir)?;
    let socks_port = alloc_free_loopback_port()?;

    match scheme.as_str() {
        "vless" => {
            let bin = find_client_sidecar_binary("xray").ok_or_else(|| {
                anyhow::anyhow!(
                    "未检测到 xray 内核文件（请将 xray.exe 放到 CathaysiaLink 同目录或 %APPDATA%\\CathaysiaLink\\bin\\）"
                )
            })?;
            let cfg_json = build_xray_client_json(&parsed, socks_port)?;
            let cfg_path = work_dir.join(format!("xray_client_{socks_port}.json"));
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json)?)?;

            let mut cmd = Command::new(&bin);
            cmd.args(["run", "-c"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let child = cmd.spawn()?;
            wait_loopback_ready(socks_port).await?;
            info!("Started managed Xray VLESS+XHTTP+REALITY sidecar on 127.0.0.1:{socks_port}");
            Ok(SidecarHandle {
                protocol: "VLESS-XHTTP-REALITY".into(),
                socks_port,
                child: Some(child),
                cfg_path,
            })
        }
        "hysteria2" | "hy2" => {
            let bin = find_client_sidecar_binary("hysteria").ok_or_else(|| {
                anyhow::anyhow!(
                    "未检测到 hysteria 内核文件（请将 hysteria.exe 放到 CathaysiaLink 同目录或 %APPDATA%\\CathaysiaLink\\bin\\）"
                )
            })?;
            let yaml = build_hy2_client_yaml(&parsed, socks_port)?;
            let cfg_path = work_dir.join(format!("hy2_client_{socks_port}.yaml"));
            std::fs::write(&cfg_path, yaml)?;

            let mut cmd = Command::new(&bin);
            cmd.args(["client", "-c"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let child = cmd.spawn()?;
            wait_loopback_ready(socks_port).await?;
            info!("Started managed Hysteria2 sidecar on 127.0.0.1:{socks_port}");
            Ok(SidecarHandle {
                protocol: "Hysteria2".into(),
                socks_port,
                child: Some(child),
                cfg_path,
            })
        }
        other => anyhow::bail!("不支持的侧车协议: {other}"),
    }
}

async fn wait_loopback_ready(port: u16) -> anyhow::Result<()> {
    for _ in 0..25 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    warn!("Sidecar SOCKS5 127.0.0.1:{port} did not answer within 3s");
    anyhow::bail!("本地备用内核启动超时 (127.0.0.1:{port})")
}

pub fn build_xray_client_json(u: &Url, local_socks_port: u16) -> anyhow::Result<serde_json::Value> {
    let host = u
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("vless URI missing host"))?;
    let port = u.port().unwrap_or(443);
    let uuid = u.username();
    let params: HashMap<String, String> = u.query_pairs().into_owned().collect();

    let security = params.get("security").map(|s| s.as_str()).unwrap_or("reality");
    let net_type = params.get("type").map(|s| s.as_str()).unwrap_or("xhttp");
    let sni = params.get("sni").map(|s| s.as_str()).unwrap_or(host);
    let fp = params.get("fp").map(|s| s.as_str()).unwrap_or("chrome");
    let pbk = params.get("pbk").map(|s| s.as_str()).unwrap_or("");
    let sid = params.get("sid").map(|s| s.as_str()).unwrap_or("");
    let path = params
        .get("path")
        .map(|s| url_decode(s))
        .unwrap_or_else(|| "/".into());
    let mode = params.get("mode").map(|s| s.as_str()).unwrap_or("auto");
    let flow = params.get("flow").map(|s| s.as_str()).unwrap_or("");

    let mut stream_settings = serde_json::json!({
        "network": net_type,
        "security": security,
    });
    if net_type == "xhttp" || net_type == "splithttp" {
        stream_settings["xhttpSettings"] = serde_json::json!({
            "path": path,
            "mode": mode
        });
    } else if net_type == "ws" {
        stream_settings["wsSettings"] = serde_json::json!({ "path": path });
    } else if net_type == "grpc" {
        stream_settings["grpcSettings"] = serde_json::json!({
            "serviceName": params.get("serviceName").map(|s| s.as_str()).unwrap_or("")
        });
    }

    if security == "reality" {
        stream_settings["realitySettings"] = serde_json::json!({
            "serverName": sni,
            "fingerprint": fp,
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": "/"
        });
    } else if security == "tls" {
        stream_settings["tlsSettings"] = serde_json::json!({
            "serverName": sni,
            "fingerprint": fp
        });
    }

    Ok(serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": local_socks_port,
            "protocol": "socks",
            "settings": { "udp": true }
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": port,
                    "users": [{
                        "id": uuid,
                        "encryption": "none",
                        "flow": flow
                    }]
                }]
            },
            "streamSettings": stream_settings
        }]
    }))
}

pub fn build_hy2_client_yaml(u: &Url, local_socks_port: u16) -> anyhow::Result<String> {
    let host = u
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("hysteria2 URI missing host"))?;
    let port = u.port().unwrap_or(443);
    let params: HashMap<String, String> = u.query_pairs().into_owned().collect();

    let auth = match u.password() {
        Some(pw) if !u.username().is_empty() => format!("{}:{pw}", u.username()),
        _ => u.username().to_string(),
    };
    let server_field = if let Some(mport) = params.get("mport").filter(|s| !s.is_empty()) {
        format!("{host}:{port},{mport}")
    } else {
        format!("{host}:{port}")
    };
    let sni = params.get("sni").map(|s| s.as_str()).unwrap_or(host);
    let insecure = params
        .get("insecure")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut y = String::new();
    y.push_str(&format!("server: \"{server_field}\"\n"));
    y.push_str(&format!("auth: \"{auth}\"\n"));
    y.push_str("tls:\n");
    y.push_str(&format!("  sni: \"{sni}\"\n"));
    y.push_str(&format!("  insecure: {insecure}\n"));
    if let Some(pin) = params.get("pinSHA256").filter(|s| !s.is_empty()) {
        y.push_str(&format!("  pinSHA256: \"{pin}\"\n"));
    }
    y.push_str("bandwidth:\n  up: 100 mbps\n  down: 300 mbps\n");
    y.push_str(&format!("socks5:\n  listen: 127.0.0.1:{local_socks_port}\n"));
    Ok(y)
}

/// Dial a remote `TargetAddr` through a local managed sidecar SOCKS5 port (`127.0.0.1:<port>`).
pub async fn dial_via_local_socks5(
    socks_port: u16,
    target: &TargetAddr,
) -> anyhow::Result<TcpStream> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(6),
        TcpStream::connect(("127.0.0.1", socks_port)),
    )
    .await??;
    let _ = s.set_nodelay(true);

    // 1. No-auth greeting
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await?;
    if rep != [0x05, 0x00] {
        anyhow::bail!("local sidecar SOCKS5 greeting failed");
    }

    // 2. CONNECT request
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ipv4(ip, port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(dom, port) => {
            let b = dom.as_bytes();
            req.push(0x03);
            req.push(b.len().min(255) as u8);
            req.extend_from_slice(&b[..b.len().min(255)]);
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ipv6(ip, port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    s.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        anyhow::bail!("local sidecar SOCKS5 CONNECT rejected ({:#x})", hdr[1]);
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            s.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            s.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_xray_and_hy2_client_configs() {
        let vu = Url::parse("vless://11111111-2222-3333-4444-555555555555@198.51.100.10:8443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=abcd&type=xhttp&path=%2Fabc&mode=auto#SA").unwrap();
        let xcfg = build_xray_client_json(&vu, 21080).unwrap();
        assert_eq!(xcfg["inbounds"][0]["port"], 21080);
        assert_eq!(xcfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
        assert_eq!(xcfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"], "PUBKEY");

        let hu = Url::parse("hysteria2://sa_01:mypw@198.51.100.10:8443/?insecure=1&sni=www.bing.com&mport=40000-49999#SA-Hy2").unwrap();
        let hyaml = build_hy2_client_yaml(&hu, 21081).unwrap();
        assert!(hyaml.contains("198.51.100.10:8443,40000-49999"));
        assert!(hyaml.contains("auth: \"sa_01:mypw\""));
        assert!(hyaml.contains("listen: 127.0.0.1:21081"));
    }
}
