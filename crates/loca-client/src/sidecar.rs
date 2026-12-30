use std::collections::{HashMap, VecDeque};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tracing::{info, warn};
use url::Url;

use loca_proto::TargetAddr;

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

/// RAII guard that deletes a temporary sidecar config file if startup fails early.
struct TempCfgGuard {
    path: Option<PathBuf>,
}
impl TempCfgGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn disarm(&mut self) {
        self.path = None;
    }
}
impl Drop for TempCfgGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Strict RFC 3986 percent-decoder: decodes `%XX` hex escapes without converting `+` to spaces or
/// splitting on `&` (unlike `application/x-www-form-urlencoded`).
fn percent_decode_strict(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

/// Parsed asymmetric XHTTP split metadata extracted from a `vless://` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessSplitInfo {
    pub uplink_host: String,
    pub uplink_port: u16,
    pub downlink_host: Option<String>,
    pub downlink_port: Option<u16>,
    pub mode: String,
}

fn parse_extra_json_object(raw: &str) -> anyhow::Result<serde_json::Value> {
    let trimmed = raw.trim();
    let parsed: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            // Tolerate double-percent-encoded `extra` from third-party subscription panels
            // without corrupting literal `+` or `&` inside JSON string values.
            let decoded = percent_decode_strict(trimmed);
            serde_json::from_str(decoded.trim())
                .map_err(|e| anyhow::anyhow!("vless URI 中的 extra 参数不是合法 JSON: {e}"))?
        }
    };
    if !parsed.is_object() {
        anyhow::bail!("vless URI 中的 extra 参数必须是 JSON 对象");
    }
    Ok(parsed)
}

/// Extract uplink & optional XHTTP `extra.downloadSettings` downlink endpoints from a `vless://` URI.
pub fn extract_vless_split_info(u: &Url) -> Option<VlessSplitInfo> {
    if !u.scheme().eq_ignore_ascii_case("vless") {
        return None;
    }
    let uplink_host = u
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let uplink_port = u.port().unwrap_or(443);
    let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let mode = params
        .get("mode")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "auto".into());
    let (downlink_host, downlink_port) = params
        .get("extra")
        .filter(|s| !s.trim().is_empty())
        .and_then(|raw| parse_extra_json_object(raw).ok())
        .and_then(|obj| {
            let dl = obj.get("downloadSettings")?.as_object()?;
            let addr = dl
                .get("address")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().trim_start_matches('[').trim_end_matches(']').to_string())
                .filter(|s| !s.is_empty())?;
            let port = dl
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(443);
            Some((Some(addr), Some(port)))
        })
        .unwrap_or((None, None));

    Some(VlessSplitInfo {
        uplink_host,
        uplink_port,
        downlink_host,
        downlink_port,
        mode,
    })
}

/// Detect whether the installed `xray` binary requires Xray v26+ flat VLESS outbound `settings`
/// (Xray v26.12.22 removed legacy `settings.vnext`; Xray v24/v25 use `settings.vnext`).
async fn detect_xray_uses_flat_vless(bin: &Path) -> bool {
    let mut cmd = Command::new(bin);
    cmd.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) => {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if let Some(major) = parse_xray_major_version(&combined) {
                return major >= 26;
            }
            warn!("Could not parse Xray version from `xray version`; defaulting to v26+ flat VLESS schema");
            true
        }
        Ok(Err(e)) => {
            warn!("Failed running `xray version` ({e}); defaulting to v26+ flat VLESS schema");
            true
        }
        Err(_) => {
            warn!("`xray version` timed out after 5s; defaulting to v26+ flat VLESS schema");
            true
        }
    }
}

fn parse_xray_major_version(version_output: &str) -> Option<u32> {
    for line in version_output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Xray ")
            .or_else(|| trimmed.strip_prefix("xray "))
        else {
            continue;
        };
        if let Some(ver_token) = rest.split_whitespace().next() {
            if let Some(major) = ver_token.split('.').next().and_then(|s| s.parse::<u32>().ok()) {
                return Some(major);
            }
        }
    }
    None
}

/// Spawn a bounded in-memory stderr drainer (max 32 lines / ~8 KiB) so long-running sidecar
/// processes never accumulate unbounded log files on disk while startup errors stay visible.
fn spawn_stderr_ring_drainer(child: &mut Child) -> Arc<Mutex<VecDeque<String>>> {
    let ring: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(32)));
    if let Some(stderr) = child.stderr.take() {
        let ring_c = ring.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let clean = line.trim();
                        if clean.is_empty() {
                            continue;
                        }
                        let truncated: String = clean.chars().take(256).collect();
                        if let Ok(mut q) = ring_c.lock() {
                            if q.len() >= 32 {
                                q.pop_front();
                            }
                            q.push_back(truncated);
                        }
                    }
                }
            }
        });
    }
    ring
}

fn format_stderr_tail(ring: &Arc<Mutex<VecDeque<String>>>) -> String {
    ring.lock()
        .ok()
        .map(|q| {
            let len = q.len();
            q.iter()
                .skip(len.saturating_sub(4))
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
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
            let flat_vless = detect_xray_uses_flat_vless(&bin).await;
            let cfg_json = build_xray_client_json_with_schema(&parsed, socks_port, flat_vless)?;
            let split_info = extract_vless_split_info(&parsed);
            let is_split = split_info
                .as_ref()
                .and_then(|s| s.downlink_host.as_ref())
                .is_some();
            let cfg_path = work_dir.join(format!("xray_client_{socks_port}.json"));
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json)?)?;
            let mut cfg_guard = TempCfgGuard::new(cfg_path.clone());

            let mut cmd = Command::new(&bin);
            cmd.args(["run", "-c"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let mut child = cmd.spawn()?;
            let err_ring = spawn_stderr_ring_drainer(&mut child);
            if let Err(e) = wait_loopback_ready(socks_port, &mut child, &err_ring).await {
                let _ = child.start_kill();
                return Err(e);
            }
            cfg_guard.disarm();
            let protocol = if is_split {
                if let Some(sp) = &split_info {
                    info!(
                        "Started managed Xray VLESS+XHTTP asymmetric split sidecar on 127.0.0.1:{socks_port} (mode={}, uplink={}:{}, downlink={}:{}, flat_v26={flat_vless})",
                        sp.mode,
                        sp.uplink_host,
                        sp.uplink_port,
                        sp.downlink_host.as_deref().unwrap_or(""),
                        sp.downlink_port.unwrap_or(443),
                    );
                }
                "VLESS-XHTTP-Split"
            } else {
                info!(
                    "Started managed Xray VLESS+XHTTP+REALITY sidecar on 127.0.0.1:{socks_port} (flat_v26={flat_vless})"
                );
                "VLESS-XHTTP-REALITY"
            };
            Ok(SidecarHandle {
                protocol: protocol.into(),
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
            let mut cfg_guard = TempCfgGuard::new(cfg_path.clone());

            let mut cmd = Command::new(&bin);
            cmd.args(["client", "-c"])
                .arg(&cfg_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let mut child = cmd.spawn()?;
            let err_ring = spawn_stderr_ring_drainer(&mut child);
            if let Err(e) = wait_loopback_ready(socks_port, &mut child, &err_ring).await {
                let _ = child.start_kill();
                return Err(e);
            }
            cfg_guard.disarm();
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

async fn wait_loopback_ready(
    port: u16,
    child: &mut Child,
    err_ring: &Arc<Mutex<VecDeque<String>>>,
) -> anyhow::Result<()> {
    for _ in 0..30 {
        if let Ok(Some(status)) = child.try_wait() {
            // Brief yield so the stderr drainer flushes the final error line.
            tokio::time::sleep(Duration::from_millis(40)).await;
            let detail = format_stderr_tail(err_ring);
            if detail.is_empty() {
                anyhow::bail!("本地备用内核提前退出 ({status})");
            } else {
                anyhow::bail!("本地备用内核启动失败 ({status}): {detail}");
            }
        }
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let detail = format_stderr_tail(err_ring);
    warn!("Sidecar SOCKS5 127.0.0.1:{port} did not answer within 3s: {detail}");
    if detail.is_empty() {
        anyhow::bail!("本地备用内核启动超时 (127.0.0.1:{port})")
    } else {
        anyhow::bail!("本地备用内核启动超时 (127.0.0.1:{port}): {detail}")
    }
}

/// Build an Xray-core client JSON config from a `vless://` URI using Xray v26+ flat VLESS
/// outbound settings (defaults to modern Xray v26.12.22+ schema).
pub fn build_xray_client_json(u: &Url, local_socks_port: u16) -> anyhow::Result<serde_json::Value> {
    build_xray_client_json_with_schema(u, local_socks_port, true)
}

/// Build an Xray-core client JSON config supporting both Xray v26+ flat VLESS outbound settings
/// (`flat_vless_settings = true`) and legacy Xray v24/v25 `settings.vnext` (`false`), with full
/// XHTTP `extra` (`downloadSettings`, `xmux`, `xPaddingBytes`, `scMaxEachPostBytes`, etc.) support.
pub fn build_xray_client_json_with_schema(
    u: &Url,
    local_socks_port: u16,
    flat_vless_settings: bool,
) -> anyhow::Result<serde_json::Value> {
    let host = u
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("vless URI missing host"))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = u.port().unwrap_or(443);
    let uuid = u.username();
    let params: HashMap<String, String> = u.query_pairs().into_owned().collect();

    let security = params
        .get("security")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "reality".into());
    let net_type = params
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "xhttp".into());
    let sni = params.get("sni").map(|s| s.as_str()).unwrap_or(host);
    let fp = params.get("fp").map(|s| s.as_str()).unwrap_or("chrome");
    let pbk = params.get("pbk").map(|s| s.as_str()).unwrap_or("");
    let sid = params.get("sid").map(|s| s.as_str()).unwrap_or("");
    let spx = params
        .get("spx")
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let xhttp_host = params
        .get("host")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    // `u.query_pairs()` already percent-decodes once; tolerate legacy double-encoded `%2F...` via
    // strict RFC 3986 percent-decoding (never turning `+` into space or splitting at `&`).
    let path = params
        .get("path")
        .map(|s| {
            if s.starts_with("%2F") || s.starts_with("%2f") {
                percent_decode_strict(s)
            } else {
                s.clone()
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".into());
    let mode = params
        .get("mode")
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let flow = params.get("flow").map(|s| s.as_str()).unwrap_or("");
    let encryption = params
        .get("encryption")
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let mut stream_settings = serde_json::json!({
        "network": net_type,
        "security": security,
    });
    if net_type == "xhttp" || net_type == "splithttp" {
        let mut xhttp_obj = serde_json::json!({
            "path": path,
            "mode": mode
        });
        if let Some(h) = xhttp_host {
            xhttp_obj["host"] = serde_json::json!(h);
        }
        if let Some(extra_raw) = params.get("extra").filter(|s| !s.trim().is_empty()) {
            let extra_obj = parse_extra_json_object(extra_raw)?;
            xhttp_obj["extra"] = extra_obj;
        }
        stream_settings["xhttpSettings"] = xhttp_obj;
    } else if net_type == "ws" {
        let mut ws_obj = serde_json::json!({ "path": path });
        if let Some(h) = xhttp_host {
            ws_obj["headers"] = serde_json::json!({ "Host": h });
        }
        stream_settings["wsSettings"] = ws_obj;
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
            "spiderX": spx
        });
    } else if security == "tls" {
        let mut tls_obj = serde_json::json!({
            "serverName": sni,
            "fingerprint": fp
        });
        if let Some(alpn_raw) = params.get("alpn").filter(|s| !s.trim().is_empty()) {
            let alpn: Vec<&str> = alpn_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !alpn.is_empty() {
                tls_obj["alpn"] = serde_json::json!(alpn);
            }
        }
        let insecure = params
            .get("allowInsecure")
            .or_else(|| params.get("insecure"))
            .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if insecure {
            tls_obj["allowInsecure"] = serde_json::json!(true);
        }
        stream_settings["tlsSettings"] = tls_obj;
    }

    let outbound_settings = if flat_vless_settings {
        serde_json::json!({
            "address": host,
            "port": port,
            "id": uuid,
            "encryption": encryption,
            "flow": flow
        })
    } else {
        serde_json::json!({
            "vnext": [{
                "address": host,
                "port": port,
                "users": [{
                    "id": uuid,
                    "encryption": encryption,
                    "flow": flow
                }]
            }]
        })
    };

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
            "settings": outbound_settings,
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
        assert_eq!(xcfg["outbounds"][0]["settings"]["address"], "198.51.100.10");
        assert_eq!(xcfg["outbounds"][0]["settings"]["port"], 8443);
        assert_eq!(
            xcfg["outbounds"][0]["settings"]["id"],
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(xcfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
        assert_eq!(
            xcfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY"
        );

        // Legacy Xray v24/v25 `settings.vnext` schema compatibility
        let legacy_cfg = build_xray_client_json_with_schema(&vu, 21080, false).unwrap();
        assert_eq!(
            legacy_cfg["outbounds"][0]["settings"]["vnext"][0]["address"],
            "198.51.100.10"
        );
        assert_eq!(
            legacy_cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"],
            "11111111-2222-3333-4444-555555555555"
        );

        let hu = Url::parse("hysteria2://sa_01:mypw@198.51.100.10:8443/?insecure=1&sni=www.bing.com&mport=40000-49999#SA-Hy2").unwrap();
        let hyaml = build_hy2_client_yaml(&hu, 21081).unwrap();
        assert!(hyaml.contains("198.51.100.10:8443,40000-49999"));
        assert!(hyaml.contains("auth: \"sa_01:mypw\""));
        assert!(hyaml.contains("listen: 127.0.0.1:21081"));
    }

    #[test]
    fn parses_xhttp_extra_download_settings_xmux_and_split_info() {
        let extra = serde_json::json!({
            "xPaddingBytes": "100-1000",
            "xmux": { "maxConcurrency": "16-32" },
            "downloadSettings": {
                "address": "dl.example.com",
                "port": 8443,
                "network": "xhttp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "www.apple.com",
                    "fingerprint": "chrome",
                    "publicKey": "PUBKEY_DL",
                    "shortId": "abcd1234",
                    "spiderX": "/"
                },
                "xhttpSettings": {
                    "path": "/split-p",
                    "mode": "auto"
                }
            }
        });
        let extra_enc: String =
            url::form_urlencoded::byte_serialize(extra.to_string().as_bytes()).collect();
        let uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@cn2.example.com:9443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY_DL&sid=abcd1234&spx=%2Fcustom&host=cdn.example.com&type=xhttp&path=%2Fsplit-p&mode=packet-up&extra={extra_enc}#DE-Split"
        );
        let parsed = Url::parse(&uri).unwrap();
        let cfg = build_xray_client_json(&parsed, 22080).unwrap();

        let xhttp = &cfg["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert_eq!(xhttp["mode"], "packet-up");
        assert_eq!(xhttp["path"], "/split-p");
        assert_eq!(xhttp["host"], "cdn.example.com");
        assert_eq!(xhttp["extra"]["xPaddingBytes"], "100-1000");
        assert_eq!(xhttp["extra"]["xmux"]["maxConcurrency"], "16-32");
        assert_eq!(
            xhttp["extra"]["downloadSettings"]["address"],
            "dl.example.com"
        );
        assert_eq!(xhttp["extra"]["downloadSettings"]["port"], 8443);
        assert_eq!(
            xhttp["extra"]["downloadSettings"]["realitySettings"]["publicKey"],
            "PUBKEY_DL"
        );
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["realitySettings"]["spiderX"],
            "/custom"
        );

        let info = extract_vless_split_info(&parsed).expect("split info");
        assert_eq!(info.uplink_host, "cn2.example.com");
        assert_eq!(info.uplink_port, 9443);
        assert_eq!(info.downlink_host.as_deref(), Some("dl.example.com"));
        assert_eq!(info.downlink_port, Some(8443));
        assert_eq!(info.mode, "packet-up");
    }

    #[test]
    fn rejects_invalid_extra_json_and_parses_xray_versions() {
        let bad = Url::parse(
            "vless://11111111-2222-3333-4444-555555555555@cn2.example.com:8443?type=xhttp&extra=not-json#Bad"
        ).unwrap();
        assert!(build_xray_client_json(&bad, 22081).is_err());

        assert_eq!(
            parse_xray_major_version("Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e"),
            Some(26)
        );
        assert_eq!(
            parse_xray_major_version("\n\nXray 25.3.6 (Xray, Penetrates Everything.)"),
            Some(25)
        );
        // Strict percent decode preserves literal `+` and `&` inside double-encoded JSON/path
        assert_eq!(
            percent_decode_strict("%7B%22k%22%3A%22a+b&c%22%7D"),
            "{\"k\":\"a+b&c\"}"
        );
        let upper = Url::parse(
            "vless://11111111-2222-3333-4444-555555555555@cn2.example.com:8443?type=XHTTP&security=REALITY&pbk=PK#Upper"
        ).unwrap();
        let ucfg = build_xray_client_json(&upper, 22082).unwrap();
        assert_eq!(ucfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
        assert_eq!(
            ucfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "PK"
        );
    }
}
