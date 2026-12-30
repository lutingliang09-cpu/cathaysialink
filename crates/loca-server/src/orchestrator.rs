use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tracing::{debug, info, warn};

use loca_proto::{TargetAddr, UpstreamProxyConfig};
use loca_transport::TenantStatus;

use crate::outbound::dial_outbound_tcp;
use crate::store::{unix_now_secs, CountryLine, PanelDb};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EngineRuntimeStatus {
    pub xray_installed: bool,
    pub xray_running: bool,
    pub xray_version: String,
    pub hy2_installed: bool,
    pub hy2_running: bool,
    pub hy2_version: String,
    pub last_sync_error: Option<String>,
    pub port_hopping_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundTestResult {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub latency_ms: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub cpu_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub uptime_secs: u64,
    pub load_avg: String,
    pub os_arch: String,
}

pub struct Orchestrator {
    runtime_dir: PathBuf,
    xray_bin: PathBuf,
    hy2_bin: PathBuf,
    xray_child: tokio::sync::Mutex<Option<Child>>,
    hy2_child: tokio::sync::Mutex<Option<Child>>,
    last_xray_hash: Mutex<String>,
    last_hy2_hash: Mutex<String>,
    status: Arc<Mutex<EngineRuntimeStatus>>,
}

impl Orchestrator {
    pub fn new(data_dir: &Path) -> Self {
        let runtime_dir = data_dir.join("runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);
        let xray_bin = find_binary("xray");
        let hy2_bin = find_binary("hysteria");

        let mut st = EngineRuntimeStatus::default();
        st.xray_installed = xray_bin.exists();
        st.hy2_installed = hy2_bin.exists();
        if st.xray_installed {
            st.xray_version = probe_binary_version(&xray_bin, &["version"]);
        }
        if st.hy2_installed {
            st.hy2_version = probe_binary_version(&hy2_bin, &["version"]);
        }
        st.port_hopping_status = "未配置".into();

        Self {
            runtime_dir,
            xray_bin,
            hy2_bin,
            xray_child: tokio::sync::Mutex::new(None),
            hy2_child: tokio::sync::Mutex::new(None),
            last_xray_hash: Mutex::new(String::new()),
            last_hy2_hash: Mutex::new(String::new()),
            status: Arc::new(Mutex::new(st)),
        }
    }

    #[allow(dead_code)]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn status(&self) -> EngineRuntimeStatus {
        self.status.lock().clone()
    }

    /// Ensure Xray REALITY X25519 keypair and Hysteria2 self-signed PEM cert exist in `db`.
    /// Returns `true` if `db` was mutated and should be saved.
    pub fn ensure_crypto_materials(&self, db: &mut PanelDb) -> bool {
        let mut changed = false;

        // 1. Generate Xray X25519 REALITY keypair via `xray x25519` if missing
        if db.server.vless_private_key.is_empty() || db.server.vless_public_key.is_empty() {
            if let Some((priv_k, pub_k)) = self.generate_xray_x25519() {
                db.server.vless_private_key = priv_k;
                db.server.vless_public_key = pub_k;
                changed = true;
                info!("Generated Xray REALITY X25519 keypair");
            }
        }

        // 2. Ensure Hysteria2 self-signed PEM cert exists on disk for BorrowDecoy/IP mode
        let cert_path = self.runtime_dir.join("hy2_cert.pem");
        let key_path = self.runtime_dir.join("hy2_key.pem");
        if !cert_path.exists() || !key_path.exists() || db.server.hy2_cert_pin_sha256.is_none() {
            let sni = if db.server.hy2_sni.is_empty() {
                "www.bing.com"
            } else {
                &db.server.hy2_sni
            };
            if let Ok(certified) = rcgen::generate_simple_self_signed(vec![sni.to_string()]) {
                let cert_pem = certified.cert.pem();
                let key_pem = certified.key_pair.serialize_pem();
                let pin = loca_transport::cert_sha256_hex(certified.cert.der());
                if std::fs::write(&cert_path, cert_pem).is_ok()
                    && std::fs::write(&key_path, key_pem).is_ok()
                {
                    db.server.hy2_cert_pin_sha256 = Some(pin);
                    changed = true;
                    info!("Generated Hysteria2 self-signed ECDSA cert (SNI={sni})");
                }
            }
        }

        changed
    }

    fn generate_xray_x25519(&self) -> Option<(String, String)> {
        if !self.xray_bin.exists() {
            return None;
        }
        let out = std::process::Command::new(&self.xray_bin)
            .arg("x25519")
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut priv_k = String::new();
        let mut pub_k = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if kl.contains("private") {
                    priv_k = val;
                } else if kl.contains("public") || kl == "password" {
                    pub_k = val;
                }
            }
        }
        if !priv_k.is_empty() && !pub_k.is_empty() {
            Some((priv_k, pub_k))
        } else {
            None
        }
    }

    /// Synchronize Xray, Hysteria2 configs & processes and Linux UDP port-hopping rules with `db`.
    pub async fn sync(&self, db: &PanelDb) {
        let mut errs = Vec::new();
        if let Err(e) = self.sync_xray(db).await {
            warn!("Xray sync error: {e}");
            errs.push(format!("Xray: {e}"));
        }
        if let Err(e) = self.sync_hysteria2(db).await {
            warn!("Hysteria2 sync error: {e}");
            errs.push(format!("Hysteria2: {e}"));
        }
        let hop_msg = self.sync_port_hopping(db).await;

        let mut st = self.status.lock();
        st.port_hopping_status = hop_msg;
        st.last_sync_error = if errs.is_empty() {
            None
        } else {
            Some(errs.join(" | "))
        };
    }

    async fn sync_xray(&self, db: &PanelDb) -> anyhow::Result<()> {
        let installed = self.xray_bin.exists();
        self.status.lock().xray_installed = installed;
        if !installed {
            self.status.lock().xray_running = false;
            return Ok(());
        }

        let mut guard = self.xray_child.lock().await;
        if !db.server.vless_enabled || db.server.vless_private_key.is_empty() {
            if let Some(mut c) = guard.take() {
                let _ = c.kill().await;
            }
            self.status.lock().xray_running = false;
            return Ok(());
        }

        let cfg_json = build_xray_config_json(db);
        let cfg_str = serde_json::to_string_pretty(&cfg_json)?;
        let hash = blake3::hash(cfg_str.as_bytes()).to_hex().to_string();

        let still_running = match guard.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if still_running && *self.last_xray_hash.lock() == hash {
            self.status.lock().xray_running = true;
            return Ok(());
        }

        let cfg_path = self.runtime_dir.join("xray.json");
        std::fs::write(&cfg_path, &cfg_str)?;

        if let Some(mut old) = guard.take() {
            let _ = old.kill().await;
            let _ = old.wait().await;
        }

        let child = Command::new(&self.xray_bin)
            .arg("run")
            .arg("-c")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        *guard = Some(child);
        *self.last_xray_hash.lock() = hash;

        // Verify process stays alive after 350ms
        tokio::time::sleep(Duration::from_millis(350)).await;
        let ok = match guard.as_mut() {
            Some(c) => match c.try_wait()? {
                None => true,
                Some(exit) => {
                    let mut err_text = String::new();
                    if let Some(mut se) = c.stderr.take() {
                        let _ = se.read_to_string(&mut err_text).await;
                    }
                    self.status.lock().xray_running = false;
                    anyhow::bail!(
                        "xray exited immediately ({exit}): {}",
                        err_text.lines().take(3).collect::<Vec<_>>().join(" ")
                    );
                }
            },
            None => false,
        };
        self.status.lock().xray_running = ok;
        if ok {
            info!(
                "Managed Xray (VLESS+XHTTP+REALITY) active on TCP :{} ({} active lines)",
                db.server.vless_port,
                active_lines(db).len()
            );
        }
        Ok(())
    }

    async fn sync_hysteria2(&self, db: &PanelDb) -> anyhow::Result<()> {
        let installed = self.hy2_bin.exists();
        self.status.lock().hy2_installed = installed;
        if !installed {
            self.status.lock().hy2_running = false;
            return Ok(());
        }

        let mut guard = self.hy2_child.lock().await;
        if !db.server.hy2_enabled {
            if let Some(mut c) = guard.take() {
                let _ = c.kill().await;
            }
            self.status.lock().hy2_running = false;
            return Ok(());
        }

        let (cert_path, key_path) = if db.server.camo_mode == "own_cert" {
            match (&db.server.cert_path, &db.server.key_path) {
                (Some(c), Some(k)) if Path::new(c).exists() && Path::new(k).exists() => {
                    (PathBuf::from(c), PathBuf::from(k))
                }
                _ => (
                    self.runtime_dir.join("hy2_cert.pem"),
                    self.runtime_dir.join("hy2_key.pem"),
                ),
            }
        } else {
            (
                self.runtime_dir.join("hy2_cert.pem"),
                self.runtime_dir.join("hy2_key.pem"),
            )
        };

        let yaml_str = build_hysteria2_yaml(db, &cert_path, &key_path);
        let hash = blake3::hash(yaml_str.as_bytes()).to_hex().to_string();

        let still_running = match guard.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if still_running && *self.last_hy2_hash.lock() == hash {
            self.status.lock().hy2_running = true;
            return Ok(());
        }

        let cfg_path = self.runtime_dir.join("hysteria.yaml");
        std::fs::write(&cfg_path, &yaml_str)?;

        if let Some(mut old) = guard.take() {
            let _ = old.kill().await;
            let _ = old.wait().await;
        }

        let child = Command::new(&self.hy2_bin)
            .arg("server")
            .arg("-c")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        *guard = Some(child);
        *self.last_hy2_hash.lock() = hash;

        tokio::time::sleep(Duration::from_millis(350)).await;
        let ok = match guard.as_mut() {
            Some(c) => match c.try_wait()? {
                None => true,
                Some(exit) => {
                    let mut err_text = String::new();
                    if let Some(mut se) = c.stderr.take() {
                        let _ = se.read_to_string(&mut err_text).await;
                    }
                    self.status.lock().hy2_running = false;
                    anyhow::bail!(
                        "hysteria exited immediately ({exit}): {}",
                        err_text.lines().take(3).collect::<Vec<_>>().join(" ")
                    );
                }
            },
            None => false,
        };
        self.status.lock().hy2_running = ok;
        if ok {
            info!(
                "Managed Hysteria2 active on UDP :{} ({} active lines)",
                db.server.hy2_port,
                active_lines(db).len()
            );
        }
        Ok(())
    }

    async fn sync_port_hopping(&self, db: &PanelDb) -> String {
        if !cfg!(target_os = "linux") {
            return "非 Linux 环境跳过".into();
        }
        let mut rules = Vec::new();
        if let Some((sp, ep)) = db.server.loca_udp_hop_range {
            if sp > 0 && ep >= sp {
                rules.push((sp, ep, db.server.loca_udp_port, "LocaProto"));
            }
        }
        if db.server.hy2_enabled {
            if let Some((sp, ep)) = db.server.hy2_hop_range {
                if sp > 0 && ep >= sp {
                    rules.push((sp, ep, db.server.hy2_port, "Hy2"));
                }
            }
        }

        // Prefer nftables (clean atomic table replace)
        if Path::new("/usr/sbin/nft").exists() || Path::new("/sbin/nft").exists() {
            let mut script = String::from(
                "delete table inet locaproxy_hop\nadd table inet locaproxy_hop\nadd chain inet locaproxy_hop prerouting { type nat hook prerouting priority dstnat; }\n",
            );
            for (sp, ep, target, _) in &rules {
                script.push_str(&format!(
                    "add rule inet locaproxy_hop prerouting udp dport {sp}-{ep} dnat to :{target}\n"
                ));
            }
            // First try deleting old table ignoring failure, then create cleanly
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", "locaproxy_hop"])
                .output()
                .await;
            if rules.is_empty() {
                return "已关闭".into();
            }
            let add_script = script
                .lines()
                .skip(1)
                .collect::<Vec<_>>()
                .join("\n");
            let mut child = match Command::new("nft")
                .arg("-f")
                .arg("-")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => return format!("nft 执行失败: {e}"),
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(add_script.as_bytes()).await;
            }
            if let Ok(out) = child.wait_with_output().await {
                if out.status.success() {
                    let desc = rules
                        .iter()
                        .map(|(s, e, t, tag)| format!("{tag}:{s}-{e}->{t}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return format!("nftables 已生效 ({desc})");
                }
            }
        }

        // Fallback to iptables
        if !rules.is_empty() {
            for (sp, ep, target, _) in &rules {
                let range = format!("{sp}:{ep}");
                let _ = Command::new("iptables")
                    .args([
                        "-t", "nat", "-D", "PREROUTING", "-p", "udp", "--dport", &range, "-j",
                        "REDIRECT", "--to-ports", &target.to_string(),
                    ])
                    .output()
                    .await;
                let _ = Command::new("iptables")
                    .args([
                        "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", &range, "-j",
                        "REDIRECT", "--to-ports", &target.to_string(),
                    ])
                    .output()
                    .await;
            }
            let desc = rules
                .iter()
                .map(|(s, e, t, tag)| format!("{tag}:{s}-{e}->{t}"))
                .collect::<Vec<_>>()
                .join(", ");
            return format!("iptables 已生效 ({desc})");
        }
        "未配置".into()
    }

    /// Poll incremental per-line traffic counters from BOTH Xray Stats API & Hysteria2 Traffic Stats API.
    pub async fn poll_sidecar_traffic(&self, db: &PanelDb) -> HashMap<String, (u64, u64)> {
        let mut totals: HashMap<String, (u64, u64)> = HashMap::new();

        // 1. Poll Xray statsquery (`user>>>line:<id>>>>traffic>>>uplink/downlink`)
        if self.status.lock().xray_running && self.xray_bin.exists() {
            let server_arg = format!("--server=127.0.0.1:{}", db.server.xray_api_port);
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(3),
                Command::new(&self.xray_bin)
                    .args(["api", "statsquery", &server_arg, "-reset=true"])
                    .output(),
            )
            .await
            {
                if out.status.success() {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                        if let Some(arr) = val.get("stat").and_then(|v| v.as_array()) {
                            for item in arr {
                                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let bytes = item
                                    .get("value")
                                    .and_then(|v| {
                                        v.as_u64()
                                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                                    })
                                    .unwrap_or(0);
                                if bytes == 0 {
                                    continue;
                                }
                                // Format: "user>>>line:<line_id>>>>traffic>>>uplink"
                                if let Some(rest) = name.strip_prefix("user>>>line:") {
                                    if let Some((lid, dir)) = rest.split_once(">>>traffic>>>") {
                                        let entry = totals.entry(lid.to_string()).or_insert((0, 0));
                                        if dir == "uplink" {
                                            entry.0 = entry.0.saturating_add(bytes);
                                        } else if dir == "downlink" {
                                            entry.1 = entry.1.saturating_add(bytes);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Poll Hysteria2 HTTP Traffic Stats API (`GET /traffic?clear=1`)
        if self.status.lock().hy2_running {
            if let Ok(map) = poll_hy2_http_traffic(
                db.server.hy2_stats_port,
                &db.server.hy2_stats_secret,
            )
            .await
            {
                for (lid, (tx, rx)) in map {
                    let entry = totals.entry(lid).or_insert((0, 0));
                    // From server perspective: client uplink = tx (client->server), downlink = rx
                    entry.0 = entry.0.saturating_add(tx);
                    entry.1 = entry.1.saturating_add(rx);
                }
            }
        }

        debug!("Polled sidecar traffic deltas for {} lines", totals.len());
        totals
    }

    pub async fn shutdown(&self) {
        if let Some(mut c) = self.xray_child.lock().await.take() {
            let _ = c.kill().await;
        }
        if let Some(mut c) = self.hy2_child.lock().await.take() {
            let _ = c.kill().await;
        }
    }
}

fn active_lines(db: &PanelDb) -> Vec<&CountryLine> {
    let now = unix_now_secs();
    db.lines
        .iter()
        .filter(|l| l.evaluate_status(now) == TenantStatus::Active)
        .collect()
}

/// Build production Xray-core JSON config:
/// - Single `vless-xhttp-reality` inbound with all active Country Lines as users (`email: "line:<id>"`)
/// - Per-line dedicated SOCKS5/HTTP/direct outbound (`out_<id>`)
/// - Per-user routing rules guaranteeing 100% country IP isolation
/// - Local `127.0.0.1` StatsService gRPC API
pub fn build_xray_config_json(db: &PanelDb) -> serde_json::Value {
    let active = active_lines(db);

    let clients: Vec<serde_json::Value> = active
        .iter()
        .map(|l| {
            serde_json::json!({
                "id": l.vless_uuid,
                "flow": "",
                "email": format!("line:{}", l.id),
                "level": 0
            })
        })
        .collect();

    let mut outbounds = vec![
        serde_json::json!({ "protocol": "freedom", "tag": "direct" }),
        serde_json::json!({ "protocol": "blackhole", "tag": "blocked" }),
    ];

    let mut rules = vec![
        serde_json::json!({
            "type": "field",
            "inboundTag": ["api-in"],
            "outboundTag": "api"
        }),
        serde_json::json!({
            "type": "field",
            "ip": ["geoip:private"],
            "outboundTag": "blocked"
        }),
    ];

    for line in &active {
        let user_id = format!("line:{}", line.id);
        let fmt_xray_domains = |list: &[String]| -> Vec<String> {
            list.iter()
                .filter_map(|raw| {
                    let s = raw.trim().to_ascii_lowercase();
                    if s.is_empty() {
                        return None;
                    }
                    if s.starts_with("domain:")
                        || s.starts_with("full:")
                        || s.starts_with("keyword:")
                        || s.starts_with("geosite:")
                        || s.starts_with("regexp:")
                    {
                        Some(s)
                    } else {
                        Some(format!("domain:{}", s.trim_start_matches('.')))
                    }
                })
                .collect()
        };

        let blocked = fmt_xray_domains(&line.blocked_domains);
        if !blocked.is_empty() {
            rules.push(serde_json::json!({
                "type": "field",
                "user": [user_id],
                "domain": blocked,
                "outboundTag": "blocked"
            }));
        }
        let directs = fmt_xray_domains(&line.direct_domains);
        if !directs.is_empty() {
            rules.push(serde_json::json!({
                "type": "field",
                "user": [user_id],
                "domain": directs,
                "outboundTag": "direct"
            }));
        }

        if line.outbound.enabled && !line.outbound.host.is_empty() {
            let tag = format!("out_{}", line.id);
            let proto = if line.outbound.protocol.eq_ignore_ascii_case("http")
                || line.outbound.protocol.eq_ignore_ascii_case("https")
            {
                "http"
            } else {
                "socks"
            };
            // Xray v26+ flat outbound settings (`address`, `port`, `user`, `pass` directly in `settings`)
            let mut settings = serde_json::json!({
                "address": line.outbound.host,
                "port": line.outbound.port,
            });
            if let Some(u) = line.outbound.username.as_deref().filter(|s| !s.is_empty()) {
                settings["user"] = serde_json::json!(u);
                settings["pass"] = serde_json::json!(line.outbound.password.as_deref().unwrap_or(""));
            }
            outbounds.push(serde_json::json!({
                "protocol": proto,
                "tag": tag,
                "settings": settings
            }));
            rules.push(serde_json::json!({
                "type": "field",
                "user": [user_id],
                "outboundTag": tag
            }));
        }
    }

    serde_json::json!({
        "log": { "loglevel": "warning" },
        "api": {
            "tag": "api",
            "services": ["StatsService"]
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true
                }
            }
        },
        "inbounds": [
            {
                "tag": "vless-xhttp-reality",
                "listen": "0.0.0.0",
                "port": db.server.vless_port,
                "protocol": "vless",
                "settings": {
                    "clients": clients,
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": {
                        "mode": "auto",
                        "path": db.server.vless_xhttp_path,
                        "scMaxEachPostBytes": 1_000_000,
                        "scMaxBufferedPosts": 64
                    },
                    "realitySettings": {
                        "show": false,
                        "dest": db.server.vless_dest,
                        "xver": 0,
                        "serverNames": [db.server.vless_sni],
                        "privateKey": db.server.vless_private_key,
                        "shortIds": [db.server.vless_short_id, ""]
                    }
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            },
            {
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": db.server.xray_api_port,
                "protocol": "dokodemo-door",
                "settings": { "address": "127.0.0.1" }
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    })
}

/// Build production Hysteria 2 YAML config (v2.14+ expr ACL with per-user residential outbounds).
pub fn build_hysteria2_yaml(db: &PanelDb, cert_path: &Path, key_path: &Path) -> String {
    let active = active_lines(db);
    let mut y = String::new();
    y.push_str(&format!("listen: :{}\n\n", db.server.hy2_port));
    y.push_str("tls:\n");
    y.push_str(&format!("  cert: {}\n", yaml_quote(&cert_path.display().to_string())));
    y.push_str(&format!("  key: {}\n\n", yaml_quote(&key_path.display().to_string())));

    y.push_str("auth:\n");
    y.push_str("  type: userpass\n");
    y.push_str("  userpass:\n");
    if active.is_empty() {
        y.push_str("    __loca_disabled_placeholder__: \"disabled\"\n");
    } else {
        for line in &active {
            y.push_str(&format!(
                "    {}: {}\n",
                yaml_quote(&line.id),
                yaml_quote(&line.hy2_password)
            ));
        }
    }

    y.push_str("\ntrafficStats:\n");
    y.push_str(&format!("  listen: 127.0.0.1:{}\n", db.server.hy2_stats_port));
    y.push_str(&format!("  secret: {}\n", yaml_quote(&db.server.hy2_stats_secret)));

    y.push_str("\nmasquerade:\n");
    y.push_str("  type: proxy\n");
    y.push_str("  proxy:\n");
    y.push_str(&format!("    url: https://{}\n", db.server.hy2_sni));
    y.push_str("    rewriteHost: true\n");

    y.push_str("\noutbounds:\n");
    y.push_str("  - name: direct\n");
    y.push_str("    type: direct\n");

    let mut acl_rules: Vec<(String, String)> = Vec::new();
    for line in &active {
        let esc_expr_str = |s: &str| {
            s.chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        };
        let esc_lid = esc_expr_str(&line.id);
        let build_hy2_host_expr = |rules: &[String]| -> Option<String> {
            let parts: Vec<String> = rules
                .iter()
                .filter_map(|raw| {
                    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
                    let r = cleaned.trim().to_ascii_lowercase();
                    if r.is_empty() || r.starts_with("geosite:") || r.starts_with("regexp:") {
                        return None;
                    }
                    if let Some(exact) = r.strip_prefix("full:") {
                        let e = esc_expr_str(exact.trim_end_matches('.'));
                        (!e.is_empty()).then(|| format!("dst.host == \"{e}\""))
                    } else if let Some(kw) = r.strip_prefix("keyword:") {
                        let e = esc_expr_str(kw);
                        (!e.is_empty()).then(|| format!("dst.host contains \"{e}\""))
                    } else {
                        let d = r
                            .strip_prefix("domain:")
                            .unwrap_or(&r)
                            .trim_start_matches('.')
                            .trim_end_matches('.');
                        let e = esc_expr_str(d);
                        (!e.is_empty()).then(|| {
                            format!("(dst.host == \"{e}\" || dst.host endsWith \".{e}\")")
                        })
                    }
                })
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" || "))
            }
        };

        if let Some(expr) = build_hy2_host_expr(&line.blocked_domains) {
            acl_rules.push((
                "reject".into(),
                format!("auth.id == \"{esc_lid}\" && ({expr})"),
            ));
        }
        if let Some(expr) = build_hy2_host_expr(&line.direct_domains) {
            acl_rules.push((
                "direct".into(),
                format!("auth.id == \"{esc_lid}\" && ({expr})"),
            ));
        }

        if line.outbound.enabled && !line.outbound.host.is_empty() {
            let out_name = format!("out_{}", line.id);
            if line.outbound.protocol.eq_ignore_ascii_case("http")
                || line.outbound.protocol.eq_ignore_ascii_case("https")
            {
                let url = if let Some(u) = line.outbound.username.as_deref().filter(|s| !s.is_empty()) {
                    let p = line.outbound.password.as_deref().unwrap_or("");
                    format!("http://{u}:{p}@{}:{}", line.outbound.host, line.outbound.port)
                } else {
                    format!("http://{}:{}", line.outbound.host, line.outbound.port)
                };
                y.push_str(&format!("  - name: {out_name}\n"));
                y.push_str("    type: http\n");
                y.push_str("    http:\n");
                y.push_str(&format!("      url: {}\n", yaml_quote(&url)));
            } else {
                y.push_str(&format!("  - name: {out_name}\n"));
                y.push_str("    type: socks5\n");
                y.push_str("    socks5:\n");
                y.push_str(&format!(
                    "      addr: {}\n",
                    yaml_quote(&format!("{}:{}", line.outbound.host, line.outbound.port))
                ));
                if let Some(u) = line.outbound.username.as_deref().filter(|s| !s.is_empty()) {
                    y.push_str(&format!("      username: {}\n", yaml_quote(u)));
                    y.push_str(&format!(
                        "      password: {}\n",
                        yaml_quote(line.outbound.password.as_deref().unwrap_or(""))
                    ));
                }
            }
            acl_rules.push((out_name, format!("auth.id == \"{esc_lid}\"")));
        }
    }

    if !acl_rules.is_empty() {
        y.push_str("\nacl:\n");
        y.push_str("  rules:\n");
        for (out_name, expr) in &acl_rules {
            y.push_str(&format!("    - outbound: {out_name}\n"));
            y.push_str(&format!("      match: {}\n", yaml_quote(expr)));
        }
        y.push_str("    - outbound: direct\n");
    }

    y
}

fn yaml_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Zero-dependency async HTTP/1.1 query to Hysteria2 `GET /traffic?clear=1`.
async fn poll_hy2_http_traffic(
    port: u16,
    secret: &str,
) -> anyhow::Result<HashMap<String, (u64, u64)>> {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await??;
    let req = format!(
        "GET /traffic?clear=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {secret}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut resp)).await??;
    let text = String::from_utf8_lossy(&resp);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim())
        .unwrap_or("");
    let parsed: HashMap<String, serde_json::Value> = serde_json::from_str(body)?;
    let mut out = HashMap::new();
    for (uid, v) in parsed {
        let tx = v.get("tx").and_then(|x| x.as_u64()).unwrap_or(0);
        let rx = v.get("rx").and_then(|x| x.as_u64()).unwrap_or(0);
        if tx > 0 || rx > 0 {
            out.insert(uid, (tx, rx));
        }
    }
    Ok(out)
}

/// One-click live connectivity & exit-IP check for a Country Line's residential proxy (or direct VPS egress).
pub async fn test_line_outbound(upstream: &UpstreamProxyConfig) -> OutboundTestResult {
    let t0 = Instant::now();
    let target = TargetAddr::Domain("api.ipify.org".into(), 80);
    let res = tokio::time::timeout(Duration::from_secs(8), async {
        let mut s = dial_outbound_tcp(&target, upstream).await?;
        s.write_all(
            b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: LocaPanel/2.0\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut buf = Vec::with_capacity(512);
        s.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        let ip = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("empty HTTP response from ipify"))?;
        Ok::<String, anyhow::Error>(ip)
    })
    .await;

    let latency_ms = t0.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(ip)) => OutboundTestResult {
            ok: true,
            exit_ip: Some(ip.clone()),
            latency_ms,
            message: format!("连通正常 · 真实出口 IP: {ip} ({latency_ms} ms)"),
        },
        Ok(Err(e)) => OutboundTestResult {
            ok: false,
            exit_ip: None,
            latency_ms,
            message: format!("出站测试失败: {e}"),
        },
        Err(_) => OutboundTestResult {
            ok: false,
            exit_ip: None,
            latency_ms,
            message: "出站连接超时 (>8s)".into(),
        },
    }
}

pub fn read_system_metrics() -> SystemMetrics {
    let os_arch = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let mut mem_total_mb = 0u64;
    let mut mem_used_mb = 0u64;
    let mut uptime_secs = 0u64;
    let mut load_avg = "0.00".to_string();
    let mut cpu_pct = 0.0f64;

    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            }
        }
        mem_total_mb = total_kb / 1024;
        mem_used_mb = total_kb.saturating_sub(avail_kb) / 1024;
    }

    if let Ok(up) = std::fs::read_to_string("/proc/uptime") {
        uptime_secs = up
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0) as u64;
    }

    if let Ok(la) = std::fs::read_to_string("/proc/loadavg") {
        let parts: Vec<&str> = la.split_whitespace().take(3).collect();
        if !parts.is_empty() {
            load_avg = parts.join(" ");
            if let Ok(l1) = parts[0].parse::<f64>() {
                let cores = std::thread::available_parallelism()
                    .map(|n| n.get() as f64)
                    .unwrap_or(1.0);
                cpu_pct = ((l1 / cores) * 100.0).clamp(0.0, 100.0);
            }
        }
    }

    SystemMetrics {
        cpu_pct,
        mem_used_mb,
        mem_total_mb,
        uptime_secs,
        load_avg,
        os_arch,
    }
}

fn find_binary(name: &str) -> PathBuf {
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let candidates = [
        PathBuf::from(format!("/usr/local/bin/{exe_name}")),
        PathBuf::from(format!("/usr/bin/{exe_name}")),
        PathBuf::from(format!("/etc/locaproxy/bin/{exe_name}")),
        PathBuf::from(&exe_name),
    ];
    for c in candidates {
        if c.exists() {
            return c;
        }
    }
    PathBuf::from(format!("/usr/local/bin/{exe_name}"))
}

fn probe_binary_version(bin: &Path, args: &[&str]) -> String {
    std::process::Command::new(bin)
        .args(args)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
        .unwrap_or_else(|| "installed".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::PanelDb;

    #[test]
    fn generates_valid_xray_and_hysteria2_multi_country_configs() {
        let (mut db, _) = PanelDb::init_default("198.51.100.10".into());
        db.server.vless_private_key = "test-priv".into();
        db.server.vless_public_key = "test-pub".into();
        db.lines.push(CountryLine::new(
            "沙特专线".into(),
            "🇸🇦".into(),
            "SA".into(),
            Some(unix_now_secs() + 86400 * 10),
            500 * 1024 * 1024 * 1024,
            UpstreamProxyConfig {
                enabled: true,
                protocol: "socks5".into(),
                host: "1.2.3.4".into(),
                port: 1080,
                username: Some("sa_user".into()),
                password: Some("sa_pass".into()),
            },
            String::new(),
        ));

        let xray_cfg = build_xray_config_json(&db);
        let clients = xray_cfg["inbounds"][0]["settings"]["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 2);
        let outbounds = xray_cfg["outbounds"].as_array().unwrap();
        let sa_out = outbounds
            .iter()
            .find(|o| o["tag"].as_str().unwrap_or("").starts_with("out_sa_"))
            .expect("SA socks outbound");
        assert_eq!(sa_out["protocol"], "socks");
        assert_eq!(sa_out["settings"]["address"], "1.2.3.4");
        assert_eq!(sa_out["settings"]["port"], 1080);
        assert_eq!(sa_out["settings"]["user"], "sa_user");
        assert_eq!(sa_out["settings"]["pass"], "sa_pass");
        assert!(sa_out["settings"].get("servers").is_none());
        let rules = xray_cfg["routing"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["outboundTag"].as_str().unwrap_or("").starts_with("out_sa_")));

        let hy2_yaml = build_hysteria2_yaml(&db, Path::new("/tmp/c.pem"), Path::new("/tmp/k.pem"));
        assert!(hy2_yaml.contains("type: socks5"));
        assert!(hy2_yaml.contains("auth.id =="));
        assert!(hy2_yaml.contains("trafficStats:"));
    }

    #[test]
    fn xray_and_hy2_configs_emit_per_line_blocked_and_direct_domain_rules() {
        let (mut db, _) = PanelDb::init_default("198.51.100.10".into());
        db.server.vless_private_key = "test-priv".into();
        db.server.vless_public_key = "test-pub".into();
        let mut line = CountryLine::new(
            "德区企业线".into(),
            "🇩🇪".into(),
            "DE".into(),
            None,
            0,
            UpstreamProxyConfig {
                enabled: true,
                protocol: "socks5".into(),
                host: "10.0.0.2".into(),
                port: 1080,
                username: None,
                password: None,
            },
            String::new(),
        );
        line.group_name = "研发组".into();
        line.max_devices = 5;
        line.blocked_domains = vec!["ads.example.com".into(), "keyword:tracker".into()];
        line.direct_domains = vec!["full:speed.test".into()];
        let lid = line.id.clone();
        db.lines.push(line);

        let xray_cfg = build_xray_config_json(&db);
        let rules = xray_cfg["routing"]["rules"].as_array().unwrap();
        let user_tag = format!("line:{lid}");
        let idx_blocked = rules
            .iter()
            .position(|r| {
                r["outboundTag"] == "blocked"
                    && r["user"]
                        .as_array()
                        .map(|a| a.iter().any(|u| u == &user_tag))
                        .unwrap_or(false)
            })
            .expect("per-line blocked rule in Xray");
        let idx_direct = rules
            .iter()
            .position(|r| {
                r["outboundTag"] == "direct"
                    && r["user"]
                        .as_array()
                        .map(|a| a.iter().any(|u| u == &user_tag))
                        .unwrap_or(false)
            })
            .expect("per-line direct rule in Xray");
        let idx_res = rules
            .iter()
            .position(|r| r["outboundTag"] == format!("out_{lid}"))
            .expect("per-line residential rule in Xray");
        assert!(idx_blocked < idx_res && idx_direct < idx_res);

        let hy2_yaml = build_hysteria2_yaml(&db, Path::new("/tmp/c.pem"), Path::new("/tmp/k.pem"));
        let p_rej = hy2_yaml.find("- outbound: reject").expect("hy2 reject rule");
        let p_dir = hy2_yaml.find("- outbound: direct").expect("hy2 direct rule");
        let p_out = hy2_yaml
            .find(&format!("- outbound: out_{lid}"))
            .expect("hy2 residential outbound rule");
        assert!(p_rej < p_out && p_dir < p_out);
        assert!(hy2_yaml.contains(r#"dst.host endsWith \".ads.example.com\""#));
        assert!(hy2_yaml.contains(r#"dst.host contains \"tracker\""#));
        assert!(hy2_yaml.contains(r#"dst.host == \"speed.test\""#));
    }
}
