use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use loca_proto::logging::{tail_lines, JsonlRecorder};
use loca_proto::{
    decode_loca_uri, encode_loca_uri, Carrier, CarrierHealth, EngineMode, LocaSession, NodeConfig,
    ProtocolTuning, SessionDiagnostics, SessionRole, SessionTelemetry, TargetAddr,
};
use loca_transport::{ClientTransportManager, StealthTcpCarrier, TurboUdpCarrier};

use crate::inbound::{
    start_mixed_inbound_backend, InboundHandle, LanDeviceSnapshot, ProxyBackend,
};
use crate::lan_share::{build_shadowrocket_lan_info, ShadowrocketLanInfo};
use crate::router::{cn_cidr_range_count, RouteTestResult, Router, RoutingPreset, RoutingRules};
use crate::sidecar::{
    extract_vless_split_info, sidecar_availability, start_sidecar_for_uri, SidecarHandle,
};
use crate::subscription::{
    fetch_team_subscription, parse_legacy_uri, LegacyNode, TeamSubscription,
};
use crate::tun::{start_wintun_mode, TunHandle};
use crate::updater::{UpdateManager, UpdatePhase, UpdateStatusSnapshot};

const MAX_LOG_ENTRIES: usize = 300;

fn default_true() -> bool {
    true
}

/// Multi-Country Multi-Port concurrent scraping binding (e.g. :20001 Saudi, :20002 Dubai, :20003 Morocco).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiPortBinding {
    pub id: String,
    /// Target ID pointing to either a `TeamSubscription.id` or `NodeConfig.id`
    pub target_id: String,
    pub label: String,
    pub flag: String,
    pub local_port: u16,
    #[serde(default)]
    pub lan_share: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiPortStatus {
    pub id: String,
    pub target_id: String,
    pub label: String,
    pub flag: String,
    pub local_port: u16,
    pub lan_share: bool,
    pub running: bool,
    pub active_engine: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub active_streams: usize,
    pub reject_reason: Option<String>,
}

/// Masked summary of the currently selected MCN Country Line subscription (hides raw VPS/residential creds).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSubscriptionSummary {
    pub id: String,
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
    pub has_vless_backup: bool,
    pub has_hy2_backup: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub local_port: u16,
    pub lan_share: bool,
    pub system_proxy: bool,
    pub tun_enabled: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    pub routing: RoutingRules,
    pub engine_mode: EngineMode,
    /// Points to a `TeamSubscription.id`, `NodeConfig.id`, or `LegacyNode.id`
    pub active_node_id: Option<String>,
    #[serde(default)]
    pub subscriptions: Vec<TeamSubscription>,
    pub nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub legacy_nodes: Vec<LegacyNode>,
    #[serde(default)]
    pub multi_port_bindings: Vec<MultiPortBinding>,
    pub theme: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            local_port: 10808,
            lan_share: true,
            system_proxy: true,
            tun_enabled: false,
            close_to_tray: true,
            minimize_to_tray: true,
            routing: RoutingRules::default(),
            engine_mode: EngineMode::TikTokLivePriority,
            active_node_id: None,
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            legacy_nodes: Vec::new(),
            multi_port_bindings: Vec::new(),
            theme: "dark".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub node_id: String,
    pub ok: bool,
    pub tcp_rtt_ms: Option<u64>,
    pub udp_rtt_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartImportResult {
    pub kind: String,
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub running: bool,
    pub active_node_name: Option<String>,
    pub active_protocol_label: String,
    pub failover_to_sidecar: bool,
    pub reject_reason: Option<String>,
    pub active_subscription: Option<ActiveSubscriptionSummary>,
    pub local_port: u16,
    pub lan_share: bool,
    pub system_proxy: bool,
    pub tun_active: bool,
    pub routing_preset: RoutingPreset,
    pub direct_hits: u64,
    pub proxy_hits: u64,
    pub cn_cidr_count: usize,
    pub uptime_secs: u64,
    pub telemetry: Option<SessionTelemetry>,
    pub lan_devices: Vec<LanDeviceSnapshot>,
    pub shadowrocket_lan: ShadowrocketLanInfo,
    pub sidecar_xray_ready: bool,
    pub sidecar_hy2_ready: bool,
    pub multi_ports: Vec<MultiPortStatus>,
    pub recent_logs: Vec<LogEntry>,
    pub update_status: UpdateStatusSnapshot,
    #[serde(default)]
    pub log_dir: String,
}

struct RunningRuntime {
    display_name: String,
    session: Option<LocaSession>,
    router: Arc<Router>,
    backend: ProxyBackend,
    transport: Option<ClientTransportManager>,
    sidecar: Arc<tokio::sync::Mutex<Option<SidecarHandle>>>,
    failover_shutdown: Arc<AtomicBool>,
    inbound: InboundHandle,
    tun: Option<TunHandle>,
    started_at: Instant,
}

struct RunningMultiPort {
    binding: MultiPortBinding,
    session: LocaSession,
    transport: ClientTransportManager,
    inbound: InboundHandle,
}

/// Top-level hybrid desktop proxy controller embedded directly inside the Tauri v2 backend.
pub struct LocaClientEngine {
    config_path: PathBuf,
    app_version: String,
    settings: Mutex<AppSettings>,
    runtime: tokio::sync::Mutex<Option<RunningRuntime>>,
    multi_ports: tokio::sync::Mutex<HashMap<String, RunningMultiPort>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    updater: Arc<UpdateManager>,
    lan_qr_cache: Mutex<Option<(u16, String, Instant, ShadowrocketLanInfo)>>,
    we_set_system_proxy: AtomicBool,
}

impl LocaClientEngine {
    pub fn load_or_create(config_path: PathBuf) -> Self {
        Self::load_or_create_with_version(config_path, "2.1.0".into())
    }

    pub fn load_or_create_with_version(config_path: PathBuf, app_version: String) -> Self {
        let settings = if config_path.exists() {
            std::fs::read_to_string(&config_path)
                .ok()
                .and_then(|s| serde_json::from_str::<AppSettings>(&s).ok())
                .unwrap_or_default()
        } else {
            AppSettings::default()
        };

        let updates_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("updates"))
            .unwrap_or_else(|| PathBuf::from("updates"));
        let updater = Arc::new(UpdateManager::new(updates_dir, app_version.clone()));

        let engine = Self {
            config_path,
            app_version: app_version.clone(),
            settings: Mutex::new(settings),
            runtime: tokio::sync::Mutex::new(None),
            multi_ports: tokio::sync::Mutex::new(HashMap::new()),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            updater,
            lan_qr_cache: Mutex::new(None),
            we_set_system_proxy: AtomicBool::new(false),
        };
        engine.log(
            "INFO",
            format!(
                "CathaysiaLink v{app_version} (CYL) 混合引擎初始化完成 (CYL-Proto v2 + VLESS/Hy2 故障热备 + 多国并发)"
            ),
        );
        engine
    }

    pub fn update_status(&self) -> UpdateStatusSnapshot {
        self.updater.snapshot()
    }

    pub fn dismiss_optional_update(&self) {
        self.updater.dismiss_optional();
    }

    /// Check GitHub Releases (`latest.json`) and silently download + SHA-256 verify any newer
    /// installer in the background via the active proxy (if connected) or direct network.
    pub async fn check_for_update(&self, manual: bool) -> UpdateStatusSnapshot {
        let (proxy_port, panel_min) = {
            let running = self.runtime.lock().await.is_some();
            let s = self.settings.lock();
            let port = running.then_some(s.local_port);
            let p_min = s.active_node_id.as_deref().and_then(|aid| {
                s.subscriptions
                    .iter()
                    .find(|x| x.id == aid)
                    .and_then(|x| x.min_client_version.clone())
            });
            (port, p_min)
        };

        let snap = self
            .updater
            .check_and_stage(proxy_port, panel_min, manual)
            .await;

        match snap.phase {
            UpdatePhase::ReadyToInstall => {
                let ver = snap.latest_version.as_deref().unwrap_or("新版");
                self.log(
                    "INFO",
                    if snap.force_update {
                        format!("检测到强制更新 v{ver}，安装包已在后台下载并校验通过，即将安装")
                    } else {
                        format!("发现新版本 v{ver}，安装包已在后台静默下载校验完毕，点击即可零等待安装")
                    },
                );
            }
            UpdatePhase::UpToDate if manual => {
                self.log("INFO", format!("当前已是最新版本 v{}", snap.current_version));
            }
            UpdatePhase::Error if manual => {
                if let Some(err) = &snap.error {
                    self.log("WARN", err.clone());
                }
            }
            _ => {}
        }
        snap
    }

    /// Trigger zero-wait installation of the already-downloaded & verified update package.
    pub fn spawn_ready_update(&self) -> anyhow::Result<()> {
        let staged = self.updater.spawn_staged_installer()?;
        self.log(
            "INFO",
            format!("正在退出 CathaysiaLink 并静默覆盖安装更新 ({})", staged.display()),
        );
        Ok(())
    }

    fn work_dir(&self) -> PathBuf {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("sidecar_tmp"))
            .unwrap_or_else(|| PathBuf::from("sidecar_tmp"))
    }

    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    pub fn log_dir(&self) -> PathBuf {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("logs"))
            .unwrap_or_else(|| PathBuf::from("logs"))
    }

    pub async fn session_diagnostics(&self) -> Option<SessionDiagnostics> {
        let g = self.runtime.lock().await;
        g.as_ref().and_then(|rt| rt.session.as_ref().map(|s| s.diagnostics()))
    }

    pub async fn multi_port_diagnostics(&self) -> Vec<(String, SessionDiagnostics)> {
        let mp = self.multi_ports.lock().await;
        mp.iter()
            .map(|(id, run)| (id.clone(), run.session.diagnostics()))
            .collect()
    }

    /// Export a sanitized JSON diagnostic bundle (NO PSKs, passwords, or raw secret URIs).
    pub async fn export_diagnostic_bundle(&self) -> anyhow::Result<PathBuf> {
        let log_dir = self.log_dir();
        std::fs::create_dir_all(&log_dir)?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let out_path = log_dir.join(format!("diag-{now_secs}.json"));

        let s = self.settings();
        let settings_summary = serde_json::json!({
            "local_port": s.local_port,
            "lan_share": s.lan_share,
            "system_proxy": s.system_proxy,
            "tun_enabled": s.tun_enabled,
            "engine_mode": s.engine_mode,
            "routing_preset": s.routing.preset,
            "subscriptions_count": s.subscriptions.len(),
            "nodes_count": s.nodes.len(),
            "legacy_nodes_count": s.legacy_nodes.len(),
            "multi_port_count": s.multi_port_bindings.len(),
            "active_node_id": s.active_node_id,
        });
        let dashboard = self.snapshot().await;
        let session_diag = self.session_diagnostics().await;
        let multi_port_diags = self.multi_port_diagnostics().await;
        let log_tail = tail_lines(&log_dir.join("cathaysialink.log"), 400).unwrap_or_default();

        let bundle = serde_json::json!({
            "version": self.app_version,
            "exported_at_unix_secs": now_secs,
            "settings_summary": settings_summary,
            "dashboard": dashboard,
            "session_diag": session_diag,
            "multi_port_diags": multi_port_diags,
            "log_tail": log_tail,
        });
        std::fs::write(&out_path, serde_json::to_string_pretty(&bundle)?)?;
        self.log("INFO", format!("诊断包已导出: {}", out_path.display()));
        Ok(out_path)
    }

    pub fn log(&self, level: &str, msg: impl Into<String>) {
        push_log(&self.logs, level, msg);
    }

    pub fn settings(&self) -> AppSettings {
        self.settings.lock().clone()
    }

    pub async fn save_settings(&self, new_settings: AppSettings) -> anyhow::Result<()> {
        let (prev_sys_proxy, prev_lan_share, prev_local_port) = {
            let s = self.settings.lock();
            (s.system_proxy, s.lan_share, s.local_port)
        };
        *self.settings.lock() = new_settings.clone();
        persist_settings(&self.config_path, &new_settings)?;

        let mut need_restart_for_bind = false;
        {
            let g = self.runtime.lock().await;
            if let Some(rt) = g.as_ref() {
                rt.router.update_rules(new_settings.routing.clone());
                if let Some(sess) = &rt.session {
                    sess.set_engine_mode(new_settings.engine_mode);
                }
                if prev_lan_share != new_settings.lan_share
                    || prev_local_port != new_settings.local_port
                {
                    need_restart_for_bind = true;
                } else if prev_sys_proxy != new_settings.system_proxy {
                    let _ =
                        set_windows_system_proxy(new_settings.system_proxy, new_settings.local_port);
                    self.we_set_system_proxy
                        .store(new_settings.system_proxy, Ordering::SeqCst);
                    self.log(
                        "INFO",
                        if new_settings.system_proxy {
                            format!(
                                "Windows 系统代理已实时启用 -> 127.0.0.1:{}",
                                new_settings.local_port
                            )
                        } else {
                            "Windows 系统代理已实时清除".into()
                        },
                    );
                }
            }
        }
        if need_restart_for_bind {
            self.log(
                "INFO",
                format!(
                    "局域网共享/监听端口已变更为 {}:{}，正在无缝重建本地监听...",
                    if new_settings.lan_share {
                        "0.0.0.0"
                    } else {
                        "127.0.0.1"
                    },
                    new_settings.local_port
                ),
            );
            let _ = self.start(None).await;
        }
        Ok(())
    }

    pub async fn set_routing_preset(&self, preset: RoutingPreset) -> anyhow::Result<()> {
        {
            let mut s = self.settings.lock();
            s.routing.preset = preset;
            persist_settings(&self.config_path, &s)?;
        }
        let g = self.runtime.lock().await;
        if let Some(rt) = g.as_ref() {
            rt.router.update_preset(preset);
        }
        let label = match preset {
            RoutingPreset::BypassCn => "绕过大陆",
            RoutingPreset::Global => "全局代理",
            RoutingPreset::TikTokOnly => "规则代理",
            RoutingPreset::Direct => "全部直连",
        };
        self.log("INFO", format!("分流模式已切换: {label}"));
        Ok(())
    }

    pub async fn toggle_system_proxy(&self, enable: bool) -> anyhow::Result<()> {
        let port = {
            let mut s = self.settings.lock();
            s.system_proxy = enable;
            persist_settings(&self.config_path, &s)?;
            s.local_port
        };
        if self.runtime.lock().await.is_some() || !enable {
            set_windows_system_proxy(enable, port)?;
            self.we_set_system_proxy.store(enable, Ordering::SeqCst);
        }
        self.log(
            "INFO",
            if enable {
                format!("系统代理已设为自动接管 (127.0.0.1:{port})")
            } else {
                "系统代理已清除".into()
            },
        );
        Ok(())
    }

    pub async fn test_route(&self, input: &str) -> RouteTestResult {
        let g = self.runtime.lock().await;
        if let Some(rt) = g.as_ref() {
            return rt.router.test_input(input);
        }
        drop(g);
        let s = self.settings.lock().clone();
        let vps_hosts = self.resolve_active_hosts(&s);
        let temp = Router::new_with_vps_hosts(s.routing, vps_hosts);
        temp.test_input(input)
    }

    fn resolve_active_hosts(&self, s: &AppSettings) -> Vec<String> {
        let Some(id) = s.active_node_id.as_deref() else {
            return Vec::new();
        };
        let mut hosts = Vec::new();
        if let Some(sub) = s.subscriptions.iter().find(|x| x.id == id) {
            hosts.push(sub.loca_node.server_host.clone());
            if let Some(ctrl) = sub.loca_node.tuning.asymmetric_control_endpoint.as_deref() {
                hosts.push(extract_host_from_endpoint(ctrl));
            }
            if let Some(vu) = sub.vless_uri.as_deref().and_then(|u| url::Url::parse(u).ok()) {
                if let Some(sp) = extract_vless_split_info(&vu) {
                    hosts.push(sp.uplink_host);
                    if let Some(dl) = sp.downlink_host {
                        hosts.push(dl);
                    }
                }
            }
        } else if let Some(n) = s.nodes.iter().find(|x| x.id == id) {
            hosts.push(n.server_host.clone());
            if let Some(ctrl) = n.tuning.asymmetric_control_endpoint.as_deref() {
                hosts.push(extract_host_from_endpoint(ctrl));
            }
        } else if let Some(l) = s.legacy_nodes.iter().find(|x| x.id == id) {
            if let Ok(u) = url::Url::parse(l.raw_uri.trim()) {
                if let Some(sp) = extract_vless_split_info(&u) {
                    hosts.push(sp.uplink_host);
                    if let Some(dl) = sp.downlink_host {
                        hosts.push(dl);
                    }
                } else if let Some(h) = u.host_str() {
                    hosts.push(h.to_string());
                }
            } else {
                hosts.push(extract_host_from_endpoint(&l.server_display));
            }
        }
        hosts
    }

    /// Unified smart import supporting:
    /// - LocaPanel Team Subscription URL (`http://` / `https://`)
    /// - Direct LocaProto node (`loca://`)
    /// - Legacy 3x-ui / third-party nodes (`vless://`, `hysteria2://`, `hy2://`)
    pub async fn import_smart(&self, raw_input: &str) -> anyhow::Result<SmartImportResult> {
        let trimmed = raw_input.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            let sub = self.import_subscription(trimmed).await?;
            Ok(SmartImportResult {
                kind: "subscription".into(),
                id: sub.id,
                name: format!("{} {}", sub.flag, sub.name),
            })
        } else if trimmed.starts_with("loca://") || trimmed.starts_with("cyl://") {
            let node = self.import_loca_uri(trimmed)?;
            Ok(SmartImportResult {
                kind: "loca".into(),
                id: node.id,
                name: node.name,
            })
        } else if trimmed.starts_with("vless://")
            || trimmed.starts_with("hysteria2://")
            || trimmed.starts_with("hy2://")
        {
            let leg = self.import_legacy_uri(trimmed)?;
            Ok(SmartImportResult {
                kind: leg.protocol,
                id: leg.id,
                name: leg.name,
            })
        } else {
            anyhow::bail!("无法识别的链接格式（支持团队订阅 http(s)://、cyl://、loca://、vless://、hysteria2://）")
        }
    }

    pub async fn import_subscription(&self, url: &str) -> anyhow::Result<TeamSubscription> {
        let sub = fetch_team_subscription(url).await?;
        let mut s = self.settings.lock();
        s.subscriptions.retain(|x| x.id != sub.id);
        s.subscriptions.push(sub.clone());
        s.active_node_id = Some(sub.id.clone());
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log(
            "INFO",
            format!(
                "已同步团队国家专线: {} {} (状态: {}, 剩余天数: {:?})",
                sub.flag, sub.name, sub.status, sub.remaining_days
            ),
        );
        Ok(sub)
    }

    pub async fn refresh_subscriptions(&self) -> anyhow::Result<Vec<TeamSubscription>> {
        let urls: Vec<(String, String)> = self
            .settings
            .lock()
            .subscriptions
            .iter()
            .map(|s| (s.id.clone(), s.sub_url.clone()))
            .collect();
        let mut updated = Vec::new();
        for (old_id, url) in urls {
            match fetch_team_subscription(&url).await {
                Ok(sub) => updated.push((old_id, sub)),
                Err(e) => {
                    self.log("WARN", format!("刷新订阅 {old_id} 失败: {e}"));
                }
            }
        }
        if !updated.is_empty() {
            let mut s = self.settings.lock();
            for (old_id, sub) in updated {
                if let Some(slot) = s.subscriptions.iter_mut().find(|x| x.id == old_id) {
                    *slot = sub;
                }
            }
            let cloned = s.clone();
            drop(s);
            persist_settings(&self.config_path, &cloned)?;
        }
        Ok(self.settings.lock().subscriptions.clone())
    }

    pub fn delete_subscription(&self, id: &str) -> anyhow::Result<()> {
        let mut s = self.settings.lock();
        s.subscriptions.retain(|x| x.id != id);
        if s.active_node_id.as_deref() == Some(id) {
            s.active_node_id = s
                .subscriptions
                .first()
                .map(|x| x.id.clone())
                .or_else(|| s.nodes.first().map(|x| x.id.clone()))
                .or_else(|| s.legacy_nodes.first().map(|x| x.id.clone()));
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log("INFO", format!("已移除团队订阅 {id}"));
        Ok(())
    }

    pub fn import_legacy_uri(&self, uri: &str) -> anyhow::Result<LegacyNode> {
        let node = parse_legacy_uri(uri)?;
        let mut s = self.settings.lock();
        s.legacy_nodes.retain(|n| n.id != node.id);
        s.legacy_nodes.push(node.clone());
        if s.active_node_id.is_none() {
            s.active_node_id = Some(node.id.clone());
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log(
            "INFO",
            format!("已导入兼容节点 [{}]: {}", node.protocol.to_uppercase(), node.name),
        );
        Ok(node)
    }

    pub fn delete_legacy_node(&self, id: &str) -> anyhow::Result<()> {
        let mut s = self.settings.lock();
        s.legacy_nodes.retain(|n| n.id != id);
        if s.active_node_id.as_deref() == Some(id) {
            s.active_node_id = s
                .subscriptions
                .first()
                .map(|x| x.id.clone())
                .or_else(|| s.nodes.first().map(|x| x.id.clone()))
                .or_else(|| s.legacy_nodes.first().map(|x| x.id.clone()));
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log("INFO", format!("已删除兼容节点 {id}"));
        Ok(())
    }

    pub fn import_loca_uri(&self, uri: &str) -> anyhow::Result<NodeConfig> {
        let node = decode_loca_uri(uri)?;
        let mut s = self.settings.lock();
        s.nodes.retain(|n| n.id != node.id);
        s.nodes.push(node.clone());
        if s.active_node_id.is_none() {
            s.active_node_id = Some(node.id.clone());
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log("INFO", format!("已导入节点: {} ({})", node.name, node.server_host));
        Ok(node)
    }

    pub fn upsert_node(&self, node: NodeConfig) -> anyhow::Result<NodeConfig> {
        let mut s = self.settings.lock();
        if let Some(existing) = s.nodes.iter_mut().find(|n| n.id == node.id) {
            *existing = node.clone();
        } else {
            s.nodes.push(node.clone());
        }
        if s.active_node_id.is_none() {
            s.active_node_id = Some(node.id.clone());
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log("INFO", format!("已保存节点配置: {}", node.name));
        Ok(node)
    }

    pub fn delete_node(&self, node_id: &str) -> anyhow::Result<()> {
        let mut s = self.settings.lock();
        s.nodes.retain(|n| n.id != node_id);
        if s.active_node_id.as_deref() == Some(node_id) {
            s.active_node_id = s
                .subscriptions
                .first()
                .map(|x| x.id.clone())
                .or_else(|| s.nodes.first().map(|n| n.id.clone()));
        }
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        self.log("INFO", format!("已删除节点 {node_id}"));
        Ok(())
    }

    pub fn export_node_uri(&self, node_id: &str) -> anyhow::Result<String> {
        let s = self.settings.lock();
        let node = s
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .ok_or_else(|| anyhow::anyhow!("节点不存在"))?;
        Ok(encode_loca_uri(node)?)
    }

    /// Start main desktop proxy for a TeamSubscription, LocaProto NodeConfig, or Legacy VLESS/Hy2 node!
    pub async fn start(&self, node_id: Option<String>) -> anyhow::Result<()> {
        self.stop().await;

        enum SelectedTarget {
            TeamSub(TeamSubscription),
            LocaNode(NodeConfig),
            Legacy(LegacyNode),
        }

        let (selected, local_port, lan_share, sys_proxy, tun_enabled, routing, engine_mode) = {
            let mut s = self.settings.lock();
            if let Some(id) = node_id {
                s.active_node_id = Some(id);
            }
            let target_id = s
                .active_node_id
                .clone()
                .or_else(|| s.subscriptions.first().map(|x| x.id.clone()))
                .or_else(|| s.nodes.first().map(|x| x.id.clone()))
                .or_else(|| s.legacy_nodes.first().map(|x| x.id.clone()))
                .ok_or_else(|| anyhow::anyhow!("请先导入国家线路订阅链接或节点"))?;

            let sel = if let Some(sub) = s.subscriptions.iter().find(|x| x.id == target_id).cloned() {
                SelectedTarget::TeamSub(sub)
            } else if let Some(node) = s.nodes.iter().find(|x| x.id == target_id).cloned() {
                SelectedTarget::LocaNode(node)
            } else if let Some(leg) = s.legacy_nodes.iter().find(|x| x.id == target_id).cloned() {
                SelectedTarget::Legacy(leg)
            } else {
                anyhow::bail!("选中的线路/节点不存在");
            };
            (
                sel,
                s.local_port,
                s.lan_share,
                s.system_proxy,
                s.tun_enabled,
                s.routing.clone(),
                s.engine_mode,
            )
        };

        let work_dir = self.work_dir();
        let failover_shutdown = Arc::new(AtomicBool::new(false));
        let sidecar_slot: Arc<tokio::sync::Mutex<Option<SidecarHandle>>> =
            Arc::new(tokio::sync::Mutex::new(None));

        let (display_name, session_opt, transport_opt, backend, inbound, router, tun) = match selected {
            SelectedTarget::Legacy(leg) => {
                let handle = start_sidecar_for_uri(&leg.raw_uri, &work_dir).await?;
                let label = format!("兼容内核: {}", handle.protocol);
                let socks_port = handle.socks_port;
                *sidecar_slot.lock().await = Some(handle);
                let backend = ProxyBackend::sidecar_only(socks_port, label);
                let mut vps_hosts = Vec::new();
                if let Ok(u) = url::Url::parse(leg.raw_uri.trim()) {
                    if let Some(sp) = extract_vless_split_info(&u) {
                        vps_hosts.push(sp.uplink_host);
                        if let Some(dl) = sp.downlink_host {
                            vps_hosts.push(dl);
                        }
                    } else if let Some(h) = u.host_str() {
                        vps_hosts.push(h.to_string());
                    }
                } else {
                    vps_hosts.push(leg.server_display.split(':').next().unwrap_or("").to_string());
                }
                let router = Arc::new(Router::new_with_vps_hosts(routing, vps_hosts));
                let inbound = start_mixed_inbound_backend(
                    local_port,
                    lan_share,
                    backend.clone(),
                    None,
                    router.clone(),
                )
                .await?;
                (leg.name, None, None, backend, inbound, router, None)
            }
            SelectedTarget::LocaNode(mut node) => {
                node.tuning.engine_mode = engine_mode;
                let session_id = rand::thread_rng().next_u64().max(1);
                let (session, _inc_s, inc_d) =
                    LocaSession::new(session_id, SessionRole::Client, node.tuning.clone());
                let transport = ClientTransportManager::start(node.clone(), session.clone(), false);
                let mut vps_hosts = vec![node.server_host.clone()];
                if let Some(ctrl) = node.tuning.asymmetric_control_endpoint.as_deref() {
                    vps_hosts.push(extract_host_from_endpoint(ctrl));
                }
                let router = Arc::new(Router::new_with_vps_hosts(routing, vps_hosts));
                let backend = ProxyBackend::loca_primary(session.clone());
                let inbound = start_mixed_inbound_backend(
                    local_port,
                    lan_share,
                    backend.clone(),
                    Some(inc_d),
                    router.clone(),
                )
                .await?;
                let tun = if tun_enabled {
                    start_wintun_mode(session.clone(), router.clone(), Some(node.server_host.clone()))
                        .await
                        .ok()
                } else {
                    None
                };
                (
                    node.name,
                    Some(session),
                    Some(transport),
                    backend,
                    inbound,
                    router,
                    tun,
                )
            }
            SelectedTarget::TeamSub(sub) => {
                let mut node = sub.loca_node.clone();
                node.tuning.engine_mode = engine_mode;
                let session_id = rand::thread_rng().next_u64().max(1);
                let (session, _inc_s, inc_d) =
                    LocaSession::new(session_id, SessionRole::Client, node.tuning.clone());
                let transport = ClientTransportManager::start(node.clone(), session.clone(), false);
                let mut vps_hosts = vec![node.server_host.clone()];
                if let Some(ctrl) = node.tuning.asymmetric_control_endpoint.as_deref() {
                    vps_hosts.push(extract_host_from_endpoint(ctrl));
                }
                if let Some(vu) = sub.vless_uri.as_deref().and_then(|s| url::Url::parse(s).ok()) {
                    if let Some(sp) = extract_vless_split_info(&vu) {
                        vps_hosts.push(sp.uplink_host);
                        if let Some(dl) = sp.downlink_host {
                            vps_hosts.push(dl);
                        }
                    }
                }
                let router = Arc::new(Router::new_with_vps_hosts(routing, vps_hosts));
                let backend = ProxyBackend::loca_primary(session.clone());
                let inbound = start_mixed_inbound_backend(
                    local_port,
                    lan_share,
                    backend.clone(),
                    Some(inc_d),
                    router.clone(),
                )
                .await?;
                let tun = if tun_enabled {
                    start_wintun_mode(session.clone(), router.clone(), Some(node.server_host.clone()))
                        .await
                        .ok()
                } else {
                    None
                };

                // Spawn automatic LocaProto -> VLESS/Hy2 failover supervisor!
                if sub.vless_uri.is_some() || sub.hy2_uri.is_some() {
                    let sess_c = session.clone();
                    let bk_c = backend.clone();
                    let sc_c = sidecar_slot.clone();
                    let sd_c = failover_shutdown.clone();
                    let vless_u = sub.vless_uri.clone();
                    let hy2_u = sub.hy2_uri.clone();
                    let wd_c = work_dir.clone();
                    let logs_c = self.logs.clone();
                    tokio::spawn(async move {
                        let mut down_secs = 0u32;
                        let mut up_secs = 0u32;
                        loop {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            if sd_c.load(Ordering::Relaxed) || sess_c.is_closed() {
                                break;
                            }
                            let snap = sess_c.pool().snapshot();
                            let has_healthy = snap.carriers.iter().any(|c| {
                                !matches!(c.health, CarrierHealth::Dead | CarrierHealth::Draining)
                            });
                            if has_healthy {
                                down_secs = 0;
                                up_secs += 2;
                                if bk_c.is_fallback_active() && up_secs >= 6 {
                                    bk_c.restore_primary();
                                    if let Some(mut old) = sc_c.lock().await.take() {
                                        old.stop();
                                    }
                                    push_log(&logs_c, "INFO", "LocaProto 主通道已恢复健康，已自动无感切回主通道");
                                }
                            } else {
                                up_secs = 0;
                                down_secs += 2;
                                if !bk_c.is_fallback_active() && down_secs >= 8 {
                                    // Try VLESS-XHTTP-REALITY first, then Hysteria2
                                    let candidates: Vec<&str> = vless_u
                                        .as_deref()
                                        .into_iter()
                                        .chain(hy2_u.as_deref())
                                        .collect();
                                    for cand in candidates {
                                        match start_sidecar_for_uri(cand, &wd_c).await {
                                            Ok(handle) => {
                                                let lbl = format!("自动热备: {}", handle.protocol);
                                                let port = handle.socks_port;
                                                *sc_c.lock().await = Some(handle);
                                                bk_c.activate_fallback(port, lbl.clone());
                                                push_log(
                                                    &logs_c,
                                                    "WARN",
                                                    format!("LocaProto 连续 8s 无可用通道，已自动无感热切至 [{lbl}]"),
                                                );
                                                break;
                                            }
                                            Err(_) => continue,
                                        }
                                    }
                                }
                            }
                        }
                    });
                }

                (
                    format!("{} {}", sub.flag, sub.name),
                    Some(session),
                    Some(transport),
                    backend,
                    inbound,
                    router,
                    tun,
                )
            }
        };

        if sys_proxy {
            if let Err(e) = set_windows_system_proxy(true, local_port) {
                self.log("WARN", format!("设置 Windows 系统代理失败: {e}"));
            } else {
                self.we_set_system_proxy.store(true, Ordering::SeqCst);
                self.log(
                    "INFO",
                    format!("Windows 系统代理已接管 -> 127.0.0.1:{local_port}"),
                );
            }
        }

        self.log(
            "INFO",
            format!(
                "已启动代理 [{}] | 本地端口 :{local_port} | 局域网共享: {lan_share}",
                display_name
            ),
        );

        // Spawn 1s structured JSONL telemetry recorder into `<log_dir>/telemetry.jsonl`
        if let Some(sess_rec) = session_opt.clone() {
            let sd_rec = failover_shutdown.clone();
            let log_dir_rec = self.log_dir();
            let display_rec = display_name.clone();
            tokio::spawn(async move {
                let Ok(recorder) = JsonlRecorder::open(&log_dir_rec, "telemetry") else {
                    return;
                };
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    if sd_rec.load(Ordering::Relaxed) || sess_rec.is_closed() {
                        break;
                    }
                    let d = sess_rec.diagnostics();
                    let ts_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|dur| dur.as_millis() as u64)
                        .unwrap_or(0);
                    recorder.record(&serde_json::json!({
                        "ts_ms": ts_ms,
                        "role": "client",
                        "target": display_rec,
                        "rx_bps": d.telemetry.rx_bps,
                        "tx_bps": d.telemetry.tx_bps,
                        "avg_rtt_ms": d.telemetry.avg_rtt_ms,
                        "p0_latency_ms": d.telemetry.p0_latency_ms,
                        "packet_loss_pct": d.telemetry.packet_loss_pct,
                        "failover_count": d.telemetry.failover_count,
                        "active_engine": d.telemetry.active_engine,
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
            });
        }

        *self.runtime.lock().await = Some(RunningRuntime {
            display_name,
            session: session_opt,
            router,
            backend,
            transport: transport_opt,
            sidecar: sidecar_slot,
            failover_shutdown,
            inbound,
            tun,
            started_at: Instant::now(),
        });

        // After proxy connects, silently check & stage updates in the background via our own tunnel!
        let upd = self.updater.clone();
        let logs_upd = self.logs.clone();
        let p_min = {
            let s = self.settings.lock();
            s.active_node_id.as_deref().and_then(|aid| {
                s.subscriptions
                    .iter()
                    .find(|x| x.id == aid)
                    .and_then(|x| x.min_client_version.clone())
            })
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let snap = upd.check_and_stage(Some(local_port), p_min, false).await;
            if snap.phase == UpdatePhase::ReadyToInstall {
                let ver = snap.latest_version.as_deref().unwrap_or("新版");
                push_log(
                    &logs_upd,
                    "INFO",
                    if snap.force_update {
                        format!("检测到强制更新 v{ver}，安装包已在后台经代理下载校验完成，即将执行更新")
                    } else {
                        format!("发现新版本 v{ver}，安装包已在后台静默下载就绪，可随时点击零等待安装")
                    },
                );
            }
        });

        Ok(())
    }

    pub async fn stop(&self) {
        let mut g = self.runtime.lock().await;
        if let Some(rt) = g.take() {
            rt.failover_shutdown.store(true, Ordering::SeqCst);
            if let Some(t) = rt.tun {
                t.stop();
            }
            if let Some(mut sc) = rt.sidecar.lock().await.take() {
                sc.stop();
            }
            rt.inbound.stop_and_wait().await;
            if let Some(sess) = rt.session {
                sess.close();
            }
            if let Some(tr) = rt.transport {
                tr.stop();
            }
            if self.we_set_system_proxy.swap(false, Ordering::SeqCst) {
                let _ = set_windows_system_proxy(false, 0);
            }
            self.log(
                "INFO",
                format!("已断开 [{}] 并还原系统代理", rt.display_name),
            );
        } else if self.we_set_system_proxy.swap(false, Ordering::SeqCst) {
            let _ = set_windows_system_proxy(false, 0);
        }
    }

    /// Ultra-fast (<5 ms) non-blocking shutdown for Windows tray exit (NEVER hangs UI thread!).
    pub fn fast_shutdown_sync(&self) {
        if self.we_set_system_proxy.swap(false, Ordering::SeqCst) {
            let _ = set_windows_system_proxy(false, 0);
        }
        if let Ok(mut g) = self.runtime.try_lock() {
            if let Some(rt) = g.take() {
                rt.failover_shutdown.store(true, Ordering::SeqCst);
                if let Some(t) = rt.tun {
                    t.stop();
                }
                if let Ok(mut sc_g) = rt.sidecar.try_lock() {
                    if let Some(mut sc) = sc_g.take() {
                        sc.stop();
                    }
                }
                rt.inbound.stop();
                if let Some(sess) = rt.session {
                    sess.close();
                }
                if let Some(tr) = rt.transport {
                    tr.stop();
                }
            }
        }
        if let Ok(mut mp) = self.multi_ports.try_lock() {
            for (_, running) in mp.drain() {
                running.inbound.stop();
                running.session.close();
                running.transport.stop();
            }
        }
    }

    // ---- Multi-Country Multi-Port Concurrent Scraping Mode ----

    pub fn save_multi_port_bindings(
        &self,
        bindings: Vec<MultiPortBinding>,
    ) -> anyhow::Result<()> {
        let mut s = self.settings.lock();
        s.multi_port_bindings = bindings;
        let cloned = s.clone();
        drop(s);
        persist_settings(&self.config_path, &cloned)?;
        Ok(())
    }

    pub async fn toggle_multi_port(&self, binding_id: &str, start: bool) -> anyhow::Result<()> {
        if !start {
            let mut mp = self.multi_ports.lock().await;
            if let Some(running) = mp.remove(binding_id) {
                running.inbound.stop();
                running.session.close();
                running.transport.stop();
                self.log(
                    "INFO",
                    format!(
                        "已停止独立入站端口 :{} ({})",
                        running.binding.local_port, running.binding.label
                    ),
                );
            }
            return Ok(());
        }

        let (binding, node, engine_mode) = {
            let s = self.settings.lock();
            let b = s
                .multi_port_bindings
                .iter()
                .find(|x| x.id == binding_id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("多端口绑定项不存在"))?;
            let node = s
                .subscriptions
                .iter()
                .find(|x| x.id == b.target_id)
                .map(|x| x.loca_node.clone())
                .or_else(|| s.nodes.iter().find(|x| x.id == b.target_id).cloned())
                .ok_or_else(|| anyhow::anyhow!("绑定的目标国家线路不存在"))?;
            (b, node, s.engine_mode)
        };

        // Stop any existing instance on this id
        {
            let mut mp = self.multi_ports.lock().await;
            if let Some(old) = mp.remove(binding_id) {
                old.inbound.stop();
                old.session.close();
                old.transport.stop();
            }
        }

        let mut node_cfg = node;
        node_cfg.tuning.engine_mode = engine_mode;
        let sid = rand::thread_rng().next_u64().max(1);
        let (session, _, inc_d) =
            LocaSession::new(sid, SessionRole::Client, node_cfg.tuning.clone());
        let transport = ClientTransportManager::start(node_cfg.clone(), session.clone(), false);
        // Multi-port scraping always forces Global proxy on that dedicated port!
        let mut r_rules = RoutingRules::default();
        r_rules.preset = RoutingPreset::Global;
        let mut vps_hosts = vec![node_cfg.server_host.clone()];
        if let Some(ctrl) = node_cfg.tuning.asymmetric_control_endpoint.as_deref() {
            vps_hosts.push(extract_host_from_endpoint(ctrl));
        }
        let router = Arc::new(Router::new_with_vps_hosts(r_rules, vps_hosts));
        let inbound = start_mixed_inbound_backend(
            binding.local_port,
            binding.lan_share,
            ProxyBackend::loca_primary(session.clone()),
            Some(inc_d),
            router,
        )
        .await?;

        self.log(
            "INFO",
            format!(
                "已启动独立入站端口 :{} -> {} {}",
                binding.local_port, binding.flag, binding.label
            ),
        );

        self.multi_ports.lock().await.insert(
            binding.id.clone(),
            RunningMultiPort {
                binding,
                session,
                transport,
                inbound,
            },
        );
        Ok(())
    }

    pub async fn stop_all_multi_ports(&self) {
        let mut mp = self.multi_ports.lock().await;
        for (_, running) in mp.drain() {
            running.inbound.stop();
            running.session.close();
            running.transport.stop();
        }
    }

    pub async fn switch_engine_mode(&self, mode: EngineMode) -> anyhow::Result<()> {
        {
            let mut s = self.settings.lock();
            s.engine_mode = mode;
            persist_settings(&self.config_path, &s)?;
        }
        let g = self.runtime.lock().await;
        if let Some(rt) = g.as_ref() {
            if let Some(sess) = &rt.session {
                sess.set_engine_mode(mode);
            }
            self.log("INFO", format!("已实时切换传输引擎策略 -> {mode:?}"));
        }
        Ok(())
    }

    pub async fn set_preset(&self, preset_name: &str) -> anyhow::Result<()> {
        let tuning = match preset_name {
            "tiktok_live" => ProtocolTuning::preset_tiktok_live(),
            "ultra_low_latency" => ProtocolTuning::preset_ultra_low_latency(),
            "pure_tcp_stealth" => ProtocolTuning::preset_pure_tcp_stealth(),
            _ => ProtocolTuning::preset_evening_balanced(),
        };
        self.switch_engine_mode(tuning.engine_mode).await
    }

    pub async fn probe_node(&self, node_id: &str) -> ProbeResult {
        let node_opt = {
            let s = self.settings.lock();
            s.subscriptions
                .iter()
                .find(|x| x.id == node_id)
                .map(|x| x.loca_node.clone())
                .or_else(|| s.nodes.iter().find(|n| n.id == node_id).cloned())
        };
        let Some(node) = node_opt else {
            return ProbeResult {
                node_id: node_id.to_string(),
                ok: false,
                tcp_rtt_ms: None,
                udp_rtt_ms: None,
                exit_ip: None,
                error: Some("节点不存在".into()),
            };
        };

        let sid = rand::thread_rng().next_u64().max(1);
        let master_key = node.master_key();

        let t0 = Instant::now();
        let tcp_res = StealthTcpCarrier::connect_client(
            1,
            &format!("{}:{}", node.server_host, node.tcp_port),
            sid,
            master_key,
            &node.camouflage,
            node.tuning.anytls_padding,
            false,
        )
        .await;
        let tcp_rtt_ms = tcp_res
            .as_ref()
            .ok()
            .map(|_| t0.elapsed().as_millis() as u64);

        let t1 = Instant::now();
        let udp_rtt_ms = match tokio::net::lookup_host(format!(
            "{}:{}",
            node.server_host, node.udp_port
        ))
        .await
        {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    TurboUdpCarrier::connect_client(
                        2,
                        addr,
                        sid,
                        master_key,
                        &node.camouflage,
                        node.tuning.congestion.clone(),
                        node.effective_udp_obfs_key(),
                        false,
                    )
                    .await
                    .ok()
                    .map(|c| {
                        c.close();
                        t1.elapsed().as_millis() as u64
                    })
                } else {
                    None
                }
            }
            Err(_) => None,
        };

        let mut exit_ip = None;
        let mut err_msg = None;
        match tcp_res {
            Ok(carrier) => {
                let (sess, _, _) =
                    LocaSession::new(sid, SessionRole::Client, node.tuning.clone());
                sess.attach_carrier(carrier);
                if let Ok(mut s) = sess
                    .open_tcp_stream(TargetAddr::Domain("api.ipify.org".into(), 80))
                    .await
                {
                    let req = b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n";
                    if s.write_all(req).await.is_ok() {
                        let mut resp = vec![0u8; 512];
                        if let Ok(Ok(n)) =
                            tokio::time::timeout(Duration::from_secs(4), s.read(&mut resp)).await
                        {
                            let body = String::from_utf8_lossy(&resp[..n]);
                            if let Some((_, ip_part)) = body.split_once("\r\n\r\n") {
                                let clean = ip_part.trim().to_string();
                                if !clean.is_empty() && clean.len() <= 45 {
                                    exit_ip = Some(clean);
                                }
                            }
                        }
                    }
                }
                sess.close();
            }
            Err(e) => {
                err_msg = Some(e.to_string());
            }
        }

        let ok = tcp_rtt_ms.is_some() || udp_rtt_ms.is_some();
        self.log(
            if ok { "INFO" } else { "WARN" },
            format!(
                "测速 [{}]: TCP={:?}ms UDP={:?}ms 出口IP={:?}",
                node.name, tcp_rtt_ms, udp_rtt_ms, exit_ip
            ),
        );

        ProbeResult {
            node_id: node.id,
            ok,
            tcp_rtt_ms,
            udp_rtt_ms,
            exit_ip,
            error: err_msg,
        }
    }

    pub async fn snapshot(&self) -> DashboardSnapshot {
        let s = self.settings.lock().clone();
        let logs: Vec<LogEntry> = self.logs.lock().iter().cloned().collect();
        let active_subscription = s.active_node_id.as_deref().and_then(|aid| {
            s.subscriptions.iter().find(|x| x.id == aid).map(|sub| {
                ActiveSubscriptionSummary {
                    id: sub.id.clone(),
                    name: sub.name.clone(),
                    flag: sub.flag.clone(),
                    country_code: sub.country_code.clone(),
                    status: sub.status.clone(),
                    status_message: sub.status_message.clone(),
                    expires_at: sub.expires_at,
                    remaining_days: sub.remaining_days,
                    quota_bytes: sub.quota_bytes,
                    used_up_bytes: sub.used_up_bytes,
                    used_down_bytes: sub.used_down_bytes,
                    masked_endpoint: sub.masked_endpoint.clone(),
                    outbound_mode: sub.outbound_mode.clone(),
                    has_vless_backup: sub.vless_uri.is_some(),
                    has_hy2_backup: sub.hy2_uri.is_some(),
                }
            })
        });

        let g = self.runtime.lock().await;
        let (
            running,
            active_node_name,
            active_protocol_label,
            failover_to_sidecar,
            reject_reason,
            tun_active,
            uptime_secs,
            telemetry,
            lan_devices,
            direct_hits,
            proxy_hits,
        ) = if let Some(rt) = g.as_ref() {
            let (dh, ph) = rt.router.stats();
            (
                true,
                Some(rt.display_name.clone()),
                rt.backend.label(),
                rt.backend.is_fallback_active(),
                rt.transport.as_ref().and_then(|t| t.reject_reason()),
                rt.tun.is_some(),
                rt.started_at.elapsed().as_secs(),
                rt.session.as_ref().map(|sess| sess.telemetry()),
                rt.inbound.lan_tracker.snapshot(),
                dh,
                ph,
            )
        } else {
            (
                false,
                None,
                "待机".into(),
                false,
                None,
                false,
                0,
                None,
                Vec::new(),
                0,
                0,
            )
        };
        drop(g);

        // Multi-port statuses
        let mp_guard = self.multi_ports.lock().await;
        let multi_ports: Vec<MultiPortStatus> = s
            .multi_port_bindings
            .iter()
            .map(|b| {
                if let Some(run) = mp_guard.get(&b.id) {
                    let tele = run.session.telemetry();
                    MultiPortStatus {
                        id: b.id.clone(),
                        target_id: b.target_id.clone(),
                        label: b.label.clone(),
                        flag: b.flag.clone(),
                        local_port: b.local_port,
                        lan_share: b.lan_share,
                        running: true,
                        active_engine: tele.active_engine,
                        rx_bps: tele.rx_bps,
                        tx_bps: tele.tx_bps,
                        active_streams: tele.active_streams,
                        reject_reason: run.transport.reject_reason(),
                    }
                } else {
                    MultiPortStatus {
                        id: b.id.clone(),
                        target_id: b.target_id.clone(),
                        label: b.label.clone(),
                        flag: b.flag.clone(),
                        local_port: b.local_port,
                        lan_share: b.lan_share,
                        running: false,
                        active_engine: "未启动".into(),
                        rx_bps: 0,
                        tx_bps: 0,
                        active_streams: 0,
                        reject_reason: None,
                    }
                }
            })
            .collect();
        drop(mp_guard);

        let (sidecar_xray_ready, sidecar_hy2_ready) = sidecar_availability();
        let remark = active_node_name.as_deref().unwrap_or("CathaysiaLink-LAN");
        // Cache QR SVGs + LAN IP for 30s (unless port or node remark changed) so 800ms telemetry
        // ticks never waste CPU opening UDP sockets and re-rendering 2 SVG QR codes!
        let shadowrocket_lan = {
            let mut cache = self.lan_qr_cache.lock();
            let reuse = cache.as_ref().and_then(|(p, r, ts, info)| {
                (*p == s.local_port
                    && r == remark
                    && ts.elapsed() < Duration::from_secs(30))
                .then(|| info.clone())
            });
            if let Some(cached) = reuse {
                cached
            } else {
                let built = build_shadowrocket_lan_info(s.local_port, remark);
                *cache = Some((s.local_port, remark.to_string(), Instant::now(), built.clone()));
                built
            }
        };

        DashboardSnapshot {
            running,
            active_node_name,
            active_protocol_label,
            failover_to_sidecar,
            reject_reason,
            active_subscription,
            local_port: s.local_port,
            lan_share: s.lan_share,
            system_proxy: s.system_proxy,
            tun_active,
            routing_preset: s.routing.preset,
            direct_hits,
            proxy_hits,
            cn_cidr_count: cn_cidr_range_count(),
            uptime_secs,
            telemetry,
            lan_devices,
            shadowrocket_lan,
            sidecar_xray_ready,
            sidecar_hy2_ready,
            multi_ports,
            recent_logs: logs,
            update_status: self.updater.snapshot(),
            log_dir: self.log_dir().to_string_lossy().to_string(),
        }
    }
}

fn push_log(logs: &Arc<Mutex<VecDeque<LogEntry>>>, level: &str, msg: impl Into<String>) {
    let message = msg.into();
    match level {
        "ERROR" => tracing::error!(target: "cyl_ui", "{message}"),
        "WARN" => tracing::warn!(target: "cyl_ui", "{message}"),
        _ => tracing::info!(target: "cyl_ui", "{message}"),
    }
    let entry = LogEntry {
        ts_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        level: level.to_string(),
        message,
    };
    let mut g = logs.lock();
    if g.len() >= MAX_LOG_ENTRIES {
        g.pop_front();
    }
    g.push_back(entry);
}

fn persist_settings(path: &Path, settings: &AppSettings) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, serde_json::to_string_pretty(settings)?)?;
    Ok(())
}

/// Ultra-fast (<0.3 ms) native Win32 Registry + WinINet system proxy setter.
/// Eliminates spawning `reg.exe` (no console flash, no tray-exit stutter, instant browser refresh!).
#[cfg(windows)]
pub fn set_windows_system_proxy(enable: bool, port: u16) -> anyhow::Result<()> {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    type HKEY = *mut c_void;
    const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: HKEY,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut HKEY,
        ) -> i32;
        fn RegSetValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegCloseKey(hkey: HKEY) -> i32;
    }

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            option: u32,
            buffer: *mut c_void,
            buffer_len: u32,
        ) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: HKEY = null_mut();
    let status = unsafe {
        RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey)
    };
    if status != 0 || hkey.is_null() {
        anyhow::bail!("RegOpenKeyExW failed with error code {status}");
    }

    let set_dword = |name: &str, val: u32| -> i32 {
        let wn = to_wide(name);
        let bytes = val.to_le_bytes();
        unsafe { RegSetValueExW(hkey, wn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4) }
    };
    let set_sz = |name: &str, val: &str| -> i32 {
        let wn = to_wide(name);
        let wv = to_wide(val);
        unsafe {
            RegSetValueExW(
                hkey,
                wn.as_ptr(),
                0,
                REG_SZ,
                wv.as_ptr() as *const u8,
                (wv.len() * 2) as u32,
            )
        }
    };

    let rc = if enable {
        let r1 = set_dword("ProxyEnable", 1);
        let r2 = set_sz("ProxyServer", &format!("127.0.0.1:{port}"));
        let r3 = set_sz(
            "ProxyOverride",
            "localhost;127.*;10.*;172.16.*;192.168.*;<local>",
        );
        if r1 != 0 { r1 } else if r2 != 0 { r2 } else { r3 }
    } else {
        set_dword("ProxyEnable", 0)
    };

    unsafe {
        RegCloseKey(hkey);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
    }

    if rc != 0 {
        anyhow::bail!("RegSetValueExW failed with error code {rc}");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_windows_system_proxy(_enable: bool, _port: u16) -> anyhow::Result<()> {
    Ok(())
}

/// Add Windows Defender Firewall inbound allow rules (Private + Public + Domain profiles)
/// for both the current CathaysiaLink executable and its LAN proxy port so office iPhones on
/// Public/Private Wi-Fi are never silently blocked by Windows Firewall!
#[cfg(windows)]
pub fn allow_windows_lan_firewall(port: u16) -> anyhow::Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe()?.to_string_lossy().to_string();
    let script_path = std::env::temp_dir().join("cathaysialink_allow_lan_fw.ps1");

    // Write a standalone .ps1 file to avoid all PowerShell Start-Process nested-quote pitfalls
    // (works reliably with spaces, Chinese usernames, and any Windows locale!).
    let script_body = format!(
        "$ErrorActionPreference = 'Continue'\r\n\
         netsh advfirewall firewall delete rule name=\"CathaysiaLink LAN\" | Out-Null\r\n\
         netsh advfirewall firewall add rule name=\"CathaysiaLink LAN\" dir=in action=allow program=\"{exe}\" enable=yes profile=any | Out-Null\r\n\
         netsh advfirewall firewall delete rule name=\"CathaysiaLink LAN TCP {port}\" | Out-Null\r\n\
         netsh advfirewall firewall add rule name=\"CathaysiaLink LAN TCP {port}\" dir=in action=allow protocol=TCP localport={port} enable=yes profile=any | Out-Null\r\n\
         netsh advfirewall firewall delete rule name=\"CathaysiaLink LAN UDP {port}\" | Out-Null\r\n\
         netsh advfirewall firewall add rule name=\"CathaysiaLink LAN UDP {port}\" dir=in action=allow program=\"{exe}\" protocol=UDP enable=yes profile=any | Out-Null\r\n\
         exit 0\r\n"
    );
    std::fs::write(&script_path, script_body.as_bytes())?;

    let escaped_path = script_path.to_string_lossy().replace('\'', "''");
    let launcher = format!(
        "$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','{escaped_path}'); exit $p.ExitCode"
    );

    let out = Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &launcher,
        ])
        .output()?;
    let _ = std::fs::remove_file(&script_path);

    if out.status.success() {
        Ok(format!(
            "已成功放行 Windows 防火墙 (程序 + TCP :{port} + UDP，公用/专用 Wi-Fi 全通)"
        ))
    } else {
        anyhow::bail!("管理员授权被取消或执行失败（请在弹出的 UAC 框点「是」）")
    }
}

#[cfg(not(windows))]
pub fn allow_windows_lan_firewall(port: u16) -> anyhow::Result<String> {
    Ok(format!("当前系统无需 Windows 防火墙放行 (端口 :{port})"))
}

fn extract_host_from_endpoint(ep: &str) -> String {
    let s = ep.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return s.to_string();
    }
    s.rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| s.to_string())
}
