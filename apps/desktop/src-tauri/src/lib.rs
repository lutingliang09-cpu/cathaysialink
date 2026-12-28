use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, State, WindowEvent};

use loca_client::{
    AppSettings, DashboardSnapshot, LocaClientEngine, MultiPortBinding, ProbeResult,
    RouteTestResult, RoutingPreset, SmartImportResult, TeamSubscription, UpdateStatusSnapshot,
};
use loca_proto::{EngineMode, NodeConfig};

struct AppState {
    engine: Arc<LocaClientEngine>,
    exiting: Arc<AtomicBool>,
}

#[tauri::command]
async fn get_dashboard(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    Ok(state.engine.snapshot().await)
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> AppSettings {
    state.engine.settings()
}

#[tauri::command]
async fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    state
        .engine
        .save_settings(settings)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_proxy(
    state: State<'_, AppState>,
    node_id: Option<String>,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .start(node_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(state.engine.snapshot().await)
}

#[tauri::command]
async fn stop_proxy(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    state.engine.stop().await;
    Ok(state.engine.snapshot().await)
}

#[tauri::command]
fn import_uri(state: State<'_, AppState>, uri: String) -> Result<NodeConfig, String> {
    state
        .engine
        .import_loca_uri(&uri)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn import_smart(
    state: State<'_, AppState>,
    input: String,
) -> Result<SmartImportResult, String> {
    state
        .engine
        .import_smart(&input)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn refresh_subscriptions(
    state: State<'_, AppState>,
) -> Result<Vec<TeamSubscription>, String> {
    state
        .engine
        .refresh_subscriptions()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_subscription(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .engine
        .delete_subscription(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_legacy_node(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .engine
        .delete_legacy_node(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn save_multi_port_bindings(
    state: State<'_, AppState>,
    bindings: Vec<MultiPortBinding>,
) -> Result<(), String> {
    state
        .engine
        .save_multi_port_bindings(bindings)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_multi_port(
    state: State<'_, AppState>,
    id: String,
    start: bool,
) -> Result<DashboardSnapshot, String> {
    state
        .engine
        .toggle_multi_port(&id, start)
        .await
        .map_err(|e| e.to_string())?;
    Ok(state.engine.snapshot().await)
}

#[tauri::command]
fn upsert_node(state: State<'_, AppState>, node: NodeConfig) -> Result<NodeConfig, String> {
    state.engine.upsert_node(node).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_node(state: State<'_, AppState>, node_id: String) -> Result<(), String> {
    state
        .engine
        .delete_node(&node_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_uri(state: State<'_, AppState>, node_id: String) -> Result<String, String> {
    state
        .engine
        .export_node_uri(&node_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn probe_node(state: State<'_, AppState>, node_id: String) -> Result<ProbeResult, String> {
    Ok(state.engine.probe_node(&node_id).await)
}

#[tauri::command]
async fn set_engine_mode(state: State<'_, AppState>, mode: EngineMode) -> Result<(), String> {
    state
        .engine
        .switch_engine_mode(mode)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_routing_preset(
    state: State<'_, AppState>,
    preset: RoutingPreset,
) -> Result<(), String> {
    state
        .engine
        .set_routing_preset(preset)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_system_proxy(state: State<'_, AppState>, enable: bool) -> Result<(), String> {
    state
        .engine
        .toggle_system_proxy(enable)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn test_route(state: State<'_, AppState>, input: String) -> Result<RouteTestResult, String> {
    Ok(state.engine.test_route(&input).await)
}

#[tauri::command]
fn hide_to_tray(window: tauri::WebviewWindow) -> Result<(), String> {
    window.hide().map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_preset(state: State<'_, AppState>, preset: String) -> Result<(), String> {
    state
        .engine
        .set_preset(&preset)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn allow_lan_firewall(state: State<'_, AppState>) -> Result<String, String> {
    let port = state.engine.settings().local_port;
    let res = tokio::task::spawn_blocking(move || {
        loca_client::engine::allow_windows_lan_firewall(port)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    state.engine.log("INFO", res.clone());
    Ok(res)
}

#[tauri::command]
fn get_update_status(state: State<'_, AppState>) -> UpdateStatusSnapshot {
    state.engine.update_status()
}

#[tauri::command]
async fn check_for_update(
    state: State<'_, AppState>,
    manual: Option<bool>,
) -> Result<UpdateStatusSnapshot, String> {
    Ok(state
        .engine
        .check_for_update(manual.unwrap_or(true))
        .await)
}

#[tauri::command]
fn dismiss_optional_update(state: State<'_, AppState>) -> UpdateStatusSnapshot {
    state.engine.dismiss_optional_update();
    state.engine.update_status()
}

#[tauri::command]
fn install_ready_update(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    state
        .engine
        .spawn_ready_update()
        .map_err(|e| e.to_string())?;
    trigger_instant_exit(&app, &state.engine, &state.exiting);
    Ok(())
}

#[tauri::command]
fn open_log_dir(state: State<'_, AppState>) -> Result<String, String> {
    let dir = state.engine.log_dir();
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(dir.to_string_lossy().to_string())
}

#[tauri::command]
async fn export_diagnostic_bundle(state: State<'_, AppState>) -> Result<String, String> {
    let path = state
        .engine
        .export_diagnostic_bundle()
        .await
        .map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().to_string())
}

/// Instant (<50 ms) non-blocking exit from system tray or updater:
/// 1. Immediately stops telemetry loop & removes tray icon (zero visual lag);
/// 2. Restores native Win32 system proxy (<0.3 ms) and signals all workers without blocking UI thread;
/// 3. Exits Tauri cleanly with a 1.2s hard safety exit in case WebView2 stalls during teardown.
fn trigger_instant_exit(
    app: &tauri::AppHandle,
    engine: &Arc<LocaClientEngine>,
    exiting: &Arc<AtomicBool>,
) {
    if exiting.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
    let _ = app.remove_tray_by_id("main-tray");
    engine.fast_shutdown_sync();
    app.exit(0);
    // Safety net: if Windows WebView2 teardown lingers in background, terminate cleanly after 1.2s
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1200));
        std::process::exit(0);
    });
}

fn routing_label(preset: RoutingPreset) -> &'static str {
    match preset {
        RoutingPreset::BypassCn => "绕过大陆",
        RoutingPreset::Global => "全局代理",
        RoutingPreset::TikTokOnly => "仅 TikTok",
        RoutingPreset::Direct => "全部直连",
    }
}

/// Resolve `%APPDATA%\CathaysiaLink\config.json` and automatically migrate legacy
/// `%APPDATA%\LocaProxy\config.json` on first launch so existing teams lose ZERO subscriptions!
fn resolve_config_path() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        let new_dir = PathBuf::from(&appdata).join("CathaysiaLink");
        let new_cfg = new_dir.join("config.json");
        let old_cfg = PathBuf::from(&appdata).join("LocaProxy").join("config.json");
        if !new_cfg.exists() && old_cfg.exists() {
            let _ = std::fs::create_dir_all(&new_dir);
            let _ = std::fs::copy(&old_cfg, &new_cfg);
        }
        new_cfg
    } else if let Ok(home) = std::env::var("HOME") {
        let new_dir = PathBuf::from(&home).join(".config").join("cathaysialink");
        let new_cfg = new_dir.join("config.json");
        let old_cfg = PathBuf::from(&home)
            .join(".config")
            .join("locaproxy")
            .join("config.json");
        if !new_cfg.exists() && old_cfg.exists() {
            let _ = std::fs::create_dir_all(&new_dir);
            let _ = std::fs::copy(&old_cfg, &new_cfg);
        }
        new_cfg
    } else {
        PathBuf::from("cathaysialink-config.json")
    }
}

fn show_or_toggle_main_window(app: &tauri::AppHandle, force_show: bool) {
    if let Some(w) = app.get_webview_window("main") {
        let visible = w.is_visible().unwrap_or(false);
        let minimized = w.is_minimized().unwrap_or(false);
        if !force_show && visible && !minimized {
            let _ = w.hide();
        } else {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }
}

pub fn run() {
    let config_path = resolve_config_path();
    let log_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("logs"))
        .unwrap_or_else(|| PathBuf::from("logs"));
    let _ = loca_proto::logging::init_logging(
        &log_dir,
        "cathaysialink",
        "loca_client=info,loca_transport=info,loca_proto=info,cyl_ui=info",
    );

    let app_version = env!("CARGO_PKG_VERSION").to_string();
    let engine = Arc::new(LocaClientEngine::load_or_create_with_version(
        config_path,
        app_version,
    ));
    let exiting = Arc::new(AtomicBool::new(false));
    let engine_for_exit = engine.clone();
    let exiting_for_exit = exiting.clone();
    let engine_for_setup = engine.clone();
    let exiting_for_setup = exiting.clone();
    let engine_for_win = engine.clone();

    let app = tauri::Builder::default()
        .manage(AppState {
            engine,
            exiting: exiting.clone(),
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard,
            get_settings,
            save_settings,
            start_proxy,
            stop_proxy,
            import_uri,
            import_smart,
            refresh_subscriptions,
            delete_subscription,
            delete_legacy_node,
            save_multi_port_bindings,
            toggle_multi_port,
            upsert_node,
            delete_node,
            export_uri,
            probe_node,
            set_engine_mode,
            set_routing_preset,
            toggle_system_proxy,
            test_route,
            hide_to_tray,
            apply_preset,
            allow_lan_firewall,
            get_update_status,
            check_for_update,
            dismiss_optional_update,
            install_ready_update,
            open_log_dir,
            export_diagnostic_bundle,
        ])
        .on_window_event(move |window, event| match event {
            // V2rayN-style Close-to-Tray: clicking window X hides to system tray without stopping proxy!
            WindowEvent::CloseRequested { api, .. } => {
                if engine_for_win.settings().close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                    engine_for_win.log(
                        "INFO",
                        "主窗口已隐藏到系统托盘（CathaysiaLink 代理与采集仍在后台运行）",
                    );
                }
            }
            // V2rayN-style Minimize-to-Tray: clicking minimize (_) hides directly into system tray!
            WindowEvent::Resized(_) => {
                if engine_for_win.settings().minimize_to_tray
                    && window.is_minimized().unwrap_or(false)
                {
                    let _ = window.hide();
                }
            }
            _ => {}
        })
        .setup(move |app| {
            // Rich V2rayN-style Windows System Tray menu
            let show_i = MenuItem::with_id(app, "show", "显示 / 隐藏 CathaysiaLink", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;

            let sys_on = MenuItem::with_id(app, "sys_proxy_on", "自动配置系统代理 (启用)", true, None::<&str>)?;
            let sys_off = MenuItem::with_id(app, "sys_proxy_off", "清除系统代理 (关闭)", true, None::<&str>)?;
            let sys_submenu = Submenu::with_items(app, "系统代理", true, &[&sys_on, &sys_off])?;

            let rt_bypass = MenuItem::with_id(app, "route_bypass_cn", "绕过大陆 (推荐 · GeoIP+GeoSite)", true, None::<&str>)?;
            let rt_global = MenuItem::with_id(app, "route_global", "全局代理", true, None::<&str>)?;
            let rt_tiktok = MenuItem::with_id(app, "route_tiktok", "仅 TikTok / 自定义规则代理", true, None::<&str>)?;
            let rt_direct = MenuItem::with_id(app, "route_direct", "全部直连", true, None::<&str>)?;
            let route_submenu = Submenu::with_items(
                app,
                "自动分流模式",
                true,
                &[&rt_bypass, &rt_global, &rt_tiktok, &rt_direct],
            )?;

            let mode_tt = MenuItem::with_id(app, "mode_tiktok", "TikTok 采集与刷播优先", true, None::<&str>)?;
            let mode_auto = MenuItem::with_id(app, "mode_auto", "晚高峰均衡极速 (双引擎)", true, None::<&str>)?;
            let mode_tcp = MenuItem::with_id(app, "mode_tcp", "纯多路 TCP 隐匿 (抗 UDP QoS)", true, None::<&str>)?;
            let mode_udp = MenuItem::with_id(app, "mode_udp", "极致低延迟 TurboUDP", true, None::<&str>)?;
            let engine_submenu = Submenu::with_items(
                app,
                "传输引擎策略",
                true,
                &[&mode_tt, &mode_auto, &mode_tcp, &mode_udp],
            )?;

            let sep2 = PredefinedMenuItem::separator(app)?;
            let start_i = MenuItem::with_id(app, "connect", "启动 / 重连当前线路", true, None::<&str>)?;
            let stop_i = MenuItem::with_id(app, "disconnect", "断开连接并还原系统代理", true, None::<&str>)?;
            let check_upd_i = MenuItem::with_id(app, "check_update", "检查新版本更新", true, None::<&str>)?;
            let sep3 = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "完全退出 CathaysiaLink", true, None::<&str>)?;

            let menu = Menu::with_items(
                app,
                &[
                    &show_i,
                    &sep1,
                    &sys_submenu,
                    &route_submenu,
                    &engine_submenu,
                    &sep2,
                    &start_i,
                    &stop_i,
                    &check_upd_i,
                    &sep3,
                    &quit_i,
                ],
            )?;

            let eng_tray = engine_for_setup.clone();
            let exit_tray = exiting_for_setup.clone();
            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("CathaysiaLink (CYL) · 待机")
                .on_menu_event(move |app, event| {
                    let eng = eng_tray.clone();
                    match event.id.as_ref() {
                        "show" => show_or_toggle_main_window(app, false),
                        "sys_proxy_on" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.toggle_system_proxy(true).await;
                            });
                        }
                        "sys_proxy_off" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.toggle_system_proxy(false).await;
                            });
                        }
                        "route_bypass_cn" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.set_routing_preset(RoutingPreset::BypassCn).await;
                            });
                        }
                        "route_global" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.set_routing_preset(RoutingPreset::Global).await;
                            });
                        }
                        "route_tiktok" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.set_routing_preset(RoutingPreset::TikTokOnly).await;
                            });
                        }
                        "route_direct" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.set_routing_preset(RoutingPreset::Direct).await;
                            });
                        }
                        "mode_tiktok" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.switch_engine_mode(EngineMode::TikTokLivePriority).await;
                            });
                        }
                        "mode_auto" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.switch_engine_mode(EngineMode::AutoAdaptive).await;
                            });
                        }
                        "mode_tcp" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.switch_engine_mode(EngineMode::MultiTcpStealth).await;
                            });
                        }
                        "mode_udp" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.switch_engine_mode(EngineMode::UdpTurbo).await;
                            });
                        }
                        "connect" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.start(None).await;
                            });
                        }
                        "disconnect" => {
                            tauri::async_runtime::spawn(async move {
                                eng.stop().await;
                            });
                        }
                        "check_update" => {
                            show_or_toggle_main_window(app, true);
                            tauri::async_runtime::spawn(async move {
                                let _ = eng.check_for_update(true).await;
                            });
                        }
                        "quit" => {
                            // Instant (<50 ms) non-blocking exit directly on tray click!
                            trigger_instant_exit(app, &eng, &exit_tray);
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        show_or_toggle_main_window(tray.app_handle(), false);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app);

            // Live 800ms telemetry stream (immediately halts on exit, skips IPC when hidden in tray!)
            let handle = app.handle().clone();
            let eng_stream = engine_for_setup.clone();
            let exit_stream = exiting_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(800));
                let mut last_tip = String::new();
                let mut surfaced_forced_ver: Option<String> = None;
                let mut counter: u64 = 0;
                loop {
                    tick.tick().await;
                    if exit_stream.load(Ordering::Relaxed) {
                        break;
                    }
                    counter = counter.wrapping_add(1);
                    let win_visible = handle
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    // While hidden in tray, only refresh tooltip every ~2.4s (zero wasted WebView IPC!)
                    if !win_visible && counter % 3 != 0 {
                        continue;
                    }
                    let snap = eng_stream.snapshot().await;
                    if exit_stream.load(Ordering::Relaxed) {
                        break;
                    }
                    // If a Forced Update just finished downloading in the background while hidden
                    // in tray, surface the main window immediately so user sees the update dialog!
                    if snap.update_status.phase == loca_client::UpdatePhase::ReadyToInstall
                        && snap.update_status.force_update
                    {
                        let ver = snap.update_status.latest_version.clone();
                        if ver != surfaced_forced_ver {
                            surfaced_forced_ver = ver;
                            show_or_toggle_main_window(&handle, true);
                            let _ = handle.emit("telemetry-tick", &snap);
                        }
                    }
                    let upd_suffix = if snap.update_status.phase == loca_client::UpdatePhase::ReadyToInstall {
                        format!(
                            " · 新版 v{} 待安装",
                            snap.update_status.latest_version.as_deref().unwrap_or("")
                        )
                    } else {
                        String::new()
                    };
                    let tip = if snap.running {
                        let rx_mbps = snap
                            .telemetry
                            .as_ref()
                            .map(|t| (t.rx_bps as f64 * 8.0) / 1_000_000.0)
                            .unwrap_or(0.0);
                        format!(
                            "CathaysiaLink · 已连接 [{}] · {} · ↓ {:.1} Mbps{}",
                            snap.active_node_name.as_deref().unwrap_or("CYL"),
                            routing_label(snap.routing_preset),
                            rx_mbps,
                            upd_suffix
                        )
                    } else {
                        format!(
                            "CathaysiaLink · 待机 · {}{}",
                            routing_label(snap.routing_preset),
                            upd_suffix
                        )
                    };
                    if tip != last_tip {
                        if let Some(tray) = handle.tray_by_id("main-tray") {
                            let _ = tray.set_tooltip(Some(&tip));
                        }
                        last_tip = tip;
                    }
                    if win_visible {
                        let _ = handle.emit("telemetry-tick", &snap);
                    }
                }
            });

            // Start localhost read-only diagnostic API (and optional CYL_LAB_CONTROL=1 on loopback)
            let eng_dbg = engine_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let bind_str = std::env::var("CYL_DEBUG_LISTEN")
                    .unwrap_or_else(|_| "127.0.0.1:19090".into());
                let bind_addr: std::net::SocketAddr = bind_str
                    .parse()
                    .unwrap_or_else(|_| "127.0.0.1:19090".parse().unwrap());
                let allow_lab = std::env::var("CYL_LAB_CONTROL").as_deref() == Ok("1")
                    && bind_addr.ip().is_loopback();
                let _ = loca_client::start_client_debug_server(eng_dbg, bind_addr, allow_lab);
            });

            // Optional hands-free auto-connect for automated test lab restarts
            if std::env::var("CYL_AUTO_CONNECT").as_deref() == Ok("1") {
                let eng_ac = engine_for_setup.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let _ = eng_ac.start(None).await;
                });
            }

            // Background update watcher: best-effort silent check at startup (+ every 2h while running)
            let eng_upd = engine_for_setup.clone();
            let exit_upd = exiting_for_setup.clone();
            let handle_upd = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                loop {
                    if exit_upd.load(Ordering::Relaxed) {
                        break;
                    }
                    let snap = eng_upd.check_for_update(false).await;
                    // If a Forced Update finished downloading while hidden in tray, surface main window!
                    if snap.phase == loca_client::UpdatePhase::ReadyToInstall && snap.force_update {
                        show_or_toggle_main_window(&handle_upd, true);
                    }
                    for _ in 0..360 {
                        if exit_upd.load(Ordering::Relaxed) {
                            return;
                        }
                        tokio::time::sleep(Duration::from_secs(20)).await;
                    }
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building CathaysiaLink Tauri application");

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            // Non-blocking <1 ms fallback only if exit wasn't already cleaned up via tray/updater!
            // NEVER calls `block_on` or spawns `reg.exe` on the Win32 UI thread!
            if !exiting_for_exit.swap(true, Ordering::SeqCst) {
                engine_for_exit.fast_shutdown_sync();
            }
        }
    });
}
