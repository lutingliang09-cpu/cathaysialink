use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, State, WindowEvent};

use loca_client::{
    AppSettings, DashboardSnapshot, LocaClientEngine, MultiPortBinding, ProbeResult,
    RouteTestResult, RoutingPreset, SmartImportResult, TeamSubscription,
};
use loca_proto::{EngineMode, NodeConfig};

struct AppState {
    engine: Arc<LocaClientEngine>,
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

fn routing_label(preset: RoutingPreset) -> &'static str {
    match preset {
        RoutingPreset::BypassCn => "绕过大陆",
        RoutingPreset::Global => "全局代理",
        RoutingPreset::TikTokOnly => "仅 TikTok",
        RoutingPreset::Direct => "全部直连",
    }
}

fn resolve_config_path() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("LocaProxy").join("config.json")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".config")
            .join("locaproxy")
            .join("config.json")
    } else {
        PathBuf::from("locaproxy-config.json")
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "loca_client=info,loca_transport=info,loca_proto=info".into()),
        )
        .init();

    let engine = Arc::new(LocaClientEngine::load_or_create(resolve_config_path()));
    let engine_for_exit = engine.clone();
    let engine_for_setup = engine.clone();
    let engine_for_win = engine.clone();

    let app = tauri::Builder::default()
        .manage(AppState { engine })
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
        ])
        .on_window_event(move |window, event| match event {
            // V2rayN-style Close-to-Tray: clicking window X hides to system tray without stopping proxy!
            WindowEvent::CloseRequested { api, .. } => {
                if engine_for_win.settings().close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                    engine_for_win.log("INFO", "主窗口已隐藏到系统托盘（代理与采集仍在后台持续运行）");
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
            let show_i = MenuItem::with_id(app, "show", "显示 / 隐藏 LocaProxy 窗口", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;

            // Submenu 1: System Proxy (exact V2rayN workflow)
            let sys_on = MenuItem::with_id(app, "sys_proxy_on", "自动配置系统代理 (启用)", true, None::<&str>)?;
            let sys_off = MenuItem::with_id(app, "sys_proxy_off", "清除系统代理 (关闭)", true, None::<&str>)?;
            let sys_submenu = Submenu::with_items(app, "系统代理", true, &[&sys_on, &sys_off])?;

            // Submenu 2: Routing Mode (exact V2rayN workflow: 绕过大陆 / 全局 / 仅TikTok / 直连)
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

            // Submenu 3: Dual-Engine Transport Presets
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
            let start_i = MenuItem::with_id(app, "connect", "启动 / 重连当前节点", true, None::<&str>)?;
            let stop_i = MenuItem::with_id(app, "disconnect", "断开连接并还原系统代理", true, None::<&str>)?;
            let sep3 = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "完全退出 LocaProxy", true, None::<&str>)?;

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
                    &sep3,
                    &quit_i,
                ],
            )?;

            let eng_tray = engine_for_setup.clone();
            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("LocaProxy — LocaProto v1 (待机)")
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
                        "quit" => {
                            let app_h = app.clone();
                            tauri::async_runtime::spawn(async move {
                                eng.stop().await;
                                app_h.exit(0);
                            });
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

            // Live 800ms telemetry stream to React cockpit + live Tray tooltip refresh
            let handle = app.handle().clone();
            let eng_stream = engine_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(800));
                loop {
                    tick.tick().await;
                    let snap = eng_stream.snapshot().await;
                    if let Some(tray) = handle.tray_by_id("main-tray") {
                        let tip = if snap.running {
                            let rx_mbps = snap
                                .telemetry
                                .as_ref()
                                .map(|t| (t.rx_bps as f64 * 8.0) / 1_000_000.0)
                                .unwrap_or(0.0);
                            format!(
                                "LocaProxy · 已连接 [{}] · 分流: {} · ↓ {:.1} Mbps",
                                snap.active_node_name.as_deref().unwrap_or("VPS"),
                                routing_label(snap.routing_preset),
                                rx_mbps
                            )
                        } else {
                            format!(
                                "LocaProxy · 待机 · 分流: {}",
                                routing_label(snap.routing_preset)
                            )
                        };
                        let _ = tray.set_tooltip(Some(&tip));
                    }
                    let _ = handle.emit("telemetry-tick", &snap);
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building LocaProxy Tauri application");

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            let _ = loca_client::engine::set_windows_system_proxy(false, 0);
            let eng = engine_for_exit.clone();
            let _ = tauri::async_runtime::block_on(async move {
                eng.stop_all_multi_ports().await;
                eng.stop().await;
            });
        }
    });
}
