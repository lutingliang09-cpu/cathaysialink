import React, { useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ClipboardPaste,
  Copy,
  Download,
  FileDown,
  FolderOpen,
  Globe,
  Home,
  Minimize2,
  Moon,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  Route,
  Search,
  Server,
  Settings,
  Shield,
  Sun,
  Terminal,
  Trash2,
  Wifi,
  Zap,
} from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { QrModal } from "./components/QrModal";
import { NodeModal } from "./components/NodeModal";
import { ForcedUpdateModal } from "./components/UpdateModal";
import type {
  AppSettings,
  DashboardSnapshot,
  EngineMode,
  MultiPortBinding,
  NodeConfig,
  ProbeResult,
  RouteTestResult,
  RoutingPreset,
  SmartImportResult,
  UpdateStatusSnapshot,
} from "./types";

type TabId = "home" | "nodes" | "routing" | "settings";

const isTauri = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

function formatRate(bps: number): string {
  const mbps = (bps * 8) / 1_000_000;
  if (mbps >= 1) return `${mbps.toFixed(2)} Mbps`;
  const kbps = (bps * 8) / 1000;
  return `${kbps.toFixed(0)} Kbps`;
}

function formatBytes(b: number): string {
  if (b >= 1024 * 1024 * 1024) return `${(b / 1024 ** 3).toFixed(2)} GB`;
  if (b >= 1024 * 1024) return `${(b / 1024 ** 2).toFixed(1)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export const App: React.FC = () => {
  const [tab, setTab] = useState<TabId>("home");
  const [dash, setDash] = useState<DashboardSnapshot | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [showQr, setShowQr] = useState(false);
  const [editingNode, setEditingNode] = useState<NodeConfig | null | undefined>(undefined);
  const [uriInput, setUriInput] = useState("");
  const [probes, setProbes] = useState<Record<string, ProbeResult>>({});
  const [probingId, setProbingId] = useState<string | null>(null);
  const [busyPower, setBusyPower] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Routing form & rule tester
  const [proxyDomainsText, setProxyDomainsText] = useState("");
  const [directDomainsText, setDirectDomainsText] = useState("");
  const [routeTestInput, setRouteTestInput] = useState("www.baidu.com");
  const [routeTestRes, setRouteTestRes] = useState<RouteTestResult | null>(null);
  const [syncingSubs, setSyncingSubs] = useState(false);

  // Secondary collapsible panels
  const [showMultiPort, setShowMultiPort] = useState(false);
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [newMpTarget, setNewMpTarget] = useState("");
  const [newMpPort, setNewMpPort] = useState(20001);
  const [newMpLan, setNewMpLan] = useState(false);

  // Updater state
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3000);
  };

  const refreshAll = async () => {
    if (!isTauri()) return;
    try {
      const [d, s] = await Promise.all([
        invoke<DashboardSnapshot>("get_dashboard"),
        invoke<AppSettings>("get_settings"),
      ]);
      setDash(d);
      setSettings(s);
      setProxyDomainsText(s.routing.custom_proxy_domains.join("\n"));
      setDirectDomainsText(s.routing.custom_direct_domains.join("\n"));
    } catch (e) {
      notify(`读取状态失败: ${String(e)}`);
    }
  };

  useEffect(() => {
    refreshAll();
    if (!isTauri()) return;
    let unlisten: (() => void) | undefined;
    listen<DashboardSnapshot>("telemetry-tick", (ev) => {
      setDash(ev.payload);
    }).then((u) => {
      unlisten = u;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", settings?.theme ?? "dark");
  }, [settings?.theme]);

  const activeNode = useMemo(() => {
    if (!settings) return null;
    return settings.nodes.find((n) => n.id === settings.active_node_id) ?? settings.nodes[0] ?? null;
  }, [settings]);

  const activeSub = useMemo(() => {
    if (!settings) return null;
    return settings.subscriptions?.find((s) => s.id === settings.active_node_id) ?? null;
  }, [settings]);

  const activeLegacy = useMemo(() => {
    if (!settings) return null;
    return settings.legacy_nodes?.find((l) => l.id === settings.active_node_id) ?? null;
  }, [settings]);

  const activeTargetId = activeSub?.id ?? activeNode?.id ?? activeLegacy?.id ?? null;
  const activeTargetTitle = activeSub
    ? `${activeSub.flag} ${activeSub.name}`
    : activeNode
      ? activeNode.name
      : activeLegacy
        ? `${activeLegacy.name} (${activeLegacy.protocol.toUpperCase()})`
        : "未选择节点";

  const totalNodesCount =
    (settings?.subscriptions?.length ?? 0) +
    (settings?.nodes?.length ?? 0) +
    (settings?.legacy_nodes?.length ?? 0);

  const updateSettings = async (patch: Partial<AppSettings>, silent = false) => {
    if (!settings) return;
    const next: AppSettings = { ...settings, ...patch };
    setSettings(next);
    if (!isTauri()) return;
    try {
      await invoke("save_settings", { settings: next });
      if (!silent) notify("已保存");
    } catch (e) {
      notify(`保存失败: ${String(e)}`);
    }
  };

  const togglePower = async () => {
    if (!isTauri()) return;
    setBusyPower(true);
    try {
      if (dash?.running) {
        const snap = await invoke<DashboardSnapshot>("stop_proxy");
        setDash(snap);
        notify("已断开连接");
      } else {
        const snap = await invoke<DashboardSnapshot>("start_proxy", {
          nodeId: activeTargetId,
        });
        setDash(snap);
        notify(`已连接: ${snap.active_node_name ?? ""}`);
      }
    } catch (e) {
      notify(`操作失败: ${String(e)}`);
    } finally {
      setBusyPower(false);
    }
  };

  const handleImportUri = async (raw?: string) => {
    const text = (raw ?? uriInput).trim();
    if (!text) return;
    try {
      const res = await invoke<SmartImportResult>("import_smart", { input: text });
      setUriInput("");
      await refreshAll();
      notify(`已导入: ${res.name}`);
    } catch (e) {
      notify(`导入失败: ${String(e)}`);
    }
  };

  const handleRefreshSubs = async () => {
    if (!isTauri()) return;
    setSyncingSubs(true);
    try {
      await invoke("refresh_subscriptions");
      await refreshAll();
      notify("订阅已更新");
    } catch (e) {
      notify(`同步失败: ${String(e)}`);
    } finally {
      setSyncingSubs(false);
    }
  };

  const handleAddMultiPort = async () => {
    if (!settings || !isTauri()) return;
    const allTargets = [
      ...(settings.subscriptions ?? []).map((s) => ({ id: s.id, label: s.name, flag: s.flag })),
      ...(settings.nodes ?? []).map((n) => ({ id: n.id, label: n.name, flag: "" })),
    ];
    const picked = allTargets.find((t) => t.id === newMpTarget) ?? allTargets[0];
    if (!picked) {
      notify("请先添加至少一个节点或订阅");
      return;
    }
    const existing = settings.multi_port_bindings ?? [];
    if (existing.some((b) => b.local_port === newMpPort)) {
      notify(`端口 :${newMpPort} 已被占用`);
      return;
    }
    const binding: MultiPortBinding = {
      id: `mp_${Date.now()}`,
      target_id: picked.id,
      label: picked.label,
      flag: picked.flag,
      local_port: newMpPort,
      lan_share: newMpLan,
      enabled: true,
    };
    const next = [...existing, binding];
    await invoke("save_multi_port_bindings", { bindings: next });
    setNewMpPort(newMpPort + 1);
    await refreshAll();
    notify(`已添加端口 :${binding.local_port}`);
  };

  const handleToggleMultiPort = async (id: string, start: boolean) => {
    if (!isTauri()) return;
    try {
      const snap = await invoke<DashboardSnapshot>("toggle_multi_port", { id, start });
      setDash(snap);
      notify(start ? "独立端口已启动" : "独立端口已停止");
    } catch (e) {
      notify(`操作失败: ${String(e)}`);
    }
  };

  const handleDeleteMultiPort = async (id: string) => {
    if (!settings || !isTauri()) return;
    await invoke("toggle_multi_port", { id, start: false }).catch(() => {});
    const next = (settings.multi_port_bindings ?? []).filter((b) => b.id !== id);
    await invoke("save_multi_port_bindings", { bindings: next });
    await refreshAll();
    notify("已移除端口映射");
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const t = text.trim();
      if (
        !t.startsWith("http://") &&
        !t.startsWith("https://") &&
        !t.startsWith("cyl://") &&
        !t.startsWith("loca://") &&
        !t.startsWith("vless://") &&
        !t.startsWith("hysteria2://") &&
        !t.startsWith("hy2://")
      ) {
        notify("剪贴板中未检测到有效订阅或节点链接");
        return;
      }
      await handleImportUri(t);
    } catch {
      notify("无法读取剪贴板，请手动粘贴");
    }
  };

  const handleProbe = async (nodeId: string) => {
    if (!isTauri()) return;
    setProbingId(nodeId);
    try {
      const res = await invoke<ProbeResult>("probe_node", { nodeId });
      setProbes((p) => ({ ...p, [nodeId]: res }));
      notify(
        res.ok
          ? `TCP ${res.tcp_rtt_ms ?? "-"}ms · UDP ${res.udp_rtt_ms ?? "-"}ms${res.exit_ip ? ` · ${res.exit_ip}` : ""}`
          : `连接测试失败: ${res.error ?? "超时"}`
      );
    } catch (e) {
      notify(`测试异常: ${String(e)}`);
    } finally {
      setProbingId(null);
    }
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      notify(`已复制 ${label}`);
    } catch {
      notify("复制失败");
    }
  };

  const applyEngineMode = async (mode: EngineMode, label: string) => {
    await updateSettings({ engine_mode: mode }, true);
    if (isTauri()) {
      await invoke("set_engine_mode", { mode });
    }
    notify(`传输模式: ${label}`);
  };

  const applyRoutingPreset = async (preset: RoutingPreset, label: string) => {
    if (settings) {
      setSettings({ ...settings, routing: { ...settings.routing, preset } });
    }
    if (isTauri()) {
      await invoke("set_routing_preset", { preset });
    }
    notify(`分流模式: ${label}`);
  };

  const runRouteTest = async (customInput?: string) => {
    const q = (customInput ?? routeTestInput).trim();
    if (!q || !isTauri()) return;
    if (customInput !== undefined) setRouteTestInput(customInput);
    try {
      const res = await invoke<RouteTestResult>("test_route", { input: q });
      setRouteTestRes(res);
    } catch (e) {
      notify(`测试失败: ${String(e)}`);
    }
  };

  const handleCheckUpdate = async () => {
    if (!isTauri() || checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const st = await invoke<UpdateStatusSnapshot>("check_for_update", { manual: true });
      await refreshAll();
      if (st.phase === "ready_to_install") {
        notify(`新版本 v${st.latest_version} 已下载完成，可点击安装`);
      } else if (st.phase === "up_to_date") {
        notify(`当前已是最新版本 v${st.current_version}`);
      } else if (st.phase === "error") {
        notify(st.error ?? "检查更新失败");
      }
    } catch (e) {
      notify(`检查更新失败: ${String(e)}`);
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleInstallReadyUpdate = async () => {
    if (!isTauri() || installingUpdate) return;
    setInstallingUpdate(true);
    try {
      await invoke("install_ready_update");
    } catch (e) {
      setInstallingUpdate(false);
      notify(`启动安装失败: ${String(e)}`);
    }
  };

  const handleDismissOptionalUpdate = async () => {
    if (!isTauri()) return;
    await invoke("dismiss_optional_update");
    await refreshAll();
  };

  const tele = dash?.telemetry;
  const upd = dash?.update_status;
  const showOptionalBanner =
    upd?.phase === "ready_to_install" &&
    !upd.force_update &&
    upd.dismissed_version !== upd.latest_version;
  const showForcedModal = upd?.phase === "ready_to_install" && upd.force_update;
  const displayRttMs = tele ? (tele.p0_latency_ms > 0 ? tele.p0_latency_ms : tele.avg_rtt_ms) : 0;

  return (
    <div className="app-shell">
      {/* Left Navigation Rail (4 lightweight tabs) */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-badge">
            <Zap size={16} strokeWidth={2.4} />
          </div>
          <div>
            <div className="brand-title">CathaysiaLink</div>
            <div className="brand-sub mono">v{upd?.current_version ?? "2.2.10"}</div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-item ${tab === "home" ? "active" : ""}`}
            onClick={() => setTab("home")}
          >
            <Home size={16} /> 首页
          </button>
          <button
            className={`nav-item ${tab === "nodes" ? "active" : ""}`}
            onClick={() => setTab("nodes")}
          >
            <Server size={16} /> 节点
            <span className="badge mono" style={{ marginLeft: "auto", padding: "1px 7px" }}>
              {totalNodesCount}
            </span>
          </button>
          <button
            className={`nav-item ${tab === "routing" ? "active" : ""}`}
            onClick={() => setTab("routing")}
          >
            <Route size={16} /> 分流
          </button>
          <button
            className={`nav-item ${tab === "settings" ? "active" : ""}`}
            onClick={() => setTab("settings")}
          >
            <Settings size={16} /> 设置
            {upd?.phase === "ready_to_install" && (
              <span className="dot online" style={{ marginLeft: "auto" }} />
            )}
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="status-pill">
            <span className={`dot ${dash?.running ? "online" : ""}`} />
            <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              <div style={{ fontWeight: 600 }}>{dash?.running ? "已连接" : "未连接"}</div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                :{dash?.local_port ?? settings?.local_port ?? 10808}
                {dash?.running ? ` · ${formatUptime(dash.uptime_secs)}` : ""}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: 6 }}>
            <button
              className="btn"
              style={{ flex: 1, padding: "6px 8px", fontSize: 12 }}
              title="隐藏到系统托盘"
              onClick={() => isTauri() && void invoke("hide_to_tray")}
            >
              <Minimize2 size={13} /> 托盘
            </button>
            <button
              className="btn"
              style={{ flex: 1, padding: "6px 8px", fontSize: 12 }}
              onClick={() =>
                updateSettings(
                  { theme: settings?.theme === "light" ? "dark" : "light" },
                  true
                )
              }
            >
              {settings?.theme === "light" ? <Moon size={13} /> : <Sun size={13} />}
              {settings?.theme === "light" ? "深色" : "浅色"}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="main-content">
        {showOptionalBanner && upd && (
          <div
            className="card"
            style={{
              borderColor: "rgba(16, 185, 129, 0.42)",
              background: "var(--accent-soft)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              padding: "10px 14px",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <Download size={15} color="var(--accent)" />
              <span>
                新版本 <b className="mono">v{upd.latest_version}</b> 已准备就绪
              </span>
            </div>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn" style={{ padding: "5px 10px" }} onClick={handleDismissOptionalUpdate}>
                稍后
              </button>
              <button
                className="btn btn-primary"
                style={{ padding: "5px 12px" }}
                disabled={installingUpdate}
                onClick={() => void handleInstallReadyUpdate()}
              >
                {installingUpdate ? "安装中" : "立即更新"}
              </button>
            </div>
          </div>
        )}

        {/* PAGE 1: HOME (Minimalist: Power + Rate + Latency + Routing + Local Toggles) */}
        {tab === "home" && (
          <>
            {dash?.reject_reason && (
              <div
                className="card"
                style={{
                  borderColor: "rgba(239,68,68,0.5)",
                  background: "rgba(239,68,68,0.1)",
                  color: "#fca5a5",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "10px 14px",
                }}
              >
                <span>连接被拒绝：{dash.reject_reason}</span>
                <button className="btn" style={{ padding: "5px 10px" }} onClick={handleRefreshSubs}>
                  刷新订阅
                </button>
              </div>
            )}

            {/* Primary Connect Card */}
            <div className="card hero-card">
              <div className="hero-left">
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 18, fontWeight: 700 }}>{activeTargetTitle}</span>
                  {dash?.running && (
                    <span className={`badge ${dash.failover_to_sidecar ? "amber" : "emerald"}`}>
                      {dash.active_protocol_label}
                    </span>
                  )}
                </div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  {activeSub ? (
                    <>
                      {activeSub.outbound_mode}
                      {" · "}
                      {activeSub.remaining_days !== null
                        ? activeSub.remaining_days >= 0
                          ? `剩余 ${activeSub.remaining_days} 天`
                          : "已过期"
                        : "长期有效"}
                      {" · 已用 "}
                      {formatBytes(activeSub.used_up_bytes + activeSub.used_down_bytes)}
                      {activeSub.quota_bytes > 0 ? ` / ${formatBytes(activeSub.quota_bytes)}` : ""}
                    </>
                  ) : activeNode ? (
                    <>
                      {activeNode.server_host}:{activeNode.tcp_port}
                      {activeNode.camouflage.type === "own_cert"
                        ? ` · TLS (${activeNode.camouflage.domain})`
                        : " · 伪装模式"}
                    </>
                  ) : activeLegacy ? (
                    <>
                      {activeLegacy.protocol.toUpperCase()} · {activeLegacy.server_display}
                    </>
                  ) : (
                    <span>请先在「节点」页导入订阅或添加节点</span>
                  )}
                </div>
              </div>

              <button
                className={`btn btn-power ${dash?.running ? "btn-danger" : "btn-primary"}`}
                disabled={busyPower || (!dash?.running && !activeTargetId)}
                onClick={togglePower}
              >
                <Power size={16} />
                {busyPower ? "处理中" : dash?.running ? "断开" : "连接"}
              </button>
            </div>

            {/* 3 Core Stats: Throughput, Latency, Status */}
            <div className="stats-row">
              <div className="metric-box">
                <span className="metric-label">实时速率</span>
                <span className="metric-value mono" style={{ color: "var(--accent)" }}>
                  ↓ {formatRate(tele?.rx_bps ?? 0)}
                </span>
                <span className="metric-sub mono">
                  ↑ {formatRate(tele?.tx_bps ?? 0)} · 累计 {formatBytes((tele?.rx_bytes_total ?? 0) + (tele?.tx_bytes_total ?? 0))}
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">网络延迟</span>
                <span className="metric-value mono" style={{ color: "var(--accent-cyan)" }}>
                  {dash?.running ? `${displayRttMs.toFixed(0)} ms` : "--"}
                </span>
                <span className="metric-sub mono">
                  {dash?.running
                    ? `抖动 ±${(tele?.jitter_ms ?? 0).toFixed(0)} ms · 丢包 ${(tele?.packet_loss_pct ?? 0).toFixed(1)}%`
                    : "连接后显示"}
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">连接状态</span>
                <span className="metric-value mono">
                  {dash?.running ? formatUptime(dash.uptime_secs) : "待机"}
                </span>
                <span className="metric-sub mono">
                  {dash?.running
                    ? `本地 :${dash.local_port} · 活跃连接 ${tele?.active_streams ?? 0}`
                    : `本地端口 :${settings?.local_port ?? 10808}`}
                </span>
              </div>
            </div>

            {/* Quick Routing Switcher */}
            <div className="card" style={{ padding: "12px 16px" }}>
              <div className="section-head" style={{ marginBottom: 10 }}>
                <span className="section-title" style={{ fontSize: 13 }}>
                  <Route size={14} color="var(--accent)" /> 分流模式
                </span>
                <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  直连 {dash?.direct_hits ?? 0} · 代理 {dash?.proxy_hits ?? 0}
                </span>
              </div>
              <div className="toggle-bar">
                {(
                  [
                    ["bypass_cn", "绕过大陆"],
                    ["global", "全局代理"],
                    ["tik_tok_only", "规则代理"],
                    ["direct", "全部直连"],
                  ] as [RoutingPreset, string][]
                ).map(([preset, label]) => {
                  const activePreset = dash?.routing_preset ?? settings?.routing.preset ?? "bypass_cn";
                  return (
                    <button
                      key={preset}
                      className={`toggle-chip ${activePreset === preset ? "on" : ""}`}
                      onClick={() => applyRoutingPreset(preset, label)}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Local Proxy & LAN Share Bar */}
            <div className="card" style={{ padding: "12px 16px" }}>
              <div className="toggle-bar">
                <button
                  className={`toggle-chip ${settings?.system_proxy ? "on" : ""}`}
                  onClick={async () => {
                    const next = !settings?.system_proxy;
                    if (settings) setSettings({ ...settings, system_proxy: next });
                    if (isTauri()) await invoke("toggle_system_proxy", { enable: next });
                    notify(next ? "系统代理已开启" : "系统代理已关闭");
                  }}
                >
                  <Globe size={14} /> 系统代理
                </button>
                <button
                  className={`toggle-chip ${settings?.tun_enabled ? "on" : ""}`}
                  onClick={() => updateSettings({ tun_enabled: !settings?.tun_enabled })}
                >
                  <Shield size={14} /> 虚拟网卡
                </button>
                <button
                  className={`toggle-chip ${settings?.lan_share ? "on" : ""}`}
                  onClick={() => updateSettings({ lan_share: !settings?.lan_share })}
                >
                  <Wifi size={14} /> 局域网共享
                  {settings?.lan_share && dash?.shadowrocket_lan.lan_ip
                    ? ` (${dash.shadowrocket_lan.lan_ip}:${settings.local_port})`
                    : ""}
                </button>
                <button
                  className="btn btn-cyan"
                  style={{ marginLeft: "auto" }}
                  onClick={() => setShowQr(true)}
                >
                  <QrCode size={14} /> 共享二维码
                  {(dash?.lan_devices.length ?? 0) > 0 && (
                    <span className="badge emerald mono" style={{ padding: "0 6px" }}>
                      {dash!.lan_devices.length}
                    </span>
                  )}
                </button>
              </div>
            </div>
          </>
        )}

        {/* PAGE 2: NODES (+ collapsible Multi-Port Inbound) */}
        {tab === "nodes" && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">节点管理</div>
                <div className="page-desc">管理订阅线路、自建节点与兼容节点</div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn" disabled={syncingSubs} onClick={handleRefreshSubs}>
                  <RefreshCw size={14} /> {syncingSubs ? "同步中" : "同步订阅"}
                </button>
                <button className="btn" onClick={handlePasteClipboard}>
                  <ClipboardPaste size={14} /> 剪贴板导入
                </button>
                <button className="btn btn-primary" onClick={() => setEditingNode(null)}>
                  <Plus size={14} /> 添加节点
                </button>
              </div>
            </div>

            <div className="card" style={{ display: "flex", gap: 8, padding: "12px 14px" }}>
              <input
                className="input mono"
                placeholder="粘贴订阅地址或 cyl:// / loca:// / vless:// / hysteria2:// 链接"
                value={uriInput}
                onChange={(e) => setUriInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleImportUri()}
              />
              <button className="btn btn-primary" style={{ whiteSpace: "nowrap" }} onClick={() => handleImportUri()}>
                导入
              </button>
            </div>

            {(settings?.subscriptions?.length ?? 0) > 0 && (
              <>
                <div style={{ fontWeight: 600, fontSize: 13, color: "var(--text-muted)" }}>订阅线路</div>
                <div className="nodes-grid">
                  {settings!.subscriptions.map((sub) => {
                    const selected = sub.id === activeTargetId;
                    const used = sub.used_up_bytes + sub.used_down_bytes;
                    const probe = probes[sub.id];
                    return (
                      <div key={sub.id} className={`node-card ${selected ? "selected" : ""}`}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <div style={{ fontWeight: 700, fontSize: 14.5 }}>
                            {sub.flag} {sub.name}
                          </div>
                          <span
                            className={`badge ${
                              sub.status === "active"
                                ? selected
                                  ? "emerald"
                                  : "cyan"
                                : "danger"
                            }`}
                          >
                            {sub.status === "active" ? (selected ? "当前" : "可用") : sub.status_message}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          {sub.outbound_mode} · {sub.masked_endpoint}
                          <br />
                          {sub.remaining_days !== null
                            ? sub.remaining_days >= 0
                              ? `剩余 ${sub.remaining_days} 天`
                              : "已过期"
                            : "长期有效"}
                          {" · 已用 "}
                          {formatBytes(used)}
                          {sub.quota_bytes > 0 ? ` / ${formatBytes(sub.quota_bytes)}` : ""}
                        </div>
                        {probe && (
                          <div className="hero-badges">
                            <span className={`badge ${probe.ok ? "emerald" : "danger"} mono`}>
                              TCP {probe.tcp_rtt_ms !== null ? `${probe.tcp_rtt_ms}ms` : "失败"}
                            </span>
                            <span className={`badge ${probe.udp_rtt_ms !== null ? "cyan" : "amber"} mono`}>
                              UDP {probe.udp_rtt_ms !== null ? `${probe.udp_rtt_ms}ms` : "受限"}
                            </span>
                            {probe.exit_ip && <span className="badge mono">{probe.exit_ip}</span>}
                          </div>
                        )}
                        <div style={{ display: "flex", gap: 6, marginTop: "auto", paddingTop: 2 }}>
                          <button
                            className={`btn ${selected ? "btn-primary" : ""}`}
                            style={{ flex: 1, padding: "6px 10px" }}
                            onClick={() => updateSettings({ active_node_id: sub.id })}
                          >
                            {selected ? "已选中" : "使用"}
                          </button>
                          <button
                            className="btn"
                            style={{ padding: "6px 10px" }}
                            disabled={probingId === sub.id}
                            onClick={() => handleProbe(sub.id)}
                          >
                            <RefreshCw size={13} /> 测速
                          </button>
                          <button
                            className="btn btn-danger"
                            style={{ padding: "6px 9px" }}
                            onClick={async () => {
                              await invoke("delete_subscription", { id: sub.id });
                              await refreshAll();
                              notify("已删除订阅");
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}

            {(settings?.nodes?.length ?? 0) > 0 && (
              <>
                <div style={{ fontWeight: 600, fontSize: 13, color: "var(--text-muted)" }}>自建节点</div>
                <div className="nodes-grid">
                  {settings!.nodes.map((node) => {
                    const selected = node.id === activeTargetId;
                    const probe = probes[node.id];
                    return (
                      <div key={node.id} className={`node-card ${selected ? "selected" : ""}`}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <div style={{ fontWeight: 700, fontSize: 14.5 }}>{node.name}</div>
                          <span className={`badge ${selected ? "emerald" : ""}`}>
                            {selected ? "当前" : node.region_tag ?? "CYL"}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          {node.server_host} · TCP:{node.tcp_port} / UDP:{node.udp_port}
                          <br />
                          {node.camouflage.type === "own_cert"
                            ? `TLS 证书 (${node.camouflage.domain})`
                            : `伪装 (${node.camouflage.decoy_host})`}
                          {node.tuning.udp_obfs !== false ? " · UDP 混淆" : ""}
                        </div>
                        {probe && (
                          <div className="hero-badges">
                            <span className={`badge ${probe.ok ? "emerald" : "danger"} mono`}>
                              TCP {probe.tcp_rtt_ms !== null ? `${probe.tcp_rtt_ms}ms` : "失败"}
                            </span>
                            <span className={`badge ${probe.udp_rtt_ms !== null ? "cyan" : "amber"} mono`}>
                              UDP {probe.udp_rtt_ms !== null ? `${probe.udp_rtt_ms}ms` : "受限"}
                            </span>
                            {probe.exit_ip && <span className="badge mono">{probe.exit_ip}</span>}
                          </div>
                        )}
                        <div style={{ display: "flex", gap: 6, marginTop: "auto", paddingTop: 2 }}>
                          <button
                            className={`btn ${selected ? "btn-primary" : ""}`}
                            style={{ flex: 1, padding: "6px 10px" }}
                            onClick={() => updateSettings({ active_node_id: node.id })}
                          >
                            {selected ? "已选中" : "使用"}
                          </button>
                          <button
                            className="btn"
                            style={{ padding: "6px 9px" }}
                            disabled={probingId === node.id}
                            onClick={() => handleProbe(node.id)}
                          >
                            <RefreshCw size={13} />
                          </button>
                          <button
                            className="btn"
                            style={{ padding: "6px 9px" }}
                            title="复制节点链接"
                            onClick={async () => {
                              const uri = await invoke<string>("export_uri", { nodeId: node.id });
                              await copyText(uri, "节点链接");
                            }}
                          >
                            <Copy size={13} />
                          </button>
                          <button
                            className="btn"
                            style={{ padding: "6px 9px" }}
                            onClick={() => setEditingNode(node)}
                          >
                            编辑
                          </button>
                          <button
                            className="btn btn-danger"
                            style={{ padding: "6px 9px" }}
                            onClick={async () => {
                              await invoke("delete_node", { nodeId: node.id });
                              await refreshAll();
                              notify("已删除节点");
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}

            {(settings?.legacy_nodes?.length ?? 0) > 0 && (
              <>
                <div style={{ fontWeight: 600, fontSize: 13, color: "var(--text-muted)" }}>
                  兼容节点（VLESS / Hysteria2）
                </div>
                <div className="nodes-grid">
                  {settings!.legacy_nodes.map((leg) => {
                    const selected = leg.id === activeTargetId;
                    return (
                      <div key={leg.id} className={`node-card ${selected ? "selected" : ""}`}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <div style={{ fontWeight: 700, fontSize: 14.5 }}>{leg.name}</div>
                          <span className="badge amber">{leg.protocol.toUpperCase()}</span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          {leg.server_display}
                        </div>
                        <div style={{ display: "flex", gap: 6, marginTop: "auto", paddingTop: 2 }}>
                          <button
                            className={`btn ${selected ? "btn-primary" : ""}`}
                            style={{ flex: 1, padding: "6px 10px" }}
                            onClick={() => updateSettings({ active_node_id: leg.id })}
                          >
                            {selected ? "已选中" : "使用"}
                          </button>
                          <button
                            className="btn btn-danger"
                            style={{ padding: "6px 9px" }}
                            onClick={async () => {
                              await invoke("delete_legacy_node", { id: leg.id });
                              await refreshAll();
                              notify("已删除节点");
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}

            {totalNodesCount === 0 && (
              <div className="card" style={{ textAlign: "center", padding: 32, color: "var(--text-muted)" }}>
                暂无节点，请在上方粘贴订阅链接或点击「添加节点」。
              </div>
            )}

            {/* Collapsible Multi-Port Inbound Section (moved out of top-level navigation) */}
            {settings && (
              <div className="card">
                <button
                  className="disclosure-head"
                  onClick={() => setShowMultiPort(!showMultiPort)}
                >
                  <span className="section-title" style={{ margin: 0 }}>
                    {showMultiPort ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                    多端口入站映射
                    <span className="badge mono">
                      {dash?.multi_ports?.filter((m) => m.running).length ?? 0} 运行中
                    </span>
                  </span>
                  <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    为不同节点绑定独立本地端口
                  </span>
                </button>

                {showMultiPort && (
                  <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 12 }}>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <select
                        className="select"
                        style={{ width: 210 }}
                        value={newMpTarget}
                        onChange={(e) => setNewMpTarget(e.target.value)}
                      >
                        <option value="">选择绑定节点...</option>
                        {(settings.subscriptions ?? []).map((s) => (
                          <option key={s.id} value={s.id}>
                            {s.flag} {s.name}
                          </option>
                        ))}
                        {(settings.nodes ?? []).map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name}
                          </option>
                        ))}
                      </select>
                      <input
                        className="input mono"
                        type="number"
                        style={{ width: 115 }}
                        value={newMpPort}
                        onChange={(e) => setNewMpPort(Number(e.target.value) || 20001)}
                        placeholder="本地端口"
                      />
                      <button
                        className={`toggle-chip ${newMpLan ? "on" : ""}`}
                        onClick={() => setNewMpLan(!newMpLan)}
                      >
                        <Wifi size={13} /> 局域网 {newMpLan ? "开" : "关"}
                      </button>
                      <button className="btn btn-primary" onClick={handleAddMultiPort}>
                        <Plus size={14} /> 添加映射
                      </button>
                    </div>

                    {(dash?.multi_ports?.length ?? 0) > 0 && (
                      <table className="data-table mono">
                        <thead>
                          <tr>
                            <th>节点</th>
                            <th>本地地址</th>
                            <th>速率</th>
                            <th>状态</th>
                            <th style={{ textAlign: "right" }}>操作</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(dash?.multi_ports ?? []).map((mp) => (
                            <tr key={mp.id}>
                              <td>{mp.flag} {mp.label}</td>
                              <td>127.0.0.1:{mp.local_port}</td>
                              <td>↓ {formatRate(mp.rx_bps)}</td>
                              <td>
                                <span className={`badge ${mp.running ? "emerald" : ""}`}>
                                  {mp.running ? "运行中" : "已停止"}
                                </span>
                              </td>
                              <td style={{ textAlign: "right" }}>
                                <div style={{ display: "inline-flex", gap: 6 }}>
                                  <button
                                    className={`btn ${mp.running ? "btn-danger" : "btn-primary"}`}
                                    style={{ padding: "4px 9px", fontSize: 12 }}
                                    onClick={() => handleToggleMultiPort(mp.id, !mp.running)}
                                  >
                                    {mp.running ? "停止" : "启动"}
                                  </button>
                                  <button
                                    className="btn"
                                    style={{ padding: "4px 8px" }}
                                    onClick={() => copyText(`socks5://127.0.0.1:${mp.local_port}`, "端口地址")}
                                  >
                                    <Copy size={12} />
                                  </button>
                                  <button
                                    className="btn btn-danger"
                                    style={{ padding: "4px 8px" }}
                                    onClick={() => handleDeleteMultiPort(mp.id)}
                                  >
                                    <Trash2 size={12} />
                                  </button>
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}
              </div>
            )}
          </>
        )}

        {/* PAGE 3: ROUTING */}
        {tab === "routing" && settings && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">分流规则</div>
                <div className="page-desc">代理域名由远端节点解析 DNS，修改即时生效</div>
              </div>
              <button
                className="btn btn-primary"
                onClick={() =>
                  updateSettings({
                    routing: {
                      ...settings.routing,
                      custom_proxy_domains: proxyDomainsText
                        .split(/\r?\n/)
                        .map((s) => s.trim())
                        .filter(Boolean),
                      custom_direct_domains: directDomainsText
                        .split(/\r?\n/)
                        .map((s) => s.trim())
                        .filter(Boolean),
                    },
                  })
                }
              >
                保存规则
              </button>
            </div>

            <div className="card">
              <div className="section-head">
                <div className="section-title">分流模式</div>
                <span className="badge mono">
                  大陆 GeoIP {dash?.cn_cidr_count ?? 7456} 段 · 直连 {dash?.direct_hits ?? 0} / 代理 {dash?.proxy_hits ?? 0}
                </span>
              </div>
              <div className="toggle-bar">
                {(
                  [
                    ["bypass_cn", "绕过大陆（国内直连，海外代理）"],
                    ["global", "全局代理"],
                    ["tik_tok_only", "规则代理（仅命中规则走代理）"],
                    ["direct", "全部直连"],
                  ] as [RoutingPreset, string][]
                ).map(([val, label]) => (
                  <button
                    key={val}
                    className={`toggle-chip ${(dash?.routing_preset ?? settings.routing.preset) === val ? "on" : ""}`}
                    onClick={() => applyRoutingPreset(val, label)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="card">
              <div className="section-head">
                <div className="section-title">
                  <Search size={14} color="var(--accent-cyan)" /> 规则测试
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  {["www.baidu.com", "www.google.com", "1.1.1.1"].map((sample) => (
                    <button
                      key={sample}
                      className="btn"
                      style={{ padding: "3px 8px", fontSize: 11.5 }}
                      onClick={() => runRouteTest(sample)}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="input mono"
                  value={routeTestInput}
                  onChange={(e) => setRouteTestInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runRouteTest()}
                  placeholder="输入域名或 IPv4 地址"
                />
                <button className="btn btn-cyan" style={{ whiteSpace: "nowrap" }} onClick={() => runRouteTest()}>
                  测试
                </button>
              </div>
              {routeTestRes && (
                <div style={{ marginTop: 10, display: "flex", alignItems: "center", gap: 8, fontSize: 12.5 }}>
                  <span className={`badge ${routeTestRes.action === "direct" ? "emerald" : "cyan"}`}>
                    {routeTestRes.action === "direct" ? "直连" : "代理"}
                  </span>
                  <span className="mono" style={{ fontWeight: 600 }}>{routeTestRes.input}</span>
                  <span style={{ color: "var(--text-muted)" }}>{routeTestRes.reason}</span>
                </div>
              )}
            </div>

            <div className="form-grid">
              <div className="card field">
                <label>自定义代理规则（每行一条，支持 domain: / full: / keyword: / cidr:）</label>
                <textarea
                  className="textarea mono"
                  value={proxyDomainsText}
                  onChange={(e) => setProxyDomainsText(e.target.value)}
                />
              </div>
              <div className="card field">
                <label>自定义直连规则（每行一条，支持 domain: / full: / keyword: / cidr:）</label>
                <textarea
                  className="textarea mono"
                  value={directDomainsText}
                  onChange={(e) => setDirectDomainsText(e.target.value)}
                />
              </div>
            </div>
          </>
        )}

        {/* PAGE 4: SETTINGS (+ collapsible Advanced Diagnostics) */}
        {tab === "settings" && settings && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">设置</div>
                <div className="page-desc">传输模式、端口、托盘行为与更新</div>
              </div>
            </div>

            {/* Transport Mode */}
            <div className="card">
              <div className="section-title" style={{ marginBottom: 10 }}>传输模式</div>
              <div className="preset-grid">
                {(
                  [
                    [
                      "tik_tok_live_priority",
                      "自适应优先（推荐）",
                      "双通道动态调度，优先保障交互与首包响应，遇丢包自动切换",
                    ],
                    [
                      "auto_adaptive",
                      "双通道均衡",
                      "UDP 主通道与多路 TCP 协同传输，波动时自动回退",
                    ],
                    [
                      "multi_tcp_stealth",
                      "仅多路 TCP",
                      "停用 UDP，采用多条并发 TLS 连接，适用限制 UDP 的网络",
                    ],
                    [
                      "udp_turbo",
                      "仅 UDP",
                      "纯 UDP 通道，适用低抖动直连环境",
                    ],
                  ] as [EngineMode, string, string][]
                ).map(([mode, title, desc]) => (
                  <button
                    key={mode}
                    className={`preset-card ${settings.engine_mode === mode ? "active" : ""}`}
                    onClick={() => applyEngineMode(mode, title)}
                  >
                    <div style={{ fontWeight: 600, marginBottom: 3 }}>{title}</div>
                    <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {/* Network & Tray */}
            <div className="card">
              <div className="section-title" style={{ marginBottom: 12 }}>常规</div>
              <div className="form-grid" style={{ marginBottom: 12 }}>
                <div className="field">
                  <label>本地监听端口 (HTTP / SOCKS5)</label>
                  <input
                    className="input mono"
                    type="number"
                    value={settings.local_port}
                    onChange={(e) =>
                      updateSettings({ local_port: Number(e.target.value) || 10808 }, true)
                    }
                  />
                </div>
                <div className="field">
                  <label>局域网接入地址</label>
                  <input
                    className="input mono"
                    readOnly
                    value={`${dash?.shadowrocket_lan.lan_ip ?? "127.0.0.1"}:${settings.local_port}`}
                  />
                </div>
              </div>
              <div className="toggle-bar">
                <button
                  className={`toggle-chip ${settings.close_to_tray ? "on" : ""}`}
                  onClick={() => updateSettings({ close_to_tray: !settings.close_to_tray })}
                >
                  <Minimize2 size={13} /> 关闭窗口时隐藏到托盘
                </button>
                <button
                  className={`toggle-chip ${settings.minimize_to_tray ? "on" : ""}`}
                  onClick={() => updateSettings({ minimize_to_tray: !settings.minimize_to_tray })}
                >
                  <Minimize2 size={13} /> 最小化时隐藏到托盘
                </button>
              </div>
            </div>

            {/* Version & Update */}
            <div className="card">
              <div className="section-head" style={{ marginBottom: upd?.phase === "downloading" || upd?.error ? 10 : 0 }}>
                <div>
                  <div className="section-title">版本更新</div>
                  <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                    当前版本 <span className="mono">v{upd?.current_version ?? "2.2.10"}</span>
                    {" · "}
                    {upd?.install_kind === "nsis_installed" ? "安装版" : "便携版"}
                    {upd?.latest_version && upd.latest_version !== upd.current_version
                      ? ` · 最新 v${upd.latest_version}`
                      : ""}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  {upd?.phase === "ready_to_install" && (
                    <button
                      className="btn btn-primary"
                      disabled={installingUpdate}
                      onClick={() => void handleInstallReadyUpdate()}
                    >
                      <Download size={14} /> 安装 v{upd.latest_version}
                    </button>
                  )}
                  <button
                    className="btn"
                    disabled={checkingUpdate || upd?.phase === "downloading"}
                    onClick={() => void handleCheckUpdate()}
                  >
                    <RefreshCw size={14} />
                    {checkingUpdate
                      ? "检查中"
                      : upd?.phase === "downloading"
                        ? "下载中"
                        : "检查更新"}
                  </button>
                </div>
              </div>
              {upd?.phase === "downloading" && (
                <div style={{ fontSize: 12, color: "var(--accent-cyan)" }}>
                  正在下载 v{upd.latest_version} ({formatBytes(upd.downloaded_bytes)}
                  {upd.total_bytes > 0 ? ` / ${formatBytes(upd.total_bytes)}` : ""})
                </div>
              )}
              {upd?.error && (
                <div style={{ fontSize: 12, color: "var(--accent-danger)" }}>{upd.error}</div>
              )}
            </div>

            {/* Collapsible Advanced Diagnostics */}
            <div className="card">
              <button
                className="disclosure-head"
                onClick={() => setShowDiagnostics(!showDiagnostics)}
              >
                <span className="section-title" style={{ margin: 0 }}>
                  {showDiagnostics ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                  <Terminal size={14} /> 高级日志与诊断
                </span>
                <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {dash?.recent_logs.length ?? 0} 条记录
                </span>
              </button>

              {showDiagnostics && (
                <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                    <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      {dash?.log_dir ?? ""}
                    </span>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        className="btn"
                        style={{ padding: "5px 10px", fontSize: 12 }}
                        onClick={async () => {
                          if (!isTauri()) return;
                          try {
                            await invoke<string>("open_log_dir");
                          } catch (e) {
                            notify(`打开失败: ${String(e)}`);
                          }
                        }}
                      >
                        <FolderOpen size={13} /> 打开日志目录
                      </button>
                      <button
                        className="btn btn-cyan"
                        style={{ padding: "5px 10px", fontSize: 12 }}
                        onClick={async () => {
                          if (!isTauri()) return;
                          try {
                            const out = await invoke<string>("export_diagnostic_bundle");
                            notify(`已导出: ${out}`);
                          } catch (e) {
                            notify(`导出失败: ${String(e)}`);
                          }
                        }}
                      >
                        <FileDown size={13} /> 导出诊断包
                      </button>
                    </div>
                  </div>
                  <div className="log-box mono">
                    {(dash?.recent_logs ?? []).slice().reverse().map((l, idx) => (
                      <div key={idx} className="log-line">
                        <span style={{ color: "#64748b", flexShrink: 0 }}>
                          {new Date(l.ts_ms).toLocaleTimeString()}
                        </span>
                        <span
                          style={{
                            color:
                              l.level === "WARN"
                                ? "#f59e0b"
                                : l.level === "ERROR"
                                  ? "#ef4444"
                                  : "#10b981",
                            width: 44,
                            flexShrink: 0,
                          }}
                        >
                          [{l.level}]
                        </span>
                        <span style={{ color: "#e2e8f0", wordBreak: "break-all" }}>{l.message}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </>
        )}
      </main>

      {showQr && dash && (
        <QrModal
          info={dash.shadowrocket_lan}
          lanEnabled={Boolean(settings?.lan_share && dash.running)}
          lanDevices={dash.lan_devices}
          directVlessUri={activeSub?.vless_uri}
          directHy2Uri={activeSub?.hy2_uri}
          onAllowFirewall={async () => {
            if (!isTauri()) return;
            try {
              const msg = await invoke<string>("allow_lan_firewall");
              notify(msg);
              await refreshAll();
            } catch (e) {
              notify(`防火墙设置失败: ${e}`);
            }
          }}
          onClose={() => setShowQr(false)}
          onCopy={copyText}
        />
      )}

      {editingNode !== undefined && (
        <NodeModal
          initial={editingNode}
          onClose={() => setEditingNode(undefined)}
          onSave={async (node) => {
            if (isTauri()) {
              await invoke("upsert_node", { node });
              await refreshAll();
            }
            setEditingNode(undefined);
            notify(`已保存节点: ${node.name}`);
          }}
        />
      )}

      {showForcedModal && upd && (
        <ForcedUpdateModal
          status={upd}
          installing={installingUpdate}
          onInstallNow={handleInstallReadyUpdate}
        />
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
};
