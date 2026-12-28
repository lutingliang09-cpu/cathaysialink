import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  ClipboardPaste,
  Copy,
  Cpu,
  Download,
  FileDown,
  FolderOpen,
  Gauge,
  Globe,
  Minimize2,
  Moon,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  Route,
  Search,
  Server,
  Shield,
  Smartphone,
  Sparkles,
  Sun,
  Terminal,
  Trash2,
  Wifi,
  Zap,
} from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { SpeedChart } from "./components/SpeedChart";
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
  TelemetryPoint,
  UpdateStatusSnapshot,
} from "./types";

type TabId = "dashboard" | "nodes" | "multiport" | "routing" | "diagnostics";

const isTauri = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

function formatRate(bps: number): string {
  const mbps = (bps * 8) / 1_000_000;
  if (mbps >= 1) return `${mbps.toFixed(2)} Mbps`;
  const kbps = (bps * 8) / 1000;
  return `${kbps.toFixed(0)} Kbps`;
}

function formatBytes(b: number): string {
  if (b >= 1024 * 1024 * 1024) return `${(b / (1024 ** 3)).toFixed(2)} GB`;
  if (b >= 1024 * 1024) return `${(b / (1024 ** 2)).toFixed(1)} MB`;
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
  const [tab, setTab] = useState<TabId>("dashboard");
  const [dash, setDash] = useState<DashboardSnapshot | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);
  const [showQr, setShowQr] = useState(false);
  const [editingNode, setEditingNode] = useState<NodeConfig | null | undefined>(undefined);
  const [uriInput, setUriInput] = useState("");
  const [probes, setProbes] = useState<Record<string, ProbeResult>>({});
  const [probingId, setProbingId] = useState<string | null>(null);
  const [busyPower, setBusyPower] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Routing form draft & live rule tester
  const [proxyDomainsText, setProxyDomainsText] = useState("");
  const [directDomainsText, setDirectDomainsText] = useState("");
  const [routeTestInput, setRouteTestInput] = useState("www.baidu.com");
  const [routeTestRes, setRouteTestRes] = useState<RouteTestResult | null>(null);
  const [syncingSubs, setSyncingSubs] = useState(false);
  const [newMpTarget, setNewMpTarget] = useState("");
  const [newMpPort, setNewMpPort] = useState(20001);
  const [newMpLan, setNewMpLan] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3200);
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
      notify(`读取引擎状态失败: ${String(e)}`);
    }
  };

  useEffect(() => {
    refreshAll();
    if (!isTauri()) return;
    let unlisten: (() => void) | undefined;
    listen<DashboardSnapshot>("telemetry-tick", (ev) => {
      const snap = ev.payload;
      setDash(snap);
      const rxMbps = snap.telemetry ? (snap.telemetry.rx_bps * 8) / 1_000_000 : 0;
      const txMbps = snap.telemetry ? (snap.telemetry.tx_bps * 8) / 1_000_000 : 0;
      const p0Ms = snap.telemetry ? snap.telemetry.p0_latency_ms : 0;
      setHistory((prev) => [...prev.slice(-44), { rxMbps, txMbps, p0Ms }]);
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
        : "尚未导入国家线路或节点";

  const updateSettings = async (patch: Partial<AppSettings>, silent = false) => {
    if (!settings) return;
    const next: AppSettings = { ...settings, ...patch };
    setSettings(next);
    if (!isTauri()) return;
    try {
      await invoke("save_settings", { settings: next });
      if (!silent) notify("设置已保存");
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
        notify("已断开代理并还原 Windows 系统代理");
      } else {
        const snap = await invoke<DashboardSnapshot>("start_proxy", {
          nodeId: activeTargetId,
        });
        setDash(snap);
        notify(`已启动连接: ${snap.active_node_name ?? ""}`);
      }
    } catch (e) {
      notify(`连接操作失败: ${String(e)}`);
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
      notify(`导入成功 [${res.kind.toUpperCase()}]: ${res.name}`);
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
      notify("全部国家团队订阅已同步最新到期日、流量与出站配置");
    } catch (e) {
      notify(`同步订阅失败: ${String(e)}`);
    } finally {
      setSyncingSubs(false);
    }
  };

  const handleAddMultiPort = async () => {
    if (!settings || !isTauri()) return;
    const allTargets = [
      ...(settings.subscriptions ?? []).map((s) => ({ id: s.id, label: s.name, flag: s.flag })),
      ...(settings.nodes ?? []).map((n) => ({ id: n.id, label: n.name, flag: "⚡" })),
    ];
    const picked = allTargets.find((t) => t.id === newMpTarget) ?? allTargets[0];
    if (!picked) {
      notify("请先导入至少一条国家线路或 loca:// 节点");
      return;
    }
    const existing = settings.multi_port_bindings ?? [];
    if (existing.some((b) => b.local_port === newMpPort)) {
      notify(`本地端口 :${newMpPort} 已被占用，请更换端口号`);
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
    notify(`已添加多国采集端口 :${binding.local_port} -> ${binding.flag} ${binding.label}`);
  };

  const handleToggleMultiPort = async (id: string, start: boolean) => {
    if (!isTauri()) return;
    try {
      const snap = await invoke<DashboardSnapshot>("toggle_multi_port", { id, start });
      setDash(snap);
      notify(start ? "多国采集端口已启动" : "多国采集端口已停止");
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
    notify("已移除该多端口映射");
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const t = text.trim();
      if (
        !t.startsWith("http://") &&
        !t.startsWith("https://") &&
        !t.startsWith("loca://") &&
        !t.startsWith("vless://") &&
        !t.startsWith("hysteria2://") &&
        !t.startsWith("hy2://")
      ) {
        notify("剪贴板中未检测到团队订阅链接或 loca:// / vless:// / hysteria2:// 链接");
        return;
      }
      await handleImportUri(t);
    } catch {
      notify("无法读取剪贴板，请直接粘贴到输入框后导入");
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
          ? `测速完成: TCP ${res.tcp_rtt_ms ?? "-"}ms | UDP ${res.udp_rtt_ms ?? "-"}ms | 出口 ${res.exit_ip ?? "未知"}`
          : `节点不可达: ${res.error ?? "超时"}`
      );
    } catch (e) {
      notify(`测速异常: ${String(e)}`);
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
    notify(`已切换传输策略: ${label}`);
  };

  const applyRoutingPreset = async (preset: RoutingPreset, label: string) => {
    if (settings) {
      setSettings({ ...settings, routing: { ...settings.routing, preset } });
    }
    if (isTauri()) {
      await invoke("set_routing_preset", { preset });
    }
    notify(`分流规则已实时热切 -> ${label}`);
  };

  const runRouteTest = async (customInput?: string) => {
    const q = (customInput ?? routeTestInput).trim();
    if (!q || !isTauri()) return;
    if (customInput !== undefined) setRouteTestInput(customInput);
    try {
      const res = await invoke<RouteTestResult>("test_route", { input: q });
      setRouteTestRes(res);
    } catch (e) {
      notify(`分流测试失败: ${String(e)}`);
    }
  };

  const handleMinimizeToTray = async () => {
    if (!isTauri()) return;
    await invoke("hide_to_tray");
  };

  const handleCheckUpdate = async () => {
    if (!isTauri() || checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const st = await invoke<UpdateStatusSnapshot>("check_for_update", { manual: true });
      await refreshAll();
      if (st.phase === "ready_to_install") {
        notify(`新版本 v${st.latest_version} 已在后台下载校验完毕，点击即可立即安装！`);
      } else if (st.phase === "up_to_date") {
        notify(`当前已是最新版本 v${st.current_version}`);
      } else if (st.phase === "error") {
        notify(st.error ?? "检测更新失败（请先连接代理后再试）");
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
      notify(`启动安装程序失败: ${String(e)}`);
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

  return (
    <div className="app-shell">
      {/* Left Navigation Rail */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-badge">
            <Zap size={18} strokeWidth={2.5} />
          </div>
          <div>
            <div className="brand-title">CathaysiaLink</div>
            <div className="brand-sub">CYL v{upd?.current_version ?? "2.1.0"} · 跨境专线</div>
          </div>
        </div>

        <nav className="nav-list">
          <button
            className={`nav-item ${tab === "dashboard" ? "active" : ""}`}
            onClick={() => setTab("dashboard")}
          >
            <Gauge size={16} /> 总控驾驶舱
          </button>
          <button
            className={`nav-item ${tab === "nodes" ? "active" : ""}`}
            onClick={() => setTab("nodes")}
          >
            <Server size={16} /> 国家线路与节点
            <span className="badge" style={{ marginLeft: "auto", padding: "1px 7px" }}>
              {(settings?.subscriptions?.length ?? 0) +
                (settings?.nodes?.length ?? 0) +
                (settings?.legacy_nodes?.length ?? 0)}
            </span>
          </button>
          <button
            className={`nav-item ${tab === "multiport" ? "active" : ""}`}
            onClick={() => setTab("multiport")}
          >
            <Cpu size={16} /> 多国并发采集
            <span className="badge cyan" style={{ marginLeft: "auto", padding: "1px 7px" }}>
              {dash?.multi_ports?.filter((m) => m.running).length ?? 0}
            </span>
          </button>
          <button
            className={`nav-item ${tab === "routing" ? "active" : ""}`}
            onClick={() => setTab("routing")}
          >
            <Route size={16} /> 分流与 DNS
          </button>
          <button
            className={`nav-item ${tab === "diagnostics" ? "active" : ""}`}
            onClick={() => setTab("diagnostics")}
          >
            <Terminal size={16} /> 诊断与调优
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="status-pill">
            <span className={`dot ${dash?.running ? "online" : ""}`} />
            <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              <div style={{ fontWeight: 600 }}>
                {dash?.running ? tele?.active_engine ?? "已连接" : "引擎待机"}
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                {dash?.running
                  ? `:${dash.local_port} · ${formatUptime(dash.uptime_secs)}`
                  : `本地端口 :${settings?.local_port ?? 10808}`}
              </div>
            </div>
          </div>

          <button
            className={`btn ${upd?.phase === "ready_to_install" ? "btn-cyan" : ""}`}
            style={{ width: "100%", justifyContent: "space-between", padding: "7px 10px" }}
            disabled={checkingUpdate || installingUpdate}
            onClick={() =>
              upd?.phase === "ready_to_install"
                ? void handleInstallReadyUpdate()
                : void handleCheckUpdate()
            }
          >
            <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
              {upd?.phase === "ready_to_install" ? (
                <Download size={14} />
              ) : (
                <Sparkles size={14} />
              )}
              {upd?.phase === "ready_to_install"
                ? `立即安装 v${upd.latest_version}`
                : upd?.phase === "downloading"
                  ? `后台下载中 ${upd.total_bytes > 0 ? `${Math.round((upd.downloaded_bytes / upd.total_bytes) * 100)}%` : "..."}`
                  : checkingUpdate
                    ? "正在检查更新..."
                    : `检查更新 (v${upd?.current_version ?? "2.1.0"})`}
            </span>
          </button>

          <button
            className="btn"
            style={{ width: "100%", justifyContent: "space-between", padding: "7px 10px" }}
            onClick={handleMinimizeToTray}
          >
            <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
              <Minimize2 size={14} /> 最小化到系统托盘
            </span>
          </button>

          <button
            className="btn"
            style={{ width: "100%", justifyContent: "space-between", padding: "7px 10px" }}
            onClick={() =>
              updateSettings(
                { theme: settings?.theme === "light" ? "dark" : "light" },
                true
              )
            }
          >
            <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
              {settings?.theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
              {settings?.theme === "light" ? "切换深色驾驶舱" : "切换浅色模式"}
            </span>
          </button>
        </div>
      </aside>

      {/* Main Page View */}
      <main className="main-content">
        {/* Zero-Wait Optional Update Ready Banner (only shown AFTER silent download & SHA-256 pass!) */}
        {showOptionalBanner && upd && (
          <div
            className="card"
            style={{
              borderColor: "rgba(16, 185, 129, 0.55)",
              background: "rgba(16, 185, 129, 0.1)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
              padding: "11px 16px",
              marginBottom: 14,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Download size={18} color="#34d399" />
              <div>
                <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                  CathaysiaLink 新版本 <span className="mono">v{upd.latest_version}</span> 已在后台下载就绪（SHA-256 校验通过）
                </div>
                {upd.release_notes && (
                  <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 2 }}>
                    {upd.release_notes.split("\n")[0]}
                  </div>
                )}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
              <button
                className="btn"
                style={{ padding: "6px 10px", fontSize: 12 }}
                onClick={handleDismissOptionalUpdate}
              >
                稍后
              </button>
              <button
                className="btn btn-primary"
                style={{ padding: "6px 12px", fontSize: 12 }}
                disabled={installingUpdate}
                onClick={() => void handleInstallReadyUpdate()}
              >
                <Download size={13} /> {installingUpdate ? "正在安装..." : "立即更新"}
              </button>
            </div>
          </div>
        )}

        {tab === "dashboard" && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">晚高峰抗丢包总控驾驶舱</div>
                <div className="page-desc">
                  TurboUDP 滑窗 FEC + Multi-TCP 并发条带双引擎无感热切 · 专为 TikTok Live 采集与手机刷播优化
                </div>
              </div>
              <button className="btn btn-cyan" onClick={() => setShowQr(true)}>
                <QrCode size={15} /> Shadowrocket 手机扫码
              </button>
            </div>

            {/* Rejection Alert (Expired / Quota Exceeded / Disabled Line) */}
            {dash?.reject_reason && (
              <div
                className="card"
                style={{
                  borderColor: "rgba(239,68,68,0.65)",
                  background: "rgba(239,68,68,0.12)",
                  color: "#fca5a5",
                  fontWeight: 600,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                }}
              >
                <span>⚠️ 服务端拒绝连接：{dash.reject_reason}</span>
                <button className="btn btn-sm" onClick={handleRefreshSubs}>
                  刷新线路状态
                </button>
              </div>
            )}

            {/* Hero Control Card */}
            <div className="card hero-card">
              <div className="hero-left">
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 17, fontWeight: 700 }}>{activeTargetTitle}</span>
                  {activeSub && (
                    <span className="badge cyan">{activeSub.outbound_mode}</span>
                  )}
                  {!activeSub && activeNode?.region_tag && (
                    <span className="badge cyan">{activeNode.region_tag}</span>
                  )}
                  {dash?.running && (
                    <span
                      className={`badge ${
                        dash.failover_to_sidecar || tele?.udp_failover_active ? "amber" : "emerald"
                      }`}
                    >
                      <Activity size={12} /> {dash.active_protocol_label}
                    </span>
                  )}
                </div>
                <div className="hero-badges mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                  {activeSub ? (
                    <>
                      <span>通道: {activeSub.masked_endpoint} (已掩码保护)</span>
                      <span>
                        · 到期:{" "}
                        {activeSub.remaining_days !== null
                          ? activeSub.remaining_days >= 0
                            ? `剩余 ${activeSub.remaining_days} 天`
                            : "已到期"
                          : "永不过期"}
                      </span>
                      <span>
                        · 流量:{" "}
                        {formatBytes(activeSub.used_up_bytes + activeSub.used_down_bytes)}
                        {activeSub.quota_bytes > 0
                          ? ` / ${formatBytes(activeSub.quota_bytes)}`
                          : " (不限)"}
                      </span>
                      {(activeSub.vless_uri || activeSub.hy2_uri) && (
                        <span>
                          · 故障热备: {activeSub.vless_uri ? "VLESS " : ""}
                          {activeSub.hy2_uri ? "Hy2" : ""}
                        </span>
                      )}
                    </>
                  ) : activeNode ? (
                    <>
                      <span>
                        {activeNode.server_host}:{activeNode.tcp_port}
                      </span>
                      <span>· UDP:{activeNode.udp_port}</span>
                      <span>
                        ·{" "}
                        {activeNode.camouflage.type === "own_cert"
                          ? `自有真证书 (${activeNode.camouflage.domain})`
                          : `免域名借壳 (${activeNode.camouflage.decoy_host})`}
                      </span>
                      {activeNode.tuning.udp_hop_range && (
                        <span>
                          · 跳端口 {activeNode.tuning.udp_hop_range[0]}-
                          {activeNode.tuning.udp_hop_range[1]}
                        </span>
                      )}
                    </>
                  ) : activeLegacy ? (
                    <span>
                      兼容 3x-ui 节点 · {activeLegacy.protocol.toUpperCase()} ·{" "}
                      {activeLegacy.server_display}
                    </span>
                  ) : (
                    <span>
                      请前往「国家线路与节点」粘贴 CathaysiaPanel 团队订阅链接或 cyl:// / loca:// / vless:// / hysteria2:// 链接
                    </span>
                  )}
                </div>
              </div>

              <button
                className={`btn btn-power ${dash?.running ? "btn-danger" : "btn-primary"}`}
                disabled={busyPower || (!dash?.running && !activeTargetId)}
                onClick={togglePower}
              >
                <Power size={16} />
                {busyPower ? "切换中..." : dash?.running ? "断开连接" : "启动极速代理"}
              </button>
            </div>

            {/* Local Interception & V2rayN Quick Routing Bar */}
            <div className="toggle-bar">
              <button
                className={`toggle-chip ${settings?.system_proxy ? "on" : ""}`}
                onClick={async () => {
                  const next = !settings?.system_proxy;
                  if (settings) setSettings({ ...settings, system_proxy: next });
                  if (isTauri()) await invoke("toggle_system_proxy", { enable: next });
                  notify(next ? "系统代理已启用" : "系统代理已清除");
                }}
              >
                <Globe size={14} /> 系统代理 {settings?.system_proxy ? "已启用" : "关闭"}
              </button>
              <button
                className={`toggle-chip ${settings?.tun_enabled ? "on" : ""}`}
                onClick={() => updateSettings({ tun_enabled: !settings?.tun_enabled })}
              >
                <Shield size={14} /> WinTun 虚拟网卡 {settings?.tun_enabled ? "已开启" : "关闭"}
              </button>
              <button
                className={`toggle-chip ${settings?.lan_share ? "on" : ""}`}
                onClick={() => updateSettings({ lan_share: !settings?.lan_share })}
              >
                <Wifi size={14} /> 局域网共享 ({dash?.shadowrocket_lan.lan_ip ?? "0.0.0.0"}:{settings?.local_port ?? 10808})
              </button>
            </div>

            {/* V2rayN-Style 1-Click Live Split-Routing Switcher */}
            <div className="card" style={{ padding: "10px 14px", display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span style={{ fontSize: 12.5, fontWeight: 700, display: "flex", alignItems: "center", gap: 6 }}>
                <Route size={14} color="#10b981" /> 自动分流（实时热切换）：
              </span>
              {(
                [
                  ["bypass_cn", "绕过大陆 (推荐)"],
                  ["global", "全局代理"],
                  ["tik_tok_only", "仅 TikTok / 规则"],
                  ["direct", "全部直连"],
                ] as [RoutingPreset, string][]
              ).map(([preset, label]) => {
                const activePreset = dash?.routing_preset ?? settings?.routing.preset ?? "bypass_cn";
                return (
                  <button
                    key={preset}
                    className={`toggle-chip ${activePreset === preset ? "on" : ""}`}
                    style={{ padding: "5px 11px", fontSize: 12 }}
                    onClick={() => applyRoutingPreset(preset, label)}
                  >
                    {label}
                  </button>
                );
              })}
              <span className="badge mono" style={{ marginLeft: "auto" }}>
                直连 {dash?.direct_hits ?? 0} · 代理 {dash?.proxy_hits ?? 0}
              </span>
            </div>

            {/* 6 Live Telemetry KPI Cards */}
            <div className="metrics-grid">
              <div className="metric-box">
                <span className="metric-label">实时下行 / 上行</span>
                <span className="metric-value mono" style={{ color: "var(--accent)" }}>
                  {formatRate(tele?.rx_bps ?? 0)}
                </span>
                <span className="metric-sub mono">↑ {formatRate(tele?.tx_bps ?? 0)}</span>
              </div>
              <div className="metric-box">
                <span className="metric-label">P0 采集 API 延迟</span>
                <span className="metric-value mono" style={{ color: "var(--accent-cyan)" }}>
                  {(tele?.p0_latency_ms ?? 0).toFixed(1)} ms
                </span>
                <span className="metric-sub mono">
                  抖动 ±{(tele?.jitter_ms ?? 0).toFixed(1)} ms
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">线路实时丢包率</span>
                <span
                  className="metric-value mono"
                  style={{
                    color: (tele?.packet_loss_pct ?? 0) > 10 ? "var(--accent-amber)" : "var(--text)",
                  }}
                >
                  {(tele?.packet_loss_pct ?? 0).toFixed(1)}%
                </span>
                <span className="metric-sub mono">平均 RTT {(tele?.avg_rtt_ms ?? 0).toFixed(0)} ms</span>
              </div>
              <div className="metric-box">
                <span className="metric-label">GF(2⁸) FEC 修复</span>
                <span className="metric-value mono">{tele?.fec_recovered_frames ?? 0}</span>
                <span className="metric-sub mono">
                  冗余包 {tele?.fec_emitted_frames ?? 0} · 对冲 {tele?.hedged_frames ?? 0}
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">UDP↔TCP 热切次数</span>
                <span className="metric-value mono">{tele?.failover_count ?? 0}</span>
                <span className="metric-sub">
                  活跃流 {tele?.active_streams ?? 0} (P0:{tele?.p0_frames_sent ?? 0})
                </span>
              </div>
              <div className="metric-box">
                <span className="metric-label">局域网接入手机</span>
                <span className="metric-value mono" style={{ color: "var(--accent-cyan)" }}>
                  {dash?.lan_devices.length ?? 0} 台
                </span>
                <span className="metric-sub mono">
                  总计 {formatBytes((tele?.rx_bytes_total ?? 0) + (tele?.tx_bytes_total ?? 0))}
                </span>
              </div>
            </div>

            {/* Real-Time Speed Chart + LAN Phones Panel */}
            <div className="two-col">
              <div className="card">
                <div className="section-head">
                  <div className="section-title">
                    <Activity size={15} color="#10b981" /> 实时晚高峰吞吐遥测曲线
                  </div>
                  <span className="badge mono">
                    P0:{tele?.p0_frames_sent ?? 0} · P1:{tele?.p1_frames_sent ?? 0} · P2:{tele?.p2_frames_sent ?? 0}
                  </span>
                </div>
                <SpeedChart points={history} />
              </div>

              <div className="card">
                <div className="section-head">
                  <div className="section-title">
                    <Smartphone size={15} color="#06b6d4" /> 局域网已接入设备 (Shadowrocket)
                  </div>
                  <button className="btn" style={{ padding: "4px 9px", fontSize: 11.5 }} onClick={() => setShowQr(true)}>
                    扫码添加
                  </button>
                </div>
                {dash && dash.lan_devices.length > 0 ? (
                  <table className="data-table mono">
                    <thead>
                      <tr>
                        <th>手机 IP</th>
                        <th>请求数</th>
                        <th>已加速流量</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dash.lan_devices.map((d) => (
                        <tr key={d.ip}>
                          <td>{d.ip}</td>
                          <td>{d.connections}</td>
                          <td>{formatBytes(d.bytes_transferred)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <div style={{ color: "var(--text-muted)", fontSize: 12.5, padding: "28px 6px", textAlign: "center" }}>
                    暂无外部局域网手机连接。
                    <br />
                    点击右上角「Shadowrocket 手机扫码」即可接入办公室 iPhone。
                  </div>
                )}
              </div>
            </div>

            {/* Active Heterogeneous Carrier Pool */}
            <div className="card">
              <div className="section-head">
                <div className="section-title">
                  <Cpu size={15} color="#06b6d4" /> 底层异构物理通道池 (CarrierPool 实时状态)
                </div>
                <span className="badge">
                  {tele?.carriers.length ?? 0} 条活跃通道
                </span>
              </div>
              {tele && tele.carriers.length > 0 ? (
                <table className="data-table mono">
                  <thead>
                    <tr>
                      <th>通道标识</th>
                      <th>引擎类型</th>
                      <th>状态</th>
                      <th>RTT / 抖动</th>
                      <th>丢包</th>
                      <th>实时交付速率</th>
                      <th>已传输 (TX / RX)</th>
                      <th>存活</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tele.carriers.map((c) => (
                      <tr key={c.id}>
                        <td>{c.label}</td>
                        <td>
                          <span className={`badge ${c.kind === "turbo_udp" ? "emerald" : "cyan"}`}>
                            {c.kind === "turbo_udp" ? "TurboUDP (QUIC)" : "StealthTCP (TLS1.3)"}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              c.health === "active"
                                ? "emerald"
                                : c.health === "throttled" || c.health === "dead"
                                  ? "danger"
                                  : "amber"
                            }`}
                          >
                            {c.health}
                          </span>
                        </td>
                        <td>
                          {c.srtt_ms.toFixed(0)}ms ±{c.jitter_ms.toFixed(0)}ms
                        </td>
                        <td>{(c.loss_rate * 100).toFixed(1)}%</td>
                        <td>{formatRate(c.goodput_bps)}</td>
                        <td>
                          {formatBytes(c.tx_bytes)} / {formatBytes(c.rx_bytes)}
                        </td>
                        <td>{c.age_secs}s</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div style={{ color: "var(--text-muted)", textAlign: "center", padding: "18px 0" }}>
                  连接启动后，这里将实时展示每一条 TurboUDP 跳跃通道和 StealthTCP 并发条带的延迟、丢包与健康度。
                </div>
              )}
            </div>
          </>
        )}

        {tab === "nodes" && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">国家线路订阅与全协议节点管理</div>
                <div className="page-desc">
                  支持一键导入 CathaysiaPanel 国家团队订阅（隐藏敏感信息防泄露）、cyl:// / loca:// 以及现有 3x-ui 的 vless:// 与 hysteria2:// 节点
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn" disabled={syncingSubs} onClick={handleRefreshSubs}>
                  <RefreshCw size={15} /> {syncingSubs ? "同步中..." : "同步团队订阅"}
                </button>
                <button className="btn btn-cyan" onClick={handlePasteClipboard}>
                  <ClipboardPaste size={15} /> 剪贴板智能导入
                </button>
                <button className="btn btn-primary" onClick={() => setEditingNode(null)}>
                  <Plus size={15} /> 手动新建
                </button>
              </div>
            </div>

            <div className="card" style={{ display: "flex", gap: 10 }}>
              <input
                className="input mono"
                placeholder="粘贴 CathaysiaPanel 国家订阅 URL (http://.../sub/...) 或 cyl:// / loca:// / vless:// / hysteria2:// 链接"
                value={uriInput}
                onChange={(e) => setUriInput(e.target.value)}
              />
              <button className="btn btn-primary" onClick={() => handleImportUri()}>
                智能导入
              </button>
            </div>

            {/* Section 1: MCN Country Team Subscriptions (Masked!) */}
            {(settings?.subscriptions?.length ?? 0) > 0 && (
              <>
                <div style={{ fontWeight: 700, fontSize: 14, color: "var(--accent-cyan)" }}>
                  🌍 MCN 国家专线订阅（自动含 CYL-Proto 主通道 + VLESS/Hy2 热备 · 隐藏原始 IP 与住宅密码）
                </div>
                <div className="nodes-grid">
                  {settings!.subscriptions.map((sub) => {
                    const selected = sub.id === activeTargetId;
                    const used = sub.used_up_bytes + sub.used_down_bytes;
                    return (
                      <div key={sub.id} className={`node-card ${selected ? "selected" : ""}`}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <div style={{ fontWeight: 700, fontSize: 16 }}>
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
                            {sub.status === "active"
                              ? selected
                                ? "当前线路"
                                : "正常"
                              : sub.status_message}
                          </span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          出口模式: {sub.outbound_mode} · 掩码通道: {sub.masked_endpoint}
                          <br />
                          到期:{" "}
                          {sub.remaining_days !== null
                            ? sub.remaining_days >= 0
                              ? `剩余 ${sub.remaining_days} 天`
                              : "已到期"
                            : "永不过期"}
                          {" · "}流量: {formatBytes(used)}
                          {sub.quota_bytes > 0 ? ` / ${formatBytes(sub.quota_bytes)}` : " (不限)"}
                          <br />
                          故障热备: CYL-Proto v1.3
                          {sub.vless_uri ? " + VLESS-XHTTP" : ""}
                          {sub.hy2_uri ? " + Hysteria2" : ""}
                        </div>
                        <div style={{ display: "flex", gap: 8, marginTop: "auto", paddingTop: 4 }}>
                          <button
                            className={`btn ${selected ? "btn-primary" : ""}`}
                            style={{ flex: 1, padding: "7px 10px" }}
                            onClick={() => updateSettings({ active_node_id: sub.id })}
                          >
                            {selected ? "已选中" : "切换此国家"}
                          </button>
                          <button
                            className="btn"
                            style={{ padding: "7px 10px" }}
                            disabled={probingId === sub.id}
                            onClick={() => handleProbe(sub.id)}
                          >
                            <RefreshCw size={13} /> 测速/查出口
                          </button>
                          <button
                            className="btn btn-danger"
                            style={{ padding: "7px 9px" }}
                            onClick={async () => {
                              await invoke("delete_subscription", { id: sub.id });
                              await refreshAll();
                              notify("已移除国家订阅");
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

            {/* Section 2: Legacy 3x-ui VLESS / Hysteria2 Nodes */}
            {(settings?.legacy_nodes?.length ?? 0) > 0 && (
              <>
                <div style={{ fontWeight: 700, fontSize: 14, color: "var(--accent-amber)", marginTop: 8 }}>
                  🛡️ 兼容 3x-ui / 第三方节点 (VLESS / Hysteria2 · 侧车状态: Xray {dash?.sidecar_xray_ready ? "✅" : "未放置"} / Hy2 {dash?.sidecar_hy2_ready ? "✅" : "未放置"})
                </div>
                <div className="nodes-grid">
                  {settings!.legacy_nodes.map((leg) => {
                    const selected = leg.id === activeTargetId;
                    return (
                      <div key={leg.id} className={`node-card ${selected ? "selected" : ""}`}>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <div style={{ fontWeight: 700, fontSize: 15 }}>{leg.name}</div>
                          <span className="badge amber">{leg.protocol.toUpperCase()}</span>
                        </div>
                        <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                          服务器: {leg.server_display}
                        </div>
                        <div style={{ display: "flex", gap: 8, marginTop: "auto", paddingTop: 4 }}>
                          <button
                            className={`btn ${selected ? "btn-primary" : ""}`}
                            style={{ flex: 1, padding: "7px 10px" }}
                            onClick={() => updateSettings({ active_node_id: leg.id })}
                          >
                            {selected ? "已选中" : "设为当前"}
                          </button>
                          <button
                            className="btn btn-danger"
                            style={{ padding: "7px 9px" }}
                            onClick={async () => {
                              await invoke("delete_legacy_node", { id: leg.id });
                              await refreshAll();
                              notify("已删除兼容节点");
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

            <div style={{ fontWeight: 700, fontSize: 14, marginTop: 8 }}>
              ⚡ 直连自建 CYL-Proto 节点 (`cyl://` / `loca://`)
            </div>
            <div className="nodes-grid">
              {settings?.nodes.map((node) => {
                const selected = node.id === activeNode?.id;
                const probe = probes[node.id];
                return (
                  <div key={node.id} className={`node-card ${selected ? "selected" : ""}`}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <div style={{ fontWeight: 700, fontSize: 15 }}>{node.name}</div>
                      <span className={`badge ${selected ? "emerald" : ""}`}>
                        {selected ? "当前选中" : node.region_tag ?? "VPS"}
                      </span>
                    </div>

                    <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {node.server_host} · TCP:{node.tcp_port} / UDP:{node.udp_port}
                      <br />
                      伪装: {node.camouflage.type === "own_cert"
                        ? `Cloudflare/ACME (${node.camouflage.domain})`
                        : `免域名借壳 (${node.camouflage.decoy_host})`}
                      <br />
                      条带: {node.tuning.tcp_stripe_count} 路 TLS · 跳端口:{" "}
                      {node.tuning.udp_hop_range
                        ? `${node.tuning.udp_hop_range[0]}-${node.tuning.udp_hop_range[1]}`
                        : "关闭"}
                    </div>

                    {probe && (
                      <div className="hero-badges">
                        <span className={`badge ${probe.ok ? "emerald" : "danger"} mono`}>
                          TCP: {probe.tcp_rtt_ms !== null ? `${probe.tcp_rtt_ms}ms` : "失败"}
                        </span>
                        <span className={`badge ${probe.udp_rtt_ms !== null ? "cyan" : "amber"} mono`}>
                          UDP: {probe.udp_rtt_ms !== null ? `${probe.udp_rtt_ms}ms` : "受限"}
                        </span>
                        {probe.exit_ip && (
                          <span className="badge mono">出口IP: {probe.exit_ip}</span>
                        )}
                      </div>
                    )}

                    <div style={{ display: "flex", gap: 8, marginTop: "auto", paddingTop: 4 }}>
                      <button
                        className={`btn ${selected ? "btn-primary" : ""}`}
                        style={{ flex: 1, padding: "7px 10px" }}
                        onClick={() => updateSettings({ active_node_id: node.id })}
                      >
                        {selected ? "已选中" : "设为当前"}
                      </button>
                      <button
                        className="btn"
                        style={{ padding: "7px 10px" }}
                        disabled={probingId === node.id}
                        onClick={() => handleProbe(node.id)}
                      >
                        <RefreshCw size={13} /> {probingId === node.id ? "测速中" : "测速/查IP"}
                      </button>
                      <button
                        className="btn"
                        style={{ padding: "7px 9px" }}
                        title="复制 loca:// 分享链接"
                        onClick={async () => {
                          const uri = await invoke<string>("export_uri", { nodeId: node.id });
                          await copyText(uri, "loca:// 节点链接");
                        }}
                      >
                        <Copy size={13} />
                      </button>
                      <button
                        className="btn"
                        style={{ padding: "7px 9px" }}
                        onClick={() => setEditingNode(node)}
                      >
                        编辑
                      </button>
                      <button
                        className="btn btn-danger"
                        style={{ padding: "7px 9px" }}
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

              {(!settings ||
                (settings.nodes.length === 0 &&
                  (settings.subscriptions?.length ?? 0) === 0 &&
                  (settings.legacy_nodes?.length ?? 0) === 0)) && (
                <div className="card" style={{ gridColumn: "1 / -1", textAlign: "center", padding: 36, color: "var(--text-muted)" }}>
                  暂无国家线路或节点。请直接粘贴管理员从 CathaysiaPanel 导出的国家订阅链接，或粘贴 cyl:// / loca:// / vless:// / hysteria2:// 链接。
                </div>
              )}
            </div>
          </>
        )}

        {tab === "multiport" && settings && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">多国多端口并发采集模式（高配采集机专用）</div>
                <div className="page-desc">
                  单台电脑可同时开启多个独立本地端口（如 :20001 沙特 / :20002 迪拜 / :20003 摩洛哥），爬虫按端口直连对应国家住宅 IP，绝不串号
                </div>
              </div>
            </div>

            <div className="card" style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <select
                className="input"
                style={{ width: 220 }}
                value={newMpTarget}
                onChange={(e) => setNewMpTarget(e.target.value)}
              >
                <option value="">选择国家线路 / 节点...</option>
                {(settings.subscriptions ?? []).map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.flag} {s.name} ({s.country_code})
                  </option>
                ))}
                {(settings.nodes ?? []).map((n) => (
                  <option key={n.id} value={n.id}>
                    ⚡ {n.name}
                  </option>
                ))}
              </select>
              <input
                className="input mono"
                type="number"
                style={{ width: 130 }}
                value={newMpPort}
                onChange={(e) => setNewMpPort(Number(e.target.value) || 20001)}
                placeholder="本地端口"
              />
              <button
                className={`toggle-chip ${newMpLan ? "on" : ""}`}
                onClick={() => setNewMpLan(!newMpLan)}
              >
                <Wifi size={14} /> 允许局域网接入 {newMpLan ? "开" : "关"}
              </button>
              <button className="btn btn-primary" onClick={handleAddMultiPort}>
                <Plus size={15} /> 添加国家端口映射
              </button>
            </div>

            <div className="nodes-grid">
              {(dash?.multi_ports ?? []).map((mp) => (
                <div key={mp.id} className={`node-card ${mp.running ? "selected" : ""}`}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div style={{ fontWeight: 700, fontSize: 16 }}>
                      {mp.flag} {mp.label}
                    </div>
                    <span className={`badge ${mp.running ? "emerald" : ""}`}>
                      {mp.running ? mp.active_engine : "已停止"}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: 12.5, color: "var(--accent-cyan)" }}>
                    socks5://127.0.0.1:{mp.local_port} · http://127.0.0.1:{mp.local_port}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    ↓ {formatRate(mp.rx_bps)} · ↑ {formatRate(mp.tx_bps)} · 活跃流 {mp.active_streams}
                    {mp.reject_reason ? ` · ⚠️ ${mp.reject_reason}` : ""}
                  </div>
                  <div style={{ display: "flex", gap: 8, marginTop: "auto", paddingTop: 4 }}>
                    <button
                      className={`btn ${mp.running ? "btn-danger" : "btn-primary"}`}
                      style={{ flex: 1, padding: "7px 10px" }}
                      onClick={() => handleToggleMultiPort(mp.id, !mp.running)}
                    >
                      {mp.running ? "停止端口" : "启动并发通道"}
                    </button>
                    <button
                      className="btn"
                      style={{ padding: "7px 9px" }}
                      onClick={() =>
                        copyText(`socks5://127.0.0.1:${mp.local_port}`, "爬虫 SOCKS5 地址")
                      }
                    >
                      <Copy size={13} />
                    </button>
                    <button
                      className="btn btn-danger"
                      style={{ padding: "7px 9px" }}
                      onClick={() => handleDeleteMultiPort(mp.id)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              ))}
              {(dash?.multi_ports?.length ?? 0) === 0 && (
                <div className="card" style={{ gridColumn: "1 / -1", textAlign: "center", padding: 36, color: "var(--text-muted)" }}>
                  尚未配置多国并发端口。先在「国家线路与节点」导入沙特、迪拜、摩洛哥等国家订阅，再在此绑定 :20001 / :20002 / :20003 即可让爬虫脚本并发跑多国。
                </div>
              )}
            </div>
          </>
        )}

        {tab === "routing" && settings && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">智能分流与远程防污染 DNS</div>
                <div className="page-desc">
                  所有代理域名默认由海外 VPS（或链式住宅出口）远程解析 DNS，彻底避免 TikTok App 黑屏与锁区
                </div>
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
                保存分流规则
              </button>
            </div>

            <div className="card">
              <div className="section-head">
                <div className="section-title">V2rayN 风格自动分流预设（修改即热生效，无需重连）</div>
                <span className="badge emerald mono">
                  内置中国大陆 GeoIP: {dash?.cn_cidr_count ?? 7456} 段 CIDR · 直连 {dash?.direct_hits ?? 0} / 代理 {dash?.proxy_hits ?? 0}
                </span>
              </div>
              <div className="toggle-bar">
                {(
                  [
                    ["bypass_cn", "绕过大陆 (推荐 · 局域网 + 中国 GeoIP/GeoSite 直连，TikTok/海外代理)"],
                    ["global", "全局代理 (仅局域网与 VPS 本身直连)"],
                    ["tik_tok_only", "仅 TikTok / 自定义代理规则 (其余默认直连)"],
                    ["direct", "全部直连 (临时暂停代理放行全部流量)"],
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

            {/* Live Routing Rule Tester */}
            <div className="card">
              <div className="section-head">
                <div className="section-title">
                  <Search size={15} color="#06b6d4" /> 分流命中实时测试器
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  {["www.baidu.com", "webcast.tiktok.com", "183.2.172.185", "1.1.1.1", "www.youtube.com"].map((sample) => (
                    <button
                      key={sample}
                      className="btn"
                      style={{ padding: "3px 8px", fontSize: 11 }}
                      onClick={() => runRouteTest(sample)}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              </div>
              <div style={{ display: "flex", gap: 10 }}>
                <input
                  className="input mono"
                  value={routeTestInput}
                  onChange={(e) => setRouteTestInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && runRouteTest()}
                  placeholder="输入任意域名或 IPv4 测试命中结果，如 www.taobao.com / 114.114.114.114 / tiktok.com"
                />
                <button className="btn btn-cyan" onClick={() => runRouteTest()}>
                  测试分流
                </button>
              </div>
              {routeTestRes && (
                <div style={{ marginTop: 10, display: "flex", alignItems: "center", gap: 10 }}>
                  <span className={`badge ${routeTestRes.action === "direct" ? "emerald" : "cyan"}`}>
                    {routeTestRes.action === "direct" ? "直连 (DIRECT)" : "走代理 (PROXY)"}
                  </span>
                  <span className="mono" style={{ fontWeight: 700 }}>{routeTestRes.input}</span>
                  <span style={{ color: "var(--text-muted)", fontSize: 12.5 }}>→ {routeTestRes.reason}</span>
                </div>
              )}
            </div>

            <div className="form-grid">
              <div className="card field">
                <label>自定义强制代理规则（每行一条：支持 tiktok.com / domain: / full: / keyword: / cidr:）</label>
                <textarea
                  className="textarea mono"
                  value={proxyDomainsText}
                  onChange={(e) => setProxyDomainsText(e.target.value)}
                />
              </div>
              <div className="card field">
                <label>自定义强制直连规则（每行一条：支持 baidu.com / domain: / full: / keyword: / cidr:）</label>
                <textarea
                  className="textarea mono"
                  value={directDomainsText}
                  onChange={(e) => setDirectDomainsText(e.target.value)}
                />
              </div>
            </div>
          </>
        )}

        {tab === "diagnostics" && settings && (
          <>
            <div className="page-header">
              <div>
                <div className="page-title">晚高峰协议预设与实时诊断日志</div>
                <div className="page-desc">
                  可按当前运营商晚高峰 QoS 状况实时热切传输策略（切换瞬间不断连、出口 IP 不变）
                </div>
              </div>
            </div>

            <div className="preset-grid">
              {(
                [
                  [
                    "tiktok_live_priority",
                    "TikTok Live 采集与多机刷播优先 (推荐)",
                    "双引擎自适应 + P0 API/WebSocket 绝对插队优先 + 20% 封顶滑窗 FEC + 4 路 TLS 条带热备",
                  ],
                  [
                    "auto_adaptive",
                    "晚高峰均衡极速",
                    "TurboUDP 主通道硬扛 163 丢包，遇移动/省网 UDP 限速 <200ms 无感切至多路 TLS 条带",
                  ],
                  [
                    "multi_tcp_stealth",
                    "纯多路 TCP 隐匿模式 (免疫 UDP QoS)",
                    "完全关闭 UDP，单流拆包并发跑 6 条轮换 TLS 1.3 连接，突破单会话令牌桶与最严省网 UDP 封锁",
                  ],
                  [
                    "udp_turbo",
                    "极致低延迟 TurboUDP 模式",
                    "纯 QUIC 数据报 + 延迟有界混合 Brutal 控速 + 主动小包 FEC + 丢包触发端口跳跃",
                  ],
                ] as [EngineMode, string, string][]
              ).map(([mode, title, desc]) => (
                <button
                  key={mode}
                  className={`preset-card ${settings.engine_mode === mode ? "active" : ""}`}
                  onClick={() => applyEngineMode(mode, title)}
                >
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>{title}</div>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{desc}</div>
                </button>
              ))}
            </div>

            <div className="card">
              <div className="section-head">
                <div className="section-title">
                  <Sparkles size={15} color="#34d399" /> 版本控制与自动更新（类 v2rayN · 后台静默下载）
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  {upd?.phase === "ready_to_install" && (
                    <button
                      className="btn btn-primary"
                      disabled={installingUpdate}
                      onClick={() => void handleInstallReadyUpdate()}
                    >
                      <Download size={14} /> 立即安装 v{upd.latest_version}
                    </button>
                  )}
                  <button
                    className="btn btn-cyan"
                    disabled={checkingUpdate || upd?.phase === "downloading"}
                    onClick={() => void handleCheckUpdate()}
                  >
                    <RefreshCw size={14} />
                    {checkingUpdate
                      ? "检测中..."
                      : upd?.phase === "downloading"
                        ? "后台静默下载中..."
                        : "立即检查更新"}
                  </button>
                </div>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 12, fontSize: 12.5, color: "var(--text-muted)" }}>
                <span>当前版本：<b className="mono" style={{ color: "var(--text-primary)" }}>v{upd?.current_version ?? "2.1.0"}</b></span>
                <span>运行形态：<b>{upd?.install_kind === "nsis_installed" ? "Windows 安装版（静默覆盖升级）" : "绿色便携版（热替换升级）"}</b></span>
                <span>更新源：<b className="mono">GitHub Releases (lutingliang09-cpu/cathaysialink)</b></span>
                {upd?.latest_version && (
                  <span>远端最新：<b className="mono" style={{ color: "#34d399" }}>v{upd.latest_version}</b></span>
                )}
              </div>
              {upd?.phase === "downloading" && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 12, color: "var(--accent-cyan)", marginBottom: 4 }}>
                    正在经由代理后台静默下载 v{upd.latest_version} ({formatBytes(upd.downloaded_bytes)}
                    {upd.total_bytes > 0 ? ` / ${formatBytes(upd.total_bytes)}` : ""})...
                  </div>
                  <div style={{ height: 6, borderRadius: 99, background: "rgba(148,163,184,0.18)", overflow: "hidden" }}>
                    <div
                      style={{
                        width: `${upd.total_bytes > 0 ? Math.min(100, (upd.downloaded_bytes / upd.total_bytes) * 100) : 35}%`,
                        height: "100%",
                        background: "linear-gradient(90deg, #06b6d4, #10b981)",
                      }}
                    />
                  </div>
                </div>
              )}
              {upd?.error && (
                <div style={{ marginTop: 8, fontSize: 12, color: "#f87171" }}>{upd.error}</div>
              )}
              {upd?.release_notes && (
                <div
                  style={{
                    marginTop: 10,
                    padding: "8px 10px",
                    borderRadius: 8,
                    background: "var(--bg-elevated)",
                    fontSize: 12,
                    color: "var(--text-muted)",
                    whiteSpace: "pre-wrap",
                    maxHeight: 110,
                    overflowY: "auto",
                  }}
                >
                  {upd.release_notes}
                </div>
              )}
            </div>

            <div className="card">
              <div className="section-title" style={{ marginBottom: 12 }}>窗口与托盘行为（类 V2rayN 后台常驻 · 托盘瞬退）</div>
              <div className="toggle-bar" style={{ marginBottom: 14 }}>
                <button
                  className={`toggle-chip ${settings.close_to_tray ? "on" : ""}`}
                  onClick={() => updateSettings({ close_to_tray: !settings.close_to_tray })}
                >
                  <Minimize2 size={14} /> 点击关闭 (×) 最小化到托盘 {settings.close_to_tray ? "已开启" : "关闭"}
                </button>
                <button
                  className={`toggle-chip ${settings.minimize_to_tray ? "on" : ""}`}
                  onClick={() => updateSettings({ minimize_to_tray: !settings.minimize_to_tray })}
                >
                  <Minimize2 size={14} /> 点击最小化 (_) 隐藏到托盘 {settings.minimize_to_tray ? "已开启" : "关闭"}
                </button>
              </div>
              <div className="form-grid">
                <div className="field">
                  <label>本地混合代理端口 (HTTP + SOCKS5)</label>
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
                  <label>局域网 Shadowrocket 接入地址</label>
                  <input
                    className="input mono"
                    readOnly
                    value={`${dash?.shadowrocket_lan.lan_ip ?? "127.0.0.1"}:${settings.local_port}`}
                  />
                </div>
              </div>
            </div>

            <div className="card">
              <div className="section-head">
                <div>
                  <div className="section-title">
                    <Terminal size={15} /> 实时引擎日志 ({dash?.recent_logs.length ?? 0} 条)
                  </div>
                  {dash?.log_dir && (
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 3 }}>
                      落盘目录：{dash.log_dir}
                    </div>
                  )}
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    className="btn"
                    style={{ padding: "6px 10px", fontSize: 12 }}
                    onClick={async () => {
                      if (!isTauri()) return;
                      try {
                        await invoke<string>("open_log_dir");
                      } catch (e) {
                        notify(`打开日志目录失败: ${String(e)}`);
                      }
                    }}
                  >
                    <FolderOpen size={13} /> 打开日志目录
                  </button>
                  <button
                    className="btn btn-cyan"
                    style={{ padding: "6px 10px", fontSize: 12 }}
                    onClick={async () => {
                      if (!isTauri()) return;
                      try {
                        const out = await invoke<string>("export_diagnostic_bundle");
                        notify(`诊断包已导出: ${out}`);
                      } catch (e) {
                        notify(`导出诊断包失败: ${String(e)}`);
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
          </>
        )}
      </main>

      {showQr && dash && (
        <QrModal
          info={dash.shadowrocket_lan}
          lanEnabled={Boolean(settings?.lan_share && dash.running)}
          lanDevices={dash.lan_devices}
          onAllowFirewall={async () => {
            if (!isTauri()) return;
            try {
              const msg = await invoke<string>("allow_lan_firewall");
              notify(msg);
              await refreshAll();
            } catch (e) {
              notify(`防火墙放行失败: ${e}`);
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
