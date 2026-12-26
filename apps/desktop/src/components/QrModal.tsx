import React, { useState } from "react";
import { CheckCircle2, Copy, ShieldCheck, Smartphone, Wifi, X } from "lucide-react";
import type { LanDeviceSnapshot, ShadowrocketLanInfo } from "../types";

interface Props {
  info: ShadowrocketLanInfo;
  lanEnabled: boolean;
  lanDevices: LanDeviceSnapshot[];
  onAllowFirewall: () => Promise<void>;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export const QrModal: React.FC<Props> = ({
  info,
  lanEnabled,
  lanDevices,
  onAllowFirewall,
  onClose,
  onCopy,
}) => {
  const [proto, setProto] = useState<"http" | "socks5">("http");
  const [fwBusy, setFwBusy] = useState(false);

  const activeSvg = proto === "http" ? info.http_qr_svg : info.qr_svg;
  const activeSummary = proto === "http" ? info.http_manual_summary : info.manual_summary;
  const activeUri = proto === "http" ? info.http_uri : info.socks5_uri;

  async function handleFw() {
    setFwBusy(true);
    try {
      await onAllowFirewall();
    } finally {
      setFwBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-box"
        style={{ gap: 11, padding: "16px 20px", maxWidth: 460 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="section-head" style={{ marginBottom: 0 }}>
          <div className="section-title">
            <Smartphone size={17} color="#06b6d4" />
            企业手机端 Shadowrocket 一键扫码接入
          </div>
          <button className="btn" style={{ padding: "5px 8px" }} onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        {!lanEnabled && (
          <div className="badge amber" style={{ borderRadius: 10, padding: "7px 10px" }}>
            提示：请先打开总控台「局域网共享」并连接节点！
          </div>
        )}

        <div style={{ display: "flex", gap: 8 }}>
          <button
            className={`btn ${proto === "http" ? "btn-cyan" : ""}`}
            style={{ flex: 1, justifyContent: "center", padding: "7px 10px", fontSize: 12.5 }}
            onClick={() => setProto("http")}
          >
            HTTP 代理（推荐 · 刷 TikTok 最稳）
          </button>
          <button
            className={`btn ${proto === "socks5" ? "btn-cyan" : ""}`}
            style={{ flex: 1, justifyContent: "center", padding: "7px 10px", fontSize: 12.5 }}
            onClick={() => setProto("socks5")}
          >
            SOCKS5 代理（含远程 DNS）
          </button>
        </div>

        <div
          className="qr-frame"
          style={{ padding: 10, width: 204, height: 204 }}
          dangerouslySetInnerHTML={{ __html: activeSvg }}
        />

        <div className="card" style={{ padding: "10px 12px", background: "var(--bg-elevated)" }}>
          <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 3 }}>
            {proto === "http"
              ? "单端口 HTTP 隧道（免 UDP 阻断、走 HTTP/2 防 TikTok 断流与串 IP）"
              : "SOCKS5 协议（自动拦截 QUIC UDP:443 并走住宅 DNS-over-TCP 零泄露）"}
          </div>
          <div className="mono" style={{ fontWeight: 700, fontSize: 13 }}>
            {activeSummary}
          </div>
        </div>

        {lanDevices.length > 0 ? (
          <div
            className="badge green"
            style={{ borderRadius: 10, padding: "7px 10px", display: "flex", alignItems: "center", gap: 8 }}
          >
            <CheckCircle2 size={15} />
            已连通 {lanDevices.length} 台手机：
            {lanDevices.map((d) => `${d.ip} (${d.connections} 连接)`).join(" · ")}
          </div>
        ) : (
          <div
            className="card"
            style={{
              padding: "9px 12px",
              background: "rgba(245, 158, 11, 0.08)",
              border: "1px solid rgba(245, 158, 11, 0.28)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
            }}
          >
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", lineHeight: 1.45 }}>
              <Wifi size={13} style={{ verticalAlign: "-2px", marginRight: 4 }} />
              尚未检测到手机接入：Windows「公用 Wi-Fi」默认拦截局域网入站，请先点右侧一键放行防火墙（弹出 UAC 点「是」）。
            </div>
            <button
              className="btn btn-primary"
              style={{ whiteSpace: "nowrap", padding: "6px 10px", fontSize: 12 }}
              disabled={fwBusy}
              onClick={handleFw}
            >
              <ShieldCheck size={14} /> {fwBusy ? "放行中..." : "放行防火墙"}
            </button>
          </div>
        )}

        <div style={{ fontSize: 12, color: "var(--text-muted)", lineHeight: 1.55 }}>
          <b>3 步接入：</b>1. 确保手机与电脑在同一 Wi-Fi 网段（如 192.168.1.x）并点上方「放行防火墙」；
          2. Shadowrocket 左上角扫码；3. 选中节点点「连通性测试」见绿色毫秒数后开开关即可。
        </div>

        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button
            className="btn"
            style={{ padding: "7px 11px", fontSize: 12.5 }}
            disabled={fwBusy}
            onClick={handleFw}
          >
            <ShieldCheck size={14} /> 放行 Windows 防火墙
          </button>
          <button
            className="btn btn-cyan"
            style={{ padding: "7px 11px", fontSize: 12.5 }}
            onClick={() =>
              onCopy(
                activeUri,
                proto === "http" ? "Shadowrocket HTTP 链接" : "Shadowrocket SOCKS5 链接",
              )
            }
          >
            <Copy size={14} /> 复制当前链接
          </button>
        </div>
      </div>
    </div>
  );
};
