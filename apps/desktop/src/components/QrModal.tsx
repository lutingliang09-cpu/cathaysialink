import React, { useState } from "react";
import { CheckCircle2, Copy, QrCode, ShieldCheck, Wifi, X } from "lucide-react";
import type { LanDeviceSnapshot, ShadowrocketLanInfo } from "../types";

interface Props {
  info: ShadowrocketLanInfo;
  lanEnabled: boolean;
  lanDevices: LanDeviceSnapshot[];
  directVlessUri?: string | null;
  directHy2Uri?: string | null;
  onAllowFirewall: () => Promise<void>;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export const QrModal: React.FC<Props> = ({
  info,
  lanEnabled,
  lanDevices,
  directVlessUri,
  directHy2Uri,
  onAllowFirewall,
  onClose,
  onCopy,
}) => {
  const [proto, setProto] = useState<"http" | "socks5" | "direct">("http");
  const [fwBusy, setFwBusy] = useState(false);

  const hasDirect = Boolean(directVlessUri || directHy2Uri);
  const effectiveProto = proto === "direct" && !hasDirect ? "http" : proto;
  const activeSvg = effectiveProto === "http" ? info.http_qr_svg : info.qr_svg;
  const activeSummary = effectiveProto === "http" ? info.http_manual_summary : info.manual_summary;
  const activeUri = effectiveProto === "http" ? info.http_uri : info.socks5_uri;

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
        style={{ maxWidth: 440 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="section-head" style={{ marginBottom: 0 }}>
          <div className="section-title">
            <QrCode size={16} color="var(--accent-cyan)" />
            局域网共享与移动接入
          </div>
          <button className="btn" style={{ padding: "5px 8px" }} onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <div style={{ display: "flex", gap: 6 }}>
          <button
            className={`btn ${effectiveProto === "http" ? "btn-cyan" : ""}`}
            style={{ flex: 1, padding: "7px 8px" }}
            onClick={() => setProto("http")}
          >
            HTTP 代理
          </button>
          <button
            className={`btn ${effectiveProto === "socks5" ? "btn-cyan" : ""}`}
            style={{ flex: 1, padding: "7px 8px" }}
            onClick={() => setProto("socks5")}
          >
            SOCKS5 代理
          </button>
          {hasDirect && (
            <button
              className={`btn ${effectiveProto === "direct" ? "btn-cyan" : ""}`}
              style={{ flex: 1, padding: "7px 8px" }}
              onClick={() => setProto("direct")}
            >
              直连节点
            </button>
          )}
        </div>

        {effectiveProto !== "direct" ? (
          <>
            {!lanEnabled && (
              <div className="badge amber" style={{ borderRadius: 8, padding: "7px 10px" }}>
                需先开启首页「局域网共享」并启动连接
              </div>
            )}

            <div
              className="qr-frame"
              dangerouslySetInnerHTML={{ __html: activeSvg }}
            />

            <div className="card" style={{ padding: "10px 12px", background: "var(--bg-elevated)", boxShadow: "none" }}>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 3 }}>
                {effectiveProto === "http"
                  ? "单端口 HTTP 隧道，适用 Shadowrocket / Happ 等客户端"
                  : "SOCKS5 协议，支持远程 DNS 解析"}
              </div>
              <div className="mono" style={{ fontWeight: 700, fontSize: 12.5 }}>
                {activeSummary}
              </div>
            </div>

            {lanDevices.length > 0 ? (
              <div
                className="badge emerald"
                style={{ borderRadius: 8, padding: "7px 10px", display: "flex", alignItems: "center", gap: 7 }}
              >
                <CheckCircle2 size={14} />
                已接入 {lanDevices.length} 台设备：
                {lanDevices.map((d) => `${d.ip} (${d.connections})`).join(" · ")}
              </div>
            ) : (
              <div
                style={{
                  padding: "8px 12px",
                  borderRadius: 9,
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border)",
                  fontSize: 12,
                  color: "var(--text-muted)",
                }}
              >
                <Wifi size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
                同网段设备无法连接时，可先点击下方「放行防火墙」。
              </div>
            )}

            <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
              <button
                className="btn"
                disabled={fwBusy}
                onClick={handleFw}
              >
                <ShieldCheck size={14} /> {fwBusy ? "处理中" : "放行防火墙"}
              </button>
              <button
                className="btn btn-cyan"
                onClick={() =>
                  onCopy(activeUri, effectiveProto === "http" ? "HTTP 链接" : "SOCKS5 链接")
                }
              >
                <Copy size={14} /> 复制链接
              </button>
            </div>
          </>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              跨网段或离开局域网时，可将当前线路的直连节点导入 Shadowrocket / Happ 使用。
            </div>
            {directVlessUri && (
              <div className="card" style={{ padding: "10px 12px", background: "var(--bg-elevated)", boxShadow: "none" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
                  <span style={{ fontWeight: 600, fontSize: 12.5 }}>VLESS (XHTTP + REALITY)</span>
                  <button
                    className="btn btn-cyan"
                    style={{ padding: "5px 10px" }}
                    onClick={() => onCopy(directVlessUri, "VLESS 节点链接")}
                  >
                    <Copy size={13} /> 复制
                  </button>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", wordBreak: "break-all" }}>
                  {directVlessUri.slice(0, 72)}...
                </div>
              </div>
            )}
            {directHy2Uri && (
              <div className="card" style={{ padding: "10px 12px", background: "var(--bg-elevated)", boxShadow: "none" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
                  <span style={{ fontWeight: 600, fontSize: 12.5 }}>Hysteria2 (UDP 端口跳跃)</span>
                  <button
                    className="btn btn-cyan"
                    style={{ padding: "5px 10px" }}
                    onClick={() => onCopy(directHy2Uri, "Hysteria2 节点链接")}
                  >
                    <Copy size={13} /> 复制
                  </button>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)", wordBreak: "break-all" }}>
                  {directHy2Uri.slice(0, 72)}...
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
