import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Download, RefreshCw, ShieldCheck } from "lucide-react";
import type { UpdateStatusSnapshot } from "../types";

interface Props {
  status: UpdateStatusSnapshot;
  installing: boolean;
  onInstallNow: () => Promise<void>;
}

/**
 * Non-dismissible Forced Update modal shown ONLY AFTER the new installer has been
 * silently downloaded & SHA-256 verified in the background (0-second wait to install!).
 */
export const ForcedUpdateModal: React.FC<Props> = ({ status, installing, onInstallNow }) => {
  const [countdown, setCountdown] = useState(15);
  const installRef = useRef(onInstallNow);
  useEffect(() => {
    installRef.current = onInstallNow;
  }, [onInstallNow]);

  useEffect(() => {
    if (installing) return;
    const timer = window.setInterval(() => {
      setCountdown((prev) => {
        if (prev <= 1) {
          window.clearInterval(timer);
          void installRef.current();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [installing]);

  const targetVer = status.latest_version ?? "新版";

  return (
    <div
      className="modal-backdrop"
      style={{ zIndex: 9999, background: "rgba(5, 10, 22, 0.86)", backdropFilter: "blur(6px)" }}
    >
      <div
        className="modal-box"
        style={{
          maxWidth: 480,
          border: "1px solid rgba(245, 158, 11, 0.55)",
          boxShadow: "0 28px 80px rgba(0, 0, 0, 0.65)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 10,
              background: "rgba(245, 158, 11, 0.16)",
              color: "#fbbf24",
              display: "grid",
              placeItems: "center",
              flexShrink: 0,
            }}
          >
            <AlertTriangle size={20} />
          </div>
          <div>
            <div style={{ fontWeight: 800, fontSize: 16 }}>
              CathaysiaLink 强制安全 / 协议更新
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              当前版本 <span className="mono">v{status.current_version}</span> → 新版{" "}
              <span className="mono" style={{ color: "#34d399", fontWeight: 700 }}>
                v{targetVer}
              </span>
              {status.min_required_version && `（最低要求 v${status.min_required_version}）`}
            </div>
          </div>
        </div>

        <div
          className="badge green"
          style={{ borderRadius: 10, padding: "8px 12px", display: "flex", alignItems: "center", gap: 8 }}
        >
          <ShieldCheck size={15} />
          新版本安装包已在后台静默下载并通过 SHA-256 完整性校验，点击即可 0 秒进入自动安装并重启！
        </div>

        {status.release_notes && (
          <div
            className="card"
            style={{
              padding: "10px 12px",
              background: "var(--bg-elevated)",
              maxHeight: 160,
              overflowY: "auto",
              whiteSpace: "pre-wrap",
              fontSize: 12.5,
              lineHeight: 1.6,
              color: "var(--text-muted)",
            }}
          >
            {status.release_notes}
          </div>
        )}

        <div
          style={{
            height: 6,
            borderRadius: 99,
            background: "rgba(148,163,184,0.18)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              width: `${Math.max(0, Math.min(100, (countdown / 15) * 100))}%`,
              height: "100%",
              background: "linear-gradient(90deg, #f59e0b, #10b981)",
              transition: "width 0.9s linear",
            }}
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            {installing
              ? "正在退出并静默覆盖安装，完成后自动重新打开..."
              : `程序将在 ${countdown} 秒后自动执行更新安装`}
          </span>
          <button
            className="btn btn-primary"
            disabled={installing}
            onClick={() => void onInstallNow()}
          >
            {installing ? <RefreshCw size={14} /> : <Download size={14} />}
            {installing ? "安装中..." : "立即安装并重启"}
          </button>
        </div>
      </div>
    </div>
  );
};
