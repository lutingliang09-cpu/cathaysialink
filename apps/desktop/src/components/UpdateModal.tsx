import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Download, RefreshCw, ShieldCheck } from "lucide-react";
import type { UpdateStatusSnapshot } from "../types";

interface Props {
  status: UpdateStatusSnapshot;
  installing: boolean;
  onInstallNow: () => Promise<void>;
}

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
      style={{ zIndex: 9999, background: "rgba(5, 10, 22, 0.84)", backdropFilter: "blur(6px)" }}
    >
      <div
        className="modal-box"
        style={{
          maxWidth: 450,
          border: "1px solid rgba(245, 158, 11, 0.45)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div
            style={{
              width: 34,
              height: 34,
              borderRadius: 9,
              background: "rgba(245, 158, 11, 0.14)",
              color: "#fbbf24",
              display: "grid",
              placeItems: "center",
              flexShrink: 0,
            }}
          >
            <AlertTriangle size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>需要更新客户端</div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
              当前 <span className="mono">v{status.current_version}</span> → 新版{" "}
              <span className="mono" style={{ color: "var(--accent)", fontWeight: 700 }}>
                v{targetVer}
              </span>
              {status.min_required_version && `（最低要求 v${status.min_required_version}）`}
            </div>
          </div>
        </div>

        <div
          className="badge emerald"
          style={{ borderRadius: 8, padding: "7px 10px", display: "flex", alignItems: "center", gap: 7 }}
        >
          <ShieldCheck size={14} />
          安装包已下载并通过 SHA-256 校验，可立即安装。
        </div>

        {status.release_notes && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border)",
              maxHeight: 150,
              overflowY: "auto",
              whiteSpace: "pre-wrap",
              fontSize: 12,
              lineHeight: 1.55,
              color: "var(--text-muted)",
            }}
          >
            {status.release_notes}
          </div>
        )}

        <div
          style={{
            height: 5,
            borderRadius: 99,
            background: "rgba(148,163,184,0.18)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              width: `${Math.max(0, Math.min(100, (countdown / 15) * 100))}%`,
              height: "100%",
              background: "var(--accent)",
              transition: "width 0.9s linear",
            }}
          />
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            {installing ? "正在安装更新并重启..." : `${countdown} 秒后自动安装`}
          </span>
          <button
            className="btn btn-primary"
            disabled={installing}
            onClick={() => void onInstallNow()}
          >
            {installing ? <RefreshCw size={14} /> : <Download size={14} />}
            {installing ? "安装中" : "立即安装"}
          </button>
        </div>
      </div>
    </div>
  );
};
