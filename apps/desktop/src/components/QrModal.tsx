import React from "react";
import { Copy, Smartphone, X } from "lucide-react";
import type { ShadowrocketLanInfo } from "../types";

interface Props {
  info: ShadowrocketLanInfo;
  lanEnabled: boolean;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export const QrModal: React.FC<Props> = ({ info, lanEnabled, onClose, onCopy }) => {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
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
          <div className="badge amber" style={{ borderRadius: 10, padding: "8px 12px" }}>
            提示：请先打开总控台「局域网代理共享」并启动连接，手机即可扫描接入！
          </div>
        )}

        <div
          className="qr-frame"
          dangerouslySetInnerHTML={{ __html: info.qr_svg }}
        />

        <div className="card" style={{ padding: "12px 14px", background: "var(--bg-elevated)" }}>
          <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 4 }}>
            手动配置参数（同一办公室 Wi-Fi 下 0 丢包直连本机 PC）
          </div>
          <div className="mono" style={{ fontWeight: 700, fontSize: 13.5 }}>
            {info.manual_summary}
          </div>
        </div>

        <div style={{ fontSize: 12.5, color: "var(--text-muted)", lineHeight: 1.65 }}>
          <b>使用步骤：</b>
          <br />
          1. 确保企业 iPhone 与当前 Windows 电脑连在<b>同一局域网 / Wi-Fi</b>；
          <br />
          2. 打开手机 <b>Shadowrocket</b> → 点击左上角扫码图标扫描上方二维码；
          <br />
          3. 选中导入的 <span className="mono">LocaProxy-LAN</span> 节点并开启代理，手机刷 TikTok 直播即可自动享受自研双引擎抗丢包加速与固定住宅出口 IP！
        </div>

        <div style={{ display: "flex", gap: 10, justifyContent: "flex-end" }}>
          <button
            className="btn btn-cyan"
            onClick={() => onCopy(info.socks5_uri, "Shadowrocket SOCKS5 链接")}
          >
            <Copy size={14} /> 复制 SOCKS5 链接
          </button>
          <button
            className="btn"
            onClick={() => onCopy(info.http_uri, "Shadowrocket HTTP 链接")}
          >
            <Copy size={14} /> 复制 HTTP 链接
          </button>
        </div>
      </div>
    </div>
  );
};
