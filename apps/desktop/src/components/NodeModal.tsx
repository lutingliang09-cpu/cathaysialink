import React, { useState } from "react";
import { X } from "lucide-react";
import type { NodeConfig } from "../types";

interface Props {
  initial: NodeConfig | null;
  onSave: (node: NodeConfig) => void;
  onClose: () => void;
}

export const NodeModal: React.FC<Props> = ({ initial, onSave, onClose }) => {
  const [name, setName] = useState(initial?.name ?? "VPS-TikTok-晚高峰");
  const [host, setHost] = useState(initial?.server_host ?? "");
  const [tcpPort, setTcpPort] = useState(String(initial?.tcp_port ?? 443));
  const [udpPort, setUdpPort] = useState(String(initial?.udp_port ?? 8443));
  const [psk, setPsk] = useState(initial?.psk ?? "");
  const [camoType, setCamoType] = useState<"borrow_decoy" | "own_cert">(
    initial?.camouflage.type ?? "borrow_decoy"
  );
  const [decoyHost, setDecoyHost] = useState(
    initial?.camouflage.type === "borrow_decoy"
      ? initial.camouflage.decoy_host
      : "www.microsoft.com:443"
  );
  const [certPin, setCertPin] = useState(
    initial?.camouflage.type === "borrow_decoy"
      ? initial.camouflage.udp_cert_pin_sha256 ?? ""
      : ""
  );
  const [ownDomain, setOwnDomain] = useState(
    initial?.camouflage.type === "own_cert" ? initial.camouflage.domain : ""
  );
  const [hopStr, setHopStr] = useState(
    initial?.tuning.udp_hop_range
      ? `${initial.tuning.udp_hop_range[0]}-${initial.tuning.udp_hop_range[1]}`
      : "30000-40000"
  );
  const [stripes, setStripes] = useState(String(initial?.tuning.tcp_stripe_count ?? 4));
  const [bwMbps, setBwMbps] = useState(
    String(Math.round(((initial?.tuning.congestion.target_bps ?? 25_000_000) * 8) / 1_000_000))
  );
  const [regionTag, setRegionTag] = useState(initial?.region_tag ?? "US-Residential");

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!host.trim() || !psk.trim()) return;
    let udp_hop_range: [number, number] | null = null;
    const parts = hopStr.trim().split("-");
    if (parts.length === 2) {
      const a = Number(parts[0]);
      const b = Number(parts[1]);
      if (a > 0 && b > a && b <= 65535) udp_hop_range = [a, b];
    }

    const node: NodeConfig = {
      id: initial?.id ?? `node-${Date.now().toString(36)}`,
      name: name.trim() || host.trim(),
      server_host: host.trim(),
      tcp_port: Number(tcpPort) || 443,
      udp_port: Number(udpPort) || 8443,
      psk: psk.trim(),
      camouflage:
        camoType === "own_cert"
          ? { type: "own_cert", domain: ownDomain.trim() || host.trim() }
          : {
              type: "borrow_decoy",
              decoy_host: decoyHost.trim() || "www.microsoft.com:443",
              udp_cert_pin_sha256: certPin.trim() ? certPin.trim() : null,
            },
      tuning: {
        engine_mode: initial?.tuning.engine_mode ?? "tiktok_live_priority",
        tcp_stripe_count: Math.min(8, Math.max(1, Number(stripes) || 4)),
        tcp_rotate_mb: 150,
        tcp_rotate_secs: 480,
        anytls_padding: true,
        tail_hedging: true,
        udp_hop_range,
        udp_hop_interval_secs: 600,
        congestion: {
          target_bps: Math.round(((Number(bwMbps) || 200) * 1_000_000) / 8),
          max_brutal_multiplier: 1.55,
          queue_delay_threshold_ms: 85,
          qos_loss_threshold: 0.45,
          qos_trigger_ms: 1500,
        },
        fec: {
          enabled: true,
          max_redundancy: 0.2,
          min_loss_trigger: 0.01,
          window_size: 10,
          protect_p0_proactively: true,
        },
      },
      region_tag: regionTag.trim() || null,
    };
    onSave(node);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form className="modal-box" onClick={(e) => e.stopPropagation()} onSubmit={handleSubmit}>
        <div className="section-head" style={{ marginBottom: 0 }}>
          <div className="section-title">{initial ? "编辑节点配置" : "手动添加 LocaProto 节点"}</div>
          <button type="button" className="btn" style={{ padding: "5px 8px" }} onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <div className="form-grid">
          <div className="field">
            <label>节点备注名称</label>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="field">
            <label>地区 / 落地标签</label>
            <input className="input" value={regionTag} onChange={(e) => setRegionTag(e.target.value)} />
          </div>
          <div className="field">
            <label>VPS 服务器地址 (IP 或域名)</label>
            <input className="input mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="203.0.113.10" required />
          </div>
          <div className="field">
            <label>共享密钥 (PSK)</label>
            <input className="input mono" value={psk} onChange={(e) => setPsk(e.target.value)} placeholder="由 loca-ctl 生成" required />
          </div>
          <div className="field">
            <label>TCP 伪装端口</label>
            <input className="input mono" type="number" value={tcpPort} onChange={(e) => setTcpPort(e.target.value)} />
          </div>
          <div className="field">
            <label>UDP / QUIC 主端口</label>
            <input className="input mono" type="number" value={udpPort} onChange={(e) => setUdpPort(e.target.value)} />
          </div>
        </div>

        <div className="field">
          <label>TLS 伪装与证书模式</label>
          <select
            className="select"
            value={camoType}
            onChange={(e) => setCamoType(e.target.value as "borrow_decoy" | "own_cert")}
          >
            <option value="borrow_decoy">免域名借壳伪装 (ShadowTLSv3 真实握手透传 + UDP 指纹绑定)</option>
            <option value="own_cert">自有域名真证书 (Cloudflare / Let's Encrypt 90天证书)</option>
          </select>
        </div>

        {camoType === "borrow_decoy" ? (
          <div className="form-grid">
            <div className="field">
              <label>借壳目标网站</label>
              <input className="input mono" value={decoyHost} onChange={(e) => setDecoyHost(e.target.value)} />
            </div>
            <div className="field">
              <label>UDP 证书 SHA-256 指纹 (可选)</label>
              <input className="input mono" value={certPin} onChange={(e) => setCertPin(e.target.value)} placeholder="自动匹配或留空" />
            </div>
          </div>
        ) : (
          <div className="field">
            <label>证书匹配域名 (SNI)</label>
            <input className="input mono" value={ownDomain} onChange={(e) => setOwnDomain(e.target.value)} placeholder="proxy.yourdomain.com" />
          </div>
        )}

        <div className="form-grid">
          <div className="field">
            <label>UDP 端口跳跃区间 (留空关闭)</label>
            <input className="input mono" value={hopStr} onChange={(e) => setHopStr(e.target.value)} placeholder="30000-40000" />
          </div>
          <div className="field">
            <label>TCP 并发条带数 (2~8) / 带宽上限 Mbps</label>
            <div style={{ display: "flex", gap: 8 }}>
              <input className="input mono" type="number" min={1} max={8} value={stripes} onChange={(e) => setStripes(e.target.value)} />
              <input className="input mono" type="number" min={10} max={2000} value={bwMbps} onChange={(e) => setBwMbps(e.target.value)} />
            </div>
          </div>
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 4 }}>
          <button type="button" className="btn" onClick={onClose}>取消</button>
          <button type="submit" className="btn btn-primary">保存节点</button>
        </div>
      </form>
    </div>
  );
};
