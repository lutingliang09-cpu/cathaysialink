import React, { useState } from "react";
import { X } from "lucide-react";
import type { NodeConfig } from "../types";

interface Props {
  initial: NodeConfig | null;
  onSave: (node: NodeConfig) => void;
  onClose: () => void;
}

export const NodeModal: React.FC<Props> = ({ initial, onSave, onClose }) => {
  const [name, setName] = useState(initial?.name ?? "自建节点");
  const [host, setHost] = useState(initial?.server_host ?? "");
  const [tcpPort, setTcpPort] = useState(String(initial?.tcp_port ?? 443));
  const [udpPort, setUdpPort] = useState(String(initial?.udp_port ?? 443));
  const [psk, setPsk] = useState(initial?.psk ?? "");
  const [camoType, setCamoType] = useState<"own_cert" | "borrow_decoy">(
    initial?.camouflage.type ?? "own_cert"
  );
  const [ownDomain, setOwnDomain] = useState(
    initial?.camouflage.type === "own_cert" ? initial.camouflage.domain : ""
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
  const [hopStr, setHopStr] = useState(
    initial?.tuning.udp_hop_range
      ? `${initial.tuning.udp_hop_range[0]}-${initial.tuning.udp_hop_range[1]}`
      : "30000-39999"
  );
  const [udpObfs, setUdpObfs] = useState<boolean>(initial?.tuning.udp_obfs ?? true);
  const [udpObfsKey, setUdpObfsKey] = useState<string>(initial?.tuning.udp_obfs_key ?? "");
  const [ctrlEndpoint, setCtrlEndpoint] = useState<string>(
    initial?.tuning.asymmetric_control_endpoint ?? ""
  );
  const [stripes, setStripes] = useState(String(initial?.tuning.tcp_stripe_count ?? 4));
  const [bwMbps, setBwMbps] = useState(
    String(Math.round(((initial?.tuning.congestion.target_bps ?? 25_000_000) * 8) / 1_000_000))
  );
  const [regionTag, setRegionTag] = useState(initial?.region_tag ?? "");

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
      udp_port: Number(udpPort) || 443,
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
        engine_mode: initial?.tuning.engine_mode ?? "tik_tok_live_priority",
        tcp_stripe_count: Math.min(8, Math.max(1, Number(stripes) || 4)),
        tcp_rotate_mb: 150,
        tcp_rotate_secs: 480,
        anytls_padding: true,
        tail_hedging: true,
        udp_hop_range,
        udp_hop_interval_secs: 600,
        udp_obfs: udpObfs,
        udp_obfs_key: udpObfsKey.trim() ? udpObfsKey.trim() : null,
        asymmetric_control_endpoint: ctrlEndpoint.trim() ? ctrlEndpoint.trim() : null,
        congestion: {
          target_bps: Math.round(((Number(bwMbps) || 200) * 1_000_000) / 8),
          max_brutal_multiplier: 1.55,
          queue_delay_threshold_ms: 65,
          qos_loss_threshold: 0.55,
          qos_trigger_ms: 1500,
        },
        fec: {
          enabled: true,
          max_redundancy: 0.25,
          min_loss_trigger: 0.008,
          window_size: 12,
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
          <div className="section-title">{initial ? "编辑节点" : "添加节点"}</div>
          <button type="button" className="btn" style={{ padding: "5px 8px" }} onClick={onClose}>
            <X size={15} />
          </button>
        </div>

        <div className="form-grid">
          <div className="field">
            <label>名称</label>
            <input className="input" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="field">
            <label>地区标签（可选）</label>
            <input className="input" value={regionTag} onChange={(e) => setRegionTag(e.target.value)} placeholder="DE / SG / US" />
          </div>
          <div className="field">
            <label>服务器地址（域名或 IP）</label>
            <input className="input mono" value={host} onChange={(e) => setHost(e.target.value)} placeholder="node.example.com" required />
          </div>
          <div className="field">
            <label>密钥 (PSK)</label>
            <input className="input mono" value={psk} onChange={(e) => setPsk(e.target.value)} placeholder="服务端生成的密钥" required />
          </div>
          <div className="field">
            <label>TCP 端口</label>
            <input className="input mono" type="number" value={tcpPort} onChange={(e) => setTcpPort(e.target.value)} />
          </div>
          <div className="field">
            <label>UDP 端口</label>
            <input className="input mono" type="number" value={udpPort} onChange={(e) => setUdpPort(e.target.value)} />
          </div>
        </div>

        <div className="field">
          <label>TLS 模式</label>
          <select
            className="select"
            value={camoType}
            onChange={(e) => setCamoType(e.target.value as "own_cert" | "borrow_decoy")}
          >
            <option value="own_cert">自有域名证书（推荐 · 标准 TLS 1.3）</option>
            <option value="borrow_decoy">无域名伪装（借壳握手回退）</option>
          </select>
        </div>

        {camoType === "own_cert" ? (
          <div className="field">
            <label>证书域名 (SNI)</label>
            <input className="input mono" value={ownDomain} onChange={(e) => setOwnDomain(e.target.value)} placeholder="node.example.com" />
          </div>
        ) : (
          <div className="form-grid">
            <div className="field">
              <label>伪装目标站点</label>
              <input className="input mono" value={decoyHost} onChange={(e) => setDecoyHost(e.target.value)} />
            </div>
            <div className="field">
              <label>UDP 证书指纹 (SHA-256，可选)</label>
              <input className="input mono" value={certPin} onChange={(e) => setCertPin(e.target.value)} placeholder="留空自动协商" />
            </div>
          </div>
        )}

        <div className="form-grid">
          <div className="field">
            <label>UDP 端口跳跃（留空关闭）</label>
            <input className="input mono" value={hopStr} onChange={(e) => setHopStr(e.target.value)} placeholder="30000-39999" />
          </div>
          <div className="field">
            <label>TCP 并发连接 / 带宽上限 (Mbps)</label>
            <div style={{ display: "flex", gap: 8 }}>
              <input className="input mono" type="number" min={1} max={8} value={stripes} onChange={(e) => setStripes(e.target.value)} />
              <input className="input mono" type="number" min={10} max={2000} value={bwMbps} onChange={(e) => setBwMbps(e.target.value)} />
            </div>
          </div>
        </div>

        <div className="form-grid">
          <div className="field">
            <label>UDP 传输层混淆</label>
            <button
              type="button"
              className={`toggle-chip ${udpObfs ? "on" : ""}`}
              style={{ justifyContent: "center" }}
              onClick={() => setUdpObfs(!udpObfs)}
            >
              {udpObfs ? "已开启" : "已关闭"}
            </button>
          </div>
          <div className="field">
            <label>混淆密钥（留空跟随 PSK）</label>
            <input
              className="input mono"
              value={udpObfsKey}
              onChange={(e) => setUdpObfsKey(e.target.value)}
              disabled={!udpObfs}
              placeholder="可选"
            />
          </div>
        </div>

        <div className="field">
          <label>控制上行中转端点（双机上下行分离，可选）</label>
          <input
            className="input mono"
            value={ctrlEndpoint}
            onChange={(e) => setCtrlEndpoint(e.target.value)}
            placeholder="留空单机直连，例如 cn2.example.com:443"
          />
        </div>

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 4 }}>
          <button type="button" className="btn" onClick={onClose}>取消</button>
          <button type="submit" className="btn btn-primary">保存</button>
        </div>
      </form>
    </div>
  );
};
