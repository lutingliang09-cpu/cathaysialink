export type EngineMode =
  | "auto_adaptive"
  | "tik_tok_live_priority"
  | "multi_tcp_stealth"
  | "udp_turbo";

export type RoutingPreset = "bypass_cn" | "global" | "tik_tok_only" | "direct";

export type CamouflageMode =
  | {
      type: "borrow_decoy";
      decoy_host: string;
      udp_cert_pin_sha256: string | null;
    }
  | {
      type: "own_cert";
      domain: string;
    };

export interface CongestionConfig {
  target_bps: number;
  max_brutal_multiplier: number;
  queue_delay_threshold_ms: number;
  qos_loss_threshold: number;
  qos_trigger_ms: number;
}

export interface AdaptiveFecConfig {
  enabled: boolean;
  max_redundancy: number;
  min_loss_trigger: number;
  window_size: number;
  protect_p0_proactively: boolean;
}

export interface ProtocolTuning {
  engine_mode: EngineMode;
  tcp_stripe_count: number;
  tcp_rotate_mb: number;
  tcp_rotate_secs: number;
  anytls_padding: boolean;
  tail_hedging: boolean;
  udp_hop_range: [number, number] | null;
  udp_hop_interval_secs: number;
  udp_obfs?: boolean;
  udp_obfs_key?: string | null;
  asymmetric_control_endpoint?: string | null;
  congestion: CongestionConfig;
  fec: AdaptiveFecConfig;
}

export interface NodeConfig {
  id: string;
  name: string;
  server_host: string;
  tcp_port: number;
  udp_port: number;
  psk: string;
  camouflage: CamouflageMode;
  tuning: ProtocolTuning;
  region_tag: string | null;
}

export interface RoutingRules {
  preset: RoutingPreset;
  custom_direct_domains: string[];
  custom_proxy_domains: string[];
}

export interface TeamSubscription {
  id: string;
  sub_url: string;
  name: string;
  flag: string;
  country_code: string;
  status: string;
  status_message: string;
  expires_at: number | null;
  remaining_days: number | null;
  quota_bytes: number;
  used_up_bytes: number;
  used_down_bytes: number;
  masked_endpoint: string;
  outbound_mode: string;
  loca_node: NodeConfig;
  vless_uri: string | null;
  hy2_uri: string | null;
  last_synced_at: number;
}

export interface LegacyNode {
  id: string;
  name: string;
  protocol: "vless" | "hysteria2";
  server_display: string;
  raw_uri: string;
}

export interface MultiPortBinding {
  id: string;
  target_id: string;
  label: string;
  flag: string;
  local_port: number;
  lan_share: boolean;
  enabled: boolean;
}

export interface MultiPortStatus {
  id: string;
  target_id: string;
  label: string;
  flag: string;
  local_port: number;
  lan_share: boolean;
  running: boolean;
  active_engine: string;
  rx_bps: number;
  tx_bps: number;
  active_streams: number;
  reject_reason: string | null;
}

export interface ActiveSubscriptionSummary {
  id: string;
  name: string;
  flag: string;
  country_code: string;
  status: string;
  status_message: string;
  expires_at: number | null;
  remaining_days: number | null;
  quota_bytes: number;
  used_up_bytes: number;
  used_down_bytes: number;
  masked_endpoint: string;
  outbound_mode: string;
  has_vless_backup: boolean;
  has_hy2_backup: boolean;
}

export interface SmartImportResult {
  kind: string;
  id: string;
  name: string;
}

export interface AppSettings {
  local_port: number;
  lan_share: boolean;
  system_proxy: boolean;
  tun_enabled: boolean;
  close_to_tray: boolean;
  minimize_to_tray: boolean;
  routing: RoutingRules;
  engine_mode: EngineMode;
  active_node_id: string | null;
  subscriptions: TeamSubscription[];
  nodes: NodeConfig[];
  legacy_nodes: LegacyNode[];
  multi_port_bindings: MultiPortBinding[];
  theme: "dark" | "light";
}

export interface CarrierMetrics {
  id: number;
  kind: "turbo_udp" | "stealth_tcp";
  role?: "bidirectional" | "control_uplink_only" | "bulk_downlink_only";
  label: string;
  health: "warming" | "active" | "degraded" | "throttled" | "draining" | "dead";
  srtt_ms: number;
  min_rtt_ms: number;
  jitter_ms: number;
  loss_rate: number;
  goodput_bps: number;
  inflight_bytes: number;
  tx_bytes: number;
  rx_bytes: number;
  fec_recovered: number;
  age_secs: number;
}

export interface SessionTelemetry {
  session_id: number;
  active_engine: string;
  udp_failover_active: boolean;
  failover_count: number;
  tx_bytes_total: number;
  rx_bytes_total: number;
  tx_bps: number;
  rx_bps: number;
  p0_latency_ms: number;
  avg_rtt_ms: number;
  jitter_ms: number;
  packet_loss_pct: number;
  fec_recovered_frames: number;
  fec_emitted_frames: number;
  hedged_frames: number;
  active_streams: number;
  p0_frames_sent: number;
  p1_frames_sent: number;
  p2_frames_sent: number;
  carriers: CarrierMetrics[];
}

export interface LanDeviceSnapshot {
  ip: string;
  connections: number;
  bytes_transferred: number;
}

export interface ShadowrocketLanInfo {
  lan_ip: string;
  port: number;
  socks5_uri: string;
  http_uri: string;
  qr_svg: string;
  http_qr_svg: string;
  manual_summary: string;
  http_manual_summary: string;
}

export interface LogEntry {
  ts_ms: number;
  level: string;
  message: string;
}

export type UpdatePhase =
  | "idle"
  | "checking"
  | "up_to_date"
  | "downloading"
  | "ready_to_install"
  | "installing"
  | "error";

export interface UpdateStatusSnapshot {
  current_version: string;
  install_kind: "nsis_installed" | "portable_exe" | "other";
  phase: UpdatePhase;
  latest_version: string | null;
  min_required_version: string | null;
  force_update: boolean;
  release_notes: string;
  pub_date: string | null;
  download_url: string | null;
  downloaded_bytes: number;
  total_bytes: number;
  staged_file: string | null;
  dismissed_version: string | null;
  last_checked_at: number | null;
  error: string | null;
}

export interface DashboardSnapshot {
  running: boolean;
  active_node_name: string | null;
  active_protocol_label: string;
  failover_to_sidecar: boolean;
  reject_reason: string | null;
  active_subscription: ActiveSubscriptionSummary | null;
  local_port: number;
  lan_share: boolean;
  system_proxy: boolean;
  tun_active: boolean;
  routing_preset: RoutingPreset;
  direct_hits: number;
  proxy_hits: number;
  cn_cidr_count: number;
  uptime_secs: number;
  telemetry: SessionTelemetry | null;
  lan_devices: LanDeviceSnapshot[];
  shadowrocket_lan: ShadowrocketLanInfo;
  sidecar_xray_ready: boolean;
  sidecar_hy2_ready: boolean;
  multi_ports: MultiPortStatus[];
  recent_logs: LogEntry[];
  update_status: UpdateStatusSnapshot;
  log_dir?: string;
}

export interface RouteTestResult {
  input: string;
  action: "direct" | "proxy";
  reason: string;
  preset: RoutingPreset;
}

export interface ProbeResult {
  node_id: string;
  ok: boolean;
  tcp_rtt_ms: number | null;
  udp_rtt_ms: number | null;
  exit_ip: string | null;
  error: string | null;
}

export interface TelemetryPoint {
  rxMbps: number;
  txMbps: number;
  p0Ms: number;
}
