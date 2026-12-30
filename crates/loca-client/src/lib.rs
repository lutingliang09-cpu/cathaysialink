pub mod debug_api;
pub mod engine;
pub mod inbound;
pub mod lan_share;
pub mod router;
pub mod sidecar;
pub mod subscription;
pub mod tun;
pub mod updater;

pub use debug_api::start_client_debug_server;
pub use engine::{
    ActiveSubscriptionSummary, AppSettings, DashboardSnapshot, LocaClientEngine, LogEntry,
    MultiPortBinding, MultiPortStatus, ProbeResult, SmartImportResult,
};
pub use inbound::{
    start_mixed_inbound, start_mixed_inbound_backend, InboundHandle, LanDeviceSnapshot,
    ProxyBackend,
};
pub use lan_share::{build_shadowrocket_lan_info, detect_lan_ipv4, ShadowrocketLanInfo};
pub use router::{
    cn_cidr_range_count, is_cn_ipv4, RouteAction, RouteDecision, RouteTestResult, Router,
    RoutingPreset, RoutingRules,
};
pub use sidecar::{
    build_xray_client_json, build_xray_client_json_with_schema, extract_vless_split_info,
    sidecar_availability, start_sidecar_for_uri, SidecarHandle, VlessSplitInfo,
};
pub use subscription::{
    fetch_team_subscription, parse_legacy_uri, LegacyNode, TeamSubscription,
};
pub use tun::{start_wintun_mode, TunHandle};
pub use updater::{InstallKind, UpdateManager, UpdatePhase, UpdateStatusSnapshot};
