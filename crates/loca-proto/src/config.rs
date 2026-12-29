use serde::{Deserialize, Serialize};

use crate::congestion::CongestionConfig;
use crate::fec::AdaptiveFecConfig;

/// Operating mode selected by the user (or preset profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    /// Primary TurboUDP + warm StealthTcpPool with automatic zero-disconnect QoS failover.
    AutoAdaptive,
    /// Low-latency interactive priority + dual-engine adaptive scheduling (serde name kept for backward compatibility).
    #[serde(alias = "tiktok_live_priority")]
    TikTokLivePriority,
    /// Pure StealthTcpPool striping (bypasses strict ISP UDP QoS completely).
    MultiTcpStealth,
    /// Pure TurboUDP mode (max throughput / lowest latency when UDP is unthrottled).
    UdpTurbo,
}

impl EngineMode {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::AutoAdaptive => 0,
            Self::TikTokLivePriority => 1,
            Self::MultiTcpStealth => 2,
            Self::UdpTurbo => 3,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::AutoAdaptive,
            1 => Self::TikTokLivePriority,
            2 => Self::MultiTcpStealth,
            3 => Self::UdpTurbo,
            _ => Self::AutoAdaptive,
        }
    }
}

impl Default for EngineMode {
    fn default() -> Self {
        Self::AutoAdaptive
    }
}

/// TLS camouflage & active-probing defense mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CamouflageMode {
    /// Default no-domain ShadowTLSv3-style genuine TLS 1.3 handshake borrowing + UDP cert pinning.
    BorrowDecoy {
        /// Real unblocked decoy host:port (e.g. "www.microsoft.com:443").
        decoy_host: String,
        /// Optional SHA-256 hex pin for UDP/QUIC self-signed certificate.
        udp_cert_pin_sha256: Option<String>,
    },
    /// First-class own-domain real HTTPS certificate (reuses Cloudflare/acme.sh 90-day cert + web fallback).
    OwnCert {
        /// Domain name (SNI) matching the certificate.
        domain: String,
    },
}

impl Default for CamouflageMode {
    fn default() -> Self {
        Self::BorrowDecoy {
            decoy_host: "www.microsoft.com:443".into(),
            udp_cert_pin_sha256: None,
        }
    }
}

/// Optional server-side chained upstream residential / static ISP proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    pub enabled: bool,
    /// "socks5" or "http"
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Default for UpstreamProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: "socks5".into(),
            host: String::new(),
            port: 1080,
            username: None,
            password: None,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolTuning {
    pub engine_mode: EngineMode,
    /// Number of concurrent TLS 1.3 striped TCP carriers (default 4, range 1..=8).
    pub tcp_stripe_count: usize,
    /// Smoothly rotate TCP carriers after transferring this many MB to evade per-flow buckets.
    pub tcp_rotate_mb: u64,
    /// Smoothly rotate TCP carriers after this many seconds.
    pub tcp_rotate_secs: u64,
    /// Enable early-record dynamic padding against TLS-in-TLS and packet-size fingerprinting.
    pub anytls_padding: bool,
    /// Enable tail-chunk hedging to eliminate multi-TCP straggler stalls.
    pub tail_hedging: bool,
    /// Optional UDP port hopping range `(start, end)`.
    pub udp_hop_range: Option<(u16, u16)>,
    /// Minimum interval (seconds) between healthy port hops (loss-triggered hops occur faster).
    pub udp_hop_interval_secs: u64,
    /// Enable stateless BLAKE3 packet obfuscation around Quinn QUIC UDP sockets (hides QUIC
    /// Initial/Fixed-Bit headers from DPI and ISP QUIC-specific QoS shapers).
    #[serde(default = "default_true")]
    pub udp_obfs: bool,
    /// Optional server-wide shared UDP obfuscation secret (for multi-tenant shared UDP port).
    /// When `None` and `udp_obfs == true`, derives key from the node's own PSK.
    #[serde(default)]
    pub udp_obfs_key: Option<String>,
    /// Reserved Phase 2 slot: optional dedicated premium-route control/uplink host (`host:port`)
    /// for asymmetric dual-VPS uplink/downlink separation.
    #[serde(default)]
    pub asymmetric_control_endpoint: Option<String>,
    pub congestion: CongestionConfig,
    pub fec: AdaptiveFecConfig,
}

impl Default for ProtocolTuning {
    fn default() -> Self {
        Self {
            engine_mode: EngineMode::TikTokLivePriority,
            tcp_stripe_count: 4,
            tcp_rotate_mb: 500,
            tcp_rotate_secs: 900,
            anytls_padding: true,
            tail_hedging: true,
            udp_hop_range: None,
            udp_hop_interval_secs: 600,
            udp_obfs: true,
            udp_obfs_key: None,
            asymmetric_control_endpoint: None,
            congestion: CongestionConfig::default(),
            fec: AdaptiveFecConfig::default(),
        }
    }
}

impl ProtocolTuning {
    pub fn preset_evening_balanced() -> Self {
        Self {
            engine_mode: EngineMode::AutoAdaptive,
            tcp_stripe_count: 4,
            ..Default::default()
        }
    }

    pub fn preset_tiktok_live() -> Self {
        Self {
            engine_mode: EngineMode::TikTokLivePriority,
            tcp_stripe_count: 4,
            tail_hedging: true,
            fec: AdaptiveFecConfig {
                enabled: true,
                max_redundancy: 0.35,
                protect_p0_proactively: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn preset_ultra_low_latency() -> Self {
        Self {
            engine_mode: EngineMode::UdpTurbo,
            tcp_stripe_count: 2,
            tail_hedging: true,
            fec: AdaptiveFecConfig {
                enabled: true,
                max_redundancy: 0.20,
                min_loss_trigger: 0.005,
                window_size: 8,
                protect_p0_proactively: true,
            },
            ..Default::default()
        }
    }

    pub fn preset_pure_tcp_stealth() -> Self {
        Self {
            engine_mode: EngineMode::MultiTcpStealth,
            tcp_stripe_count: 6,
            anytls_padding: true,
            tail_hedging: true,
            ..Default::default()
        }
    }
}

/// Complete client node descriptor (serializable to/from `loca://` URI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: String,
    pub name: String,
    pub server_host: String,
    pub tcp_port: u16,
    pub udp_port: u16,
    /// Shared secret / PSK (32-byte hex or arbitrary passphrase hashed via BLAKE3).
    pub psk: String,
    pub camouflage: CamouflageMode,
    pub tuning: ProtocolTuning,
    /// Optional human tag (e.g. "US-Residential-Chain" / "SG-163").
    pub region_tag: Option<String>,
}

impl NodeConfig {
    /// Derive a 32-byte master key from the node PSK using BLAKE3 domain separation.
    pub fn master_key(&self) -> [u8; 32] {
        blake3::derive_key("locaproto-v1-master-key", self.psk.as_bytes())
    }

    /// Derive the 32-byte UDP socket obfuscation key if `tuning.udp_obfs` is enabled.
    pub fn effective_udp_obfs_key(&self) -> Option<[u8; 32]> {
        if !self.tuning.udp_obfs {
            return None;
        }
        let material = self
            .tuning
            .udp_obfs_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(self.psk.as_str());
        Some(blake3::derive_key("cyl-udp-obfs-v2", material.as_bytes()))
    }
}
