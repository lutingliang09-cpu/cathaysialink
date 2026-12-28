use serde::{Deserialize, Serialize};

use crate::congestion::CongestionConfig;
use crate::fec::AdaptiveFecConfig;

/// Operating mode selected by the user (or preset profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    /// Primary TurboUDP + warm StealthTcpPool with automatic <200ms zero-disconnect QoS failover.
    AutoAdaptive,
    /// Dedicated TikTok Live scraping + multi-phone mode: strict P0/P1 priority + dual-engine adaptive.
    TikTokLivePriority,
    /// Pure StealthTcpPool striping (bypasses strict ISP UDP QoS / Mobile CMI completely).
    MultiTcpStealth,
    /// Pure TurboUDP mode (max throughput / lowest latency when UDP is unthrottled).
    UdpTurbo,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolTuning {
    pub engine_mode: EngineMode,
    /// Number of concurrent TLS 1.3 striped TCP carriers (default 4, range 1..=8).
    pub tcp_stripe_count: usize,
    /// Smoothly rotate TCP carriers after transferring this many MB to evade per-flow buckets.
    pub tcp_rotate_mb: u64,
    /// Smoothly rotate TCP carriers after this many seconds.
    pub tcp_rotate_secs: u64,
    /// Enable AnyTLS-style initial-N-record random padding against TLS-in-TLS fingerprinting.
    pub anytls_padding: bool,
    /// Enable tail-chunk hedging to eliminate multi-TCP straggler stalls.
    pub tail_hedging: bool,
    /// Optional UDP port hopping range `(start, end)`.
    pub udp_hop_range: Option<(u16, u16)>,
    /// Minimum interval (seconds) between healthy port hops (loss-triggered hops occur faster).
    pub udp_hop_interval_secs: u64,
    pub congestion: CongestionConfig,
    pub fec: AdaptiveFecConfig,
}

impl Default for ProtocolTuning {
    fn default() -> Self {
        Self {
            engine_mode: EngineMode::TikTokLivePriority,
            tcp_stripe_count: 4,
            tcp_rotate_mb: 150,
            tcp_rotate_secs: 480,
            anytls_padding: true,
            tail_hedging: true,
            udp_hop_range: None,
            udp_hop_interval_secs: 600,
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
                max_redundancy: 0.25,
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
}
