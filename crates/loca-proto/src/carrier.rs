use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::frame::Frame;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierKind {
    TurboUdp,
    StealthTcp,
}

/// Logical routing role of a carrier inside a multi-path session.
/// Reserves clean support for Phase 2 dual-VPS asymmetric uplink/downlink separation
/// (e.g., premium low-jitter link for Control/Uplink + high-volume link for Bulk Downlink).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierRole {
    #[default]
    Bidirectional,
    ControlUplinkOnly,
    BulkDownlinkOnly,
}

impl CarrierRole {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Bidirectional => 0,
            Self::ControlUplinkOnly => 1,
            Self::BulkDownlinkOnly => 2,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ControlUplinkOnly,
            2 => Self::BulkDownlinkOnly,
            _ => Self::Bidirectional,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierHealth {
    Warming,
    Active,
    Degraded,
    Throttled,
    Draining,
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarrierMetrics {
    pub id: u32,
    pub kind: CarrierKind,
    #[serde(default)]
    pub role: CarrierRole,
    pub label: String,
    pub health: CarrierHealth,
    pub srtt_ms: f64,
    pub min_rtt_ms: f64,
    pub jitter_ms: f64,
    pub loss_rate: f64,
    pub goodput_bps: u64,
    pub inflight_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub fec_recovered: u64,
    pub age_secs: u64,
}

/// Pluggable physical transport abstraction (`TurboUdpCarrier`, `StealthTcpCarrier`,
/// or chaos-simulated in-memory carrier for `loca-bench`).
#[async_trait]
pub trait Carrier: Send + Sync {
    fn id(&self) -> u32;
    fn kind(&self) -> CarrierKind;
    fn role(&self) -> CarrierRole {
        CarrierRole::Bidirectional
    }
    fn label(&self) -> String;
    fn created_at(&self) -> Instant;

    async fn send_frame(&self, frame: Frame) -> Result<()>;

    /// Optional coalesced multi-frame batch send (overridden by `StealthTcpCarrier` to pack
    /// multiple micro-frames into a single 14KB TLS 1.3 record & single syscall!).
    async fn send_frames(&self, frames: &[Frame]) -> Result<()> {
        for frame in frames {
            self.send_frame(frame.clone()).await?;
        }
        Ok(())
    }

    async fn recv_frame(&self) -> Result<Frame>;

    /// Optional external hint of wire-level RTT / loss if the transport exposes it (e.g. QUIC).
    fn transport_rtt_ms(&self) -> Option<f64> {
        None
    }

    fn close(&self);
}
