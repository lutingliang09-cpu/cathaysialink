use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::Rng;
use tokio::net::lookup_host;
use tracing::{debug, info, warn};

use loca_proto::{
    Carrier, CarrierHealth, CarrierKind, CarrierRole, EngineMode, LocaSession, NodeConfig,
    ProtoError,
};

use crate::tcp_carrier::StealthTcpCarrier;
use crate::udp_carrier::TurboUdpCarrier;

/// Supervises both `TurboUdpCarrier` (with loss-triggered smart port hopping)
/// and `StealthTcpPool` (N concurrent rotated TLS 1.3 stripes) for a client `LocaSession`.
pub struct ClientTransportManager {
    shutdown: Arc<AtomicBool>,
    last_reject_reason: Arc<Mutex<Option<String>>>,
}

impl ClientTransportManager {
    pub fn start(
        node: NodeConfig,
        session: LocaSession,
        allow_insecure_cert_for_test: bool,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let last_reject_reason = Arc::new(Mutex::new(None));
        let next_cid = Arc::new(AtomicU32::new(100));

        // 1. StealthTcpPool supervisor (runs in AutoAdaptive, TikTokLivePriority, MultiTcpStealth)
        {
            let node = node.clone();
            let session = session.clone();
            let shutdown = shutdown.clone();
            let next_cid = next_cid.clone();
            let rej = last_reject_reason.clone();
            tokio::spawn(async move {
                supervise_tcp_pool(
                    node,
                    session,
                    shutdown,
                    next_cid,
                    rej,
                    allow_insecure_cert_for_test,
                )
                .await;
            });
        }

        // 2. TurboUdpCarrier + Smart Loss-Triggered Port Hopper supervisor
        {
            let node = node.clone();
            let session = session.clone();
            let shutdown = shutdown.clone();
            let next_cid = next_cid.clone();
            let rej = last_reject_reason.clone();
            tokio::spawn(async move {
                supervise_udp_carrier(
                    node,
                    session,
                    shutdown,
                    next_cid,
                    rej,
                    allow_insecure_cert_for_test,
                )
                .await;
            });
        }

        // 3. Optional Phase 2 Asymmetric Control/Uplink Carrier supervisor
        // (e.g., premium low-loss CN2/9929/CMIN2 endpoint dedicated to P0/ACK/WindowUpdate)
        if let Some(ctrl_ep) = node
            .tuning
            .asymmetric_control_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        {
            let node = node.clone();
            let session = session.clone();
            let shutdown = shutdown.clone();
            let next_cid = next_cid.clone();
            let rej = last_reject_reason.clone();
            tokio::spawn(async move {
                supervise_asymmetric_control_carrier(
                    node,
                    ctrl_ep,
                    session,
                    shutdown,
                    next_cid,
                    rej,
                    allow_insecure_cert_for_test,
                )
                .await;
            });
        }

        Self {
            shutdown,
            last_reject_reason,
        }
    }

    pub fn reject_reason(&self) -> Option<String> {
        self.last_reject_reason.lock().clone()
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

impl Drop for ClientTransportManager {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn supervise_tcp_pool(
    node: NodeConfig,
    session: LocaSession,
    shutdown: Arc<AtomicBool>,
    next_cid: Arc<AtomicU32>,
    last_reject_reason: Arc<Mutex<Option<String>>>,
    allow_insecure_cert_for_test: bool,
) {
    let master_key = node.master_key();
    let server_addr = format!("{}:{}", node.server_host, node.tcp_port);
    let mut last_rotate_at = Instant::now();
    let mut prev_stragglers: Vec<u32> = Vec::new();

    loop {
        if shutdown.load(Ordering::Relaxed) || session.is_closed() {
            break;
        }
        let mode = session.pool().mode();
        let desired_stripes = match mode {
            EngineMode::UdpTurbo => 0,
            EngineMode::MultiTcpStealth => node.tuning.tcp_stripe_count.max(1),
            EngineMode::AutoAdaptive | EngineMode::TikTokLivePriority => {
                node.tuning.tcp_stripe_count.max(2)
            }
        };

        let snap = session.pool().snapshot();
        let active_tcps: Vec<_> = snap
            .carriers
            .iter()
            .filter(|c| {
                c.kind == CarrierKind::StealthTcp
                    && c.role != CarrierRole::ControlUplinkOnly
                    && !matches!(c.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .collect();

        // Make-Before-Break smooth connection rotation:
        // Dial & warm-verify replacement stripe BEFORE draining the old one so active streams
        // experience zero throughput drop or cold-start stall!
        let rotate_bytes = node.tuning.tcp_rotate_mb.saturating_mul(1024 * 1024);
        let rotate_secs = node.tuning.tcp_rotate_secs;
        let slow_stragglers = session.pool().slow_tcp_stragglers();
        // Require a stripe to be a slow ECMP straggler on 2 consecutive checks before rotating,
        // and space rotations >= 120s apart so 4K playback never suffers frequent slow-start churn.
        let persistent_stragglers: Vec<u32> = slow_stragglers
            .iter()
            .copied()
            .filter(|id| prev_stragglers.contains(id))
            .collect();
        prev_stragglers = slow_stragglers;
        if last_rotate_at.elapsed() >= Duration::from_secs(120) && active_tcps.len() >= 2 {
            for c in &active_tcps {
                let over_bytes = rotate_bytes > 0
                    && c.age_secs >= 120
                    && (c.tx_bytes + c.rx_bytes) >= rotate_bytes;
                let over_age = rotate_secs > 0 && c.age_secs >= rotate_secs;
                let is_slow_ecmp = persistent_stragglers.contains(&c.id);
                if over_bytes || over_age || is_slow_ecmp {
                    debug!(
                        "Make-Before-Break rotating StealthTCP carrier {} (age={}s, srtt={:.0}ms, slow_ecmp={})",
                        c.id, c.age_secs, c.srtt_ms, is_slow_ecmp
                    );
                    last_rotate_at = Instant::now();
                    let new_cid = next_cid.fetch_add(1, Ordering::Relaxed);
                    if let Ok(new_carrier) = StealthTcpCarrier::connect_client(
                        new_cid,
                        &server_addr,
                        session.session_id(),
                        master_key,
                        &node.camouflage,
                        node.tuning.anytls_padding,
                        allow_insecure_cert_for_test,
                    )
                    .await
                    {
                        session.attach_carrier(new_carrier);
                        let verified = session
                            .warm_and_verify_carrier(
                                new_cid,
                                CarrierKind::StealthTcp,
                                Duration::from_millis(2500),
                            )
                            .await;
                        if verified {
                            session.drain_carrier_gracefully(c.id);
                            let sess_drain = session.clone();
                            let cid_drain = c.id;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_secs(4)).await;
                                sess_drain.kill_carrier(cid_drain);
                            });
                        } else {
                            warn!(
                                "Make-Before-Break verification failed for new StealthTCP carrier {}; keeping existing carrier {}",
                                new_cid, c.id
                            );
                            session.kill_carrier(new_cid);
                        }
                    }
                    break; // rotate one at a time smoothly
                }
            }
        }

        let deficit = desired_stripes.saturating_sub(active_tcps.len());
        if deficit > 0 {
            let mut tasks = Vec::with_capacity(deficit);
            for _ in 0..deficit {
                let cid = next_cid.fetch_add(1, Ordering::Relaxed);
                let addr = server_addr.clone();
                let camo = node.camouflage.clone();
                let sid = session.session_id();
                let pad = node.tuning.anytls_padding;
                tasks.push(tokio::spawn(async move {
                    StealthTcpCarrier::connect_client(
                        cid,
                        &addr,
                        sid,
                        master_key,
                        &camo,
                        pad,
                        allow_insecure_cert_for_test,
                    )
                    .await
                }));
            }
            let mut rejected_now = false;
            for t in tasks {
                match t.await {
                    Ok(Ok(carrier)) => {
                        *last_reject_reason.lock() = None;
                        info!("Attached StealthTCP carrier {}", carrier.label());
                        session.attach_carrier(carrier);
                    }
                    Ok(Err(e)) => {
                        if let Some(ProtoError::LineRejected(msg)) = e.downcast_ref::<ProtoError>() {
                            warn!("StealthTCP rejected by server: {msg}");
                            *last_reject_reason.lock() = Some(msg.clone());
                            rejected_now = true;
                        } else {
                            warn!("StealthTCP connect failed: {e}");
                        }
                    }
                    Err(_) => {}
                }
            }
            if rejected_now {
                // Slow retry when line is expired/disabled so admin renewal recovers automatically without spamming
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
        }

        tokio::time::sleep(Duration::from_millis(800)).await;
    }
}

/// Maintains a dedicated low-loss `ControlUplinkOnly` StealthTCP carrier to a secondary premium
/// uplink/control relay (`asymmetric_control_endpoint`, e.g., CN2/9929/CMIN2 -> main 4837 VPS).
/// Automatically falls back silently to primary bidirectional carriers if the relay is unreachable.
async fn supervise_asymmetric_control_carrier(
    node: NodeConfig,
    ctrl_endpoint: String,
    session: LocaSession,
    shutdown: Arc<AtomicBool>,
    next_cid: Arc<AtomicU32>,
    last_reject_reason: Arc<Mutex<Option<String>>>,
    allow_insecure_cert_for_test: bool,
) {
    let master_key = node.master_key();
    let ctrl_addr = {
        let ep = ctrl_endpoint.trim();
        if ep.starts_with('[') && ep.contains("]:") {
            ep.to_string()
        } else if ep.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{ep}]:{}", node.tcp_port)
        } else if ep.contains(':') {
            ep.to_string()
        } else {
            format!("{ep}:{}", node.tcp_port)
        }
    };
    let mut backoff_ms = 500u64;
    let mut last_rotate_at = Instant::now();

    loop {
        if shutdown.load(Ordering::Relaxed) || session.is_closed() {
            break;
        }
        let snap = session.pool().snapshot();
        let active_ctrls: Vec<_> = snap
            .carriers
            .iter()
            .filter(|c| {
                c.role == CarrierRole::ControlUplinkOnly
                    && !matches!(c.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .collect();

        let rotate_secs = node.tuning.tcp_rotate_secs.max(300);
        let need_rotate = active_ctrls
            .first()
            .map(|c| last_rotate_at.elapsed() >= Duration::from_secs(60) && c.age_secs >= rotate_secs)
            .unwrap_or(false);

        if active_ctrls.is_empty() || need_rotate {
            let cid = next_cid.fetch_add(1, Ordering::Relaxed);
            match StealthTcpCarrier::connect_client_with_role(
                cid,
                CarrierRole::ControlUplinkOnly,
                &ctrl_addr,
                session.session_id(),
                master_key,
                &node.camouflage,
                node.tuning.anytls_padding,
                allow_insecure_cert_for_test,
            )
            .await
            {
                Ok(carrier) => {
                    *last_reject_reason.lock() = None;
                    let label = carrier.label();
                    session.attach_carrier(carrier);
                    session.announce_carrier_role(cid, CarrierRole::ControlUplinkOnly);
                    let verified = session
                        .warm_and_verify_carrier(
                            cid,
                            CarrierKind::StealthTcp,
                            Duration::from_millis(2500),
                        )
                        .await;
                    if verified {
                        info!("Attached Asymmetric Control carrier {label} via {ctrl_addr}");
                        last_rotate_at = Instant::now();
                        backoff_ms = 500;
                        for old in &active_ctrls {
                            session.drain_carrier_gracefully(old.id);
                            let sess_drain = session.clone();
                            let old_id = old.id;
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_secs(3)).await;
                                sess_drain.kill_carrier(old_id);
                            });
                        }
                    } else {
                        warn!(
                            "Asymmetric Control carrier {cid} via {ctrl_addr} failed RTT verify; keeping existing route"
                        );
                        session.kill_carrier(cid);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(15_000);
                    }
                }
                Err(e) => {
                    if let Some(ProtoError::LineRejected(msg)) = e.downcast_ref::<ProtoError>() {
                        warn!("Asymmetric Control carrier rejected: {msg}");
                        // Only surface reject banner if no healthy primary carriers exist
                        let has_primary = session.pool().snapshot().carriers.iter().any(|c| {
                            c.role != CarrierRole::ControlUplinkOnly
                                && matches!(c.health, CarrierHealth::Active | CarrierHealth::Warming)
                        });
                        if !has_primary {
                            *last_reject_reason.lock() = Some(msg.clone());
                        }
                        tokio::time::sleep(Duration::from_secs(15)).await;
                    } else {
                        debug!("Asymmetric Control connect to {ctrl_addr} failed (primary links unaffected): {e}");
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(15_000);
                    }
                }
            }
            continue;
        }

        tokio::time::sleep(Duration::from_millis(1200)).await;
    }
}

async fn supervise_udp_carrier(
    node: NodeConfig,
    session: LocaSession,
    shutdown: Arc<AtomicBool>,
    next_cid: Arc<AtomicU32>,
    last_reject_reason: Arc<Mutex<Option<String>>>,
    allow_insecure_cert_for_test: bool,
) {
    let master_key = node.master_key();
    let mut current_udp_port = node.udp_port;
    let mut last_hop_at = Instant::now();
    let mut backoff_ms: u64 = 500;

    loop {
        if shutdown.load(Ordering::Relaxed) || session.is_closed() {
            break;
        }
        let mode = session.pool().mode();
        if mode == EngineMode::MultiTcpStealth {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }

        let snap = session.pool().snapshot();
        let active_udps: Vec<_> = snap
            .carriers
            .iter()
            .filter(|c| {
                c.kind == CarrierKind::TurboUdp
                    && !matches!(c.health, CarrierHealth::Dead | CarrierHealth::Draining)
            })
            .collect();

        let needs_loss_hop = node.tuning.udp_hop_range.is_some()
            && active_udps
                .iter()
                .any(|c| c.health == CarrierHealth::Throttled)
            && last_hop_at.elapsed() >= Duration::from_secs(15);

        let needs_periodic_hop = node.tuning.udp_hop_range.is_some()
            && node.tuning.udp_hop_interval_secs > 0
            && last_hop_at.elapsed() >= Duration::from_secs(node.tuning.udp_hop_interval_secs);

        if active_udps.is_empty() || needs_loss_hop || needs_periodic_hop {
            if let Some((start, end)) = node.tuning.udp_hop_range {
                if needs_loss_hop || needs_periodic_hop {
                    let mut rng = rand::thread_rng();
                    let mut next_port = rng.gen_range(start..=end);
                    if start < end {
                        for _ in 0..5 {
                            if next_port != current_udp_port {
                                break;
                            }
                            next_port = rng.gen_range(start..=end);
                        }
                    }
                    current_udp_port = next_port;
                    info!("Port hopping TurboUDP to port {current_udp_port}");
                }
            }

            let target_host = format!("{}:{}", node.server_host, current_udp_port);
            let resolved: Option<SocketAddr> = match lookup_host(&target_host).await {
                Ok(mut iter) => iter.next(),
                Err(e) => {
                    warn!("DNS resolve failed for {target_host}: {e}");
                    None
                }
            };

            if let Some(sock_addr) = resolved {
                let cid = next_cid.fetch_add(1, Ordering::Relaxed);
                let obfs_key = node.effective_udp_obfs_key();
                match TurboUdpCarrier::connect_client(
                    cid,
                    sock_addr,
                    session.session_id(),
                    master_key,
                    &node.camouflage,
                    node.tuning.congestion.clone(),
                    obfs_key,
                    allow_insecure_cert_for_test,
                )
                .await
                {
                    Ok(carrier) => {
                        *last_reject_reason.lock() = None;
                        info!("Attached TurboUDP carrier {}", carrier.label());
                        let old_ids: Vec<u32> = active_udps.iter().map(|c| c.id).collect();
                        session.attach_carrier(carrier);
                        // Make-Before-Break: verify bidirectional Ping/Pong & seed congestion prior
                        // BEFORE draining old UDP carrier so periodic port hopping causes zero stall!
                        let verified = if !old_ids.is_empty() {
                            session
                                .warm_and_verify_carrier(
                                    cid,
                                    CarrierKind::TurboUdp,
                                    Duration::from_millis(2500),
                                )
                                .await
                        } else {
                            true
                        };
                        if !verified {
                            warn!(
                                "Make-Before-Break verification failed for new TurboUDP carrier {}; keeping existing UDP carrier(s)",
                                cid
                            );
                            session.kill_carrier(cid);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            backoff_ms = (backoff_ms * 2).min(8_000);
                            continue;
                        }
                        last_hop_at = Instant::now();
                        backoff_ms = 500;

                        // Smoothly drain old UDP carrier after new port is warm & verified
                        for old_id in old_ids {
                            session.drain_carrier_gracefully(old_id);
                            let sess_drain = session.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_secs(3)).await;
                                sess_drain.kill_carrier(old_id);
                            });
                        }
                    }
                    Err(e) => {
                        if let Some(ProtoError::LineRejected(msg)) = e.downcast_ref::<ProtoError>() {
                            warn!("TurboUDP rejected by server: {msg}");
                            *last_reject_reason.lock() = Some(msg.clone());
                            tokio::time::sleep(Duration::from_secs(15)).await;
                            continue;
                        }
                        warn!("TurboUDP connect to {sock_addr} failed: {e}");
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(8_000);
                        continue;
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
