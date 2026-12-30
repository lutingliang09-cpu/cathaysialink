use std::any::Any;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::congestion::{Controller, ControllerFactory};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, MtuDiscoveryConfig, ServerConfig,
    TokioRuntime, TransportConfig, VarInt,
};
use quinn_proto::RttEstimator;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use loca_proto::{
    CamouflageMode, Carrier, CarrierKind, DelayBoundedBrutal, Frame, ProtoError, Result,
};
use loca_proto::congestion::CongestionConfig;

use crate::auth::{verify_multi_tenant, AuthToken, ReplayGuard, TenantKey, TenantStatus};
use crate::tls_camo::{
    build_client_tls_config_pinned, build_client_tls_config_webpki, build_server_tls_config,
};
use crate::udp_obfs::ObfsUdpSocket;

/// Custom Quinn QUIC congestion controller backed directly by `loca_proto::DelayBoundedBrutal`.
/// Prevents QUIC from collapsing under CN-163 evening-peak random loss while bounding queuing delay.
#[derive(Debug, Clone)]
pub struct DelayBoundedBrutalFactory {
    cfg: CongestionConfig,
}

impl DelayBoundedBrutalFactory {
    pub fn new(cfg: CongestionConfig) -> Self {
        Self { cfg }
    }
}

impl ControllerFactory for DelayBoundedBrutalFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(QuinnBrutalController {
            inner: DelayBoundedBrutal::new(self.cfg.clone()),
            mtu: current_mtu as u64,
        })
    }
}

#[derive(Debug, Clone)]
struct QuinnBrutalController {
    inner: DelayBoundedBrutal,
    mtu: u64,
}

impl Controller for QuinnBrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_rtt_sample(rtt.get());
        self.inner.on_ack(bytes, 0, now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // Record wire loss into DelayBoundedBrutal — compensates random evening-peak drops
        // without halving cwnd unless true queuing delay indicates bufferbloat!
        self.inner.on_loss(lost_bytes.max(self.mtu), now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
    }

    fn window(&self) -> u64 {
        // LocaSession already runs the authoritative DelayBoundedBrutal CC (with rx_goodput_bps,
        // rx_loss_ppm FEC split, and EDT pacing). Keep Quinn's transport window at a generous
        // non-collapsing >=2MB BDP floor so Quinn's internal Pacer never double-throttles datagrams!
        self.inner
            .cwnd_bytes()
            .max(2 * 1024 * 1024)
            .clamp(self.mtu * 24, 8 * 1024 * 1024)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.inner
            .cwnd_bytes()
            .max(2 * 1024 * 1024)
            .clamp(self.mtu * 32, 4 * 1024 * 1024)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn build_transport_config(cc_cfg: CongestionConfig, obfs_enabled: bool) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(DelayBoundedBrutalFactory::new(cc_cfg)));
    // Tolerate real China->DE evening-peak jitter reordering (netem 20ms±20ms normal / Nezha waves)
    // instead of RFC 9002's tiny default `packet_threshold = 3` (which falsely triggers QUIC loss
    // events on every minor packet reorder!) and keep 20s idle timeout to survive 15s pulse storms.
    transport.packet_threshold(128);
    transport.time_threshold(1.5);
    transport.max_idle_timeout(Some(VarInt::from_u32(20_000).into()));
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    // Sized cleanly below PPPoE 1480 / LTE 1420 MTU (accounting for 14B UDP obfs header when enabled)
    // AND keep `min_mtu = 1340` so PLPMTUD under 15-20% loss NEVER drops `max_datagram_size()` below
    // 1279B (`FecRepair` size) and forces FEC/StreamData onto head-of-line-blocked `fallback_tx`!
    let init_mtu = if obfs_enabled { 1360 } else { 1400 };
    let upper_mtu = if obfs_enabled { 1400 } else { 1440 };
    transport.initial_mtu(init_mtu);
    transport.min_mtu(1340);
    let mut mtu_disc = MtuDiscoveryConfig::default();
    mtu_disc.upper_bound(upper_mtu);
    transport.mtu_discovery_config(Some(mtu_disc));
    // 1 MB datagram send buffer pairs with LocaSession's smooth token-bucket pacer so
    // high-RTT (200-350ms) 4K + 35% interleaved FEC never hits artificial inner-queue drops!
    transport.datagram_receive_buffer_size(Some(6 * 1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(64));
    transport.max_concurrent_uni_streams(VarInt::from_u32(64));
    Arc::new(transport)
}

/// Bind a UDP socket with large 4 MB kernel send/recv buffers (prevents OS UDP queue drops at 120+ Mbps!).
fn bind_tuned_udp_socket(bind_addr: SocketAddr) -> anyhow::Result<std::net::UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

/// High-speed QUIC/UDP Carrier using unreliable QUIC datagrams (zero stream HoL blocking!)
/// paired with Delay-Bounded Brutal congestion control + fallback stream for oversized frames.
pub struct TurboUdpCarrier {
    id: u32,
    label: String,
    created_at: Instant,
    conn: Connection,
    fallback_tx: tokio::sync::Mutex<quinn::SendStream>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Frame>>,
    closed: AtomicBool,
    _endpoint_guard: Option<Endpoint>,
}

impl TurboUdpCarrier {
    fn from_conn(
        id: u32,
        label: String,
        conn: Connection,
        fallback_tx: quinn::SendStream,
        mut fallback_rx: quinn::RecvStream,
        endpoint_guard: Option<Endpoint>,
    ) -> Arc<Self> {
        let (rx_tx, rx_rx) = mpsc::channel(1024);

        // Task 1: Zero-HoL QUIC Datagram receiver
        let conn_dg = conn.clone();
        let tx_dg = rx_tx.clone();
        tokio::spawn(async move {
            loop {
                match conn_dg.read_datagram().await {
                    Ok(bytes) => {
                        if let Ok(frame) = Frame::decode(bytes) {
                            if tx_dg.send(frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // Task 2: Fallback reliable QUIC stream receiver (for any frame > path MTU)
        let tx_fb = rx_tx;
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            loop {
                if fallback_rx.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                if len == 0 || len > 16384 {
                    break;
                }
                let mut payload = vec![0u8; len];
                if fallback_rx.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if let Ok(frame) = Frame::decode(Bytes::from(payload)) {
                    if tx_fb.send(frame).await.is_err() {
                        break;
                    }
                }
            }
        });

        Arc::new(Self {
            id,
            label,
            created_at: Instant::now(),
            conn,
            fallback_tx: tokio::sync::Mutex::new(fallback_tx),
            rx: tokio::sync::Mutex::new(rx_rx),
            closed: AtomicBool::new(false),
            _endpoint_guard: endpoint_guard,
        })
    }

    /// Connect client-side `TurboUdpCarrier` to `server_addr` (supports port hopping and optional
    /// stateless BLAKE3 packet obfuscation via `obfs_key`).
    pub async fn connect_client(
        id: u32,
        server_addr: SocketAddr,
        session_id: u64,
        master_key: [u8; 32],
        camo: &CamouflageMode,
        cc_cfg: CongestionConfig,
        obfs_key: Option<[u8; 32]>,
        allow_insecure_cert_for_test: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let (tls_cfg, sni) = match camo {
            CamouflageMode::BorrowDecoy {
                decoy_host,
                udp_cert_pin_sha256,
            } => {
                let sni = decoy_host
                    .split(':')
                    .next()
                    .unwrap_or("www.microsoft.com")
                    .to_string();
                let cfg = build_client_tls_config_pinned(
                    udp_cert_pin_sha256.clone(),
                    vec![b"h3".to_vec()],
                )?;
                (cfg, sni)
            }
            CamouflageMode::OwnCert { domain } => {
                let cfg = if allow_insecure_cert_for_test {
                    build_client_tls_config_pinned(None, vec![b"h3".to_vec()])?
                } else {
                    build_client_tls_config_webpki(vec![b"h3".to_vec()])?
                };
                (cfg, domain.clone())
            }
        };

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_transport_config(cc_cfg, obfs_key.is_some()));

        let bind_addr: SocketAddr = if server_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let std_sock = bind_tuned_udp_socket(bind_addr)?;
        let mut endpoint = if let Some(key) = obfs_key {
            let obfs_sock = ObfsUdpSocket::from_std(std_sock, key)?;
            Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                obfs_sock,
                Arc::new(TokioRuntime),
            )?
        } else {
            Endpoint::new(
                EndpointConfig::default(),
                None,
                std_sock,
                Arc::new(TokioRuntime),
            )?
        };
        endpoint.set_default_client_config(client_cfg);

        let conn = tokio::time::timeout(
            Duration::from_secs(6),
            endpoint.connect(server_addr, &sni)?,
        )
        .await
        .map_err(|_| anyhow::anyhow!("QUIC connect timeout to {server_addr}"))??;

        // Open control/fallback bidirectional stream and authenticate via 32-byte masked AuthToken
        let (mut send_s, mut recv_s) = conn.open_bi().await?;
        let token = AuthToken::generate(session_id).encode_masked(&master_key);
        send_s.write_all(&token).await?;
        send_s.flush().await?;

        // Wait for 1-byte server auth confirmation (0x01 = OK, 0x02/0x03/0x04 = LineRejected)
        let mut ack = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(4), recv_s.read_exact(&mut ack))
            .await
            .map_err(|_| anyhow::anyhow!("QUIC auth confirmation timeout"))??;
        if ack[0] != 0x01 {
            if let Some(status) = TenantStatus::from_code(ack[0]) {
                return Err(ProtoError::LineRejected(status.message().into()).into());
            }
            anyhow::bail!("QUIC authentication rejected by server (code={})", ack[0]);
        }

        Ok(Self::from_conn(
            id,
            format!("udp:{}-{}", server_addr.port(), id),
            conn,
            send_s,
            recv_s,
            Some(endpoint),
        ))
    }

    pub fn remote_port(&self) -> u16 {
        self.conn.remote_address().port()
    }
}

#[async_trait]
impl Carrier for TurboUdpCarrier {
    fn id(&self) -> u32 {
        self.id
    }

    fn kind(&self) -> CarrierKind {
        CarrierKind::TurboUdp
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn created_at(&self) -> Instant {
        self.created_at
    }

    async fn send_frame(&self, frame: Frame) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(ProtoError::SessionClosed);
        }
        let encoded = frame.encode()?;
        let max_dg = self.conn.max_datagram_size().unwrap_or(0);
        if max_dg >= encoded.len() {
            // `send_datagram_wait` awaits QUIC congestion/pacing buffer space instead of silently
            // dropping queued packets when sender outruns the physical link!
            match self.conn.send_datagram_wait(encoded.clone()).await {
                Ok(()) => return Ok(()),
                Err(quinn::SendDatagramError::TooLarge) => {} // fall through to fallback stream
                Err(_) => return Err(ProtoError::SessionClosed),
            }
        }
        // Oversized frame (e.g. large Datagram frame on low-MTU path): send on fallback QUIC stream
        if matches!(
            frame.frame_type,
            loca_proto::FrameType::StreamData | loca_proto::FrameType::FecRepair
        ) {
            tracing::warn!(
                carrier_id = self.id,
                frame_type = ?frame.frame_type,
                encoded_len = encoded.len(),
                max_dg,
                "TurboUdp fell back to reliable QUIC stream (potential HoL blocking)"
            );
        }
        let mut tx = self.fallback_tx.lock().await;
        let len_bytes = (encoded.len() as u16).to_be_bytes();
        tx.write_all(&len_bytes)
            .await
            .map_err(|_| ProtoError::SessionClosed)?;
        tx.write_all(&encoded)
            .await
            .map_err(|_| ProtoError::SessionClosed)?;
        Ok(())
    }

    async fn recv_frame(&self) -> Result<Frame> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(ProtoError::SessionClosed);
        }
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ProtoError::SessionClosed)
    }

    fn transport_rtt_ms(&self) -> Option<f64> {
        let ms = self.conn.rtt().as_secs_f64() * 1000.0;
        (ms > 0.05).then_some(ms)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.conn.close(VarInt::from_u32(0), b"done");
    }
}

/// Build a Quinn QUIC server endpoint using either real ACME/CA cert or self-signed cert,
/// with optional stateless BLAKE3 packet obfuscation (`obfs_key`).
pub fn build_quic_server_endpoint(
    bind_addr: SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    cc_cfg: CongestionConfig,
    obfs_key: Option<[u8; 32]>,
) -> anyhow::Result<Endpoint> {
    let tls_cfg = build_server_tls_config(certs, key, vec![b"h3".to_vec()])?;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(build_transport_config(cc_cfg, obfs_key.is_some()));
    let std_sock = bind_tuned_udp_socket(bind_addr)?;
    let endpoint = if let Some(ok) = obfs_key {
        let obfs_sock = ObfsUdpSocket::from_std(std_sock, ok)?;
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            obfs_sock,
            Arc::new(TokioRuntime),
        )?
    } else {
        Endpoint::new(
            EndpointConfig::default(),
            Some(server_cfg),
            std_sock,
            Arc::new(TokioRuntime),
        )?
    };
    Ok(endpoint)
}

/// Server-side multi-tenant QUIC accept outcome.
pub enum AcceptedQuic {
    Authenticated {
        line_id: String,
        session_id: u64,
        carrier: Arc<TurboUdpCarrier>,
    },
    Rejected {
        line_id: String,
        status: TenantStatus,
    },
}

/// Backward-compatible single-PSK QUIC acceptor wrapper.
pub async fn accept_server_quic(
    carrier_id: u32,
    incoming: quinn::Incoming,
    master_key: [u8; 32],
    replay_guard: Arc<ReplayGuard>,
) -> anyhow::Result<(u64, Arc<TurboUdpCarrier>)> {
    let single = [TenantKey {
        line_id: "default".into(),
        master_key,
        status: TenantStatus::Active,
    }];
    match accept_server_quic_multi(carrier_id, incoming, &single, replay_guard).await? {
        AcceptedQuic::Authenticated {
            session_id,
            carrier,
            ..
        } => Ok((session_id, carrier)),
        AcceptedQuic::Rejected { status, .. } => {
            anyhow::bail!("QUIC rejected: {}", status.message())
        }
    }
}

/// Accept and authenticate an incoming QUIC connection against all Country Lines on one UDP port.
pub async fn accept_server_quic_multi(
    carrier_id: u32,
    incoming: quinn::Incoming,
    tenants: &[TenantKey],
    replay_guard: Arc<ReplayGuard>,
) -> anyhow::Result<AcceptedQuic> {
    let conn = incoming.await?;
    let (mut send_s, mut recv_s) =
        tokio::time::timeout(Duration::from_secs(5), conn.accept_bi())
            .await
            .map_err(|_| anyhow::anyhow!("QUIC auth bi-stream timeout"))??;

    let mut token_buf = [0u8; 32];
    tokio::time::timeout(Duration::from_secs(4), recv_s.read_exact(&mut token_buf))
        .await
        .map_err(|_| anyhow::anyhow!("QUIC auth token read timeout"))??;

    let Some(verified) = verify_multi_tenant(&token_buf, tenants, Some(&replay_guard)) else {
        let _ = send_s.write_all(&[0x00]).await;
        let _ = send_s.flush().await;
        anyhow::bail!("QUIC auth failed: unknown tenant key or replay");
    };

    if verified.status != TenantStatus::Active {
        let _ = send_s.write_all(&[verified.status as u8]).await;
        let _ = send_s.flush().await;
        return Ok(AcceptedQuic::Rejected {
            line_id: verified.line_id,
            status: verified.status,
        });
    }

    send_s.write_all(&[0x01]).await?;
    send_s.flush().await?;

    let carrier = TurboUdpCarrier::from_conn(
        carrier_id,
        format!("srv-udp-{carrier_id}"),
        conn,
        send_s,
        recv_s,
        None,
    );
    Ok(AcceptedQuic::Authenticated {
        line_id: verified.line_id,
        session_id: verified.token.session_id,
        carrier,
    })
}

/// Shared mutex helper for tracking the active hopped port if needed.
pub struct HopState {
    pub current_port: Mutex<u16>,
}
