use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};

use loca_proto::{
    CamouflageMode, Carrier, CarrierKind, CarrierRole, Frame, FrameType, PongPayload, Priority,
    ProtoError, Result,
};

use crate::auth::{verify_multi_tenant, AuthToken, ReplayGuard, TenantKey, TenantStatus};
use crate::tls_camo::{
    build_chrome_like_client_hello, build_client_tls_config_pinned,
    build_client_tls_config_webpki, extract_client_hello_session_id, read_raw_tls_record,
    StealthRecordReader, StealthRecordWriter,
};

const HANDSHAKE_READY_MAGIC: u64 = 0x4C4F_4341_5244_5931; // "LOCARDY1"
const HANDSHAKE_REJECT_MAGIC: u64 = 0x4C4F_4341_5245_4A31; // "LOCAREJ1"

/// Generic Stealth TCP Carrier wrapping either:
/// - BorrowDecoy mode (ShadowTLSv3 genuine TLS 1.3 decoy handshake + AEAD 0x17 0x03 0x03 framing)
/// - OwnCert mode (real tokio-rustls TLS 1.3 + AnyTLS dynamic padding)
pub struct StealthTcpCarrier {
    id: u32,
    role: CarrierRole,
    label: String,
    created_at: Instant,
    writer: AsyncMutex<(Box<dyn AsyncWrite + Unpin + Send>, StealthRecordWriter)>,
    reader: AsyncMutex<(Box<dyn AsyncRead + Unpin + Send>, StealthRecordReader)>,
    closed: AtomicBool,
    close_notify: tokio::sync::Notify,
}

impl StealthTcpCarrier {
    pub fn from_parts<R, W>(
        id: u32,
        label: String,
        r: R,
        w: W,
        rec_reader: StealthRecordReader,
        rec_writer: StealthRecordWriter,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_parts_with_role(
            id,
            CarrierRole::Bidirectional,
            label,
            r,
            w,
            rec_reader,
            rec_writer,
        )
    }

    pub fn from_parts_with_role<R, W>(
        id: u32,
        role: CarrierRole,
        label: String,
        r: R,
        w: W,
        rec_reader: StealthRecordReader,
        rec_writer: StealthRecordWriter,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Arc::new(Self {
            id,
            role,
            label,
            created_at: Instant::now(),
            writer: AsyncMutex::new((Box::new(w), rec_writer)),
            // 64 KB BufReader eliminates 2x-per-frame recv() syscalls (cuts RX syscalls by ~20x!)
            reader: AsyncMutex::new((Box::new(BufReader::with_capacity(64 * 1024, r)), rec_reader)),
            closed: AtomicBool::new(false),
            close_notify: tokio::sync::Notify::new(),
        })
    }

    /// Connect client-side StealthTcpCarrier to server using either BorrowDecoy or OwnCert mode.
    pub async fn connect_client(
        id: u32,
        server_addr: &str,
        session_id: u64,
        master_key: [u8; 32],
        camo: &CamouflageMode,
        anytls_padding: bool,
        allow_insecure_cert_for_test: bool,
    ) -> anyhow::Result<Arc<Self>> {
        Self::connect_client_with_role(
            id,
            CarrierRole::Bidirectional,
            server_addr,
            session_id,
            master_key,
            camo,
            anytls_padding,
            allow_insecure_cert_for_test,
        )
        .await
    }

    /// Connect client-side StealthTcpCarrier with an explicit asymmetric routing `CarrierRole`
    /// (e.g., `CarrierRole::ControlUplinkOnly` over a premium CN2/9929/CMIN2 control relay).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_client_with_role(
        id: u32,
        role: CarrierRole,
        server_addr: &str,
        session_id: u64,
        master_key: [u8; 32],
        camo: &CamouflageMode,
        anytls_padding: bool,
        allow_insecure_cert_for_test: bool,
    ) -> anyhow::Result<Arc<Self>> {
        let mut sock = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(server_addr))
            .await
            .map_err(|_| anyhow::anyhow!("TCP connect timeout to {server_addr}"))??;
        configure_tcp_socket(&sock);

        let token = AuthToken::generate(session_id);
        let masked_token = token.encode_masked(&master_key);

        match camo {
            CamouflageMode::BorrowDecoy { decoy_host, .. } => {
                let sni = decoy_host
                    .split(':')
                    .next()
                    .unwrap_or("www.microsoft.com");
                let ch = build_chrome_like_client_hello(sni, masked_token);
                sock.write_all(&ch).await?;
                sock.flush().await?;

                let (c2s_key, s2c_key) = token.derive_aead_keys(&master_key);
                let rec_reader;
                let rec_writer = StealthRecordWriter::new_aead(c2s_key, anytls_padding);

                // Read decoy TLS handshake records (0x16 / 0x14 / decoy 0x17) until our
                // server's AEAD-authenticated HANDSHAKE_READY_MAGIC record arrives!
                let mut skipped_records = 0usize;
                let ready_deadline = Instant::now() + Duration::from_secs(8);
                loop {
                    if Instant::now() > ready_deadline || skipped_records > 32 {
                        anyhow::bail!("BorrowDecoy handshake ready marker timeout");
                    }
                    let (ctype, raw_rec) = tokio::time::timeout(
                        Duration::from_secs(5),
                        read_raw_tls_record(&mut sock),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("BorrowDecoy record read timeout"))??;

                    if ctype == 0x17 {
                        // Try decrypting with s2c_key at nonce_seq = 0 using a slice cursor
                        let mut cursor = std::io::Cursor::new(raw_rec);
                        let mut probe = StealthRecordReader::new_aead(s2c_key);
                        if let Ok(frame) = probe.read_frame(&mut cursor).await {
                            if frame.frame_type == FrameType::Pong {
                                if let Ok(pong) = PongPayload::decode(frame.payload) {
                                    if pong.ping_id == HANDSHAKE_READY_MAGIC {
                                        // Advance real reader past nonce_seq = 0
                                        rec_reader = probe;
                                        break;
                                    } else if pong.ping_id == HANDSHAKE_REJECT_MAGIC {
                                        let reason = TenantStatus::from_code(pong.carrier_id as u8)
                                            .map(|s| s.message())
                                            .unwrap_or("线路认证被服务端拒绝");
                                        return Err(ProtoError::LineRejected(reason.into()).into());
                                    }
                                }
                            }
                        }
                    }
                    skipped_records += 1;
                }

                let (r, w) = sock.into_split();
                let prefix = if role == CarrierRole::ControlUplinkOnly {
                    "tcp-ctrl-borrow"
                } else {
                    "tcp-borrow"
                };
                Ok(Self::from_parts_with_role(
                    id,
                    role,
                    format!("{prefix}-{id}"),
                    r,
                    w,
                    rec_reader,
                    rec_writer,
                ))
            }
            CamouflageMode::OwnCert { domain } => {
                let tls_cfg = if allow_insecure_cert_for_test {
                    build_client_tls_config_pinned(
                        None,
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    )?
                } else {
                    build_client_tls_config_webpki(vec![b"h2".to_vec(), b"http/1.1".to_vec()])?
                };
                let connector = TlsConnector::from(Arc::new(tls_cfg));
                let sni = ServerName::try_from(domain.clone())
                    .map_err(|e| anyhow::anyhow!("invalid SNI {domain}: {e}"))?;
                let mut tls_stream =
                    tokio::time::timeout(Duration::from_secs(8), connector.connect(sni, sock))
                        .await
                        .map_err(|_| anyhow::anyhow!("TLS handshake timeout"))??;

                // Send 32-byte masked AuthToken preface inside genuine TLS 1.3
                tls_stream.write_all(&masked_token).await?;
                tls_stream.flush().await?;

                let (r, w) = tokio::io::split(tls_stream);
                let prefix = if role == CarrierRole::ControlUplinkOnly {
                    "tcp-ctrl-cert"
                } else {
                    "tcp-cert"
                };
                Ok(Self::from_parts_with_role(
                    id,
                    role,
                    format!("{prefix}-{id}"),
                    r,
                    w,
                    StealthRecordReader::new_tls_inner(),
                    StealthRecordWriter::new_tls_inner(anytls_padding),
                ))
            }
        }
    }
}

#[async_trait]
impl Carrier for StealthTcpCarrier {
    fn id(&self) -> u32 {
        self.id
    }

    fn kind(&self) -> CarrierKind {
        CarrierKind::StealthTcp
    }

    fn role(&self) -> CarrierRole {
        self.role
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
        let mut g = self.writer.lock().await;
        let (ref mut w, ref mut codec) = *g;
        codec.write_frame(w, &frame).await
    }

    async fn send_frames(&self, frames: &[Frame]) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(ProtoError::SessionClosed);
        }
        let mut g = self.writer.lock().await;
        let (ref mut w, ref mut codec) = *g;
        codec.write_frames(w, frames).await
    }

    async fn recv_frame(&self) -> Result<Frame> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(ProtoError::SessionClosed);
        }
        let mut g = self.reader.lock().await;
        let (ref mut r, ref mut codec) = *g;
        tokio::select! {
            biased;
            _ = self.close_notify.notified() => Err(ProtoError::SessionClosed),
            res = codec.read_frame(r) => res,
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
}

/// Server-side TCP acceptor result.
pub enum AcceptedTcp {
    Authenticated {
        line_id: String,
        session_id: u64,
        carrier: Arc<StealthTcpCarrier>,
    },
    /// Authentic client whose Country Line is expired, over quota, or disabled.
    Rejected {
        line_id: String,
        status: TenantStatus,
    },
    /// Active prober or normal HTTPS visitor was transparently relayed/served decoy web response.
    RelayedToDecoy,
}

/// Backward-compatible single-PSK wrapper around `accept_server_tcp_multi`.
pub async fn accept_server_tcp(
    carrier_id: u32,
    sock: TcpStream,
    peer: SocketAddr,
    master_key: [u8; 32],
    replay_guard: Arc<ReplayGuard>,
    tls_acceptor: Option<TlsAcceptor>,
    decoy_host: String,
    fallback_web_addr: Option<String>,
    anytls_padding: bool,
) -> anyhow::Result<AcceptedTcp> {
    let single = [TenantKey {
        line_id: "default".into(),
        master_key,
        status: TenantStatus::Active,
    }];
    accept_server_tcp_multi(
        carrier_id,
        sock,
        peer,
        &single,
        replay_guard,
        tls_acceptor,
        decoy_host,
        fallback_web_addr,
        anytls_padding,
    )
    .await
}

/// Multi-tenant server-side TCP handshake handler supporting both BorrowDecoy (ShadowTLSv3-style)
/// and OwnCert (Cloudflare/acme.sh real cert + silent web fallback) on a SINGLE public port!
pub async fn accept_server_tcp_multi(
    carrier_id: u32,
    mut sock: TcpStream,
    peer: SocketAddr,
    tenants: &[TenantKey],
    replay_guard: Arc<ReplayGuard>,
    tls_acceptor: Option<TlsAcceptor>,
    decoy_host: String,
    fallback_web_addr: Option<String>,
    anytls_padding: bool,
) -> anyhow::Result<AcceptedTcp> {
    configure_tcp_socket(&sock);

    // Mode 2: OwnCert (real Cloudflare/ACME TLS 1.3 cert terminated locally)
    if let Some(acceptor) = tls_acceptor {
        let mut tls_stream = tokio::time::timeout(Duration::from_secs(8), acceptor.accept(sock))
            .await
            .map_err(|_| anyhow::anyhow!("server TLS accept timeout"))??;

        let mut preface = [0u8; 32];
        let mut filled = 0usize;
        while filled < 32 {
            let n = tokio::time::timeout(
                Duration::from_secs(5),
                tls_stream.read(&mut preface[filled..]),
            )
            .await
            .map_err(|_| anyhow::anyhow!("preface read timeout"))??;
            if n == 0 {
                // Short probe disconnected before 32 bytes
                serve_fallback_http(&mut tls_stream, &preface[..filled], fallback_web_addr.as_deref()).await;
                return Ok(AcceptedTcp::RelayedToDecoy);
            }
            filled += n;
            // Fast detection of plain HTTP browser request (`GET `, `POST`, `HEAD`, `PRI `)
            if filled >= 4
                && (preface.starts_with(b"GET ")
                    || preface.starts_with(b"POST")
                    || preface.starts_with(b"HEAD")
                    || preface.starts_with(b"PRI "))
            {
                debug!("OwnCert active probe / web browser from {peer}, serving fallback");
                serve_fallback_http(&mut tls_stream, &preface[..filled], fallback_web_addr.as_deref()).await;
                return Ok(AcceptedTcp::RelayedToDecoy);
            }
        }

        match verify_multi_tenant(&preface, tenants, Some(&replay_guard)) {
            Some(v) if v.status == TenantStatus::Active => {
                let (r, w) = tokio::io::split(tls_stream);
                let carrier = StealthTcpCarrier::from_parts(
                    carrier_id,
                    format!("srv-tcp-cert-{carrier_id}"),
                    r,
                    w,
                    StealthRecordReader::new_tls_inner(),
                    StealthRecordWriter::new_tls_inner(anytls_padding),
                );
                return Ok(AcceptedTcp::Authenticated {
                    line_id: v.line_id,
                    session_id: v.token.session_id,
                    carrier,
                });
            }
            Some(v) => {
                let mut rec_writer = StealthRecordWriter::new_tls_inner(false);
                let rej = Frame::new(
                    FrameType::Pong,
                    Priority::P0,
                    v.token.session_id,
                    0,
                    0,
                    0,
                    PongPayload {
                        ping_id: HANDSHAKE_REJECT_MAGIC,
                        echo_sent_ms: 0,
                        carrier_id: v.status as u32,
                        rx_goodput_bps: 0,
                        rx_loss_ppm: 0,
                    }
                    .encode(),
                );
                let _ = rec_writer.write_frame(&mut tls_stream, &rej).await;
                let _ = tls_stream.shutdown().await;
                return Ok(AcceptedTcp::Rejected {
                    line_id: v.line_id,
                    status: v.status,
                });
            }
            None => {
                debug!("OwnCert unauthenticated probe from {peer}, falling back");
                serve_fallback_http(&mut tls_stream, &preface, fallback_web_addr.as_deref()).await;
                return Ok(AcceptedTcp::RelayedToDecoy);
            }
        }
    }

    // Mode 1: BorrowDecoy (ShadowTLSv3-style no-domain genuine TLS 1.3 handshake relay)
    let mut first_buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut first_buf))
        .await
        .map_err(|_| anyhow::anyhow!("initial probe read timeout"))??;
    if n == 0 {
        return Ok(AcceptedTcp::RelayedToDecoy);
    }
    first_buf.truncate(n);

    // If it starts with TLS Handshake record (0x16) and we haven't read the full record yet, top it up.
    if first_buf.len() >= 5 && first_buf[0] == 0x16 {
        let rec_len = u16::from_be_bytes([first_buf[3], first_buf[4]]) as usize;
        let total = 5 + rec_len;
        if total <= 16384 && first_buf.len() < total {
            let old_len = first_buf.len();
            first_buf.resize(total, 0);
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                sock.read_exact(&mut first_buf[old_len..]),
            )
            .await;
        }
    }

    let first_rec = first_buf;
    let verified = if first_rec.len() >= 5 && first_rec[0] == 0x16 {
        extract_client_hello_session_id(&first_rec)
            .and_then(|sid| verify_multi_tenant(&sid, tenants, Some(&replay_guard)))
    } else {
        None
    };

    let Some(verified) = verified else {
        // Unauthenticated active prober / scanner -> transparently proxy raw TCP to genuine decoy!
        debug!("BorrowDecoy unauthenticated connection from {peer} -> relaying to {decoy_host}");
        if let Ok(Ok(mut decoy)) =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&decoy_host)).await
        {
            let _ = decoy.write_all(&first_rec).await;
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut decoy).await;
        }
        return Ok(AcceptedTcp::RelayedToDecoy);
    };

    let token = verified.token;
    let master_key = verified.master_key;

    // Authenticated client! Relay the complete genuine ServerHello/EncryptedExtensions/Certificate
    // handshake burst from decoy_host so passive DPI observes an authentic TLS 1.3 handshake
    // without premature record truncation.
    if let Ok(Ok(mut decoy)) =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&decoy_host)).await
    {
        if decoy.write_all(&first_rec).await.is_ok() {
            let mut saw_encrypted = false;
            for _ in 0..8 {
                let wait_ms = if saw_encrypted { 80 } else { 900 };
                match tokio::time::timeout(
                    Duration::from_millis(wait_ms),
                    read_raw_tls_record(&mut decoy),
                )
                .await
                {
                    Ok(Ok((rec_type, rec_bytes))) => {
                        if sock.write_all(&rec_bytes).await.is_err() {
                            anyhow::bail!("client disconnected during decoy relay");
                        }
                        if rec_type == 0x17 {
                            saw_encrypted = true;
                        }
                    }
                    _ => break,
                }
            }
        }
        drop(decoy);
    } else {
        warn!("decoy {decoy_host} unreachable; proceeding directly with TLS AppData framing");
    }

    let (c2s_key, s2c_key) = token.derive_aead_keys(&master_key);
    let mut rec_writer = StealthRecordWriter::new_aead(s2c_key, anytls_padding);
    let rec_reader = StealthRecordReader::new_aead(c2s_key);

    if verified.status != TenantStatus::Active {
        let rej = Frame::new(
            FrameType::Pong,
            Priority::P0,
            token.session_id,
            0,
            0,
            0,
            PongPayload {
                ping_id: HANDSHAKE_REJECT_MAGIC,
                echo_sent_ms: 0,
                carrier_id: verified.status as u32,
                rx_goodput_bps: 0,
                rx_loss_ppm: 0,
            }
            .encode(),
        );
        let _ = rec_writer.write_frame(&mut sock, &rej).await;
        let _ = sock.shutdown().await;
        return Ok(AcceptedTcp::Rejected {
            line_id: verified.line_id,
            status: verified.status,
        });
    }

    // Send authenticated HANDSHAKE_READY_MAGIC record so client transitions cleanly into tunnel
    let ready = Frame::new(
        FrameType::Pong,
        Priority::P0,
        token.session_id,
        0,
        0,
        0,
        PongPayload {
            ping_id: HANDSHAKE_READY_MAGIC,
            echo_sent_ms: 0,
            carrier_id,
            rx_goodput_bps: 0,
            rx_loss_ppm: 0,
        }
        .encode(),
    );
    rec_writer.write_frame(&mut sock, &ready).await?;

    let (r, w) = sock.into_split();
    let carrier = StealthTcpCarrier::from_parts(
        carrier_id,
        format!("srv-tcp-borrow-{carrier_id}"),
        r,
        w,
        rec_reader,
        rec_writer,
    );
    Ok(AcceptedTcp::Authenticated {
        line_id: verified.line_id,
        session_id: token.session_id,
        carrier,
    })
}

async fn serve_fallback_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    initial_bytes: &[u8],
    fallback_addr: Option<&str>,
) {
    if let Some(addr) = fallback_addr {
        if let Ok(Ok(mut backend)) =
            tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await
        {
            let _ = backend.write_all(initial_bytes).await;
            let _ = tokio::io::copy_bidirectional(stream, &mut backend).await;
            return;
        }
    }
    let body = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Welcome</h1><p>Service online.</p></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

pub fn configure_tcp_socket(sock: &TcpStream) {
    let _ = sock.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(sock);
    // Cap per-stripe kernel Send-Q to 512 KiB so 4 stripes still sustain 100+ Mbps at 160ms RTT
    // while making multi-second 16MB kernel bufferbloat physically impossible!
    let _ = sock_ref.set_send_buffer_size(512 * 1024);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(10));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}
