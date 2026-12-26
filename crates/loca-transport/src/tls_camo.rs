use std::collections::VecDeque;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use rand::Rng;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use loca_proto::{Frame, ProtoError, Result};

/// TLS 1.3 ApplicationData record header (`0x17 0x03 0x03`).
const TLS_CONTENT_APP_DATA: u8 = 0x17;
const TLS_LEGACY_VER: [u8; 2] = [0x03, 0x03];
/// AnyTLS-style initial-N-record dynamic padding count to defeat TLS-in-TLS fingerprinting.
const ANYTLS_PADDED_RECORDS: u64 = 10;
/// Record plaintext format flags:
/// - `0x00`: single frame + optional AnyTLS random trailing padding
/// - `0x01`: coalesced multi-frame batch (`[u16 len][frame]...`) packed up to ~15 KB (standard HTTPS TLS record size!)
const REC_MODE_SINGLE_PADDED: u8 = 0x00;
const REC_MODE_BATCHED: u8 = 0x01;
const MAX_BATCH_PLAIN_BYTES: usize = 15_400;

/// Extract the 32-byte `legacy_session_id` from a raw TLS ClientHello record without
/// modifying or consuming the byte slice (allows verbatim active-probe forwarding to decoy!).
pub fn extract_client_hello_session_id(buf: &[u8]) -> Option<[u8; 32]> {
    // TLS record header: type(1)=0x16, ver(2), len(2)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + rec_len {
        return None;
    }
    let hs = &buf[5..5 + rec_len];
    // Handshake header: msg_type(1)=0x01 (ClientHello), len(3), client_ver(2), random(32), sid_len(1)
    if hs.len() < 39 || hs[0] != 0x01 {
        return None;
    }
    let sid_len = hs[38] as usize;
    if sid_len != 32 || hs.len() < 39 + 32 {
        return None;
    }
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&hs[39..71]);
    Some(sid)
}

/// Build a realistic Chrome-aligned TLS 1.3 ClientHello carrying `session_id` (32 bytes)
/// and genuine `sni` so both passive DPI (JA4/SNI) and decoy TLS servers accept it natively.
pub fn build_chrome_like_client_hello(sni: &str, session_id: [u8; 32]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut client_random = [0u8; 32];
    rng.fill(&mut client_random);
    let mut fake_x25519_pub = [0u8; 32];
    rng.fill(&mut fake_x25519_pub);

    let mut exts = BytesMut::with_capacity(256);

    // 1. GREASE extension (Chrome signature)
    exts.put_u16(0x4a4a);
    exts.put_u16(0);

    // 2. SNI (0x0000)
    let sni_bytes = sni.as_bytes();
    exts.put_u16(0x0000);
    exts.put_u16((sni_bytes.len() + 5) as u16);
    exts.put_u16((sni_bytes.len() + 3) as u16);
    exts.put_u8(0x00); // host_name
    exts.put_u16(sni_bytes.len() as u16);
    exts.put_slice(sni_bytes);

    // 3. extended_master_secret (0x0017)
    exts.put_u16(0x0017);
    exts.put_u16(0);

    // 4. renegotiation_info (0xff01)
    exts.put_u16(0xff01);
    exts.put_u16(1);
    exts.put_u8(0);

    // 5. supported_groups (0x000a): GREASE, x25519, secp256r1, secp384r1
    exts.put_u16(0x000a);
    exts.put_u16(10);
    exts.put_u16(8);
    exts.put_u16(0x2a2a);
    exts.put_u16(0x001d);
    exts.put_u16(0x0017);
    exts.put_u16(0x0018);

    // 6. ec_point_formats (0x000b)
    exts.put_u16(0x000b);
    exts.put_u16(2);
    exts.put_u8(1);
    exts.put_u8(0);

    // 7. session_ticket (0x0023)
    exts.put_u16(0x0023);
    exts.put_u16(0);

    // 8. ALPN (0x0010): h2, http/1.1
    exts.put_u16(0x0010);
    exts.put_u16(14);
    exts.put_u16(12);
    exts.put_u8(2);
    exts.put_slice(b"h2");
    exts.put_u8(8);
    exts.put_slice(b"http/1.1");

    // 9. status_request (0x0005)
    exts.put_u16(0x0005);
    exts.put_u16(5);
    exts.put_u8(1);
    exts.put_u32(0);

    // 10. signature_algorithms (0x000d)
    exts.put_u16(0x000d);
    exts.put_u16(18);
    exts.put_u16(16);
    for sig in [
        0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ] {
        exts.put_u16(sig);
    }

    // 11. signed_certificate_timestamp (0x0012)
    exts.put_u16(0x0012);
    exts.put_u16(0);

    // 12. key_share (0x0033): GREASE + X25519
    exts.put_u16(0x0033);
    exts.put_u16(43);
    exts.put_u16(41);
    exts.put_u16(0x2a2a);
    exts.put_u16(1);
    exts.put_u8(0);
    exts.put_u16(0x001d);
    exts.put_u16(32);
    exts.put_slice(&fake_x25519_pub);

    // 13. psk_key_exchange_modes (0x002d)
    exts.put_u16(0x002d);
    exts.put_u16(2);
    exts.put_u8(1);
    exts.put_u8(1);

    // 14. supported_versions (0x002b): GREASE, TLS 1.3, TLS 1.2
    exts.put_u16(0x002b);
    exts.put_u16(7);
    exts.put_u8(6);
    exts.put_u16(0x6a6a);
    exts.put_u16(0x0304);
    exts.put_u16(0x0303);

    // ClientHello body
    let mut body = BytesMut::with_capacity(512);
    body.put_u16(0x0303); // legacy_version TLS 1.2
    body.put_slice(&client_random);
    body.put_u8(32);
    body.put_slice(&session_id);

    // Chrome-like cipher suites
    let ciphers: &[u16] = &[
        0x1a1a, // GREASE
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    ];
    body.put_u16((ciphers.len() * 2) as u16);
    for &c in ciphers {
        body.put_u16(c);
    }
    body.put_u8(1); // compression methods len
    body.put_u8(0); // null compression
    body.put_u16(exts.len() as u16);
    body.put_slice(&exts);

    // Handshake wrapper
    let mut hs = BytesMut::with_capacity(4 + body.len());
    hs.put_u8(0x01); // ClientHello
    let blen = body.len();
    hs.put_u8(((blen >> 16) & 0xff) as u8);
    hs.put_u8(((blen >> 8) & 0xff) as u8);
    hs.put_u8((blen & 0xff) as u8);
    hs.put_slice(&body);

    // TLS record header (0x16 0x03 0x01 len)
    let mut rec = BytesMut::with_capacity(5 + hs.len());
    rec.put_u8(0x16);
    rec.put_u16(0x0301);
    rec.put_u16(hs.len() as u16);
    rec.put_slice(&hs);
    rec.to_vec()
}

/// Read one complete raw TLS record (`5-byte header + payload`).
pub async fn read_raw_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    reader.read_exact(&mut hdr).await?;
    let content_type = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        return Err(ProtoError::PayloadTooLarge(len, 18432));
    }
    let mut buf = vec![0u8; 5 + len];
    buf[..5].copy_from_slice(&hdr);
    reader.read_exact(&mut buf[5..]).await?;
    Ok((content_type, buf))
}

/// Hardware-accelerated (AES-NI/VAES via `ring`) TLS-1.3-ApplicationData framing with
/// AnyTLS early-record dynamic padding + 15 KB multi-frame coalescing after handshake!
pub struct StealthRecordWriter {
    cipher: Option<LessSafeKey>,
    nonce_seq: u64,
    anytls_padding: bool,
    scratch: Vec<u8>,
}

impl StealthRecordWriter {
    pub fn new_aead(key: [u8; 32], anytls_padding: bool) -> Self {
        let unbound = UnboundKey::new(&AES_128_GCM, &key[..16]).expect("16-byte AES-128 key");
        Self {
            cipher: Some(LessSafeKey::new(unbound)),
            nonce_seq: 0,
            anytls_padding,
            scratch: Vec::with_capacity(16_384),
        }
    }

    pub fn new_tls_inner(anytls_padding: bool) -> Self {
        Self {
            cipher: None,
            nonce_seq: 0,
            anytls_padding,
            scratch: Vec::with_capacity(16_384),
        }
    }

    pub async fn write_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        frame: &Frame,
    ) -> Result<()> {
        self.write_frames(writer, std::slice::from_ref(frame)).await
    }

    /// Coalesce 1 or more frames into realistic TLS 1.3 ApplicationData records (~15 KB during bulk
    /// transfer = 12x fewer syscalls & 12x fewer AEAD calls while matching Chrome/Nginx HTTPS records!).
    pub async fn write_frames<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        frames: &[Frame],
    ) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }

        let mut idx = 0usize;
        while idx < frames.len() {
            let need_pad = self.anytls_padding && self.nonce_seq < ANYTLS_PADDED_RECORDS;
            self.scratch.clear();
            // Reserve 5-byte TLS record header (or 2-byte OwnCert inner length header) in-place
            let hdr_len = if self.cipher.is_some() { 5 } else { 2 };
            self.scratch.resize(hdr_len, 0);

            if need_pad || frames.len() - idx == 1 {
                // Single-frame record (with AnyTLS dynamic random padding during first 10 records)
                let raw = frames[idx].encode()?;
                idx += 1;
                let pad_len: usize = if need_pad {
                    let mut rng = rand::thread_rng();
                    let target: usize = rng.gen_range(420..1360);
                    target.saturating_sub(raw.len()).min(1024)
                } else {
                    0
                };
                self.scratch.push(REC_MODE_SINGLE_PADDED);
                self.scratch.extend_from_slice(&(raw.len() as u16).to_be_bytes());
                self.scratch.extend_from_slice(&raw);
                if pad_len > 0 {
                    let start = self.scratch.len();
                    self.scratch.resize(start + pad_len, 0);
                    rand::thread_rng().fill(&mut self.scratch[start..]);
                }
            } else {
                // Packed multi-frame batch (up to ~15.4 KB plaintext -> 1 TLS 1.3 record, 1 AEAD, 1 syscall!)
                self.scratch.push(REC_MODE_BATCHED);
                let mut packed = 0usize;
                while idx < frames.len() {
                    let est = frames[idx].encoded_len() + 2;
                    if packed > 0 && (self.scratch.len() - hdr_len) + est > MAX_BATCH_PLAIN_BYTES {
                        break;
                    }
                    let raw = frames[idx].encode()?;
                    self.scratch.extend_from_slice(&(raw.len() as u16).to_be_bytes());
                    self.scratch.extend_from_slice(&raw);
                    idx += 1;
                    packed += 1;
                }
            }

            let seq = self.nonce_seq;
            self.nonce_seq = self.nonce_seq.wrapping_add(1);

            if let Some(cipher) = &self.cipher {
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
                let nonce = Nonce::assume_unique_for_key(nonce_bytes);
                // Encrypt in-place right after the 5-byte TLS record header & append 16-byte GCM tag!
                let mut plain_body = self.scratch.split_off(5);
                cipher
                    .seal_in_place_append_tag(nonce, Aad::empty(), &mut plain_body)
                    .map_err(|_| ProtoError::MalformedPayload("aead encrypt failed".into()))?;
                let ct_len = plain_body.len();
                self.scratch[0] = TLS_CONTENT_APP_DATA;
                self.scratch[1] = TLS_LEGACY_VER[0];
                self.scratch[2] = TLS_LEGACY_VER[1];
                let len_be = (ct_len as u16).to_be_bytes();
                self.scratch[3] = len_be[0];
                self.scratch[4] = len_be[1];
                self.scratch.extend_from_slice(&plain_body);
                writer.write_all(&self.scratch).await?;
            } else {
                let plain_len = self.scratch.len() - 2;
                let len_be = (plain_len as u16).to_be_bytes();
                self.scratch[0] = len_be[0];
                self.scratch[1] = len_be[1];
                writer.write_all(&self.scratch).await?;
            }
        }
        // Only flush for tokio-rustls inner TLS stream (raw TcpStream with TCP_NODELAY writes directly!)
        if self.cipher.is_none() {
            writer.flush().await?;
        }
        Ok(())
    }
}

pub struct StealthRecordReader {
    cipher: Option<LessSafeKey>,
    nonce_seq: u64,
    pending: VecDeque<Frame>,
    buf: Vec<u8>,
}

impl StealthRecordReader {
    pub fn new_aead(key: [u8; 32]) -> Self {
        let unbound = UnboundKey::new(&AES_128_GCM, &key[..16]).expect("16-byte AES-128 key");
        Self {
            cipher: Some(LessSafeKey::new(unbound)),
            nonce_seq: 0,
            pending: VecDeque::with_capacity(16),
            buf: Vec::with_capacity(16_384),
        }
    }

    pub fn new_tls_inner() -> Self {
        Self {
            cipher: None,
            nonce_seq: 0,
            pending: VecDeque::with_capacity(16),
            buf: Vec::with_capacity(16_384),
        }
    }

    pub async fn read_frame<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> Result<Frame> {
        if let Some(frame) = self.pending.pop_front() {
            return Ok(frame);
        }

        let plain_len: usize = if let Some(cipher) = &self.cipher {
            let mut hdr = [0u8; 5];
            reader.read_exact(&mut hdr).await?;
            if hdr[0] != TLS_CONTENT_APP_DATA {
                return Err(ProtoError::MalformedPayload(format!(
                    "expected TLS app data record 0x17, got {:#x}",
                    hdr[0]
                )));
            }
            let ct_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if ct_len < 16 || ct_len > 16640 {
                return Err(ProtoError::PayloadTooLarge(ct_len, 16640));
            }
            self.buf.resize(ct_len, 0);
            reader.read_exact(&mut self.buf).await?;

            let seq = self.nonce_seq;
            self.nonce_seq = self.nonce_seq.wrapping_add(1);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
            let nonce = Nonce::assume_unique_for_key(nonce_bytes);
            let pt = cipher
                .open_in_place(nonce, Aad::empty(), &mut self.buf)
                .map_err(|_| ProtoError::AuthFailed("aead decrypt failed".into()))?;
            pt.len()
        } else {
            let mut len_buf = [0u8; 2];
            reader.read_exact(&mut len_buf).await?;
            let total = u16::from_be_bytes(len_buf) as usize;
            if total < 3 || total > 16640 {
                return Err(ProtoError::PayloadTooLarge(total, 16640));
            }
            self.buf.resize(total, 0);
            reader.read_exact(&mut self.buf).await?;
            total
        };

        if plain_len < 3 {
            return Err(ProtoError::MalformedPayload("short record".into()));
        }
        let plain = &self.buf[..plain_len];
        match plain[0] {
            REC_MODE_SINGLE_PADDED => {
                let frame_len = u16::from_be_bytes([plain[1], plain[2]]) as usize;
                if 3 + frame_len > plain.len() {
                    return Err(ProtoError::MalformedPayload("invalid inner frame len".into()));
                }
                Frame::decode(Bytes::copy_from_slice(&plain[3..3 + frame_len]))
            }
            REC_MODE_BATCHED => {
                let mut pos = 1usize;
                while pos + 2 <= plain.len() {
                    let frame_len = u16::from_be_bytes([plain[pos], plain[pos + 1]]) as usize;
                    pos += 2;
                    if pos + frame_len > plain.len() {
                        return Err(ProtoError::MalformedPayload("truncated batched frame".into()));
                    }
                    let frame = Frame::decode(Bytes::copy_from_slice(&plain[pos..pos + frame_len]))?;
                    self.pending.push_back(frame);
                    pos += frame_len;
                }
                self.pending
                    .pop_front()
                    .ok_or_else(|| ProtoError::MalformedPayload("empty batched record".into()))
            }
            other => Err(ProtoError::MalformedPayload(format!(
                "unknown record mode {other:#x}"
            ))),
        }
    }
}

/// Generate a realistic self-signed ECDSA P-256 certificate for No-Domain UDP/QUIC mode,
/// returning `(cert_der, key_der, sha256_hex_pin)`.
pub fn generate_self_signed_cert(
    sni: &str,
) -> anyhow::Result<(CertificateDer<'static>, PrivateKeyDer<'static>, String)> {
    let certified = rcgen::generate_simple_self_signed(vec![sni.to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let pin = cert_sha256_hex(&cert_der);
    Ok((cert_der, key_der, pin))
}

/// Load a real Cloudflare / Let's Encrypt PEM certificate chain and private key from disk.
pub fn load_pem_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> anyhow::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String)> {
    let mut cert_reader = BufReader::new(File::open(cert_path)?);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<std::result::Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {}", cert_path.display());
    }
    let mut key_reader = BufReader::new(File::open(key_path)?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", key_path.display()))?;
    let pin = cert_sha256_hex(&certs[0]);
    Ok((certs, key, pin))
}

pub fn cert_sha256_hex(cert: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(cert.as_ref());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(deprecated)]
pub fn build_server_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> anyhow::Result<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

#[allow(deprecated)]
pub fn build_client_tls_config_webpki(alpn: Vec<Vec<u8>>) -> anyhow::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

/// Custom rustls verifier for No-Domain UDP/QUIC mode:
/// pins the exact SHA-256 hash of the server's certificate (or accepts self-signed if pin is None).
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: Option<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = &self.expected_sha256 {
            let actual = cert_sha256_hex(end_entity);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(rustls::Error::General(format!(
                    "UDP cert pin mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
pub fn build_client_tls_config_pinned(
    expected_sha256: Option<String>,
    alpn: Vec<Vec<u8>>,
) -> anyhow::Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256,
        provider: provider.clone(),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_roundtrip_extracts_exact_session_id() {
        let mut sid = [0u8; 32];
        for (i, b) in sid.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let ch = build_chrome_like_client_hello("www.microsoft.com", sid);
        let extracted = extract_client_hello_session_id(&ch).expect("must extract sid");
        assert_eq!(extracted, sid);
    }
}
