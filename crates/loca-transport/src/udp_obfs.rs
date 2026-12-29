use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::{Rng, RngCore};
use tokio::io::ReadBuf;

/// Wire header size: 8-byte random salt + 4-byte keyed BLAKE3 MAC tag + 2-byte masked orig_len.
pub const OBFS_HEADER_LEN: usize = 14;
const MIN_INNER_QUIC_LEN: usize = 16;
const MAX_WIRE_PACKET: usize = 2048;

/// Stateless per-datagram BLAKE3 packet obfuscation codec (Salamander-style).
/// Eliminates all cleartext QUIC header signatures (Fixed-Bit, Long-Header Version, SNI/ALPN)
/// from passive DPI and ISP QUIC-specific QoS shapers, while rejecting active UDP probes
/// before Quinn ever processes a byte.
#[derive(Debug, Clone)]
pub struct UdpObfsCodec {
    stream_key: [u8; 32],
    mac_key: [u8; 32],
}

impl UdpObfsCodec {
    pub fn new(root_key: [u8; 32]) -> Self {
        let stream_key = blake3::derive_key("cyl-udp-obfs-v2-stream", &root_key);
        let mac_key = blake3::derive_key("cyl-udp-obfs-v2-mac", &root_key);
        Self {
            stream_key,
            mac_key,
        }
    }

    /// Obfuscate one QUIC datagram into `out` (returns total wire bytes written).
    pub fn seal(&self, plaintext: &[u8], out: &mut [u8; MAX_WIRE_PACKET]) -> io::Result<usize> {
        let orig_len = plaintext.len();
        if orig_len == 0 || orig_len > MAX_WIRE_PACKET - OBFS_HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp datagram exceeds obfuscation buffer",
            ));
        }

        let mut rng = rand::thread_rng();
        let mut salt = [0u8; 8];
        rng.fill_bytes(&mut salt);

        // Randomized tail padding flattens small-packet histograms (ACK/Ping) while never
        // inflating MTU-sized bulk/FEC packets past LTE/PPPoE boundaries.
        let pad_len: usize = if orig_len < 180 {
            rng.gen_range(16..=96)
        } else if orig_len < 1220 {
            rng.gen_range(0..=28)
        } else {
            0
        };
        let max_pad = (MAX_WIRE_PACKET - OBFS_HEADER_LEN - orig_len).min(pad_len);
        let body_len = 2 + orig_len + max_pad;
        let total_len = OBFS_HEADER_LEN + orig_len + max_pad;

        out[..8].copy_from_slice(&salt);
        out[12..14].copy_from_slice(&(orig_len as u16).to_be_bytes());
        out[14..14 + orig_len].copy_from_slice(plaintext);
        if max_pad > 0 {
            rng.fill_bytes(&mut out[14 + orig_len..total_len]);
        }

        // Mask [orig_len || plaintext || padding] with per-packet BLAKE3 XOF keystream
        let mut mask = [0u8; MAX_WIRE_PACKET];
        let mut xof = blake3::Hasher::new_keyed(&self.stream_key);
        xof.update(&salt);
        xof.finalize_xof().fill(&mut mask[..body_len]);
        for i in 0..body_len {
            out[12 + i] ^= mask[i];
        }

        // Compute 4-byte keyed authentication tag over (salt || masked_body)
        let tag = self.compute_tag(&salt, &out[12..total_len]);
        out[8..12].copy_from_slice(&tag);
        Ok(total_len)
    }

    /// Verify tag and de-obfuscate `buf[..wire_len]` in place, copying the exact QUIC datagram
    /// to `buf[..orig_len]`. Returns `None` on any probe, wrong key, or corrupted packet.
    pub fn open_in_place(&self, buf: &mut [u8], wire_len: usize) -> Option<usize> {
        if wire_len < OBFS_HEADER_LEN + MIN_INNER_QUIC_LEN || wire_len > buf.len() {
            return None;
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&buf[..8]);
        let expected_tag = self.compute_tag(&salt, &buf[12..wire_len]);
        // Constant-time 4-byte comparison
        let diff = (buf[8] ^ expected_tag[0])
            | (buf[9] ^ expected_tag[1])
            | (buf[10] ^ expected_tag[2])
            | (buf[11] ^ expected_tag[3]);
        if diff != 0 {
            return None;
        }

        let body_len = wire_len - 12;
        let mut mask = [0u8; MAX_WIRE_PACKET];
        if body_len > mask.len() {
            return None;
        }
        let mut xof = blake3::Hasher::new_keyed(&self.stream_key);
        xof.update(&salt);
        xof.finalize_xof().fill(&mut mask[..body_len]);
        for i in 0..body_len {
            buf[12 + i] ^= mask[i];
        }

        let orig_len = u16::from_be_bytes([buf[12], buf[13]]) as usize;
        if orig_len < MIN_INNER_QUIC_LEN || 14 + orig_len > wire_len {
            return None;
        }
        buf.copy_within(14..14 + orig_len, 0);
        Some(orig_len)
    }

    #[inline]
    fn compute_tag(&self, salt: &[u8; 8], masked_body: &[u8]) -> [u8; 4] {
        let mut h = blake3::Hasher::new_keyed(&self.mac_key);
        h.update(salt);
        h.update(masked_body);
        let digest = h.finalize();
        let b = digest.as_bytes();
        [b[0], b[1], b[2], b[3]]
    }
}

/// Quinn `AsyncUdpSocket` wrapper transparently applying `UdpObfsCodec` to every datagram.
#[derive(Debug)]
pub struct ObfsUdpSocket {
    io: tokio::net::UdpSocket,
    codec: UdpObfsCodec,
}

impl ObfsUdpSocket {
    pub fn from_std(std_sock: std::net::UdpSocket, obfs_key: [u8; 32]) -> io::Result<Arc<Self>> {
        let io = tokio::net::UdpSocket::from_std(std_sock)?;
        Ok(Arc::new(Self {
            io,
            codec: UdpObfsCodec::new(obfs_key),
        }))
    }
}

#[derive(Debug)]
struct ObfsUdpPoller {
    socket: Arc<ObfsUdpSocket>,
}

impl UdpPoller for ObfsUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ObfsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObfsUdpPoller { socket: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut wire = [0u8; MAX_WIRE_PACKET];
        let n = self.codec.seal(transmit.contents, &mut wire)?;
        self.io.try_send_to(&wire[..n], transmit.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let slice: &mut [u8] = &mut bufs[0];
            let mut rbuf = ReadBuf::new(slice);
            match self.io.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    // Windows WSAECONNRESET from ICMP port unreachable on a prior send: ignore & retry
                    continue;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(addr)) => {
                    let wire_len = rbuf.filled().len();
                    if let Some(orig_len) = self.codec.open_in_place(slice, wire_len) {
                        meta[0] = RecvMeta {
                            addr,
                            len: orig_len,
                            stride: orig_len,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                    // Unauthenticated / active probe packet: drop silently without waking Quinn!
                    continue;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_codec_roundtrips_hides_quic_signature_and_rejects_probes() {
        let key = blake3::derive_key("cyl-udp-obfs-v2", b"unit-test-secret");
        let codec = UdpObfsCodec::new(key);
        let wrong_codec = UdpObfsCodec::new([0x99u8; 32]);

        // Synthetic QUIC v1 Initial packet header (0xC3 + version 0x00000001 + payload)
        let mut quic_initial = vec![0xC3, 0x00, 0x00, 0x00, 0x01, 0x08];
        quic_initial.extend_from_slice(&[0x42u8; 1200]);

        let mut wire1 = [0u8; MAX_WIRE_PACKET];
        let mut wire2 = [0u8; MAX_WIRE_PACKET];
        let n1 = codec.seal(&quic_initial, &mut wire1).unwrap();
        let _n2 = codec.seal(&quic_initial, &mut wire2).unwrap();

        // Same plaintext produces completely distinct randomized ciphertexts
        assert_ne!(&wire1[..32], &wire2[..32]);
        // Raw QUIC Initial version bytes are absent on the wire
        assert!(!wire1[..n1].windows(5).any(|w| w == [0xC3, 0x00, 0x00, 0x00, 0x01]));

        // Wrong key or raw QUIC active probe is rejected cleanly
        let mut probe_buf = wire1;
        assert!(wrong_codec.open_in_place(&mut probe_buf, n1).is_none());
        let mut raw_probe = [0u8; 1280];
        raw_probe[..quic_initial.len()].copy_from_slice(&quic_initial);
        assert!(codec.open_in_place(&mut raw_probe, quic_initial.len()).is_none());

        // Legitimate peer recovers exact QUIC datagram
        let orig_len = codec.open_in_place(&mut wire1, n1).expect("valid packet");
        assert_eq!(orig_len, quic_initial.len());
        assert_eq!(&wire1[..orig_len], &quic_initial[..]);
    }
}
