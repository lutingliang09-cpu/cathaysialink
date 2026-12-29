use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::{ProtoError, Result};
use crate::priority::Priority;

pub const PROTOCOL_VERSION: u8 = 2;
/// 1 (ver/prio/flags) + 1 (type) + 8 (session_id) + 4 (stream_id)
/// + 8 (frame_seq) + 4 (stream_seq) + 2 (payload_len) = 28 bytes.
pub const HEADER_LEN: usize = 28;
/// Sized cleanly below PPPoE 1480 / LTE 1420 MTU after QUIC + UDP obfs + IP overhead.
pub const MAX_PAYLOAD_LEN: usize = 1200;
/// Maximum payload for encapsulated UDP datagram frames (accommodates 1280-1500B EDNS0/UDP packets
/// + `TargetAddr` header without ever triggering `PayloadTooLarge` carrier eviction).
pub const MAX_DATAGRAM_FRAME_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    OpenStream = 0x01,
    StreamData = 0x02,
    Datagram = 0x03,
    CloseStream = 0x04,
    Ack = 0x05,
    Ping = 0x06,
    Pong = 0x07,
    FecRepair = 0x08,
    MigrateHint = 0x09,
    /// Per-stream receive-window credit replenishment (u32 delta bytes).
    WindowUpdate = 0x0A,
    /// Session-level control / mode synchronization between client and server.
    SessionCtrl = 0x0B,
}

impl TryFrom<u8> for FrameType {
    type Error = ProtoError;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0x01 => Ok(Self::OpenStream),
            0x02 => Ok(Self::StreamData),
            0x03 => Ok(Self::Datagram),
            0x04 => Ok(Self::CloseStream),
            0x05 => Ok(Self::Ack),
            0x06 => Ok(Self::Ping),
            0x07 => Ok(Self::Pong),
            0x08 => Ok(Self::FecRepair),
            0x09 => Ok(Self::MigrateHint),
            0x0A => Ok(Self::WindowUpdate),
            0x0B => Ok(Self::SessionCtrl),
            other => Err(ProtoError::UnknownFrameType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(pub u8);

impl FrameFlags {
    pub const NONE: Self = Self(0);
    pub const FIN: u8 = 0x01;
    pub const RST: u8 = 0x02;
    pub const HEDGE: u8 = 0x04;
    pub const FEC_PROTECTED: u8 = 0x08;

    pub fn new(bits: u8) -> Self {
        Self(bits & 0x0F)
    }

    pub fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    pub fn with(self, bit: u8) -> Self {
        Self((self.0 | bit) & 0x0F)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub priority: Priority,
    pub flags: FrameFlags,
    pub frame_type: FrameType,
    pub session_id: u64,
    pub stream_id: u32,
    pub frame_seq: u64,
    pub stream_seq: u32,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(
        frame_type: FrameType,
        priority: Priority,
        session_id: u64,
        stream_id: u32,
        frame_seq: u64,
        stream_seq: u32,
        payload: Bytes,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            priority,
            flags: FrameFlags::NONE,
            frame_type,
            session_id,
            stream_id,
            frame_seq,
            stream_seq,
            payload,
        }
    }

    pub fn with_flags(mut self, flags: FrameFlags) -> Self {
        self.flags = flags;
        self
    }

    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    pub fn encode(&self) -> Result<Bytes> {
        let limit = if self.frame_type == FrameType::Datagram {
            MAX_DATAGRAM_FRAME_PAYLOAD
        } else {
            MAX_PAYLOAD_LEN + 64
        };
        if self.payload.len() > limit {
            return Err(ProtoError::PayloadTooLarge(self.payload.len(), limit));
        }
        let mut buf = BytesMut::with_capacity(self.encoded_len());
        self.encode_into(&mut buf)?;
        Ok(buf.freeze())
    }

    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<()> {
        if self.payload.len() > u16::MAX as usize {
            return Err(ProtoError::PayloadTooLarge(
                self.payload.len(),
                MAX_PAYLOAD_LEN,
            ));
        }
        let vpf = ((self.version & 0x03) << 6)
            | ((self.priority.as_u8() & 0x03) << 4)
            | (self.flags.0 & 0x0F);
        dst.put_u8(vpf);
        dst.put_u8(self.frame_type as u8);
        dst.put_u64(self.session_id);
        dst.put_u32(self.stream_id);
        dst.put_u64(self.frame_seq);
        dst.put_u32(self.stream_seq);
        dst.put_u16(self.payload.len() as u16);
        dst.put_slice(&self.payload);
        Ok(())
    }

    pub fn decode(mut data: Bytes) -> Result<Self> {
        if data.len() < HEADER_LEN {
            return Err(ProtoError::IncompleteFrame {
                needed: HEADER_LEN,
                available: data.len(),
            });
        }
        let vpf = data.get_u8();
        let version = (vpf >> 6) & 0x03;
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::InvalidVersion(version));
        }
        let priority = Priority::from_u8((vpf >> 4) & 0x03);
        let flags = FrameFlags::new(vpf & 0x0F);
        let frame_type = FrameType::try_from(data.get_u8())?;
        let session_id = data.get_u64();
        let stream_id = data.get_u32();
        let frame_seq = data.get_u64();
        let stream_seq = data.get_u32();
        let payload_len = data.get_u16() as usize;

        if data.len() < payload_len {
            return Err(ProtoError::IncompleteFrame {
                needed: HEADER_LEN + payload_len,
                available: HEADER_LEN + data.len(),
            });
        }
        let payload = data.split_to(payload_len);
        Ok(Self {
            version,
            priority,
            flags,
            frame_type,
            session_id,
            stream_id,
            frame_seq,
            stream_seq,
            payload,
        })
    }

    /// Peek header in a streaming buffer to see if a complete frame is available.
    pub fn try_decode_from_buf(src: &mut BytesMut) -> Result<Option<Self>> {
        if src.len() < HEADER_LEN {
            return Ok(None);
        }
        let payload_len = u16::from_be_bytes([src[26], src[27]]) as usize;
        let total = HEADER_LEN + payload_len;
        if total > HEADER_LEN + MAX_DATAGRAM_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge(
                payload_len,
                MAX_DATAGRAM_FRAME_PAYLOAD,
            ));
        }
        if src.len() < total {
            return Ok(None);
        }
        let raw = src.split_to(total).freeze();
        Self::decode(raw).map(Some)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum TargetKind {
    Tcp = 1,
    Udp = 2,
}

impl TryFrom<u8> for TargetKind {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            _ => Err(ProtoError::MalformedPayload(format!(
                "invalid target kind {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Ipv6(_, p) | Self::Domain(_, p) => *p,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ipv4(ip, _) => ip.to_string(),
            Self::Ipv6(ip, _) => ip.to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Ipv4(ip, port) => {
                dst.put_u8(1);
                dst.put_slice(&ip.octets());
                dst.put_u16(*port);
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    return Err(ProtoError::MalformedPayload("domain too long".into()));
                }
                dst.put_u8(3);
                dst.put_u8(bytes.len() as u8);
                dst.put_slice(bytes);
                dst.put_u16(*port);
            }
            Self::Ipv6(ip, port) => {
                dst.put_u8(4);
                dst.put_slice(&ip.octets());
                dst.put_u16(*port);
            }
        }
        Ok(())
    }

    pub fn decode(buf: &mut Bytes) -> Result<Self> {
        if !buf.has_remaining() {
            return Err(ProtoError::MalformedPayload("empty target addr".into()));
        }
        let atyp = buf.get_u8();
        match atyp {
            1 => {
                if buf.remaining() < 6 {
                    return Err(ProtoError::MalformedPayload("truncated ipv4".into()));
                }
                let mut oct = [0u8; 4];
                buf.copy_to_slice(&mut oct);
                let port = buf.get_u16();
                Ok(Self::Ipv4(Ipv4Addr::from(oct), port))
            }
            3 => {
                if !buf.has_remaining() {
                    return Err(ProtoError::MalformedPayload("missing domain len".into()));
                }
                let len = buf.get_u8() as usize;
                if buf.remaining() < len + 2 {
                    return Err(ProtoError::MalformedPayload("truncated domain".into()));
                }
                let dom_bytes = buf.split_to(len);
                let domain = String::from_utf8(dom_bytes.to_vec())
                    .map_err(|_| ProtoError::MalformedPayload("non-utf8 domain".into()))?;
                let port = buf.get_u16();
                Ok(Self::Domain(domain, port))
            }
            4 => {
                if buf.remaining() < 18 {
                    return Err(ProtoError::MalformedPayload("truncated ipv6".into()));
                }
                let mut oct = [0u8; 16];
                buf.copy_to_slice(&mut oct);
                let port = buf.get_u16();
                Ok(Self::Ipv6(Ipv6Addr::from(oct), port))
            }
            other => Err(ProtoError::MalformedPayload(format!(
                "unknown atyp {other}"
            ))),
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ipv4(ip, p) => write!(f, "{ip}:{p}"),
            Self::Ipv6(ip, p) => write!(f, "[{ip}]:{p}"),
            Self::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenStreamPayload {
    pub kind: TargetKind,
    pub target: TargetAddr,
    pub initial_data: Bytes,
}

impl OpenStreamPayload {
    pub fn encode(&self) -> Result<Bytes> {
        let mut dst = BytesMut::with_capacity(64 + self.initial_data.len());
        dst.put_u8(self.kind as u8);
        self.target.encode_into(&mut dst)?;
        dst.put_slice(&self.initial_data);
        Ok(dst.freeze())
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if !buf.has_remaining() {
            return Err(ProtoError::MalformedPayload("empty open stream".into()));
        }
        let kind = TargetKind::try_from(buf.get_u8())?;
        let target = TargetAddr::decode(&mut buf)?;
        Ok(Self {
            kind,
            target,
            initial_data: buf,
        })
    }
}

/// QUIC-style delta-compressed variable-length range ACK payload with Dense Bitmap extension
/// supporting huge CN-EU/US BDP under 10-25% random loss with ZERO SACK truncation:
/// - `<= 130` disjoint ranges: sparse `(delta_start: u32, span_len: u32)` list (8B/range, exact wire compat)
/// - `> 130` disjoint ranges: Dense Bitmap (`count = 0xFFFF` sentinel), packing up to 8,192
///   consecutive frames (`1,024` bytes, `< 1,200B` MTU) in ONE single UDP datagram with zero omission!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckPayload {
    pub cumulative_acked_seq: u64,
    pub largest_acked_seq: u64,
    pub carrier_id: u32,
    pub rx_loss_ppm: u32,
    pub rx_goodput_bps: u64,
    /// Selective ACK ranges `(start, end)` inclusive, sorted ascending, all `> cumulative_acked_seq`.
    pub ranges: Vec<(u64, u64)>,
}

impl AckPayload {
    pub const MAX_ENCODED_RANGES: usize = 130;
    pub const DENSE_BITMAP_SENTINEL: u16 = 0xFFFF;
    /// Total exact sequence bits carried by one Dense Bitmap ACK (`1,024` bytes -> `<= 1,079B` payload).
    pub const DENSE_BITMAP_MAX_BITS: usize = 8_192;

    fn write_bitmap_window(
        dst: &mut BytesMut,
        base: u64,
        bit_count: usize,
        ranges: &[(u64, u64)],
    ) {
        let byte_len = (bit_count + 7) / 8;
        let mut bits = vec![0u8; byte_len];
        let win_end = base.saturating_add(bit_count as u64).saturating_sub(1);
        for &(s, e) in ranges {
            if e < base {
                continue;
            }
            if s > win_end {
                break;
            }
            let lo = (s.max(base) - base) as usize;
            let hi = (e.min(win_end) - base) as usize;
            let mut idx = lo;
            while idx <= hi {
                if (idx & 7) == 0 && idx + 7 <= hi {
                    bits[idx >> 3] = 0xFF;
                    idx += 8;
                } else {
                    bits[idx >> 3] |= 1u8 << (idx & 7);
                    idx += 1;
                }
            }
        }
        dst.put_u64(base);
        dst.put_u16(byte_len as u16);
        dst.put_slice(&bits);
    }

    pub fn encode(&self) -> Bytes {
        if self.ranges.len() > Self::MAX_ENCODED_RANGES
            && self.largest_acked_seq > self.cumulative_acked_seq
        {
            let span = self.largest_acked_seq - self.cumulative_acked_seq;
            let mut dst = BytesMut::with_capacity(34 + 1 + 20 + Self::DENSE_BITMAP_MAX_BITS / 8);
            dst.put_u64(self.cumulative_acked_seq);
            dst.put_u64(self.largest_acked_seq);
            dst.put_u32(self.carrier_id);
            dst.put_u32(self.rx_loss_ppm);
            dst.put_u64(self.rx_goodput_bps);
            dst.put_u16(Self::DENSE_BITMAP_SENTINEL);
            if span <= Self::DENSE_BITMAP_MAX_BITS as u64 {
                dst.put_u8(1);
                Self::write_bitmap_window(
                    &mut dst,
                    self.cumulative_acked_seq + 1,
                    span as usize,
                    &self.ranges,
                );
            } else {
                // Dual 4,096-frame windows: covers BOTH oldest gap horizon AND newest 4,096-frame flight!
                let half = Self::DENSE_BITMAP_MAX_BITS / 2;
                dst.put_u8(2);
                Self::write_bitmap_window(
                    &mut dst,
                    self.cumulative_acked_seq + 1,
                    half,
                    &self.ranges,
                );
                let tail_base = self
                    .largest_acked_seq
                    .saturating_sub(half as u64 - 1)
                    .max(self.cumulative_acked_seq + 1 + half as u64);
                let tail_bits = (self.largest_acked_seq - tail_base + 1).min(half as u64) as usize;
                Self::write_bitmap_window(&mut dst, tail_base, tail_bits, &self.ranges);
            }
            return dst.freeze();
        }

        let mut encoded_pairs: Vec<(u32, u32)> =
            Vec::with_capacity(self.ranges.len().min(Self::MAX_ENCODED_RANGES));
        let mut cursor = self.cumulative_acked_seq;
        for &(s, e) in self.ranges.iter().take(Self::MAX_ENCODED_RANGES) {
            if s <= cursor || e < s {
                continue;
            }
            let delta = s - cursor;
            let span = e - s;
            if delta > u32::MAX as u64 || span > u32::MAX as u64 {
                break;
            }
            encoded_pairs.push((delta as u32, span as u32));
            cursor = e;
        }
        let count = encoded_pairs.len();
        let mut dst = BytesMut::with_capacity(34 + count * 8);
        dst.put_u64(self.cumulative_acked_seq);
        dst.put_u64(self.largest_acked_seq);
        dst.put_u32(self.carrier_id);
        dst.put_u32(self.rx_loss_ppm);
        dst.put_u64(self.rx_goodput_bps);
        dst.put_u16(count as u16);
        for (delta, span) in encoded_pairs {
            dst.put_u32(delta);
            dst.put_u32(span);
        }
        dst.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.len() < 34 {
            return Err(ProtoError::MalformedPayload("truncated range ack".into()));
        }
        let cumulative_acked_seq = buf.get_u64();
        let largest_acked_seq = buf.get_u64();
        let carrier_id = buf.get_u32();
        let rx_loss_ppm = buf.get_u32();
        let rx_goodput_bps = buf.get_u64();
        let count = buf.get_u16();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        if count == Self::DENSE_BITMAP_SENTINEL {
            if !buf.has_remaining() {
                return Err(ProtoError::MalformedPayload(
                    "truncated dense bitmap ack".into(),
                ));
            }
            let win_count = buf.get_u8() as usize;
            if win_count == 0 || win_count > 2 {
                return Err(ProtoError::MalformedPayload(format!(
                    "invalid dense bitmap window count {win_count}"
                )));
            }
            for _ in 0..win_count {
                if buf.remaining() < 10 {
                    return Err(ProtoError::MalformedPayload(
                        "truncated dense bitmap window header".into(),
                    ));
                }
                let base = buf.get_u64();
                let byte_len = buf.get_u16() as usize;
                if byte_len > Self::DENSE_BITMAP_MAX_BITS / 8 || buf.remaining() < byte_len {
                    return Err(ProtoError::MalformedPayload(
                        "invalid dense bitmap window length".into(),
                    ));
                }
                let bytes = buf.split_to(byte_len);
                let mut run_start: Option<u64> = None;
                for (bi, &byte) in bytes.iter().enumerate() {
                    if byte == 0xFF {
                        if run_start.is_none() {
                            run_start = Some(base + (bi as u64) * 8);
                        }
                        continue;
                    }
                    if byte == 0x00 {
                        if let Some(rs) = run_start.take() {
                            let re = base + (bi as u64) * 8 - 1;
                            if let Some(last) = ranges.last_mut() {
                                if rs <= last.1.saturating_add(1) {
                                    last.1 = last.1.max(re);
                                } else {
                                    ranges.push((rs, re));
                                }
                            } else {
                                ranges.push((rs, re));
                            }
                        }
                        continue;
                    }
                    for bit in 0..8u64 {
                        let seq = base + (bi as u64) * 8 + bit;
                        if (byte & (1u8 << bit)) != 0 {
                            if run_start.is_none() {
                                run_start = Some(seq);
                            }
                        } else if let Some(rs) = run_start.take() {
                            let re = seq - 1;
                            if let Some(last) = ranges.last_mut() {
                                if rs <= last.1.saturating_add(1) {
                                    last.1 = last.1.max(re);
                                } else {
                                    ranges.push((rs, re));
                                }
                            } else {
                                ranges.push((rs, re));
                            }
                        }
                    }
                }
                if let Some(rs) = run_start {
                    let re = base + (byte_len as u64) * 8 - 1;
                    if let Some(last) = ranges.last_mut() {
                        if rs <= last.1.saturating_add(1) {
                            last.1 = last.1.max(re);
                        } else {
                            ranges.push((rs, re));
                        }
                    } else {
                        ranges.push((rs, re));
                    }
                }
            }
        } else {
            let count = count as usize;
            if buf.remaining() < count * 8 {
                return Err(ProtoError::MalformedPayload("truncated ack ranges".into()));
            }
            ranges.reserve(count);
            let mut cursor = cumulative_acked_seq;
            for _ in 0..count {
                let delta = buf.get_u32() as u64;
                let span = buf.get_u32() as u64;
                let s = cursor.saturating_add(delta);
                let e = s.saturating_add(span);
                ranges.push((s, e));
                cursor = e;
            }
        }
        Ok(Self {
            cumulative_acked_seq,
            largest_acked_seq,
            carrier_id,
            rx_loss_ppm,
            rx_goodput_bps,
            ranges,
        })
    }

    /// True ONLY when this ACK had to omit a middle band (span > 8,192 frames with >130 holes).
    /// With 8,192-frame Dense Bitmap ACKs, all normal 10-25% loss flights have `is_truncated() == false`!
    pub fn is_truncated(&self) -> bool {
        self.largest_acked_seq
            .saturating_sub(self.cumulative_acked_seq)
            > Self::DENSE_BITMAP_MAX_BITS as u64
            && self.ranges.len() >= Self::MAX_ENCODED_RANGES
    }

    pub fn acks_seq(&self, seq: u64) -> bool {
        if seq <= self.cumulative_acked_seq {
            return true;
        }
        self.ranges
            .binary_search_by(|&(s, e)| {
                if seq < s {
                    std::cmp::Ordering::Greater
                } else if seq > e {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingPayload {
    pub ping_id: u64,
    pub sent_ms: u64,
    pub carrier_id: u32,
}

impl PingPayload {
    pub const LEN: usize = 20;

    pub fn encode(&self) -> Bytes {
        let mut dst = BytesMut::with_capacity(Self::LEN);
        dst.put_u64(self.ping_id);
        dst.put_u64(self.sent_ms);
        dst.put_u32(self.carrier_id);
        dst.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.len() < Self::LEN {
            return Err(ProtoError::MalformedPayload("truncated ping".into()));
        }
        Ok(Self {
            ping_id: buf.get_u64(),
            sent_ms: buf.get_u64(),
            carrier_id: buf.get_u32(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PongPayload {
    pub ping_id: u64,
    pub echo_sent_ms: u64,
    pub carrier_id: u32,
    pub rx_goodput_bps: u64,
    pub rx_loss_ppm: u32,
}

impl PongPayload {
    pub const LEN: usize = 32;

    pub fn encode(&self) -> Bytes {
        let mut dst = BytesMut::with_capacity(Self::LEN);
        dst.put_u64(self.ping_id);
        dst.put_u64(self.echo_sent_ms);
        dst.put_u32(self.carrier_id);
        dst.put_u64(self.rx_goodput_bps);
        dst.put_u32(self.rx_loss_ppm);
        dst.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.len() < Self::LEN {
            return Err(ProtoError::MalformedPayload("truncated pong".into()));
        }
        Ok(Self {
            ping_id: buf.get_u64(),
            echo_sent_ms: buf.get_u64(),
            carrier_id: buf.get_u32(),
            rx_goodput_bps: buf.get_u64(),
            rx_loss_ppm: buf.get_u32(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowUpdatePayload {
    /// Monotonic cumulative maximum stream byte offset permitted by receiver (RFC 9000 MAX_STREAM_DATA).
    /// Idempotent and immune to duplicate/reordered/dropped control frames.
    pub max_stream_data: u64,
}

impl WindowUpdatePayload {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(8);
        out.put_u64(self.max_stream_data);
        out.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.remaining() < 8 {
            return Err(ProtoError::MalformedPayload("short window update".into()));
        }
        Ok(Self {
            max_stream_data: buf.get_u64(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCtrlPayload {
    /// Wire code for `EngineMode`: 0=AutoAdaptive, 1=TikTokLivePriority(LowLatency), 2=MultiTcpStealth, 3=UdpTurbo
    pub engine_mode: u8,
    /// Wire code for `CarrierRole`: 0=Bidirectional, 1=ControlUplinkOnly, 2=BulkDownlinkOnly
    pub carrier_role: u8,
}

impl SessionCtrlPayload {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(2);
        out.put_u8(self.engine_mode);
        out.put_u8(self.carrier_role);
        out.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.remaining() < 2 {
            return Err(ProtoError::MalformedPayload("short session ctrl".into()));
        }
        Ok(Self {
            engine_mode: buf.get_u8(),
            carrier_role: buf.get_u8(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_frame_and_open_stream() {
        let open = OpenStreamPayload {
            kind: TargetKind::Tcp,
            target: TargetAddr::Domain("webcast.tiktok.com".into(), 443),
            initial_data: Bytes::from_static(b"GET /live HTTP/1.1"),
        };
        let frame = Frame::new(
            FrameType::OpenStream,
            Priority::P0,
            0xDEAD_BEEF_CAFE_BABE,
            42,
            1001,
            0,
            open.encode().unwrap(),
        )
        .with_flags(FrameFlags::new(FrameFlags::FEC_PROTECTED | FrameFlags::HEDGE));

        let raw = frame.encode().unwrap();
        let decoded = Frame::decode(raw).unwrap();
        assert_eq!(decoded, frame);
        let decoded_open = OpenStreamPayload::decode(decoded.payload).unwrap();
        assert_eq!(decoded_open, open);
    }

    #[test]
    fn streaming_partial_decode() {
        let f1 = Frame::new(
            FrameType::StreamData,
            Priority::P2,
            7,
            1,
            10,
            0,
            Bytes::from_static(b"chunk-one"),
        );
        let f2 = Frame::new(
            FrameType::StreamData,
            Priority::P1,
            7,
            2,
            11,
            0,
            Bytes::from_static(b"chunk-two-ws"),
        );
        let mut buf = BytesMut::new();
        let b1 = f1.encode().unwrap();
        let b2 = f2.encode().unwrap();
        buf.extend_from_slice(&b1[..10]);
        assert!(Frame::try_decode_from_buf(&mut buf).unwrap().is_none());
        buf.extend_from_slice(&b1[10..]);
        buf.extend_from_slice(&b2);
        assert_eq!(Frame::try_decode_from_buf(&mut buf).unwrap(), Some(f1));
        assert_eq!(Frame::try_decode_from_buf(&mut buf).unwrap(), Some(f2));
        assert!(buf.is_empty());
    }

    #[test]
    fn delta_compressed_ack_handles_130_ranges_under_mtu() {
        let mut ranges = Vec::new();
        for i in 0..130u64 {
            let s = 1000 + i * 5 + 2;
            ranges.push((s, s + 2));
        }
        let ack = AckPayload {
            cumulative_acked_seq: 1000,
            largest_acked_seq: 1650,
            carrier_id: 7,
            rx_loss_ppm: 12_000,
            rx_goodput_bps: 12_000_000,
            ranges: ranges.clone(),
        };
        let encoded = ack.encode();
        assert!(encoded.len() <= MAX_PAYLOAD_LEN, "encoded ack len {} > MTU", encoded.len());
        let decoded = AckPayload::decode(encoded).unwrap();
        assert_eq!(decoded, ack);
        assert!(decoded.acks_seq(1000));
        assert!(!decoded.acks_seq(1001));
        assert!(decoded.acks_seq(ranges[129].1));
    }

    #[test]
    fn dense_bitmap_ack_roundtrips_1500_disjoint_gaps_under_mtu_with_zero_truncation() {
        // 1,500 disjoint received frames (every even seq from 1002..=4000 -> span = 3,000 <= 8,192)
        let mut ranges = Vec::with_capacity(1500);
        for i in 1..=1500u64 {
            let seq = 1000 + i * 2;
            ranges.push((seq, seq));
        }
        let ack = AckPayload {
            cumulative_acked_seq: 1000,
            largest_acked_seq: 4000,
            carrier_id: 9,
            rx_loss_ppm: 150_000,
            rx_goodput_bps: 6_500_000,
            ranges: ranges.clone(),
        };
        let encoded = ack.encode();
        assert!(
            encoded.len() <= MAX_PAYLOAD_LEN,
            "dense bitmap ack len {} > MTU {}",
            encoded.len(),
            MAX_PAYLOAD_LEN
        );
        let decoded = AckPayload::decode(encoded).unwrap();
        assert!(!decoded.is_truncated(), "span 3000 must have ZERO truncation");
        assert_eq!(decoded, ack);
        assert!(decoded.acks_seq(1000));
        assert!(!decoded.acks_seq(1001));
        assert!(decoded.acks_seq(2500));
        assert!(!decoded.acks_seq(2501));
        assert!(decoded.acks_seq(4000));

        // Extreme >8,192 span with >130 gaps: dual-window covers BOTH oldest 4,096 and newest 4,096!
        let mut huge_ranges = Vec::with_capacity(5500);
        for i in 1..=5500u64 {
            let seq = i * 2;
            huge_ranges.push((seq, seq));
        }
        let huge_ack = AckPayload {
            cumulative_acked_seq: 0,
            largest_acked_seq: 11_000,
            carrier_id: 9,
            rx_loss_ppm: 200_000,
            rx_goodput_bps: 6_000_000,
            ranges: huge_ranges,
        };
        let enc_huge = huge_ack.encode();
        assert!(enc_huge.len() <= MAX_PAYLOAD_LEN);
        let dec_huge = AckPayload::decode(enc_huge).unwrap();
        assert!(dec_huge.is_truncated());
        assert!(dec_huge.acks_seq(2));
        assert!(dec_huge.acks_seq(4096));
        assert!(!dec_huge.acks_seq(4095));
        assert!(dec_huge.acks_seq(11_000));
        assert!(dec_huge.acks_seq(7000));
        assert!(!dec_huge.acks_seq(7001));
    }

    #[test]
    fn large_datagram_frame_roundtrips_without_payload_too_large() {
        let open_like = OpenStreamPayload {
            kind: TargetKind::Udp,
            target: TargetAddr::Domain("api16-normal-c-alisg.tiktokv.com".into(), 443),
            initial_data: Bytes::from(vec![0xAB; 1400]),
        }
        .encode()
        .unwrap();
        let frame = Frame::new(
            FrameType::Datagram,
            Priority::P1,
            42,
            50001,
            1,
            0,
            open_like,
        );
        let encoded = frame.encode().unwrap();
        let mut buf = BytesMut::from(encoded.as_ref());
        let decoded = Frame::try_decode_from_buf(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn v2_window_update_and_session_ctrl_roundtrip() {
        let wu = WindowUpdatePayload {
            max_stream_data: 4 * 1024 * 1024 + 512 * 1024,
        };
        let f_wu = Frame::new(FrameType::WindowUpdate, Priority::P0, 1, 7, 0, 0, wu.encode());
        let d_wu = Frame::decode(f_wu.encode().unwrap()).unwrap();
        assert_eq!(d_wu.version, 2);
        assert_eq!(WindowUpdatePayload::decode(d_wu.payload).unwrap(), wu);

        let sc = SessionCtrlPayload {
            engine_mode: 2,
            carrier_role: 1,
        };
        let f_sc = Frame::new(FrameType::SessionCtrl, Priority::P0, 1, 0, 0, 0, sc.encode());
        let d_sc = Frame::decode(f_sc.encode().unwrap()).unwrap();
        assert_eq!(SessionCtrlPayload::decode(d_sc.payload).unwrap(), sc);
    }
}
