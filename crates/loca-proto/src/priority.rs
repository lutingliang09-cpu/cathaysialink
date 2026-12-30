use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// 3-tier transport-level traffic priority based purely on flow dynamics:
/// - P0: Control, DNS, OpenStream, TLS handshake records, and small interactive/keepalive messages
/// - P1: Fast-Start lane (first 1 MiB of any newly opened stream — covers HTTP/2 headers + initial media GOP)
/// - P2: Sustained bulk transfers (>1 MiB transferred)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Priority {
    P0 = 0,
    P1 = 1,
    P2 = 2,
}

impl Priority {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::P0,
            1 => Self::P1,
            _ => Self::P2,
        }
    }
}

/// Fast-Start P1 budget per newly opened stream (1 MiB covers TLS + HTTP/2 + initial IDR keyframe GOP).
pub const FAST_START_P1_BYTES: u64 = 1024 * 1024;

/// Classify an outbound application payload into P0/P1/P2 strictly from transport/flow properties.
pub fn classify_traffic(
    is_first_chunk: bool,
    target_port: u16,
    host_hint: Option<&str>,
    payload: &[u8],
    stream_bytes_transferred: u64,
) -> Priority {
    // DNS or connection setup / TLS handshake record (0x16 0x03 ..)
    if target_port == 53 || target_port == 853 || is_first_chunk {
        return Priority::P0;
    }
    if payload.len() >= 3 && payload[0] == 0x16 && payload[1] == 0x03 {
        return Priority::P0;
    }
    // Small signaling / WebSocket / RPC frames stay responsive even on long-lived flows
    if payload.len() <= 512 && stream_bytes_transferred < 256 * 1024 {
        return Priority::P0;
    }
    if stream_bytes_transferred < 32 * 1024 && payload.len() <= 1536 {
        return Priority::P0;
    }
    // Interactive API/signaling subdomains keep small packets in P0 even after initial warmup
    if let Some(host) = host_hint {
        let lower = host.to_ascii_lowercase();
        if (lower.contains("api") || lower.contains("ws") || lower.contains("im-") || lower.contains("frontier") || lower.contains("webcast"))
            && payload.len() <= 1536
        {
            return Priority::P0;
        }
    }
    // Fast-Start lane: the first 1 MiB of any newly opened stream gets P1 so freshly opened
    // pages/media streams jump immediately ahead of steady-state P2 bulk transfers.
    if stream_bytes_transferred < FAST_START_P1_BYTES {
        return Priority::P1;
    }
    Priority::P2
}

/// Strict priority queue with mild anti-starvation deficit for P2 bulk streams.
/// P0 always preempts immediately; P1 preempts P2 at 4:1 ratio so live video
/// never starves PC scraping/WebSockets while video remains smoothly paced.
#[derive(Debug)]
pub struct PriorityQueue<T> {
    p0: VecDeque<T>,
    p1: VecDeque<T>,
    p2: VecDeque<T>,
    p1_burst_count: u8,
    max_total: usize,
}

impl<T> PriorityQueue<T> {
    pub fn new(max_total: usize) -> Self {
        Self {
            p0: VecDeque::with_capacity(64),
            p1: VecDeque::with_capacity(128),
            p2: VecDeque::with_capacity(256),
            p1_burst_count: 0,
            max_total,
        }
    }

    pub fn len(&self) -> usize {
        self.p0.len() + self.p1.len() + self.p2.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn len_by_priority(&self) -> (usize, usize, usize) {
        (self.p0.len(), self.p1.len(), self.p2.len())
    }

    /// Push item; returns `Err(item)` if full (only P2 is rejected early; P0 gets extra headroom).
    pub fn push(&mut self, prio: Priority, item: T) -> Result<(), T> {
        let limit = match prio {
            Priority::P0 => self.max_total + self.max_total / 4,
            Priority::P1 => self.max_total + self.max_total / 8,
            Priority::P2 => self.max_total,
        };
        if self.len() >= limit {
            return Err(item);
        }
        match prio {
            Priority::P0 => self.p0.push_back(item),
            Priority::P1 => self.p1.push_back(item),
            Priority::P2 => self.p2.push_back(item),
        }
        Ok(())
    }

    pub fn has_hi(&self) -> bool {
        !self.p0.is_empty() || !self.p1.is_empty()
    }

    /// Retain only items matching `keep`, returning how many were evicted (used for instant
    /// cancellation purge when a logical stream is closed/reset).
    pub fn retain<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&T) -> bool,
    {
        let before = self.len();
        self.p0.retain(|x| keep(x));
        self.p1.retain(|x| keep(x));
        self.p2.retain(|x| keep(x));
        before.saturating_sub(self.len())
    }

    pub fn any<F>(&self, mut pred: F) -> bool
    where
        F: FnMut(&T) -> bool,
    {
        self.p0.iter().any(&mut pred)
            || self.p1.iter().any(&mut pred)
            || self.p2.iter().any(pred)
    }

    pub fn min_key<K: Ord, F>(&self, f: F) -> Option<K>
    where
        F: Fn(&T) -> Option<K>,
    {
        self.p0
            .iter()
            .chain(self.p1.iter())
            .chain(self.p2.iter())
            .filter_map(f)
            .min()
    }

    /// Pop only high-priority P0/P1 frames (never blocked by P2 bulk carrier saturation!).
    pub fn pop_hi(&mut self) -> Option<(Priority, T)> {
        if let Some(item) = self.p0.pop_front() {
            return Some((Priority::P0, item));
        }
        if let Some(item) = self.p1.pop_front() {
            return Some((Priority::P1, item));
        }
        None
    }

    pub fn pop(&mut self) -> Option<(Priority, T)> {
        if let Some(item) = self.p0.pop_front() {
            return Some((Priority::P0, item));
        }
        if !self.p1.is_empty() && (self.p2.is_empty() || self.p1_burst_count < 4) {
            self.p1_burst_count = self.p1_burst_count.saturating_add(1);
            return self.p1.pop_front().map(|i| (Priority::P1, i));
        }
        if let Some(item) = self.p2.pop_front() {
            self.p1_burst_count = 0;
            return Some((Priority::P2, item));
        }
        if let Some(item) = self.p1.pop_front() {
            self.p1_burst_count = 0;
            return Some((Priority::P1, item));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p0_always_preempts_bulk_video() {
        let mut q = PriorityQueue::new(64);
        for i in 0..10 {
            q.push(Priority::P2, format!("video-{i}")).unwrap();
        }
        q.push(Priority::P1, "danmaku-1".into()).unwrap();
        q.push(Priority::P0, "api-scrape-1".into()).unwrap();

        let (p, v) = q.pop().unwrap();
        assert_eq!(p, Priority::P0);
        assert_eq!(v, "api-scrape-1");

        let (p, v) = q.pop().unwrap();
        assert_eq!(p, Priority::P1);
        assert_eq!(v, "danmaku-1");
    }

    #[test]
    fn classify_flow_dynamics_correctly() {
        assert_eq!(
            classify_traffic(false, 443, Some("api.example.com"), b"{\"ok\":1}", 50_000),
            Priority::P0
        );
        // First 1 MiB of any newly opened media/CDN stream gets Fast-Start P1
        assert_eq!(
            classify_traffic(false, 443, Some("cdn.example.net"), &[0u8; 1100], 600_000),
            Priority::P1
        );
        // Sustained bulk transfer past 1 MiB settles into P2
        assert_eq!(
            classify_traffic(false, 443, Some("cdn.example.net"), &[0u8; 1100], 1_200_000),
            Priority::P2
        );
    }
}
