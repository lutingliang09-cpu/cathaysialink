use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::error::{ProtoError, Result};

/// Bounded per-stream reorder buffer and deduplicator.
/// Guarantees exact byte-stream ordering across heterogeneous carriers
/// (TurboUDP + N concurrent StealthTCP connections + FEC + Tail-Hedging)
/// while enforcing hard memory caps for 7x24 scraping stability.
#[derive(Debug)]
pub struct StreamReorderBuffer {
    next_seq: u32,
    fin_seq: Option<u32>,
    pending: BTreeMap<u32, Bytes>,
    buffered_bytes: usize,
    max_buffer_bytes: usize,
    gap_started_at: Option<Instant>,
    pub duplicates_dropped: u64,
}

impl StreamReorderBuffer {
    pub fn new(max_buffer_bytes: usize) -> Self {
        Self {
            next_seq: 0,
            fin_seq: None,
            pending: BTreeMap::new(),
            buffered_bytes: 0,
            max_buffer_bytes,
            gap_started_at: None,
            duplicates_dropped: 0,
        }
    }

    pub fn set_fin(&mut self, final_seq: u32) {
        if self.fin_seq.is_none() {
            self.fin_seq = Some(final_seq);
        }
    }

    pub fn is_finished(&self) -> bool {
        matches!(self.fin_seq, Some(fin) if self.next_seq >= fin)
    }

    pub fn next_expected_seq(&self) -> u32 {
        self.next_seq
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// If out-of-order chunks are waiting behind a missing head chunk,
    /// returns `(missing_seq, how_long_blocked)`.
    pub fn head_stall(&self) -> Option<(u32, Duration)> {
        self.gap_started_at
            .map(|since| (self.next_seq, since.elapsed()))
    }

    #[cfg(test)]
    pub fn force_gap_age(&mut self, age: Duration) {
        self.gap_started_at = Instant::now().checked_sub(age);
    }

    /// Insert a chunk at `seq`; returns all contiguous in-order payloads ready for immediate delivery.
    pub fn push(&mut self, seq: u32, data: Bytes) -> Result<Vec<Bytes>> {
        // Duplicate or already-delivered sequence (common with tail-hedging / FEC)
        if seq < self.next_seq || self.pending.contains_key(&seq) {
            self.duplicates_dropped += 1;
            return Ok(Vec::new());
        }

        if seq == self.next_seq {
            let mut ready = Vec::with_capacity(1 + self.pending.len().min(8));
            ready.push(data);
            self.next_seq = self.next_seq.wrapping_add(1);

            while let Some(next_chunk) = self.pending.remove(&self.next_seq) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(next_chunk.len());
                ready.push(next_chunk);
                self.next_seq = self.next_seq.wrapping_add(1);
            }
            if self.pending.is_empty() {
                self.gap_started_at = None;
            } else {
                self.gap_started_at = Some(Instant::now());
            }
            return Ok(ready);
        }

        // Future out-of-order chunk: enforce hard OOM guard
        if self.buffered_bytes + data.len() > self.max_buffer_bytes {
            return Err(ProtoError::BufferLimitExceeded(self.max_buffer_bytes));
        }
        self.buffered_bytes += data.len();
        self.pending.insert(seq, data);
        if self.gap_started_at.is_none() {
            self.gap_started_at = Some(Instant::now());
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorders_and_deduplicates_striped_chunks() {
        let mut rb = StreamReorderBuffer::new(1024 * 1024);
        assert!(rb.push(2, Bytes::from_static(b"C")).unwrap().is_empty());
        assert!(rb.push(1, Bytes::from_static(b"B")).unwrap().is_empty());
        assert!(rb.head_stall().is_some());
        // Duplicate hedged chunk 2
        assert!(rb.push(2, Bytes::from_static(b"C")).unwrap().is_empty());
        assert_eq!(rb.duplicates_dropped, 1);
        // Chunk 0 arrives -> flushes 0, 1, 2 in exact order!
        let ready = rb.push(0, Bytes::from_static(b"A")).unwrap();
        assert_eq!(
            ready,
            vec![
                Bytes::from_static(b"A"),
                Bytes::from_static(b"B"),
                Bytes::from_static(b"C")
            ]
        );
        assert_eq!(rb.buffered_bytes(), 0);
        assert!(rb.head_stall().is_none());
    }

    #[test]
    fn enforces_hard_memory_bound() {
        let mut rb = StreamReorderBuffer::new(16);
        rb.push(1, Bytes::from_static(b"0123456789")).unwrap();
        let err = rb.push(2, Bytes::from_static(b"0123456789")).unwrap_err();
        assert!(matches!(err, ProtoError::BufferLimitExceeded(16)));
    }
}
