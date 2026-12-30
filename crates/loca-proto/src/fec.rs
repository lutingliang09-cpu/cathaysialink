use std::collections::{BTreeMap, VecDeque};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::{ProtoError, Result};
use crate::frame::{Frame, FrameFlags, FrameType};
use crate::priority::Priority;

/// GF(2^8) arithmetic with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

impl Gf256Tables {
    const fn new() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        let mut i = 0;
        while i < 255 {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
            i += 1;
        }
        exp[510] = exp[0];
        exp[511] = exp[1];
        Self { exp, log }
    }
}

static GF: Gf256Tables = Gf256Tables::new();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let idx = GF.log[a as usize] as usize + GF.log[b as usize] as usize;
    GF.exp[idx]
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    let idx = 255usize - GF.log[a as usize] as usize;
    GF.exp[idx]
}

/// Deterministic non-zero Cauchy/Vandermonde coefficient in GF(2^8) for `(seed, offset)`.
/// Guarantees full-rank submatrices for recovering multi-packet burst erasures.
#[inline]
fn fec_coeff(seed: u8, offset: usize) -> u8 {
    // Cauchy matrix entry 1 / (x_i ^ y_j) where x_i in [1..=127], y_j in [128..=255]
    // Distinct x_i and y_j guarantees every square submatrix is invertible over GF(2^8)!
    let xi = (seed % 127) + 1;
    let yj = ((offset as u8) % 128) | 0x80;
    gf_inv(xi ^ yj)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdaptiveFecConfig {
    pub enabled: bool,
    /// Hard redundancy cap to prevent Kcptun-style traffic amplification avalanche (default 0.20 = 20%).
    pub max_redundancy: f32,
    /// Loss threshold below which zero FEC overhead is transmitted (default 0.01 = 1%).
    pub min_loss_trigger: f32,
    /// Sliding window length in source frames (default 10).
    pub window_size: usize,
    /// Proactive protection for P0 control/API frames when loss >= 2%.
    pub protect_p0_proactively: bool,
}

impl Default for AdaptiveFecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_redundancy: 0.35,
            min_loss_trigger: 0.005,
            window_size: 20,
            protect_p0_proactively: true,
        }
    }
}

/// Encoded sliding-window repair payload placed inside a `FrameType::FecRepair` frame.
/// Carries an exact 64-bit `member_mask` so P0 priority preemption (non-contiguous `frame_seq`)
/// NEVER causes encoder/decoder equation mismatch!
#[derive(Debug, Clone)]
pub struct RepairPacket {
    pub base_seq: u64,
    /// Bit `off` (0..64) set iff `base_seq + off` was included in this linear combination.
    pub member_mask: u64,
    pub seed: u8,
    /// Length-prefixed + 4-byte BLAKE3-verified source frame bytes linearized over GF(2^8).
    pub coded_data: Bytes,
}

impl RepairPacket {
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(17 + self.coded_data.len());
        out.put_u64(self.base_seq);
        out.put_u64(self.member_mask);
        out.put_u8(self.seed);
        out.put_slice(&self.coded_data);
        out.freeze()
    }

    pub fn decode(mut buf: Bytes) -> Result<Self> {
        if buf.len() < 17 {
            return Err(ProtoError::MalformedPayload("truncated fec repair".into()));
        }
        let base_seq = buf.get_u64();
        let member_mask = buf.get_u64();
        let seed = buf.get_u8();
        Ok(Self {
            base_seq,
            member_mask,
            seed,
            coded_data: buf,
        })
    }
}

fn pack_source_bytes(frame: &Frame) -> Result<Vec<u8>> {
    let encoded = frame.encode()?;
    let tag = blake3::hash(&encoded);
    let mut padded = Vec::with_capacity(6 + encoded.len());
    padded.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
    padded.extend_from_slice(&tag.as_bytes()[0..4]);
    padded.extend_from_slice(&encoded);
    Ok(padded)
}

/// Number of interleaved coding lanes (stride-2 interleaving splits a 6-packet consecutive
/// ISP tail-drop burst into 3 erasures per lane so Cauchy GF(2^8) solves all 6 in 0 extra RTT!).
const FEC_INTERLEAVE_LANES: usize = 2;
/// Stagger delay (in source frames) before emitting a generated repair packet so repair packets
/// physically cross ISP routers AFTER the source micro-burst instead of dying in the same drop!
const FEC_REPAIR_STAGGER_FRAMES: usize = 3;

/// Sender-side adaptive 2-lane interleaved sliding-window GF(2^8) Cauchy FEC encoder
/// with burst-resistant temporal staggering.
pub struct SlidingWindowFecEncoder {
    cfg: AdaptiveFecConfig,
    lanes: [VecDeque<(u64, Vec<u8>)>; FEC_INTERLEAVE_LANES],
    credits: [f32; FEC_INTERLEAVE_LANES],
    /// Repairs delayed by `FEC_REPAIR_STAGGER_FRAMES` source ticks (or flushed after 4ms idle).
    stagger_queue: VecDeque<(u64, std::time::Instant, Frame)>,
    frame_counter: u64,
    last_seq: u64,
    seed_counter: u8,
    pub repair_frames_emitted: u64,
}

impl SlidingWindowFecEncoder {
    pub fn new(cfg: AdaptiveFecConfig) -> Self {
        let per_lane = (cfg.window_size / FEC_INTERLEAVE_LANES).max(4);
        Self {
            lanes: [
                VecDeque::with_capacity(per_lane + 2),
                VecDeque::with_capacity(per_lane + 2),
            ],
            credits: [0.0; FEC_INTERLEAVE_LANES],
            stagger_queue: VecDeque::with_capacity(16),
            frame_counter: 0,
            last_seq: 0,
            cfg,
            seed_counter: 1,
            repair_frames_emitted: 0,
        }
    }

    pub fn config(&self) -> &AdaptiveFecConfig {
        &self.cfg
    }

    pub fn set_config(&mut self, cfg: AdaptiveFecConfig) {
        self.cfg = cfg;
        let per_lane = (self.cfg.window_size / FEC_INTERLEAVE_LANES).max(4);
        for lane in &mut self.lanes {
            while lane.len() > per_lane {
                lane.pop_front();
            }
        }
    }

    /// Compute current adaptive redundancy ratio (0.0 ..= max_redundancy).
    /// Zero-stall profile: zero overhead on clean links (`< min_loss_trigger`), ramps smoothly
    /// via `loss * 1.65 + 0.04` up to `max_redundancy` (35%) to absorb multi-packet evening bursts!
    pub fn current_redundancy(&self, measured_loss: f32) -> f32 {
        if !self.cfg.enabled || measured_loss < self.cfg.min_loss_trigger {
            return 0.0;
        }
        (measured_loss * 1.65 + 0.04).clamp(0.0, self.cfg.max_redundancy)
    }

    /// Flush any temporally staggered repair frames whose idle age exceeded `max_age`
    /// (ensures tail frames of short TikTok API responses or video chunks never wait indefinitely).
    pub fn flush_staggered_repairs(&mut self, max_age: std::time::Duration) -> Vec<Frame> {
        let now = std::time::Instant::now();
        let mut ready = Vec::new();
        while let Some(&(_, created_at, _)) = self.stagger_queue.front() {
            if now.saturating_duration_since(created_at) >= max_age {
                if let Some((_, _, f)) = self.stagger_queue.pop_front() {
                    ready.push(f);
                }
            } else {
                break;
            }
        }
        ready
    }

    /// Feed a newly transmitted source frame; returns 0 or more ready `FecRepair` frames to send.
    pub fn on_source_frame(
        &mut self,
        source_frame: &Frame,
        measured_loss: f32,
        next_repair_seq: &mut impl FnMut() -> u64,
    ) -> Result<Vec<Frame>> {
        if !self.cfg.enabled {
            return Ok(Vec::new());
        }
        // Only feed monotonically advancing fresh frames into the sliding FEC window
        // (rescued/retransmitted frames with older seqs are already protected separately).
        if source_frame.frame_seq <= self.last_seq {
            return Ok(Vec::new());
        }
        self.last_seq = source_frame.frame_seq;
        let padded = pack_source_bytes(source_frame)?;

        let lane_idx = (self.frame_counter as usize) % FEC_INTERLEAVE_LANES;
        self.frame_counter = self.frame_counter.wrapping_add(1);

        let per_lane = (self.cfg.window_size / FEC_INTERLEAVE_LANES).max(4);
        let newest = source_frame.frame_seq;
        let lane = &mut self.lanes[lane_idx];
        lane.push_back((source_frame.frame_seq, padded));
        // Keep each lane within 64-seq bitmask span and per-lane capacity
        while lane.len() > per_lane
            || lane
                .front()
                .map(|&(s, _)| newest.saturating_sub(s) >= 64)
                .unwrap_or(false)
        {
            lane.pop_front();
        }

        // First pop any staggered repair packets whose stagger delay has elapsed
        let mut out = Vec::new();
        while let Some(&(release_at, _, _)) = self.stagger_queue.front() {
            if self.frame_counter >= release_at {
                if let Some((_, _, f)) = self.stagger_queue.pop_front() {
                    out.push(f);
                }
            } else {
                break;
            }
        }

        let redundancy = self.current_redundancy(measured_loss);
        if redundancy <= 0.0 {
            self.credits[lane_idx] = 0.0;
            return Ok(out);
        }

        self.credits[lane_idx] += redundancy;
        // Proactive single repair boost for P0/P1 interactive frames under active loss
        if self.cfg.protect_p0_proactively
            && matches!(source_frame.priority, Priority::P0 | Priority::P1)
            && measured_loss >= 0.015
            && self.credits[lane_idx] < 1.0
        {
            self.credits[lane_idx] += (redundancy * 1.5).min(0.55);
        }

        let mut emitted = 0usize;
        while self.credits[lane_idx] >= 1.0 && !self.lanes[lane_idx].is_empty() {
            self.credits[lane_idx] -= 1.0;
            let repair_frame = self.emit_repair_from_lane(
                lane_idx,
                source_frame.session_id,
                source_frame.priority,
                next_repair_seq(),
            )?;
            if source_frame.priority == Priority::P0 {
                // P0 control repairs go immediately (zero extra latency for interactive signaling)
                out.push(repair_frame);
            } else {
                // Stagger P1/P2 repair packets by FEC_REPAIR_STAGGER_FRAMES so they cross routers
                // outside the same tail-drop micro-burst as their source frames!
                self.stagger_queue.push_back((
                    self.frame_counter.wrapping_add(FEC_REPAIR_STAGGER_FRAMES as u64),
                    std::time::Instant::now(),
                    repair_frame,
                ));
                while self.stagger_queue.len() > 24 {
                    if let Some((_, _, f)) = self.stagger_queue.pop_front() {
                        out.push(f);
                    }
                }
            }
            emitted += 1;
            if emitted >= 2 {
                break;
            }
        }
        Ok(out)
    }

    /// Force-emit `count` distinct repair symbols covering the current sliding window (used for P0 flush / tests).
    pub fn force_emit_repairs(
        &mut self,
        session_id: u64,
        priority: Priority,
        count: usize,
        next_repair_seq: &mut impl FnMut() -> u64,
    ) -> Result<Vec<Frame>> {
        let mut combined: Vec<(u64, Vec<u8>)> = Vec::new();
        for lane in &self.lanes {
            for (s, data) in lane {
                combined.push((*s, data.clone()));
            }
        }
        if combined.is_empty() {
            return Ok(Vec::new());
        }
        combined.sort_unstable_by_key(|(s, _)| *s);
        let newest = combined.last().unwrap().0;
        combined.retain(|(s, _)| newest.saturating_sub(*s) < 64);
        let refs: Vec<(u64, &[u8])> = combined.iter().map(|(s, d)| (*s, d.as_slice())).collect();

        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.emit_repair_from_slice(&refs, session_id, priority, next_repair_seq())?);
        }
        Ok(out)
    }

    fn emit_repair_from_lane(
        &mut self,
        lane_idx: usize,
        session_id: u64,
        priority: Priority,
        repair_frame_seq: u64,
    ) -> Result<Frame> {
        let items: Vec<(u64, Vec<u8>)> = self.lanes[lane_idx].iter().cloned().collect();
        let refs: Vec<(u64, &[u8])> = items.iter().map(|(s, d)| (*s, d.as_slice())).collect();
        self.emit_repair_from_slice(&refs, session_id, priority, repair_frame_seq)
    }

    fn emit_repair_from_slice(
        &mut self,
        items: &[(u64, &[u8])],
        session_id: u64,
        priority: Priority,
        repair_frame_seq: u64,
    ) -> Result<Frame> {
        let base_seq = items.iter().map(|(s, _)| *s).min().unwrap();
        let max_len = items.iter().map(|(_, b)| b.len()).max().unwrap_or(0);

        let seed = self.seed_counter;
        self.seed_counter = self.seed_counter.wrapping_add(1);
        if self.seed_counter == 0 {
            self.seed_counter = 1;
        }

        let mut member_mask = 0u64;
        let mut acc = vec![0u8; max_len];
        for (seq, data) in items {
            let offset = seq.saturating_sub(base_seq) as usize;
            if offset >= 64 {
                continue;
            }
            member_mask |= 1u64 << offset;
            let c = fec_coeff(seed, offset);
            for (dst, &src) in acc.iter_mut().zip(data.iter()) {
                *dst ^= gf_mul(c, src);
            }
        }

        let repair = RepairPacket {
            base_seq,
            member_mask,
            seed,
            coded_data: Bytes::from(acc),
        };
        self.repair_frames_emitted += 1;
        Ok(Frame::new(
            FrameType::FecRepair,
            priority,
            session_id,
            0,
            repair_frame_seq,
            0,
            repair.encode(),
        )
        .with_flags(FrameFlags::new(FrameFlags::FEC_PROTECTED)))
    }
}

#[derive(Debug, Clone)]
struct StoredRepair {
    base_seq: u64,
    member_mask: u64,
    seed: u8,
    coded: Vec<u8>,
}

impl StoredRepair {
    fn member_offsets(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        let base = self.base_seq;
        let mask = self.member_mask;
        (0..64usize).filter_map(move |off| {
            ((mask & (1u64 << off)) != 0).then_some((off, base + off as u64))
        })
    }
}

/// Receiver-side sliding-window GF(2^8) Gaussian elimination decoder.
/// Recovers single OR multi-packet consecutive burst erasures in 0 extra RTT.
pub struct SlidingWindowFecDecoder {
    max_history: usize,
    /// Received (or already-recovered) source frames keyed by `frame_seq`.
    known_sources: BTreeMap<u64, Vec<u8>>,
    /// Pending repair packets waiting for enough rank to solve missing frames.
    repairs: VecDeque<StoredRepair>,
    pub frames_recovered: u64,
}

impl SlidingWindowFecDecoder {
    pub fn new(max_history: usize) -> Self {
        Self {
            max_history: max_history.max(32),
            known_sources: BTreeMap::new(),
            repairs: VecDeque::with_capacity(32),
            frames_recovered: 0,
        }
    }

    /// Register a received source frame and attempt solving any pending repairs.
    pub fn on_source_frame(&mut self, frame: &Frame) -> Result<Vec<Frame>> {
        if self.known_sources.contains_key(&frame.frame_seq) {
            return Ok(Vec::new());
        }
        let padded = pack_source_bytes(frame)?;
        self.known_sources.insert(frame.frame_seq, padded);
        self.prune();
        if self.repairs.is_empty() {
            return Ok(Vec::new());
        }
        self.try_solve()
    }

    /// Register a received repair frame and immediately recover any solvable missing frames.
    pub fn on_repair_frame(&mut self, repair_frame: &Frame) -> Result<Vec<Frame>> {
        let pkt = RepairPacket::decode(repair_frame.payload.clone())?;
        if pkt.member_mask == 0 {
            return Ok(Vec::new());
        }
        self.repairs.push_back(StoredRepair {
            base_seq: pkt.base_seq,
            member_mask: pkt.member_mask,
            seed: pkt.seed,
            coded: pkt.coded_data.to_vec(),
        });
        while self.repairs.len() > self.max_history {
            self.repairs.pop_front();
        }
        self.try_solve()
    }

    fn prune(&mut self) {
        if self.known_sources.len() <= self.max_history {
            return;
        }
        let excess = self.known_sources.len() - self.max_history;
        let cutoff_keys: Vec<u64> = self.known_sources.keys().take(excess).copied().collect();
        for k in cutoff_keys {
            self.known_sources.remove(&k);
        }
        if let Some(&min_seq) = self.known_sources.keys().next() {
            self.repairs.retain(|r| r.base_seq + 64 >= min_seq);
        }
    }

    fn try_solve(&mut self) -> Result<Vec<Frame>> {
        let mut recovered_frames = Vec::new();

        loop {
            let mut progress = false;

            // Fast path first: solve any degree-1 repair immediately.
            let mut drop_indices = Vec::new();
            let mut solved_degree1: Vec<(u64, Vec<u8>)> = Vec::new();
            for (idx, rep) in self.repairs.iter().enumerate() {
                let mut missing = Vec::new();
                for (off, seq) in rep.member_offsets() {
                    if !self.known_sources.contains_key(&seq) {
                        missing.push((off, seq));
                    }
                }
                if missing.is_empty() {
                    drop_indices.push(idx);
                } else if missing.len() == 1 {
                    let (miss_off, miss_seq) = missing[0];
                    let mut rhs = rep.coded.clone();
                    for (off, seq) in rep.member_offsets() {
                        if seq == miss_seq {
                            continue;
                        }
                        if let Some(src) = self.known_sources.get(&seq) {
                            let c = fec_coeff(rep.seed, off);
                            if rhs.len() < src.len() {
                                rhs.resize(src.len(), 0);
                            }
                            for (dst, &b) in rhs.iter_mut().zip(src.iter()) {
                                *dst ^= gf_mul(c, b);
                            }
                        }
                    }
                    let inv = gf_inv(fec_coeff(rep.seed, miss_off));
                    for b in &mut rhs {
                        *b = gf_mul(*b, inv);
                    }
                    solved_degree1.push((miss_seq, rhs));
                    drop_indices.push(idx);
                }
            }
            for &idx in drop_indices.iter().rev() {
                self.repairs.remove(idx);
            }
            for (miss_seq, rhs) in solved_degree1 {
                if !self.known_sources.contains_key(&miss_seq) {
                    if let Some(frame) = self.extract_recovered(miss_seq, rhs)? {
                        recovered_frames.push(frame);
                        progress = true;
                    }
                }
            }
            if progress {
                continue;
            }

            // Connected-component GF(2^8) Gaussian elimination (2..=12 unknowns per independent
            // component): ensures an unsolvable burst or stale repair on Lane 1 NEVER blocks
            // solving a solvable burst on Lane 0, and prevents global >16 cutoff!
            let repair_unknowns: Vec<(usize, Vec<u64>)> = self
                .repairs
                .iter()
                .enumerate()
                .filter_map(|(idx, rep)| {
                    let miss: Vec<u64> = rep
                        .member_offsets()
                        .filter_map(|(_, seq)| (!self.known_sources.contains_key(&seq)).then_some(seq))
                        .collect();
                    (miss.len() >= 2).then_some((idx, miss))
                })
                .collect();

            if !repair_unknowns.is_empty() {
                let n = repair_unknowns.len();
                let mut visited = vec![false; n];
                let mut seq_to_repairs: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
                for (ri, (_, miss)) in repair_unknowns.iter().enumerate() {
                    for &s in miss {
                        seq_to_repairs.entry(s).or_default().push(ri);
                    }
                }

                for start in 0..n {
                    if visited[start] {
                        continue;
                    }
                    // BFS connected component of repairs sharing missing source sequences
                    let mut queue = VecDeque::new();
                    let mut comp_repairs = Vec::new();
                    let mut unknown_set: BTreeMap<u64, usize> = BTreeMap::new();
                    visited[start] = true;
                    queue.push_back(start);
                    while let Some(cur) = queue.pop_front() {
                        comp_repairs.push(repair_unknowns[cur].0);
                        for &s in &repair_unknowns[cur].1 {
                            if !unknown_set.contains_key(&s) {
                                let col = unknown_set.len();
                                unknown_set.insert(s, col);
                            }
                            if let Some(nbrs) = seq_to_repairs.get(&s) {
                                for &nb in nbrs {
                                    if !visited[nb] {
                                        visited[nb] = true;
                                        queue.push_back(nb);
                                    }
                                }
                            }
                        }
                    }

                    let num_unknowns = unknown_set.len();
                    // Allow partial-rank banded components (`comp_repairs >= 2`, up to 32 unknowns):
                    // Gauss-Jordan RREF solves every individually determined variable inside a
                    // sliding-window chain even when a distant repair packet was also dropped!
                    if num_unknowns < 2 || num_unknowns > 32 || comp_repairs.len() < 2 {
                        continue;
                    }
                    if comp_repairs.len() > 40 {
                        comp_repairs.drain(0..comp_repairs.len() - 40);
                    }

                    let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(comp_repairs.len());
                    let mut max_rhs_len = 0usize;
                    for &ridx in &comp_repairs {
                        let rep = &self.repairs[ridx];
                        let mut coeff_row = vec![0u8; num_unknowns];
                        let mut rhs = rep.coded.clone();
                        for (off, seq) in rep.member_offsets() {
                            let c = fec_coeff(rep.seed, off);
                            if let Some(src) = self.known_sources.get(&seq) {
                                if rhs.len() < src.len() {
                                    rhs.resize(src.len(), 0);
                                }
                                for (dst, &b) in rhs.iter_mut().zip(src.iter()) {
                                    *dst ^= gf_mul(c, b);
                                }
                            } else if let Some(&col) = unknown_set.get(&seq) {
                                coeff_row[col] = c;
                            }
                        }
                        max_rhs_len = max_rhs_len.max(rhs.len());
                        rows.push((coeff_row, rhs));
                    }
                    for (_, rhs) in &mut rows {
                        rhs.resize(max_rhs_len, 0);
                    }

                    // Gauss-Jordan elimination over GF(2^8) for this isolated component
                    let num_rows = rows.len();
                    let mut pivot_row = 0usize;
                    for col in 0..num_unknowns {
                        let Some(found) = (pivot_row..num_rows).find(|&r| rows[r].0[col] != 0) else {
                            continue;
                        };
                        rows.swap(pivot_row, found);
                        let inv = gf_inv(rows[pivot_row].0[col]);
                        for c in &mut rows[pivot_row].0[col..] {
                            *c = gf_mul(*c, inv);
                        }
                        for b in &mut rows[pivot_row].1 {
                            *b = gf_mul(*b, inv);
                        }
                        for r in 0..num_rows {
                            if r == pivot_row {
                                continue;
                            }
                            let factor = rows[r].0[col];
                            if factor == 0 {
                                continue;
                            }
                            let (p_coeff, p_rhs) = rows[pivot_row].clone();
                            for (dst, &src) in rows[r].0[col..].iter_mut().zip(p_coeff[col..].iter()) {
                                *dst ^= gf_mul(factor, src);
                            }
                            for (dst, &src) in rows[r].1.iter_mut().zip(p_rhs.iter()) {
                                *dst ^= gf_mul(factor, src);
                            }
                        }
                        pivot_row += 1;
                        if pivot_row == num_rows {
                            break;
                        }
                    }

                    let col_to_seq: Vec<u64> = {
                        let mut v = vec![0u64; num_unknowns];
                        for (&seq, &col) in &unknown_set {
                            v[col] = seq;
                        }
                        v
                    };
                    for (coeffs, rhs) in rows {
                        let nonzeros: Vec<usize> = coeffs
                            .iter()
                            .enumerate()
                            .filter_map(|(c, &val)| (val != 0).then_some(c))
                            .collect();
                        if nonzeros.len() == 1 {
                            let col = nonzeros[0];
                            let inv = gf_inv(coeffs[col]);
                            let mut solved = rhs;
                            if inv != 1 {
                                for b in &mut solved {
                                    *b = gf_mul(*b, inv);
                                }
                            }
                            let seq = col_to_seq[col];
                            if !self.known_sources.contains_key(&seq) {
                                if let Some(frame) = self.extract_recovered(seq, solved)? {
                                    recovered_frames.push(frame);
                                    progress = true;
                                }
                            }
                        }
                    }
                }
            }

            if !progress {
                break;
            }
        }

        self.prune();
        Ok(recovered_frames)
    }

    fn extract_recovered(&mut self, seq: u64, raw: Vec<u8>) -> Result<Option<Frame>> {
        if raw.len() < 6 {
            return Ok(None);
        }
        let orig_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        if orig_len == 0 || 6 + orig_len > raw.len() {
            return Ok(None);
        }
        let expected_tag = &raw[2..6];
        let payload_slice = &raw[6..6 + orig_len];
        let actual_tag = blake3::hash(payload_slice);
        if &actual_tag.as_bytes()[0..4] != expected_tag {
            return Ok(None);
        }
        let frame_bytes = Bytes::copy_from_slice(payload_slice);
        let frame = Frame::decode(frame_bytes)?;
        if frame.frame_seq != seq {
            return Ok(None);
        }
        self.known_sources.insert(seq, raw[..6 + orig_len].to_vec());
        self.frames_recovered += 1;
        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_source(seq: u64, payload: &[u8]) -> Frame {
        Frame::new(
            FrameType::StreamData,
            Priority::P1,
            99,
            7,
            seq,
            seq as u32,
            Bytes::copy_from_slice(payload),
        )
    }

    #[test]
    fn zero_overhead_on_clean_link() {
        let mut enc = SlidingWindowFecEncoder::new(AdaptiveFecConfig::default());
        let mut repair_seq = 10_000;
        for seq in 1..=20 {
            let f = make_source(seq, b"clean-link-payload");
            let repairs = enc
                .on_source_frame(&f, 0.002, &mut || {
                    repair_seq += 1;
                    repair_seq
                })
                .unwrap();
            assert!(repairs.is_empty());
        }
        assert_eq!(enc.repair_frames_emitted, 0);
    }

    #[test]
    fn recovers_3_packet_consecutive_burst_loss_variable_lengths() {
        let mut enc = SlidingWindowFecEncoder::new(AdaptiveFecConfig {
            window_size: 10,
            ..Default::default()
        });
        let mut dec = SlidingWindowFecDecoder::new(64);
        let mut repair_seq = 50_000;

        let sources: Vec<Frame> = (1..=8)
            .map(|seq| {
                let len = 30 + (seq as usize * 73) % 400;
                let data: Vec<u8> = (0..len).map(|i| ((i + seq as usize * 17) & 0xFF) as u8).collect();
                make_source(seq, &data)
            })
            .collect();

        for f in &sources {
            let _ = enc
                .on_source_frame(f, 0.0, &mut || {
                    repair_seq += 1;
                    repair_seq
                })
                .unwrap();
        }
        // Emit 3 distinct Cauchy repair packets over the window
        let repairs = enc
            .force_emit_repairs(99, Priority::P0, 3, &mut || {
                repair_seq += 1;
                repair_seq
            })
            .unwrap();

        // Simulate severe evening-peak 3-packet consecutive burst loss (drop seq 3, 4, 5!)
        let mut recovered = Vec::new();
        for f in &sources {
            if matches!(f.frame_seq, 3 | 4 | 5) {
                continue;
            }
            recovered.extend(dec.on_source_frame(f).unwrap());
        }
        for r in &repairs {
            recovered.extend(dec.on_repair_frame(r).unwrap());
        }

        recovered.sort_by_key(|f| f.frame_seq);
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered[0], sources[2]);
        assert_eq!(recovered[1], sources[3]);
        assert_eq!(recovered[2], sources[4]);
        assert_eq!(dec.frames_recovered, 3);
    }

    #[test]
    fn interleaved_staggered_fec_recovers_6_packet_consecutive_burst_loss() {
        let mut enc = SlidingWindowFecEncoder::new(AdaptiveFecConfig {
            enabled: true,
            max_redundancy: 0.35,
            min_loss_trigger: 0.005,
            window_size: 20,
            protect_p0_proactively: true,
        });
        let mut dec = SlidingWindowFecDecoder::new(128);
        let mut repair_seq = 90_000;

        let sources: Vec<Frame> = (1..=24)
            .map(|seq| {
                let data: Vec<u8> = (0..180).map(|i| ((i * 7 + seq as usize * 13) & 0xFF) as u8).collect();
                Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    99,
                    7,
                    seq,
                    seq as u32,
                    Bytes::from(data),
                )
            })
            .collect();

        // Feed all 24 frames at 20% measured loss -> generates stride-2 interleaved staggered repairs
        let mut all_repairs = Vec::new();
        for f in &sources {
            let reps = enc
                .on_source_frame(f, 0.20, &mut || {
                    repair_seq += 1;
                    repair_seq
                })
                .unwrap();
            all_repairs.extend(reps);
        }
        all_repairs.extend(enc.flush_staggered_repairs(std::time::Duration::ZERO));
        assert!(all_repairs.len() >= 6, "expected >=6 interleaved repairs, got {}", all_repairs.len());

        // Drop a brutal 6-packet consecutive ISP tail-drop burst: seq 8..=13!
        let mut recovered = Vec::new();
        for f in &sources {
            if (8..=13).contains(&f.frame_seq) {
                continue;
            }
            recovered.extend(dec.on_source_frame(f).unwrap());
        }
        for r in &all_repairs {
            recovered.extend(dec.on_repair_frame(r).unwrap());
        }
        recovered.sort_by_key(|f| f.frame_seq);
        let recovered_seqs: Vec<u64> = recovered.iter().map(|f| f.frame_seq).collect();
        assert_eq!(
            recovered_seqs,
            vec![8, 9, 10, 11, 12, 13],
            "interleaved FEC must recover entire 6-packet consecutive burst"
        );
    }

    #[test]
    fn connected_component_decoder_solves_lane0_even_when_lane1_is_unsolvable() {
        let mut enc = SlidingWindowFecEncoder::new(AdaptiveFecConfig {
            enabled: true,
            max_redundancy: 0.35,
            min_loss_trigger: 0.005,
            window_size: 20,
            protect_p0_proactively: true,
        });
        let mut dec = SlidingWindowFecDecoder::new(128);
        let mut repair_seq = 120_000;

        let sources: Vec<Frame> = (1..=20)
            .map(|seq| {
                let data = vec![(seq & 0xFF) as u8; 100];
                Frame::new(
                    FrameType::StreamData,
                    Priority::P2,
                    99,
                    7,
                    seq,
                    seq as u32,
                    Bytes::from(data),
                )
            })
            .collect();

        let mut repairs = Vec::new();
        for f in &sources {
            repairs.extend(
                enc.on_source_frame(f, 0.25, &mut || {
                    repair_seq += 1;
                    repair_seq
                })
                .unwrap(),
            );
        }
        repairs.extend(enc.flush_staggered_repairs(std::time::Duration::ZERO));

        // Drop 2 odd seqs (Lane 0: 5, 7 -> solvable!) AND 7 even seqs (Lane 1: 2,4,6,8,10,12,14 -> unsolvable!)
        let mut recovered = Vec::new();
        for f in &sources {
            if matches!(f.frame_seq, 5 | 7 | 2 | 4 | 6 | 8 | 10 | 12 | 14) {
                continue;
            }
            recovered.extend(dec.on_source_frame(f).unwrap());
        }
        for r in &repairs {
            recovered.extend(dec.on_repair_frame(r).unwrap());
        }
        let rec_seqs: Vec<u64> = recovered.iter().map(|f| f.frame_seq).collect();
        assert!(
            rec_seqs.contains(&5) && rec_seqs.contains(&7),
            "solvable Lane 0 erasures (5, 7) must still recover even when Lane 1 has unsolvable burst; got {rec_seqs:?}"
        );
    }

    #[test]
    fn partial_rank_banded_rref_recovers_sustained_15pct_loss_stream() {
        let mut enc = SlidingWindowFecEncoder::new(AdaptiveFecConfig::default());
        let mut dec = SlidingWindowFecDecoder::new(512);
        let mut repair_seq = 200_000;

        let mut total_dropped = 0usize;
        let mut total_recovered = 0usize;
        let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_pct = || -> u64 {
            lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (lcg >> 33) % 100
        };

        for seq in 1..=160u64 {
            let data: Vec<u8> = (0..220).map(|i| ((i + seq as usize * 17) & 0xFF) as u8).collect();
            let f = Frame::new(
                FrameType::StreamData,
                Priority::P2,
                77,
                3,
                seq,
                seq as u32,
                Bytes::from(data),
            );
            let reps = enc
                .on_source_frame(&f, 0.15, &mut || {
                    repair_seq += 1;
                    repair_seq
                })
                .unwrap();

            // Simulate independent 15% wire loss on BOTH source frames AND repair frames
            if next_pct() < 15 {
                total_dropped += 1;
            } else {
                total_recovered += dec.on_source_frame(&f).unwrap().len();
            }
            for r in reps {
                if next_pct() >= 15 {
                    total_recovered += dec.on_repair_frame(&r).unwrap().len();
                }
            }
        }
        for r in enc.flush_staggered_repairs(std::time::Duration::ZERO) {
            if next_pct() >= 15 {
                total_recovered += dec.on_repair_frame(&r).unwrap().len();
            }
        }
        assert!(total_dropped >= 15, "test must drop enough frames ({total_dropped})");
        let rec_ratio = total_recovered as f64 / total_dropped as f64;
        assert!(
            rec_ratio >= 0.78,
            "partial-rank banded RREF must recover >=78% of 15% random drops even with repair drops (recovered {total_recovered}/{total_dropped} = {:.1}%)",
            rec_ratio * 100.0
        );
    }
}
