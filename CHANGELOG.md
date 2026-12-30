# Changelog

All notable changes to **CathaysiaLink (CYL)** and **CathaysiaPanel** are documented in this file.
Versioning follows [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH`), synchronized from the single source of truth [`VERSION`](./VERSION) via `scripts/bump-version.ps1`.

- **MAJOR**: Breaking wire-protocol or architectural changes incompatible with prior major clients.
- **MINOR**: New transport capabilities, panel features, or major non-breaking protocol upgrades.
- **PATCH**: Iterative evening-peak tuning, bug fixes, and targeted stability patches.

---

## [2.4.0] - 2026-12-30

### Added
- **Dual-VPS Asymmetric Split Closed-Loop Installer, Operations Menu & CLI**:
  - Upgraded [`deploy/install.sh`](deploy/install.sh) with interactive dual-role selection (`Role 1: Main Downlink Server` vs `Role 2: Optimized-Route Uplink Relay`), `--role main|relay`, `--relay-upstream <HOST>` shortcut, `--relay-max-s2c-kb`, `--relay-status-addr` (default `127.0.0.1:19100`), `--update-only` lossless upgrade, UFW auto-allow, `loca-ctl` installation on relay VPSs, automatic post-install upstream TCP RTT probing, and copy-paste main-VPS closing commands.
  - Upgraded [`deploy/loca-ctl.sh`](deploy/loca-ctl.sh) to auto-detect node role (`loca-relay` vs `loca-server`), read live binary version, support direct CLI subcommands (`status`, `relay-stats`, `leaks`, `probe`, `split-cmd`), provide a dedicated Relay VPS dashboard (live `c2s`/`s2c`/`s2c%`/`leak_blocks`, Shadowrocket block history, offline mapping editor, upstream RTT probe, lossless upgrade), and add a Main VPS Dual-VPS Split submenu (enable/switch mode/probe/clear split directly from SSH).
  - Added `loca-server` CLI split management flags (`--set-split-uplink`, `--set-split-vless-port`, `--set-split-cyl-port`, `--set-split-xhttp-mode`, `--clear-split`, `--print-split-cmd`, `--print-vless-uri`), Dual-VPS split reporting in `--panel-info`, and a one-click copyable `curl | bash` optimized-relay deploy command button in CathaysiaPanel (`panel_ui.html`).

### Fixed
- **CYL-Proto v2 Server Strict `ControlUplinkOnly` Downlink Isolation** (`crates/loca-proto/src/{scheduler.rs,session.rs}`): Passed `is_server` role into `SchedulerConfig` so server sessions never route Server→Client `P0/P1/P2` `StreamData`, hedged frames, or reverse/mirrored ACKs back over `ControlUplinkOnly` carriers (eliminating multi-MiB API/WebSocket downlink spills and `@cyl-ctrl` guard resets during rapid TikTok Live room switching).

---

## [2.3.0] - 2026-12-30

### Added
- **Full Asymmetric XHTTP Uplink/Downlink Separation (Desktop Sidecar + Server + Panel)**:
  - Upgraded [`crates/loca-client/src/sidecar.rs`](crates/loca-client/src/sidecar.rs) to parse full XHTTP `extra` JSON (`downloadSettings`, `xmux`, `xPaddingBytes`, `scMaxEachPostBytes`, etc.), `host`, `spx` (`spiderX`), `alpn`, `allowInsecure`, and `encryption` from `vless://` URIs, with automatic `xray version` detection supporting both **Xray v26.12.22+ flat VLESS outbound `settings`** and legacy Xray v24/v25 `settings.vnext`.
  - Captured Xray/Hysteria sidecar stderr diagnostics on early exit instead of silent 3s timeouts, labeled active split sidecars as `VLESS-XHTTP-Split`, displayed dual endpoints (`uplink ⇄ downlink`) on imported legacy nodes (`subscription.rs`), and expanded [`crates/loca-client/src/router.rs`](crates/loca-client/src/router.rs) to bypass **both** uplink relay and downlink VPS hosts to prevent Global/WinTun routing loops.
  - Added configurable `vless_xhttp_mode` (`packet-up` / `stream-up` / `auto`), `spx=%2F` + `downloadSettings.realitySettings.spiderX`, `scMaxBufferedPosts: 64` server jitter resilience (`orchestrator.rs`), live XHTTP split overview badge, and exact port/guard one-click relay deploy command preview in CathaysiaPanel (`store.rs`, `panel.rs`, `panel_ui.html`).
- **Zero-False-Positive Downlink-Leak Guard in Dual-VPS Relay (`loca-server --relay-map ...@xhttp-uplink`)**:
  - Added modular [`crates/loca-server/src/relay.rs`](crates/loca-server/src/relay.rs) implementing per-mapping guard policies (`@xhttp-uplink`, `@cyl-ctrl`, `@none`), TCP keepalive (`25s / 10s`), periodic byte/block telemetry, optional `--relay-status-addr` JSON status API, and `--relay-max-s2c-kb` threshold override (with `@guard` suffix validation in `deploy/install.sh`).
  - Uses a **bounded-credit directional debt model** (`32 KiB` TLS/REALITY handshake grace, `1.5x` credit per `c2s` upload byte capped at `-64 KiB` so large uploads never false-positive yet cannot mask subsequent leaks, `256 KiB` immediate TCP RST kill limit, and NAT-safe per-IP adaptive tightening to `64 KiB` that kills broken/legacy Shadowrocket clients ignoring `downloadSettings` without disrupting healthy sibling devices behind the same office NAT).
  - Verified live on `Xray 26.12.22` + compiled `loca-server @xhttp-uplink` (5/5 green): `packet-up` (`0.144%` uplink / `99.856%` downlink) & `stream-up` (`0.112%` uplink / `99.888%` downlink) 10 MiB downloads, 2 MiB burst upload + 20 rapid concurrent API requests (`0` false positives), broken Shadowrocket fallback immediately reset (`97.3%–99.2%` traffic saved across 3 attempts, auto-tightening to `64 KiB`), and same-IP NAT sibling split client 100% uninterrupted.

---

## [2.2.10] - 2026-12-30

### Fixed
- **Hybrid Sparse-SACK + Active-ACK Diversity Consolidation (Best of `v2.2.7` + `v2.2.9`)**:
  - Live A/B regression data proved that `v2.2.8`/`v2.2.9`'s 1,079-byte mirrored Dense Bitmap ACKs + `retries <= 6` pure-UDP lock increased uplink ACK drop probability and removed dual-path TCP/UDP diversity, regressing `v2.2.7`'s `0/0/0` failovers and `13s` Nezha pulse-storm stall.
  - Restored `v2.2.7`'s compact 130-range rotating sparse SACK (`min_batch = 16`, tiny mirrored ACKs) and hybrid retry diversity (`retries <= 1` ARQ / `retries <= 2` fast-retx on actively-acking `TurboUdp` `hi`, escalating persistent drops to `StealthTcp` backed by the `320 ms` TCP→UDP escape hedge), while **retaining** all proven `v2.2.8`/`v2.2.9` wins: `O(log R)` binary-search `acks_seq()`, RFC 8985 spurious-retransmit RACK-TLP learning, `P2` retransmission EDT virtual-clock accounting, `hi`-full no-rescue-loop guard, single-count CC loss (`retries == 1`), `1,024`-frame FEC decoder history, and smooth `1.40x` uncongested ProbeBW.

---

## [2.2.9] - 2026-12-30

### Fixed
- **RFC 8985 Spurious-Retransmit RACK-TLP Learning (Eliminated `0%` Loss + `20ms` Jitter 4.1× False-Retx Collapse)**:
  - Controlled 4-case `tc -s qdisc` A/B matrix (`task-2870`) proved: at `15%` loss + `0ms` jitter, server sent `16.57 MB` (`fast_retx = 1,462`, `arq = 120`, `failovers = 0` — 99.2% exact precision); yet at `0%` loss + `20ms±20ms` normal jitter (`tc netem dropped 0`!), server sent `48.94 MB` (`4.1x` self-inflicted amplification, `fast_retx = 11,259`, `arq = 6,310`, `failovers = 1`)!
  - Root cause: (1) a RACK-TLP Catch-22 where `fast_retransmit` overwrote `e.retries = 1`, `e.udp_ordinal = 0`, and `e.sent_at = now` before jitter-delayed original packets arrived, causing `if e.retries == 0` to ignore every reordering event `> 55ms`; (2) unpaced `P2` retransmissions on `hi` blasting `95.5 Mbps` over a `50 Mbps` link; and (3) `hi`-full retries parking into `rescue_lo` (resetting `retries = 0` into an infinite false-retx loop).
  - Kept first-departure `udp_ordinal` and `sent_at` immutable across retries so any ACK arriving `< 0.75 * min_udp_rtt` after `last_retx_at` mathematically proves a spurious fast-retransmit and immediately ratchets `observed_reorder_pkts` (up to `680`) and `observed_reorder_ms` (up to `300 ms`) with slow 4s decay.
  - Accounted `P2` retransmissions on `hi` into the continuous EDT virtual clock (still preempting `lo` at 0ms latency while capping total `P2` wire rate so self-inflicted tail-drop is impossible; `ctrl`/`P0`/`P1` stay 100% unpaced).
  - Stopped parking `hi`-full retries into `rescue_lo` or incrementing `fast_retx`/`record_loss` before send succeeds.
- **Fast Uncongested BBR ProbeBW Recovery**:
  - Updated `DelayBoundedBrutal::recompute()` to track instant peak `goodput` and probe at `1.55x` when `queue_delay_ms <= 35 ms` and `unrec_loss < 0.35`, snapping throughput back to full line speed in 1–2s after dips while keeping `1.05x` + delay-backoff protection whenever queues grow.

---

## [2.2.8] - 2026-12-30

### Fixed
- **8,192-Frame Dense Bitmap SACK Extension (Eliminated High-BDP SACK Truncation & False Retx Avalanche)**:
  - Live `v2.2.7` microscope (`task-2768`) revealed the root cause behind the `~9.5 Mbps` ceiling and `39,891` `fast_retx` + `23,874` `arq` retransmissions under 10–20% loss + 20ms±20ms jitter: at 50 Mbps (`~4,500 frames/s`), `AckTracker.intervals` jumped from `0` to `1,103` disjoint gaps within 1 second — `8.5x` above `AckPayload::MAX_ENCODED_RANGES (130)`. Unreported middle-band frames immediately pinned `inflight_udp = 3,200`, disabled RACK-TLP learning (collapsing `reorder_pkts` to `36`), and spilled `857` retried frames onto `StealthTcp` causing `7,769 ms` Linux kernel TCP RTO stalls.
  - Added a compact Dense Bitmap encoding mode (`count = 0xFFFF` sentinel) inside `AckPayload`: keeps exact sparse range encoding for `<= 130` gaps, and switches seamlessly to a single `<= 1,069`-byte bitmap covering **8,192 consecutive frames** (`2.56x` the entire max UDP inflight window — **ZERO truncation** across all normal 10–25% loss transfers!), with dual 4,096-frame edge windows for extreme `> 8,192` spans and `O(log R)` binary-search `acks_seq()`.
- **Active-ACK-Gated UDP Retransmit Isolation & High-BDP RACK-TLP Bounds**:
  - Added `CarrierPool::is_udp_actively_acking()` (tracking genuine outbound `record_ack` timestamps, never inbound Pings) so `P1`/`P2` retries stay strictly on live `TurboUdp` `hi` up to `retries <= 6` (`0.20^7 = 0.001%` chance of touching lossy TCP under 20% loss) while 100% asymmetric UDP blackholes escalate onto `StealthTcp` on the very first ARQ timeout (`retries >= 1`).
  - Raised RACK-TLP adaptive wire-reordering caps (`480 pkts / 240 ms`) for 50–100 Mbps jitter spreads (keeping clean links crisp at `36 pkts / 55 ms`), raised `fast_retransmit` batch limit to `64`, counted CC `record_loss` exactly once per dropped frame (`retries == 1`), and widened `SlidingWindowFecDecoder` history (`512 -> 1,024`).

---

## [2.2.7] - 2026-12-30

### Fixed
- **320 ms `StealthTcp -> TurboUdp` TCP-RTO Escape Hatch & Zero Lossy-TCP Retry Escalation**:
  - Live `v2.2.6` per-second stream diagnostics (`task-2705`) revealed the exact cause of the `~5.8 Mbps` ceiling across 10%/15%/20% loss: whenever `P1` retries or `retries >= 2` (when `inf_u == max_udp_inflight`) spilled even 1–6 frames onto `StealthTcp`, Linux kernel TCP RTO backed off `1s -> 2s -> 4s` (`3,285–3,576 ms` head-of-line stalls holding `3.8 MiB` right behind 1 missing frame AND pinning `cumulative_seq` for 3.6s while `TurboUdp` flew at `53.2 Mbps`!), and `run_hedging_and_arq` waited `4,500 ms` to rescue `StealthTcp` frames.
  - Kept ALL `P1`/`P2` ARQ and fast-retransmits on live `TurboUdp`'s `hi` lane (replacing existing inflight slots cleanly without getting pushed onto lossy `StealthTcp`).
  - Added a `320 ms` (`1.8 * udp_srtt`, `300–1,200 ms`) `StealthTcp -> TurboUdp` escape hedge in `run_hedging_and_arq` so NO active stream frame can ever sit trapped in a multi-second TCP kernel RTO while `TurboUdp` is alive.
  - Raised `STREAM_INITIAL_WINDOW` from `4 MiB` to `8 MiB` to absorb 1.4s of 45 Mbps reorder jitter per stream.

---

## [2.2.6] - 2026-12-30

### Fixed
- **Zero-Overhead `Ping` Ack-Floor Synchronization (Eliminated Permanent Zombie SACK Gaps & 1,899-Gap Overflow)**:
  - Live `v2.2.5` microscope proved the tunnel already delivered **`42.3 Mbps` (`54.6 Mbps` peak client RX)** under 10% loss + 20ms±20ms jitter with `73.5%` FEC recovery and `0` failovers — yet a single purged closed-stream frame (`seq = 22,410`) pinned `cumulative_seq` forever, causing `gaps` to snowball to `1,899`, overflowing the 130-range `AckPayload`, saturating `inflight_udp = 2,400`, and polluting RACK-TLP into 480ms stalls!
  - Piggybacked exact `sender_ack_floor()` (minimum live `frame_seq - 1` across `inflight`, `rescue_hi/lo`, `tx_queue`, and `ctrl_reliable_queue`, clamped `<= peer_ack_largest`) inside `FrameType::Ping`'s unused `frame_seq` header (0 extra bytes, 100% backward-compatible) with 100ms fast-sync whenever gaps exceed 64 or truncate.
  - Added `AckTracker::advance_floor()` on the receiver to instantly collapse dead closed-stream gaps and absorb contiguous live spans.
- **RACK-TLP Anti-Pollution & Higher BDP Headroom**:
  - Guarded RACK-TLP `observed_reorder_pkts/ms` updates behind `!truncated_sack` and capped adaptive reordering at `128 pkts / 160 ms` (base `36 pkts / 55 ms`) so rotating-middle SACK sweeps can never stall `fast_retx` at 480 ms.
  - Anchored truncated-SACK priority ARQ healing on `oldest_live_seq + 160` (instead of stale `peer_cum`) and raised `max_udp_inflight_frames` ceiling to `1.85 * BDP` (`512..=3,200`).

---

## [2.2.5] - 2026-12-30

### Fixed
- **RACK-TLP (RFC 8985) Adaptive Reordering Window & Single-Authority Congestion Control**:
  - A/B testing (`10% loss + 0ms jitter = 17.28 Mbps` vs `10% loss + 20ms±20ms normal jitter = 4.91 Mbps`, `fast_retx 4,565 -> 33,684`) proved that fixed reordering thresholds (`26` pkts / `45 ms`) plus Quinn's default RFC 9002 `packet_threshold = 3` falsely declared normal-jitter-reordered packets lost on both transport and session layers.
  - Configured Quinn `TransportConfig` with `packet_threshold(128)`, `time_threshold(1.5)`, `max_idle_timeout(20s)`, and a non-collapsing `>= 2 MB` BDP window floor in `QuinnBrutalController` so Quinn never double-throttles or silently kills `TurboUdp` during 15s pulse storms while `LocaSession` remains the single authoritative CC + EDT pacer.
  - Implemented RACK-TLP adaptive wire-reordering tracking (`observed_reorder_pkts`, `observed_reorder_ms` with gentle 2s decay) in `LocaSession`, raised base `reorder_pkts` to `48` (strictly past the 2-drop interleaved staggered FEC solve horizon), and set `retx_cooldown` strictly `> 1 RTT` (`1.15 * srtt + 2 * jitter`) to eliminate duplicate fast-retransmit bursts.
- **Instant Nezha Pulse-Spike Protection**:
  - Added instant-rise `recent_max_rtt_ms` in `DelayBoundedBrutal` feeding both `qos_status` (`qos_loss_threshold = 0.78`, `goodput < 120 KB/s`, `eff_trigger_ms` up to `3.5 s`) and `udp_srtt_and_jitter_ms()` (`arq_timeout` floor `500 ms` up to `2.8 s`) so sudden `150 ms -> 1,750 ms` Nezha pulse waves expand thresholds on the very first delayed packet instead of lagging behind EWMA.

---

## [2.2.4] - 2026-12-29

### Fixed
- **Eliminated 10–20% Loss ACK-Truncation / UDP-Lockout Feedback Collapse**:
  - Live `tc -s qdisc` + per-second diagnostics proved `netem` dropped only `8.9%`, yet `best_ack_carrier()` banished ACKs onto `700–1,700 ms` StealthTCP stripes, `AckTracker` evicted oldest intervals past `512` (permanently pinning `gaps=512`), false ARQ inflated `UDP loss` to `88.6%`, and an un-gated `unrec_loss >= 0.60` kill switch in `scheduler.rs::is_udp_blocked` froze `TurboUdp` (`inflight_udp = 0`) in a 2-second sawtooth!
  - Upgraded `best_ack_carrier()` + `flush_ack()` to **dual-path ACK delivery**: always returns ACKs over the lowest-RTT alive carrier (`TurboUdp` at `~160 ms`) AND mirrors gap-bearing ACKs onto the opposite-kind carrier (`min(RTT_UDP, RTT_TCP)` immunity against both UDP loss and UDP blackholes).
  - Raised `AckTracker.intervals` cap from `512` to `4,096` (~64 KB RAM), sped up rotating middle SACK sweeps (`8 oldest + 21 rotating middle + 101 newest` flushed every `20 ms` while truncated), and added truncated-SACK middle-band ARQ margin so oldest gaps heal first without false middle-band timeouts.
  - Removed the un-gated `unrec_loss >= 0.60` / `< 0.50` kill switches in `scheduler.rs` (P2 UDP gating now obeys goodput-gated `CarrierHealth::Throttled` cleanly) and kept P2 retries (`retries <= 3`) on live `TurboUdp` instead of bloating `StealthTcp` stripes to `1,700 ms`.
- **Nezha 1.7s Pulse-Storm SRTT-Scaled `qos_trigger_ms` & QUIC `min_mtu = 1340` Protection**:
  - Scaled `DelayBoundedBrutal::qos_status` trigger window dynamically with live SRTT (`max(1.5s, 1.8 * srtt)` up to `3.5s`) and used `max(transport_rtt, cc_srtt)` in `udp_srtt_and_jitter_ms()` so sudden `150 ms -> 1,750 ms` Nezha pulse waves never trip false `Multi-TCP Failover` before delayed ACKs return.
  - Raised QUIC `min_mtu` to `1340` so PLPMTUD under 15–20% loss never shrinks `max_datagram_size()` below `1,279 B` (`FecRepair`) and forces FEC frames onto head-of-line-blocked `fallback_tx`.

---

## [2.2.3] - 2026-12-29

### Fixed
- **Eliminated Self-Amplifying Spurious `fast_retx` Storm (`29,124` at 0% Loss / `58,171` at 10% Loss)**:
  - `udp_ordinal` and `sent_at` were previously stamped at enqueue time (before `udp.lo`'s 256-frame EDT pacer queue). Whenever any `hi`-lane frame (`P0`, `P1`, or a `fast_retx` retry) preempted `udp.lo`, its ACK overtook queued `lo` frames and falsely declared 64 healthy frames lost per ACK in an infinite feedback loop.
  - Moved `udp_ordinal`, `sent_at`, and `last_retx_at` stamping to exact wire departure right before `c_tx.send_frame(frame)` inside the `TurboUdp` TX task (`udp_ordinal == 0` while queued), eliminating all `hi`-vs-`lo` ordinal inversions and removing local pacer wait time from `SRTT`.
- **FEC-Span-Aware `fast_retx` & Partial-Rank Banded GF(2^8) RREF Solver**:
  - Raised `reorder_pkts` to `26` (`36` under high jitter) and `reorder_time_thresh` to `45–240 ms` (strictly above the 2-lane interleaved + staggered FEC span of `20 + 3` frames) so FEC heals drops in 0 extra RTT before `fast_retx` fires on residual erasures.
  - Upgraded `SlidingWindowFecDecoder` connected-component Gauss-Jordan RREF to solve partial-rank banded chains (`2..=32` unknowns, `comp_repairs >= 2`) so 15–20% loss streams with dropped repair packets still recover every individually solvable erasure instead of discarding the entire lane.
- **Activated Receiver `AckPayload.rx_loss_ppm` Feedback (Zero Wire Change)**:
  - Populated `AckPayload.rx_loss_ppm` from a smoothed receiver-side FEC-recovery loss meter and fed it back into sender `fec_encoder` + `DelayBoundedBrutal` (`direct_acked + fec_recovered == total_acked`), preventing FEC on/off oscillation and keeping Loss-Compensated BBR-Brutal locked at full physical pipe capacity under 10–20% loss.

---

## [2.2.2] - 2026-12-29

### Fixed
- **1 MiB (`P1 -> P2`) Circular SACK-Truncation / TCP-BDP Deadlock**:
  - Live 15% loss diagnostics exposed a circular deadlock where `> 130` disjoint SACK gaps omitted middle-band received TCP frames forever, locking all TCP stripes at `inflight_bytes >= bdp_cap` and starving `rescue_lo` (which held the oldest gap frames needed to collapse the SACK gaps).
  - Upgraded `AckTracker::take_if_ready()` with a **rotating middle SACK window** (`12 oldest + 16 rotating middle + 102 newest`) so every middle-band received frame is acknowledged within ~150 ms even under 300+ gaps.
  - Added a paced `rescue_lo` deadlock breaker (trickles 1 oldest gap-healing frame every 120 ms after 180 ms of complete P2 blockage, bypassing `is_tcp_bdp_full` without TCP bloat) plus automatic pruning of stale `StreamData` inflight accounting for closed streams.
- **Loss-Compensated BBR-Brutal Pipe Anchor & Goodput-Gated `Throttled`**:
  - Replaced unanchored `target * 1.90` overshoot (which blasted ~380 Mbps into a 45 Mbps evening-peak pipe under 10–20% loss, causing 85% router tail-drop and breaking FEC) with **Loss-Compensated BBR-Brutal** (`pipe_est = max_delivery / (1 - raw_loss)`), preventing both random-loss death spirals and overshoot congestion collapse.
  - Gated `QosStatus::Throttled` on real goodput collapse (`goodput < 180 KB/s` AND `unrec_loss >= 72%`) and capped per-frame `record_loss` amplification so high-throughput UDP carriers under 15–20% loss never falsely trip TCP failover while real UDP blackholes still fail over in 1.5 s.

---

## [2.2.1] - 2026-12-29

### Fixed
- **Nezha Pulse-Storm (`150 ms -> 1,700 ms + 15% loss`) Zero-Throughput Failover Trap**:
  - `CarrierPool::tick_health()`, `active_udp_carrier_id()`, `is_udp_healthy_for_retx()`, and `snapshot()` previously excluded `CarrierHealth::Degraded` for `TurboUdp` while allowing it for `StealthTcp`. Whenever an evening pulse wave pushed `queue_delay > 85 ms`, `TurboUdp` was falsely banished into `Multi-TCP Failover`, where TCP collapsed to `0.0 Mbps` under 15% loss + 1.5 s RTT while UDP sat idle at 520–740 ms. `Degraded` UDP now stays active throughout pulse waves (failover triggers strictly on `Throttled`, `Draining`, or `Dead`).
  - Scaled silent-carrier eviction timeouts dynamically with live SRTT for both `TurboUdp` (`3–7.5 s`) and `StealthTcp` (`6–12 s`) so high-RTT pulse waves never falsely evict live carriers.
- **Jitter-Aware RFC 9002 Fast-Retransmit Thresholds**:
  - Replaced fixed `6-pkt / 12 ms` fast-retransmit trigger (which false-fired under 55–85 Mbps evening jitter bursts and prematurely logged `record_loss`) with adaptive jitter-aware thresholds (`12–16` ordinals and `(udp_jit * 1.5).clamp(25, 220) ms`), letting staggered interleaved FEC recover bursts first in 0 extra RTT.

---

## [2.2.0] - 2026-12-29

### Added
- **Zero-Stall CYL-Proto v2 Transport Engine (Evening-Peak & Pulse-Storm Edition)**:
  - **2-Lane Interleaved & Staggered GF(2^8) Cauchy FEC**: Stride-2 interleaved coding lanes (up to 35% adaptive redundancy, 16-unknown Gaussian elimination) with temporal repair staggering (`3` frames / `4 ms` flush) to recover 4–6 packet consecutive ISP tail-drop bursts in 0 extra RTT.
  - **RTT-Immune Packet-Ordinal Fast-Retransmit (RFC 9002)**: Monotonic per-UDP send ordinals detect real packet loss in 1 RTT (`>= 6` ordinals & `>= 12 ms`) without false-firing during sudden `150 ms -> 1,750 ms` evening pulse waves; keeps first P2 bulk retries on healthy `TurboUdp` so `StealthTcp` stripes stay clean.
  - **P0 / P1 Dual-Path Racing**: Simultaneously races P0 signaling (`OpenStream` + 0-RTT TLS ClientHello, APIs) and P1 Fast-Start interactive chunks across both `StealthTcp` and `TurboUdp` for `min(RTT_UDP, RTT_TCP)` room-open latency and zero drop stalls.
  - **Smooth Application-Layer Token-Bucket Pacing & Dynamic BDP Inflight**: Paces bulk `TurboUdp` datagrams smoothly (`lo` lane only; `ctrl`/`hi` zero-delay) and dynamically scales UDP inflight window (`768..=4096` frames) with live BDP; eliminates the random-loss BBR clamping death spiral.
  - **Receiver-Side Goodput Feedback & Anti-Oscillation Failover**: Populates `AckPayload.rx_goodput_bps` from receiver measurements, clears stale pre-cooldown loss samples on UDP recovery, and scales UDP silent-carrier eviction (`3–6 s`) & ARQ RTO (`300–2,400 ms`) with live SRTT to survive severe evening pulse storms.
  - **TCP Bufferbloat Control & Calm Rotation**: Tightens per-stripe TCP BDP cap (`128–384 KiB`), requires 2 consecutive straggler detections, and spaces rotations `>= 120 s` (`500 MB` / `900 s`).
- **Phase 1 & Phase 2 Consolidated Platform Capabilities** (since `v2.1.0`):
  - CYL-Proto v2 RFC-9000 `WindowUpdate` flow control, 0-RTT `OpenStream`, universal 1 MiB P1 Fast-Start, stateless BLAKE3 `ObfsUdpSocket` UDP obfuscation, Make-Before-Break verified carrier rotation, own-domain ACME TLS (`OwnCert`) + `install.sh` interactive wizard, and minimalist 4-tab desktop UI (`首页 / 节点 / 分流 / 设置`).
  - Dual-VPS Asymmetric Uplink/Downlink Separation (`ControlUplinkOnly` wire role, VLESS+XHTTP+REALITY `downloadSettings`, zero-DB `--relay-map` L4 TCP relay mode).
  - Enterprise Multi-Tenant `CathaysiaPanel` (`group_name` filtering, `max_devices` atomic distinct-IP cap, per-line `blocked_domains` / `direct_domains` synced across CYL-Proto v2 + Xray + Hysteria 2 v2.14+ infix ACL).
- **Standard SemVer Release Control**:
  - Single-source `VERSION`, `scripts/bump-version.ps1` (`-Version`, `-Part`, `-Check`), `CHANGELOG.md`, and CI version-consistency enforcement in `.github/workflows/release.yml`.

### Fixed
- Sticky footer bar in `CathaysiaPanel` line edit modal so Save/Cancel actions remain accessible on `900px`-height viewports.
- Aligned workspace crate versions (`loca-server --version`), panel badges, and desktop engine startup log (`CYL-Proto v2`) to `2.2.0`.

---

## [2.1.0] - 2026-12-28

### Added
- Rebranded to **CathaysiaLink (CYL)** & **CathaysiaPanel**.
- Silent background auto-updater with SHA-256 verification and panel-enforced `min_client_version`.
- Fixed Windows tray exit freeze and asymmetric ISP UDP blackhole recovery (`v2.0.4`).
