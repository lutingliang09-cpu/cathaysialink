# Changelog

All notable changes to **CathaysiaLink (CYL)** and **CathaysiaPanel** are documented in this file.
Versioning follows [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH`), synchronized from the single source of truth [`VERSION`](./VERSION) via `scripts/bump-version.ps1`.

- **MAJOR**: Breaking wire-protocol or architectural changes incompatible with prior major clients.
- **MINOR**: New transport capabilities, panel features, or major non-breaking protocol upgrades.
- **PATCH**: Iterative evening-peak tuning, bug fixes, and targeted stability patches.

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
