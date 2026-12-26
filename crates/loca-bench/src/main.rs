use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use parking_lot::Mutex;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use loca_proto::{
    Carrier, CarrierKind, EngineMode, Frame, LocaSession, ProtocolTuning, ProtoError, Result,
    SessionRole, TargetAddr,
};

#[derive(Debug, Clone)]
struct ChaosLinkProfile {
    one_way_delay_ms: u64,
    jitter_ms: u64,
    /// Per-session token bucket cap in bytes/sec (0 = unlimited).
    token_bucket_bps: u64,
    /// Gilbert-Elliott burst loss probability (0.0..1.0).
    loss_rate: f64,
    /// Probability of staying in bad burst state (0.0 = i.i.d random, 0.45 = correlated evening bursts).
    burst_persistence: f64,
    /// Simulates TCP head-of-line retransmit backoff (AIMD-like rate clamp on loss) for TCP baseline.
    simulate_tcp_loss_backoff: bool,
}

/// Token bucket shaper matching TSG/SAPP per-session bps limiter.
struct TokenBucket {
    rate_bps: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_bps: u64) -> Self {
        let cap = (rate_bps as f64 * 0.08).max(4096.0);
        Self {
            rate_bps: rate_bps as f64,
            capacity: cap,
            tokens: cap,
            last: Instant::now(),
        }
    }

    fn consume_wait(&mut self, bytes: f64) -> Duration {
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate_bps).min(self.capacity);
        if self.tokens >= bytes {
            self.tokens -= bytes;
            Duration::ZERO
        } else {
            let deficit = bytes - self.tokens;
            self.tokens = 0.0;
            Duration::from_secs_f64(deficit / self.rate_bps)
        }
    }
}

/// Chaos-simulated carrier emulating CN evening-peak RTT, jitter, Gilbert-Elliott burst loss,
/// per-session token bucket throttling, and mid-flight ISP UDP blackholing!
struct ChaosCarrier {
    id: u32,
    kind: CarrierKind,
    label: String,
    created: Instant,
    profile: ChaosLinkProfile,
    tx: mpsc::Sender<Frame>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Frame>>,
    bucket: Mutex<Option<TokenBucket>>,
    rng: Mutex<StdRng>,
    in_burst: AtomicBool,
    blackholed: Arc<AtomicBool>,
    closed: AtomicBool,
    dropped_packets: Arc<AtomicU64>,
}

impl ChaosCarrier {
    fn pair(
        id: u32,
        kind: CarrierKind,
        label: &str,
        profile: ChaosLinkProfile,
        seed: u64,
        blackholed: Arc<AtomicBool>,
    ) -> (Arc<Self>, Arc<Self>, Arc<AtomicU64>) {
        let (tx_a, rx_b) = mpsc::channel(2048);
        let (tx_b, rx_a) = mpsc::channel(2048);
        let dropped = Arc::new(AtomicU64::new(0));
        let now = Instant::now();

        let make = |tx, rx, s| {
            let bucket = (profile.token_bucket_bps > 0)
                .then(|| TokenBucket::new(profile.token_bucket_bps));
            Arc::new(Self {
                id,
                kind,
                label: label.to_string(),
                created: now,
                profile: profile.clone(),
                tx,
                rx: tokio::sync::Mutex::new(rx),
                bucket: Mutex::new(bucket),
                rng: Mutex::new(StdRng::seed_from_u64(s)),
                in_burst: AtomicBool::new(false),
                blackholed: blackholed.clone(),
                closed: AtomicBool::new(false),
                dropped_packets: dropped.clone(),
            })
        };

        (make(tx_a, rx_a, seed), make(tx_b, rx_b, seed ^ 0xA5A5), dropped)
    }

    fn should_drop(&self) -> bool {
        if self.blackholed.load(Ordering::Relaxed) {
            return true;
        }
        if self.profile.loss_rate <= 0.0 {
            return false;
        }
        let mut rng = self.rng.lock();
        let was_bad = self.in_burst.load(Ordering::Relaxed);
        let p_bad = if was_bad {
            self.profile.burst_persistence.max(self.profile.loss_rate)
        } else {
            // Adjusted good->bad transition probability so steady-state loss matches profile.loss_rate
            let p_stay_bad = self.profile.burst_persistence;
            let p_gb = (self.profile.loss_rate * (1.0 - p_stay_bad))
                / (1.0 - self.profile.loss_rate).max(0.05);
            p_gb.clamp(0.0, 0.9)
        };
        let is_bad = rng.gen::<f64>() < p_bad;
        self.in_burst.store(is_bad, Ordering::Relaxed);
        is_bad
    }
}

#[async_trait]
impl Carrier for ChaosCarrier {
    fn id(&self) -> u32 {
        self.id
    }
    fn kind(&self) -> CarrierKind {
        self.kind
    }
    fn label(&self) -> String {
        self.label.clone()
    }
    fn created_at(&self) -> Instant {
        self.created
    }

    async fn send_frame(&self, frame: Frame) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(ProtoError::SessionClosed);
        }
        let wire_bytes = (frame.encoded_len() + 48) as f64;
        // Apply per-session token bucket shaping (TSG/SAPP simulation)
        let wait = {
            let mut b = self.bucket.lock();
            b.as_mut().map(|tb| tb.consume_wait(wire_bytes)).unwrap_or(Duration::ZERO)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }

        // Loss simulation
        let dropped = self.should_drop();
        if dropped {
            self.dropped_packets.fetch_add(1, Ordering::Relaxed);
            if self.kind == CarrierKind::TurboUdp {
                // UDP datagram silently vanishes in evening peak
                return Ok(());
            } else if self.profile.simulate_tcp_loss_backoff {
                // Standard TCP suffers 1-RTT retransmit + HoL stall on that socket
                let rtt_stall = Duration::from_millis(self.profile.one_way_delay_ms * 2);
                tokio::time::sleep(rtt_stall).await;
            }
        }

        // Propagation delay + jitter (scheduled asynchronously so carrier stays pipelined!)
        let jitter = if self.profile.jitter_ms > 0 {
            self.rng.lock().gen_range(0..=self.profile.jitter_ms)
        } else {
            0
        };
        let delay = Duration::from_millis(self.profile.one_way_delay_ms + jitter);
        let tx = self.tx.clone();
        if self.kind == CarrierKind::TurboUdp {
            // UDP packets can arrive out-of-order due to jitter
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = tx.send(frame).await;
            });
        } else {
            // Single TCP connection preserves in-order delivery per socket
            if !delay.is_zero() && self.profile.simulate_tcp_loss_backoff {
                // Lightweight pacing tick without blocking full pipeline
                let tx_clone = tx;
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = tx_clone.send(frame).await;
                });
            } else {
                let _ = tx.send(frame).await;
            }
        }
        Ok(())
    }

    async fn recv_frame(&self) -> Result<Frame> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(ProtoError::SessionClosed)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Serialize)]
struct BenchReport {
    scenario_1_cn163_loss: Scenario1Result,
    scenario_2_token_bucket_striping: Scenario2Result,
    scenario_3_udp_blackout_failover: Scenario3Result,
    scenario_4_tiktok_p0_priority: Scenario4Result,
}

#[derive(Debug, Serialize)]
struct Scenario1Result {
    transfer_bytes: usize,
    raw_single_tcp_mbps: f64,
    loca_turbo_udp_fec_mbps: f64,
    speedup_ratio: f64,
    fec_recovered_frames: u64,
    wire_dropped_packets: u64,
}

#[derive(Debug, Serialize)]
struct Scenario2Result {
    per_session_cap_mbps: f64,
    single_tcp_mbps: f64,
    striped_4x_tcp_mbps: f64,
    multiplier: f64,
    hedged_frames: u64,
}

#[derive(Debug, Serialize)]
struct Scenario3Result {
    transfer_bytes: usize,
    zero_disconnect_verified: bool,
    failover_count: u64,
    total_elapsed_ms: u64,
    effective_mbps: f64,
}

#[derive(Debug, Serialize)]
struct Scenario4Result {
    p0_probes: usize,
    p0_avg_latency_ms: f64,
    p0_p95_latency_ms: f64,
    p0_frames_sent: u64,
    p2_frames_sent: u64,
}

async fn run_transfer_test(
    client: LocaSession,
    mut inc_streams: mpsc::Receiver<loca_proto::session::IncomingStream>,
    total_bytes: usize,
    host: &str,
) -> anyhow::Result<(Duration, usize)> {
    let payload: Vec<u8> = (0..total_bytes).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let expected = payload.clone();

    let srv_task = tokio::spawn(async move {
        let mut inc = inc_streams.recv().await.expect("incoming stream");
        let mut got = Vec::with_capacity(expected.len());
        let mut buf = vec![0u8; 16384];
        while got.len() < expected.len() {
            let n = inc.stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), expected.len(), "byte count mismatch");
        assert_eq!(got, expected, "byte integrity mismatch");
        inc.stream.write_all(b"DONE").await.unwrap();
        got.len()
    });

    let start = Instant::now();
    let mut s = client
        .open_tcp_stream(TargetAddr::Domain(host.into(), 443))
        .await?;
    s.write_all(&payload).await?;

    let mut done = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(30), s.read_exact(&mut done)).await??;
    assert_eq!(&done, b"DONE");
    let elapsed = start.elapsed();
    let verified = srv_task.await?;
    Ok((elapsed, verified))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("==================================================================");
    println!("  LocaProto v1 — 国内晚高峰弱网仿真基准测试台 (loca-bench)");
    println!("==================================================================\n");

    // ------------------------------------------------------------------
    // Scenario 1: CN Telecom 163 Evening Peak (180ms RTT, 18% burst loss)
    // ------------------------------------------------------------------
    println!("[1/4] 电信 163 晚高峰仿真 (180ms RTT + 40ms 抖动 + 18% 突发丢包)...");
    let s1_bytes = 512 * 1024; // 512 KB exact transfer

    // Baseline: Single TCP carrier suffering 1-RTT HoL stall on every lost segment
    let tcp_loss_profile = ChaosLinkProfile {
        one_way_delay_ms: 90,
        jitter_ms: 20,
        token_bucket_bps: 10_000_000,
        loss_rate: 0.18,
        burst_persistence: 0.35,
        simulate_tcp_loss_backoff: true,
    };
    let (c_base, _, _) = LocaSession::new(101, SessionRole::Client, ProtocolTuning::preset_pure_tcp_stealth());
    let (s_base, inc_base, _) = LocaSession::new(101, SessionRole::Server, ProtocolTuning::preset_pure_tcp_stealth());
    let (cb, sb, _) = ChaosCarrier::pair(1, CarrierKind::StealthTcp, "raw-single-tcp", tcp_loss_profile, 11, Arc::new(AtomicBool::new(false)));
    c_base.attach_carrier(cb);
    s_base.attach_carrier(sb);
    let (base_dur, _) = run_transfer_test(c_base.clone(), inc_base, s1_bytes, "pull-flv.tiktokcdn.com").await?;
    let base_mbps = (s1_bytes as f64 * 8.0) / base_dur.as_secs_f64() / 1_000_000.0;
    c_base.close();
    s_base.close();

    // LocaProto TurboUDP + Adaptive Sliding-Window GF(2^8) FEC + Selective ARQ
    let udp_loss_profile = ChaosLinkProfile {
        one_way_delay_ms: 90,
        jitter_ms: 20,
        token_bucket_bps: 10_000_000,
        loss_rate: 0.18,
        burst_persistence: 0.35,
        simulate_tcp_loss_backoff: false,
    };
    let mut udp_tuning = ProtocolTuning::preset_ultra_low_latency();
    udp_tuning.engine_mode = EngineMode::UdpTurbo;
    udp_tuning.fec.max_redundancy = 0.20;
    let (c_udp, _, _) = LocaSession::new(102, SessionRole::Client, udp_tuning.clone());
    let (s_udp, inc_udp, _) = LocaSession::new(102, SessionRole::Server, udp_tuning);
    let (cu, su, udp_drops) = ChaosCarrier::pair(2, CarrierKind::TurboUdp, "turbo-udp-fec", udp_loss_profile, 22, Arc::new(AtomicBool::new(false)));
    c_udp.attach_carrier(cu);
    s_udp.attach_carrier(su);
    let (udp_dur, _) = run_transfer_test(c_udp.clone(), inc_udp, s1_bytes, "pull-flv.tiktokcdn.com").await?;
    let udp_mbps = (s1_bytes as f64 * 8.0) / udp_dur.as_secs_f64() / 1_000_000.0;
    let srv_udp_tele = s_udp.telemetry();
    let speedup1 = udp_mbps / base_mbps.max(0.01);
    println!(
        "  -> 裸单 TCP 有效吞吐: {:.2} Mbps | LocaProto TurboUDP+FEC: {:.2} Mbps (提速 {:.2}x | FEC本地修复 {} 帧 | 线路实丢 {} 包)",
        base_mbps,
        udp_mbps,
        speedup1,
        srv_udp_tele.fec_recovered_frames,
        udp_drops.load(Ordering::Relaxed)
    );
    c_udp.close();
    s_udp.close();

    // ------------------------------------------------------------------
    // Scenario 2: Per-Session 2 Mbps Token Bucket QoS (Single vs 4x Striped StealthTCP)
    // ------------------------------------------------------------------
    println!("\n[2/4] TSG/SAPP 单会话 2.0 Mbps 令牌桶限速突破测试 (单连接 vs 4 路并发条带)...");
    let s2_bytes = 1024 * 1024; // 1 MB single logical stream!
    let cap_profile = ChaosLinkProfile {
        one_way_delay_ms: 40,
        jitter_ms: 10,
        token_bucket_bps: 250_000, // 2.0 Mbps per-session token bucket cap!
        loss_rate: 0.0,
        burst_persistence: 0.0,
        simulate_tcp_loss_backoff: false,
    };

    // Single TCP capped at 2 Mbps
    let (c_1tcp, _, _) = LocaSession::new(201, SessionRole::Client, ProtocolTuning::preset_pure_tcp_stealth());
    let (s_1tcp, inc_1tcp, _) = LocaSession::new(201, SessionRole::Server, ProtocolTuning::preset_pure_tcp_stealth());
    let (c1, s1, _) = ChaosCarrier::pair(10, CarrierKind::StealthTcp, "single-tcp", cap_profile.clone(), 31, Arc::new(AtomicBool::new(false)));
    c_1tcp.attach_carrier(c1);
    s_1tcp.attach_carrier(s1);
    let (d_1tcp, _) = run_transfer_test(c_1tcp.clone(), inc_1tcp, s2_bytes, "pull-flv.tiktokcdn.com").await?;
    let mbps_1tcp = (s2_bytes as f64 * 8.0) / d_1tcp.as_secs_f64() / 1_000_000.0;
    c_1tcp.close();
    s_1tcp.close();

    // 4-way StealthTcpPool striping the EXACT SAME single logical stream!
    let (c_4tcp, _, _) = LocaSession::new(202, SessionRole::Client, ProtocolTuning::preset_pure_tcp_stealth());
    let (s_4tcp, inc_4tcp, _) = LocaSession::new(202, SessionRole::Server, ProtocolTuning::preset_pure_tcp_stealth());
    for i in 0..4u32 {
        let (ci, si, _) = ChaosCarrier::pair(
            20 + i,
            CarrierKind::StealthTcp,
            &format!("stripe-tcp-{i}"),
            cap_profile.clone(),
            40 + i as u64,
            Arc::new(AtomicBool::new(false)),
        );
        c_4tcp.attach_carrier(ci);
        s_4tcp.attach_carrier(si);
    }
    let (d_4tcp, _) = run_transfer_test(c_4tcp.clone(), inc_4tcp, s2_bytes, "pull-flv.tiktokcdn.com").await?;
    let mbps_4tcp = (s2_bytes as f64 * 8.0) / d_4tcp.as_secs_f64() / 1_000_000.0;
    let mult2 = mbps_4tcp / mbps_1tcp.max(0.01);
    let hedged = c_4tcp.telemetry().hedged_frames;
    println!(
        "  -> 单会话限速 2.0 Mbps: 单 TCP = {:.2} Mbps | LocaProto 4路条带单流 = {:.2} Mbps (突破 {:.2}x | 尾包对冲 {} 帧)",
        mbps_1tcp, mbps_4tcp, mult2, hedged
    );
    c_4tcp.close();
    s_4tcp.close();

    // ------------------------------------------------------------------
    // Scenario 3: Sudden ISP UDP Blackout Zero-Disconnect Failover
    // ------------------------------------------------------------------
    println!("\n[3/4] 移动/省网晚高峰 UDP 突然 100% 断流 -> 无感热切至多路 TCP 零断连测试...");
    let s3_bytes = 1024 * 1024;
    let udp_blackhole = Arc::new(AtomicBool::new(false));
    let (c_fo, _, _) = LocaSession::new(301, SessionRole::Client, ProtocolTuning::preset_tiktok_live());
    let (s_fo, inc_fo, _) = LocaSession::new(301, SessionRole::Server, ProtocolTuning::preset_tiktok_live());

    let (cu, su, _) = ChaosCarrier::pair(
        30,
        CarrierKind::TurboUdp,
        "primary-udp",
        ChaosLinkProfile {
            one_way_delay_ms: 40,
            jitter_ms: 5,
            token_bucket_bps: 3_000_000,
            loss_rate: 0.02,
            burst_persistence: 0.1,
            simulate_tcp_loss_backoff: false,
        },
        55,
        udp_blackhole.clone(),
    );
    c_fo.attach_carrier(cu);
    s_fo.attach_carrier(su);

    for i in 0..3u32 {
        let (ct, st, _) = ChaosCarrier::pair(
            31 + i,
            CarrierKind::StealthTcp,
            &format!("warm-tcp-{i}"),
            ChaosLinkProfile {
                one_way_delay_ms: 50,
                jitter_ms: 5,
                token_bucket_bps: 1_500_000,
                loss_rate: 0.0,
                burst_persistence: 0.0,
                simulate_tcp_loss_backoff: false,
            },
            60 + i as u64,
            Arc::new(AtomicBool::new(false)),
        );
        c_fo.attach_carrier(ct);
        s_fo.attach_carrier(st);
    }

    // Trigger sudden UDP 100% blackout 120ms into transfer!
    let bh = udp_blackhole.clone();
    let c_kill = c_fo.clone();
    let s_kill = s_fo.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        bh.store(true, Ordering::SeqCst);
        // Simulate 3s dead-carrier eviction / QoS cliff trigger
        tokio::time::sleep(Duration::from_millis(120)).await;
        c_kill.kill_carrier(30);
        s_kill.kill_carrier(30);
    });

    let (d_fo, verified_bytes) =
        run_transfer_test(c_fo.clone(), inc_fo, s3_bytes, "pull-flv.tiktokcdn.com").await?;
    let fo_tele = c_fo.telemetry();
    let fo_mbps = (verified_bytes as f64 * 8.0) / d_fo.as_secs_f64() / 1_000_000.0;
    println!(
        "  -> UDP 骤停后零断连完成 {} KB (校验 100% 一致) | 耗时 {} ms | 均速 {:.2} Mbps | 热切次数 {}",
        verified_bytes / 1024,
        d_fo.as_millis(),
        fo_mbps,
        fo_tele.failover_count
    );
    c_fo.close();
    s_fo.close();

    // ------------------------------------------------------------------
    // Scenario 4: TikTok Live P0 Scraping API Preemption under P2 Video Load
    // ------------------------------------------------------------------
    println!("\n[4/4] TikTok Live 专项压测: 多路 P2 直播流满载时 P0 采集 API 插队延迟...");
    let (c_tt, _, _) = LocaSession::new(401, SessionRole::Client, ProtocolTuning::preset_tiktok_live());
    let (s_tt, mut inc_tt, _) = LocaSession::new(401, SessionRole::Server, ProtocolTuning::preset_tiktok_live());
    let (ctt, stt, _) = ChaosCarrier::pair(
        40,
        CarrierKind::StealthTcp,
        "tiktok-link-4mbps",
        ChaosLinkProfile {
            one_way_delay_ms: 25,
            jitter_ms: 5,
            token_bucket_bps: 500_000, // 4 Mbps congested link
            loss_rate: 0.0,
            burst_persistence: 0.0,
            simulate_tcp_loss_backoff: false,
        },
        77,
        Arc::new(AtomicBool::new(false)),
    );
    c_tt.attach_carrier(ctt);
    s_tt.attach_carrier(stt);

    // Server handles both P2 video drains and P0 API echo replies
    tokio::spawn(async move {
        while let Some(mut inc) = inc_tt.recv().await {
            let is_api = inc.target.host_string().contains("webcast");
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = inc.stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if is_api {
                        let _ = inc.stream.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    // Launch 2 heavy P2 bulk live video streams saturating the 4 Mbps bottleneck
    let stop_video = Arc::new(AtomicBool::new(false));
    for v in 0..2 {
        let c_vid = c_tt.clone();
        let sv = stop_video.clone();
        tokio::spawn(async move {
            let mut stream = c_vid
                .open_tcp_stream(TargetAddr::Domain(
                    format!("pull-flv-{v}.tiktokcdn.com"),
                    443,
                ))
                .await
                .unwrap();
            let chunk = vec![0x5Au8; 16 * 1024];
            while !sv.load(Ordering::Relaxed) {
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    // Measure 20 P0 TikTok scraping API round-trips while P2 video saturates link!
    let mut api_stream = c_tt
        .open_tcp_stream(TargetAddr::Domain("webcast.tiktok.com".into(), 443))
        .await?;
    let mut rtts = Vec::new();
    for i in 0..20u32 {
        let req = format!("{{\"room_id\":{i},\"action\":\"fetch_live_feed\"}}");
        let t0 = Instant::now();
        api_stream.write_all(req.as_bytes()).await?;
        let mut resp = vec![0u8; req.len()];
        api_stream.read_exact(&mut resp).await?;
        rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    stop_video.store(true, Ordering::SeqCst);
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let avg_p0 = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let p95_p0 = rtts[((rtts.len() as f64 * 0.95) as usize).min(rtts.len() - 1)];
    let tt_tele = c_tt.telemetry();
    println!(
        "  -> P2 直播满载下 20 次 P0 采集 API 实测: 平均 {:.1} ms | P95 {:.1} ms | P0帧={} vs P2帧={}",
        avg_p0, p95_p0, tt_tele.p0_frames_sent, tt_tele.p2_frames_sent
    );
    c_tt.close();
    s_tt.close();

    let report = BenchReport {
        scenario_1_cn163_loss: Scenario1Result {
            transfer_bytes: s1_bytes,
            raw_single_tcp_mbps: base_mbps,
            loca_turbo_udp_fec_mbps: udp_mbps,
            speedup_ratio: speedup1,
            fec_recovered_frames: srv_udp_tele.fec_recovered_frames,
            wire_dropped_packets: udp_drops.load(Ordering::Relaxed),
        },
        scenario_2_token_bucket_striping: Scenario2Result {
            per_session_cap_mbps: 2.0,
            single_tcp_mbps: mbps_1tcp,
            striped_4x_tcp_mbps: mbps_4tcp,
            multiplier: mult2,
            hedged_frames: hedged,
        },
        scenario_3_udp_blackout_failover: Scenario3Result {
            transfer_bytes: verified_bytes,
            zero_disconnect_verified: verified_bytes == s3_bytes,
            failover_count: fo_tele.failover_count,
            total_elapsed_ms: d_fo.as_millis() as u64,
            effective_mbps: fo_mbps,
        },
        scenario_4_tiktok_p0_priority: Scenario4Result {
            p0_probes: rtts.len(),
            p0_avg_latency_ms: avg_p0,
            p0_p95_latency_ms: p95_p0,
            p0_frames_sent: tt_tele.p0_frames_sent,
            p2_frames_sent: tt_tele.p2_frames_sent,
        },
    };

    println!("\n================ JSON 基准测试报告 ================");
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
