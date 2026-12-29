use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use loca_proto::{
    decode_loca_uri, EngineMode, LocaSession, SessionRole, TargetAddr,
};
use loca_transport::ClientTransportManager;

/// Zero-interference live VPS protocol benchmark client (NEVER touches system proxy or TUN!).
#[derive(Parser, Debug)]
struct Args {
    /// loca:// share URI pointing to the test VPS loca-server
    #[arg(long)]
    uri: String,

    /// Engine mode: tcp | udp | auto | tiktok
    #[arg(long, default_value = "auto")]
    mode: String,

    /// Number of StealthTCP stripes (1..=8)
    #[arg(long, default_value_t = 4)]
    stripes: usize,

    /// Target bandwidth ceiling Mbps for DelayBoundedBrutal
    #[arg(long, default_value_t = 150)]
    bw_mbps: u64,

    /// Download test duration in seconds
    #[arg(long, default_value_t = 10)]
    secs: u64,

    /// VPS loopback generator port (proxied through loca-server to 127.0.0.1:<port>)
    #[arg(long, default_value_t = 39099)]
    target_port: u16,

    /// Optional concurrent P0 API probe count during download saturation
    #[arg(long, default_value_t = 15)]
    p0_probes: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let mut node = decode_loca_uri(&args.uri)?;
    node.tuning.engine_mode = match args.mode.as_str() {
        "tcp" => EngineMode::MultiTcpStealth,
        "udp" => EngineMode::UdpTurbo,
        "tiktok" => EngineMode::TikTokLivePriority,
        _ => EngineMode::AutoAdaptive,
    };
    node.tuning.tcp_stripe_count = args.stripes;
    node.tuning.congestion.target_bps = (args.bw_mbps * 1_000_000) / 8;

    let sid: u64 = rand::random::<u64>().max(1);
    let (session, _, _) = LocaSession::new(sid, SessionRole::Client, node.tuning.clone());
    let allow_insecure = !matches!(node.camouflage, loca_proto::CamouflageMode::OwnCert { .. });
    let mgr = ClientTransportManager::start(node.clone(), session.clone(), allow_insecure);

    // Wait up to 6s for desired carriers to attach
    let t_wait = Instant::now();
    let want_carriers = match node.tuning.engine_mode {
        EngineMode::UdpTurbo => 1,
        EngineMode::MultiTcpStealth => args.stripes,
        _ => args.stripes + 1,
    };
    while t_wait.elapsed() < Duration::from_secs(6) {
        let tele = session.telemetry();
        if tele.carriers.len() >= want_carriers {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let init_tele = session.telemetry();
    println!(
        "CONNECTED mode={:?} stripes={} attached_carriers={} ({})",
        node.tuning.engine_mode,
        args.stripes,
        init_tele.carriers.len(),
        init_tele
            .carriers
            .iter()
            .map(|c| format!("{}[{:?}]", c.label, c.health))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if init_tele.carriers.is_empty() {
        anyhow::bail!("no carriers connected to VPS");
    }

    // Spawn concurrent P0 API latency prober while downlink download saturates the tunnel
    let stop_p0 = Arc::new(AtomicBool::new(false));
    let p0_rtts = Arc::new(parking_lot::Mutex::new(Vec::<f64>::new()));
    if args.p0_probes > 0 {
        let s_p0 = session.clone();
        let rtts_c = p0_rtts.clone();
        let stop_c = stop_p0.clone();
        let tport = args.target_port;
        let count = args.p0_probes;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            if let Ok(mut st) = s_p0
                .open_tcp_stream(TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, tport))
                .await
            {
                if st.write_all(b"ECHO\n").await.is_ok() {
                    for i in 0..count {
                        if stop_c.load(Ordering::Relaxed) {
                            break;
                        }
                        let msg = format!("P0-API-REQ-{i:04}\n");
                        let t0 = Instant::now();
                        if st.write_all(msg.as_bytes()).await.is_err() {
                            break;
                        }
                        let mut resp = vec![0u8; msg.len()];
                        match tokio::time::timeout(
                            Duration::from_secs(4),
                            st.read_exact(&mut resp),
                        )
                        .await
                        {
                            Ok(Ok(_)) => {
                                rtts_c.lock().push(t0.elapsed().as_secs_f64() * 1000.0);
                            }
                            _ => break,
                        }
                        tokio::time::sleep(Duration::from_millis(350)).await;
                    }
                }
            }
        });
    }

    // Run single-logical-stream Downlink speed test (VPS 127.0.0.1:target_port -> Client)
    let mut dl = session
        .open_tcp_stream(TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, args.target_port))
        .await?;
    dl.write_all(format!("DOWN {}\n", args.secs).as_bytes())
        .await?;

    let t0 = Instant::now();
    let mut total_bytes: u64 = 0;
    let mut sec_bytes: Vec<u64> = vec![0; (args.secs + 2) as usize];
    let mut buf = vec![0u8; 65536];
    let deadline = Duration::from_secs(args.secs + 6);
    while t0.elapsed() < deadline {
        match tokio::time::timeout(Duration::from_secs(3), dl.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                total_bytes += n as u64;
                let idx = (t0.elapsed().as_secs() as usize).min(sec_bytes.len() - 1);
                sec_bytes[idx] += n as u64;
            }
            _ => break,
        }
    }
    let elapsed = t0.elapsed().as_secs_f64().max(0.1);
    stop_p0.store(true, Ordering::SeqCst);
    let end_tele = session.telemetry();

    let mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
    let timeline: Vec<f64> = sec_bytes[..args.secs as usize]
        .iter()
        .map(|&b| ((b as f64 * 8.0) / 1_000_000.0 * 100.0).round() / 100.0)
        .collect();

    let mut rtts = p0_rtts.lock().clone();
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p0_avg = if rtts.is_empty() {
        0.0
    } else {
        rtts.iter().sum::<f64>() / rtts.len() as f64
    };
    let p0_p95 = if rtts.is_empty() {
        0.0
    } else {
        rtts[((rtts.len() as f64 * 0.95) as usize).min(rtts.len() - 1)]
    };

    let summary = serde_json::json!({
        "mode": args.mode,
        "stripes": args.stripes,
        "bw_mbps_cfg": args.bw_mbps,
        "elapsed_s": (elapsed * 100.0).round() / 100.0,
        "total_mb": (total_bytes as f64 / 1e6 * 100.0).round() / 100.0,
        "avg_mbps": (mbps * 100.0).round() / 100.0,
        "timeline_mbps": timeline,
        "active_engine": end_tele.active_engine,
        "failover_count": end_tele.failover_count,
        "avg_rtt_ms": (end_tele.avg_rtt_ms * 10.0).round() / 10.0,
        "jitter_ms": (end_tele.jitter_ms * 10.0).round() / 10.0,
        "packet_loss_pct": (end_tele.packet_loss_pct * 100.0).round() / 100.0,
        "fec_recovered": end_tele.fec_recovered_frames,
        "fec_emitted": end_tele.fec_emitted_frames,
        "hedged_frames": end_tele.hedged_frames,
        "p0_probes_ok": rtts.len(),
        "p0_avg_ms": (p0_avg * 10.0).round() / 10.0,
        "p0_p95_ms": (p0_p95 * 10.0).round() / 10.0,
    });
    println!("RESULT_JSON={}", serde_json::to_string_pretty(&summary)?);

    mgr.stop();
    session.close();
    Ok(())
}
