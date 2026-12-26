use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use loca_client::fetch_team_subscription;
use loca_proto::{EngineMode, LocaSession, SessionRole, TargetAddr};
use loca_transport::tls_camo::build_client_tls_config_webpki;
use loca_transport::ClientTransportManager;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sub_url = args.get(1).ok_or_else(|| {
        anyhow::anyhow!("usage: live_sub_test <desktop_sub_url> [mode: tiktok|tcp|udp] [secs]")
    })?;
    let mode_str = args.get(2).map(|s| s.as_str()).unwrap_or("tiktok");
    let secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(12);

    let tls_cfg = Arc::new(build_client_tls_config_webpki(vec![b"http/1.1".to_vec()])?);
    let tls_connector = TlsConnector::from(tls_cfg);

    // 1. Fetch masked team subscription
    let sub = fetch_team_subscription(sub_url).await?;
    println!("=== 1. SUBSCRIPTION SYNC ===");
    println!(
        "Line: {} {} ({}) | Status: {} | Outbound: {} | Masked: {} | RemDays: {:?} | UsedBefore: {:.2} MB",
        sub.flag,
        sub.name,
        sub.country_code,
        sub.status,
        sub.outbound_mode,
        sub.masked_endpoint,
        sub.remaining_days,
        (sub.used_up_bytes + sub.used_down_bytes) as f64 / (1024.0 * 1024.0)
    );

    let mut node = sub.loca_node.clone();
    node.tuning.engine_mode = match mode_str {
        "tcp" => EngineMode::MultiTcpStealth,
        "udp" => EngineMode::UdpTurbo,
        "auto" => EngineMode::AutoAdaptive,
        _ => EngineMode::TikTokLivePriority,
    };
    node.tuning.tcp_stripe_count = 4;

    let sid = rand::thread_rng().next_u64().max(1);
    let (session, _, _) = LocaSession::new(sid, SessionRole::Client, node.tuning.clone());
    let mgr = ClientTransportManager::start(node.clone(), session.clone(), false);

    let want = match node.tuning.engine_mode {
        EngineMode::UdpTurbo => 1,
        EngineMode::MultiTcpStealth => 4,
        _ => 5,
    };
    let t_conn = Instant::now();
    while t_conn.elapsed() < Duration::from_secs(6) {
        if let Some(rej) = mgr.reject_reason() {
            anyhow::bail!("Server rejected line: {rej}");
        }
        if session.telemetry().carriers.len() >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let connect_ms = t_conn.elapsed().as_millis();
    tokio::time::sleep(Duration::from_millis(700)).await;

    let tele0 = session.telemetry();
    println!(
        "\n=== 2. LOCAPROTO v1.3 CARRIER POOL ({mode_str}, ready in {connect_ms} ms) ==="
    );
    println!(
        "Engine: {} | Carriers: {} | AvgRTT: {:.1} ms | Jitter: {:.1} ms | Loss: {:.2}%",
        tele0.active_engine,
        tele0.carriers.len(),
        tele0.avg_rtt_ms,
        tele0.jitter_ms,
        tele0.packet_loss_pct
    );
    for c in &tele0.carriers {
        println!(
            "  - {:18} | {:?} | {:?} | sRTT={:.1}ms | minRTT={:.1}ms | jitter={:.1}ms | loss={:.2}%",
            c.label,
            c.kind,
            c.health,
            c.srtt_ms,
            c.min_rtt_ms,
            c.jitter_ms,
            c.loss_rate * 100.0
        );
    }

    // 3. Real Exit IP & Geolocation
    println!("\n=== 3. FULL-CHAIN EXIT IP & GEO ===");
    match http_get_body(
        &session,
        "ip-api.com",
        80,
        "/json/?fields=status,country,countryCode,regionName,city,isp,org,query",
    )
    .await
    {
        Ok((ms, body)) => println!("Exit Geo ({ms} ms): {}", body.trim()),
        Err(e) => println!("ip-api check failed: {e}"),
    }

    // 4. Warm HTTPS Keep-Alive RTT & Jitter (simulates real TikTok Live API / Danmaku / Swiping!)
    println!("\n=== 4. WARM HTTPS KEEP-ALIVE LATENCY & JITTER (10 reqs each) ===");
    for (host, path) in [
        ("webcast.tiktok.com", "/"),
        ("www.tiktok.com", "/robots.txt"),
        ("speed.cloudflare.com", "/__down?bytes=1"),
    ] {
        match bench_https_keepalive(&session, &tls_connector, host, path, 10).await {
            Ok((cold_ms, rtts)) => {
                let mut sorted = rtts.clone();
                sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let avg = sorted.iter().sum::<f64>() / sorted.len() as f64;
                let min = sorted[0];
                let max = *sorted.last().unwrap();
                let p95 = sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)];
                let jitter =
                    sorted.iter().map(|x| (x - avg).abs()).sum::<f64>() / sorted.len() as f64;
                println!(
                    "  https://{host}{path} -> cold_tls={cold_ms}ms | warm({}/10): min={min:.1}ms | avg={avg:.1}ms | P95={p95:.1}ms | max={max:.1}ms | jitter=±{jitter:.1}ms",
                    sorted.len()
                );
            }
            Err(e) => println!("  https://{host}{path} -> FAILED: {e}"),
        }
    }

    // 5. Real HTTPS Full-Chain Download Speed (speed.cloudflare.com over TLS 1.3!)
    println!(
        "\n=== 5. REAL HTTPS DOWNLOAD THROUGHPUT ({secs}s via https://speed.cloudflare.com) ==="
    );
    let stop_p0 = Arc::new(AtomicBool::new(false));
    let p0_rtts = Arc::new(parking_lot::Mutex::new(Vec::<f64>::new()));
    {
        let sess_p0 = session.clone();
        let tls_p0 = tls_connector.clone();
        let stop_c = stop_p0.clone();
        let rtts_c = p0_rtts.clone();
        tokio::spawn(async move {
            // Keep one warm TLS connection to speed.cloudflare.com to measure pure P0 latency under load!
            if let Ok(stream) = sess_p0
                .open_tcp_stream(TargetAddr::Domain("speed.cloudflare.com".into(), 443))
                .await
            {
                let sni = ServerName::try_from("speed.cloudflare.com".to_string()).unwrap();
                if let Ok(mut tls) = tls_p0.connect(sni, stream).await {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    for _ in 0..12 {
                        if stop_c.load(Ordering::Relaxed) {
                            break;
                        }
                        let t0 = Instant::now();
                        if https_keepalive_one(&mut tls, "speed.cloudflare.com", "/__down?bytes=1")
                            .await
                            .is_ok()
                        {
                            rtts_c.lock().push(t0.elapsed().as_secs_f64() * 1000.0);
                        } else {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(700)).await;
                    }
                }
            }
        });
    }

    let dl_t0 = Instant::now();
    let dl_tcp = session
        .open_tcp_stream(TargetAddr::Domain("speed.cloudflare.com".into(), 443))
        .await?;
    let sni = ServerName::try_from("speed.cloudflare.com".to_string()).unwrap();
    let mut dl_tls = tokio::time::timeout(
        Duration::from_secs(10),
        tls_connector.connect(sni, dl_tcp),
    )
    .await??;
    let tls_ms = dl_t0.elapsed().as_millis();

    let req_t0 = Instant::now();
    dl_tls
        .write_all(
            b"GET /__down?bytes=50000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        )
        .await?;
    dl_tls.flush().await?;

    let mut buf = vec![0u8; 65536];
    let mut total_bytes: u64 = 0;
    let mut sec_bytes: u64 = 0;
    let mut timeline: Vec<f64> = Vec::new();
    let mut first_byte_ms: Option<u128> = None;
    let mut status_line = String::new();
    let mut last_tick = Instant::now();
    let deadline = req_t0 + Duration::from_secs(secs);

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem.min(Duration::from_secs(3)), dl_tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if first_byte_ms.is_none() {
                    first_byte_ms = Some(req_t0.elapsed().as_millis());
                    let preview = String::from_utf8_lossy(&buf[..n.min(128)]);
                    status_line = preview.lines().next().unwrap_or("").to_string();
                }
                total_bytes += n as u64;
                sec_bytes += n as u64;
                if last_tick.elapsed() >= Duration::from_secs(1) {
                    let mbps = (sec_bytes as f64 * 8.0)
                        / (last_tick.elapsed().as_secs_f64() * 1_000_000.0);
                    timeline.push((mbps * 100.0).round() / 100.0);
                    sec_bytes = 0;
                    last_tick = Instant::now();
                }
            }
            Ok(Err(e)) => {
                println!("  Download read error: {e}");
                break;
            }
            Err(_) => {
                let mbps = (sec_bytes as f64 * 8.0)
                    / (last_tick.elapsed().as_secs_f64().max(0.1) * 1_000_000.0);
                timeline.push((mbps * 100.0).round() / 100.0);
                sec_bytes = 0;
                last_tick = Instant::now();
            }
        }
    }
    if sec_bytes > 0 && last_tick.elapsed().as_secs_f64() >= 0.25 {
        let mbps = (sec_bytes as f64 * 8.0) / (last_tick.elapsed().as_secs_f64() * 1_000_000.0);
        timeline.push((mbps * 100.0).round() / 100.0);
    }

    stop_p0.store(true, Ordering::Relaxed);
    let elapsed_s = req_t0.elapsed().as_secs_f64().max(0.01);
    let avg_mbps = (total_bytes as f64 * 8.0) / (elapsed_s * 1_000_000.0);
    let peak_mbps = timeline.iter().copied().fold(0.0f64, f64::max);

    let tele_end = session.telemetry();
    let p0_vals = p0_rtts.lock().clone();
    let p0_avg = if p0_vals.is_empty() {
        0.0
    } else {
        p0_vals.iter().sum::<f64>() / p0_vals.len() as f64
    };
    let p0_jitter = if p0_vals.len() > 1 {
        p0_vals.iter().map(|x| (x - p0_avg).abs()).sum::<f64>() / p0_vals.len() as f64
    } else {
        0.0
    };

    println!(
        "  HTTP Status: {} | Cold TLS Handshake: {tls_ms} ms | Warm TTFB: {:?} ms",
        status_line, first_byte_ms
    );
    println!(
        "  Downloaded: {:.2} MB in {:.2}s | Avg: {:.2} Mbps | Peak: {:.2} Mbps",
        total_bytes as f64 / (1024.0 * 1024.0),
        elapsed_s,
        avg_mbps,
        peak_mbps
    );
    println!("  Per-sec Timeline (Mbps): {:?}", timeline);
    println!(
        "  Tunnel Telemetry: Engine={} | AvgRTT={:.1}ms | Jitter={:.1}ms | Loss={:.2}% | FEC_Rec={} | Hedged={} | Failovers={}",
        tele_end.active_engine,
        tele_end.avg_rtt_ms,
        tele_end.jitter_ms,
        tele_end.packet_loss_pct,
        tele_end.fec_recovered_frames,
        tele_end.hedged_frames,
        tele_end.failover_count
    );
    println!(
        "  Concurrent P0 Probes under full load: ok={} | avg={:.1}ms | jitter=±{:.1}ms",
        p0_vals.len(),
        p0_avg,
        p0_jitter
    );
    for c in &tele_end.carriers {
        println!(
            "    carrier {:16} | {:?} | sRTT={:.1}ms | jitter={:.1}ms | loss={:.2}% | tx={:.2}MB rx={:.2}MB",
            c.label,
            c.health,
            c.srtt_ms,
            c.jitter_ms,
            c.loss_rate * 100.0,
            c.tx_bytes as f64 / (1024.0 * 1024.0),
            c.rx_bytes as f64 / (1024.0 * 1024.0),
        );
    }

    session.close();
    mgr.stop();
    Ok(())
}

async fn bench_https_keepalive(
    session: &LocaSession,
    tls_connector: &TlsConnector,
    host: &str,
    path: &str,
    rounds: usize,
) -> anyhow::Result<(u128, Vec<f64>)> {
    let t0 = Instant::now();
    let stream = tokio::time::timeout(
        Duration::from_secs(8),
        session.open_tcp_stream(TargetAddr::Domain(host.into(), 443)),
    )
    .await??;
    let sni = ServerName::try_from(host.to_string())?;
    let mut tls = tokio::time::timeout(
        Duration::from_secs(8),
        tls_connector.connect(sni, stream),
    )
    .await??;
    let cold_ms = t0.elapsed().as_millis();

    let mut rtts = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let r0 = Instant::now();
        if https_keepalive_one(&mut tls, host, path).await.is_ok() {
            rtts.push(r0.elapsed().as_secs_f64() * 1000.0);
        } else {
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    if rtts.is_empty() {
        anyhow::bail!("0 successful keep-alive requests");
    }
    Ok((cold_ms, rtts))
}

async fn https_keepalive_one<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
) -> anyhow::Result<()> {
    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: LocaProxy/2.0\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut hdr = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while hdr.len() < 8192 {
        let n = tokio::time::timeout(Duration::from_secs(6), stream.read(&mut b)).await??;
        if n == 0 {
            anyhow::bail!("eof before headers");
        }
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            return Ok(());
        }
    }
    anyhow::bail!("header too large")
}

async fn http_get_body(
    session: &LocaSession,
    host: &str,
    port: u16,
    path: &str,
) -> anyhow::Result<(u128, String)> {
    let t0 = Instant::now();
    let mut s = tokio::time::timeout(
        Duration::from_secs(8),
        session.open_tcp_stream(TargetAddr::Domain(host.into(), port)),
    )
    .await??;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: LocaProxy/2.0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(2048);
    tokio::time::timeout(Duration::from_secs(8), s.read_to_end(&mut buf)).await??;
    let ms = t0.elapsed().as_millis();
    let text = String::from_utf8_lossy(&buf);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_else(|| text.to_string());
    Ok((ms, body))
}
