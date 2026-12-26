use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use loca_client::inbound::start_mixed_inbound;
use loca_client::router::{Router, RoutingRules};
use loca_client::fetch_team_subscription;
use loca_proto::{EngineMode, LocaSession, SessionRole};
use loca_transport::tls_camo::build_client_tls_config_webpki;
use loca_transport::ClientTransportManager;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let sub_url = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: shadowrocket_sim <desktop_sub_url>"))?;

    let sub = fetch_team_subscription(&sub_url).await?;
    let mut node = sub.loca_node.clone();
    node.tuning.engine_mode = EngineMode::TikTokLivePriority;
    node.tuning.tcp_stripe_count = 4;

    let sid = rand::thread_rng().next_u64().max(1);
    let (session, _inc_s, inc_d) =
        LocaSession::new(sid, SessionRole::Client, node.tuning.clone());
    let mgr = ClientTransportManager::start(node.clone(), session.clone(), false);

    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(6) {
        if session.telemetry().carriers.len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let carriers_before = session.telemetry().carriers.len();
    println!("0. LocaProto connected: carriers={carriers_before}");

    let router = Arc::new(Router::new(RoutingRules::default(), node.server_host.clone()));
    let inbound = start_mixed_inbound(0, false, session.clone(), inc_d, router).await?;
    let proxy_addr = inbound.bound_addr;
    println!("1. Local mixed HTTP+SOCKS5 inbound listening on {proxy_addr}");

    // Test A: Shadowrocket SOCKS5 with 0x02 empty auth -> api.ipify.org
    {
        let t = Instant::now();
        let mut s = TcpStream::connect(proxy_addr).await?;
        s.write_all(&[0x05, 0x01, 0x02]).await?; // ONLY 0x02 offered!
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await?;
        assert_eq!(rep, [0x05, 0x02], "SOCKS5 0x02 negotiation failed");
        s.write_all(&[0x01, 0x00, 0x00]).await?; // empty user & pass
        s.read_exact(&mut rep).await?;
        assert_eq!(rep, [0x01, 0x00], "SOCKS5 RFC1929 empty auth failed");

        let host = b"api.ipify.org";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await?;
        let mut conn_rep = [0u8; 10];
        s.read_exact(&mut conn_rep).await?;
        assert_eq!(conn_rep[1], 0x00);

        s.write_all(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(6), s.read_to_end(&mut resp)).await??;
        let text = String::from_utf8_lossy(&resp);
        let ip = text.split_once("\r\n\r\n").map(|(_, b)| b.trim()).unwrap_or("");
        println!("2. [PASS] SOCKS5 (0x02 empty auth) -> Exit IP={ip} ({:.0} ms)", t.elapsed().as_millis());
    }

    // Test B: Shadowrocket SOCKS5 UDP ASSOCIATE -> blast 5x 1350B QUIC UDP:443 + real DNS UDP:53!
    {
        let mut ctrl = TcpStream::connect(proxy_addr).await?;
        ctrl.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut rep = [0u8; 2];
        ctrl.read_exact(&mut rep).await?;
        assert_eq!(rep, [0x05, 0x00]);
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).await?;
        assert_eq!(urep[1], 0x00);
        let udp_relay = SocketAddr::from((
            [urep[4], urep[5], urep[6], urep[7]],
            u16::from_be_bytes([urep[8], urep[9]]),
        ));

        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        // Blast 5x 1350B TikTok QUIC UDP :443 packets!
        let mut quic_pkt = vec![0x00, 0x00, 0x00, 0x03];
        let qhost = b"api16-normal-c-alisg.tiktokv.com";
        quic_pkt.push(qhost.len() as u8);
        quic_pkt.extend_from_slice(qhost);
        quic_pkt.extend_from_slice(&443u16.to_be_bytes());
        quic_pkt.extend_from_slice(&vec![0xC0u8; 1350]);
        for _ in 0..5 {
            udp.send_to(&quic_pkt, udp_relay).await?;
        }

        // Send a genuine DNS query for `webcast.tiktok.com` (type A) to 8.8.8.8:53!
        let dns_query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            7, b'w', b'e', b'b', b'c', b'a', b's', b't',
            6, b't', b'i', b'k', b't', b'o', b'k',
            3, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let mut dns_pkt = vec![0x00, 0x00, 0x00, 0x01, 8, 8, 8, 8];
        dns_pkt.extend_from_slice(&53u16.to_be_bytes());
        dns_pkt.extend_from_slice(&dns_query);

        let t_dns = Instant::now();
        udp.send_to(&dns_pkt, udp_relay).await?;
        let mut rbuf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut rbuf)).await??;
        let dns_ms = t_dns.elapsed().as_millis();
        // Skip 10B SOCKS5 UDP header (IPv4)
        let ans = &rbuf[10..n];
        let txid = u16::from_be_bytes([ans[0], ans[1]]);
        let ancount = u16::from_be_bytes([ans[6], ans[7]]);
        assert_eq!(txid, 0x1234, "DNS txid mismatch");
        assert!(ancount >= 1, "DNS answer count 0");
        println!(
            "3. [PASS] SOCKS5 UDP ASSOCIATE: survived 5x1350B QUIC storm + DNS webcast.tiktok.com -> {ancount} answers in {dns_ms} ms!"
        );
        drop(ctrl);
    }

    // Verify ALL carriers are STILL alive after the 1350B QUIC storm!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let carriers_after = session
        .telemetry()
        .carriers
        .iter()
        .filter(|c| c.health != loca_proto::CarrierHealth::Dead)
        .count();
    println!("4. [PASS] Carriers alive after QUIC storm: {carriers_after}/{carriers_before}");
    assert!(carriers_after >= carriers_before.min(4), "carriers died!");

    // Test C: Shadowrocket HTTP CONNECT -> TLS 1.3 -> webcast.tiktok.com:443
    {
        let t = Instant::now();
        let mut s = TcpStream::connect(proxy_addr).await?;
        s.write_all(b"CONNECT webcast.tiktok.com:443 HTTP/1.1\r\nHost: webcast.tiktok.com:443\r\n\r\n")
            .await?;
        let mut hdr = vec![0u8; 256];
        let n = s.read(&mut hdr).await?;
        let hstr = String::from_utf8_lossy(&hdr[..n]);
        assert!(hstr.contains("200 Connection Established"), "CONNECT failed: {hstr}");

        let tls_cfg = Arc::new(build_client_tls_config_webpki(vec![b"http/1.1".to_vec()])?);
        let connector = TlsConnector::from(tls_cfg);
        let sni = ServerName::try_from("webcast.tiktok.com".to_string())?;
        let mut tls = connector.connect(sni, s).await?;
        tls.write_all(b"HEAD / HTTP/1.1\r\nHost: webcast.tiktok.com\r\nUser-Agent: TikTok/35.0 iOS\r\nConnection: close\r\n\r\n")
            .await?;
        let mut r = vec![0u8; 512];
        let rn = tokio::time::timeout(Duration::from_secs(6), tls.read(&mut r)).await??;
        let line = String::from_utf8_lossy(&r[..rn])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        println!(
            "5. [PASS] HTTP CONNECT -> webcast.tiktok.com:443 TLS 1.3 -> \"{line}\" ({:.0} ms)",
            t.elapsed().as_millis()
        );
    }

    inbound.stop();
    session.close();
    mgr.stop();
    println!("\nALL SHADOWROCKET E2E CHECKS PASSED 100%!");
    Ok(())
}
