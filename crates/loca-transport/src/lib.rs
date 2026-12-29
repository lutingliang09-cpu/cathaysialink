pub mod auth;
pub mod manager;
pub mod tcp_carrier;
pub mod tls_camo;
pub mod udp_carrier;
pub mod udp_obfs;

pub use auth::{
    verify_multi_tenant, AuthToken, ReplayGuard, TenantKey, TenantStatus, VerifiedTenant,
};
pub use manager::ClientTransportManager;
pub use tcp_carrier::{accept_server_tcp, accept_server_tcp_multi, AcceptedTcp, StealthTcpCarrier};
pub use tls_camo::{
    build_server_tls_config, cert_sha256_hex, generate_self_signed_cert, load_pem_cert_and_key,
};
pub use udp_carrier::{
    accept_server_quic, accept_server_quic_multi, build_quic_server_endpoint, AcceptedQuic,
    DelayBoundedBrutalFactory, TurboUdpCarrier,
};
pub use udp_obfs::{ObfsUdpSocket, UdpObfsCodec};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use loca_proto::{
        CamouflageMode, EngineMode, LocaSession, NodeConfig, ProtocolTuning, SessionRole,
        TargetAddr,
    };

    use super::*;

    #[tokio::test]
    async fn end_to_end_dual_engine_borrow_decoy_and_quic_plus_active_probe_defense() {
        let psk = "test-secret-key-2026".to_string();
        let master_key = blake3::derive_key("locaproto-v1-master-key", psk.as_bytes());
        let replay = Arc::new(ReplayGuard::new());

        // 1. Start a local mock decoy server to prove active probers get verbatim decoy traffic
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = decoy_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    if buf.starts_with(b"GET ") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nREAL-DECOY-SITE").await;
                    } else {
                        // Send synthetic TLS ServerHello record (0x16) + encrypted record (0x17)
                        let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4]).await;
                        let _ = s.write_all(&[0x17, 0x03, 0x03, 0x00, 0x04, 9, 8, 7, 6]).await;
                    }
                });
            }
        });

        // 2. Start TCP (BorrowDecoy) + QUIC (TurboUDP cert-pinned) server listeners
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let (cert_der, key_der, cert_pin) = generate_self_signed_cert("www.microsoft.com").unwrap();
        let obfs_key = Some(blake3::derive_key("cyl-udp-obfs-v2", psk.as_bytes()));
        let quic_endpoint = build_quic_server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            vec![cert_der],
            key_der,
            Default::default(),
            obfs_key,
        )
        .unwrap();
        let udp_port = quic_endpoint.local_addr().unwrap().port();

        let (server_session, mut inc_streams, _) = LocaSession::new(
            0x7777,
            SessionRole::Server,
            ProtocolTuning::preset_tiktok_live(),
        );

        // TCP accept loop
        let srv_tcp = server_session.clone();
        let replay_tcp = replay.clone();
        let decoy_str = decoy_addr.to_string();
        tokio::spawn(async move {
            let mut cid = 1u32;
            loop {
                let Ok((sock, peer)) = tcp_listener.accept().await else {
                    break;
                };
                cid += 1;
                let s = srv_tcp.clone();
                let rg = replay_tcp.clone();
                let dh = decoy_str.clone();
                tokio::spawn(async move {
                    if let Ok(AcceptedTcp::Authenticated { carrier, .. }) = accept_server_tcp(
                        cid,
                        sock,
                        peer,
                        master_key,
                        rg,
                        None,
                        dh,
                        None,
                        true,
                    )
                    .await
                    {
                        s.attach_carrier(carrier);
                    }
                });
            }
        });

        // QUIC accept loop
        let srv_udp = server_session.clone();
        let replay_udp = replay.clone();
        tokio::spawn(async move {
            let mut cid = 500u32;
            while let Some(incoming) = quic_endpoint.accept().await {
                cid += 1;
                let s = srv_udp.clone();
                let rg = replay_udp.clone();
                tokio::spawn(async move {
                    if let Ok((_, carrier)) =
                        accept_server_quic(cid, incoming, master_key, rg).await
                    {
                        s.attach_carrier(carrier);
                    }
                });
            }
        });

        // 3. Test Active Prober defense: send unauthenticated HTTP probe -> must receive decoy!
        let mut prober = tokio::net::TcpStream::connect(("127.0.0.1", tcp_port))
            .await
            .unwrap();
        prober.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut probe_resp = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), prober.read(&mut probe_resp))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&probe_resp[..n]).contains("REAL-DECOY-SITE"));

        // 4. Connect authenticated Client with BOTH StealthTcpPool (2 stripes) + TurboUdpCarrier!
        let mut tuning = ProtocolTuning::preset_tiktok_live();
        tuning.tcp_stripe_count = 2;
        tuning.engine_mode = EngineMode::AutoAdaptive;

        let node = NodeConfig {
            id: "local".into(),
            name: "Local-Test".into(),
            server_host: "127.0.0.1".into(),
            tcp_port,
            udp_port,
            psk,
            camouflage: CamouflageMode::BorrowDecoy {
                decoy_host: decoy_addr.to_string(),
                udp_cert_pin_sha256: Some(cert_pin),
            },
            tuning: tuning.clone(),
            region_tag: None,
        };

        let (client_session, _, _) = LocaSession::new(0x7777, SessionRole::Client, tuning);
        let _mgr = ClientTransportManager::start(node, client_session.clone(), true);

        // Wait briefly for both TurboUDP and StealthTCP stripes to attach
        tokio::time::sleep(Duration::from_millis(450)).await;
        let tele = client_session.telemetry();
        assert!(
            tele.carriers.len() >= 3,
            "expected >= 3 carriers (1 UDP + 2 TCP), got {}",
            tele.carriers.len()
        );

        // Echo stream across real TLS+QUIC dual-engine tunnel!
        let echo_task = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = inc.stream.read(&mut buf).await.unwrap();
            inc.stream.write_all(&buf[..n]).await.unwrap();
        });

        let mut stream = client_session
            .open_tcp_stream(TargetAddr::Domain("tiktok.com".into(), 443))
            .await
            .unwrap();
        stream.write_all(b"HELLO-LOCAPROTO-V1-REAL-TRANSPORT").await.unwrap();
        let mut reply = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..n], b"HELLO-LOCAPROTO-V1-REAL-TRANSPORT");
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn own_cert_mode_with_cloudflare_style_pem_and_web_fallback() {
        let psk = "own-cert-secret".to_string();
        let master_key = blake3::derive_key("locaproto-v1-master-key", psk.as_bytes());
        let replay = Arc::new(ReplayGuard::new());

        let (cert_der, key_der, _) = generate_self_signed_cert("proxy.example.com").unwrap();
        let srv_tls = build_server_tls_config(
            vec![cert_der],
            key_der,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (server_session, mut inc_streams, _) = LocaSession::new(
            0x8888,
            SessionRole::Server,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        let srv_clone = server_session.clone();
        let rg_clone = replay.clone();
        tokio::spawn(async move {
            let mut cid = 10u32;
            loop {
                let Ok((sock, peer)) = listener.accept().await else {
                    break;
                };
                cid += 1;
                let s = srv_clone.clone();
                let acc = acceptor.clone();
                let rg = rg_clone.clone();
                tokio::spawn(async move {
                    if let Ok(AcceptedTcp::Authenticated { carrier, .. }) = accept_server_tcp(
                        cid,
                        sock,
                        peer,
                        master_key,
                        rg,
                        Some(acc),
                        String::new(),
                        None,
                        true,
                    )
                    .await
                    {
                        s.attach_carrier(carrier);
                    }
                });
            }
        });

        let camo = CamouflageMode::OwnCert {
            domain: "proxy.example.com".into(),
        };
        let carrier = StealthTcpCarrier::connect_client(
            1,
            &format!("127.0.0.1:{port}"),
            0x8888,
            master_key,
            &camo,
            true,
            true,
        )
        .await
        .unwrap();

        let (client_session, _, _) = LocaSession::new(
            0x8888,
            SessionRole::Client,
            ProtocolTuning::preset_pure_tcp_stealth(),
        );
        client_session.attach_carrier(carrier);

        let echo = tokio::spawn(async move {
            let mut inc = inc_streams.recv().await.unwrap();
            let mut b = [0u8; 64];
            let n = inc.stream.read(&mut b).await.unwrap();
            inc.stream.write_all(&b[..n]).await.unwrap();
        });

        let mut s = client_session
            .open_tcp_stream(TargetAddr::Domain("webcast.tiktok.com".into(), 443))
            .await
            .unwrap();
        s.write_all(b"OWN-CERT-OK").await.unwrap();
        let mut out = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(4), s.read(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out[..n], b"OWN-CERT-OK");
        echo.await.unwrap();
    }
}
