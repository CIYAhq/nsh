#![forbid(unsafe_code)]
//! NSH carrier-agnostic transport crate:
//! - Carrier P0: Native QUIC (`quinn`) + TLS 1.3 `X25519MLKEM768` + BBR + RFC 9221 Datagrams
//! - Carrier P1: HTTP/2 Extended CONNECT (`nsh-capsule`) + TLS 1.3 `X25519MLKEM768` + RFC 9297 Capsules
//! - Carrier P3: Framed Stdio Carrier for Day-0 SSH-2.0 unprivileged bootstrap
//! - Happy Eyeballs v3 + live mid-session blackhole/grayhole migration + Make-Before-Break QUIC upgrade
//! - Userspace hostile network impairment proxies (UDP & TCP) for real-socket benchmarks & testing

pub mod agile;
pub mod carrier;
pub mod error;
pub mod h2_capsule;
pub mod impairment;
pub mod quic;
pub mod stdio;

pub use agile::{
    AgileConfig, AgileServer, AgileServerSession, AgileSessionClient, AgileStats, SessionAuthHook,
};
pub use carrier::{
    CarrierConnection, CarrierKind, CarrierMetrics, SecretBytes32, default_frame_tier,
};
pub use error::{Result, TransportError};
pub use h2_capsule::{
    DEFAULT_TCP_NOTSENT_LOWAT, H2_ALPN, H2CapsuleCarrier, H2CapsuleClient, H2CapsuleServer,
    NSH_CAPSULE_PROTOCOL, configure_tcp_low_latency,
};
pub use impairment::{
    ImpairmentConfig, ImpairmentStats, TcpImpairmentProxy, UdpImpairmentProxy,
};
pub use quic::{
    QUIC_ALPN, QuicCarrier, QuicClient, QuicServer, QuicTransportOptions,
    build_quic_transport_config,
};
pub use stdio::StdioCarrier;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use nsh_crypto::{HostIdentity, SUITE_DEFAULT_PQ, compute_carrier_binding_mac};
    use nsh_proto::{ChannelKind, Frame, ProtocolError, QosTier};

    use super::*;

    fn localhost_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[tokio::test]
    async fn quic_pq_handshake_frame_and_rfc9221_datagram_roundtrip() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = QuicServer::bind(localhost_ephemeral(), &identity).expect("bind quic server");
        let addr = server.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { server.accept().await.expect("accept quic") });

        let client = QuicClient::connect(addr, "localhost", Some(identity.fingerprint()))
            .await
            .expect("connect quic");
        let server_conn = accept_task.await.unwrap();

        let cm = client.metrics();
        let sm = server_conn.metrics();
        assert_eq!(cm.kind, CarrierKind::Quic);
        assert_eq!(cm.pq_suite_id, SUITE_DEFAULT_PQ);
        assert_eq!(cm.kx_group, "X25519MLKEM768");
        assert_eq!(cm.alpn, "nsh/1");
        assert_eq!(sm.pq_suite_id, SUITE_DEFAULT_PQ);
        assert_eq!(sm.kx_group, "X25519MLKEM768");

        // Exporter secrets must match on both endpoints.
        let sid = [0x42u8; 16];
        assert_eq!(
            client.export_session_resume_secret(&sid).unwrap(),
            server_conn.export_session_resume_secret(&sid).unwrap()
        );
        assert_eq!(
            client.export_carrier_secret(&sid).unwrap(),
            server_conn.export_carrier_secret(&sid).unwrap()
        );
        assert_ne!(
            client.export_session_resume_secret(&sid).unwrap(),
            client.export_carrier_secret(&sid).unwrap()
        );

        // Frame roundtrip (both primary stream and OOB control stream).
        let ping = Frame::DoctorPing {
            nonce: 777,
            timestamp_us: 123456,
        };
        client.send_frame(ping.clone()).await.unwrap();
        assert_eq!(server_conn.recv_frame().await.unwrap(), ping);

        let data = Frame::ChannelData {
            channel_id: 1,
            offset: 0,
            data: Bytes::from_static(b"hello-pq-quic"),
        };
        server_conn.send_frame(data.clone()).await.unwrap();
        assert_eq!(client.recv_frame().await.unwrap(), data);

        // Real RFC 9221 QUIC Datagram roundtrip.
        let dgram = Bytes::from_static(b"keystroke-shadow-oob-datagram");
        client.send_datagram(dgram.clone()).await.unwrap();
        let rx_dgram = tokio::time::timeout(Duration::from_secs(2), server_conn.recv_datagram())
            .await
            .expect("dgram timeout")
            .unwrap();
        assert_eq!(rx_dgram, dgram);

        client.close();
        server_conn.close();
    }

    #[tokio::test]
    async fn h2_extended_connect_pq_capsule_and_datagram_roundtrip() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = H2CapsuleServer::bind(localhost_ephemeral(), &identity)
            .await
            .expect("bind h2 server");
        let addr = server.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { server.accept().await.expect("accept h2") });

        let client = H2CapsuleClient::connect(addr, "localhost", Some(identity.fingerprint()))
            .await
            .expect("connect h2");
        let server_conn = accept_task.await.unwrap();

        let cm = client.metrics();
        let sm = server_conn.metrics();
        assert_eq!(cm.kind, CarrierKind::H2Tcp);
        assert_eq!(cm.pq_suite_id, SUITE_DEFAULT_PQ);
        assert_eq!(cm.kx_group, "X25519MLKEM768");
        assert_eq!(cm.alpn, "h2");
        assert_eq!(sm.pq_suite_id, SUITE_DEFAULT_PQ);
        assert_eq!(sm.kx_group, "X25519MLKEM768");
        assert_eq!(sm.alpn, "h2");

        // Real TLS 1.3 RFC 8446 §7.5 exporter secrets must match across H2 client & server.
        let sid = [0x99u8; 16];
        assert_eq!(
            client.export_session_resume_secret(&sid).unwrap(),
            server_conn.export_session_resume_secret(&sid).unwrap()
        );
        assert_eq!(
            client.export_carrier_secret(&sid).unwrap(),
            server_conn.export_carrier_secret(&sid).unwrap()
        );

        // RFC 9297 CAPSULE_NSH_FRAME roundtrip (including a multi-chunk 128 KiB payload).
        let big_payload = Bytes::from(vec![0x5Au8; 128 * 1024]);
        let frame = Frame::ChannelData {
            channel_id: 3,
            offset: 4096,
            data: big_payload.clone(),
        };
        client.send_frame(frame.clone()).await.unwrap();
        assert_eq!(server_conn.recv_frame().await.unwrap(), frame);

        // RFC 9297 CAPSULE_DATAGRAM roundtrip.
        let dgram = Bytes::from_static(b"h2-capsule-datagram-payload");
        server_conn.send_datagram(dgram.clone()).await.unwrap();
        assert_eq!(client.recv_datagram().await.unwrap(), dgram);

        client.close();
        server_conn.close();
    }

    #[tokio::test]
    async fn stdio_carrier_frame_and_datagram_roundtrip() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let c1 = CarrierConnection::from(StdioCarrier::from_stream(a));
        let c2 = CarrierConnection::from(StdioCarrier::from_stream(b));

        assert_eq!(c1.kind(), CarrierKind::Stdio);
        let f = Frame::PtySignal {
            channel_id: 1,
            signal: 2,
            rows: 40,
            cols: 120,
            xpixel: 0,
            ypixel: 0,
        };
        c1.send_frame(f.clone()).await.unwrap();
        assert_eq!(c2.recv_frame().await.unwrap(), f);

        let d = Bytes::from_static(b"stdio-dgram");
        c2.send_datagram(d.clone()).await.unwrap();
        assert_eq!(c1.recv_datagram().await.unwrap(), d);

        assert!(c1.export_carrier_secret(&[0u8; 16]).is_err());
        c1.close();
        c2.close();
    }

    #[tokio::test]
    async fn happy_eyeballs_v3_auto_falls_back_to_h2_when_udp_blackholed() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        // Put a blackholed UDP proxy in front of the QUIC server!
        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            blackhole: true,
            ..Default::default()
        }));
        let udp_proxy = UdpImpairmentProxy::start(server.quic_addr(), Arc::clone(&udp_cfg))
            .await
            .expect("start udp proxy");

        let mut cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        cfg.hev3_delay_ms = 120;
        cfg.connect_timeout_ms = 4000;

        let start = Instant::now();
        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("HEv3 must fall back to H2/TCP cleanly");
        let elapsed = start.elapsed();

        assert_eq!(client.active_carrier_kind().await, CarrierKind::H2Tcp);
        assert!(
            elapsed < Duration::from_secs(2),
            "HEv3 fallback should complete quickly (took {elapsed:?})"
        );
        assert!(
            udp_proxy.stats().packets_dropped > 0,
            "blackholed UDP proxy should have dropped QUIC Initial packets"
        );

        let srv_session = server.accept_session().await.expect("accept session");
        assert_eq!(srv_session.active_carrier_kind().await, CarrierKind::H2Tcp);

        client
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "zsh")
            .await
            .unwrap();
        let _ = srv_session.recv_frame().await.unwrap();

        client
            .send_channel_data(1, Bytes::from_static(b"hello-over-hev3-h2"))
            .await
            .unwrap();
        let rx = srv_session.recv_frame().await.unwrap();
        assert_eq!(
            rx,
            Frame::ChannelData {
                channel_id: 1,
                offset: 0,
                data: Bytes::from_static(b"hello-over-hev3-h2"),
            }
        );

        client.close().await;
        srv_session.close().await;
        server.shutdown();
    }

    #[tokio::test]
    async fn mid_session_udp_blackhole_migrates_zero_loss_and_upgrades_back_to_quic() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig::default()));
        let udp_proxy = UdpImpairmentProxy::start(server.quic_addr(), Arc::clone(&udp_cfg))
            .await
            .expect("start udp proxy");

        let mut cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        cfg.hev3_delay_ms = 200;
        cfg.grayhole_probe_interval_ms = 100;
        cfg.grayhole_timeout_ms = 350;
        cfg.quic_upgrade_probe_interval_ms = 400;

        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect on QUIC");
        assert_eq!(client.active_carrier_kind().await, CarrierKind::Quic);

        let srv_session = server.accept_session().await.expect("accept session");
        assert_eq!(srv_session.active_carrier_kind().await, CarrierKind::Quic);

        // Open channel 1 and send phase-1 bytes on QUIC.
        client
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "bash")
            .await
            .unwrap();
        assert!(matches!(
            srv_session.recv_frame().await.unwrap(),
            Frame::ChannelOpen { channel_id: 1, .. }
        ));

        let mut expected_c2s = Vec::new();
        for i in 0..5u32 {
            let chunk = format!("phase1-quic-{i:02}|");
            expected_c2s.extend_from_slice(chunk.as_bytes());
            client
                .send_channel_data(1, Bytes::from(chunk))
                .await
                .unwrap();
        }

        // Collect phase-1 bytes on server.
        let mut received_c2s = Vec::new();
        while received_c2s.len() < expected_c2s.len() {
            if let Frame::ChannelData { data, .. } = srv_session.recv_frame().await.unwrap() {
                received_c2s.extend_from_slice(&data);
            }
        }
        assert_eq!(received_c2s, expected_c2s);

        // FLIP UDP PROXY TO 100% BLACKHOLE MID-SESSION!
        udp_proxy.update_config(|c| c.blackhole = true);

        // Immediately push phase-2 bytes WHILE UDP is blackholed (they will be lost on UDP
        // and MUST be replayed transparently with zero loss after H2/TCP CarrierAttach!).
        for i in 0..8u32 {
            let chunk = format!("phase2-during-blackhole-{i:02}|");
            expected_c2s.extend_from_slice(chunk.as_bytes());
            client
                .send_channel_data(1, Bytes::from(chunk))
                .await
                .unwrap();
        }

        // Also send server -> client bytes while UDP is blackholed!
        let mut expected_s2c = Vec::new();
        for i in 0..4u32 {
            let chunk = format!("srv-during-blackhole-{i:02}|");
            expected_s2c.extend_from_slice(chunk.as_bytes());
            srv_session
                .send_channel_data(1, Bytes::from(chunk))
                .await
                .unwrap();
        }

        // Wait for automatic migration from QUIC -> H2Tcp.
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.active_carrier_kind().await != CarrierKind::H2Tcp {
            assert!(
                Instant::now() < deadline,
                "client failed to migrate to H2Tcp during UDP blackhole"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(client.carrier_epoch().await >= 1);
        assert_eq!(srv_session.active_carrier_kind().await, CarrierKind::H2Tcp);

        // Verify ZERO lost and ZERO duplicate bytes in BOTH directions!
        let recv_c2s_fut = async {
            while received_c2s.len() < expected_c2s.len() {
                if let Frame::ChannelData { data, .. } = srv_session.recv_frame().await.unwrap() {
                    received_c2s.extend_from_slice(&data);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(4), recv_c2s_fut)
            .await
            .expect("all c2s bytes must arrive after migration");
        assert_eq!(received_c2s, expected_c2s);

        let mut received_s2c = Vec::new();
        let recv_s2c_fut = async {
            while received_s2c.len() < expected_s2c.len() {
                if let Frame::ChannelData { data, .. } = client.recv_frame().await.unwrap() {
                    received_s2c.extend_from_slice(&data);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(4), recv_s2c_fut)
            .await
            .expect("all s2c bytes must arrive after migration");
        assert_eq!(received_s2c, expected_s2c);

        // CLEAR BLACKHOLE -> verify Make-Before-Break automatic promotion back to QUIC!
        udp_proxy.update_config(|c| c.blackhole = false);

        let upgrade_deadline = Instant::now() + Duration::from_secs(6);
        while client.active_carrier_kind().await != CarrierKind::Quic {
            assert!(
                Instant::now() < upgrade_deadline,
                "client failed to make-before-break upgrade back to QUIC"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let stats = client.stats().await;
        assert_eq!(stats.active_carrier, CarrierKind::Quic);
        assert!(stats.carrier_epoch >= 2);
        assert!(stats.migrations_to_h2 >= 1);
        assert!(stats.migrations_to_quic >= 1);
        assert_eq!(srv_session.active_carrier_kind().await, CarrierKind::Quic);

        // Verify post-upgrade traffic still flows seamlessly with zero loss.
        let post_msg = Bytes::from_static(b"phase3-back-on-quic!");
        expected_c2s.extend_from_slice(&post_msg);
        client.send_channel_data(1, post_msg).await.unwrap();
        let recv_post = async {
            while received_c2s.len() < expected_c2s.len() {
                if let Frame::ChannelData { data, .. } = srv_session.recv_frame().await.unwrap() {
                    received_c2s.extend_from_slice(&data);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(3), recv_post)
            .await
            .expect("post-upgrade traffic must arrive");
        assert_eq!(received_c2s, expected_c2s);

        client.close().await;
        srv_session.close().await;
        server.shutdown();
    }

    #[tokio::test]
    async fn mid_session_10kbps_udp_grayhole_detected_and_migrates_to_h2() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig::default()));
        let udp_proxy = UdpImpairmentProxy::start(server.quic_addr(), Arc::clone(&udp_cfg))
            .await
            .expect("start udp proxy");

        let mut cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        cfg.hev3_delay_ms = 200;
        cfg.grayhole_probe_interval_ms = 100;
        cfg.grayhole_timeout_ms = 400;
        cfg.quic_upgrade_probe_interval_ms = 5_000;

        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect on QUIC");
        assert_eq!(client.active_carrier_kind().await, CarrierKind::Quic);
        let srv_session = server.accept_session().await.expect("accept session");

        // Let baseline RTT settle with 2 healthy probes.
        tokio::time::sleep(Duration::from_millis(250)).await;

        client
            .open_channel(1, ChannelKind::Pty, QosTier::Tier1InteractivePty, "zsh")
            .await
            .unwrap();
        let _ = srv_session.recv_frame().await.unwrap();

        // FLIP UDP PROXY TO A 10 kbps GRAYHOLE!
        udp_proxy.update_config(|c| {
            c.bandwidth_bps = Some(10_000); // 10 kbps policer!
        });

        // Drive modest interactive/output traffic that immediately saturates the 10 kbps UDP pipe.
        let mut expected = Vec::new();
        for i in 0..10u32 {
            let payload = format!("grayhole-chunk-{i:02}-{}", "X".repeat(500));
            expected.extend_from_slice(payload.as_bytes());
            client
                .send_channel_data(1, Bytes::from(payload))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Wait for automatic grayhole detection & migration to H2/TCP!
        let deadline = Instant::now() + Duration::from_secs(6);
        while client.active_carrier_kind().await != CarrierKind::H2Tcp {
            assert!(
                Instant::now() < deadline,
                "client failed to detect 10 kbps UDP grayhole and migrate to H2Tcp"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(client.stats().await.migrations_to_h2 >= 1);

        // Verify ZERO lost bytes across the grayhole migration!
        let mut received = Vec::new();
        let recv_all = async {
            while received.len() < expected.len() {
                if let Frame::ChannelData { data, .. } = srv_session.recv_frame().await.unwrap() {
                    received.extend_from_slice(&data);
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(4), recv_all)
            .await
            .expect("all bytes must be delivered cleanly over H2 after grayhole migration");
        assert_eq!(received, expected);

        client.close().await;
        srv_session.close().await;
        server.shutdown();
    }

    #[tokio::test]
    async fn agile_server_rejects_stale_epoch_bad_mac_and_forbidden_0rtt_frames() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        // 1. Direct 0-RTT zero-mutation policy check on AgileServer.
        assert!(
            server
                .validate_0rtt_frame(&Frame::DoctorPing {
                    nonce: 1,
                    timestamp_us: 2,
                })
                .is_ok()
        );
        assert!(
            server
                .validate_0rtt_frame(&Frame::CarrierAttach {
                    session_id: [0u8; 16],
                    carrier_epoch: 1,
                    binding_mac: [0u8; 32],
                    ack_watermarks: vec![],
                })
                .is_ok()
        );
        let forbidden = [
            Frame::ChannelData {
                channel_id: 1,
                offset: 0,
                data: Bytes::from_static(b"rm -rf /"),
            },
            Frame::ChannelOpen {
                channel_id: 1,
                kind: ChannelKind::Exec,
                qos_tier: QosTier::Tier1InteractivePty,
                target: "id".into(),
                resume_offset: 0,
            },
            Frame::PtySignal {
                channel_id: 1,
                signal: 2,
                rows: 24,
                cols: 80,
                xpixel: 0,
                ypixel: 0,
            },
            Frame::FileSyncMsg {
                channel_id: 2,
                payload: Bytes::from_static(b"overwrite"),
            },
        ];
        for f in &forbidden {
            assert!(matches!(
                server.validate_0rtt_frame(f),
                Err(TransportError::Protocol(ProtocolError::ForbiddenIn0Rtt { .. }))
            ));
        }

        // 2. Wire-level forbidden frame before SessionInit / in 0-RTT rejected with ErrorFrame(403).
        let rogue_0rtt = QuicClient::connect(
            server.quic_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        rogue_0rtt
            .send_frame(Frame::ChannelData {
                channel_id: 1,
                offset: 0,
                data: Bytes::from_static(b"evil-0rtt-mutation"),
            })
            .await
            .unwrap();
        match rogue_0rtt.recv_frame().await.unwrap() {
            Frame::ErrorFrame { code, .. } => assert_eq!(code, 403),
            other => panic!("expected ErrorFrame(403), got {other:?}"),
        }
        rogue_0rtt.close();

        // 3. Establish a legitimate session on QUIC (epoch 0), then test bad MAC & stale epoch!
        let sid = nsh_crypto::generate_session_id();
        let legit = QuicClient::connect(
            server.quic_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        let resume_secret = legit.export_session_resume_secret(&sid).unwrap();
        legit
            .send_frame(Frame::SessionInit {
                protocol_version: nsh_proto::PROTOCOL_VERSION,
                session_id: sid,
                capabilities: 0,
                idle_ttl_sec: 600,
                term: "xterm".into(),
            })
            .await
            .unwrap();
        assert!(matches!(
            legit.recv_frame().await.unwrap(),
            Frame::CarrierAttachOk {
                carrier_epoch: 0,
                ..
            }
        ));
        let _srv_sess = server.accept_session().await.unwrap();

        // 3a. Tampered binding_mac rejected with ErrorFrame(401).
        let bad_mac_conn = H2CapsuleClient::connect(
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        let h2_carrier_secret = bad_mac_conn.export_carrier_secret(&sid).unwrap();
        let mut bad_mac = compute_carrier_binding_mac(&resume_secret, &sid, 1, &h2_carrier_secret);
        bad_mac[0] ^= 0xFF;
        bad_mac_conn
            .send_frame(Frame::CarrierAttach {
                session_id: sid,
                carrier_epoch: 1,
                binding_mac: bad_mac,
                ack_watermarks: vec![],
            })
            .await
            .unwrap();
        match bad_mac_conn.recv_frame().await.unwrap() {
            Frame::ErrorFrame { code, .. } => assert_eq!(code, 401),
            other => panic!("expected ErrorFrame(401) for bad MAC, got {other:?}"),
        }
        bad_mac_conn.close();

        // 3b. Valid CarrierAttach at epoch 2 succeeds.
        let good_h2 = H2CapsuleClient::connect(
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        let good_secret = good_h2.export_carrier_secret(&sid).unwrap();
        let good_mac = compute_carrier_binding_mac(&resume_secret, &sid, 2, &good_secret);
        good_h2
            .send_frame(Frame::CarrierAttach {
                session_id: sid,
                carrier_epoch: 2,
                binding_mac: good_mac,
                ack_watermarks: vec![],
            })
            .await
            .unwrap();
        assert!(matches!(
            good_h2.recv_frame().await.unwrap(),
            Frame::CarrierAttachOk {
                carrier_epoch: 2,
                ..
            }
        ));

        // 3c. Stale carrier_epoch (epoch 2 replay AND epoch 1 regression) rejected with ErrorFrame(409)!
        for stale_epoch in [2u64, 1u64, 0u64] {
            let stale_conn = H2CapsuleClient::connect(
                server.h2_addr(),
                "localhost",
                Some(identity.fingerprint()),
            )
            .await
            .unwrap();
            let stale_secret = stale_conn.export_carrier_secret(&sid).unwrap();
            let stale_mac =
                compute_carrier_binding_mac(&resume_secret, &sid, stale_epoch, &stale_secret);
            stale_conn
                .send_frame(Frame::CarrierAttach {
                    session_id: sid,
                    carrier_epoch: stale_epoch,
                    binding_mac: stale_mac,
                    ack_watermarks: vec![],
                })
                .await
                .unwrap();
            match stale_conn.recv_frame().await.unwrap() {
                Frame::ErrorFrame { code, .. } => assert_eq!(
                    code, 409,
                    "stale epoch {stale_epoch} must be rejected with 409"
                ),
                other => panic!("expected ErrorFrame(409) for stale epoch {stale_epoch}, got {other:?}"),
            }
            stale_conn.close();
        }

        good_h2.close();
        legit.close();
        server.shutdown();
    }

    #[tokio::test]
    async fn tcp_impairment_proxy_and_nat_rebind_work() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let h2_srv = H2CapsuleServer::bind(localhost_ephemeral(), &identity)
            .await
            .unwrap();
        let tcp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            one_way_delay_ms: 15,
            jitter_ms: 5,
            ..Default::default()
        }));
        let tcp_proxy = TcpImpairmentProxy::start(h2_srv.local_addr().unwrap(), tcp_cfg)
            .await
            .unwrap();

        let accept = tokio::spawn(async move { h2_srv.accept().await.unwrap() });
        let client = H2CapsuleClient::connect(
            tcp_proxy.local_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        let srv = accept.await.unwrap();

        let ping = Frame::DoctorPing {
            nonce: 99,
            timestamp_us: 1,
        };
        client.send_frame(ping.clone()).await.unwrap();
        assert_eq!(srv.recv_frame().await.unwrap(), ping);
        assert!(tcp_proxy.stats().packets_forwarded > 0);
        assert!(tcp_proxy.stats().packets_delayed > 0);

        client.close();
        srv.close();
        tcp_proxy.shutdown();
    }

    #[tokio::test]
    async fn tcp_notsent_lowat_and_udp_nat_port_rebind_work() {
        // Verify TCP_NODELAY + TCP_NOTSENT_LOWAT are configured on real Linux sockets.
        let listener = tokio::net::TcpListener::bind(localhost_ephemeral())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _srv_stream = accept.await.unwrap();
        configure_tcp_low_latency(&stream).unwrap();
        assert!(stream.nodelay().unwrap());
        #[cfg(target_os = "linux")]
        assert_eq!(
            h2_capsule::tcp_notsent_lowat(&stream).unwrap(),
            DEFAULT_TCP_NOTSENT_LOWAT
        );

        // Verify UdpImpairmentProxy NAT port rebinding triggers and QUIC survives it!
        let identity = HostIdentity::generate(&["localhost"]).unwrap();
        let q_srv = QuicServer::bind(localhost_ephemeral(), &identity).unwrap();
        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig::default()));
        let udp_proxy = UdpImpairmentProxy::start(q_srv.local_addr().unwrap(), udp_cfg)
            .await
            .unwrap();

        let accept_q = tokio::spawn(async move { q_srv.accept().await.unwrap() });
        let client = QuicClient::connect(
            udp_proxy.local_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .unwrap();
        let srv = accept_q.await.unwrap();

        let p1 = Frame::DoctorPing {
            nonce: 1,
            timestamp_us: 10,
        };
        client.send_frame(p1.clone()).await.unwrap();
        assert_eq!(srv.recv_frame().await.unwrap(), p1);

        // Trigger NAT/CGNAT client port rebind mid-connection!
        udp_proxy.update_config(|c| c.rebind_client_port = true);

        let p2 = Frame::DoctorPing {
            nonce: 2,
            timestamp_us: 20,
        };
        client.send_frame(p2.clone()).await.unwrap();
        assert_eq!(srv.recv_frame().await.unwrap(), p2);
        assert!(
            udp_proxy.stats().port_rebinds >= 1,
            "UDP proxy must record NAT port rebind"
        );

        client.close();
        srv.close();
        udp_proxy.shutdown();
    }

    #[tokio::test]
    async fn agile_server_auth_hook_rejects_401_and_tracks_accepted_sessions() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let hook: SessionAuthHook = Arc::new(|_sid: &[u8; 16], term: &str| {
            if term.ends_with("secret-ok") {
                Ok(())
            } else {
                Err("unauthorized: missing secret".to_owned())
            }
        });
        let server = AgileServer::bind_with_auth(
            localhost_ephemeral(),
            localhost_ephemeral(),
            &identity,
            &QuicTransportOptions::default(),
            Some(hook),
        )
        .await
        .expect("bind authenticated agile server");

        assert_eq!(server.total_accepted_sessions(), 0);
        assert_eq!(server.active_session_count().await, 0);

        // Unauthorized client must receive 401 CarrierAttachRejected.
        let bad_cfg = AgileConfig::new(
            server.quic_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        let err = AgileSessionClient::connect(bad_cfg)
            .await
            .err()
            .expect("unauthenticated client must fail");
        assert!(matches!(
            err,
            TransportError::CarrierAttachRejected { code: 401, .. }
        ));
        assert_eq!(server.total_accepted_sessions(), 0);

        // Authorized client succeeds and increments total_accepted_sessions().
        let mut good_cfg = AgileConfig::new(
            server.quic_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        good_cfg.term = "xterm-256color\x1e secret-ok".to_owned();
        let client = AgileSessionClient::connect(good_cfg)
            .await
            .expect("authorized client must succeed");
        let srv_sess = server.accept_session().await.expect("accept session");
        assert_eq!(server.total_accepted_sessions(), 1);
        assert_eq!(server.active_session_count().await, 1);

        client.close().await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while server.active_session_count().await != 0 {
            assert!(Instant::now() < deadline, "active_session_count should drop to 0");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(server.total_accepted_sessions(), 1);
        srv_sess.close().await;
        server.shutdown();
    }
}
