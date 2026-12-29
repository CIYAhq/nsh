#![forbid(unsafe_code)]
//! NSH carrier-agnostic transport crate:
//! - Carrier P0: Native QUIC (`quinn`) + TLS 1.3 `X25519MLKEM768` + BBR + RFC 9221 Datagrams
//! - Carrier P1: HTTP/2 Extended CONNECT (`nsh-capsule`) + TLS 1.3 `X25519MLKEM768` + RFC 9297 Capsules
//! - Carrier P3: Framed Stdio Carrier for Day-0 SSH-2.0 unprivileged bootstrap
//! - Happy Eyeballs v3 + live mid-session blackhole/grayhole migration + Make-Before-Break QUIC upgrade
//! - Userspace hostile network impairment proxies (UDP & TCP) for real-socket benchmarks & testing

pub mod agile;
pub mod bulk;
pub mod carrier;
pub mod error;
pub mod h2_capsule;
pub mod impairment;
pub mod quic;
pub mod stdio;

pub use agile::{
    AgileConfig, AgileServer, AgileServerSession, AgileSessionClient, AgileStats,
    PeerSessionAuthHook, SessionAuthHook,
};
pub use bulk::{
    AcceptedBulkStream, BULK_STREAM_HEADER_LEN, BULK_STREAM_PRIORITY, BULK_TCP_ALPN,
    BULK_TCP_READ_BUF_BYTES, BULK_TLS_SEND_BUF_LIMIT, BulkDataStream, BulkStreamHeader,
    BulkTcpReader, BulkTransferHub, BulkTransportKind, QuicConnStatsAgg, STREAM_TAG_BULK,
    configure_tcp_bulk_streaming,
};
pub use carrier::{
    CarrierConnection, CarrierKind, CarrierMetrics, SecretBytes32, default_frame_tier,
};
pub use error::{Result, TransportError};
pub use h2_capsule::{
    DEFAULT_TCP_NOTSENT_LOWAT, H2_ALPN, H2CapsuleCarrier, H2CapsuleClient, H2CapsuleServer,
    IncomingTcp, NSH_CAPSULE_PROTOCOL, configure_tcp_low_latency,
};
pub use impairment::{
    ImpairmentConfig, ImpairmentStats, TcpImpairmentProxy, UdpImpairmentProxy,
};
pub use quic::{
    DEFAULT_CUBIC_INITIAL_WINDOW, IncomingQuic, QUIC_ALPN, QuicCarrier, QuicClient, QuicServer,
    QuicTransportOptions, build_quic_transport_config,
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

    #[tokio::test]
    async fn dedicated_quic_bulk_streams_auth_and_high_bdp_zero_false_migration() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        // 80 ms RTT (40 ms one-way) UDP proxy with zero loss.
        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            one_way_delay_ms: 40,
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
        cfg.hev3_delay_ms = 500;
        cfg.grayhole_probe_interval_ms = 150;
        cfg.grayhole_timeout_ms = 600;

        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect on QUIC over 80 ms RTT");
        assert!(client.has_quic_bulk());
        let srv_sess = server.accept_session().await.expect("accept session");
        assert!(srv_sess.has_quic_bulk());

        // 1. Register a bulk transfer on the server.
        let transfer_id = 0x1122_3344_5566_7788u64;
        let token = [0xA5u8; 16];
        let mut bulk_rx = srv_sess
            .register_bulk_transfer(transfer_id, token)
            .await
            .expect("register bulk transfer");

        // 2. Unauthorized bulk stream (wrong token) must be rejected/reset by server!
        let bad_header = BulkStreamHeader {
            transfer_id,
            stripe_idx: 0,
            flags: 0,
            stream_token: [0x00u8; 16],
        };
        let (mut bad_send, mut bad_recv) = client
            .open_bulk_stream(&bad_header)
            .await
            .expect("open bad bulk stream");
        let _ = bad_send.finish();
        let bad_read = tokio::time::timeout(Duration::from_secs(2), bad_recv.read_to_end(64))
            .await
            .expect("bad stream must be reset promptly");
        assert!(bad_read.is_err(), "unauthorized bulk stream must be reset");

        // 3. Valid bulk stream transfers 4 MiB over 80 ms RTT with ZERO false migrations!
        let good_header = BulkStreamHeader {
            transfer_id,
            stripe_idx: 1,
            flags: 0x0001,
            stream_token: token,
        };
        let (mut bulk_send, _bulk_recv) = client
            .open_bulk_stream(&good_header)
            .await
            .expect("open valid bulk stream");

        let accepted = tokio::time::timeout(Duration::from_secs(3), bulk_rx.recv())
            .await
            .expect("accept bulk stream timeout")
            .expect("accepted bulk stream");
        assert_eq!(accepted.header, good_header);

        let payload_len = 4 * 1024 * 1024usize;
        let chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
        let send_task = tokio::spawn(async move {
            for _ in 0..(payload_len / (64 * 1024)) {
                bulk_send.write_chunk(chunk.clone()).await.unwrap();
            }
            bulk_send.finish().unwrap();
        });

        let (_srv_send, mut srv_recv) = accepted.into_quic_parts().unwrap();
        let mut total_rx = 0usize;
        while let Some(c) = srv_recv.read_chunk(256 * 1024, true).await.unwrap() {
            total_rx += c.bytes.len();
        }
        send_task.await.unwrap();
        assert_eq!(total_rx, payload_len);

        // Verify ZERO false grayhole/blackhole migrations occurred during the 80 ms RTT bulk burst!
        let stats = client.stats().await;
        assert_eq!(stats.active_carrier, CarrierKind::Quic);
        assert_eq!(stats.migrations_to_h2, 0);

        // 4. Verify pipelined frames work cleanly on QUIC too.
        client
            .send_frame_pipelined(
                Frame::FileSyncMsg {
                    channel_id: 7,
                    payload: Bytes::from_static(b"pipelined-bulk-msg"),
                },
                QosTier::Tier5Background,
            )
            .await
            .unwrap();
        let rx_pipe = tokio::time::timeout(Duration::from_secs(2), srv_sess.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rx_pipe,
            Frame::FileSyncMsg {
                channel_id: 7,
                payload: Bytes::from_static(b"pipelined-bulk-msg"),
            }
        );

        srv_sess.unregister_bulk_transfer(transfer_id).await;
        client.close().await;
        srv_sess.close().await;
        udp_proxy.shutdown();
        server.shutdown();
    }

    #[tokio::test]
    async fn parallel_multi_connection_bulk_stream_auth_and_isolation() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        let cfg = AgileConfig::new(
            server.quic_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect primary agile session");
        let srv_sess = server.accept_session().await.expect("accept session");

        let transfer_id = 0xDEAD_BEEF_CAFE_0001u64;
        let token = [0x7Bu8; 16];
        let mut bulk_rx = srv_sess
            .register_bulk_transfer(transfer_id, token)
            .await
            .expect("register bulk transfer in server-wide hub");

        // 1. Invalid token on a dedicated parallel bulk connection MUST be rejected with 401
        //    and MUST NOT affect the primary session!
        let bad_hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx: 1,
            flags: 0,
            stream_token: [0x11u8; 16],
        };
        let mut bad_stream = QuicClient::connect_bulk_stream(
            server.quic_addr(),
            "localhost",
            Some(identity.fingerprint()),
            &bad_hdr,
            &QuicTransportOptions::default(),
        )
        .await
        .expect("connect dedicated bulk stream with bad token");
        let _ = bad_stream.finish_with_sentinel(&[]).await;
        let mut probe_buf = [0u8; 8];
        let bad_read = tokio::time::timeout(
            Duration::from_secs(2),
            bad_stream.read_exact(&mut probe_buf),
        )
        .await
        .expect("unauthorized dedicated bulk connection must fail promptly");
        assert!(
            bad_read.is_err(),
            "unauthorized dedicated bulk connection must be reset/closed with 401"
        );
        drop(bad_stream);

        // 2. Stripe 0 (primary warm QUIC carrier) + Stripe 1 (dedicated parallel QUIC connection)
        //    both authenticate and deliver payloads concurrently into the server-wide hub!
        let hdr0 = BulkStreamHeader {
            transfer_id,
            stripe_idx: 0,
            flags: 0,
            stream_token: token,
        };
        let hdr1 = BulkStreamHeader {
            transfer_id,
            stripe_idx: 1,
            flags: 0,
            stream_token: token,
        };
        let (s0_res, s1_res) = tokio::join!(
            client.open_parallel_bulk_stream(&hdr0),
            client.open_parallel_bulk_stream(&hdr1),
        );
        let mut s0 = s0_res.expect("open stripe 0 on primary carrier");
        let mut s1 = s1_res.expect("open stripe 1 on dedicated QUIC connection");
        assert_eq!(s0.transport_kind(), BulkTransportKind::Quic);
        assert_eq!(s1.transport_kind(), BulkTransportKind::Quic);
        assert!(
            s0.dedicated_connection().is_none(),
            "stripe 0 must reuse the warm primary QUIC carrier"
        );
        assert!(
            s0.quic_connection_stats().is_none(),
            "stripe 0 must not double-count primary QUIC stats"
        );
        assert!(
            s1.dedicated_connection().is_some(),
            "stripe 1 must open a dedicated parallel QUIC connection"
        );
        assert!(s1.quic_connection_stats().is_some());

        let msg0 = b"payload-stripe-0-primary";
        let msg1 = b"payload-stripe-1-dedicated-conn";
        s0.write_all(msg0).await.unwrap();
        s0.finish_with_sentinel(&[]).await.unwrap();
        s1.write_all(msg1).await.unwrap();
        s1.finish_with_sentinel(&[]).await.unwrap();

        let mut received = std::collections::HashMap::new();
        for _ in 0..2 {
            let mut acc = tokio::time::timeout(Duration::from_secs(3), bulk_rx.recv())
                .await
                .expect("accept parallel bulk stripe timeout")
                .expect("accepted bulk stripe");
            let expected_len = if acc.header.stripe_idx == 0 {
                msg0.len()
            } else {
                msg1.len()
            };
            let mut data = vec![0u8; expected_len];
            acc.read_exact(&mut data).await.unwrap();
            received.insert(acc.header.stripe_idx, (data, acc.dedicated_connection().is_some()));
        }
        assert_eq!(
            received.get(&0),
            Some(&(msg0.to_vec(), false))
        );
        assert_eq!(
            received.get(&1),
            Some(&(msg1.to_vec(), true))
        );

        // Verify QuicConnStatsAgg aggregates primary delta + dedicated stats cleanly.
        let primary_after = client.active_quic_stats().await;
        let dedicated_stats: Vec<_> = s1.quic_connection_stats().into_iter().collect();
        let agg = QuicConnStatsAgg::from_primary_delta_and_dedicated(
            None,
            primary_after,
            &dedicated_stats,
        );
        assert_eq!(agg.quic_connections, 2);
        assert!(agg.udp_tx_datagrams > 0);
        assert!(agg.current_mtu >= 1200);

        // Keep client bulk handles alive until server has received everything, then drop.
        drop(s0);
        drop(s1);

        // 3. Primary session remains completely healthy and unaffected!
        let check_frame = Frame::FileSyncMsg {
            channel_id: 42,
            payload: Bytes::from_static(b"primary-session-still-healthy"),
        };
        client.send_frame(check_frame.clone()).await.unwrap();
        let rx_check = tokio::time::timeout(Duration::from_secs(2), srv_sess.recv_frame())
            .await
            .expect("primary session frame timeout")
            .unwrap();
        assert_eq!(rx_check, check_frame);

        srv_sess.unregister_bulk_transfer(transfer_id).await;
        client.close().await;
        srv_sess.close().await;
        server.shutdown();
    }

    #[tokio::test]
    async fn pq_tcp_bulk_alpn_multiplexing_auth_and_h2_coexistence() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        let cfg = AgileConfig::new(
            server.quic_addr(),
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect primary agile session");
        assert!(client.has_tcp_bulk());
        let srv_sess = server.accept_session().await.expect("accept primary session");
        assert!(srv_sess.has_tcp_bulk());

        let transfer_id = 0x55AA_1234_9876_CAFEu64;
        let token = [0xC3u8; 16];
        let mut bulk_rx = srv_sess
            .register_bulk_transfer(transfer_id, token)
            .await
            .expect("register bulk transfer");

        // 1. Valid `(transfer_id, stream_token)` over ALPN `nsh-bulk/1` on the shared H2 TCP port
        //    transfers data end-to-end with mandatory `X25519MLKEM768` PQ TLS 1.3.
        let good_hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx: 0,
            flags: 0x0002,
            stream_token: token,
        };
        let mut tcp_client_stream = client
            .open_bulk_stream_with_transport(&good_hdr, BulkTransportKind::PqTcp)
            .await
            .expect("open PQ-TCP bulk stream");
        assert_eq!(tcp_client_stream.transport_kind(), BulkTransportKind::PqTcp);
        assert!(tcp_client_stream.dedicated_connection().is_none());
        assert!(tcp_client_stream.quic_connection_stats().is_none());

        let mut tcp_server_stream = tokio::time::timeout(Duration::from_secs(3), bulk_rx.recv())
            .await
            .expect("accept PQ-TCP bulk stream timeout")
            .expect("accepted PQ-TCP bulk stream");
        assert_eq!(tcp_server_stream.header, good_hdr);
        assert_eq!(tcp_server_stream.transport_kind(), BulkTransportKind::PqTcp);

        let payload = vec![0xABu8; 512 * 1024];
        let sentinel = [0xFFu8; 4];
        let expected_payload = payload.clone();
        let send_task = tokio::spawn(async move {
            for chunk in payload.chunks(64 * 1024) {
                tcp_client_stream
                    .write_chunk(Bytes::copy_from_slice(chunk))
                    .await
                    .unwrap();
            }
            tcp_client_stream.finish_with_sentinel(&sentinel).await.unwrap();
        });

        let mut received_payload = vec![0u8; expected_payload.len()];
        tcp_server_stream
            .read_exact(&mut received_payload)
            .await
            .unwrap();
        let mut rx_sentinel = [0u8; 4];
        tcp_server_stream
            .read_exact(&mut rx_sentinel)
            .await
            .unwrap();
        send_task.await.unwrap();
        assert_eq!(received_payload, expected_payload);
        assert_eq!(rx_sentinel, sentinel);

        // 2. Wrong token over `nsh-bulk/1` is rejected immediately without affecting the server.
        let bad_hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx: 1,
            flags: 0,
            stream_token: [0x00u8; 16],
        };
        let mut bad_tcp_stream = client
            .open_tcp_bulk_stream(&bad_hdr)
            .await
            .expect("connect PQ-TCP bulk stream with bad token");
        let mut probe = [0u8; 1];
        let bad_res = tokio::time::timeout(
            Duration::from_secs(2),
            bad_tcp_stream.read_exact(&mut probe),
        )
        .await
        .expect("server must close unauthorized PQ-TCP bulk stream promptly");
        assert!(
            bad_res.is_err(),
            "unauthorized PQ-TCP bulk stream must be closed immediately"
        );
        assert!(
            bulk_rx.try_recv().is_err(),
            "unauthorized stream must never be dispatched to hub receiver"
        );

        // 3. Normal H2 Extended CONNECT sessions on the exact same TCP port continue working
        //    seamlessly alongside `nsh-bulk/1`!
        let h2_client = H2CapsuleClient::connect(
            server.h2_addr(),
            "localhost",
            Some(identity.fingerprint()),
        )
        .await
        .expect("H2 Extended CONNECT must coexist on the same TCP port");
        let h2_metrics = h2_client.metrics();
        assert_eq!(h2_metrics.kind, CarrierKind::H2Tcp);
        assert_eq!(h2_metrics.kx_group, "X25519MLKEM768");
        assert_eq!(h2_metrics.alpn, "h2");

        h2_client
            .send_frame(Frame::DoctorPing {
                nonce: 2026,
                timestamp_us: 42,
            })
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_secs(2), h2_client.recv_frame())
            .await
            .expect("H2 DoctorPong timeout")
            .unwrap()
        {
            Frame::DoctorPong { nonce: 2026, .. } => {}
            other => panic!("expected DoctorPong(2026) over H2, got {other:?}"),
        }
        h2_client.close();

        // Also verify L55Fallback returns InvalidState cleanly.
        assert!(matches!(
            client
                .open_bulk_stream_with_transport(&good_hdr, BulkTransportKind::L55Fallback)
                .await,
            Err(TransportError::InvalidState(_))
        ));

        srv_sess.unregister_bulk_transfer(transfer_id).await;
        client.close().await;
        srv_sess.close().await;
        server.shutdown();
    }

    #[tokio::test]
    async fn tcp_impairment_proxy_pipelined_20mbps_80ms_rtt_emulation() {
        let identity = HostIdentity::generate(&["localhost"]).expect("host identity");
        let server = AgileServer::bind(localhost_ephemeral(), localhost_ephemeral(), &identity)
            .await
            .expect("bind agile server");

        // 80 ms RTT (40 ms each way) + 20 MB/s (160 Mbps) bottleneck!
        let tcp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            one_way_delay_ms: 40,
            bandwidth_bps: Some(160_000_000),
            ..Default::default()
        }));
        let tcp_proxy = TcpImpairmentProxy::start(server.h2_addr(), Arc::clone(&tcp_cfg))
            .await
            .expect("start tcp proxy");

        // Connect AgileSessionClient with blackholed UDP so it runs over H2/TCP + PQ-TCP bulk
        // through the 20 MB/s + 80 ms RTT TCP proxy!
        let udp_cfg = Arc::new(RwLock::new(ImpairmentConfig {
            blackhole: true,
            ..Default::default()
        }));
        let udp_proxy = UdpImpairmentProxy::start(server.quic_addr(), Arc::clone(&udp_cfg))
            .await
            .expect("start blackholed udp proxy");

        let mut cfg = AgileConfig::new(
            udp_proxy.local_addr(),
            tcp_proxy.local_addr(),
            "localhost",
            Some(identity.fingerprint().to_owned()),
        );
        cfg.hev3_delay_ms = 50;
        let client = AgileSessionClient::connect(cfg)
            .await
            .expect("connect over H2/TCP via 80 ms RTT proxy");
        assert_eq!(client.active_carrier_kind().await, CarrierKind::H2Tcp);
        let srv_sess = server.accept_session().await.expect("accept session");

        // Register bulk transfer even while active carrier is H2Tcp!
        let transfer_id = 0x7777_8888_9999_0001u64;
        let token = [0x5Cu8; 16];
        let mut bulk_rx = srv_sess
            .register_bulk_transfer(transfer_id, token)
            .await
            .expect("register_bulk_transfer must work on H2Tcp sessions too");

        let hdr = BulkStreamHeader {
            transfer_id,
            stripe_idx: 0,
            flags: 0,
            stream_token: token,
        };
        let mut tx_stream = client
            .open_tcp_bulk_stream(&hdr)
            .await
            .expect("open PQ-TCP bulk stream through 80 ms RTT + 20 MB/s proxy");
        let mut rx_stream = tokio::time::timeout(Duration::from_secs(3), bulk_rx.recv())
            .await
            .expect("accept bulk stream")
            .unwrap();

        // Send 2 MiB: old stop-and-wait proxy would have taken > 5 seconds (capped at 400 KiB/s);
        // true pipelined proxy delivers 2 MiB in ~200-400 ms (well under 1.5 s) while respecting
        // the 20 MB/s + 80 ms RTT floor!
        let total_bytes = 2 * 1024 * 1024usize;
        let chunk = Bytes::from(vec![0x33u8; 64 * 1024]);
        let start = Instant::now();
        let send_task = tokio::spawn(async move {
            for _ in 0..(total_bytes / (64 * 1024)) {
                tx_stream.write_chunk(chunk.clone()).await.unwrap();
            }
            tx_stream.finish_with_sentinel(&[]).await.unwrap();
        });

        let mut received = vec![0u8; total_bytes];
        rx_stream.read_exact(&mut received).await.unwrap();
        send_task.await.unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(90),
            "20 MB/s + 40 ms one-way delay must take >= ~140 ms (took {elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_millis(1800),
            "pipelined TCP proxy must sustain multi-MB/s over 80 ms RTT (took {elapsed:?})"
        );

        srv_sess.unregister_bulk_transfer(transfer_id).await;
        client.close().await;
        srv_sess.close().await;
        tcp_proxy.shutdown();
        udp_proxy.shutdown();
        server.shutdown();
    }
}
