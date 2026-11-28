//! End-to-end: Hysteria2 UDP relay.
//!
//! Uses `Hysteria2UdpSession` (a raw QUIC-datagram client) to send a UDP
//! payload through the Hysteria2 server's datagram relay to a loopback UDP
//! echo server, then verifies the echoed response.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

const TEST_PASSWORD: &str = "hysteria2-udp-test-pw";

fn unused_local_port() -> u16 {
    std::net::UdpSocket::bind(("127.0.0.1", 0))
        .expect("port reserve")
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_udp_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (port, handle)
}

fn write_dev_cert_files() -> (String, String) {
    let (cert_pem, key_pem) = blackwire_transport::dev_self_signed().unwrap();
    let dir = std::env::temp_dir();
    let unique = format!(
        "blackwire-hysteria2-udp-{}-{}",
        std::process::id(),
        unused_local_port()
    );
    let cert_path = dir.join(format!("{unique}.cert.pem"));
    let key_path = dir.join(format!("{unique}.key.pem"));
    std::fs::write(&cert_path, cert_pem).expect("write cert");
    std::fs::write(&key_path, key_pem).expect("write key");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

fn parse_config(json: String) -> std::sync::Arc<blackwire_config::schema::Config> {
    std::sync::Arc::new(serde_json::from_str(&json).expect("config parse"))
}

fn server_config(
    hysteria_port: u16,
    cert_path: &str,
    key_path: &str,
) -> std::sync::Arc<blackwire_config::schema::Config> {
    let cert_json = serde_json::to_string(cert_path).expect("serialize cert path");
    let key_json = serde_json::to_string(key_path).expect("serialize key path");
    parse_config(format!(
        r#"{{
            "datagram": {{"enabled": true, "udpOverDatagram": true}},
            "fec": {{"mode": "xor1-of-n", "maxOverheadPercent": 25}},
            "inbounds": [{{
                "tag": "hysteria2-udp-in",
                "protocol": "hysteria2",
                "listen": "127.0.0.1",
                "port": {hysteria_port},
                "settings": {{
                    "auth": "{TEST_PASSWORD}",
                    "upMbps": 100,
                    "downMbps": 100
                }},
                "streamSettings": {{
                    "network": "quic",
                    "security": "tls",
                    "tlsSettings": {{
                        "certificateFile": {cert_json},
                        "keyFile": {key_json}
                    }}
                }}
            }}],
            "outbounds": [{{"tag": "freedom", "protocol": "freedom"}}]
        }}"#
    ))
}

fn client_config(hysteria_port: u16) -> blackwire_transport::Hysteria2ClientConfig {
    blackwire_transport::Hysteria2ClientConfig {
        server: format!("127.0.0.1:{hysteria_port}").parse().unwrap(),
        server_name: "localhost".to_string(),
        password: TEST_PASSWORD.to_string(),
        up_mbps: 50,
        down_mbps: 50,
        skip_cert_verify: true,
        congestion: blackwire_transport::CongestionConfig {
            up_mbps: 50,
            down_mbps: 50,
            ..blackwire_transport::CongestionConfig::default()
        },
        endpoint_shards: 1,
        socket: blackwire_transport::QuicSocketConfig::default(),
        datagram_enabled: true,
        fec: blackwire_transport::FecPolicy::default(),
        datagram_policy: blackwire_transport::DatagramPolicy::default(),
    }
}

/// Send a UDP datagram through the Hysteria2 tunnel, verify the echo.
#[tokio::test]
async fn hysteria2_udp_relay_roundtrip() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .try_init();

    let hysteria_port = unused_local_port();
    let (cert_path, key_path) = write_dev_cert_files();

    let _server =
        blackwire_core::Instance::from_config(server_config(hysteria_port, &cert_path, &key_path))
            .await
            .expect("Hysteria2 server start");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let (echo_port, _echo) = spawn_udp_echo_server().await;

    // Build a Hysteria2 UDP session directly (bypasses the SOCKS5 inbound).
    let config = client_config(hysteria_port);

    let session = timeout(
        Duration::from_secs(5),
        blackwire_transport::Hysteria2UdpSession::connect(&config),
    )
    .await
    .expect("Hysteria2 UDP connect timed out")
    .expect("Hysteria2 UDP connect failed");

    let dest = blackwire_transport::UdpDestination::V4(Ipv4Addr::LOCALHOST, echo_port);
    for size in [23, 8192, 1] {
        let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        session
            .send(dest.clone(), bytes::Bytes::from(payload.clone()))
            .expect("send UDP datagram");
        let response = timeout(Duration::from_secs(5), session.recv())
            .await
            .unwrap_or_else(|_| panic!("UDP response timed out for {size} bytes"))
            .expect("recv datagram failed");
        assert_eq!(
            response.data.as_ref(),
            payload,
            "Hysteria2 UDP echo mismatch"
        );
    }

    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[cfg(feature = "experimental-fec")]
#[tokio::test]
async fn hysteria2_udp_relay_roundtrip_with_xor_fec_enabled() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .try_init();

    let hysteria_port = unused_local_port();
    let (cert_path, key_path) = write_dev_cert_files();

    let _server =
        blackwire_core::Instance::from_config(server_config(hysteria_port, &cert_path, &key_path))
            .await
            .expect("Hysteria2 server start");

    tokio::time::sleep(Duration::from_millis(100)).await;

    let (echo_port, _echo) = spawn_udp_echo_server().await;

    let mut config = client_config(hysteria_port);
    config.fec = blackwire_transport::FecPolicy {
        mode: blackwire_transport::FecMode::Xor1OfN,
        max_overhead_percent: 25,
        group_size: 4,
        ..blackwire_transport::FecPolicy::default()
    };

    let session = timeout(
        Duration::from_secs(5),
        blackwire_transport::Hysteria2UdpSession::connect(&config),
    )
    .await
    .expect("Hysteria2 UDP connect timed out")
    .expect("Hysteria2 UDP connect failed");

    let dest = blackwire_transport::UdpDestination::V4(Ipv4Addr::LOCALHOST, echo_port);
    for idx in 0..4 {
        let payload = format!("hysteria2-udp-fec-{idx}");
        session
            .send(dest.clone(), bytes::Bytes::from(payload.clone()))
            .expect("send UDP datagram");

        let response = timeout(Duration::from_secs(5), session.recv())
            .await
            .expect("UDP response timed out")
            .expect("recv datagram failed");
        assert_eq!(response.data.as_ref(), payload.as_bytes());
    }

    let _ = std::fs::remove_file(&cert_path);
    let _ = std::fs::remove_file(&key_path);
}

#[tokio::test]
async fn hysteria2_pooled_outbound_two_flows_roundtrip() {
    use blackwire_app::features::OutboundHandler;
    let hysteria_port = unused_local_port();
    let (cert_path, key_path) = write_dev_cert_files();
    let _server =
        blackwire_core::Instance::from_config(server_config(hysteria_port, &cert_path, &key_path))
            .await
            .expect("Hysteria2 server instance");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (echo_port, echo) = spawn_udp_echo_server().await;
    let handler = blackwire_transport::Hysteria2OutboundHandler::new_with_udp_pool(
        client_config(hysteria_port),
        "pooled".into(),
    );
    let ctx = blackwire_app::Context::default();
    let destination = blackwire_common::Address::Domain("localhost".into(), echo_port);
    let first = handler
        .open_udp_session(&ctx, &destination)
        .await
        .unwrap()
        .unwrap();
    let second = handler
        .open_udp_session(&ctx, &destination)
        .await
        .unwrap()
        .unwrap();
    first
        .send(bytes::Bytes::from(vec![0x42; 8192]))
        .await
        .unwrap();
    second
        .send(bytes::Bytes::from_static(b"second"))
        .await
        .unwrap();
    let (one, two) = timeout(Duration::from_secs(5), async {
        tokio::join!(first.recv(), second.recv())
    })
    .await
    .unwrap();
    assert_eq!(one.unwrap().data.as_ref(), vec![0x42; 8192]);
    assert_eq!(two.unwrap().data.as_ref(), b"second");
    drop(first);
    second
        .send(bytes::Bytes::from_static(b"survivor"))
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(5), second.recv())
            .await
            .unwrap()
            .unwrap()
            .data
            .as_ref(),
        b"survivor"
    );
    drop(second);
    drop(handler);
    echo.abort();
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
}

/// Replies arrive after two requests and continue without another request.
#[tokio::test]
async fn hysteria2_udp_persistent_source_and_delayed_extra_empty_replies() {
    struct Cleanup {
        cert: String,
        key: String,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.task.abort();
            let _ = std::fs::remove_file(&self.cert);
            let _ = std::fs::remove_file(&self.key);
        }
    }
    timeout(Duration::from_secs(15), async {
        let port = unused_local_port();
        let (cert, key) = write_dev_cert_files();
        let server = blackwire_core::Instance::from_config(server_config(port, &cert, &key))
            .await
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = blackwire_transport::UdpDestination::V4(
            Ipv4Addr::LOCALHOST,
            socket.local_addr().unwrap().port(),
        );
        let (seen, mut received) = tokio::sync::mpsc::channel(2);
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let gate = release.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 1024];
            let (n, first) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"first");
            seen.send(first).await.unwrap();
            let (n, second) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"second");
            assert_eq!(first, second, "requests must share an upstream session");
            seen.send(second).await.unwrap();
            gate.notified().await;
            for data in [
                b"delayed".as_slice(),
                &[5; 8192],
                b"".as_slice(),
                b"extra".as_slice(),
            ] {
                socket.send_to(data, first).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut cleanup = Cleanup { cert, key, task };
        let session = blackwire_transport::Hysteria2UdpSession::connect(&client_config(port))
            .await
            .unwrap();
        session
            .send(destination.clone(), bytes::Bytes::from_static(b"first"))
            .unwrap();
        let first_source = received.recv().await.unwrap();
        session
            .send(destination.clone(), bytes::Bytes::from_static(b"second"))
            .unwrap();
        assert_eq!(received.recv().await.unwrap(), first_source);
        release.notify_one();
        for (id, expected) in [
            b"delayed".as_slice(),
            &[5; 8192],
            b"".as_slice(),
            b"extra".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            let reply = session.recv().await.unwrap();
            assert_eq!(reply.data.as_ref(), expected);
            assert_eq!(reply.dest, destination);
            assert_eq!(reply.packet_id, id as u16);
        }
        (&mut cleanup.task).await.unwrap();
        drop(session);
        drop(server);
        timeout(Duration::from_secs(2), async {
            loop {
                if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("instance drop releases Hysteria2 listener");
    })
    .await
    .expect("persistent Hysteria2 fixture must finish");
}
