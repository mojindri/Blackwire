//! VLESS with XTLS Vision flow over TLS on raw TCP (blackwire ↔ blackwire).

use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";
const VISION_FLOW: &str = "xtls-rprx-vision";

fn unused_local_port() -> u16 {
    let listener =
        std::net::TcpListener::bind(("127.0.0.1", 0)).expect("failed to reserve local port");
    listener.local_addr().unwrap().port()
}

async fn spawn_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("echo server bind failed");
    let port = listener.local_addr().unwrap().port();

    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let _ = stream.write_all(&buf[..n]).await;
                }
            });
        }
    });

    (port, task)
}

async fn socks5_connect(socks_port: u16, dest_host: &str, dest_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .expect("failed to connect to SOCKS5 proxy");

    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 0]);

    let host_bytes = dest_host.as_bytes();
    let mut req = vec![5, 1, 0, 3, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&dest_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);

    stream
}

fn parse_config(json: String) -> Arc<blackwire_config::schema::Config> {
    Arc::new(serde_json::from_str(&json).expect("config parse failed"))
}

struct TestCertificates(PathBuf);

impl TestCertificates {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("blackwire-vision-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).expect("create certificate directory");
        let directory = Self(path);
        let (cert, key) = blackwire_transport::dev_self_signed().expect("self-signed certificate");
        std::fs::write(directory.0.join("cert.pem"), cert).expect("write certificate");
        std::fs::write(directory.0.join("key.pem"), key).expect("write private key");
        directory
    }
}

impl Drop for TestCertificates {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn server_config_with_vision(
    vless_port: u16,
    vision_json: &str,
    certs: &TestCertificates,
) -> Arc<blackwire_config::schema::Config> {
    let cert_path = serde_json::to_string(&certs.0.join("cert.pem")).unwrap();
    let key_path = serde_json::to_string(&certs.0.join("key.pem")).unwrap();
    parse_config(format!(
        r#"{{
            "log": {{ "level": "info", "json": false }},
            {vision_json}
            "inbounds": [{{
                "tag": "vless-vision-in",
                "protocol": "vless",
                "listen": "127.0.0.1",
                "port": {vless_port},
                "settings": {{
                    "clients": [{{ "id": "{TEST_UUID}", "email": "vmess-grpc@example.test", "flow": "{VISION_FLOW}" }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {{ "certificateFile": {cert_path}, "keyFile": {key_path} }}
                }}
            }}],
            "outbounds": [{{ "tag": "freedom", "protocol": "freedom" }}],
            "routing": {{ "rules": [{{ "outboundTag": "freedom" }}] }}
        }}"#
    ))
}

fn client_config(socks_port: u16, vless_port: u16) -> Arc<blackwire_config::schema::Config> {
    parse_config(format!(
        r#"{{
            "log": {{ "level": "info", "json": false }},
            "inbounds": [{{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": {socks_port}
            }}],
            "outbounds": [{{
                "tag": "vless-vision-out",
                "protocol": "vless",
                "settings": {{
                    "address": "127.0.0.1",
                    "port": {vless_port},
                    "users": [{{ "id": "{TEST_UUID}", "flow": "{VISION_FLOW}" }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {{ "serverName": "localhost", "allowInsecure": true }}
                }}
            }}],
            "routing": {{ "rules": [{{ "outboundTag": "vless-vision-out" }}] }}
        }}"#
    ))
}

#[tokio::test]
async fn vless_vision_tls_echo() {
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();

    let (echo_port, echo_task) = spawn_echo_server().await;
    let vless_port = unused_local_port();
    let socks_port = unused_local_port();

    let certs = TestCertificates::new();
    let _server =
        blackwire_core::Instance::from_config(server_config_with_vision(vless_port, "", &certs))
            .await
            .expect("server start failed");
    let _client = blackwire_core::Instance::from_config(client_config(socks_port, vless_port))
        .await
        .expect("client start failed");

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let mut stream = socks5_connect(socks_port, "127.0.0.1", echo_port).await;
    let payload = b"HELLO PHASE5 VLESS VISION";
    stream.write_all(payload).await.unwrap();

    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    echo_task.abort();
}

#[tokio::test]
async fn vless_vision_direct_copy_disabled_still_relays() {
    let _ = tracing_subscriber::fmt().with_env_filter("warn").try_init();

    let (echo_port, echo_task) = spawn_echo_server().await;
    let vless_port = unused_local_port();
    let socks_port = unused_local_port();

    let vision = r#""vision": { "directCopy": "disabled", "maxPacketsToFilter": 4, "allowSpliceAfterDirect": false },"#;
    let certs = TestCertificates::new();
    let _server = blackwire_core::Instance::from_config(server_config_with_vision(
        vless_port, vision, &certs,
    ))
    .await
    .expect("server start failed");
    let _client = blackwire_core::Instance::from_config(client_config(socks_port, vless_port))
        .await
        .expect("client start failed");

    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    let mut stream = socks5_connect(socks_port, "127.0.0.1", echo_port).await;
    let payload = b"VISION DIRECT COPY DISABLED";
    stream.write_all(payload).await.unwrap();

    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    echo_task.abort();
}
