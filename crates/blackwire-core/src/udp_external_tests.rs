//! Opt-in stock-peer tests. All listeners, certificates and UDP payloads are local.
use crate::Instance;
use base64::Engine as _;
use blackwire_app::Context;
use blackwire_common::Address;
use bytes::Bytes;
use serde_json::{json, Value};
use sha2::Digest;
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
const ID: &str = "11111111-1111-1111-1111-111111111111";
const PASSWORD: &str = "local-external-udp-test";
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let dir = Self(
            std::env::temp_dir().join(format!("blackwire-external-udp-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir(&dir.0).unwrap();
        dir
    }
    fn certificates(&self) -> (PathBuf, PathBuf) {
        let (cert, key) = blackwire_transport::dev_self_signed().unwrap();
        let c = self.0.join("cert.pem");
        let k = self.0.join("key.pem");
        std::fs::write(&c, cert).unwrap();
        std::fs::write(&k, key).unwrap();
        (c, k)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        if std::env::var_os("BLACKWIRE_KEEP_EXTERNAL").is_some() {
            eprintln!("external files: {}", self.0.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
struct Peer {
    child: Child,
    directory: Directory,
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let log = std::fs::read_to_string(self.directory.0.join("stderr.log")).unwrap_or_default();
        if !log.is_empty() {
            eprintln!("peer stderr: {log}");
        }
    }
}
impl Peer {
    async fn start(binary: &std::ffi::OsStr, config: Value, xray: bool, port: u16) -> Self {
        let directory = Directory::new();
        let path = directory.0.join("config.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let log = std::fs::File::create(directory.0.join("stderr.log")).unwrap();
        let child = Command::new(binary)
            .args(if xray {
                ["run", "-config"]
            } else {
                ["run", "-c"]
            })
            .arg(&path)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(log)
            .spawn()
            .unwrap();
        let mut peer = Self { child, directory };
        timeout(Duration::from_secs(3), async {
            loop {
                assert!(
                    peer.child.try_wait().unwrap().is_none(),
                    "external peer exited: {}",
                    std::fs::read_to_string(peer.directory.0.join("stderr.log")).unwrap()
                );
                match std::net::TcpListener::bind(("127.0.0.1", port)) {
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => break,
                    Ok(probe) => drop(probe),
                    Err(e) => panic!("bind probe: {e}"),
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        peer
    }
}
fn port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn upstream() -> (std::net::SocketAddr, tokio::sync::mpsc::Receiver<()>, Task) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let task = Task(tokio::spawn(async move {
        let mut buffer = [0; 8192];
        let (n, first) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], b"one");
        tx.send(()).await.unwrap();
        let (n, second) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], vec![2; 4096]);
        assert_eq!(first, second, "persistent source must be preserved");
        tx.send(()).await.unwrap();
        for data in [vec![3; 4096], b"extra".to_vec(), b"last".to_vec()] {
            socket.send_to(&data, first).await.unwrap();
        }
    }));
    (address, rx, task)
}
async fn socks(port: u16) -> (TcpStream, UdpSocket, std::net::SocketAddr) {
    let mut control = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut auth = [0; 2];
    control.read_exact(&mut auth).await.unwrap();
    assert_eq!(auth, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut header = [0; 4];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..3], &[5, 0, 0]);
    let address = match header[3] {
        1 => {
            let mut ip = [0; 4];
            control.read_exact(&mut ip).await.unwrap();
            let port = control.read_u16().await.unwrap();
            std::net::SocketAddr::new(std::net::Ipv4Addr::from(ip).into(), port)
        }
        4 => {
            let mut ip = [0; 16];
            control.read_exact(&mut ip).await.unwrap();
            let port = control.read_u16().await.unwrap();
            std::net::SocketAddr::new(std::net::Ipv6Addr::from(ip).into(), port)
        }
        _ => panic!("unexpected SOCKS address"),
    };
    let address = if address.ip().is_unspecified() {
        std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), address.port())
    } else {
        address
    };
    let udp = UdpSocket::bind(if address.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    })
    .await
    .unwrap();
    (control, udp, address)
}
async fn exercise_socks(port: u16) {
    let (upstream, mut seen, _task) = upstream().await;
    let (_control, udp, relay) = socks(port).await;
    for payload in [b"one".to_vec(), vec![2; 4096]] {
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&upstream.port().to_be_bytes());
        packet.extend_from_slice(&payload);
        udp.send_to(&packet, relay).await.unwrap();
        seen.recv().await.unwrap();
    }
    let mut buffer = [0; 16384];
    let mut expected = vec![vec![3; 4096], b"extra".to_vec(), b"last".to_vec()];
    while !expected.is_empty() {
        let (n, _) = udp.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..3], &[0, 0, 0]);
        let offset = match buffer[3] {
            1 => 10,
            4 => 22,
            3 => 7 + usize::from(buffer[4]),
            _ => panic!("invalid SOCKS UDP address"),
        };
        let index = expected
            .iter()
            .position(|packet| packet.as_slice() == &buffer[offset..n])
            .expect("unexpected or duplicate UDP response");
        expected.remove(index);
    }
}
#[tokio::test]
#[ignore = "requires BLACKWIRE_XRAY pointing to a stock Xray executable"]
async fn stock_xray_vless_udp_in_both_directions_plain_tls_and_vision() {
    let binary = std::env::var_os("BLACKWIRE_XRAY").expect("set BLACKWIRE_XRAY");
    for mode in ["plain", "tls", "vision"] {
        for reverse in [false, true] {
            timeout(Duration::from_secs(12),async {
                let dir=Directory::new();let(cert,key)=dir.certificates();let proxy_port=port();let socks_port=port();let tls=mode!="plain"; eprintln!("case: Xray {mode} reverse={reverse}");let flow=if mode=="vision"{"xtls-rprx-vision"}else{""};
                let mut blackwire_stream=json!({"network":"tcp","security":if tls{"tls"}else{"none"},"tlsSettings":{"serverName":"localhost","allowInsecure":true,"certificateFile":cert,"keyFile":key}});
                if cfg!(feature="browser-tls") && tls && !reverse {
                    blackwire_stream["tlsSettings"]["fingerprint"]=json!("chrome-131");
                }
                let der = base64::engine::general_purpose::STANDARD.decode(std::fs::read_to_string(&cert).unwrap().lines().filter(|line| !line.starts_with('-')).collect::<String>()).unwrap();
                let pin = hex::encode(sha2::Sha256::digest(&der));
                let xray_stream=if tls {json!({"network":"tcp","security":"tls","tlsSettings":if reverse {json!({"serverName":"localhost","pinnedPeerCertSha256":pin})}else{json!({"certificates":[{"certificateFile":cert,"keyFile":key}]})}})}else{json!({"network":"tcp","security":"none"})};
                if reverse {
                    let config=json!({"inbounds":[{"tag":"native","protocol":"vless","listen":"127.0.0.1","port":proxy_port,"settings":{"clients":[{"id":ID,"flow":flow}]},"streamSettings":blackwire_stream}],"outbounds":[{"tag":"direct","protocol":"freedom"}]});
                    let _instance=Instance::from_config(Arc::new(serde_json::from_value(config).unwrap())).await.unwrap();
                    let _peer=Peer::start(&binary,json!({"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":socks_port,"protocol":"socks","settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":proxy_port,"users":[{"id":ID,"encryption":"none","flow":flow}]}]},"streamSettings":xray_stream}]}),true,socks_port).await;
                    exercise_socks(socks_port).await;
                } else {
                    let(address,mut seen,_task)=upstream().await;
                    let _peer=Peer::start(&binary,json!({"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":proxy_port,"protocol":"vless","settings":{"clients":[{"id":ID,"flow":flow}],"decryption":"none"},"streamSettings":xray_stream}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":address.port().to_string()}]}}]}),true,proxy_port).await;
                    let config=json!({"inbounds":[],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":proxy_port,"users":[{"id":ID,"flow":flow}]},"streamSettings":blackwire_stream}]});
                    let instance=Instance::from_config(Arc::new(serde_json::from_value(config).unwrap())).await.unwrap();
                    let target=Address::from(address);let route=instance.dispatcher().prepare_udp_route(Context::default(),target).await.unwrap().unwrap();let session=route.open_session().await.unwrap().unwrap();
                    for payload in [Bytes::from_static(b"one"),Bytes::from(vec![2;4096])] {eprintln!("send {} bytes",payload.len());session.send(payload).await.unwrap();seen.recv().await.unwrap();eprintln!("upstream observed request");}
                    for expected in [vec![3;4096],b"extra".to_vec(),b"last".to_vec()] {assert_eq!(session.recv().await.unwrap().data.as_ref(),expected);}
                }
            }).await.unwrap_or_else(|_|panic!("Xray UDP mode={mode} reverse={reverse} timed out"));
        }
    }
}
#[tokio::test]
#[ignore = "requires BLACKWIRE_SING_BOX pointing to a stock sing-box executable"]
async fn stock_sing_box_tuic_and_hysteria2_outbounds_to_native_inbounds() {
    let binary = std::env::var_os("BLACKWIRE_SING_BOX").expect("set BLACKWIRE_SING_BOX");
    for protocol in ["tuic", "hysteria2"] {
        timeout(Duration::from_secs(12),async {
            let dir=Directory::new();let(cert,key)=dir.certificates();let proxy_port=port();let socks_port=port();
            let settings=if protocol=="tuic"{json!({"users":[{"uuid":ID,"password":PASSWORD,"email":"external-test"}],"network":"udp"})}else{json!({"auth":PASSWORD})};
            let config=json!({"inbounds":[{"tag":"native","protocol":protocol,"listen":"127.0.0.1","port":proxy_port,"settings":settings,"streamSettings":{"network":"quic","security":"tls","tlsSettings":{"certificateFile":cert,"keyFile":key}}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]});
            let _instance=Instance::from_config(Arc::new(serde_json::from_value(config).unwrap())).await.unwrap();
            let mut outbound=json!({"type":protocol,"server":"127.0.0.1","server_port":proxy_port,"password":PASSWORD,"tls":{"enabled":true,"server_name":"localhost","insecure":true,"alpn":["h3"]}});
            if protocol=="tuic" {outbound["uuid"]=json!(ID);outbound["congestion_control"]=json!("cubic");outbound["udp_relay_mode"]=json!("native");}
            let _peer=Peer::start(&binary,json!({"log":{"level":"error"},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":socks_port}],"outbounds":[outbound]}),false,socks_port).await;
            exercise_socks(socks_port).await;
        }).await.unwrap_or_else(|_|panic!("reverse {protocol} UDP timed out"));
    }
}
