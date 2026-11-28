use super::*;
use blackwire_common::PrependedStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
fn u16_at(bytes: &[u8], pos: &mut usize) -> u16 {
    let value = u16::from_be_bytes(bytes[*pos..*pos + 2].try_into().unwrap());
    *pos += 2;
    value
}
fn captured_profile(record: &[u8]) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    let mut pos = 5 + 4 + 2 + 32;
    pos += 1 + usize::from(record[pos]);
    let suites_len = usize::from(u16_at(record, &mut pos));
    let cipher_end = pos + suites_len;
    let mut suites = Vec::new();
    while pos < cipher_end {
        let id = u16_at(record, &mut pos);
        if !blackwire_tls::is_grease_u16(id) {
            suites.push(id);
        }
    }
    pos += 1 + usize::from(record[pos]);
    let extension_len = usize::from(u16_at(record, &mut pos));
    let end = pos + extension_len;
    let mut extensions = Vec::new();
    let mut groups = Vec::new();
    while pos < end {
        let kind = u16_at(record, &mut pos);
        let len = usize::from(u16_at(record, &mut pos));
        if !blackwire_tls::is_grease_u16(kind) {
            extensions.push(kind);
        }
        if kind == 10 {
            let mut group_pos = pos + 2;
            while group_pos < pos + len {
                let id = u16_at(record, &mut group_pos);
                if !blackwire_tls::is_grease_u16(id) {
                    groups.push(id);
                }
            }
        }
        pos += len;
    }
    (suites, extensions, groups)
}
fn extension(record: &[u8], wanted: u16) -> Vec<u8> {
    let mut pos = 5 + 4 + 2 + 32;
    pos += 1 + usize::from(record[pos]);
    let suites = usize::from(u16_at(record, &mut pos));
    pos += suites;
    pos += 1 + usize::from(record[pos]);
    let total = usize::from(u16_at(record, &mut pos));
    let end = pos + total;
    while pos < end {
        let kind = u16_at(record, &mut pos);
        let length = usize::from(u16_at(record, &mut pos));
        if kind == wanted {
            return record[pos..pos + length].to_vec();
        }
        pos += length;
    }
    Vec::new()
}
#[tokio::test]
async fn captured_browser_profile_and_verified_echo_interoperate_with_rustls() {
    crate::quic::ensure_crypto_provider();
    let (cert, key) = crate::quic::dev_self_signed().unwrap();
    let certificate = crate::pem::parse_certs(&cert).unwrap().remove(0);
    for (name, tls12) in [
        ("chrome", false),
        ("chrome-131", false),
        ("chrome", true),
        ("chrome-131", true),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = if tls12 {
            let mut config =
                rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                    .with_no_client_auth()
                    .with_single_cert(
                        crate::pem::parse_certs(&cert).unwrap(),
                        crate::pem::parse_private_key(&key).unwrap(),
                    )
                    .unwrap();
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
        } else {
            crate::tls::build_tls_acceptor(&cert, &key, &["h2", "http/1.1"]).unwrap()
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            tcp.read_exact(&mut header).await.unwrap();
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = header.to_vec();
            record.resize(5 + length, 0);
            tcp.read_exact(&mut record[5..]).await.unwrap();
            tx.send(record.clone()).unwrap();
            let input: BoxedStream =
                Box::new(PrependedStream::new(Box::new(tcp) as BoxedStream, record));
            let mut tls = crate::tls::tls_accept_with_acceptor(input, acceptor)
                .await
                .unwrap();
            let mut data = [0; 4];
            tls.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            tls.write_all(b"pong").await.unwrap();
        });
        let profile = FingerprintProfile::named(name).unwrap();
        let client = BrowserTlsClient::build(
            profile.clone(),
            &[],
            false,
            std::slice::from_ref(&certificate),
        )
        .unwrap();
        let tcp = blackwire_common::tcp_connect(addr).await.unwrap();
        let mut tls = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.connect(Box::new(tcp), "localhost"),
        )
        .await
        .unwrap()
        .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let mut data = [0; 4];
        tls.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"pong");
        let record = rx.await.unwrap();
        let (suites, extensions, groups) = captured_profile(&record);
        assert_eq!(suites, profile.cipher_suites);
        assert_eq!(groups, profile.supported_groups);
        assert_eq!(extensions, profile.extensions);
        let signature_bytes = extension(&record, 13);
        let signatures: Vec<_> = signature_bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|bytes| u16::from_be_bytes(*bytes))
            .collect();
        assert_eq!(signatures, profile.signature_algorithms);
        let alpn_bytes = extension(&record, 16);
        let mut protocols = Vec::new();
        let mut pos = 2;
        while pos < alpn_bytes.len() {
            let length = usize::from(alpn_bytes[pos]);
            pos += 1;
            protocols.push(String::from_utf8(alpn_bytes[pos..pos + length].to_vec()).unwrap());
            pos += length;
        }
        assert_eq!(protocols, profile.alpn);
        assert_eq!(extension(&record, 27), vec![2, 0, 2]);

        if let Some(directory) = std::env::var_os("BLACKWIRE_TLS_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            let capture = serde_json::json!({"profile":name,"backend":"boring2-4.15.15","cipher_suites":suites,"extension_order":extensions,"supported_groups":groups,"signature_algorithms":signatures,"alpn":protocols,"client_hello_hex":hex::encode(&record),"trusted_handshake":true,"server_tls12_only":tls12});
            std::fs::write(
                directory.join(format!(
                    "{name}-{}.json",
                    if tls12 { "tls12" } else { "tls13" }
                )),
                serde_json::to_vec_pretty(&capture).unwrap(),
            )
            .unwrap();
        }
        peer.await.unwrap();
    }
}
#[tokio::test]
async fn browser_tls_rejects_untrusted_certificates_and_wrong_hostnames() {
    crate::quic::ensure_crypto_provider();
    let (cert, key) = crate::quic::dev_self_signed().unwrap();
    let certificate = crate::pem::parse_certs(&cert).unwrap().remove(0);
    for trusted in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = crate::tls::build_tls_acceptor(&cert, &key, &[]).unwrap();
        let peer = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = crate::tls::tls_accept_with_acceptor(Box::new(tcp), acceptor).await;
        });
        let roots = if trusted {
            vec![certificate.clone()]
        } else {
            vec![]
        };
        let client =
            BrowserTlsClient::build(FingerprintProfile::chrome_131(), &[], false, &roots).unwrap();
        let tcp = blackwire_common::tcp_connect(addr).await.unwrap();
        let result = client
            .connect(
                Box::new(tcp),
                if trusted {
                    "wrong.invalid"
                } else {
                    "localhost"
                },
            )
            .await;
        assert!(matches!(result, Err(ProxyError::Tls(_))));
        peer.await.unwrap();
    }
}
