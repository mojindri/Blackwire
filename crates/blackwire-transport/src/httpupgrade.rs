//! HTTPUpgrade transport — Xray `transport/internet/httpupgrade`.
//!
//! After the HTTP/1.1 `101 Switching Protocols` handshake the connection is a
//! raw byte tunnel (not a WebSocket frame codec).

use blackwire_common::{tcp_connect, BoxedStream, PrependedStream, ProxyError};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};

use blackwire_config::schema::StreamSettingsConfig;

const MAX_HEADER_BYTES: usize = 8192;

/// Dial TCP, send HTTP/1.1 Upgrade request, return stream after `101 Switching Protocols`.
pub async fn dial_httpupgrade(
    server: std::net::SocketAddr,
    dest_domain: &str,
    stream_settings: &StreamSettingsConfig,
) -> Result<BoxedStream, ProxyError> {
    let (path, host) = httpupgrade_path_host(stream_settings, dest_domain);

    let mut stream = tcp_connect(server).await?;

    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // Use BufReader so we can parse the response line-by-line and capture any
    // application bytes that immediately follow the headers in the same read.
    let mut reader = BufReader::new(stream);
    let mut total = 0usize;

    let first_line = read_limited_http_line(
        &mut reader,
        &mut total,
        "HTTPUpgrade: server response headers too large",
    )
    .await?;
    if first_line.is_empty() {
        return Err(ProxyError::Protocol(
            "HTTPUpgrade: server closed before response".into(),
        ));
    }
    if !first_line.starts_with("HTTP/1.1 101") && !first_line.starts_with("HTTP/1.0 101") {
        return Err(ProxyError::Protocol(format!(
            "HTTPUpgrade expected 101, got: {}",
            first_line.trim_end()
        )));
    }

    loop {
        let line = read_limited_http_line(
            &mut reader,
            &mut total,
            "HTTPUpgrade: server response headers too large",
        )
        .await?;
        if line.is_empty() {
            return Err(ProxyError::Protocol(
                "HTTPUpgrade: server closed during headers".into(),
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }

    // Any bytes already buffered after the headers belong to the tunnel stream.
    let remainder = reader.buffer().to_vec();
    let inner = reader.into_inner();
    let stream: BoxedStream = if remainder.is_empty() {
        Box::new(inner)
    } else {
        Box::new(PrependedStream::new(Box::new(inner), remainder))
    };
    Ok(stream)
}

/// Accept an inbound HTTPUpgrade request and return the upgraded byte stream.
pub async fn accept_httpupgrade(
    stream: BoxedStream,
    expected_path: Option<&str>,
) -> Result<BoxedStream, ProxyError> {
    let mut reader = BufReader::new(stream);
    let mut total_bytes = 0usize;

    let first_line = read_limited_http_line(
        &mut reader,
        &mut total_bytes,
        "HTTPUpgrade: headers too large",
    )
    .await?;
    if first_line.is_empty() {
        return Err(ProxyError::Protocol("HTTPUpgrade: unexpected EOF".into()));
    }

    let (method, path) = parse_get_line(first_line.trim())?;
    if let Some(want) = expected_path {
        let got = path.split('?').next().unwrap_or(&path);
        let want_base = want.split('?').next().unwrap_or(want);
        if got != want_base {
            return Err(ProxyError::Protocol(format!(
                "HTTPUpgrade: path mismatch (got '{got}', want '{want_base}')"
            )));
        }
    }

    let mut has_upgrade = false;
    loop {
        let line = read_limited_http_line(
            &mut reader,
            &mut total_bytes,
            "HTTPUpgrade: headers too large",
        )
        .await?;
        if line.is_empty() {
            return Err(ProxyError::Protocol(
                "HTTPUpgrade: unexpected EOF in headers".into(),
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if line.to_ascii_lowercase().starts_with("upgrade:") {
            has_upgrade = true;
        }
    }

    if !method.eq_ignore_ascii_case("GET") {
        return Err(ProxyError::Protocol(format!(
            "HTTPUpgrade: expected GET, got '{method}'"
        )));
    }
    if !has_upgrade {
        return Err(ProxyError::Protocol(
            "HTTPUpgrade: missing Upgrade header".into(),
        ));
    }

    let remainder = reader.buffer().to_vec();
    let mut inner = reader.into_inner();
    inner
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    inner.flush().await?;

    let stream = if remainder.is_empty() {
        inner
    } else {
        Box::new(PrependedStream::new(inner, remainder)) as BoxedStream
    };

    Ok(stream)
}

async fn read_limited_http_line<R>(
    reader: &mut R,
    total_bytes: &mut usize,
    too_large_message: &'static str,
) -> Result<String, ProxyError>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();

    loop {
        let (chunk_len, found_newline) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                break;
            }

            match available.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos + 1, true),
                None => (available.len(), false),
            }
        };

        if total_bytes.saturating_add(chunk_len) > MAX_HEADER_BYTES {
            return Err(ProxyError::Protocol(too_large_message.into()));
        }

        let available = reader.fill_buf().await?;
        line.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        *total_bytes += chunk_len;

        if found_newline {
            break;
        }
    }

    String::from_utf8(line)
        .map_err(|_| ProxyError::Protocol("HTTPUpgrade: header line is not valid UTF-8".into()))
}

fn parse_get_line(line: &str) -> Result<(String, String), ProxyError> {
    let mut parts = line.splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts
        .next()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| ProxyError::Protocol("HTTPUpgrade: missing path".into()))?
        .to_string();
    let _version = parts
        .next()
        .ok_or_else(|| ProxyError::Protocol("HTTPUpgrade: missing HTTP version".into()))?;
    Ok((method, path))
}

fn httpupgrade_path_host(
    stream_settings: &StreamSettingsConfig,
    dest_domain: &str,
) -> (String, String) {
    let cfg = stream_settings
        .httpupgrade_settings
        .as_ref()
        .or(stream_settings.ws_settings.as_ref());
    let path = cfg
        .map(|c| c.path.clone())
        .unwrap_or_else(|| "/".to_string());
    let host = cfg
        .and_then(|c| {
            c.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
        })
        .or_else(|| {
            stream_settings
                .tls_settings
                .as_ref()
                .map(|t| t.server_name.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| dest_domain.to_string());
    (path, host)
}

/// Resolve the configured HTTPUpgrade path for inbound acceptance.
pub fn httpupgrade_listen_path(stream_settings: &StreamSettingsConfig) -> Option<String> {
    stream_settings
        .httpupgrade_settings
        .as_ref()
        .or(stream_settings.ws_settings.as_ref())
        .map(|c| c.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn dial_httpupgrade_preserves_buffered_tunnel_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut total = 0;
            let first = read_limited_http_line(&mut reader, &mut total, "too large")
                .await
                .unwrap();
            assert_eq!(first, "GET / HTTP/1.1\r\n");
            loop {
                let line = read_limited_http_line(&mut reader, &mut total, "too large")
                    .await
                    .unwrap();
                assert!(!line.is_empty());
                if line == "\r\n" {
                    break;
                }
            }
            reader.get_mut().write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\ntunnel"
            ).await.unwrap();
            let mut request = [0; 4];
            reader.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
        });
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            dial_httpupgrade(addr, "localhost", &StreamSettingsConfig::default()),
        )
        .await
        .expect("upgrade handshake should complete")
        .unwrap();
        let mut response = [0; 6];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut response),
        )
        .await
        .expect("buffered tunnel bytes should be delivered")
        .unwrap();
        assert_eq!(&response, b"tunnel");
        stream.write_all(b"ping").await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn limited_http_line_rejects_oversized_request_line_before_allocating_it() {
        let request = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_HEADER_BYTES));
        let mut reader = BufReader::new(request.as_bytes());
        let mut total = 0usize;

        let err = read_limited_http_line(&mut reader, &mut total, "HTTPUpgrade: headers too large")
            .await
            .expect_err("oversized request line should be rejected");

        assert!(
            matches!(err, ProxyError::Protocol(msg) if msg == "HTTPUpgrade: headers too large")
        );
        assert!(total <= MAX_HEADER_BYTES);
    }

    #[tokio::test]
    async fn accept_httpupgrade_rejects_oversized_header_line() {
        let (mut client, server) = tokio::io::duplex(MAX_HEADER_BYTES * 2);
        let header = format!(
            "GET / HTTP/1.1\r\nUpgrade: websocket\r\nX-Oversized: {}\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );

        let accept = tokio::spawn(accept_httpupgrade(Box::new(server), None));
        client.write_all(header.as_bytes()).await.unwrap();

        let result = accept.await.expect("accept task should not panic");
        let Err(err) = result else {
            panic!("oversized header line should be rejected");
        };

        assert!(
            matches!(err, ProxyError::Protocol(msg) if msg == "HTTPUpgrade: headers too large")
        );

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(response.is_empty());
    }
}
