//! Protocol-independent security handshakes over an already-connected stream.
//!
//! Each implementation is configured for one endpoint role. Socket dialing,
//! transport framing, proxy headers, routing, and outer handshake deadlines
//! remain with their callers. Returned streams retain their concrete wrappers
//! so relay capability detection and Vision lowering continue to work.

use std::sync::Arc;

use async_trait::async_trait;
use blackwire_common::{BoxedStream, DirectCopyStream, ProxyError};

/// Apply one configured client or server security handshake.
/// Role-specific types avoid accepting unsupported client/server combinations.
#[async_trait]
pub trait SecurityLayer: Send + Sync {
    /// Negotiate security over the supplied byte stream.
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError>;
}

/// Preserve the exact input stream and all of its relay capabilities.
pub struct NoSecurity;

#[async_trait]
impl SecurityLayer for NoSecurity {
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        Ok(stream)
    }
}

/// TLS client with a shared configuration (including the resumption cache).
pub struct TlsClientSecurity {
    server_name: String,
    backend: TlsClientBackend,
}
enum TlsClientBackend {
    Native(Arc<rustls::ClientConfig>),
    #[cfg(feature = "browser-tls")]
    Browser(crate::browser_tls::BrowserTlsClient),
}

impl TlsClientSecurity {
    /// Create a TLS client wrapper from a server name and rustls configuration.
    pub fn new(server_name: impl Into<String>, config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            server_name: server_name.into(),
            backend: TlsClientBackend::Native(config),
        }
    }
    /// Create a TLS client wrapper with the selected fingerprint and ALPN protocols.
    pub fn with_fingerprint(
        server_name: impl Into<String>,
        alpn: &[&str],
        skip_verify: bool,
        fingerprint: Option<&str>,
    ) -> Result<Self, ProxyError> {
        validate_tls_fingerprint(fingerprint)?;
        let Some(fingerprint) = fingerprint.filter(|name| *name != "native") else {
            return Ok(Self::new(
                server_name,
                crate::tls::cached_client_config(alpn, skip_verify)?,
            ));
        };
        #[cfg(feature = "browser-tls")]
        {
            let profile = blackwire_tls::FingerprintProfile::named(fingerprint)
                .map_err(|error| ProxyError::Tls(error.to_string()))?;
            Ok(Self {
                server_name: server_name.into(),
                backend: TlsClientBackend::Browser(crate::browser_tls::BrowserTlsClient::new(
                    profile,
                    alpn,
                    skip_verify,
                )?),
            })
        }
        #[cfg(not(feature = "browser-tls"))]
        {
            let _ = fingerprint;
            unreachable!("feature validation rejects browser profiles")
        }
    }
}

/// Reject fingerprints unavailable in the current build.
pub fn validate_tls_fingerprint(fingerprint: Option<&str>) -> Result<(), ProxyError> {
    if let Some(name) = fingerprint.filter(|name| *name != "native") {
        blackwire_tls::FingerprintProfile::named(name)
            .map_err(|error| ProxyError::Tls(error.to_string()))?;
        if !cfg!(feature = "browser-tls") {
            return Err(ProxyError::Tls(
                "browser fingerprint requires the browser-tls build feature".into(),
            ));
        }
    }
    Ok(())
}

#[async_trait]
impl SecurityLayer for TlsClientSecurity {
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        match &self.backend {
            TlsClientBackend::Native(config) => {
                crate::tls::tls_connect_with_config(stream, &self.server_name, Arc::clone(config))
                    .await
            }
            #[cfg(feature = "browser-tls")]
            TlsClientBackend::Browser(client) => client.connect(stream, &self.server_name).await,
        }
    }
}

/// TLS server preserving its shared acceptor and optional kTLS upgrade.
pub struct TlsServerSecurity {
    acceptor: Arc<tokio_rustls::TlsAcceptor>,
}

impl TlsServerSecurity {
    /// Create a TLS server wrapper from a shared TLS acceptor.
    pub fn new(acceptor: Arc<tokio_rustls::TlsAcceptor>) -> Self {
        Self { acceptor }
    }
}

#[async_trait]
impl SecurityLayer for TlsServerSecurity {
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        crate::tls::tls_accept_with_acceptor(stream, Arc::clone(&self.acceptor)).await
    }
}

/// ShadowTLS v3 client. Secrets are private and intentionally not Debug-formatted.
pub struct ShadowTlsClientSecurity {
    password: Vec<u8>,
    dest: String,
    profile: blackwire_tls::FingerprintProfile,
}

impl ShadowTlsClientSecurity {
    /// Create a ShadowTLS client wrapper with its password and handshake destination.
    pub fn new(password: impl Into<Vec<u8>>, dest: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            dest: dest.into(),
            profile: blackwire_tls::FingerprintProfile::chrome_131(),
        }
    }

    /// Use the supplied fingerprint for the security handshake.
    pub fn with_profile(mut self, profile: blackwire_tls::FingerprintProfile) -> Self {
        self.profile = profile;
        self
    }
}

#[async_trait]
impl SecurityLayer for ShadowTlsClientSecurity {
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        crate::shadowtls::client::shadowtls_v3_connect_with_profile(
            stream,
            &self.password,
            &self.dest,
            &self.profile,
        )
        .await
    }
}

/// ShadowTLS v3 server retaining its authenticated backend-relay behavior.
pub struct ShadowTlsServerSecurity {
    password: Vec<u8>,
    backend: String,
}

impl ShadowTlsServerSecurity {
    /// Create a ShadowTLS server wrapper with its password and handshake backend.
    pub fn new(password: impl Into<Vec<u8>>, backend: impl Into<String>) -> Self {
        Self {
            password: password.into(),
            backend: backend.into(),
        }
    }
}

#[async_trait]
impl SecurityLayer for ShadowTlsServerSecurity {
    async fn handshake(&self, stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        crate::shadowtls::shadowtls_accept(stream, &self.password, &self.backend).await
    }
}

/// Per-connection REALITY server TLS stage after successful authentication.
/// Keeping authentication separate preserves cover fallback and scoped deadlines.
pub struct RealityTlsServerSecurity {
    auth_key: [u8; 32],
    cover_sni: String,
    cover_profile: Option<crate::reality::tls13::CoverHandshakeProfile>,
}

impl RealityTlsServerSecurity {
    /// Consume the authenticated result, returning its stream and configured TLS stage.
    pub fn from_accepted(
        accepted: crate::reality::RealityAccepted,
        cover_sni: impl Into<String>,
    ) -> (Self, BoxedStream) {
        (
            Self {
                auth_key: accepted.auth_key,
                cover_sni: cover_sni.into(),
                cover_profile: accepted.cover_profile,
            },
            accepted.stream,
        )
    }
}

#[async_trait]
impl SecurityLayer for RealityTlsServerSecurity {
    async fn handshake(&self, mut stream: BoxedStream) -> Result<BoxedStream, ProxyError> {
        let keys = crate::reality::complete_tls13_server_handshake(
            &mut stream,
            &self.auth_key,
            &self.cover_sni,
            self.cover_profile.as_ref(),
        )
        .await?;
        Ok(Box::new(DirectCopyStream::new(
            crate::reality::Tls13Stream::new_server(stream, keys),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn standard_tls_profile_selection_rejects_unknown_and_missing_backend() {
        assert!(validate_tls_fingerprint(None).is_ok());
        assert!(validate_tls_fingerprint(Some("native")).is_ok());
        assert!(validate_tls_fingerprint(Some("unknown-profile")).is_err());
        assert_eq!(
            validate_tls_fingerprint(Some("chrome-131")).is_ok(),
            cfg!(feature = "browser-tls")
        );
    }

    #[tokio::test]
    async fn no_security_preserves_stream_type_and_buffered_prefix() {
        let (inner, mut peer) = tokio::io::duplex(64);
        let stream: BoxedStream = Box::new(blackwire_common::PrependedStream::new(
            Box::new(inner) as BoxedStream,
            b"prefix".to_vec(),
        ));
        let layer: &dyn SecurityLayer = &NoSecurity;
        let mut stream = layer.handshake(stream).await.unwrap();
        assert!(stream
            .as_ref()
            .as_any()
            .is::<blackwire_common::PrependedStream<BoxedStream>>());
        peer.write_all(b"bytes").await.unwrap();
        let mut received = [0; 11];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"prefixbytes");
        stream.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    fn trusted_client_config(cert: &str) -> Arc<rustls::ClientConfig> {
        crate::quic::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        for cert in crate::pem::parse_certs(cert).unwrap() {
            roots.add(cert).unwrap();
        }
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }

    #[tokio::test]
    async fn tls_layers_verify_certificate_negotiate_alpn_and_relay() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (cert, key) = crate::quic::dev_self_signed().unwrap();
            let acceptor = crate::tls::build_tls_acceptor(&cert, &key, &["h2"]).unwrap();
            let server = TlsServerSecurity::new(acceptor);
            let client = TlsClientSecurity::new("localhost", trusted_client_config(&cert));
            // No TCP assumption: security consumes arbitrary established streams.
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                let mut stream = server.handshake(Box::new(server_io)).await.unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                stream.write_all(b"pong").await.unwrap();
                stream.flush().await.unwrap();
            });
            let layer: &dyn SecurityLayer = &client;
            let mut stream = layer.handshake(Box::new(client_io)).await.unwrap();
            let tls = stream
                .as_ref()
                .as_any()
                .downcast_ref::<tokio_rustls::client::TlsStream<BoxedStream>>()
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut response = [0; 4];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            server_task.await.unwrap();
        })
        .await
        .expect("TLS security roundtrip should complete");
    }

    #[tokio::test]
    async fn tls_layer_rejects_untrusted_certificate() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (cert, key) = crate::quic::dev_self_signed().unwrap();
            let (other_cert, _) = crate::quic::dev_self_signed().unwrap();
            let server = TlsServerSecurity::new(
                crate::tls::build_tls_acceptor(&cert, &key, &["h2"]).unwrap(),
            );
            let client = TlsClientSecurity::new("localhost", trusted_client_config(&other_cert));
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let server_task =
                tokio::spawn(async move { server.handshake(Box::new(server_io)).await });
            let result = client.handshake(Box::new(client_io)).await;
            assert!(matches!(result, Err(ProxyError::Tls(_))));
            assert!(server_task.await.unwrap().is_err());
        })
        .await
        .expect("TLS rejection should complete");
    }
}
