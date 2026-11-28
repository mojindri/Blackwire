//! Verified standard TLS using the configured built-in fingerprint and BoringSSL.
use blackwire_common::{BoxedStream, ProxyError};
use blackwire_tls::{FingerprintProfile, GreasePolicy};
use boring2::ssl::{
    CertCompressionAlgorithm, ExtensionType, SslConnector, SslMethod, SslSignatureAlgorithm,
    SslVerifyMode, SslVersion,
};
use std::sync::{Arc, OnceLock};

pub(crate) struct BrowserTlsClient {
    connector: Arc<SslConnector>,
}
fn error(error: impl std::fmt::Display) -> ProxyError {
    ProxyError::Tls(format!("browser TLS: {error}"))
}
fn cipher_name(id: u16) -> Result<&'static str, ProxyError> {
    Ok(match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xc013 => "ECDHE-RSA-AES128-SHA",
        0xc014 => "ECDHE-RSA-AES256-SHA",
        0x009c => "AES128-GCM-SHA256",
        0x009d => "AES256-GCM-SHA384",
        0x002f => "AES128-SHA",
        0x0035 => "AES256-SHA",
        _ => return Err(error(format!("unsupported profile cipher {id:#06x}"))),
    })
}
fn group_name(id: u16) -> Result<&'static str, ProxyError> {
    match id {
        29 => Ok("X25519"),
        23 => Ok("P-256"),
        24 => Ok("P-384"),
        _ => Err(error(format!("unsupported profile group {id}"))),
    }
}
impl BrowserTlsClient {
    pub(crate) fn new(
        profile: FingerprintProfile,
        alpn: &[&str],
        skip_verify: bool,
    ) -> Result<Self, ProxyError> {
        type Cache = dashmap::DashMap<(String, Vec<String>, bool), Arc<SslConnector>>;
        static CACHE: OnceLock<Cache> = OnceLock::new();
        let cache = CACHE.get_or_init(dashmap::DashMap::new);
        let key = (
            serde_json::to_string(&profile).map_err(error)?,
            alpn.iter().map(|value| value.to_string()).collect(),
            skip_verify,
        );
        if let Some(connector) = cache.get(&key) {
            return Ok(Self {
                connector: connector.clone(),
            });
        }
        let roots = if skip_verify {
            Vec::new()
        } else {
            rustls_native_certs::load_native_certs().certs
        };
        let client = Self::build(profile, alpn, skip_verify, &roots)?;
        cache.insert(key, client.connector.clone());
        Ok(client)
    }
    fn build(
        profile: FingerprintProfile,
        alpn: &[&str],
        skip_verify: bool,
        roots: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Result<Self, ProxyError> {
        let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(error)?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(error)?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(error)?;
        builder.set_grease_enabled(profile.grease_policy == GreasePolicy::Chrome);
        builder.set_permute_extensions(false);
        let extensions: Vec<_> = profile
            .extensions
            .iter()
            .map(|id| {
                if !matches!(
                    id,
                    0 | 23 | 65281 | 10 | 11 | 35 | 16 | 5 | 13 | 18 | 51 | 45 | 43 | 27 | 21
                ) {
                    return Err(error(format!("unsupported profile extension {id}")));
                }
                Ok(ExtensionType::from(*id))
            })
            .collect::<Result<_, _>>()?;
        builder
            .set_extension_permutation(&extensions)
            .map_err(error)?;
        let ciphers = profile
            .cipher_suites
            .iter()
            .copied()
            .map(cipher_name)
            .collect::<Result<Vec<_>, _>>()?
            .join(":");
        builder.set_cipher_list(&ciphers).map_err(error)?;
        let groups = profile
            .supported_groups
            .iter()
            .copied()
            .map(group_name)
            .collect::<Result<Vec<_>, _>>()?
            .join(":");
        builder.set_curves_list(&groups).map_err(error)?;
        builder
            .set_verify_algorithm_prefs(
                &profile
                    .signature_algorithms
                    .iter()
                    .copied()
                    .map(SslSignatureAlgorithm::from)
                    .collect::<Vec<_>>(),
            )
            .map_err(error)?;
        if profile.extensions.contains(&5) {
            builder.enable_ocsp_stapling();
        }
        if profile.extensions.contains(&18) {
            builder.enable_signed_cert_timestamps();
        }
        if profile.extensions.contains(&27) {
            builder
                .add_cert_compression_alg(CertCompressionAlgorithm::Brotli)
                .map_err(error)?;
        }
        let alpn: Vec<_> = if alpn.is_empty() {
            profile.alpn.iter().map(String::as_str).collect()
        } else {
            alpn.to_vec()
        };
        let mut wire = Vec::new();
        for protocol in alpn {
            if protocol.is_empty() || protocol.len() > 255 {
                return Err(error("ALPN length must be 1..255"));
            }
            wire.push(protocol.len() as u8);
            wire.extend_from_slice(protocol.as_bytes());
        }
        builder.set_alpn_protos(&wire).map_err(error)?;
        if skip_verify {
            builder.set_verify(SslVerifyMode::NONE);
        } else {
            builder.set_verify(SslVerifyMode::PEER);
            for cert in roots {
                let cert = boring2::x509::X509::from_der(cert.as_ref()).map_err(error)?;
                builder.cert_store_mut().add_cert(cert).map_err(error)?;
            }
        }
        Ok(Self {
            connector: Arc::new(builder.build()),
        })
    }
    pub(crate) async fn connect(
        &self,
        stream: BoxedStream,
        name: &str,
    ) -> Result<BoxedStream, ProxyError> {
        let config = self.connector.configure().map_err(error)?;
        // ConnectConfiguration retains BoringSSL's hostname verification and SNI.
        let stream = tokio_boring2::connect(config, name, stream)
            .await
            .map_err(error)?;
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
#[path = "browser_tls_tests.rs"]
mod tests;
