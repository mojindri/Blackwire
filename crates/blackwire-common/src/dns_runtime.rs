//! Hickory runtime adapter using Blackwire's shared socket protection.

use std::{future::Future, io, net::SocketAddr, pin::Pin, time::Duration};

use crate::{Dialer, ProxyError, SocketConfig};
use hickory_resolver::net::runtime::{RuntimeProvider, TokioRuntimeProvider};

/// Timers and background tasks remain owned by Hickory's Tokio runtime.
#[derive(Clone, Default)]
pub struct ProtectedDnsRuntime {
    inner: TokioRuntimeProvider,
    routing_mark: Option<u32>,
}
impl ProtectedDnsRuntime {
    /// Create a DNS runtime that applies the supplied routing mark to sockets.
    pub fn new(routing_mark: Option<u32>) -> Self {
        Self {
            inner: TokioRuntimeProvider::default(),
            routing_mark,
        }
    }
}

// Preserve Hickory's default TCP deadline when no explicit timeout is supplied.
const DNS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

impl RuntimeProvider for ProtectedDnsRuntime {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = <TokioRuntimeProvider as RuntimeProvider>::Timer;
    type Udp = <TokioRuntimeProvider as RuntimeProvider>::Udp;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        wait_for: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Tcp>>>> {
        let routing_mark = self.routing_mark;
        Box::pin(async move {
            let dialer = Dialer::new(SocketConfig {
                connect_timeout: wait_for.unwrap_or(DNS_CONNECT_TIMEOUT),
                routing_mark,
                ..SocketConfig::default()
            });
            let stream = match bind_addr {
                Some(local) => dialer.dial_bound(server_addr, local).await,
                None => dialer.dial(server_addr).await,
            }
            .map_err(socket_error)?;
            Ok(hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd(
                stream,
            ))
        })
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        _server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = io::Result<Self::Udp>>>> {
        let routing_mark = self.routing_mark;
        Box::pin(async move {
            // Hickory expects an unconnected socket and sends to each DNS peer.
            Dialer::new(SocketConfig {
                routing_mark,
                ..SocketConfig::default()
            })
            .bind_udp(local_addr)
            .await
            .map_err(socket_error)
        })
    }
    // No QUIC binder: the accepted upstream schemes are UDP/TCP/TLS/HTTPS.
}

fn socket_error(error: ProxyError) -> io::Error {
    match error {
        ProxyError::Io(error) => error,
        ProxyError::Timeout => io::Error::new(io::ErrorKind::TimedOut, error),
        other => io::Error::other(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_udp_sockets_preserve_local_bind_and_stay_unconnected() {
        let _guard = crate::connect::PROTECTION_TEST_LOCK.lock().await;
        let runtime = ProtectedDnsRuntime::default();
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = local.parse().unwrap();
            let peer = tokio::net::UdpSocket::bind(local).await.unwrap();
            let socket = runtime
                .bind_udp(local, peer.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(socket.local_addr().unwrap().ip(), local.ip());
            assert!(socket.peer_addr().is_err());
            socket
                .send_to(b"query", peer.local_addr().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 5];
            let (len, source) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..len], b"query");
            assert_eq!(source, socket.local_addr().unwrap());
        }
    }

    #[tokio::test]
    async fn dns_tcp_preserves_bind_policy_and_io_errors() {
        let _guard = crate::connect::PROTECTION_TEST_LOCK.lock().await;
        let runtime = ProtectedDnsRuntime::default();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = tokio::net::TcpListener::bind(local).await.unwrap();
        let remote = listener.local_addr().unwrap();
        let stream = runtime
            .connect_tcp(remote, Some(local), Some(Duration::from_secs(1)))
            .await
            .unwrap();
        let (_, source) = listener.accept().await.unwrap();
        assert_eq!(source, stream.0.local_addr().unwrap());
        assert_eq!(source.ip(), local.ip());
        assert!(stream.0.nodelay().unwrap());
        let error = runtime
            .connect_tcp(remote, Some(remote), None)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(
            socket_error(ProxyError::Timeout).kind(),
            io::ErrorKind::TimedOut
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod protection_tests {
    use super::*;
    #[tokio::test]
    async fn dns_sockets_fail_before_io_when_interface_protection_fails() {
        let _guard = crate::connect::PROTECTION_TEST_LOCK.lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::clear_outbound_interface_index();
            }
        }
        let _reset = Reset;
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        crate::set_outbound_interface_index(u32::MAX);
        let runtime = ProtectedDnsRuntime::default();
        assert!(runtime
            .bind_udp("127.0.0.1:0".parse().unwrap(), udp.local_addr().unwrap())
            .await
            .is_err());
        assert!(runtime
            .connect_tcp(tcp.local_addr().unwrap(), None, None)
            .await
            .is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), tcp.accept())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), udp.recv_from(&mut [0; 64]))
                .await
                .is_err()
        );
        // The public hostname boundary must choose the protected path as well.
        let result = crate::lookup_system_host("bootstrap-protection.invalid.", 443).await;
        assert!(matches!(
            result,
            Err(ProxyError::DnsResolutionFailed(_)) | Err(ProxyError::Timeout)
        ));
    }
}
