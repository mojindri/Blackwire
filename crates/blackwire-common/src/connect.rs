//! Outbound TCP connect helpers.
//!
//! Xray-core caps the system TCP dialer at 16 seconds
//! (`transport/internet/system_dialer.go`). We apply the same limit so outbound
//! dials fail fast instead of waiting on OS defaults.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
#[cfg(target_os = "windows")]
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF},
};

use crate::{ProxyError, SocketConfig, ToEndpoints};

/// Default outbound TCP connect timeout (matches Xray `net.Dialer.Timeout`).
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(16);

#[cfg(test)]
pub(crate) static PROTECTION_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

static OUTBOUND_BYPASS_MARK: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_INTERFACE_INDEX: AtomicU32 = AtomicU32::new(0);

/// Configure the process-wide outbound routing bypass mark.
///
/// Linux TUN mode uses this value as `SO_MARK` on outbound TCP sockets before
/// `connect()`, so the SYN itself bypasses the TUN policy route. Other
/// platforms keep the value for a future protected-socket backend but do not
/// apply it yet.
pub fn set_outbound_bypass_mark(mark: u32) {
    OUTBOUND_BYPASS_MARK.store(mark, Ordering::Relaxed);
}

/// Clear the process-wide outbound routing bypass mark.
pub fn clear_outbound_bypass_mark() {
    OUTBOUND_BYPASS_MARK.store(0, Ordering::Relaxed);
}

/// Return the currently configured outbound routing bypass mark.
pub fn outbound_bypass_mark() -> Option<u32> {
    let mark = OUTBOUND_BYPASS_MARK.load(Ordering::Relaxed);
    (mark != 0).then_some(mark)
}

/// Configure a process-wide outbound interface index for protected sockets.
///
/// macOS and Windows TUN modes use this to bind Blackwire's own outbound
/// sockets to a physical interface before `connect()`, preventing those sockets
/// from being captured by full-device routes.
pub fn set_outbound_interface_index(index: u32) {
    OUTBOUND_INTERFACE_INDEX.store(index, Ordering::Relaxed);
}

/// Clear the process-wide outbound interface index.
pub fn clear_outbound_interface_index() {
    OUTBOUND_INTERFACE_INDEX.store(0, Ordering::Relaxed);
}

/// Return the currently configured outbound interface index.
pub fn outbound_interface_index() -> Option<u32> {
    let index = OUTBOUND_INTERFACE_INDEX.load(Ordering::Relaxed);
    (index != 0).then_some(index)
}

/// Resolve a platform interface name and configure it for protected outbound sockets.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn set_outbound_interface_name(name: &str) -> Result<(), ProxyError> {
    set_platform_outbound_interface_name(name)
}

/// Configure a named outbound interface on platforms that support it.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn set_outbound_interface_name(_name: &str) -> Result<(), ProxyError> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn set_platform_outbound_interface_name(name: &str) -> Result<(), ProxyError> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| ProxyError::Transport("outbound interface contains NUL byte".into()))?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if index == 0 {
        return Err(ProxyError::Io(std::io::Error::last_os_error()));
    }
    set_outbound_interface_index(index);
    Ok(())
}

#[cfg(target_os = "windows")]
fn set_platform_outbound_interface_name(name: &str) -> Result<(), ProxyError> {
    let index = windows_interface_index(name)?;
    set_outbound_interface_index(index);
    Ok(())
}

/// Apply process-wide outbound protection options to a UDP socket.
pub fn protect_udp_socket(socket: &UdpSocket) -> Result<(), ProxyError> {
    protect_udp_socket_with_bypass_mark(socket, None)
}

/// Apply outbound protection options to a UDP socket, optionally overriding
/// the process-wide Linux bypass mark.
pub fn protect_udp_socket_with_bypass_mark(
    socket: &UdpSocket,
    bypass_mark: Option<u32>,
) -> Result<(), ProxyError> {
    let socket = socket2::SockRef::from(socket);
    protect_udp_socket_options(&socket, bypass_mark)
}

/// Protect a UDP socket created by a synchronous transport such as Quinn.
/// Apply this before handing a client socket to the transport runtime.
pub fn protect_std_udp_socket(socket: &std::net::UdpSocket) -> Result<(), ProxyError> {
    let socket = socket2::SockRef::from(socket);
    protect_udp_socket_options(&socket, None)
}

fn protect_udp_socket_options(
    socket: &socket2::Socket,
    _bypass_mark: Option<u32>,
) -> Result<(), ProxyError> {
    #[cfg(target_os = "linux")]
    if let Some(mark) = _bypass_mark.or_else(outbound_bypass_mark) {
        use nix::sys::socket::{setsockopt, sockopt::Mark};
        setsockopt(socket, Mark, &mark)
            .map_err(|e| ProxyError::Transport(format!("SO_MARK failed: {e}")))?;
    }

    #[cfg(target_os = "macos")]
    if let Some(index) = outbound_interface_index() {
        // Applying IPV6_BOUND_IF to an IPv4 socket fails with EINVAL even
        // for a valid interface. Match the socket's family, as TCP does.
        let ipv6 = socket.local_addr().map_err(ProxyError::Io)?.is_ipv6();
        protect_macos_socket(socket, ipv6, index)?;
    }

    #[cfg(target_os = "windows")]
    if let Some(index) = outbound_interface_index() {
        let ipv6 = socket.local_addr().map_err(ProxyError::Io)?.is_ipv6();
        protect_windows_socket(socket, ipv6, index)?;
    }

    Ok(())
}

/// Shared TCP dialer. Security and transport layers consume its connected stream.
/// Process-wide TUN protection is read for each socket, so an existing dialer
/// observes protection changes when TUN mode starts or stops.
#[derive(Debug, Clone, Default)]
pub struct Dialer {
    config: SocketConfig,
}

impl Dialer {
    /// Create a dialer that applies the supplied socket policy to outbound connections.
    pub fn new(config: SocketConfig) -> Self {
        Self { config }
    }

    /// Bind an external UDP relay socket and apply shared policy before the
    /// caller can send or connect it. TCP-only controls are not applied.
    pub async fn bind_udp(&self, addr: impl ToEndpoints) -> Result<UdpSocket, ProxyError> {
        let endpoints = addr
            .to_endpoints()?
            .resolve(self.config.routing_mark)
            .await?;
        let socket = UdpSocket::bind(&endpoints[..])
            .await
            .map_err(ProxyError::Io)?;
        protect_udp_socket_with_bypass_mark(&socket, self.config.routing_mark)?;
        self.config.apply_udp_options(&socket);
        Ok(socket)
    }

    /// Connect to an IP endpoint with the configured deadline.
    pub async fn dial(&self, addr: SocketAddr) -> Result<TcpStream, ProxyError> {
        tokio::time::timeout(
            self.config.connect_timeout,
            self.connect_endpoint(addr, None),
        )
        .await
        .map_err(|_| ProxyError::Timeout)?
    }

    /// Connect from a requested local address with the same protection/deadline.
    pub async fn dial_bound(
        &self,
        addr: SocketAddr,
        bind_addr: SocketAddr,
    ) -> Result<TcpStream, ProxyError> {
        tokio::time::timeout(
            self.config.connect_timeout,
            self.connect_endpoint(addr, Some(bind_addr)),
        )
        .await
        .map_err(|_| ProxyError::Timeout)?
    }

    /// Resolve and try endpoints sequentially under one total deadline.
    pub async fn dial_to(&self, addr: impl ToEndpoints) -> Result<TcpStream, ProxyError> {
        tokio::time::timeout(self.config.connect_timeout, async {
            let mut last_err = None;
            for socket_addr in addr
                .to_endpoints()?
                .resolve(self.config.routing_mark)
                .await?
            {
                match self.connect_endpoint(socket_addr, None).await {
                    Ok(stream) => return Ok(stream),
                    Err(ProxyError::Io(e)) => last_err = Some(e),
                    Err(e) => return Err(e),
                }
            }

            Err(last_err.map_or_else(
                || {
                    ProxyError::Transport(
                        "TCP connect failed: address resolved to no endpoints".into(),
                    )
                },
                ProxyError::Io,
            ))
        })
        .await
        .map_err(|_| ProxyError::Timeout)?
    }

    async fn connect_endpoint(
        &self,
        addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
    ) -> Result<TcpStream, ProxyError> {
        let socket = protected_tcp_socket(addr, &self.config)?;
        if let Some(bind_addr) = bind_addr {
            socket.bind(bind_addr).map_err(ProxyError::Io)?;
        }
        let stream = socket.connect(addr).await.map_err(ProxyError::Io)?;
        if self.config.keepalive.is_some() {
            self.config
                .apply_stream_options(&stream)
                .map_err(ProxyError::Io)?;
        }
        Ok(stream)
    }
}

/// Dial `addr` with the default shared socket policy and [`TCP_CONNECT_TIMEOUT`].
pub async fn tcp_connect(addr: SocketAddr) -> Result<TcpStream, ProxyError> {
    Dialer::default().dial(addr).await
}

/// Dial a host/port with one [`TCP_CONNECT_TIMEOUT`] deadline for all attempts.
pub async fn tcp_connect_to(addr: impl ToEndpoints) -> Result<TcpStream, ProxyError> {
    Dialer::default().dial_to(addr).await
}

/// Bind a protected dual-stack association socket, falling back to IPv4 only
/// when IPv6 socket creation is unsupported. Protection errors remain fatal.
pub async fn udp_bind_dual_stack() -> Result<UdpSocket, ProxyError> {
    let socket = match socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(socket) => socket,
        Err(error)
            if error.kind() == std::io::ErrorKind::Unsupported
                || matches!(error.raw_os_error(), Some(47 | 97 | 10047)) =>
        {
            return udp_bind("0.0.0.0:0").await;
        }
        Err(error) => return Err(error.into()),
    };
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())?;
    let socket: std::net::UdpSocket = socket.into();
    protect_std_udp_socket(&socket)?;
    Ok(UdpSocket::from_std(socket)?)
}

/// Bind an external UDP relay socket with inherited TUN protection.
/// Listener sockets and local bridges should use their own bind paths.
pub async fn udp_bind(addr: impl ToEndpoints) -> Result<UdpSocket, ProxyError> {
    Dialer::default().bind_udp(addr).await
}

fn protected_tcp_socket(addr: SocketAddr, config: &SocketConfig) -> Result<TcpSocket, ProxyError> {
    let socket = if addr.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
    .map_err(ProxyError::Io)?;

    #[cfg(target_os = "linux")]
    if let Some(mark) = config.routing_mark.or_else(outbound_bypass_mark) {
        use nix::sys::socket::{setsockopt, sockopt::Mark};
        setsockopt(&socket, Mark, &mark)
            .map_err(|e| ProxyError::Transport(format!("SO_MARK failed: {e}")))?;
    }

    #[cfg(target_os = "macos")]
    if let Some(index) = outbound_interface_index() {
        protect_macos_socket(&socket, addr.is_ipv6(), index)?;
    }

    #[cfg(target_os = "windows")]
    if let Some(index) = outbound_interface_index() {
        protect_windows_socket(&socket, addr.is_ipv6(), index)?;
    }

    config
        .apply_before_connect(&socket)
        .map_err(ProxyError::Io)?;
    Ok(socket)
}

#[cfg(target_os = "macos")]
fn protect_macos_socket<S: std::os::fd::AsRawFd>(
    socket: &S,
    ipv6: bool,
    index: u32,
) -> Result<(), ProxyError> {
    let level = if ipv6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    let option = if ipv6 {
        libc::IPV6_BOUND_IF
    } else {
        libc::IP_BOUND_IF
    };
    let value = index as libc::c_uint;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            &value as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(ProxyError::Io(std::io::Error::last_os_error()))
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_interface_index(name: &str) -> Result<u32, ProxyError> {
    if name.contains('\0') {
        return Err(ProxyError::Transport(
            "outbound interface contains NUL byte".into(),
        ));
    }

    let wide_name = windows_wide_name(name);
    let mut luid = NET_LUID_LH { Value: 0 };
    let alias_rc = unsafe { ConvertInterfaceAliasToLuid(wide_name.as_ptr(), &mut luid) };
    let name_rc = if alias_rc == 0 {
        0
    } else {
        unsafe { ConvertInterfaceNameToLuidW(wide_name.as_ptr(), &mut luid) }
    };
    if alias_rc != 0 && name_rc != 0 {
        return Err(ProxyError::Io(std::io::Error::from_raw_os_error(
            name_rc as i32,
        )));
    }

    let mut index = 0u32;
    let index_rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if index_rc != 0 {
        return Err(ProxyError::Io(std::io::Error::from_raw_os_error(
            index_rc as i32,
        )));
    }
    if index == 0 {
        return Err(ProxyError::Transport(format!(
            "outbound interface '{name}' resolved to index 0"
        )));
    }
    Ok(index)
}

#[cfg(target_os = "windows")]
fn windows_wide_name(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn protect_windows_socket<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    ipv6: bool,
    index: u32,
) -> Result<(), ProxyError> {
    let level = if ipv6 { IPPROTO_IPV6 } else { IPPROTO_IP };
    let option = if ipv6 { IPV6_UNICAST_IF } else { IP_UNICAST_IF };
    let value = windows_unicast_if_value(index, ipv6);
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(ProxyError::Io(std::io::Error::last_os_error()))
    }
}

#[cfg(any(test, target_os = "windows"))]
fn windows_unicast_if_value(index: u32, ipv6: bool) -> u32 {
    if ipv6 {
        index
    } else {
        index.to_be()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Protection globals are also consulted by loopback dials. Keep mutation
    // tests from temporarily binding those dials to a nonexistent interface.

    #[test]
    fn outbound_bypass_mark_roundtrips() {
        let _guard = PROTECTION_TEST_LOCK.blocking_lock();
        clear_outbound_bypass_mark();
        assert_eq!(outbound_bypass_mark(), None);

        set_outbound_bypass_mark(0x1234);
        assert_eq!(outbound_bypass_mark(), Some(0x1234));

        clear_outbound_bypass_mark();
        assert_eq!(outbound_bypass_mark(), None);
    }

    #[test]
    fn outbound_interface_index_roundtrips() {
        let _guard = PROTECTION_TEST_LOCK.blocking_lock();
        clear_outbound_interface_index();
        assert_eq!(outbound_interface_index(), None);

        set_outbound_interface_index(7);
        assert_eq!(outbound_interface_index(), Some(7));

        clear_outbound_interface_index();
        assert_eq!(outbound_interface_index(), None);
    }

    #[test]
    fn windows_unicast_if_value_uses_network_order_for_ipv4() {
        assert_eq!(windows_unicast_if_value(0x0102_0304, false), 0x0403_0201);
        assert_eq!(windows_unicast_if_value(0x0102_0304, true), 0x0102_0304);
    }

    #[tokio::test]
    async fn dialer_applies_stream_policy_and_preserves_bytes() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = Dialer::new(SocketConfig {
            nodelay: false,
            keepalive: Some(crate::KeepaliveConfig::default()),
            recv_buffer_size: Some(64 * 1024),
            send_buffer_size: Some(64 * 1024),
            ..SocketConfig::default()
        });
        let mut client = dialer.dial(listener.local_addr().unwrap()).await.unwrap();
        assert!(!client.nodelay().unwrap());
        assert!(socket2::SockRef::from(&client).keepalive().unwrap());
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_all(b"request").await.unwrap();
        let mut request = [0; 7];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    #[tokio::test]
    async fn dial_to_retries_refused_endpoint() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let refused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_addr = refused.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(refused);
        let endpoints = [refused_addr, addr];
        let client = Dialer::default().dial_to(&endpoints[..]).await.unwrap();
        assert_eq!(client.peer_addr().unwrap(), addr);
        assert!(client.nodelay().unwrap());
    }

    #[tokio::test]
    async fn dial_to_reports_empty_endpoint_list() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let endpoints: &[SocketAddr] = &[];
        let err = Dialer::default().dial_to(endpoints).await.unwrap_err();
        assert!(matches!(err, ProxyError::Transport(message) if message.contains("no endpoints")));
    }

    #[tokio::test]
    async fn default_connector_dials_ipv6() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tcp_connect_to(addr).await.unwrap();
        assert_eq!(client.peer_addr().unwrap(), addr);
        assert!(client.nodelay().unwrap());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn existing_dialer_observes_tun_protection_changes() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dialer = Dialer::default();
        set_outbound_interface_index(u32::MAX);
        let protected = dialer.dial(addr).await;
        clear_outbound_interface_index();
        // An invalid protected interface must fail closed, rather than dial
        // unprotected. Clearing protection should affect this same dialer.
        assert!(matches!(protected, Err(ProxyError::Io(_))));
        assert!(dialer.dial(addr).await.is_ok());
    }

    #[tokio::test]
    async fn shared_udp_socket_relays_both_address_families() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        for bind_addr in ["127.0.0.1:0", "[::1]:0"] {
            let listener = UdpSocket::bind(bind_addr).await.unwrap();
            let socket = udp_bind(bind_addr).await.unwrap();
            socket
                .send_to(b"request", listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut buf = [0; 16];
            let (n, peer) =
                tokio::time::timeout(Duration::from_secs(2), listener.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n], b"request");
            listener.send_to(b"reply", peer).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"reply");
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn udp_protection_accepts_loopback_interface_for_both_socket_types() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(index, 0);
        for bind_addr in ["127.0.0.1:0", "[::1]:0"] {
            set_outbound_interface_index(index);
            let async_socket = udp_bind(bind_addr).await;
            let sync_socket = std::net::UdpSocket::bind(bind_addr).unwrap();
            let sync_protection = protect_std_udp_socket(&sync_socket);
            clear_outbound_interface_index();
            async_socket.unwrap();
            sync_protection.unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn udp_protection_rejects_invalid_interface_for_both_socket_types() {
        let _guard = PROTECTION_TEST_LOCK.lock().await;
        let sync_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_outbound_interface_index(u32::MAX);
        let async_socket = udp_bind("127.0.0.1:0").await;
        let sync_protection = protect_std_udp_socket(&sync_socket);
        clear_outbound_interface_index();
        assert!(matches!(async_socket, Err(ProxyError::Io(_))));
        assert!(matches!(sync_protection, Err(ProxyError::Io(_))));
    }
}
