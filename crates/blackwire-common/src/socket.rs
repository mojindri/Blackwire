//! Protocol-independent outbound socket settings.
//!
//! Defaults preserve the lightweight common TCP connector. Transports may
//! opt into buffer tuning and keepalive without implementing OS socket controls.

use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::connect::TCP_CONNECT_TIMEOUT;

/// Existing TCP keepalive policy, shared by accepted and outbound streams.
#[derive(Debug, Clone, Copy)]
pub struct KeepaliveConfig {
    /// Idle duration before the first keepalive probe.
    pub idle: Duration,
    /// Interval between unanswered keepalive probes.
    pub interval: Duration,
    /// Maximum number of unanswered probes, when configured.
    pub retries: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(60),
            interval: Duration::from_secs(30),
            retries: 4,
        }
    }
}

/// Shared socket policy consumed by the dialer, independent of proxy protocols.
#[derive(Debug, Clone)]
pub struct SocketConfig {
    /// Linux routing mark override. `None` inherits process-wide TUN protection;
    /// `Some(0)` explicitly clears the mark. Ignored on other platforms.
    pub routing_mark: Option<u32>,
    /// Existing Linux TCP Fast Open support; best effort on older kernels.
    pub tcp_fast_open: bool,
    /// Whether to disable the TCP Nagle algorithm.
    pub nodelay: bool,
    /// Buffer tuning is best effort because OS limits may cap the requested size.
    pub recv_buffer_size: Option<u32>,
    /// Requested socket send buffer size in bytes.
    pub send_buffer_size: Option<u32>,
    /// Optional TCP keepalive policy.
    pub keepalive: Option<KeepaliveConfig>,
    /// Total deadline, including resolution and all attempts for hostname dials.
    pub connect_timeout: Duration,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            routing_mark: None,
            tcp_fast_open: false,
            nodelay: true,
            recv_buffer_size: None,
            send_buffer_size: None,
            keepalive: None,
            connect_timeout: TCP_CONNECT_TIMEOUT,
        }
    }
}

impl SocketConfig {
    pub(crate) fn apply_udp_options(&self, socket: &UdpSocket) {
        let socket = SockRef::from(socket);
        if let Some(size) = self.recv_buffer_size {
            let _ = socket.set_recv_buffer_size(size as usize);
        }
        if let Some(size) = self.send_buffer_size {
            let _ = socket.set_send_buffer_size(size as usize);
        }
    }

    pub(crate) fn apply_before_connect(&self, socket: &TcpSocket) -> std::io::Result<()> {
        socket.set_nodelay(self.nodelay)?;
        if let Some(size) = self.recv_buffer_size {
            let _ = socket.set_recv_buffer_size(size);
        }
        if let Some(size) = self.send_buffer_size {
            let _ = socket.set_send_buffer_size(size);
        }

        #[cfg(target_os = "linux")]
        if self.tcp_fast_open {
            use std::os::fd::AsRawFd;
            let value: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN_CONNECT,
                    &value as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                tracing::debug!("TCP_FASTOPEN_CONNECT not available on this kernel; skipping");
            }
        }
        Ok(())
    }

    /// Apply stream settings after connecting, or to an accepted stream.
    /// Keepalive timer tuning preserves the existing best-effort policy.
    pub fn apply_stream_options(&self, stream: &TcpStream) -> std::io::Result<()> {
        let socket = SockRef::from(stream);
        socket.set_tcp_nodelay(self.nodelay)?;
        if let Some(config) = self.keepalive {
            socket.set_keepalive(true)?;
            let _ = socket.set_tcp_keepalive(&config.socket_options());
        }
        Ok(())
    }
}

impl KeepaliveConfig {
    fn socket_options(self) -> TcpKeepalive {
        let keepalive = TcpKeepalive::new().with_time(self.idle);
        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "watchos",
            target_os = "windows"
        ))]
        let keepalive = keepalive.with_interval(self.interval);
        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "fuchsia",
            target_os = "illumos",
            target_os = "linux",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        let keepalive = keepalive.with_retries(self.retries);
        keepalive
    }
}
