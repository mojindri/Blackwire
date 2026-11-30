//! System hostname lookup and bootstrap, without application DNS/FakeIP policy.
//!
//! OS lookup semantics remain the default. When socket protection is requested,
//! use system-configured DNS over protected sockets instead of an opaque OS job.
use crate::{
    dns_runtime::ProtectedDnsRuntime, outbound_bypass_mark, outbound_interface_index, ProxyError,
};
use hickory_resolver::{config::LookupIpStrategy, Resolver};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolve using system policy and inherited outbound socket protection.
/// Protected failures never retry through the OS API or public default servers.
/// This is separate from configured traffic DNS, routing and FakeIP.
pub async fn lookup_system_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, ProxyError> {
    lookup_host_with_mark(host, port, None).await
}

fn needs_protection(explicit: Option<u32>, inherited: Option<u32>, interface: Option<u32>) -> bool {
    explicit.or(inherited).is_some() || interface.is_some()
}

pub(crate) async fn lookup_host_with_mark(
    host: &str,
    port: u16,
    mark: Option<u32>,
) -> Result<Vec<SocketAddr>, ProxyError> {
    if let Some(addr) = literal_host(host, port)? {
        return Ok(vec![addr]);
    }
    if host.is_empty() || host.contains('\0') || host.contains(':') {
        return Err(lookup_error(host, "invalid hostname"));
    }
    let protected = needs_protection(mark, outbound_bypass_mark(), outbound_interface_index());
    tokio::time::timeout(LOOKUP_TIMEOUT, async {
        if !protected {
            return tokio::net::lookup_host((host, port))
                .await
                .map(|addresses| addresses.collect())
                .map_err(|error| lookup_error(host, error));
        }
        // There is no safe OS fallback: its DNS sockets cannot be protected here.
        // Construct per lookup, so system DNS changes and runtime lifetimes are
        // observed without a process-wide cache or a stale Tokio handle.
        let mut builder = Resolver::builder(ProtectedDnsRuntime::new(mark))
            .map_err(|error| lookup_error(host, error))?;
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        builder.options_mut().cache_size = 0;
        let resolver = builder.build().map_err(|error| lookup_error(host, error))?;
        lookup_protected(&resolver, host, port).await
    })
    .await
    .map_err(|_| ProxyError::Timeout)?
}

async fn lookup_protected(
    resolver: &Resolver<ProtectedDnsRuntime>,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ProxyError> {
    let answer = resolver
        .lookup_ip(host)
        .await
        .map_err(|error| lookup_error(host, error))?;
    let addresses: Vec<_> = answer.iter().map(|ip| SocketAddr::new(ip, port)).collect();
    if addresses.is_empty() {
        return Err(lookup_error(host, "no records"));
    }
    Ok(addresses)
}
fn literal_host(host: &str, port: u16) -> Result<Option<SocketAddr>, ProxyError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, port)));
    }
    let Some((ip, zone)) = host.rsplit_once('%') else {
        return Ok(None);
    };
    let ip = ip
        .parse::<Ipv6Addr>()
        .map_err(|_| lookup_error(host, "invalid scoped IPv6 address"))?;
    let scope = match zone.parse::<u32>() {
        Ok(index) => index,
        Err(_) => interface_index(zone).map_err(|error| lookup_error(host, error))?,
    };
    Ok(Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope))))
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interface_index(name: &str) -> Result<u32, ProxyError> {
    let name = std::ffi::CString::new(name).map_err(|_| lookup_error(name, "invalid interface"))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(ProxyError::Io(std::io::Error::last_os_error()));
    }
    Ok(index)
}
#[cfg(target_os = "windows")]
fn interface_index(name: &str) -> Result<u32, ProxyError> {
    crate::connect::windows_interface_index(name)
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn interface_index(name: &str) -> Result<u32, ProxyError> {
    Err(lookup_error(
        name,
        "named IPv6 scopes are unsupported on this platform",
    ))
}

fn lookup_error(host: &str, error: impl std::fmt::Display) -> ProxyError {
    ProxyError::DnsResolutionFailed(format!("{host}: {error}"))
}

/// Endpoint description that can be inspected before any hostname lookup.
/// Equivalent input forms to Tokio's sealed ToSocketAddrs are supported.
pub enum Endpoint<'a> {
    /// A single already resolved socket address.
    Socket(SocketAddr),
    /// A borrowed list of resolved socket addresses.
    Sockets(&'a [SocketAddr]),
    /// A hostname and destination port to resolve when dialing.
    Host(&'a str, u16),
}
impl Endpoint<'_> {
    pub(crate) async fn resolve(self, mark: Option<u32>) -> Result<Vec<SocketAddr>, ProxyError> {
        match self {
            Self::Socket(addr) => Ok(vec![addr]),
            Self::Sockets(addrs) => Ok(addrs.to_vec()),
            Self::Host(host, port) => lookup_host_with_mark(host, port, mark).await,
        }
    }
}
/// Unlike opaque OS resolution, this conversion performs no network I/O.
pub trait ToEndpoints: Sync {
    /// Describe the destination without performing network I/O.
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError>;
}
impl<T: ToEndpoints + ?Sized> ToEndpoints for &T {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        (**self).to_endpoints()
    }
}
impl ToEndpoints for str {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        if let Ok(addr) = self.parse::<SocketAddr>() {
            return Ok(Endpoint::Socket(addr));
        }
        let (host, port) = self
            .rsplit_once(':')
            .ok_or_else(|| lookup_error(self, "missing port"))?;
        let port = port
            .parse()
            .map_err(|_| lookup_error(self, "invalid port"))?;
        if let Some(host) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            return literal_host(host, port)?
                .map(Endpoint::Socket)
                .ok_or_else(|| lookup_error(self, "invalid IPv6 endpoint"));
        }
        if host.is_empty() || host.contains(':') {
            return Err(lookup_error(self, "invalid endpoint authority"));
        }
        Ok(Endpoint::Host(host, port))
    }
}
impl ToEndpoints for String {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        self.as_str().to_endpoints()
    }
}
impl ToEndpoints for (&str, u16) {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        Ok(Endpoint::Host(self.0, self.1))
    }
}
impl ToEndpoints for (String, u16) {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        Ok(Endpoint::Host(&self.0, self.1))
    }
}
impl ToEndpoints for [SocketAddr] {
    fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> {
        Ok(Endpoint::Sockets(self))
    }
}
macro_rules! socket_endpoint {
    ($($ty:ty),*) => { $(impl ToEndpoints for $ty {
        fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> { Ok(Endpoint::Socket((*self).into())) }
    })* };
}
socket_endpoint!(SocketAddr, SocketAddrV4, SocketAddrV6);
macro_rules! ip_endpoint {
    ($($ty:ty),*) => { $(impl ToEndpoints for ($ty, u16) {
        fn to_endpoints(&self) -> Result<Endpoint<'_>, ProxyError> { Ok(Endpoint::Socket(SocketAddr::new(self.0.into(), self.1))) }
    })* };
}
ip_endpoint!(IpAddr, Ipv4Addr, Ipv6Addr);

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
