//! blackwire-transport — transport layer implementations.
//!
//! A "transport" is the underlying mechanism used to move bytes between two
//! endpoints. This crate contains implementations for:
//!
//!   - **TCP** — raw TCP sockets, the most common transport
//!   - **TLS** — TLS encryption on top of TCP
//!   - **WebSocket** — HTTP upgrade to WebSocket protocol
//!   - **REALITY** — TLS camouflage using a real destination site
//!   - **gRPC** — HTTP/2 framing via tonic
//!   - **QUIC** — UDP-based transport for native Hysteria2 and TUIC
//!   - **TUN** — OS network interface for full-device routing
//!
//! Each transport converts its connection type into a `BoxedStream`, which
//! is what the protocol layer receives. The protocol layer never knows which
//! transport is underneath.

#[cfg(feature = "browser-tls")]
mod browser_tls;
#[cfg(target_os = "linux")]
mod ktls;
mod pem;
pub mod reality;
pub mod security;
pub mod tcp;

// Native QUIC protocols
pub mod hysteria2;
/// Packet classification and deficit-round-robin scheduler for TUN inner flows.
pub mod innerflow;
pub mod quic;
mod quic_udp_pool;
/// Bounded association routing and receive queues for native QUIC UDP pools.
pub mod quic_udp_registry;
pub mod tuic;
mod udp_fragment;

// TLS and WebSocket transports
pub mod tls;
pub mod ws;

/// HTTPUpgrade transport (Xray `httpupgrade` network).
pub mod httpupgrade;

mod splithttp_packet_up;

/// SplitHTTP / xHTTP transport.
pub mod splithttp;

/// TUN transport runtime and packet helpers for full-device proxying.
pub mod tun;

// gRPC transport
pub mod grpc;

// ShadowTLS v3 transport
pub mod shadowtls;

pub use grpc::{
    decode_grpc_frame, encode_grpc_frame, grpc_accept, grpc_connect, grpc_serve, GrpcStream,
};
pub use httpupgrade::{accept_httpupgrade, dial_httpupgrade, httpupgrade_listen_path};
pub use hysteria2::{
    DatagramLane, DatagramPolicy, DatagramPriorityMode, FecMode, FecPolicy, Hysteria2AuthStore,
    Hysteria2Client, Hysteria2ClientConfig, Hysteria2OutboundHandler, Hysteria2Server,
    Hysteria2ServerConfig, Hysteria2UdpSession, UdpDestination,
};
pub use innerflow::{InnerFlowKey, InnerFlowPacket, InnerFlowScheduler, PacketClass};
pub use quic::{
    build_client_endpoint, build_client_endpoint_with_alpn, build_server_endpoint,
    build_server_endpoint_with_alpn, dev_self_signed, dev_self_signed_for_names,
    ensure_crypto_provider, QuicSocketConfig,
};
pub use quic::{
    BadNetControllerFactory, BrutalCC, BrutalCCFactory, CongestionConfig, CongestionDirection,
    CongestionMode, LossFingerprint, PathSample,
};
pub use reality::{
    complete_tls13_server_handshake, reality_server_tls_stream, tls_cert_for_auth_key,
    tls_pem_for_auth_key, RealityAccepted, RealityClient, RealityClientConfig, RealityServer,
    RealityServerConfig, Tls13Stream,
};
pub use security::{
    NoSecurity, RealityTlsServerSecurity, SecurityLayer, ShadowTlsClientSecurity,
    ShadowTlsServerSecurity, TlsClientSecurity, TlsServerSecurity,
};
pub use shadowtls::{
    compute_marker, shadowtls_accept, shadowtls_connect, shadowtls_marker_accept,
    shadowtls_marker_connect, shadowtls_v3_connect, write_marker_record,
};
pub use splithttp::{
    normalize_splithttp_mode, splithttp_accept, splithttp_accept_h2, splithttp_connect,
    splithttp_listen_params, PacketUpH2TunnelFn, SplitHttpAcceptResult, SplitHttpMode,
};
pub use tcp::{TcpClientTransport, TcpServerTransport};
pub use tls::{
    build_server_config as tls_build_server_config, build_tls_acceptor,
    cached_client_config as tls_cached_client_config, tls_accept, tls_accept_tls13,
    tls_accept_with_acceptor, tls_connect, tls_connect_with_config,
};
pub use tuic::{
    TuicAuthStore, TuicClient, TuicClientConfig, TuicOutboundHandler, TuicServer, TuicServerConfig,
    TuicUdpPacket, TuicUdpSession, TuicUser,
};
pub use tun::{
    build_tcp_packet, build_tcp_rst, create_tun, current_tun_support, ensure_tun_runtime_supported,
    IpPacket, TransportProtocol, TunBatchConfig, TunConfig, TunDevice, TunPlatformSupport,
    TunRuntime, UdpNatTable,
};
pub use ws::{ws_accept, ws_connect, WsConnectConfig};

// Re-export quinn's congestion module so downstream crates can implement
// or use congestion controllers without depending on quinn directly.
pub use quinn::congestion;

#[cfg(test)]
mod quic_udp_session_tests;
