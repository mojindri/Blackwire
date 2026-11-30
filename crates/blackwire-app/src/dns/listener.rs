//! Client-owned loopback DNS listener over the shared interception policy.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use blackwire_common::ProxyError;
use hickory_resolver::proto::{
    op::{Edns, Message, MessageType, OpCode, ResponseCode},
    rr::DNSClass,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
};

use super::DnsModule;

const MAX_JOBS: usize = 64;
const MAX_REQUEST: usize = 4096;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Binds both protocols before returning. Drop cancels listener and query tasks.
pub struct DnsListener {
    address: SocketAddr,
    task: JoinHandle<Result<(), ProxyError>>,
}

impl DnsListener {
    /// Bind both loopback families on the same UDP/TCP port before TUN capture.
    pub async fn bind_loopback(dns: Arc<DnsModule>, port: u16) -> Result<Self, ProxyError> {
        let mut ipv4 = Self::bind(dns.clone(), ([127, 0, 0, 1], port).into()).await?;
        let address = ipv4.local_addr();
        let mut ipv6 =
            Self::bind(dns, (std::net::Ipv6Addr::LOCALHOST, address.port()).into()).await?;
        let task = tokio::spawn(async move {
            tokio::select! {
                result = ipv4.wait() => result,
                result = ipv6.wait() => result,
            }
        });
        Ok(Self { address, task })
    }

    /// Bind the intercepted DNS listener at the supplied socket address.
    pub async fn bind(dns: Arc<DnsModule>, address: SocketAddr) -> Result<Self, ProxyError> {
        if !address.ip().is_loopback() {
            return Err(ProxyError::Protocol(
                "intercepted DNS listener requires a loopback address".into(),
            ));
        }
        let udp = UdpSocket::bind(address).await?;
        let address = udp.local_addr()?;
        let tcp = TcpListener::bind(address).await?;
        let udp = Arc::new(udp);
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            let mut buffer = vec![0; MAX_REQUEST + 1];
            loop {
                tokio::select! {
                    packet = udp.recv_from(&mut buffer) => {
                        let (len, peer) = packet?;
                        if len > MAX_REQUEST || jobs.len() >= MAX_JOBS { continue; }
                        let packet = buffer[..len].to_vec();
                        let socket = udp.clone();
                        let dns = dns.clone();
                        jobs.spawn(async move {
                            if let Some(response) = answer_packet(&dns, &packet, false).await {
                                let _ = socket.send_to(&response, peer).await;
                            }
                        });
                    }
                    connection = tcp.accept() => {
                        let (stream, _) = connection?;
                        if jobs.len() >= MAX_JOBS { continue; }
                        let dns = dns.clone();
                        jobs.spawn(async move { serve_tcp(stream, &dns).await; });
                    }
                    result = jobs.join_next(), if !jobs.is_empty() => {
                        if let Some(Err(error)) = result { tracing::warn!(%error, "intercepted DNS request task failed"); }
                    }
                }
            }
        });
        Ok(Self { address, task })
    }

    /// Return the socket address bound by this listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Cancellation-safe wait used by the owning client runtime.
    pub async fn wait(&mut self) -> Result<(), ProxyError> {
        (&mut self.task)
            .await
            .map_err(|error| ProxyError::Transport(format!("DNS listener task: {error}")))?
    }
}

impl Drop for DnsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_tcp(mut stream: TcpStream, dns: &DnsModule) {
    loop {
        let frame = async {
            let len = stream.read_u16().await? as usize;
            if len == 0 || len > MAX_REQUEST {
                return Err(std::io::Error::other("invalid DNS frame length"));
            }
            let mut packet = vec![0; len];
            stream.read_exact(&mut packet).await?;
            Ok::<_, std::io::Error>(packet)
        };
        let Ok(Ok(packet)) = tokio::time::timeout(QUERY_TIMEOUT, frame).await else {
            return;
        };
        let Some(response) = answer_packet(dns, &packet, true).await else {
            return;
        };
        let write = async {
            stream.write_u16(response.len() as u16).await?;
            stream.write_all(&response).await
        };
        if !matches!(tokio::time::timeout(QUERY_TIMEOUT, write).await, Ok(Ok(()))) {
            return;
        }
    }
}

pub(super) async fn answer_packet(dns: &DnsModule, packet: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let request = match Message::from_vec(packet) {
        Ok(request) => request,
        Err(_) if packet.len() >= 2 => {
            let mut response = Message::new(
                u16::from_be_bytes([packet[0], packet[1]]),
                MessageType::Response,
                OpCode::Query,
            );
            response.metadata.response_code = ResponseCode::FormErr;
            return response.to_vec().ok();
        }
        Err(_) => return None,
    };
    // DNS responses are not requests and must never provoke another response.
    if request.metadata.message_type != MessageType::Query {
        return None;
    }
    // Do not echo client answers/additionals, ECS, DNSSEC assertions, or signatures.
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    let mut limit = 512;
    if let Some(edns) = &request.edns {
        limit = usize::from(edns.max_payload()).clamp(512, 1232);
        let mut output_edns = Edns::new();
        output_edns.set_max_payload(limit as u16);
        response.edns = Some(output_edns);
    }
    if request.queries.len() != 1 {
        response.metadata.response_code = ResponseCode::FormErr;
    } else if request.metadata.op_code != OpCode::Query {
        response.metadata.response_code = ResponseCode::NotImp;
    } else if request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.version() != 0)
    {
        response.metadata.response_code = ResponseCode::BADVERS;
    } else {
        let query = &request.queries[0];
        if query.query_class() != DNSClass::IN {
            response.metadata.response_code = ResponseCode::Refused;
        } else {
            match tokio::time::timeout(
                QUERY_TIMEOUT,
                dns.query_intercepted_records(&query.name().to_utf8(), query.query_type()),
            )
            .await
            {
                Ok(Ok(Some(upstream))) => {
                    response.metadata.response_code = upstream.metadata.response_code;
                    response.metadata.truncation = upstream.metadata.truncation;
                    response.answers = upstream.answers;
                    response.authorities = upstream.authorities;
                    response.additionals = upstream.additionals;
                }
                Ok(Ok(None)) => response.metadata.response_code = ResponseCode::NotImp,
                _ => response.metadata.response_code = ResponseCode::ServFail,
            }
        }
    }

    let mut wire = response.to_vec().ok()?;
    if tcp && wire.len() > u16::MAX as usize {
        return None;
    }
    if !tcp && wire.len() > limit {
        response.answers.clear();
        response.authorities.clear();
        response.additionals.clear();
        response.queries.truncate(1);
        response.metadata.truncation = true;
        wire = response.to_vec().ok()?;
    }
    Some(wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{transport::DnsTransport, DnsFallbackPolicy, DnsResolver, FakeIpPool};
    use async_trait::async_trait;
    use hickory_resolver::proto::{
        op::Query,
        rr::{rdata::A, Name, RData, RecordType},
    };
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn both_loopback_families_share_state_and_group_drop_releases_ports() {
        let (dns, _) = module(true, true, vec![]);
        let listener = DnsListener::bind_loopback(dns.clone(), 0).await.unwrap();
        let ipv4 = listener.local_addr();
        let ipv6 = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), ipv4.port());
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        let request = query("example.test.", RecordType::A);
        socket
            .send_to(&request.to_vec().unwrap(), ipv6)
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let response = Message::from_vec(&buffer[..len]).unwrap();
        assert_eq!(
            response.answers[0].data,
            RData::A(A("198.18.0.1".parse().unwrap()))
        );
        assert_eq!(udp_query(ipv4, &request).await.answers, response.answers);
        let mut stream = TcpStream::connect(ipv6).await.unwrap();
        assert_eq!(
            tcp_query(&mut stream, &request).await.answers,
            response.answers
        );
        drop(listener);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        assert!(UdpSocket::bind(ipv4).await.is_ok());
        assert!(UdpSocket::bind(ipv6).await.is_ok());
    }

    struct Answers {
        ips: Vec<IpAddr>,
        fail: bool,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl DnsTransport for Answers {
        async fn lookup(&self, _: &str) -> Result<Vec<IpAddr>, ProxyError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                Err(ProxyError::DnsResolutionFailed("fixture failure".into()))
            } else {
                Ok(self.ips.clone())
            }
        }
    }

    fn module(fake: bool, fail: bool, ips: Vec<IpAddr>) -> (Arc<DnsModule>, Arc<Answers>) {
        let answers = Arc::new(Answers {
            ips,
            fail,
            calls: AtomicUsize::new(0),
        });
        (
            Arc::new(DnsModule {
                resolver: DnsResolver::with_transport(answers.clone()),
                fakeip: fake.then(|| FakeIpPool::new("198.18.0.0/30").unwrap()),
                filter: vec!["localhost".into()],
                fallback: DnsFallbackPolicy::default(),
            }),
            answers,
        )
    }

    fn query(name: &str, kind: RecordType) -> Message {
        let mut request = Message::new(42, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        request
    }

    async fn udp_query(address: SocketAddr, request: &Message) -> Message {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&request.to_vec().unwrap(), address)
            .await
            .unwrap();
        let mut buffer = [0; 4096];
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(peer, address);
        Message::from_vec(&buffer[..len]).unwrap()
    }

    async fn tcp_query(stream: &mut TcpStream, request: &Message) -> Message {
        let wire = request.to_vec().unwrap();
        let len = (wire.len() as u16).to_be_bytes();
        // Split the length prefix to exercise framing across stream reads.
        stream.write_all(&len[..1]).await.unwrap();
        stream.write_all(&len[1..]).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let response = async {
            let len = stream.read_u16().await.unwrap();
            let mut wire = vec![0; len as usize];
            stream.read_exact(&mut wire).await.unwrap();
            Message::from_vec(&wire).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn udp_and_tcp_share_fake_mapping_return_nodata_and_zero_ttl() {
        let (dns, answers) = module(true, true, vec![]);
        let listener = DnsListener::bind(dns.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let request = query("EXAMPLE.TEST.", RecordType::A);
        let response = udp_query(listener.local_addr(), &request).await;
        assert_eq!(response.metadata.id, request.metadata.id);
        assert_eq!(response.queries, request.queries);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].ttl, 0);
        assert_eq!(
            &response.answers[0].data,
            &RData::A(A("198.18.0.1".parse().unwrap()))
        );
        assert_eq!(
            dns.reverse_fake("198.18.0.1".parse().unwrap()),
            Some("example.test".into())
        );
        let mut stream = TcpStream::connect(listener.local_addr()).await.unwrap();
        let response = tcp_query(&mut stream, &query("example.test.", RecordType::A)).await;
        assert_eq!(
            &response.answers[0].data,
            &RData::A(A("198.18.0.1".parse().unwrap()))
        );
        let response = tcp_query(&mut stream, &query("example.test.", RecordType::AAAA)).await;
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
        assert_eq!(answers.calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn bypass_uses_real_cache_and_failures_and_unsupported_queries_have_explicit_codes() {
        let (dns, answers) = module(
            true,
            false,
            vec![
                "192.0.2.42".parse().unwrap(),
                "2001:db8::42".parse().unwrap(),
            ],
        );
        let listener = DnsListener::bind(dns, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        for kind in [RecordType::A, RecordType::AAAA] {
            let response = udp_query(listener.local_addr(), &query("LOCALHOST.", kind)).await;
            assert_eq!(response.answers.len(), 1);
            assert_eq!(response.answers[0].record_type(), kind);
            assert_eq!(response.answers[0].ttl, 0);
        }
        assert_eq!(answers.calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            udp_query(
                listener.local_addr(),
                &query("example.test.", RecordType::TXT)
            )
            .await
            .metadata
            .response_code,
            ResponseCode::NotImp
        );
        let mut invalid = query("example.test.", RecordType::A);
        invalid.queries.push(invalid.queries[0].clone());
        assert_eq!(
            udp_query(listener.local_addr(), &invalid)
                .await
                .metadata
                .response_code,
            ResponseCode::FormErr
        );
        invalid.queries.truncate(1);
        invalid.queries[0].set_query_class(DNSClass::CH);
        assert_eq!(
            udp_query(listener.local_addr(), &invalid)
                .await
                .metadata
                .response_code,
            ResponseCode::Refused
        );
        let (dns, _) = module(false, true, vec![]);
        let listener = DnsListener::bind(dns, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            udp_query(
                listener.local_addr(),
                &query("example.test.", RecordType::A)
            )
            .await
            .metadata
            .response_code,
            ResponseCode::ServFail
        );
    }

    #[tokio::test]
    async fn udp_truncation_allows_tcp_retry_and_drop_closes_active_connections() {
        let (dns, _) = module(
            false,
            false,
            (1..=80)
                .map(|last| IpAddr::V4([192, 0, 2, last].into()))
                .collect(),
        );
        let listener = DnsListener::bind(dns, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let request = query("example.test.", RecordType::A);
        let response = udp_query(listener.local_addr(), &request).await;
        assert!(response.metadata.truncation);
        assert!(response.answers.is_empty());
        let mut stream = TcpStream::connect(listener.local_addr()).await.unwrap();
        assert_eq!(tcp_query(&mut stream, &request).await.answers.len(), 80);
        drop(listener);
        let result = tokio::time::timeout(Duration::from_secs(1), stream.read_u8())
            .await
            .unwrap();
        assert!(
            result.is_err(),
            "dropping listener must close active TCP clients"
        );
    }

    #[tokio::test]
    async fn bind_failure_is_synchronous_and_releases_partial_udp_bind() {
        let (dns, _) = module(true, false, vec![]);
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        assert!(DnsListener::bind(dns.clone(), address).await.is_err());
        assert!(UdpSocket::bind(address).await.is_ok());
        assert!(DnsListener::bind(dns, "0.0.0.0:0".parse().unwrap())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn edns_response_discards_client_options_and_handles_version_errors() {
        let (dns, _) = module(true, true, vec![]);
        let mut request = query("example.test.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        use hickory_resolver::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
        edns.options_mut()
            .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
        request.edns = Some(edns);
        let response = Message::from_vec(
            &answer_packet(&dns, &request.to_vec().unwrap(), false)
                .await
                .unwrap(),
        )
        .unwrap();
        let edns = response.edns.unwrap();
        assert_eq!(edns.max_payload(), 1232);
        assert!(edns.option(EdnsCode::Unknown(65001)).is_none());
        request.edns.as_mut().unwrap().set_version(1);
        let response = Message::from_vec(
            &answer_packet(&dns, &request.to_vec().unwrap(), false)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(u16::from(response.metadata.response_code), 16);
        let response =
            Message::from_vec(&answer_packet(&dns, &[0, 42, 1], false).await.unwrap()).unwrap();
        assert_eq!(response.metadata.id, 42);
        assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
        request.metadata.message_type = MessageType::Response;
        assert!(answer_packet(&dns, &request.to_vec().unwrap(), false)
            .await
            .is_none());
    }
}
