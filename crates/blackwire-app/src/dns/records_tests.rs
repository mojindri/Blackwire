use super::*;
use hickory_resolver::proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        rdata::{A, TXT},
        Name, RData, Record, RecordType,
    },
};
use std::time::Duration;
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
#[tokio::test]
async fn generic_dns_uses_shared_upstreams_preserves_codes_ttls_and_fakeip_policy() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (tx, mut queries) = tokio::sync::mpsc::unbounded_channel();
    let _task = Task(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut message = Message::from_vec(&buffer[..n]).unwrap();
            assert!(message.additionals.is_empty());
            let query = message.queries[0].clone();
            tx.send(query.clone()).unwrap();
            message.metadata.message_type = MessageType::Response;
            message.metadata.recursion_available = true;
            message.metadata.authentic_data = true; // Listener must not assert this.
            message.metadata.response_code = match query.name().to_utf8().as_str() {
                "nx.test." => ResponseCode::NXDomain,
                "refused.test." => ResponseCode::Refused,
                "servfail.test." => ResponseCode::ServFail,
                _ => ResponseCode::NoError,
            };
            if message.metadata.response_code == ResponseCode::NoError {
                let data = if query.query_type() == RecordType::TXT {
                    RData::TXT(TXT::new(vec!["forwarded".into()]))
                } else {
                    RData::A(A("192.0.2.8".parse().unwrap()))
                };
                message.add_answer(Record::from_rdata(query.name().clone(), 37, data));
            }
            socket
                .send_to(&message.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    }));
    let dns = DnsModule::new_with_fallback(
        DnsModuleConfig {
            servers: vec![format!("udp://{address}")],
            fake_ip_enabled: true,
            ..Default::default()
        },
        DnsFallbackPolicy::STRICT,
    )
    .await
    .unwrap();
    async fn ask(dns: &DnsModule, name: &str, kind: RecordType) -> Message {
        let mut request = Message::new(123, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(Name::from_utf8(name).unwrap(), kind));
        let bytes = tokio::time::timeout(
            Duration::from_secs(2),
            super::listener::answer_packet(dns, &request.to_vec().unwrap(), false),
        )
        .await
        .unwrap()
        .unwrap();
        let response = Message::from_vec(&bytes).unwrap();
        assert_eq!(response.metadata.id, 123);
        assert!(!response.metadata.authentic_data);
        response
    }
    let txt = ask(&dns, "records.test.", RecordType::TXT).await;
    assert_eq!(txt.metadata.response_code, ResponseCode::NoError);
    assert_eq!(txt.answers[0].ttl, 37);
    assert!(matches!(txt.answers[0].data, RData::TXT(_)));
    assert_eq!(queries.recv().await.unwrap().query_type(), RecordType::TXT);
    // Address interception still allocates without an upstream query.
    let synthetic = ask(&dns, "fake.test.", RecordType::A).await;
    assert_eq!(synthetic.answers.len(), 1);
    assert!(queries.try_recv().is_err());
    for (name, code) in [
        ("nx.test.", ResponseCode::NXDomain),
        ("refused.test.", ResponseCode::Refused),
        ("servfail.test.", ResponseCode::ServFail),
    ] {
        let response = ask(&dns, name, RecordType::TXT).await;
        assert_eq!(response.metadata.response_code, code);
        loop {
            if queries.recv().await.unwrap().name().to_utf8() == name {
                break;
            }
        }
    }
    while queries.try_recv().is_ok() {}
    let transfer = ask(&dns, "records.test.", RecordType::AXFR).await;
    assert_eq!(transfer.metadata.response_code, ResponseCode::Refused);
    assert!(queries.try_recv().is_err());
}
