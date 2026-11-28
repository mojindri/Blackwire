//! Isolated diagnostic template; never included by the production workspace.
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io,
    io::IoSliceMut,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

#[derive(Debug)]
pub(super) struct PacketPacer {
    inner: Arc<dyn AsyncUdpSocket>,
    next: Mutex<Option<Instant>>,
    spacing: Duration,
}
impl PacketPacer {
    pub(super) fn new(inner: Arc<dyn AsyncUdpSocket>, spacing: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner,
            next: Mutex::new(None),
            spacing,
        })
    }
}
#[derive(Debug)]
struct PacerPoller {
    socket: Arc<PacketPacer>,
    inner: Pin<Box<dyn UdpPoller>>,
    timer: Pin<Box<Sleep>>,
}
impl UdpPoller for PacerPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let next = *self.socket.next.lock().unwrap();
        if let Some(next) = next {
            if Instant::now() < next {
                self.timer.as_mut().reset(next);
                if self.timer.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
        }
        self.inner.as_mut().poll_writable(cx)
    }
}
impl AsyncUdpSocket for PacketPacer {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PacerPoller {
            inner: self.inner.clone().create_io_poller(),
            socket: self,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut next = self.next.lock().unwrap();
        if next.is_some_and(|next| Instant::now() < next) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if transmit
            .segment_size
            .is_some_and(|size| transmit.contents.len() > size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostic pacer requires one UDP datagram",
            ));
        }
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        self.inner.try_send(transmit)?;
        *next = Some(Instant::now() + self.spacing);
        let hash: String = Sha256::digest(transmit.contents)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        eprintln!("BW_SOCKET {{\"stage\":\"packet_sent\",\"hash\":\"{hash}\",\"bytes\":{},\"time_ns\":{time}}}", transmit.contents.len());
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[derive(Debug, Default)]
    struct FakeSocket {
        blocked_once: AtomicBool,
        sends: AtomicUsize,
    }
    #[derive(Debug)]
    struct ReadyPoller;
    impl UdpPoller for ReadyPoller {
        fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncUdpSocket for FakeSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }
        fn try_send(&self, _: &Transmit<'_>) -> io::Result<()> {
            if self.blocked_once.swap(false, Ordering::Relaxed) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sends.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn poll_recv(
            &self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:1".parse().unwrap())
        }
    }
    fn transmit() -> Transmit<'static> {
        Transmit {
            destination: "127.0.0.1:2".parse().unwrap(),
            contents: b"encrypted",
            ecn: None,
            segment_size: None,
            src_ip: None,
        }
    }
    #[tokio::test]
    async fn cancelled_poller_does_not_lose_timer_wakeup() {
        let inner = Arc::new(FakeSocket::default());
        let socket = PacketPacer::new(inner.clone(), Duration::from_millis(10));
        socket.try_send(&transmit()).unwrap();
        assert_eq!(
            socket.try_send(&transmit()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut poller = socket.clone().create_io_poller();
        assert!(
            futures::poll!(std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)))
                .is_pending()
        );
        drop(poller);
        let mut replacement = socket.clone().create_io_poller();
        tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| replacement.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        socket.try_send(&transmit()).unwrap();
        assert_eq!(inner.sends.load(Ordering::Relaxed), 2);
    }
    #[tokio::test]
    async fn failed_send_does_not_advance_spacing_and_gso_is_rejected() {
        let inner = Arc::new(FakeSocket::default());
        inner.blocked_once.store(true, Ordering::Relaxed);
        let socket = PacketPacer::new(inner.clone(), Duration::from_secs(1));
        assert_eq!(
            socket.try_send(&transmit()).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(socket.next.lock().unwrap().is_none());
        let mut batch = transmit();
        batch.segment_size = Some(1);
        assert_eq!(
            socket.try_send(&batch).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(socket.next.lock().unwrap().is_none());
        socket.try_send(&transmit()).unwrap();
        assert_eq!(inner.sends.load(Ordering::Relaxed), 1);
    }
}
