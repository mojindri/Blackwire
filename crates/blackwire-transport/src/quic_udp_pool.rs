//! Endpoint reservations retained through QUIC cancellation and draining.
use quinn::Endpoint;
use std::sync::Arc;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

struct RetiredEndpoint {
    endpoint: Endpoint,
    _permit: OwnedSemaphorePermit,
}
struct Reaper {
    sender: mpsc::Sender<RetiredEndpoint>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Reaper {
    fn drop(&mut self) {
        self.task.abort();
    }
}
pub(crate) struct EndpointBudget {
    slots: Arc<Semaphore>,
    reaper: std::sync::Mutex<Option<Reaper>>,
    capacity: usize,
}
impl EndpointBudget {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(capacity)),
            reaper: std::sync::Mutex::new(None),
            capacity,
        }
    }
    pub(crate) fn reserve(&self) -> Result<OwnedSemaphorePermit, blackwire_common::ProxyError> {
        Arc::clone(&self.slots).try_acquire_owned().map_err(|_| {
            blackwire_common::ProxyError::Transport(
                "UDP endpoint capacity reached (including draining endpoints)".into(),
            )
        })
    }
    pub(crate) fn own(
        self: &Arc<Self>,
        endpoint: Endpoint,
        permit: OwnedSemaphorePermit,
    ) -> EndpointOwner {
        EndpointOwner {
            endpoint,
            permit: Some(permit),
            retired: self.sender(),
            _budget: Arc::clone(self),
        }
    }
    pub(crate) fn available(&self) -> usize {
        self.slots.available_permits()
    }
    fn sender(&self) -> mpsc::Sender<RetiredEndpoint> {
        let mut guard = self.reaper.lock().unwrap();
        let reaper = guard.get_or_insert_with(|| {
            let (sender, mut receiver) = mpsc::channel::<RetiredEndpoint>(self.capacity);
            let task = tokio::spawn(async move {
                let mut drains = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        Some(_) = drains.join_next(), if !drains.is_empty() => {},
                        endpoint = receiver.recv() => {
                            let Some(retired) = endpoint else { break };
                            drains.spawn(async move {
                                retired.endpoint.wait_idle().await;
                                drop(retired);
                            });
                        }
                    }
                }
                drains.shutdown().await;
            });
            Reaper { sender, task }
        });
        reaper.sender.clone()
    }
}
pub(crate) struct EndpointOwner {
    pub(crate) endpoint: Endpoint,
    permit: Option<OwnedSemaphorePermit>,
    retired: mpsc::Sender<RetiredEndpoint>,
    _budget: Arc<EndpointBudget>,
}
impl Drop for EndpointOwner {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"UDP endpoint closed");
        if let Some(permit) = self.permit.take() {
            // Hold the admission slot through Quinn's draining period, including
            // canceled handshakes. Eight slots also bound queued/reaping endpoints.
            if self
                .retired
                .try_send(RetiredEndpoint {
                    endpoint: self.endpoint.clone(),
                    _permit: permit,
                })
                .is_err()
            {
                metrics::counter!("blackwire_quic_udp_pool_events_total", "event" => "endpoint_reaper_closed").increment(1);
            }
        }
    }
}
