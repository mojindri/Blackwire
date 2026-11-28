//! Optional in-process counter recorder for the isolated probe only.
use metrics::{
    Counter, CounterFn, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

#[derive(Default)]
struct Value(AtomicU64);
impl CounterFn for Value {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }
    fn absolute(&self, value: u64) {
        self.0.fetch_max(value, Ordering::Relaxed);
    }
}
#[derive(Clone, Default)]
pub struct Counters(Arc<Mutex<BTreeMap<String, Arc<Value>>>>);
impl Counters {
    pub fn snapshot(&self) -> BTreeMap<String, u64> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.0.load(Ordering::Relaxed)))
            .collect()
    }
}
impl Recorder for Counters {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        if key.name() == "blackwire_udp_fragment_expirations_total" {
            let value = Arc::clone(
                self.0
                    .lock()
                    .unwrap()
                    .entry("fragment_expired".into())
                    .or_default(),
            );
            return Counter::from_arc(value);
        }
        if key.name() == "blackwire_tuic_udp_events_total" {
            if let Some(event) = key.labels().find(|label| label.key() == "event") {
                let value = Arc::clone(
                    self.0
                        .lock()
                        .unwrap()
                        .entry(event.value().into())
                        .or_default(),
                );
                return Counter::from_arc(value);
            }
        }
        Counter::noop()
    }
    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }
    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}
