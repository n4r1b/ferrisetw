use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use windows::core::GUID;
use windows::Win32::System::Diagnostics::Etw;

use crate::native::etw_types::event_record::EventRecord;
use crate::provider::{Provider, ProviderFailure};
use crate::schema_locator::SchemaLocator;
use crate::trace::{CallbackFailure, CallbackSource, RealTimeTraceTrait, TraceKind};
use crate::EtwCallback;

pub(crate) type PanicPayload = Box<dyn Any + Send + 'static>;
type PendingFailure = (CallbackFailure, PanicPayload);

#[derive(Default)]
struct CallbackFailures(Mutex<Vec<CallbackFailure>>);

impl CallbackFailures {
    fn report(&self, pending: impl IntoIterator<Item = PendingFailure>) {
        for (failure, payload) in pending {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(failure);
            // A custom panic payload can itself panic when dropped. Deal with it after
            // delivering the event to the other callbacks and releasing all library locks.
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                std::mem::forget(payload);
            }
        }
    }

    fn take(&self) -> Vec<CallbackFailure> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

fn callback_failure(record: &EventRecord, source: CallbackSource) -> CallbackFailure {
    CallbackFailure {
        source,
        event_provider_guid: record.provider_id(),
        event_id: record.event_id(),
    }
}

pub(crate) struct CallbackSlot {
    callback: EtwCallback,
    disabled: bool,
}

impl CallbackSlot {
    pub(crate) fn new(callback: EtwCallback) -> Self {
        Self {
            callback,
            disabled: false,
        }
    }
}

pub(crate) fn invoke_callbacks(
    callbacks: &mut [CallbackSlot],
    record: &EventRecord,
    locator: &SchemaLocator,
    isolate_panics: bool,
) -> Vec<(usize, PanicPayload)> {
    let mut failures = Vec::new();
    for (index, slot) in callbacks.iter_mut().enumerate() {
        if !isolate_panics {
            (slot.callback)(record, locator);
        } else if !slot.disabled {
            // Catch inside the caller's lock so the panic does not poison the list.
            // A callback that may have left its captured state inconsistent is never retried.
            if let Err(payload) =
                catch_unwind(AssertUnwindSafe(|| (slot.callback)(record, locator)))
            {
                slot.disabled = true;
                failures.push((index, payload));
            }
        }
    }
    failures
}

fn invoke_trace_callbacks<'event>(
    callbacks: &RwLock<Vec<CallbackSlot>>,
    record: &'event EventRecord,
    locator: &SchemaLocator,
    isolate_panics: bool,
) -> impl Iterator<Item = PendingFailure> + 'event {
    let failures = callbacks.write().map_or_else(
        |_| Vec::new(),
        |mut callbacks| invoke_callbacks(&mut callbacks, record, locator, isolate_panics),
    );
    failures.into_iter().map(move |(callback_index, payload)| {
        (
            callback_failure(record, CallbackSource::Trace { callback_index }),
            payload,
        )
    })
}

/// Data used by callbacks when the trace is running
// NOTE: this structure is accessed in an unsafe block in a separate thread (see the `trace_callback_thunk` function)
//       Thus, this struct must not be mutated (outside of interior mutability and/or using Mutex and other synchronization mechanisms) when the associated trace is running.
#[derive(Debug)]
pub enum CallbackData {
    RealTime(RealTimeCallbackData),
    FromFile(CallbackDataFromFile),
}

#[derive(Debug, Default)]
struct ProviderRegistry {
    entries: Vec<(usize, Arc<Provider>)>,
    next_index: usize,
}

pub struct RealTimeCallbackData {
    /// Represents how many events have been handled so far
    events_handled: AtomicUsize,
    schema_locator: Arc<SchemaLocator>,
    /// List of Providers associated with the Trace. This also owns the callback closures and their state
    providers: RwLock<ProviderRegistry>,
    callbacks: RwLock<Vec<CallbackSlot>>,
    pub(crate) isolate_callback_panics: bool,
    failures: CallbackFailures,
    trace_kind: TraceKind,
}

pub struct CallbackDataFromFile {
    /// Represents how many events have been handled so far
    events_handled: AtomicUsize,
    schema_locator: Arc<SchemaLocator>,
    callbacks: RwLock<Vec<CallbackSlot>>,
    pub(crate) isolate_callback_panics: bool,
    failures: CallbackFailures,
}

impl CallbackData {
    pub fn on_event(&self, record: &EventRecord) {
        match self {
            CallbackData::RealTime(rt_cb) => rt_cb.on_event(record),
            CallbackData::FromFile(f_cb) => f_cb.on_event(record),
        }
    }

    pub fn events_handled(&self) -> usize {
        match self {
            CallbackData::RealTime(rt_cb) => rt_cb.events_handled(),
            CallbackData::FromFile(f_cb) => f_cb.events_handled(),
        }
    }

    pub fn take_callback_failures(&self) -> Vec<CallbackFailure> {
        match self {
            Self::RealTime(data) => data.take_callback_failures(),
            Self::FromFile(data) => data.failures.take(),
        }
    }
}

/// Whether an event was logged by a classic (MOF) provider.
///
/// Like krabsetw, this only looks at the event header, so that manifest and TraceLogging events
/// never need a schema lookup to be dispatched.
/// WPP events also carry a classic header, but are told apart by `EVENT_HEADER_FLAG_TRACE_MESSAGE`.
fn is_mof(flags: u16) -> bool {
    const CLASSIC_HEADER: u16 = Etw::EVENT_HEADER_FLAG_CLASSIC_HEADER as u16;
    const TRACE_MESSAGE: u16 = Etw::EVENT_HEADER_FLAG_TRACE_MESSAGE as u16;
    flags & CLASSIC_HEADER != 0 && flags & TRACE_MESSAGE == 0
}

impl std::fmt::Debug for RealTimeCallbackData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealTimeCallbackData")
            .field("events_handled", &self.events_handled)
            .field("schema_locator", &self.schema_locator)
            .field("providers", &self.providers)
            .field("trace_kind", &self.trace_kind)
            .finish_non_exhaustive()
    }
}
impl RealTimeCallbackData {
    pub fn set_schema_locator(&mut self, locator: Arc<SchemaLocator>) {
        self.schema_locator = locator;
    }

    pub fn new(trace_kind: TraceKind) -> Self {
        Self {
            events_handled: AtomicUsize::new(0),
            schema_locator: Arc::new(SchemaLocator::new()),
            providers: RwLock::new(ProviderRegistry::default()),
            callbacks: RwLock::new(Vec::new()),
            isolate_callback_panics: false,
            failures: CallbackFailures::default(),
            trace_kind,
        }
    }

    pub fn add_callback(&mut self, callback: EtwCallback) {
        if let Ok(callbacks) = self.callbacks.get_mut() {
            callbacks.push(CallbackSlot::new(callback));
        }
    }

    pub fn add_provider(&mut self, provider: Provider) {
        let registry = self
            .providers
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let index = registry.next_index;
        registry.next_index += 1;
        registry.entries.push((index, Arc::new(provider)));
    }

    pub fn providers(&self) -> Vec<Arc<Provider>> {
        self.providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .map(|(_, provider)| Arc::clone(provider))
            .collect()
    }

    /// Reserve a stable callback index before changing the native session.
    pub(crate) fn reserve_provider_index(&self, guid: GUID) -> Option<usize> {
        let mut registry = self
            .providers
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if registry
            .entries
            .iter()
            .any(|(_, provider)| provider.guid() == guid)
        {
            return None;
        }
        let index = registry.next_index;
        registry.next_index = index.checked_add(1)?;
        Some(index)
    }

    pub(crate) fn insert_provider(&self, index: usize, provider: Provider) -> Arc<Provider> {
        let provider = Arc::new(provider);
        self.providers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .push((index, Arc::clone(&provider)));
        provider
    }
    pub(crate) fn has_provider(&self, guid: GUID) -> bool {
        self.providers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .any(|(_, provider)| provider.guid() == guid)
    }

    pub(crate) fn remove_provider(&self, guid: GUID) {
        // Drop callback captures after releasing the registry lock.
        let removed = {
            let mut registry = self
                .providers
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let mut removed = Vec::new();
            let mut index = 0;
            while index < registry.entries.len() {
                if registry.entries[index].1.guid() == guid {
                    removed.push(registry.entries.remove(index));
                } else {
                    index += 1;
                }
            }
            removed
        };
        drop(removed);
    }

    /// How many events have been handled since this instance was created
    pub fn events_handled(&self) -> usize {
        self.events_handled.load(Ordering::Relaxed)
    }

    pub fn provider_flags<T: RealTimeTraceTrait>(&self) -> Etw::EVENT_TRACE_FLAG {
        Etw::EVENT_TRACE_FLAG(T::enable_flags(self.providers().iter().map(Arc::as_ref)))
    }

    pub fn on_event(&self, record: &EventRecord) {
        self.events_handled.fetch_add(1, Ordering::Relaxed);
        let trace_failures = invoke_trace_callbacks(
            &self.callbacks,
            record,
            &self.schema_locator,
            self.isolate_callback_panics,
        );
        let provider_failures = self.dispatch(record, |record| {
            self.schema_locator
                .event_schema(record)
                .ok()
                .map(|schema| schema.provider_guid())
        });
        self.failures
            .report(trace_failures.chain(provider_failures));
    }

    fn take_callback_failures(&self) -> Vec<CallbackFailure> {
        self.failures.take()
    }

    /// Invokes every provider registered for this event.
    ///
    /// A provider matches when its GUID is the one in the event header.
    /// For MOF events in user traces, the header holds the event class GUID rather than the provider GUID,
    /// so providers whose GUID is the provider GUID of the event schema (as given by `resolve_schema_provider`) match as well.
    /// Each matching provider is invoked once.
    fn dispatch(
        &self,
        record: &EventRecord,
        resolve_schema_provider: impl FnOnce(&EventRecord) -> Option<GUID>,
    ) -> Vec<PendingFailure> {
        let header_guid = record.provider_id();
        let schema_guid = if self.trace_kind == TraceKind::User && is_mof(record.event_flags()) {
            resolve_schema_provider(record)
        } else {
            None
        };

        // Keep the common single-provider case on the stack. Release the registry
        // lock before invoking user callbacks, including when several providers match.
        let (first, remaining) = {
            let registry = self
                .providers
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            let mut matching = registry
                .entries
                .iter()
                .filter(|(_, provider)| {
                    provider.guid() == header_guid || Some(provider.guid()) == schema_guid
                })
                .map(|(index, provider)| (*index, Arc::clone(provider)));
            let first = matching.next();
            (first, matching.collect::<Vec<_>>())
        };
        let mut failures = Vec::new();
        for (provider_index, prov) in first.into_iter().chain(remaining) {
            if self.trace_kind == TraceKind::Kernel
                && !prov.matches_kernel_event(record.process_id(), record.event_id())
            {
                continue;
            }
            failures.extend(
                prov.on_event(record, &self.schema_locator, self.isolate_callback_panics)
                    .into_iter()
                    .map(|failure| {
                        let (source, payload) = match failure {
                            ProviderFailure::Callback(callback_index, payload) => (
                                CallbackSource::Provider {
                                    provider_index,
                                    provider_guid: prov.guid(),
                                    callback_index,
                                },
                                payload,
                            ),
                            ProviderFailure::Predicate(predicate_index, payload) => (
                                CallbackSource::ProviderPredicate {
                                    provider_index,
                                    provider_guid: prov.guid(),
                                    predicate_index,
                                },
                                payload,
                            ),
                        };
                        (callback_failure(record, source), payload)
                    }),
            );
        }
        failures
    }
}

impl CallbackDataFromFile {
    pub fn set_schema_locator(&mut self, locator: Arc<SchemaLocator>) {
        self.schema_locator = locator;
    }

    pub fn new(callback: EtwCallback) -> Self {
        Self {
            events_handled: AtomicUsize::new(0),
            schema_locator: Arc::new(SchemaLocator::new()),
            callbacks: RwLock::new(vec![CallbackSlot::new(callback)]),
            isolate_callback_panics: false,
            failures: CallbackFailures::default(),
        }
    }

    pub fn add_callback(&mut self, callback: EtwCallback) {
        if let Ok(callbacks) = self.callbacks.get_mut() {
            callbacks.push(CallbackSlot::new(callback));
        }
    }

    /// How many events have been handled since this instance was created
    pub fn events_handled(&self) -> usize {
        self.events_handled.load(Ordering::Relaxed)
    }

    pub fn on_event(&self, record: &EventRecord) {
        self.events_handled.fetch_add(1, Ordering::Relaxed);
        self.failures.report(invoke_trace_callbacks(
            &self.callbacks,
            record,
            &self.schema_locator,
            self.isolate_callback_panics,
        ));
    }
}

impl std::fmt::Debug for CallbackDataFromFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackDataFromFile")
            .field("events_handled", &self.events_handled)
            .field("schema_locator", &self.schema_locator)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::Arc;
    use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER, EVENT_RECORD};

    const PROVIDER_A: GUID = GUID::from_u128(0x0a0a0a0a_0000_0000_0000_00000000000a);
    const PROVIDER_B: GUID = GUID::from_u128(0x0b0b0b0b_0000_0000_0000_00000000000b);
    const MOF_EVENT_CLASS: GUID = GUID::from_u128(0x0c0c0c0c_0000_0000_0000_00000000000c);

    const CLASSIC_HEADER: u16 = Etw::EVENT_HEADER_FLAG_CLASSIC_HEADER as u16;
    const TRACE_MESSAGE: u16 = Etw::EVENT_HEADER_FLAG_TRACE_MESSAGE as u16;
    const HEADER_64_BIT: u16 = Etw::EVENT_HEADER_FLAG_64_BIT_HEADER as u16;

    fn record(provider_id: GUID, flags: u16) -> EventRecord {
        EventRecord(EVENT_RECORD {
            EventHeader: EVENT_HEADER {
                ProviderId: provider_id,
                Flags: flags,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// Builds callback data with one provider per GUID, returning how many times each one was invoked
    fn callback_data(
        trace_kind: TraceKind,
        guids: &[GUID],
    ) -> (RealTimeCallbackData, Vec<Arc<AtomicUsize>>) {
        let mut data = RealTimeCallbackData::new(trace_kind);
        let mut counters = Vec::new();
        for guid in guids {
            let counter = Arc::new(AtomicUsize::new(0));
            let c = Arc::clone(&counter);
            data.add_provider(
                Provider::by_guid(*guid)
                    .add_callback(move |_, _| {
                        c.fetch_add(1, Ordering::Relaxed);
                    })
                    .build(),
            );
            counters.push(counter);
        }
        (data, counters)
    }

    fn counts(counters: &[Arc<AtomicUsize>]) -> Vec<usize> {
        counters.iter().map(|c| c.load(Ordering::Relaxed)).collect()
    }

    #[test]
    fn provider_predicates_gate_only_their_callbacks_on_both_trace_kinds() {
        for kind in [TraceKind::User, TraceKind::Kernel] {
            let mut data = RealTimeCallbackData::new(kind);
            let calls = Arc::new(AtomicUsize::new(0));
            let other = Arc::new(AtomicUsize::new(0));
            let trace = Arc::new(AtomicUsize::new(0));
            let (a, b, t) = (calls.clone(), other.clone(), trace.clone());
            data.add_callback(Box::new(move |_, _| {
                t.fetch_add(1, Ordering::Relaxed);
            }));
            data.add_provider(
                Provider::by_guid(PROVIDER_A)
                    .add_predicate(|event, _| event.event_id() >= 10)
                    .add_predicate(|event, _| event.event_id() % 2 == 0)
                    .add_callback(move |_, _| {
                        a.fetch_add(1, Ordering::Relaxed);
                    })
                    .build(),
            );
            data.add_provider(
                Provider::by_guid(PROVIDER_A)
                    .add_callback(move |_, _| {
                        b.fetch_add(1, Ordering::Relaxed);
                    })
                    .build(),
            );
            let mut event = record(PROVIDER_A, HEADER_64_BIT);
            for id in [8, 11, 12] {
                event.0.EventHeader.EventDescriptor.Id = id;
                data.on_event(&event);
            }
            assert_eq!(calls.load(Ordering::Relaxed), 1);
            assert_eq!(other.load(Ordering::Relaxed), 3);
            assert_eq!(trace.load(Ordering::Relaxed), 3);
        }
    }

    #[test]
    fn isolated_predicate_panic_blocks_its_provider_and_reports_source() {
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        data.isolate_callback_panics = true;
        let calls = Arc::new(AtomicUsize::new(0));
        let other = Arc::new(AtomicUsize::new(0));
        let (a, b) = (calls.clone(), other.clone());
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_predicate(|_, _| panic!("predicate failed"))
                .add_callback(move |_, _| {
                    a.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_callback(move |_, _| {
                    b.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        let event = record(PROVIDER_A, HEADER_64_BIT);
        data.on_event(&event);
        data.on_event(&event);
        let failures = data.take_callback_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].source,
            CallbackSource::ProviderPredicate {
                provider_index: 0,
                provider_guid: PROVIDER_A,
                predicate_index: 0,
            }
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(other.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn kernel_event_id_filter_gates_only_its_registration() {
        let mut data = RealTimeCallbackData::new(TraceKind::Kernel);
        let filtered = Arc::new(AtomicUsize::new(0));
        let all = Arc::new(AtomicUsize::new(0));
        let (f, a) = (filtered.clone(), all.clone());
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_filter(crate::provider::EventFilter::ByEventIds(vec![42, 43]))
                .add_filter(crate::provider::EventFilter::ByEventIds(vec![42, 44]))
                .add_callback(move |_, _| {
                    f.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_callback(move |_, _| {
                    a.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        let mut event = record(PROVIDER_A, HEADER_64_BIT);
        for id in [42, 43, 44, 45] {
            event.0.EventHeader.EventDescriptor.Id = id;
            data.on_event(&event);
        }
        assert_eq!(filtered.load(Ordering::Relaxed), 1);
        assert_eq!(all.load(Ordering::Relaxed), 4);
    }
    fn no_lookup(_: &EventRecord) -> Option<GUID> {
        panic!("the schema must not be looked up for this event")
    }

    #[test]
    fn removing_provider_does_not_invalidate_an_active_callback() {
        let entered = Arc::new(std::sync::Barrier::new(2));
        let released = Arc::new(std::sync::Barrier::new(2));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        let (entry, release, count) = (entered.clone(), released.clone(), calls.clone());
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_callback(move |_, _| {
                    count.fetch_add(1, Ordering::Relaxed);
                    entry.wait();
                    release.wait();
                })
                .build(),
        );
        let data = Arc::new(data);
        let worker = data.clone();
        let thread =
            std::thread::spawn(move || worker.on_event(&record(PROVIDER_A, HEADER_64_BIT)));
        entered.wait();
        data.remove_provider(PROVIDER_A);
        assert!(!data.has_provider(PROVIDER_A));
        released.wait();
        thread.join().unwrap();
        data.on_event(&record(PROVIDER_A, HEADER_64_BIT));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn provider_indices_are_not_reused_after_removal() {
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        data.isolate_callback_panics = true;
        data.add_provider(Provider::by_guid(PROVIDER_A).build());
        data.add_provider(
            Provider::by_guid(PROVIDER_B)
                .add_callback(|_, _| panic!("test"))
                .build(),
        );
        data.remove_provider(PROVIDER_A);
        let index = data.reserve_provider_index(PROVIDER_A).unwrap();
        assert_eq!(index, 2);
        data.insert_provider(index, Provider::by_guid(PROVIDER_A).build());
        data.on_event(&record(PROVIDER_B, HEADER_64_BIT));
        assert!(matches!(
            data.take_callback_failures()[0].source,
            CallbackSource::Provider {
                provider_index: 1,
                ..
            }
        ));
        assert!(data.reserve_provider_index(PROVIDER_A).is_none());
    }

    #[test]
    fn file_callback_failure_disables_only_that_registration() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observe = |index| {
            let calls = Arc::clone(&calls);
            move |record: &EventRecord, _: &SchemaLocator| {
                calls.lock().unwrap().push((record.event_id(), index));
            }
        };
        let first = observe(0);
        let mut data = CallbackDataFromFile::new(Box::new(move |event, schema| {
            first(event, schema);
            panic!("file callback panic");
        }));
        data.add_callback(Box::new(observe(1)));
        data.isolate_callback_panics = true;
        let data = CallbackData::FromFile(data);

        let mut event = record(PROVIDER_A, HEADER_64_BIT);
        event.0.EventHeader.EventDescriptor.Id = 11;
        data.on_event(&event);
        assert_eq!(
            data.take_callback_failures(),
            [CallbackFailure {
                source: CallbackSource::Trace { callback_index: 0 },
                event_provider_guid: PROVIDER_A,
                event_id: 11,
            }]
        );
        event.0.EventHeader.EventDescriptor.Id = 12;
        data.on_event(&event);
        assert_eq!(*calls.lock().unwrap(), [(11, 0), (11, 1), (12, 1)]);
        assert!(data.take_callback_failures().is_empty());
        assert_eq!(data.events_handled(), 2);
    }

    #[test]
    fn opt_in_disables_only_the_panicking_callbacks_on_both_trace_kinds() {
        use crate::trace::{KernelTrace, UserTrace};

        for mut data in [
            UserTrace::new().isolate_callback_panics().rt_callback_data,
            KernelTrace::new()
                .isolate_callback_panics()
                .rt_callback_data,
        ] {
            let observed = Arc::new(Mutex::new(Vec::new()));
            let observe = |index| {
                let observed = Arc::clone(&observed);
                move |record: &EventRecord, _: &SchemaLocator| {
                    observed.lock().unwrap().push((record.event_id(), index));
                }
            };
            let first = observe(0);
            data.add_callback(Box::new(move |record, schema| {
                first(record, schema);
                panic!("trace callback panic");
            }));
            data.add_callback(Box::new(observe(1)));
            let provider_first = observe(2);
            data.add_provider(
                Provider::by_guid(PROVIDER_A)
                    .add_callback(move |record, schema| {
                        provider_first(record, schema);
                        panic!("provider callback panic");
                    })
                    .add_callback(observe(3))
                    .build(),
            );
            data.add_provider(
                Provider::by_guid(PROVIDER_A)
                    .add_callback(observe(4))
                    .build(),
            );

            let mut event = record(PROVIDER_A, HEADER_64_BIT);
            event.0.EventHeader.EventDescriptor.Id = 11;
            data.on_event(&event);
            let failures = data.take_callback_failures();
            assert_eq!(failures.len(), 2);
            assert_eq!(
                failures[0].source,
                CallbackSource::Trace { callback_index: 0 }
            );
            assert_eq!(
                failures[1].source,
                CallbackSource::Provider {
                    provider_index: 0,
                    provider_guid: PROVIDER_A,
                    callback_index: 0,
                }
            );
            assert!(
                failures
                    .iter()
                    .all(|failure| failure.event_provider_guid == PROVIDER_A
                        && failure.event_id == 11)
            );

            event.0.EventHeader.EventDescriptor.Id = 12;
            data.on_event(&event);
            assert_eq!(
                *observed.lock().unwrap(),
                [
                    (11, 0),
                    (11, 1),
                    (11, 2),
                    (11, 3),
                    (11, 4),
                    (12, 1),
                    (12, 3),
                    (12, 4)
                ]
            );
            assert!(data.take_callback_failures().is_empty());
        }
    }

    #[test]
    fn panic_isolation_handles_a_panicking_payload_destructor() {
        struct PanicOnDrop;
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("panic payload destructor");
            }
        }

        let mut data = RealTimeCallbackData::new(TraceKind::User);
        data.isolate_callback_panics = true;
        data.add_callback(Box::new(|_, _| std::panic::panic_any(PanicOnDrop)));
        let calls = Arc::new(AtomicUsize::new(0));
        let later = Arc::clone(&calls);
        data.add_callback(Box::new(move |_, _| {
            later.fetch_add(1, Ordering::Relaxed);
        }));

        data.on_event(&record(PROVIDER_A, HEADER_64_BIT));
        data.on_event(&record(PROVIDER_A, HEADER_64_BIT));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(data.take_callback_failures().len(), 1);
    }

    #[test]
    fn callback_panic_still_propagates_to_the_etw_guard_by_default() {
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        data.add_callback(Box::new(|_, _| panic!("legacy callback panic")));
        let result = catch_unwind(AssertUnwindSafe(|| {
            data.on_event(&record(PROVIDER_A, HEADER_64_BIT))
        }));
        assert!(result.is_err());
        assert!(data.take_callback_failures().is_empty());
    }

    #[test]
    fn general_callbacks_receive_unknown_and_known_providers_before_specific_callbacks() {
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        for number in [1, 2] {
            let calls = calls.clone();
            data.add_callback(Box::new(move |record, _| {
                calls.lock().unwrap().push((record.provider_id(), number));
            }));
        }
        let provider_calls = calls.clone();
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_callback(move |record, _| {
                    provider_calls
                        .lock()
                        .unwrap()
                        .push((record.provider_id(), 3));
                })
                .build(),
        );
        data.on_event(&record(PROVIDER_B, HEADER_64_BIT));
        data.on_event(&record(PROVIDER_A, HEADER_64_BIT));
        assert_eq!(data.events_handled(), 2);
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                (PROVIDER_B, 1),
                (PROVIDER_B, 2),
                (PROVIDER_A, 1),
                (PROVIDER_A, 2),
                (PROVIDER_A, 3)
            ]
        );
    }

    #[test]
    fn general_callback_works_without_any_registered_providers() {
        let mut data = RealTimeCallbackData::new(TraceKind::User);
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        data.add_callback(Box::new(move |_, _| {
            observed.fetch_add(1, Ordering::Relaxed);
        }));
        data.on_event(&record(PROVIDER_B, HEADER_64_BIT));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert_eq!(data.events_handled(), 1);
    }
    #[test]
    fn mof_classification() {
        assert!(is_mof(CLASSIC_HEADER));
        assert!(is_mof(CLASSIC_HEADER | HEADER_64_BIT));
        assert!(!is_mof(0));
        assert!(!is_mof(HEADER_64_BIT));
        assert!(!is_mof(CLASSIC_HEADER | TRACE_MESSAGE));
    }

    #[test]
    fn all_registrations_of_a_guid_receive_manifest_events() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_A]);
        data.dispatch(&record(PROVIDER_A, HEADER_64_BIT), no_lookup);
        assert_eq!(counts(&counters), [1, 1]);
    }

    #[test]
    fn all_registrations_of_a_guid_receive_mof_events() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_A]);
        data.dispatch(&record(MOF_EVENT_CLASS, CLASSIC_HEADER), |_| {
            Some(PROVIDER_A)
        });
        assert_eq!(counts(&counters), [1, 1]);
    }

    #[test]
    fn mof_event_is_routed_by_schema_provider_guid() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_B]);
        data.dispatch(&record(MOF_EVENT_CLASS, CLASSIC_HEADER), |_| {
            Some(PROVIDER_A)
        });
        assert_eq!(counts(&counters), [1, 0]);
    }

    #[test]
    fn non_mof_events_are_routed_by_header_without_schema_lookup() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_B]);
        // Manifest-based and TraceLogging events alike have no classic header
        data.dispatch(&record(PROVIDER_A, 0), no_lookup);
        data.dispatch(&record(PROVIDER_A, HEADER_64_BIT), no_lookup);
        // WPP events have a classic header, but are not MOF events
        data.dispatch(
            &record(PROVIDER_B, CLASSIC_HEADER | TRACE_MESSAGE),
            no_lookup,
        );
        assert_eq!(counts(&counters), [2, 1]);
    }

    #[test]
    fn mof_event_falls_back_to_header_when_schema_lookup_fails() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_B]);
        let lookups = Cell::new(0);
        let failed_lookup = |_: &EventRecord| {
            lookups.set(lookups.get() + 1);
            None
        };
        data.dispatch(&record(PROVIDER_A, CLASSIC_HEADER), failed_lookup);
        data.dispatch(&record(MOF_EVENT_CLASS, CLASSIC_HEADER), failed_lookup);
        assert_eq!(lookups.get(), 2);
        assert_eq!(counts(&counters), [1, 0]);
    }

    #[test]
    fn mof_event_reaches_both_header_and_schema_providers() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_B]);
        data.dispatch(&record(PROVIDER_A, CLASSIC_HEADER), |_| Some(PROVIDER_B));
        assert_eq!(counts(&counters), [1, 1]);
    }

    #[test]
    fn mof_event_matching_header_and_schema_is_delivered_once() {
        let (data, counters) = callback_data(TraceKind::User, &[PROVIDER_A, PROVIDER_B]);
        data.dispatch(&record(PROVIDER_A, CLASSIC_HEADER), |_| Some(PROVIDER_A));
        assert_eq!(counts(&counters), [1, 0]);
    }

    #[test]
    fn kernel_events_are_routed_by_header_without_schema_lookup() {
        let (data, counters) = callback_data(TraceKind::Kernel, &[PROVIDER_A, PROVIDER_B]);
        data.dispatch(&record(PROVIDER_A, CLASSIC_HEADER), no_lookup);
        data.dispatch(&record(MOF_EVENT_CLASS, CLASSIC_HEADER), no_lookup);
        assert_eq!(counts(&counters), [1, 0]);
    }

    #[test]
    fn kernel_pid_filter_uses_header_and_is_scoped_to_registration() {
        let mut data = RealTimeCallbackData::new(TraceKind::Kernel);
        let filtered = Arc::new(AtomicUsize::new(0));
        let unfiltered = Arc::new(AtomicUsize::new(0));
        let filtered_count = Arc::clone(&filtered);
        let unfiltered_count = Arc::clone(&unfiltered);
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_filter(crate::provider::EventFilter::ByPids(vec![42]))
                .add_callback(move |_, _| {
                    filtered_count.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        data.add_provider(
            Provider::by_guid(PROVIDER_A)
                .add_callback(move |_, _| {
                    unfiltered_count.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        );
        let mut event = record(PROVIDER_A, CLASSIC_HEADER);
        event.0.EventHeader.ProcessId = 42;
        data.dispatch(&event, no_lookup);
        event.0.EventHeader.ProcessId = 43;
        data.dispatch(&event, no_lookup);
        assert_eq!(filtered.load(Ordering::Relaxed), 1);
        assert_eq!(unfiltered.load(Ordering::Relaxed), 2);
    }
}
