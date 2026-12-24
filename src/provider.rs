//! ETW Providers abstraction.
//!
//! Provides an abstraction over an [ETW Provider](https://docs.microsoft.com/en-us/windows/win32/etw/about-event-tracing#providers)
use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh;
use crate::schema_locator::SchemaLocator;
use crate::trace::callback_data::{invoke_callbacks, CallbackSlot, PanicPayload};
use std::panic::{catch_unwind, AssertUnwindSafe};

use std::sync::{Arc, PoisonError, RwLock};
use windows::core::GUID;

pub(crate) mod event_filter;
pub use event_filter::EventFilter;

pub mod kernel_providers;
mod trace_flags;
pub use trace_flags::TraceFlags;

/// Provider module errors
#[derive(Debug)]
pub enum ProviderError {
    /// Wrapper over the legacy provider lookup error.
    ComProvider(crate::native::PlaError),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ComProvider(error) => write!(f, "provider lookup failed: {error}"),
        }
    }
}

impl std::error::Error for ProviderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ComProvider(error) => Some(error),
        }
    }
}

impl From<crate::native::PlaError> for ProviderError {
    fn from(err: crate::native::PlaError) -> Self {
        ProviderError::ComProvider(err)
    }
}

type Predicate = Box<dyn FnMut(&EventRecord, &SchemaLocator) -> bool + Send + Sync + 'static>;

struct PredicateSlot {
    predicate: Predicate,
    disabled: bool,
}

pub(crate) enum ProviderFailure {
    Predicate(usize, PanicPayload),
    Callback(usize, PanicPayload),
}

/// Describes an ETW Provider to use, along with its options
pub struct Provider {
    /// Provider GUID
    guid: GUID,
    /// Provider Any keyword
    any: u64,
    /// Provider All keyword
    all: u64,
    /// Provider level flag
    level: u8,
    /// Provider trace flags
    ///
    /// Used as `EnableParameters.EnableProperty` when starting the trace (using [EnableTraceEx2](https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2))
    trace_flags: TraceFlags,
    /// Provider kernel flags, only apply to KernelProvider
    kernel_flags: u32,
    /// Provider kernel group mask, only apply to KernelProvider
    kernel_group_mask: u32,
    /// Provider filters
    filters: Vec<EventFilter>,
    /// Callbacks that will receive events from this Provider
    callbacks: Arc<RwLock<Vec<CallbackSlot>>>,
    predicates: Option<RwLock<Vec<PredicateSlot>>>,
}

/// A Builder for a `Provider`
///
/// See [`Provider`] for various functions that create `ProviderBuilder`s.
pub struct ProviderBuilder {
    guid: GUID,
    any: u64,
    all: u64,
    level: u8,
    trace_flags: TraceFlags,
    kernel_flags: u32,
    kernel_group_mask: u32,
    filters: Vec<EventFilter>,
    callbacks: Arc<RwLock<Vec<CallbackSlot>>>,
    predicates: Vec<PredicateSlot>,
}

impl std::fmt::Debug for ProviderBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderBuilder")
            .field("guid", &self.guid)
            .field("any", &self.any)
            .field("all", &self.all)
            .field("level", &self.level)
            .field("trace_flags", &self.trace_flags)
            .field("kernel_flags", &self.kernel_flags)
            .field("kernel_group_mask", &self.kernel_group_mask)
            .field("filters", &self.filters)
            .field(
                "n_callbacks",
                &self
                    .callbacks
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

// Create builders
impl Provider {
    /// Create a Provider defined by its GUID
    ///
    /// Pass either a `GUID` or a `u128` value.
    pub fn by_guid<G: Into<GUID>>(guid: G) -> ProviderBuilder {
        ProviderBuilder {
            guid: guid.into(),
            any: 0,
            all: 0,
            level: 5,
            trace_flags: TraceFlags::empty(),
            kernel_flags: 0,
            kernel_group_mask: 0,
            filters: Vec::new(),
            callbacks: Arc::new(RwLock::new(Vec::new())),
            predicates: Vec::new(),
        }
    }

    /// Create a Kernel Provider
    ///
    /// You can pass either a KernelProvider you have created yourself, or one of the standard providers from [`crate::provider::kernel_providers`].
    pub fn kernel(kernel_provider: &kernel_providers::KernelProvider) -> ProviderBuilder {
        let mut builder = Self::by_guid(kernel_provider.guid);
        builder.kernel_flags = kernel_provider.flags;
        builder
    }

    /// Create a Kernel Provider that is enabled by a group mask
    ///
    /// See [`crate::provider::kernel_providers::KernelGroupMaskProvider`] and [`ProviderBuilder::kernel_group_mask`].
    pub fn kernel_with_group_mask(
        kernel_provider: &kernel_providers::KernelGroupMaskProvider,
    ) -> ProviderBuilder {
        Self::by_guid(kernel_provider.guid).kernel_group_mask(kernel_provider.group_mask)
    }

    /// Create a Provider defined by its name.
    ///
    /// This function will look for the Provider GUID using the event tracing
    /// [trace data helper (TDH) header](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhenumerateproviders).
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::Provider;
    /// let my_provider = Provider::by_name("Microsoft-Windows-WinINet").unwrap().build();
    /// ```
    pub fn by_name(name: &str) -> Result<ProviderBuilder, crate::native::PlaError> {
        let guid = tdh::get_provider_guid(name)
            .map_err(crate::native::PlaError::from)?
            .ok_or(crate::native::PlaError::NotFound)?;
        Ok(Self::by_guid(guid))
    }
}

// Actually use the Provider
impl Provider {
    pub fn guid(&self) -> GUID {
        self.guid
    }
    pub fn any(&self) -> u64 {
        self.any
    }
    pub fn all(&self) -> u64 {
        self.all
    }
    pub fn level(&self) -> u8 {
        self.level
    }
    pub fn trace_flags(&self) -> TraceFlags {
        self.trace_flags
    }
    pub fn kernel_flags(&self) -> u32 {
        self.kernel_flags
    }
    pub fn kernel_group_mask(&self) -> u32 {
        self.kernel_group_mask
    }
    pub fn filters(&self) -> &[EventFilter] {
        &self.filters
    }

    /// Whether enabling either registration produces the same native configuration.
    pub(crate) fn same_user_enablement(&self, other: &Self) -> bool {
        self.guid == other.guid
            && self.any == other.any
            && self.all == other.all
            && self.level == other.level
            && self.trace_flags == other.trace_flags
            && matches!(
                (
                    event_filter::normalize_native_filters(&self.filters),
                    event_filter::normalize_native_filters(&other.filters),
                ),
                (Ok(left), Ok(right)) if left == right
            )
    }

    /// Match event-header filters for kernel trace callback delivery.
    pub(crate) fn matches_kernel_event(&self, process_id: u32, event_id: u16) -> bool {
        self.filters.iter().all(|filter| match filter {
            EventFilter::ByPids(pids) => pids.iter().any(|pid| u32::from(*pid) == process_id),
            EventFilter::ByProcessIds(pids) => pids.contains(&process_id),
            EventFilter::ByEventIds(ids) => ids.contains(&event_id),
        })
    }

    pub(crate) fn on_event(
        &self,
        record: &EventRecord,
        locator: &SchemaLocator,
        isolate_panics: bool,
    ) -> Vec<ProviderFailure> {
        if let Some(predicates) = &self.predicates {
            let Ok(mut predicates) = predicates.write() else {
                return Vec::new();
            };
            for (index, slot) in predicates.iter_mut().enumerate() {
                // A failed predicate must never allow subsequent events through.
                if slot.disabled {
                    return Vec::new();
                }
                let matches = if isolate_panics {
                    match catch_unwind(AssertUnwindSafe(|| (slot.predicate)(record, locator))) {
                        Ok(matches) => matches,
                        Err(payload) => {
                            slot.disabled = true;
                            return vec![ProviderFailure::Predicate(index, payload)];
                        }
                    }
                } else {
                    (slot.predicate)(record, locator)
                };
                if !matches {
                    return Vec::new();
                }
            }
        }
        self.callbacks.write().map_or_else(
            |_| Vec::new(),
            |mut callbacks| {
                invoke_callbacks(&mut callbacks, record, locator, isolate_panics)
                    .into_iter()
                    .map(|(index, payload)| ProviderFailure::Callback(index, payload))
                    .collect()
            },
        )
    }
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("guid", &self.guid)
            .field("any", &self.any)
            .field("all", &self.all)
            .field("level", &self.level)
            .field("trace_flags", &self.trace_flags)
            .field("kernel_flags", &self.kernel_flags)
            .field("kernel_group_mask", &self.kernel_group_mask)
            .field("filters", &self.filters)
            .field(
                "callbacks",
                &self
                    .callbacks
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

impl ProviderBuilder {
    /// Set the `any` flag in the Provider instance
    /// [More info](https://docs.microsoft.com/en-us/message-analyzer/system-etw-provider-event-keyword-level-settings#filtering-with-system-etw-provider-event-keywords-and-levels)
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::Provider;
    /// # use windows::core::GUID;
    /// let my_provider = Provider::by_guid(GUID::from_u128(0x1edeee530afe4609b846d8c0b2075b1f)).any(0xf0010000000003ff).build();
    /// ```
    pub fn any(mut self, any: u64) -> Self {
        self.any = any;
        self
    }

    /// Set the `all` flag in the Provider instance
    /// [More info](https://docs.microsoft.com/en-us/message-analyzer/system-etw-provider-event-keyword-level-settings#filtering-with-system-etw-provider-event-keywords-and-levels)
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::Provider;
    /// # use windows::core::GUID;
    /// let my_provider = Provider::by_guid(GUID::from_u128(0x1edeee530afe4609b846d8c0b2075b1f)).all(0x4000000000000000).build();
    /// ```
    pub fn all(mut self, all: u64) -> Self {
        self.all = all;
        self
    }

    /// Set the `level` flag in the Provider instance
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::{Provider};
    /// # use windows::core::GUID;
    /// // LogAlways (0x0)
    /// // Critical (0x1)
    /// // Error (0x2)
    /// // Warning (0x3)
    /// // Information (0x4)
    /// // Verbose (0x5)
    /// let my_provider = Provider::by_guid(GUID::from_u128(0x1edeee530afe4609b846d8c0b2075b1f)).level(0x5).build();
    /// ```
    pub fn level(mut self, level: u8) -> Self {
        self.level = level;
        self
    }

    /// Set the `trace_flags` flag in the Provider instance
    /// [More info](https://docs.microsoft.com/en-us/windows-hardware/drivers/devtest/trace-flags)
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::{Provider, TraceFlags};
    /// # use windows::core::GUID;
    /// let my_provider = Provider::by_guid(GUID::from_u128(0x1edeee530afe4609b846d8c0b2075b1f)).trace_flags(TraceFlags::EVENT_ENABLE_PROPERTY_SID).build();
    /// ```
    pub fn trace_flags(mut self, trace_flags: TraceFlags) -> Self {
        self.trace_flags = trace_flags;
        self
    }

    /// Set the kernel group mask (a `PERFINFO_MASK`) of a kernel Provider
    ///
    /// Some kernel events cannot be enabled with [`kernel_providers::KernelProvider::flags`] (`EnableFlags`),
    /// but need a bit in one of the extended group masks. The top 3 bits of `group_mask` are the index
    /// of the mask, the other bits are the groups to enable in it.
    /// To enable groups from several masks, enable several Providers.
    ///
    /// When a kernel trace has at least one Provider with a group mask, starting it calls
    /// `TraceSetInformation(TraceSystemTraceEnableFlagsInfo)`, which requires Windows 8 or later.
    /// This has no effect on user traces.
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::{kernel_providers, Provider};
    /// // Same as `Provider::kernel_with_group_mask(&kernel_providers::OBJECT_MANAGER_PROVIDER)`
    /// let handles = Provider::by_guid(kernel_providers::OBJECT_MANAGER_PROVIDER.guid)
    ///     .kernel_group_mask(0x8000_0040)
    ///     .build();
    /// ```
    pub fn kernel_group_mask(mut self, group_mask: u32) -> Self {
        self.kernel_group_mask = group_mask;
        self
    }

    /// Add a callback function that will be called when the Provider generates an Event
    ///
    /// # Notes
    ///
    /// The callback will be run on a background thread (the one that is blocked on the `process` function).
    ///
    /// # Example
    /// ```no_run
    /// # use ferrisetw::provider::Provider;
    /// # use ferrisetw::trace::UserTrace;
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// # use windows::core::GUID;
    /// let provider = Provider::by_guid(GUID::from_u128(0x1edeee530afe4609b846d8c0b2075b1f)).add_callback(|record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     // Handle Event
    /// }).build();
    /// UserTrace::new().enable(provider).start().unwrap();
    /// ```
    ///
    /// [SchemaLocator]: crate::schema_locator::SchemaLocator
    pub fn add_callback<T>(self, callback: T) -> Self
    where
        T: FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static,
    {
        if let Ok(mut callbacks) = self.callbacks.write() {
            callbacks.push(CallbackSlot::new(Box::new(callback)));
        }
        self
    }

    /// Add a consumer-side predicate for this provider's callbacks.
    ///
    /// All predicates must return true. They run in registration order and stop at
    /// the first false result. Trace-wide callbacks still receive the event.
    /// These predicates run after ETW delivery and do not change native filters.
    /// With callback panic isolation enabled, a panicking predicate is reported
    /// through `take_callback_failures` and blocks further events for this
    /// provider registration.
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::Provider;
    /// # use windows::core::GUID;
    /// let provider = Provider::by_guid(GUID::zeroed())
    ///     .add_predicate(|event, _| event.level() <= 3)
    ///     .add_predicate(|event, _| event.event_id() == 42)
    ///     .build();
    /// ```
    pub fn add_predicate<T>(mut self, predicate: T) -> Self
    where
        T: FnMut(&EventRecord, &SchemaLocator) -> bool + Send + Sync + 'static,
    {
        self.predicates.push(PredicateSlot {
            predicate: Box::new(predicate),
            disabled: false,
        });
        self
    }

    /// Add a filter to this Provider.
    ///
    /// Adding multiple filters will bind them with an `AND` relationship.<br/>
    /// If you want an `OR` relationship, include them in the same `EventFilter`.
    /// User traces combine repeated filter types before enabling the provider.
    /// An empty intersection is rejected as invalid input.
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::{EventFilter, Provider};
    /// # use windows::core::GUID;
    /// let only_events_18_or_42 = EventFilter::ByEventIds(vec![18, 42]);
    /// let only_pid_1234 = EventFilter::ByPids(vec![1234]);
    ///
    /// Provider::by_guid(GUID::from_u128(0x22fb2cd60e7b422ba0c72fad1fd0e716))
    ///     .add_filter(only_events_18_or_42)
    ///     .add_filter(only_pid_1234)
    ///     .build();
    /// ```
    pub fn add_filter(mut self, filter: EventFilter) -> Self {
        self.filters.push(filter);
        self
    }

    /// Build the provider
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::provider::Provider;
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// # let process_callback = |_event: &EventRecord, _locator: &SchemaLocator| {};
    /// # use windows::core::GUID;
    /// Provider::by_guid(GUID::from_u128(0x22fb2cd60e7b422ba0c72fad1fd0e716)) // Microsoft-Windows-Kernel-Process
    ///   .add_callback(process_callback)
    ///   .build();
    /// ```
    // TODO: should we check if callbacks is empty ???
    pub fn build(self) -> Provider {
        let predicates = if self.predicates.is_empty() {
            None
        } else {
            Some(RwLock::new(self.predicates))
        };
        Provider {
            guid: self.guid,
            any: self.any,
            all: self.all,
            level: self.level,
            trace_flags: self.trace_flags,
            kernel_flags: self.kernel_flags,
            kernel_group_mask: self.kernel_group_mask,
            filters: self.filters,
            callbacks: self.callbacks,
            predicates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::AssertUnwindSafe;

    #[test]
    fn user_enablement_compares_native_settings_not_callbacks() {
        let guid = GUID::from_u128(42);
        let first = Provider::by_guid(guid)
            .add_filter(EventFilter::ByPids(vec![7, 42]))
            .add_filter(EventFilter::ByProcessIds(vec![42]))
            .add_callback(|_, _| {})
            .build();
        let same = Provider::by_guid(guid)
            .add_filter(EventFilter::ByProcessIds(vec![42]))
            .add_predicate(|_, _| true)
            .build();
        let different = Provider::by_guid(guid)
            .add_filter(EventFilter::ByProcessIds(vec![7]))
            .build();
        assert!(first.same_user_enablement(&same));
        assert!(!first.same_user_enablement(&different));
        assert!(!first.same_user_enablement(&Provider::by_guid(guid).level(3).build()));
    }

    fn poison(callbacks: &RwLock<Vec<CallbackSlot>>) {
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = callbacks.write().unwrap();
            panic!("poison the callbacks lock");
        }));
        assert!(callbacks.is_poisoned());
    }

    #[test]
    fn debug_reports_callbacks_of_poisoned_lock() {
        let builder = Provider::by_guid(GUID::zeroed())
            .add_callback(|_, _| {})
            .add_callback(|_, _| {});
        poison(&builder.callbacks);
        assert!(format!("{:?}", builder).contains("n_callbacks: 2"));

        let provider = builder.build();
        assert!(provider.callbacks.is_poisoned());
        assert!(format!("{:?}", provider).contains("callbacks: 2"));
    }
}
