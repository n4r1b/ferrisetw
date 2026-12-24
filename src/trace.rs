//! ETW Tracing/Session abstraction
//!
//! Provides both a Kernel and User trace that allows to start an ETW session
use std::ffi::OsString;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use widestring::U16CString;
use windows::core::GUID;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_WMI_INSTANCE_NOT_FOUND};
use windows::Win32::System::Diagnostics::Etw;

use self::private::{PrivateRealTimeTraceTrait, PrivateTraceTrait};

use crate::native::etw_types::{EventTraceProperties, SubscriptionSource, PERFINFO_GROUPMASK};
use crate::native::evntrace::{
    close_trace, control_trace, control_trace_by_name, enable_provider, open_trace,
    open_trace_with_mode, process_trace, set_kernel_group_mask, set_kernel_stack_tracing,
    start_trace, ControlHandle, TraceHandle,
};
use crate::native::{version_helper, EvntraceNativeError};
use crate::provider::Provider;
use crate::utils;
use crate::EventRecord;
use crate::SchemaLocator;

pub use crate::native::etw_types::ClockType;
pub use crate::native::etw_types::DumpFileLoggingMode;
pub use crate::native::etw_types::LoggingMode;

pub(crate) mod callback_data;
use callback_data::CallbackData;
use callback_data::CallbackDataFromFile;
use callback_data::RealTimeCallbackData;
pub(crate) use private::TraceKind;

const KERNEL_LOGGER_NAME: &str = "NT Kernel Logger";
const SYSTEM_TRACE_CONTROL_GUID: GUID = GUID::from_u128(0x9e814aad_3204_11d2_9a82_006008a86939);
const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x02000000;

#[cfg(test)]
thread_local! {
    static STARTUP_FAILPOINT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    static STARTUP_FAILPOINT_REACHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn injected_startup_error(stage: u8) -> Result<(), EvntraceNativeError> {
    if STARTUP_FAILPOINT.with(|point| point.get() == stage || (point.get() == 3 && stage == 1)) {
        STARTUP_FAILPOINT_REACHED.with(|reached| reached.set(true));
        Err(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(12345),
        ))
    } else {
        Ok(())
    }
}

/// Trace module errors
#[derive(Debug)]
pub enum TraceError {
    InvalidTraceName,
    /// Wrapper over an internal [EvntraceNativeError]
    EtwNativeError(crate::native::EvntraceNativeError),
    /// Startup failed and the newly created session could not be stopped.
    StartupRollback {
        /// The error that caused startup to fail.
        startup: crate::native::EvntraceNativeError,
        /// The error returned when stopping the session.
        rollback: crate::native::EvntraceNativeError,
    },
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTraceName => f.write_str("invalid ETW trace name"),
            Self::EtwNativeError(error) => write!(f, "ETW trace error: {error}"),
            Self::StartupRollback { startup, rollback } => {
                write!(
                    f,
                    "trace startup failed: {startup}; rollback failed: {rollback}"
                )
            }
        }
    }
}

impl std::error::Error for TraceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EtwNativeError(error) => Some(error),
            Self::StartupRollback { startup, .. } => Some(startup),
            Self::InvalidTraceName => None,
        }
    }
}

impl From<crate::native::EvntraceNativeError> for TraceError {
    fn from(err: crate::native::EvntraceNativeError) -> Self {
        TraceError::EtwNativeError(err)
    }
}

type TraceResult<T> = Result<T, TraceError>;

fn log_trace_failure(result: TraceResult<()>, level: log::Level, context: &str) {
    if let Err(error) = result {
        log::log!(level, "{context}: {error}");
    }
}

fn trace_name_to_wide(name: &str) -> TraceResult<U16CString> {
    // The properties buffer stores UTF-16 code units, including a separate terminator.
    if name
        .encode_utf16()
        .take(crate::native::etw_types::TRACE_NAME_MAX_CHARS + 1)
        .count()
        > crate::native::etw_types::TRACE_NAME_MAX_CHARS
    {
        return Err(TraceError::InvalidTraceName);
    }
    U16CString::from_str(name).map_err(|_| TraceError::InvalidTraceName)
}

fn dump_path_to_wide(path: &std::path::Path) -> TraceResult<U16CString> {
    let invalid = || {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ETL path must contain no NUL and fit in 1024 UTF-16 units",
        )))
    };
    let wide = U16CString::from_os_str(path.as_os_str()).map_err(|_| invalid())?;
    if wide.len() > crate::native::etw_types::ETW_LOG_FILE_NAME_MAX_UNITS {
        return Err(invalid());
    }
    Ok(wide)
}

/// Returns the names of currently running ETW sessions visible to the calling process.
///
/// This is a point-in-time snapshot: sessions can start or stop immediately after the query. The
/// caller's Windows token may not have permission to query every session. This function only
/// enumerates names; it does not reveal enabled providers or take control of a session. Use
/// [`TraceBuilder::open_existing`] to consume a session or [`stop_trace_by_name`] to stop one.
pub fn query_running_trace_names() -> TraceResult<Vec<OsString>> {
    crate::native::evntrace::query_running_trace_names().map_err(TraceError::EtwNativeError)
}

/// Identifies a callback registration within a trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallbackSource {
    /// A callback added directly to the trace, including the first FileTrace callback.
    Trace {
        /// Zero-based index among the trace's callbacks.
        callback_index: usize,
    },
    /// A predicate added to a registered provider.
    ProviderPredicate {
        /// Zero-based index among the trace's provider registrations.
        provider_index: usize,
        /// GUID of the registered provider.
        provider_guid: GUID,
        /// Zero-based index among this registration's predicates.
        predicate_index: usize,
    },
    /// A callback added to a registered provider.
    Provider {
        /// Zero-based index among the trace's provider registrations.
        provider_index: usize,
        /// GUID of the registered provider, which may differ from the event header GUID.
        provider_guid: GUID,
        /// Zero-based index among this registration's callbacks.
        callback_index: usize,
    },
}

/// An unwinding panic that caused a callback or provider predicate to be disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallbackFailure {
    /// The callback or predicate registration that was disabled.
    pub source: CallbackSource,
    /// Provider GUID from the event header.
    pub event_provider_guid: GUID,
    /// Event ID from the event header.
    pub event_id: u16,
}

/// A classic kernel event whose call stack should be captured.
///
/// `guid` identifies the event class; `opcode` identifies an event within that class.
/// For sampled profiles use PerfInfo GUID `ce1dbfb4-137e-4da6-87b0-3f59aa102cbc`
/// and opcode 46. Enable the corresponding kernel provider separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelStackEvent {
    /// Event class GUID.
    pub guid: GUID,
    /// Classic event type (opcode).
    pub opcode: u8,
}

impl KernelStackEvent {
    /// Identify a classic event by class GUID and opcode.
    pub const fn new(guid: GUID, opcode: u8) -> Self {
        Self { guid, opcode }
    }
}

/// Trace Properties struct
///
/// These are some configuration settings that will be included in an [`EVENT_TRACE_PROPERTIES`](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)
///
/// [More info](https://docs.microsoft.com/en-us/message-analyzer/specifying-advanced-etw-session-configuration-settings#configuring-the-etw-session)
#[derive(Debug, Copy, Clone)]
pub struct TraceProperties {
    /// Represents the ETW Session in KB
    pub buffer_size: u32,
    /// Represents the ETW Session minimum number of buffers to use
    pub min_buffer: u32,
    /// Represents the ETW Session maximum number of buffers in the buffer pool
    pub max_buffer: u32,
    /// Represents the ETW Session flush interval.
    ///
    /// This duration will be rounded to the closest second (and 0 will be translated as 1 second)
    pub flush_timer: Duration,
    /// Represents the ETW Session [Logging Mode](https://docs.microsoft.com/en-us/windows/win32/etw/logging-mode-constants)
    pub log_file_mode: LoggingMode,
}

impl Default for TraceProperties {
    fn default() -> Self {
        // Sane defaults, inspired by https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties
        TraceProperties {
            buffer_size: 32,
            min_buffer: 0,
            max_buffer: 0,
            flush_timer: Duration::from_secs(1),
            log_file_mode: LoggingMode::EVENT_TRACE_REAL_TIME_MODE
                | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING,
        }
    }
}

/// Trait for common methods to user, kernel and file traces
pub trait TraceTrait: private::PrivateTraceTrait + Sized {
    // This must be implemented for every trace, as this getter is needed by other methods from this trait
    fn trace_handle(&self) -> TraceHandle;

    // This utility function should be implemented for every trace
    fn events_handled(&self) -> usize;

    /// Closes the consumer and stops the real-time session if this trace created it.
    ///
    /// Returns `true` if ETW reported pending callbacks. They can still run until
    /// the processing thread returns. An existing session opened for observation
    /// keeps running when this consumer closes.
    fn close(self) -> TraceResult<bool>;

    // The following are default implementations, that work on both user and kernel traces

    /// This is blocking and starts triggerring the callbacks.
    ///
    /// Because this call is blocking, you probably want to call this from a background thread.<br/>
    /// See [`TraceBuilder::start`] for alternative and more convenient ways to start a trace.
    fn process(&mut self) -> TraceResult<()> {
        process_trace(self.trace_handle()).map_err(|e| e.into())
    }

    /// Process a trace given its handle.
    ///
    /// See [`TraceBuilder::start`] for alternative and more convenient ways to start a trace.
    fn process_from_handle(handle: TraceHandle) -> TraceResult<()> {
        process_trace(handle).map_err(|e| e.into())
    }

    /// Stops the trace
    ///
    /// This consumes the trace, that can no longer be used afterwards.
    /// The same result is achieved by dropping `Self`
    fn stop(mut self) -> TraceResult<()> {
        self.non_consuming_stop()
    }
}

/// Trait for common methods to real-time traces
pub trait RealTimeTraceTrait: TraceTrait + private::PrivateRealTimeTraceTrait {
    // This differs between UserTrace and KernelTrace
    fn trace_guid() -> GUID;

    // This utility function should be implemented for every trace
    fn trace_name(&self) -> OsString;
}

impl TraceTrait for UserTrace {
    fn trace_handle(&self) -> TraceHandle {
        self.trace_handle
    }

    fn events_handled(&self) -> usize {
        self.callback_data.events_handled()
    }

    fn close(mut self) -> TraceResult<bool> {
        self.close_and_stop()
    }
}

impl RealTimeTraceTrait for UserTrace {
    fn trace_guid() -> GUID {
        GUID::new().unwrap_or(GUID::zeroed())
    }

    fn trace_name(&self) -> OsString {
        self.properties.name()
    }
}

impl TraceTrait for KernelTrace {
    fn trace_handle(&self) -> TraceHandle {
        self.trace_handle
    }

    fn events_handled(&self) -> usize {
        self.callback_data.events_handled()
    }

    fn close(mut self) -> TraceResult<bool> {
        self.close_and_stop()
    }
}

impl RealTimeTraceTrait for KernelTrace {
    fn trace_guid() -> GUID {
        if version_helper::is_win8_or_greater() {
            GUID::new().unwrap_or(GUID::zeroed())
        } else {
            SYSTEM_TRACE_CONTROL_GUID
        }
    }

    fn trace_name(&self) -> OsString {
        self.properties.name()
    }
}

impl TraceTrait for FileTrace {
    fn trace_handle(&self) -> TraceHandle {
        self.trace_handle
    }

    fn events_handled(&self) -> usize {
        self.callback_data.events_handled()
    }

    fn close(mut self) -> TraceResult<bool> {
        self.close_and_stop()
    }
}

/// A real-time trace session to collect events from user-mode applications
///
/// To stop the session, you can drop this instance
#[derive(Debug)]
pub struct UserTrace {
    properties: EventTraceProperties,
    control_handle: ControlHandle,
    trace_handle: TraceHandle,
    // The Arc keeps the context address stable when the trace moves.
    callback_data: Arc<CallbackData>,
}

/// A real-time trace session to collect events from kernel-mode drivers
///
/// To stop the session, you can drop this instance
#[derive(Debug)]
pub struct KernelTrace {
    properties: EventTraceProperties,
    control_handle: ControlHandle,
    trace_handle: TraceHandle,
    // The Arc keeps the context address stable when the trace moves.
    callback_data: Arc<CallbackData>,
}

/// A trace session that reads events from an ETL file
///
/// To stop the session, you can drop this instance
#[derive(Debug)]
pub struct FileTrace {
    trace_handle: TraceHandle,
    // The Arc keeps the context address stable when the trace moves.
    callback_data: Arc<CallbackData>,
}

/// Various parameters related to an ETL dump file
#[derive(Clone, Default)]
pub struct DumpFileParams {
    pub file_path: PathBuf,
    /// Options that control how the file is written. If you're not sure, you can use [`DumpFileLoggingMode::default()`].
    pub file_logging_mode: DumpFileLoggingMode,
    /// Maximum size of the dump file. This is expressed in MB, unless `file_logging_mode` requires it otherwise.
    pub max_size: Option<u32>,
}

/// Provides a way to crate Trace objects.
///
/// These builders are created using [`UserTrace::new`] or [`KernelTrace::new`]
pub struct TraceBuilder<T: RealTimeTraceTrait> {
    name: String,
    etl_dump_file: Option<DumpFileParams>,
    properties: TraceProperties,
    clock_type: ClockType,
    rt_callback_data: RealTimeCallbackData,
    stop_if_exist: bool,
    stack_events: Vec<KernelStackEvent>,
    raw_timestamps: bool,
    trace_kind: PhantomData<T>,
}

pub struct FileTraceBuilder {
    etl_file_path: PathBuf,
    callback_data: CallbackDataFromFile,
}

fn register_running_provider(
    data: &RealTimeCallbackData,
    provider: Provider,
    enable: impl FnOnce(&Provider) -> Result<(), EvntraceNativeError>,
) -> TraceResult<()> {
    let guid = provider.guid();
    let index = data.reserve_provider_index(guid).ok_or_else(|| {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "provider already registered or callback index exhausted",
        )))
    })?;
    // Register before enabling so events emitted during the native call can be dispatched.
    let registered = data.insert_provider(index, provider);
    if let Err(error) = enable(&registered) {
        data.remove_provider(guid);
        return Err(error.into());
    }
    Ok(())
}

impl UserTrace {
    /// Create a UserTrace builder
    pub fn new() -> TraceBuilder<UserTrace> {
        let name = format!("n4r1b-trace-{}", utils::rand_string());
        TraceBuilder {
            name,
            etl_dump_file: None,
            rt_callback_data: RealTimeCallbackData::new(TraceKind::User),
            properties: TraceProperties::default(),
            stop_if_exist: false,
            stack_events: Vec::new(),
            raw_timestamps: false,
            clock_type: ClockType::default(),
            trace_kind: PhantomData,
        }
    }

    /// Enable a provider on this owned, running session.
    ///
    /// A GUID already registered on this trace is rejected. Events emitted while
    /// Windows is enabling the provider may invoke its callbacks before this method returns.
    /// Buffered events from an earlier registration of the same GUID may reach the new callback.
    /// A trace opened with `open_existing` cannot be controlled.
    pub fn enable_provider(&mut self, provider: Provider) -> TraceResult<()> {
        if self.control_handle.Value == 0 {
            return Err(EvntraceNativeError::InvalidHandle.into());
        }
        let data = match self.callback_data.as_ref() {
            CallbackData::RealTime(data) => data,
            _ => return Err(EvntraceNativeError::InvalidHandle.into()),
        };
        register_running_provider(data, provider, |provider| {
            enable_provider(self.control_handle, provider)
        })
    }

    /// Disable all registrations for this GUID on this owned session.
    ///
    /// Returns false if the provider was not registered. A callback already
    /// selected for an event may start or finish after this method returns.
    pub fn disable_provider(&mut self, guid: impl Into<GUID>) -> TraceResult<bool> {
        if self.control_handle.Value == 0 {
            return Err(EvntraceNativeError::InvalidHandle.into());
        }
        let guid = guid.into();
        let data = match self.callback_data.as_ref() {
            CallbackData::RealTime(data) => data,
            _ => return Err(EvntraceNativeError::InvalidHandle.into()),
        };
        if !data.has_provider(guid) {
            return Ok(false);
        }
        crate::native::evntrace::disable_provider(self.control_handle, guid)?;
        data.remove_provider(guid);
        Ok(true)
    }

    /// Drain failures from callbacks and provider predicates disabled by panic isolation.
    ///
    /// Each disabled registration is reported once. Draining does not re-enable it.
    pub fn take_callback_failures(&self) -> Vec<CallbackFailure> {
        self.callback_data.take_callback_failures()
    }

    /// Stops the trace
    ///
    /// This consumes the trace, that can no longer be used afterwards.
    /// The same result is achieved by dropping `Self`
    pub fn stop(mut self) -> TraceResult<()> {
        self.non_consuming_stop()
    }
}

impl KernelTrace {
    /// Create a KernelTrace builder
    pub fn new() -> TraceBuilder<KernelTrace> {
        let builder = TraceBuilder {
            name: String::new(),
            etl_dump_file: None,
            rt_callback_data: RealTimeCallbackData::new(TraceKind::Kernel),
            properties: TraceProperties::default(),
            stop_if_exist: false,
            stack_events: Vec::new(),
            raw_timestamps: false,
            clock_type: ClockType::default(),
            trace_kind: PhantomData,
        };
        // Not all names are valid. Let's use the setter to check them for us
        builder.named(format!("n4r1b-trace-{}", utils::rand_string()))
    }

    /// Drain failures from callbacks and provider predicates disabled by panic isolation.
    ///
    /// Each disabled registration is reported once. Draining does not re-enable it.
    pub fn take_callback_failures(&self) -> Vec<CallbackFailure> {
        self.callback_data.take_callback_failures()
    }

    /// Stops the trace
    ///
    /// This consumes the trace, that can no longer be used afterwards.
    /// The same result is achieved by dropping `Self`
    pub fn stop(mut self) -> TraceResult<()> {
        self.non_consuming_stop()
    }
}

impl TraceBuilder<KernelTrace> {
    pub(crate) fn with_raw_timestamps(mut self) -> Self {
        self.raw_timestamps = true;
        self
    }

    /// Configure call-stack capture for classic kernel events.
    ///
    /// This replaces the builder's previous list. An empty list leaves stack tracing
    /// disabled. At most 256 events are accepted; `start` rejects a longer list before
    /// touching a session. The corresponding providers must also be enabled.
    /// Kernel stack walks are delivered as separate StackWalk events. Register a
    /// callback for GUID `def2fe46-7bd6-4b80-bd94-f57fe20d0ce3` to receive them.
    /// Their original timestamps can be in a different clock domain from converted
    /// event header timestamps; do not compare them without accounting for the clock.
    /// Sampled profiling may require `SeSystemProfilePrivilege` enabled in the process token.
    ///
    /// # Example
    /// ```no_run
    /// use ferrisetw::provider::{kernel_providers, Provider};
    /// use ferrisetw::trace::{KernelStackEvent, KernelTrace};
    ///
    /// let profile = Provider::kernel(&kernel_providers::PROFILE_PROVIDER).build();
    /// let stack = Provider::by_guid(0xdef2fe46_7bd6_4b80_bd94_f57fe20d0ce3)
    ///     .add_callback(|record, _| println!("stack event opcode: {}", record.opcode()))
    ///     .build();
    /// let trace = KernelTrace::new()
    ///     .enable(profile)
    ///     .enable(stack)
    ///     .stack_tracing(vec![KernelStackEvent::new(kernel_providers::PROFILE_PROVIDER.guid, 46)])
    ///     .start_and_process()
    ///     .unwrap();
    /// trace.stop().unwrap();
    /// ```
    pub fn stack_tracing(mut self, events: Vec<KernelStackEvent>) -> Self {
        self.stack_events = events;
        self
    }
}

mod private {
    //! The only reason for this private module is to have a "private" trait in an otherwise publicly exported type (`TraceBuilder`)
    //!
    //! See <https://github.com/rust-lang/rust/issues/34537>
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TraceKind {
        User,
        Kernel,
    }

    pub trait PrivateRealTimeTraceTrait: PrivateTraceTrait {
        const TRACE_KIND: TraceKind;
        fn build(
            properties: EventTraceProperties,
            control_handle: ControlHandle,
            trace_handle: TraceHandle,
            callback_data: Arc<CallbackData>,
        ) -> Self;
        fn augmented_file_mode() -> u32;
        fn enable_flags<'a>(_providers: impl Iterator<Item = &'a Provider>) -> u32;
    }

    pub trait PrivateTraceTrait {
        fn close_and_stop(&mut self) -> TraceResult<bool>;

        fn non_consuming_stop(&mut self) -> TraceResult<()> {
            self.close_and_stop().map(|_| ())
        }
    }
}

impl private::PrivateRealTimeTraceTrait for UserTrace {
    const TRACE_KIND: private::TraceKind = private::TraceKind::User;

    fn build(
        properties: EventTraceProperties,
        control_handle: ControlHandle,
        trace_handle: TraceHandle,
        callback_data: Arc<CallbackData>,
    ) -> Self {
        UserTrace {
            properties,
            control_handle,
            trace_handle,
            callback_data,
        }
    }

    fn augmented_file_mode() -> u32 {
        0
    }
    fn enable_flags<'a>(_providers: impl Iterator<Item = &'a Provider>) -> u32 {
        0
    }
}

impl private::PrivateTraceTrait for UserTrace {
    fn close_and_stop(&mut self) -> TraceResult<bool> {
        close_real_time_trace(
            &mut self.trace_handle,
            &self.callback_data,
            &mut self.control_handle,
            &mut self.properties,
        )
    }
}

impl private::PrivateRealTimeTraceTrait for KernelTrace {
    const TRACE_KIND: private::TraceKind = private::TraceKind::Kernel;

    fn build(
        properties: EventTraceProperties,
        control_handle: ControlHandle,
        trace_handle: TraceHandle,
        callback_data: Arc<CallbackData>,
    ) -> Self {
        KernelTrace {
            properties,
            control_handle,
            trace_handle,
            callback_data,
        }
    }

    fn augmented_file_mode() -> u32 {
        if version_helper::is_win8_or_greater() {
            EVENT_TRACE_SYSTEM_LOGGER_MODE
        } else {
            0
        }
    }

    fn enable_flags<'a>(providers: impl Iterator<Item = &'a Provider>) -> u32 {
        providers.fold(0, |acc, x| acc | x.kernel_flags())
    }
}

impl private::PrivateTraceTrait for KernelTrace {
    fn close_and_stop(&mut self) -> TraceResult<bool> {
        close_real_time_trace(
            &mut self.trace_handle,
            &self.callback_data,
            &mut self.control_handle,
            &mut self.properties,
        )
    }
}

impl private::PrivateTraceTrait for FileTrace {
    fn close_and_stop(&mut self) -> TraceResult<bool> {
        close_consumer(&mut self.trace_handle, &self.callback_data)
    }
}

// Keep the raw handle fields for TraceTrait::trace_handle. Mark each completed operation so
// Drop skips it, even if the second operation failed and still needs cleanup.
fn close_consumer(
    trace_handle: &mut TraceHandle,
    callback_data: &Arc<CallbackData>,
) -> TraceResult<bool> {
    if trace_handle.Value == u64::MAX {
        return Ok(false);
    }
    let pending = close_trace(*trace_handle, callback_data)?;
    trace_handle.Value = u64::MAX;
    Ok(pending)
}
fn close_real_time_trace(
    trace_handle: &mut TraceHandle,
    callback_data: &Arc<CallbackData>,
    control_handle: &mut ControlHandle,
    properties: &mut EventTraceProperties,
) -> TraceResult<bool> {
    let pending = close_consumer(trace_handle, callback_data)?;
    // open_existing has no controller. Closing that consumer must leave its session alone.
    if control_handle.Value != 0 {
        control_trace(properties, *control_handle, Etw::EVENT_TRACE_CONTROL_STOP)?;
        control_handle.Value = 0;
    }
    Ok(pending)
}

impl<T: RealTimeTraceTrait + PrivateRealTimeTraceTrait> TraceBuilder<T> {
    /// Use a preconfigured schema locator for this trace.
    pub fn with_schema_locator(mut self, locator: Arc<SchemaLocator>) -> Self {
        self.rt_callback_data.set_schema_locator(locator);
        self
    }

    /// Disable a user callback after its first unwinding panic and continue with the other callbacks.
    ///
    /// Disabled callbacks do not receive subsequent events. A disabled provider predicate blocks
    /// its provider registration. Drain failures through
    /// [`UserTrace::take_callback_failures`] or [`KernelTrace::take_callback_failures`].
    /// This does not undo changes a callback made to shared application state before it panicked.
    /// The usual Rust panic hook still runs. This option cannot recover when compiled with
    /// `panic = "abort"` and does not change how internal library panics are handled.
    pub fn isolate_callback_panics(mut self) -> Self {
        self.rt_callback_data.isolate_callback_panics = true;
        self
    }

    /// Define the trace name
    ///
    /// For kernel traces on Windows Versions older than Win8, this method won't change the trace name. In those versions the trace name will be set to "NT Kernel Logger".
    ///
    /// Names containing a null or exceeding 200 UTF-16 code units are rejected by
    /// [`Self::start`] and [`Self::open_existing`] with [`TraceError::InvalidTraceName`].
    pub fn named(mut self, name: String) -> Self {
        if T::TRACE_KIND == private::TraceKind::Kernel && !version_helper::is_win8_or_greater() {
            self.name = String::from(KERNEL_LOGGER_NAME);
        } else {
            self.name = name;
        };

        self
    }

    /// Define several low-level properties of the trace at once.
    ///
    /// These are part of [`EVENT_TRACE_PROPERTIES`](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)
    pub fn set_trace_properties(mut self, props: TraceProperties) -> Self {
        self.properties = props;
        self
    }

    /// Define the clock that stamps the events of the trace.
    ///
    /// Defaults to [`ClockType::QueryPerformanceCounter`]. See [`ClockType`] for the trade-offs of each clock.
    pub fn set_clock_type(mut self, clock_type: ClockType) -> Self {
        self.clock_type = clock_type;
        self
    }

    /// Define a dump file for the events.
    ///
    /// If set, events will be dumped to a file on disk.<br/>
    /// Such files usually have a `.etl` extension.<br/>
    /// Dumped events will also be processed by the callbacks you'll specify with [`crate::provider::ProviderBuilder::add_callback`].
    ///
    /// It is possible to control many aspects of the logging file (whether its size is limited, whether it should be a circular buffer file, etc.).
    /// If you're not sure, `params` has a safe [`default` value](`DumpFileParams::default`).
    ///
    /// Note: the file name may be truncated to a few hundred characters if it is too long.
    pub fn set_etl_dump_file(mut self, params: DumpFileParams) -> Self {
        self.etl_dump_file = Some(params);
        self
    }

    /// Add a callback invoked for every event received by this trace.
    ///
    /// Callbacks run in the order added, before callbacks registered on matching
    /// providers. For an existing session, this does not enable providers or
    /// change the session: only events already emitted to it can be observed.
    pub fn add_callback<F>(mut self, callback: F) -> Self
    where
        F: FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static,
    {
        self.rt_callback_data.add_callback(Box::new(callback));
        self
    }
    /// Enable a Provider for this trace
    ///
    /// This will invoke the provider's callback whenever an event is available
    ///
    /// For an already running user session, see [`UserTrace::enable_provider`].
    /// User traces require registrations of the same GUID to use identical native settings.
    /// Conflicting settings are rejected before the session starts.
    pub fn enable(mut self, provider: Provider) -> Self {
        self.rt_callback_data.add_provider(provider);
        self
    }

    /// Control whether to stop an existing session with this name before starting.
    ///
    /// The default is `false`. A duplicate start then returns
    /// `EvntraceNativeError::AlreadyExist`. Setting this to `true` can stop a
    /// session created by another process. Use [`Self::open_existing`] to observe
    /// a running session without stopping it. To recover a session you own
    /// after a controller exits, use [`stop_trace_by_name`] before restarting.
    /// Query results depend on the caller's Windows permissions.
    pub fn stop_if_exist(mut self, b: bool) -> Self {
        self.stop_if_exist = b;
        self
    }

    /// Build the `UserTrace` and start the trace session
    ///
    /// Internally, this calls the `StartTraceW`, `EnableTraceEx2` and `OpenTraceW`.
    /// For kernel traces with providers that have a group mask, it also calls `TraceSetInformation`.
    ///
    /// To start receiving events, you'll still have to call either:
    /// * Worst option: `process()` on the returned `T`. This will block the current thread until the trace is stopped.<br/>
    ///   This means you'll probably want to call this on a spawned thread, where the `T` must be moved to. This will prevent you from re-using it from the another thread.<br/>
    ///   This means you will not be able to explicitly stop the trace, because you'll no longer have a `T` to drop or to call `stop` on. The trace will stop when the program exits, or when the ETW API hits an error.<br/>
    /// * Most powerful option: `T::process_from_handle()` with the returned [`TraceHandle`].<br/>
    ///   This will block, so this also has to be run in a spawned thread. But, as this does not "consume" the `T`, you'll be able to call `stop` on it (or to drop it) to explicitly close the trace. Stopping a trace will make the `process` function return.
    /// * Easiest option: [`TraceBuilder::start_and_process()`].<br/>
    ///   This convenience function spawns a thread for you, call [`TraceBuilder::start`] on the trace, and returns immediately.<br/>
    ///   This option returns a `T`, so you can explicitly stop the trace, but there is no way to get the status code of the ProcessTrace API.
    pub fn start(self) -> TraceResult<(T, TraceHandle)> {
        if T::TRACE_KIND == private::TraceKind::User {
            let providers = self.rt_callback_data.providers();
            for (index, provider) in providers.iter().enumerate() {
                if providers[..index].iter().any(|previous| {
                    previous.guid() == provider.guid() && !provider.same_user_enablement(previous)
                }) {
                    return Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "conflicting user provider settings for the same GUID",
                        ),
                    )));
                }
            }
        }

        if self.stack_events.len() > 256 {
            return Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "stack tracing supports at most 256 events",
                ),
            )));
        }
        let trace_wide_name = trace_name_to_wide(&self.name)?;

        // Prepare a wide version of the ETL dump file path
        let wide_etl_dump_file = match self.etl_dump_file {
            None => None,
            Some(DumpFileParams {
                file_path,
                file_logging_mode,
                max_size,
            }) => Some((dump_path_to_wide(&file_path)?, file_logging_mode, max_size)),
        };

        if self.stop_if_exist {
            stop_trace_by_name(&self.name)?;
        }
        let flags = self.rt_callback_data.provider_flags::<T>();
        let (mut full_properties, control_handle) = start_trace::<T>(
            &trace_wide_name,
            wide_etl_dump_file
                .as_ref()
                .map(|(path, params, max_size)| (path.as_ucstr(), *params, *max_size)),
            &self.properties,
            self.clock_type,
            flags,
        )?;

        let stack_events = self.stack_events;
        let raw_timestamps = self.raw_timestamps;
        let callback_data = Arc::new(CallbackData::RealTime(self.rt_callback_data));
        let startup = (|| -> Result<TraceHandle, EvntraceNativeError> {
            if T::TRACE_KIND == private::TraceKind::User {
                if let CallbackData::RealTime(data) = callback_data.as_ref() {
                    for prov in data.providers() {
                        enable_provider(control_handle, &prov)?;
                        #[cfg(test)]
                        injected_startup_error(1)?;
                    }
                }
            }
            if T::TRACE_KIND == private::TraceKind::Kernel {
                if let CallbackData::RealTime(data) = callback_data.as_ref() {
                    if let Some(group_mask) =
                        kernel_group_mask(data.providers().iter().map(Arc::as_ref))
                    {
                        set_kernel_group_mask(control_handle, &group_mask)?;
                        #[cfg(test)]
                        injected_startup_error(1)?;
                    }
                    if !stack_events.is_empty() {
                        #[cfg(test)]
                        injected_startup_error(4)?;
                        set_kernel_stack_tracing(control_handle, &stack_events)?;
                    }
                }
            }

            #[cfg(test)]
            if STARTUP_FAILPOINT.with(|point| point.get() == 2) {
                STARTUP_FAILPOINT_REACHED.with(|reached| reached.set(true));
                let missing = U16CString::from_str(format!(
                    "ferrisetw-missing-{}-{}.etl",
                    std::process::id(),
                    utils::rand_string()
                ))
                .unwrap();
                return open_trace(SubscriptionSource::FromFile(missing), &callback_data);
            }
            open_trace_with_mode(
                SubscriptionSource::RealTimeSession(trace_wide_name),
                &callback_data,
                raw_timestamps,
            )
        })();
        let trace_handle = match startup {
            Ok(handle) => handle,
            Err(startup) => {
                #[cfg(test)]
                let stop = if STARTUP_FAILPOINT.with(|point| point.get() == 3) {
                    Err(EvntraceNativeError::IoError(
                        std::io::Error::from_raw_os_error(12346),
                    ))
                } else {
                    control_trace(
                        &mut full_properties,
                        control_handle,
                        Etw::EVENT_TRACE_CONTROL_STOP,
                    )
                };
                #[cfg(not(test))]
                let stop = control_trace(
                    &mut full_properties,
                    control_handle,
                    Etw::EVENT_TRACE_CONTROL_STOP,
                );
                return match stop {
                    Ok(()) => Err(TraceError::EtwNativeError(startup)),
                    Err(rollback) => Err(TraceError::StartupRollback { startup, rollback }),
                };
            }
        };

        Ok((
            T::build(full_properties, control_handle, trace_handle, callback_data),
            trace_handle,
        ))
    }

    /// Build the `UserTrace` by opening a trace session, without starting it
    ///
    /// Internally, this calls the `OpenTraceW`.
    ///
    /// This function is to be used when you want to receive events on a trace you don't own.
    /// This can be useful when dealing with sources that only authorize one trace to be created, such as EventLog-Security.
    ///
    /// Since the trace is not owed, it cannot be stopped using StopTraceW or controlled using ControlTraceW, but can be closed using CloseTraceW.
    ///
    /// To start receiving events, see the [`TraceBuilder::start`] function to see the options, while keeping in mind that the trace cannot be stopped.
    pub fn open_existing(self) -> TraceResult<(T, TraceHandle)> {
        if !self.stack_events.is_empty() {
            return Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "stack tracing requires a newly created session",
                ),
            )));
        }
        let trace_wide_name = trace_name_to_wide(&self.name)?;

        let flags = self.rt_callback_data.provider_flags::<T>();
        let callback_data = Arc::new(CallbackData::RealTime(self.rt_callback_data));

        // Prepare a wide version of the ETL dump file path
        let wide_etl_dump_file = match self.etl_dump_file {
            None => None,
            Some(DumpFileParams {
                file_path,
                file_logging_mode,
                max_size,
            }) => Some((dump_path_to_wide(&file_path)?, file_logging_mode, max_size)),
        };

        let trace_handle = open_trace(
            SubscriptionSource::RealTimeSession(trace_wide_name.clone()),
            &callback_data,
        )
        .map_err(TraceError::EtwNativeError)?;

        // Build the User/Kernel Trace using an invalid ControlHandle (value is 0)
        // This Trace will fail to stop, but the handle can still be closed to stop receiving events
        Ok((
            T::build(
                EventTraceProperties::new::<T>(
                    &trace_wide_name,
                    wide_etl_dump_file
                        .as_ref()
                        .map(|(path, params, max_size)| (path.as_ucstr(), *params, *max_size)),
                    &self.properties,
                    self.clock_type,
                    flags,
                ),
                ControlHandle { Value: 0 },
                trace_handle,
                callback_data,
            ),
            trace_handle,
        ))
    }

    /// Convenience method that calls [`TraceBuilder::start`] then `process`
    ///
    /// # Notes
    /// * See the documentation of [`TraceBuilder::start`] for more info
    /// * `process` is called on a spawned thread, and thus this method does not give any way to retrieve the error of `process` (if any)
    pub fn start_and_process(self) -> TraceResult<T> {
        let (trace, trace_handle) = self.start()?;

        std::thread::spawn(move || {
            log_trace_failure(
                UserTrace::process_from_handle(trace_handle),
                log::Level::Error,
                "ETW real-time processing failed",
            );
        });

        Ok(trace)
    }
}

impl FileTrace {
    /// Create a trace that will read events from a file
    #[allow(clippy::new_ret_no_self)]
    pub fn new<T>(path: PathBuf, callback: T) -> FileTraceBuilder
    where
        T: FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static,
    {
        FileTraceBuilder {
            etl_file_path: path,
            callback_data: CallbackDataFromFile::new(Box::new(callback)),
        }
    }

    /// Drains the recorded failures from callbacks disabled by panic isolation.
    ///
    /// Each disabled callback is reported once. Draining the failures or processing the same
    /// handle again does not re-enable a callback. The callback passed to [`Self::new`] has index 0.
    pub fn take_callback_failures(&self) -> Vec<CallbackFailure> {
        self.callback_data.take_callback_failures()
    }
}

impl FileTraceBuilder {
    /// Use a preconfigured schema locator for this file trace.
    pub fn with_schema_locator(mut self, locator: Arc<SchemaLocator>) -> Self {
        self.callback_data.set_schema_locator(locator);
        self
    }

    /// Adds another callback after those already registered on this file trace.
    pub fn add_callback<F>(mut self, callback: F) -> Self
    where
        F: FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static,
    {
        self.callback_data.add_callback(Box::new(callback));
        self
    }

    /// Disables a callback after its first unwinding panic and continues with the remaining
    /// callbacks on the same event and later events.
    ///
    /// Use [`FileTrace::take_callback_failures`] to retrieve the failures. Isolation cannot
    /// recover from `panic = "abort"` or undo changes the callback made before it panicked.
    /// By default, an unwinding callback panic retains the existing process-exit behavior.
    pub fn isolate_callback_panics(mut self) -> Self {
        self.callback_data.isolate_callback_panics = true;
        self
    }

    /// Build the `FileTrace` and start the trace session
    ///
    /// See the documentation for [`TraceBuilder::start`] for more information.
    pub fn start(self) -> TraceResult<(FileTrace, TraceHandle)> {
        // Prepare a wide version of the source ETL file path
        let wide_etl_file_path = U16CString::from_os_str_truncate(self.etl_file_path.as_os_str());

        let callback_data = Arc::new(CallbackData::FromFile(self.callback_data));
        let trace_handle = open_trace(
            SubscriptionSource::FromFile(wide_etl_file_path),
            &callback_data,
        )?;

        Ok((
            FileTrace {
                trace_handle,
                callback_data,
            },
            trace_handle,
        ))
    }

    /// Convenience method that calls [`TraceBuilder::start`] then `process`
    ///
    /// # Notes
    /// * See the documentation of [`TraceBuilder::start`] for more info
    /// * `process` is called on a spawned thread, and thus this method does not give any way to retrieve the error of `process` (if any)
    pub fn start_and_process(self) -> TraceResult<FileTrace> {
        let (trace, trace_handle) = self.start()?;

        std::thread::spawn(move || {
            log_trace_failure(
                FileTrace::process_from_handle(trace_handle),
                log::Level::Error,
                "ETW file processing failed",
            );
        });

        Ok(trace)
    }
}

impl Drop for UserTrace {
    fn drop(&mut self) {
        log_trace_failure(
            self.non_consuming_stop(),
            log::Level::Warn,
            "Failed to clean up UserTrace",
        );
    }
}

impl Drop for KernelTrace {
    fn drop(&mut self) {
        log_trace_failure(
            self.non_consuming_stop(),
            log::Level::Warn,
            "Failed to clean up KernelTrace",
        );
    }
}

impl Drop for FileTrace {
    fn drop(&mut self) {
        log_trace_failure(
            self.non_consuming_stop(),
            log::Level::Warn,
            "Failed to clean up FileTrace",
        );
    }
}

/// Stop a trace given its name.
///
/// This function explicitly stops the named session and requires permission to control it. If the
/// session has already stopped, this returns `Ok(())`. Windows may also return `ERROR_MORE_DATA`
/// after it has already stopped the session; that result is treated as success here.
///
/// This function is intended for a session you did not start yourself. For an owned session, prefer
/// [`UserTrace::stop()`] or [`KernelTrace::stop()`].
pub fn stop_trace_by_name(trace_name: &str) -> TraceResult<()> {
    let trace_properties = TraceProperties::default();
    let flags = Etw::EVENT_TRACE_FLAG::default();
    let wide_name = U16CString::from_str(trace_name).map_err(|_| TraceError::InvalidTraceName)?;

    let mut properties = EventTraceProperties::new::<UserTrace>(
        // for EVENT_TRACE_CONTROL_STOP, we don't really care about most of the contents of the EventTraceProperties, so using new::<UserTrace>() is fine, even when stopping a kernel trace
        &wide_name,
        None, // MSDN says the dump file name (if any) must be populated for a EVENT_TRACE_CONTROL_STOP, but experience shows this is not necessary.
        &trace_properties,
        ClockType::default(),
        flags,
    );

    let result = control_trace_by_name(&mut properties, &wide_name, Etw::EVENT_TRACE_CONTROL_STOP);
    if let Err(e) = result {
        if e.code() == ERROR_WMI_INSTANCE_NOT_FOUND.to_hresult()
            || e.code() == ERROR_MORE_DATA.to_hresult()
        {
            // These statuses mean the session is no longer running after a STOP request.
            return Ok(());
        }
        return Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(
            crate::native::evntrace::io_error_from_hresult(e.code()),
        )));
    }

    Ok(())
}

/// The full group mask to set on a kernel trace, or `None` if `EnableFlags` alone are enough
///
/// `TraceSetInformation(TraceSystemTraceEnableFlagsInfo)` is not supported before Windows 8,
/// so it is only used when a provider actually needs a group mask.
fn kernel_group_mask<'a>(
    providers: impl Iterator<Item = &'a Provider> + Clone,
) -> Option<PERFINFO_GROUPMASK> {
    if providers.clone().all(|p| p.kernel_group_mask() == 0) {
        return None;
    }

    let mut group_mask =
        PERFINFO_GROUPMASK::with_enable_flags(KernelTrace::enable_flags(providers.clone()));
    for provider in providers {
        group_mask.or_assign_with_groupmask(provider.kernel_group_mask());
    }
    Some(group_mask)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::parser::Parser;
    use crate::provider::Provider;
    use crate::{EventRecord, SchemaLocator};
    use std::sync::mpsc;
    use std::time::Duration;
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_FLAGS};

    use crate::provider::kernel_providers;

    #[test]
    #[ignore = "requires permission to start a user ETW session"]
    fn invalid_user_filter_is_rejected() {
        let name = format!(
            "ferrisetw-invalid-filter-{}-{}",
            std::process::id(),
            utils::rand_string()
        );
        let provider = Provider::by_guid(GUID::from_u128(123))
            .add_filter(crate::provider::EventFilter::ByProcessIds(vec![]))
            .build();
        let result = UserTrace::new()
            .named(name)
            .stop_if_exist(false)
            .enable(provider)
            .start();
        assert!(
            matches!(
                result,
                Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(ref error)))
                    if error.kind() == std::io::ErrorKind::InvalidInput
                        && error.to_string().contains("invalid ETW event filter")
            ),
            "invalid filter must be reported before enabling the provider"
        );
    }

    #[test]
    fn failed_runtime_enable_removes_the_provisional_registration() {
        let data = RealTimeCallbackData::new(TraceKind::User);
        let guid = GUID::from_u128(123);
        let result = register_running_provider(&data, Provider::by_guid(guid).build(), |_| {
            assert!(data.has_provider(guid));
            Err(EvntraceNativeError::InvalidHandle)
        });
        assert!(result.is_err());
        assert!(!data.has_provider(guid));
        register_running_provider(&data, Provider::by_guid(guid).build(), |_| Ok(())).unwrap();
        assert!(data.has_provider(guid));
    }

    #[test]
    fn etl_path_validation_counts_utf16_units_and_rejects_nul() {
        let boundary = "😀".repeat(512);
        assert!(dump_path_to_wide(std::path::Path::new(&boundary)).is_ok());
        let too_long = format!("{boundary}a");
        assert!(dump_path_to_wide(std::path::Path::new(&too_long)).is_err());
        assert!(dump_path_to_wide(std::path::Path::new("bad\0path")).is_err());
    }
    #[test]
    fn system_time_clock_is_reported_by_kernel_session_and_receives_event() {
        struct TemporaryLibrary {
            directory: std::path::PathBuf,
            path: std::path::PathBuf,
        }
        impl Drop for TemporaryLibrary {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
                let _ = std::fs::remove_dir(&self.directory);
            }
        }
        struct LoadedLibrary(HMODULE);
        impl Drop for LoadedLibrary {
            fn drop(&mut self) {
                // Safety: this guard owns the reference returned by LoadLibraryExW.
                let _ = unsafe { FreeLibrary(self.0) };
            }
        }

        let process_id = std::process::id();
        let system_directory =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("locate Windows"))
                .join("System32");
        let directory = std::env::temp_dir().join(format!(
            "ferrisetw-clock-{}-{}",
            process_id,
            utils::rand_string()
        ));
        std::fs::create_dir(&directory).expect("create the test directory");
        let library_name = format!("ferrisetw-clock-{}.dll", utils::rand_string());
        let library = TemporaryLibrary {
            path: directory.join(&library_name),
            directory,
        };
        // A unique path ensures the DLL is mapped even if the original is already loaded.
        std::fs::copy(system_directory.join("version.dll"), &library.path)
            .expect("copy the test library");

        let (sender, receiver) = mpsc::channel();
        let provider = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    if record.process_id() != process_id {
                        return;
                    }
                    let Ok(schema) = schema_locator.event_schema(record) else {
                        return;
                    };
                    let parser = Parser::create(record, &schema);
                    if parser
                        .try_parse::<String>("FileName")
                        .is_ok_and(|file_name| file_name.ends_with(&library_name))
                    {
                        let _ = sender.send(());
                    }
                },
            )
            .build();

        let name = format!(
            "ferrisetw-system-clock-{}-{}",
            process_id,
            utils::rand_string()
        );
        let trace = KernelTrace::new()
            .named(name.clone())
            .set_clock_type(ClockType::SystemTime)
            .enable(provider)
            .start_and_process()
            .expect("start the test kernel trace");

        let wide_name = U16CString::from_str(&name).expect("encode the trace name");
        let mut properties = EventTraceProperties::new::<KernelTrace>(
            &wide_name,
            None,
            &TraceProperties::default(),
            ClockType::QueryPerformanceCounter,
            Etw::EVENT_TRACE_FLAG::default(),
        );
        control_trace(
            &mut properties,
            trace.control_handle,
            Etw::EVENT_TRACE_CONTROL_QUERY,
        )
        .expect("query the started kernel trace");
        // Safety: the properties buffer is valid and ControlTraceW has just filled its WNODE.
        let selected_clock = unsafe { (*properties.as_mut_ptr()).Wnode.ClientContext };
        assert_eq!(selected_clock, ClockType::SystemTime as u32);

        std::thread::sleep(Duration::from_secs(1));
        let path = HSTRING::from(library.path.to_string_lossy().as_ref());
        // Safety: LoadLibraryExW receives the full path of the copied test DLL.
        let module = unsafe { LoadLibraryExW(&path, None, LOAD_LIBRARY_FLAGS::default()) }
            .expect("load the test library");
        let module = LoadedLibrary(module);

        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("receive the image-load event while the module is loaded");
        drop(module);
        trace.stop().expect("stop the test kernel trace");
    }
    #[test]
    fn trace_builders_do_not_stop_existing_sessions_by_default() {
        assert!(!UserTrace::new().stop_if_exist);
        assert!(!KernelTrace::new().stop_if_exist);
    }

    #[test]
    fn trace_names_reject_truncation_and_embedded_nulls() {
        let limit = crate::native::etw_types::TRACE_NAME_MAX_CHARS;
        assert!(trace_name_to_wide(&"x".repeat(limit)).is_ok());
        assert!(matches!(
            trace_name_to_wide(&"x".repeat(limit + 1)),
            Err(TraceError::InvalidTraceName)
        ));
        assert!(trace_name_to_wide(&format!("{}😀", "x".repeat(limit - 2))).is_ok());
        assert!(matches!(
            trace_name_to_wide(&format!("{}😀", "x".repeat(limit - 1))),
            Err(TraceError::InvalidTraceName)
        ));
        assert!(matches!(
            trace_name_to_wide("a\0b"),
            Err(TraceError::InvalidTraceName)
        ));
    }

    #[test]
    #[ignore = "requires permission to create and query an ETW session"]
    fn failed_start_rolls_back_session_and_allows_retry() {
        for stage in [1, 2] {
            let name = format!(
                "ferrisetw-rollback-{}-{}",
                std::process::id(),
                utils::rand_string()
            );
            let first = Provider::by_guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716).build();
            let second = Provider::by_guid(0xa0c1853b_5c40_4b15_8766_3cf1c58f985a).build();
            STARTUP_FAILPOINT_REACHED.with(|reached| reached.set(false));
            STARTUP_FAILPOINT.with(|point| point.set(stage));
            let result = UserTrace::new()
                .named(name.clone())
                .stop_if_exist(false)
                .enable(first)
                .enable(second)
                .start();
            STARTUP_FAILPOINT.with(|point| point.set(0));
            let reached = STARTUP_FAILPOINT_REACHED.with(|reached| reached.get());
            let wide_name = U16CString::from_str(&name).unwrap();
            let mut properties = EventTraceProperties::new::<UserTrace>(
                &wide_name,
                None,
                &TraceProperties::default(),
                ClockType::default(),
                Etw::EVENT_TRACE_FLAG::default(),
            );
            let query =
                control_trace_by_name(&mut properties, &wide_name, Etw::EVENT_TRACE_CONTROL_QUERY);
            if reached && query.is_ok() {
                stop_trace_by_name(&name).expect("clean up test-owned session");
            }
            assert!(reached, "test did not reach the startup failure injection");
            match result {
                Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(error))) => {
                    if stage == 1 {
                        assert_eq!(error.raw_os_error(), Some(12345));
                    } else {
                        assert_ne!(error.raw_os_error(), Some(12345));
                    }
                }
                other => panic!("unexpected startup result: {:?}", other),
            }
            assert!(
                matches!(query, Err(ref error) if error.code() == ERROR_WMI_INSTANCE_NOT_FOUND.to_hresult()),
                "startup failure left its ETW session running"
            );
            let (trace, _) = UserTrace::new()
                .named(name)
                .stop_if_exist(false)
                .start()
                .unwrap();
            trace.stop().unwrap();
        }
    }

    #[test]
    #[ignore = "requires permission to create and query an ETW session"]
    fn failed_rollback_reports_both_errors() {
        let name = format!(
            "ferrisetw-rollback-{}-{}",
            std::process::id(),
            utils::rand_string()
        );
        let provider = Provider::by_guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716).build();
        STARTUP_FAILPOINT_REACHED.with(|reached| reached.set(false));
        STARTUP_FAILPOINT.with(|point| point.set(3));
        let result = UserTrace::new()
            .named(name.clone())
            .stop_if_exist(false)
            .enable(provider)
            .start();
        STARTUP_FAILPOINT.with(|point| point.set(0));
        let reached = STARTUP_FAILPOINT_REACHED.with(|reached| reached.get());
        if reached {
            stop_trace_by_name(&name)
                .expect("clean up test-owned session after injected stop failure");
        }
        assert!(reached, "test did not reach the startup failure injection");
        assert!(matches!(result, Err(TraceError::StartupRollback {
            startup: EvntraceNativeError::IoError(ref startup),
            rollback: EvntraceNativeError::IoError(ref rollback),
        }) if startup.raw_os_error() == Some(12345) && rollback.raw_os_error() == Some(12346)));
    }

    #[test]
    #[ignore = "requires permission to create and query a kernel ETW session"]
    fn failed_kernel_group_mask_rolls_back_session() {
        let name = format!(
            "ferrisetw-kernel-rollback-{}-{}",
            std::process::id(),
            utils::rand_string()
        );
        let provider =
            Provider::kernel_with_group_mask(&kernel_providers::OBJECT_MANAGER_PROVIDER).build();
        STARTUP_FAILPOINT_REACHED.with(|reached| reached.set(false));
        STARTUP_FAILPOINT.with(|point| point.set(1));
        let result = KernelTrace::new()
            .named(name.clone())
            .stop_if_exist(false)
            .enable(provider)
            .start();
        STARTUP_FAILPOINT.with(|point| point.set(0));
        let reached = STARTUP_FAILPOINT_REACHED.with(|reached| reached.get());
        let wide_name = U16CString::from_str(&name).unwrap();
        let mut properties = EventTraceProperties::new::<KernelTrace>(
            &wide_name,
            None,
            &TraceProperties::default(),
            ClockType::default(),
            Etw::EVENT_TRACE_FLAG::default(),
        );
        let query =
            control_trace_by_name(&mut properties, &wide_name, Etw::EVENT_TRACE_CONTROL_QUERY);
        if query.is_ok() {
            stop_trace_by_name(&name).expect("clean up test-owned session");
        }
        assert!(reached, "test did not reach the startup failure injection");
        assert!(
            matches!(result, Err(TraceError::EtwNativeError(EvntraceNativeError::IoError(ref error))) if error.raw_os_error() == Some(12345)),
            "unexpected startup result: {:?}",
            result.map(|_| ())
        );
        assert!(
            matches!(query, Err(ref error) if error.code() == ERROR_WMI_INSTANCE_NOT_FOUND.to_hresult()),
            "startup failure left its ETW session running"
        );
    }

    #[test]
    fn kernel_group_mask_is_skipped_for_flags_only_providers() {
        let providers = [
            Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER).build(),
            Provider::kernel(&kernel_providers::PROCESS_PROVIDER).build(),
        ];
        assert_eq!(kernel_group_mask(providers.iter()), None);
    }

    #[test]
    fn kernel_group_mask_combines_flags_and_groups() {
        let image_load = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER).build();
        let image_load_flags = image_load.kernel_flags();
        let object_manager =
            Provider::kernel_with_group_mask(&kernel_providers::OBJECT_MANAGER_PROVIDER).build();
        let custom = Provider::by_guid(GUID::zeroed())
            .kernel_group_mask(0x8000_0001)
            .build();

        let group_mask = kernel_group_mask([image_load, object_manager, custom].iter()).unwrap();
        assert_eq!(group_mask.masks, [image_load_flags, 0, 0, 0, 0x41, 0, 0, 0]);
    }

    #[test]
    fn user_trace_defaults_to_qpc_clock() {
        let builder = UserTrace::new();

        assert_eq!(builder.clock_type, ClockType::QueryPerformanceCounter);
    }

    #[test]
    fn kernel_trace_defaults_to_qpc_clock() {
        let builder = KernelTrace::new();

        assert_eq!(builder.clock_type, ClockType::QueryPerformanceCounter);
    }

    #[test]
    fn raw_kernel_trace_uses_qpc_clock() {
        let builder = KernelTrace::new().with_raw_timestamps();

        assert_eq!(builder.clock_type, ClockType::QueryPerformanceCounter);
    }

    #[test]
    fn test_enable_multiple_providers() {
        let prov = Provider::by_guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716).build();
        let prov1 = Provider::by_guid(0xa0c1853b_5c40_4b15_8766_3cf1c58f985a).build();

        let trace_builder = UserTrace::new().enable(prov).enable(prov1);

        assert_eq!(trace_builder.rt_callback_data.providers().len(), 2);
    }
}

#[cfg(test)]
#[path = "trace/stack_tracing_tests.rs"]
mod stack_tracing_tests;

#[cfg(test)]
mod error_logging_tests {
    use super::*;
    use std::sync::Mutex;

    struct TestLogger(Mutex<Vec<(log::Level, String)>>);

    impl log::Log for TestLogger {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &log::Record<'_>) {
            let message = record.args().to_string();
            if message.starts_with("diagnostic-test-")
                || message
                    == "Failed to clean up FileTrace: ETW trace error: invalid ETW trace handle"
            {
                if let Ok(mut entries) = self.0.lock() {
                    entries.push((record.level(), message));
                }
            }
        }

        fn flush(&self) {}
    }

    #[test]
    fn background_and_cleanup_failures_log_at_distinct_levels() {
        static LOGGER: TestLogger = TestLogger(Mutex::new(Vec::new()));
        log::set_logger(&LOGGER).expect("install test logger");
        let previous_level = log::max_level();
        log::set_max_level(log::LevelFilter::Warn);

        log_trace_failure(Ok(()), log::Level::Error, "diagnostic-test-success");
        log_trace_failure(
            FileTrace::process_from_handle(TraceHandle {
                Value: u32::MAX as u64,
            }),
            log::Level::Error,
            "diagnostic-test-background",
        );
        log_trace_failure(
            Err(TraceError::InvalidTraceName),
            log::Level::Warn,
            "diagnostic-test-cleanup",
        );

        // The 32-bit invalid-handle sentinel is rejected before calling Windows.
        drop(FileTrace {
            trace_handle: TraceHandle {
                Value: u32::MAX as u64,
            },
            callback_data: Arc::new(CallbackData::FromFile(CallbackDataFromFile::new(Box::new(
                |_, _| {},
            )))),
        });

        log::set_max_level(previous_level);
        let entries = LOGGER.0.lock().expect("read test logs");
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            (
                log::Level::Error,
                "diagnostic-test-background: ETW trace error: invalid ETW trace handle".to_owned()
            )
        );
        assert_eq!(
            entries[1],
            (
                log::Level::Warn,
                "diagnostic-test-cleanup: invalid ETW trace name".to_owned()
            )
        );
        assert_eq!(
            entries[2],
            (
                log::Level::Warn,
                "Failed to clean up FileTrace: ETW trace error: invalid ETW trace handle"
                    .to_owned()
            )
        );
    }
}
