//! Safe wrappers for the native ETW API
//!
//! This module makes sure the calls are safe memory-wise, but does not attempt to ensure they are called in the right order.<br/>
//! Thus, you should prefer using `UserTrace`s, `KernelTrace`s and `TraceBuilder`s, that will ensure these API are correctly used.
use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use once_cell::sync::Lazy;

use widestring::{U16CStr, U16CString};
use windows::core::GUID;
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows::Win32::Foundation::ERROR_CTX_CLOSE_PENDING;
use windows::Win32::Foundation::ERROR_MORE_DATA;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Diagnostics::Etw;
use windows::Win32::System::Diagnostics::Etw::TraceSetInformation;
use windows::Win32::System::Diagnostics::Etw::TraceSystemTraceEnableFlagsInfo;
use windows::Win32::System::Diagnostics::Etw::EVENT_CONTROL_CODE_ENABLE_PROVIDER;
use windows::Win32::System::Diagnostics::Etw::TRACE_QUERY_INFO_CLASS;

use super::etw_types::*;
use crate::native::etw_types::event_record::EventRecord;
use crate::provider::event_filter::{normalize_native_filters, EventFilterDescriptor};
use crate::provider::Provider;
use crate::trace::callback_data::CallbackData;
use crate::trace::{RealTimeTraceTrait, TraceProperties};

pub type TraceHandle = Etw::PROCESSTRACE_HANDLE;
pub type ControlHandle = Etw::CONTROLTRACE_HANDLE;

/// Evntrace native module errors
#[derive(Debug)]
pub enum EvntraceNativeError {
    /// Represents an Invalid Handle Error
    InvalidHandle,
    /// Represents an ERROR_ALREADY_EXISTS
    AlreadyExist,
    /// Represents an standard IO Error
    IoError(std::io::Error),
}

impl std::fmt::Display for EvntraceNativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHandle => f.write_str("invalid ETW trace handle"),
            Self::AlreadyExist => f.write_str("ETW session already exists"),
            Self::IoError(error) => write!(f, "ETW I/O error: {error}"),
        }
    }
}

impl std::error::Error for EvntraceNativeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IoError(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) type EvntraceNativeResult<T> = Result<T, EvntraceNativeError>;

const INITIAL_QUERY_TRACE_CAPACITY: usize = 64;
const MAX_QUERY_TRACE_CAPACITY: usize = 256;
const QUERY_TRACE_NAME_CAPACITY: usize = 1024;
const QUERY_TRACE_LOGFILE_CAPACITY: usize = 1024;

#[repr(C)]
struct QueryTraceProperties {
    properties: Etw::EVENT_TRACE_PROPERTIES,
    logger_name: [u16; QUERY_TRACE_NAME_CAPACITY],
    _log_file_name: [u16; QUERY_TRACE_LOGFILE_CAPACITY],
}

impl Default for QueryTraceProperties {
    fn default() -> Self {
        let mut properties = Etw::EVENT_TRACE_PROPERTIES::default();
        properties.Wnode.BufferSize = std::mem::size_of::<Self>() as u32;
        properties.LoggerNameOffset = std::mem::offset_of!(Self, logger_name) as u32;
        properties.LogFileNameOffset = std::mem::offset_of!(Self, _log_file_name) as u32;
        Self {
            properties,
            logger_name: [0; QUERY_TRACE_NAME_CAPACITY],
            _log_file_name: [0; QUERY_TRACE_LOGFILE_CAPACITY],
        }
    }
}

/// Return the names of ETW sessions visible to the calling process.
///
/// `QueryAllTracesW` returns a point-in-time snapshot. The set may change while this function
/// retries after `ERROR_MORE_DATA`, and the caller's token may not be allowed to query every
/// session on the system.
pub(crate) fn query_running_trace_names() -> EvntraceNativeResult<Vec<std::ffi::OsString>> {
    let mut capacity = INITIAL_QUERY_TRACE_CAPACITY;

    for _ in 0..4 {
        let mut query_buffers = (0..capacity)
            .map(|_| QueryTraceProperties::default())
            .collect::<Vec<_>>();
        let mut property_array = query_buffers
            .iter_mut()
            .map(|buffer| &mut buffer.properties as *mut Etw::EVENT_TRACE_PROPERTIES)
            .collect::<Vec<_>>();
        let mut logger_count = 0u32;
        let status = unsafe { Etw::QueryAllTracesW(&mut property_array, &mut logger_count) };

        if status == ERROR_MORE_DATA
            || (status == ERROR_SUCCESS && logger_count as usize > capacity)
        {
            let reported_capacity = logger_count as usize;
            let doubled_capacity = capacity.saturating_mul(2);
            let next_capacity = reported_capacity
                .max(doubled_capacity)
                .min(MAX_QUERY_TRACE_CAPACITY);
            if next_capacity <= capacity {
                return Err(EvntraceNativeError::IoError(
                    std::io::Error::from_raw_os_error(ERROR_MORE_DATA.0 as i32),
                ));
            }
            capacity = next_capacity;
            continue;
        }

        if status != ERROR_SUCCESS {
            return Err(EvntraceNativeError::IoError(
                std::io::Error::from_raw_os_error(status.0 as i32),
            ));
        }

        let visible_count = (logger_count as usize).min(query_buffers.len());
        return Ok(query_buffers[..visible_count]
            .iter()
            .map(|buffer| U16CString::from_vec_truncate(buffer.logger_name.to_vec()).to_os_string())
            .collect());
    }

    Err(EvntraceNativeError::IoError(
        std::io::Error::from_raw_os_error(ERROR_MORE_DATA.0 as i32),
    ))
}

/// Keeps callback data alive while a trace is open or draining after close.
///
/// `CloseTrace` can return `ERROR_CTX_CLOSE_PENDING` while buffered events are still
/// being delivered. Keep the registration until a successful close and, if close
/// is pending, until the outstanding processing calls have returned.
static UNIQUE_VALID_CONTEXTS: UniqueValidContexts = UniqueValidContexts::new();

#[cfg(test)]
mod startup_tests {
    use super::*;
    use crate::trace::callback_data::RealTimeCallbackData;
    use widestring::U16CString;

    #[test]
    fn failed_open_trace_removes_callback_context() {
        let callback = Arc::new(CallbackData::RealTime(RealTimeCallbackData::new(
            crate::trace::TraceKind::User,
        )));
        let context = Arc::as_ptr(&callback) as *const c_void;
        let missing = U16CString::from_str(format!(
            "ferrisetw-missing-{}-{}.etl",
            std::process::id(),
            crate::utils::rand_string()
        ))
        .unwrap();
        let result = open_trace(SubscriptionSource::FromFile(missing), &callback);
        let still_registered = UNIQUE_VALID_CONTEXTS.is_valid(context);
        if still_registered {
            UNIQUE_VALID_CONTEXTS.remove_context(&callback);
        }
        assert!(matches!(result, Err(EvntraceNativeError::IoError(_))));
        assert!(
            !still_registered,
            "failed OpenTraceW left its context registered"
        );
    }

    #[test]
    fn duplicate_open_does_not_remove_existing_context() {
        let callback = Arc::new(CallbackData::RealTime(RealTimeCallbackData::new(
            crate::trace::TraceKind::User,
        )));
        let context = Arc::as_ptr(&callback) as *const c_void;
        assert!(UNIQUE_VALID_CONTEXTS.insert(&callback).is_ok());
        let missing = U16CString::from_str("ferrisetw-nonexistent.etl").unwrap();
        let result = open_trace(SubscriptionSource::FromFile(missing), &callback);
        let still_registered = UNIQUE_VALID_CONTEXTS.is_valid(context);
        UNIQUE_VALID_CONTEXTS.remove_context(&callback);
        assert!(matches!(result, Err(EvntraceNativeError::AlreadyExist)));
        assert!(
            still_registered,
            "duplicate open removed the existing context"
        );
    }
}
struct ContextRegistration {
    callback_data: Arc<CallbackData>,
    trace_handle: Option<u64>,
    processing_calls: usize,
    close_pending: bool,
}

struct UniqueValidContexts(Lazy<Mutex<HashMap<u64, ContextRegistration>>>);
enum ContextError {
    AlreadyExist,
}

impl UniqueValidContexts {
    pub const fn new() -> Self {
        Self(Lazy::new(|| Mutex::new(HashMap::new())))
    }
    /// The registry stays consistent even if a thread panicked while holding the lock, so a poisoned
    /// lock is recovered rather than propagated.
    fn contexts(&self) -> MutexGuard<'_, HashMap<u64, ContextRegistration>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Insert a context and keep an owning `Arc` until its trace has stopped.
    fn insert(&self, callback_data: &Arc<CallbackData>) -> Result<(), ContextError> {
        let context = Arc::as_ptr(callback_data) as u64;
        let mut contexts = self.contexts();
        if contexts.contains_key(&context) {
            return Err(ContextError::AlreadyExist);
        }
        contexts.insert(
            context,
            ContextRegistration {
                callback_data: Arc::clone(callback_data),
                trace_handle: None,
                processing_calls: 0,
                close_pending: false,
            },
        );
        Ok(())
    }

    fn associate_trace(&self, ctx_ptr: *const c_void, trace_handle: TraceHandle) {
        if let Some(context) = self.contexts().get_mut(&(ctx_ptr as u64)) {
            context.trace_handle = Some(trace_handle.Value);
        }
    }

    fn remove_context(&self, callback_data: &Arc<CallbackData>) {
        let context = Arc::as_ptr(callback_data) as u64;
        let removed = self.contexts().remove(&context);
        drop(removed);
    }

    fn begin_processing(&self, trace_handle: TraceHandle) -> Option<Arc<CallbackData>> {
        let mut contexts = self.contexts();
        let registration = contexts.values_mut().find(|registration| {
            registration.trace_handle == Some(trace_handle.Value) && !registration.close_pending
        })?;
        registration.processing_calls += 1;
        Some(Arc::clone(&registration.callback_data))
    }

    fn end_processing(&self, callback_data: &Arc<CallbackData>) {
        let key = Arc::as_ptr(callback_data) as u64;
        let removed = {
            let mut contexts = self.contexts();
            let Some(registration) = contexts.get_mut(&key) else {
                return;
            };
            registration.processing_calls -= 1;
            if registration.processing_calls == 0 && registration.close_pending {
                contexts.remove(&key)
            } else {
                None
            }
        };
        drop(removed);
    }

    fn mark_close_pending(&self, callback_data: &Arc<CallbackData>) {
        let key = Arc::as_ptr(callback_data) as u64;
        let removed = {
            let mut contexts = self.contexts();
            let Some(registration) = contexts.get_mut(&key) else {
                return;
            };
            registration.close_pending = true;
            // ProcessTrace may already have returned on another thread.
            if registration.processing_calls == 0 {
                contexts.remove(&key)
            } else {
                None
            }
        };
        // A callback capture can run application code when dropped.
        drop(removed);
    }

    #[cfg(test)]
    fn is_valid(&self, ctx_ptr: *const c_void) -> bool {
        self.contexts().contains_key(&(ctx_ptr as u64))
    }

    fn acquire(&self, ctx_ptr: *const c_void) -> Option<Arc<CallbackData>> {
        self.contexts()
            .get(&(ctx_ptr as u64))
            .map(|context| Arc::clone(&context.callback_data))
    }
}

/// This will be called by the ETW framework whenever an ETW event is available
extern "system" fn trace_callback_thunk(p_record: *mut Etw::EVENT_RECORD) {
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        let record_from_ptr = unsafe {
            // Safety: lifetime is valid at least until the end of the callback. A correct lifetime will be attached when we pass the reference to the child function
            EventRecord::from_ptr(p_record)
        };

        if let Some(event_record) = record_from_ptr {
            let p_user_context = event_record.user_context();
            if let Some(callback_data) = UNIQUE_VALID_CONTEXTS.acquire(p_user_context) {
                // The registry clone keeps callback data alive while this callback executes,
                // including callbacks delivered after CloseTrace reports pending.
                callback_data.on_event(event_record);
            }
        }
    })) {
        Ok(_) => {}
        Err(e) => {
            log::error!("UNIMPLEMENTED PANIC: {e:?}");
            std::process::exit(1);
        }
    }
}

fn filter_invalid_trace_handles(h: TraceHandle) -> Option<TraceHandle> {
    // See https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-opentracew#return-value
    // We're conservative and we always filter out u32::MAX, although it could be valid on 64-bit setups.
    // But it turns out runtime detection of the current OS bitness is not that easy. Plus, it is not clear whether this depends on how the architecture the binary is compiled for, or the actual OS architecture.
    if h.Value == u64::MAX || h.Value == u32::MAX as u64 {
        None
    } else {
        Some(h)
    }
}

fn filter_invalid_control_handle(h: ControlHandle) -> Option<ControlHandle> {
    // The control handle is 0 if the handle is not valid.
    // (https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew)
    if h.Value == 0 {
        None
    } else {
        Some(h)
    }
}

/// Create a new session.
///
/// This builds an `EventTraceProperties`, calls `StartTraceW` and returns the built `EventTraceProperties` as well as the trace ControlHandle
pub(crate) fn start_trace<T>(
    trace_name: &U16CStr,
    etl_dump_file: Option<(&U16CStr, DumpFileLoggingMode, Option<u32>)>,
    trace_properties: &TraceProperties,
    clock_type: ClockType,
    enable_flags: Etw::EVENT_TRACE_FLAG,
) -> EvntraceNativeResult<(EventTraceProperties, ControlHandle)>
where
    T: RealTimeTraceTrait,
{
    let mut properties = EventTraceProperties::new::<T>(
        trace_name,
        etl_dump_file,
        trace_properties,
        clock_type,
        enable_flags,
    );

    let mut control_handle = ControlHandle::default();
    let status = unsafe {
        // Safety:
        //  * first argument points to a valid and allocated address (this is an output and will be modified)
        //  * the input name is a separate, NUL-terminated allocation
        //  * properties points to the writable native header and its trailing strings
        Etw::StartTraceW(
            &mut control_handle,
            PCWSTR::from_raw(trace_name.as_ptr()),
            properties.as_mut_ptr(),
        )
    }
    .ok();

    if let Err(status) = status {
        let code = status.code();

        if code == ERROR_ALREADY_EXISTS.to_hresult() {
            return Err(EvntraceNativeError::AlreadyExist);
        } else if code != ERROR_SUCCESS.to_hresult() {
            return Err(EvntraceNativeError::IoError(io_error_from_hresult(code)));
        }
    }

    match filter_invalid_control_handle(control_handle) {
        None => Err(EvntraceNativeError::InvalidHandle),
        Some(handle) => Ok((properties, handle)),
    }
}

/// Subscribe to a started trace
///
/// Microsoft calls this "opening" the trace (and this calls `OpenTraceW`)
pub(crate) fn open_trace(
    subscription_source: SubscriptionSource,
    callback_data: &Arc<CallbackData>,
) -> EvntraceNativeResult<TraceHandle> {
    open_trace_with_mode(subscription_source, callback_data, false)
}
pub(crate) fn open_trace_with_mode(
    subscription_source: SubscriptionSource,
    callback_data: &Arc<CallbackData>,
    raw_timestamps: bool,
) -> EvntraceNativeResult<TraceHandle> {
    let mut log_file = EventTraceLogfile::create(
        callback_data,
        subscription_source,
        trace_callback_thunk,
        raw_timestamps,
    );

    let context = log_file.context_ptr();
    if let Err(ContextError::AlreadyExist) = UNIQUE_VALID_CONTEXTS.insert(callback_data) {
        // That's probably possible to get multiple handles to the same trace, by opening them multiple times.
        // But that's left as a future TODO. Making things right and safe is difficult enough with a single opening of the trace already.
        return Err(EvntraceNativeError::AlreadyExist);
    }

    let trace_handle = unsafe {
        // This function modifies the data pointed to by log_file.
        // This is fine because there is currently no other ref `self` (the current function takes a `&mut self`, and `self` is not used anywhere else in the current function)
        //
        // > On success, OpenTrace will update the structure with information from the opened file or session.
        // https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-opentracea
        Etw::OpenTraceW(log_file.as_mut_ptr())
    };

    if filter_invalid_trace_handles(trace_handle).is_none() {
        let error = std::io::Error::last_os_error();
        UNIQUE_VALID_CONTEXTS.remove_context(callback_data);
        Err(EvntraceNativeError::IoError(error))
    } else {
        UNIQUE_VALID_CONTEXTS.associate_trace(context, trace_handle);
        Ok(trace_handle)
    }
}

pub(crate) fn io_error_from_hresult(code: windows::core::HRESULT) -> std::io::Error {
    let raw = code.0 as u32;
    let value = if raw & 0xffff_0000 == 0x8007_0000 {
        (raw & 0xffff) as i32
    } else {
        code.0
    };
    std::io::Error::from_raw_os_error(value)
}

fn provider_status(status: windows::Win32::Foundation::WIN32_ERROR) -> EvntraceNativeResult<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(status.0 as i32),
        ))
    }
}

/// Attach a provider to a trace
pub(crate) fn enable_provider(
    control_handle: ControlHandle,
    provider: &Provider,
) -> EvntraceNativeResult<()> {
    match filter_invalid_control_handle(control_handle) {
        None => Err(EvntraceNativeError::InvalidHandle),
        Some(handle) => {
            let invalid_filter = |error: Box<dyn std::error::Error>| {
                EvntraceNativeError::IoError(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid ETW event filter: {error}"),
                ))
            };
            let filters = normalize_native_filters(provider.filters()).map_err(invalid_filter)?;
            let owned_event_filter_descriptors: Vec<EventFilterDescriptor> = filters
                .iter()
                .map(|filter| filter.to_event_filter_descriptor().map_err(invalid_filter))
                .collect::<Result<_, _>>()?;
            let parameters = EnableTraceParameters::create(
                provider.guid(),
                provider.trace_flags(),
                &owned_event_filter_descriptors,
            );

            let status = unsafe {
                Etw::EnableTraceEx2(
                    handle,
                    &provider.guid() as *const GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                    provider.level(),
                    provider.any(),
                    provider.all(),
                    0,
                    Some(parameters.as_ptr()),
                )
            };
            provider_status(status)
        }
    }
}

/// Remove a provider from a session owned by this controller.
pub(crate) fn disable_provider(
    control_handle: ControlHandle,
    guid: GUID,
) -> EvntraceNativeResult<()> {
    let handle =
        filter_invalid_control_handle(control_handle).ok_or(EvntraceNativeError::InvalidHandle)?;
    // Safety: the handle is valid and guid remains live for this synchronous call.
    let status = unsafe {
        Etw::EnableTraceEx2(
            handle,
            &guid,
            Etw::EVENT_CONTROL_CODE_DISABLE_PROVIDER.0,
            0,
            0,
            0,
            0,
            None,
        )
    };
    provider_status(status)
}

#[cfg(test)]
mod provider_status_tests {
    use super::*;
    use windows::Win32::Foundation::WIN32_ERROR;

    #[test]
    fn provider_errors_preserve_the_win32_code() {
        assert!(provider_status(ERROR_SUCCESS).is_ok());
        match provider_status(WIN32_ERROR(5)) {
            Err(EvntraceNativeError::IoError(error)) => assert_eq!(error.raw_os_error(), Some(5)),
            other => panic!("unexpected status: {:?}", other),
        }
    }
}

/// Set the full kernel group mask (including extended groups) of a kernel trace
///
/// This is not supported before Windows 8.
pub(crate) fn set_kernel_group_mask(
    control_handle: ControlHandle,
    group_mask: &PERFINFO_GROUPMASK,
) -> EvntraceNativeResult<()> {
    match filter_invalid_control_handle(control_handle) {
        None => Err(EvntraceNativeError::InvalidHandle),
        Some(handle) => {
            let res = unsafe {
                TraceSetInformation(
                    handle,
                    TraceSystemTraceEnableFlagsInfo,
                    group_mask as *const PERFINFO_GROUPMASK as *const c_void,
                    std::mem::size_of::<PERFINFO_GROUPMASK>() as u32,
                )
            };

            if res == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(EvntraceNativeError::IoError(
                    std::io::Error::from_raw_os_error(res.0 as i32),
                ))
            }
        }
    }
}

/// Enable stack tracing for the specified classic kernel events.
pub(crate) fn set_kernel_stack_tracing(
    control_handle: ControlHandle,
    events: &[crate::trace::KernelStackEvent],
) -> EvntraceNativeResult<()> {
    let handle =
        filter_invalid_control_handle(control_handle).ok_or(EvntraceNativeError::InvalidHandle)?;
    let native: Vec<Etw::CLASSIC_EVENT_ID> = events
        .iter()
        .map(|event| Etw::CLASSIC_EVENT_ID {
            EventGuid: event.guid,
            Type: event.opcode,
            Reserved: [0; 7],
        })
        .collect();
    // SAFETY: native is a live, contiguous array of CLASSIC_EVENT_ID values and
    // the builder validates the maximum of 256 entries before opening a session.
    let status = unsafe {
        TraceSetInformation(
            handle,
            Etw::TraceStackTracingInfo,
            native.as_ptr().cast(),
            (native.len() * std::mem::size_of::<Etw::CLASSIC_EVENT_ID>()) as u32,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(EvntraceNativeError::IoError(
            std::io::Error::from_raw_os_error(status.0 as i32),
        ))
    }
}

/// Start processing a trace (this call is blocking until the trace is stopped)
///
/// You probably want to spawn a thread that will block on this call.
pub(crate) fn process_trace(trace_handle: TraceHandle) -> EvntraceNativeResult<()> {
    if filter_invalid_trace_handles(trace_handle).is_none() {
        Err(EvntraceNativeError::InvalidHandle)
    } else {
        let processing = UNIQUE_VALID_CONTEXTS.begin_processing(trace_handle);
        let result = unsafe {
            // We want to start processing events as soon as January 1601.
            // * for ETL file traces, this is fine, this means "process everything from the file"
            // * for real-time traces, this means we might process a few events already waiting in the buffers when the processing is starting. This is fine, I suppose.
            let mut start = FILETIME::default();
            Etw::ProcessTrace(&[trace_handle], Some(&mut start as *mut FILETIME), None)
        }
        .ok();

        if let Some(callback_data) = processing {
            UNIQUE_VALID_CONTEXTS.end_processing(&callback_data);
        }
        result.map_err(|err| EvntraceNativeError::IoError(io_error_from_hresult(err.code())))
    }
}

/// Call `ControlTraceW` on the trace
///
/// # Notes
///
/// In case you want to stop the trace, you probably want to drop the instance rather than calling `control(EVENT_TRACE_CONTROL_STOP)` yourself,
/// because stop the trace makes the trace handle invalid.
/// A stopped trace could theoretically(?) be re-used, but the trace handle should be re-created, so `open` should be called again.
pub(crate) fn control_trace(
    properties: &mut EventTraceProperties,
    control_handle: ControlHandle,
    control_code: Etw::EVENT_TRACE_CONTROL,
) -> EvntraceNativeResult<()> {
    match filter_invalid_control_handle(control_handle) {
        None => Err(EvntraceNativeError::InvalidHandle),
        Some(handle) => {
            properties.prepare_for_control();
            let result = unsafe {
                // Safety:
                //  * the trace handle is valid (by construction)
                //  * depending on the control code, the `Properties` can be mutated. This is fine because properties is declared as `&mut` in this function, which means no other Rust function has a reference to it, and the mutation can only happen in the call to `ControlTraceW`, which returns immediately.
                Etw::ControlTraceW(
                    handle,
                    PCWSTR::null(),
                    properties.as_mut_ptr(),
                    control_code,
                )
            }
            .ok();

            result.map_err(|err| EvntraceNativeError::IoError(io_error_from_hresult(err.code())))
        }
    }
}

/// Similar to [`control_trace`], but using a trace name instead of a handle
pub(crate) fn control_trace_by_name(
    properties: &mut EventTraceProperties,
    trace_name: &U16CStr,
    control_code: Etw::EVENT_TRACE_CONTROL,
) -> windows::core::Result<()> {
    properties.prepare_for_control();
    unsafe {
        // Safety:
        //  * depending on the control code, the `Properties` can be mutated. This is fine because properties is declared as `&mut` in this function, which means no other Rust function has a reference to it, and the mutation can only happen in the call to `ControlTraceW`, which returns immediately.
        Etw::ControlTraceW(
            Etw::CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR::from_raw(trace_name.as_ptr()),
            properties.as_mut_ptr(),
            control_code,
        )
    }
    .ok()
}

/// Close the trace
///
/// It is suggested to stop the trace immediately after `close`ing it (that's what it done in the `impl Drop`), because I'm not sure how sensible it is to call other methods (apart from `stop`) afterwards
///
/// In case ETW reports there are still events in the queue that are still to trigger callbacks, this returns Ok(true).<br/>
/// If no further event callback will be invoked, this returns Ok(false)<br/>
/// On error, this returns an `Err`
pub(crate) fn close_trace(
    trace_handle: TraceHandle,
    callback_data: &Arc<CallbackData>,
) -> EvntraceNativeResult<bool> {
    match filter_invalid_trace_handles(trace_handle) {
        None => Err(EvntraceNativeError::InvalidHandle),
        Some(handle) => {
            let status = unsafe { Etw::CloseTrace(handle) }.ok();

            match status {
                Ok(()) => {
                    UNIQUE_VALID_CONTEXTS.remove_context(callback_data);
                    Ok(false)
                }
                Err(err) if err.code() == ERROR_CTX_CLOSE_PENDING.to_hresult() => {
                    UNIQUE_VALID_CONTEXTS.mark_close_pending(callback_data);
                    Ok(true)
                }
                Err(err) => Err(EvntraceNativeError::IoError(io_error_from_hresult(
                    err.code(),
                ))),
            }
        }
    }
}

/// Queries the system for system-wide ETW information (that does not require an active session).
pub(crate) fn query_info(class: TraceInformation, buf: &mut [u8]) -> EvntraceNativeResult<()> {
    let result = unsafe {
        Etw::TraceQueryInformation(
            Etw::CONTROLTRACE_HANDLE { Value: 0 },
            TRACE_QUERY_INFO_CLASS(class as i32),
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            None,
        )
    }
    .ok();

    result.map_err(|err| EvntraceNativeError::IoError(io_error_from_hresult(err.code())))
}

#[cfg(test)]
mod context_tests {
    use super::*;
    use crate::trace::callback_data::RealTimeCallbackData;

    fn registered_context(contexts: &UniqueValidContexts) -> (Arc<CallbackData>, TraceHandle) {
        let callback = Arc::new(CallbackData::RealTime(RealTimeCallbackData::new(
            crate::trace::TraceKind::User,
        )));
        let handle = TraceHandle { Value: 1 };
        assert!(contexts.insert(&callback).is_ok());
        contexts.associate_trace(Arc::as_ptr(&callback).cast(), handle);
        (callback, handle)
    }

    #[test]
    fn registered_context_survives_owner_move_and_drop() {
        let contexts = UniqueValidContexts::new();
        let (callback, _) = registered_context(&contexts);
        let context = Arc::as_ptr(&callback).cast();
        let weak = Arc::downgrade(&callback);

        let moved_owner = Some(callback);
        drop(moved_owner);
        let retained = contexts
            .acquire(context)
            .expect("registry owns the callback");
        assert_eq!(Arc::as_ptr(&retained).cast(), context);

        contexts.mark_close_pending(&retained);
        assert!(!contexts.is_valid(context));
        drop(retained);
        assert!(weak.upgrade().is_none());
    }
    #[test]
    fn processing_can_finish_before_the_handle_is_closed() {
        let contexts = UniqueValidContexts::new();
        let (callback, handle) = registered_context(&contexts);
        let context = Arc::as_ptr(&callback).cast();

        for _ in 0..2 {
            let processing = contexts.begin_processing(handle).unwrap();
            contexts.end_processing(&processing);
            assert!(contexts.is_valid(context));
        }

        contexts.remove_context(&callback);
        assert!(!contexts.is_valid(context));
    }

    #[test]
    fn pending_close_keeps_context_until_all_processing_calls_finish() {
        let contexts = UniqueValidContexts::new();
        let (callback, handle) = registered_context(&contexts);
        let context = Arc::as_ptr(&callback).cast();
        let first = contexts.begin_processing(handle).unwrap();
        let second = contexts.begin_processing(handle).unwrap();

        contexts.mark_close_pending(&callback);
        contexts.end_processing(&second);
        assert!(contexts.acquire(context).is_some());

        contexts.end_processing(&first);
        assert!(!contexts.is_valid(context));
    }

    #[test]
    fn pending_close_releases_context_if_processing_just_finished() {
        let contexts = UniqueValidContexts::new();
        let (callback, handle) = registered_context(&contexts);
        let processing = contexts.begin_processing(handle).unwrap();
        contexts.end_processing(&processing);
        contexts.mark_close_pending(&callback);
        assert!(!contexts.is_valid(Arc::as_ptr(&callback).cast()));
    }

    #[test]
    fn poisoned_contexts_lock_is_recovered() {
        let contexts = UniqueValidContexts::new();
        let callback = Arc::new(CallbackData::RealTime(RealTimeCallbackData::new(
            crate::trace::TraceKind::User,
        )));
        let ctx = Arc::as_ptr(&callback) as *const c_void;
        assert!(contexts.insert(&callback).is_ok());

        let _ = std::panic::catch_unwind(|| {
            let _guard = contexts.0.lock().unwrap();
            panic!("poison the contexts lock");
        });
        assert!(contexts.0.is_poisoned());

        assert!(contexts.is_valid(ctx));
        assert!(matches!(
            contexts.insert(&callback),
            Err(ContextError::AlreadyExist)
        ));
        contexts.remove_context(&callback);
        assert!(!contexts.is_valid(ctx));
        assert!(contexts.insert(&callback).is_ok());
        contexts.remove_context(&callback);
    }
}

#[cfg(test)]
mod hresult_tests {
    use super::io_error_from_hresult;
    use windows::core::HRESULT;

    #[test]
    fn win32_hresult_preserves_permission_denied() {
        let error = io_error_from_hresult(HRESULT(0x8007_0005u32 as i32));
        assert_eq!(error.raw_os_error(), Some(5));
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn non_win32_hresult_is_preserved() {
        assert_eq!(
            io_error_from_hresult(HRESULT(0x8000_4005u32 as i32)).raw_os_error(),
            Some(0x8000_4005u32 as i32)
        );
    }
}
