//! Basic ETW types
//!
//! The `etw_types` module provides an abstraction over the basic ETW types needed to control and
//! parse a trace session. Most of the types in this module are wrappers over the windows bindings
//! using the newtype pattern to extend their implementations
//!
//! In most cases a user of the crate won't have to deal with this and can directly obtain the data
//! needed by using the functions exposed by the modules at the crate level
#![allow(clippy::bad_bit_mask)]

use crate::provider::event_filter::EventFilterDescriptor;
use crate::provider::TraceFlags;
use crate::trace::callback_data::CallbackData;
use crate::trace::{RealTimeTraceTrait, TraceProperties};
use std::ffi::{c_void, OsString};
use std::fmt::Formatter;
use std::marker::PhantomData;
use std::sync::Arc;

use widestring::{U16CStr, U16CString};
use windows::core::GUID;
use windows::core::PWSTR;
use windows::Win32::System::Diagnostics::Etw;
use windows::Win32::System::Diagnostics::Etw::EVENT_FILTER_DESCRIPTOR;

pub(crate) mod event_record;
pub(crate) mod extended_data;

pub const TRACE_NAME_MAX_CHARS: usize = 200; // Microsoft documentation says the limit is 1024, but do not trust us. Experience shows that traces with names longer than ~240 character silently fail.

/// This enum is <https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ne-evntrace-trace_query_info_class>
///
/// Re-defining it here, because all these values are not defined in windows-rs (yet?)
#[derive(Debug, Copy, Clone)]
#[allow(dead_code)]
#[non_exhaustive]
#[repr(i32)]
pub enum TraceInformation {
    TraceGuidQueryList,
    TraceGuidQueryInfo,
    TraceGuidQueryProcess,
    TraceStackTracingInfo,
    TraceSystemTraceEnableFlagsInfo,
    TraceSampledProfileIntervalInfo,
    TraceProfileSourceConfigInfo,
    TraceProfileSourceListInfo,
    TracePmcEventListInfo,
    TracePmcCounterListInfo,
    TraceSetDisallowList,
    TraceVersionInfo,
    TraceGroupQueryList,
    TraceGroupQueryInfo,
    TraceDisallowListQuery,
    TraceInfoReserved15,
    TracePeriodicCaptureStateListInfo,
    TracePeriodicCaptureStateInfo,
    TraceProviderBinaryTracking,
    TraceMaxLoggersQuery,
    TraceLbrConfigurationInfo,
    TraceLbrEventListInfo,
    /// Query the maximum PMC counters that can be specified simultaneously.
    /// May be queried without an active ETW session.
    ///
    /// Output: u32
    TraceMaxPmcCounterQuery,
    TraceStreamCount,
    TraceStackCachingInfo,
    TracePmcCounterOwners,
    TraceUnifiedStackCachingInfo,
    TracePmcSessionInformation,
    MaxTraceSetInfoClass,
}

#[allow(dead_code)]
pub(crate) enum ControlValues {
    Query = 0,
    Stop = 1,
    Update = 2,
}

/// Clock that stamps the events of a trace session
///
/// See the `ClientContext` member of <https://learn.microsoft.com/en-us/windows/win32/etw/wnode-header>
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ClockType {
    /// > Query performance counter (QPC). The QPC counter provides a high-resolution time stamp that is not affected by adjustments to the system clock.
    ///
    /// A change of the system time after the session start thus shifts the time stamps that `ProcessTrace` reports.
    #[default]
    QueryPerformanceCounter = 1,
    /// > System time. The system time provides a time stamp that tracks changes to the system's clock.
    ///
    /// An adjustment of the system time during the trace can thus change the order of the time stamps.
    SystemTime = 2,
    /// > CPU cycle counter. The CPU counter provides the highest resolution time stamp and is the least resource-intensive to retrieve. However, the CPU counter is unreliable and should not be used in production.
    CpuCycleCounter = 3,
}

bitflags! {
    /// Logging Mode constants that applies to a general trace
    ///
    /// This is a subset of <https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants>
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct LoggingMode: u32 {
        // Commented values only apply to DumpFileLoggingMod

        // EVENT_TRACE_FILE_MODE_NONE
        // EVENT_TRACE_FILE_MODE_SEQUENTIAL
        // EVENT_TRACE_FILE_MODE_CIRCULAR
        // EVENT_TRACE_FILE_MODE_APPEND
        // EVENT_TRACE_FILE_MODE_NEWFILE
        // EVENT_TRACE_FILE_MODE_PREALLOCATE
        const EVENT_TRACE_NONSTOPPABLE_MODE =          Etw::EVENT_TRACE_NONSTOPPABLE_MODE;
        const EVENT_TRACE_SECURE_MODE =                Etw::EVENT_TRACE_SECURE_MODE;
        const EVENT_TRACE_REAL_TIME_MODE =             Etw::EVENT_TRACE_REAL_TIME_MODE;
        // On Windows Vista or later, this mode is not applicable should not be used.
        // EVENT_TRACE_DELAY_OPEN_FILE_MODE
        const EVENT_TRACE_BUFFERING_MODE =             Etw::EVENT_TRACE_BUFFERING_MODE;
        const EVENT_TRACE_PRIVATE_LOGGER_MODE =        Etw::EVENT_TRACE_PRIVATE_LOGGER_MODE;
        // EVENT_TRACE_USE_KBYTES_FOR_SIZE
        // EVENT_TRACE_USE_GLOBAL_SEQUENCE
        // EVENT_TRACE_USE_LOCAL_SEQUENCE
        const EVENT_TRACE_PRIVATE_IN_PROC =            Etw::EVENT_TRACE_PRIVATE_IN_PROC;
        const EVENT_TRACE_MODE_RESERVED =              Etw::EVENT_TRACE_MODE_RESERVED;
        const EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN =    Etw::EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN;
        const EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN = Etw::EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN;
        const EVENT_TRACE_USE_PAGED_MEMORY =           Etw::EVENT_TRACE_USE_PAGED_MEMORY;
        const EVENT_TRACE_SYSTEM_LOGGER_MODE =         Etw::EVENT_TRACE_SYSTEM_LOGGER_MODE;
        const EVENT_TRACE_INDEPENDENT_SESSION_MODE =   Etw::EVENT_TRACE_INDEPENDENT_SESSION_MODE;
        const EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING = Etw::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        const EVENT_TRACE_ADDTO_TRIAGE_DUMP =          Etw::EVENT_TRACE_ADDTO_TRIAGE_DUMP;
    }
}

impl LoggingMode {
    /// Constructs flags from their raw bits, preserving every bit.
    ///
    /// # Safety
    /// The caller must ensure that all bits correspond to defined flags or
    /// that any extra bits are valid for this flag type.
    #[inline]
    pub const unsafe fn from_bits_unchecked(bits: u32) -> Self {
        Self::from_bits_retain(bits)
    }
}

bitflags! {
    /// Logging Mode constants that applies to a dump file.
    ///
    /// This is a subset of <https://learn.microsoft.com/en-us/windows/win32/etw/logging-mode-constants>
    ///
    /// See the documentation of [`crate::trace::TraceBuilder::set_etl_dump_file`] for more info.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct DumpFileLoggingMode: u32 {
        // Commented values only apply to LoggingMode

        /// > Same as EVENT_TRACE_FILE_MODE_SEQUENTIAL with no maximum file size specified.
        const EVENT_TRACE_FILE_MODE_NONE =             Etw::EVENT_TRACE_FILE_MODE_NONE;
        /// > Writes events to a log file sequentially; stops when the file reaches its maximum size.Do not use with EVENT_TRACE_FILE_MODE_CIRCULAR or EVENT_TRACE_FILE_MODE_NEWFILE.
        ///
        /// Note: "stop" here means "stop appending to the file", not "stop the trace"
        const EVENT_TRACE_FILE_MODE_SEQUENTIAL =       Etw::EVENT_TRACE_FILE_MODE_SEQUENTIAL;
        /// > Writes events to a log file. After the file reaches the maximum size, the oldest events are replaced with incoming events.Note that the contents of the circular log file may appear out of order on multiprocessor computers.<br/>
        /// > Do not use with EVENT_TRACE_FILE_MODE_APPEND, EVENT_TRACE_FILE_MODE_NEWFILE, or EVENT_TRACE_FILE_MODE_SEQUENTIAL.
        const EVENT_TRACE_FILE_MODE_CIRCULAR =         Etw::EVENT_TRACE_FILE_MODE_CIRCULAR;
        /// > Appends events to an existing sequential log file. If the file does not exist, it is created. Use only if you specify system time for the clock resolution, otherwise, ProcessTrace will return events with incorrect time stamps. When using EVENT_TRACE_FILE_MODE_APPEND, the values for BufferSize, NumberOfProcessors, and ClockType must be explicitly provided and must be the same in both the logger and the file being appended.<br/>
        /// > Do not use with EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_FILE_MODE_CIRCULAR, EVENT_TRACE_FILE_MODE_NEWFILE, or EVENT_TRACE_PRIVATE_LOGGER_MODE.
        const EVENT_TRACE_FILE_MODE_APPEND =           Etw::EVENT_TRACE_FILE_MODE_APPEND;
        /// > Automatically switches to a new log file when the file reaches the maximum size. The MaximumFileSize member of EVENT_TRACE_PROPERTIES must be set.The specified file name must be a formatted string (for example, the string contains a %d, such as c:\test%d.etl). Each time a new file is created, a counter is incremented and its value is used, the formatted string is updated, and the resulting string is used as the file name.<br/>
        /// > This option is not allowed for private event tracing sessions and should not be used for NT kernel logger sessions.<br/>
        /// > Do not use with EVENT_TRACE_FILE_MODE_CIRCULAR, EVENT_TRACE_FILE_MODE_APPEND or EVENT_TRACE_FILE_MODE_SEQUENTIAL.
        const EVENT_TRACE_FILE_MODE_NEWFILE =          Etw::EVENT_TRACE_FILE_MODE_NEWFILE;
        /// > Reserves EVENT_TRACE_PROPERTIES.MaximumFileSize bytes of disk space for the log file in advance. The file occupies the entire space during logging, for both circular and sequential log files. When you stop the session, the log file is reduced to the size needed. You must set EVENT_TRACE_PROPERTIES.MaximumFileSize.<br/>
        /// > You cannot use the mode for private event tracing sessions.
        const EVENT_TRACE_FILE_MODE_PREALLOCATE =      Etw::EVENT_TRACE_FILE_MODE_PREALLOCATE;
        // EVENT_TRACE_NONSTOPPABLE_MODE
        // EVENT_TRACE_SECURE_MODE
        // EVENT_TRACE_REAL_TIME_MODE
        // On Windows Vista or later, this mode is not applicable should not be used.
        // EVENT_TRACE_DELAY_OPEN_FILE_MODE
        // EVENT_TRACE_BUFFERING_MODE
        // EVENT_TRACE_PRIVATE_LOGGER_MODE
        /// > Use kilobytes as the unit of measure for specifying the size of a file. The default unit of measure is megabytes. This mode applies to the MaxFileSize registry value for an AutoLogger session and the MaximumFileSize member of EVENT_TRACE_PROPERTIES.
        const EVENT_TRACE_USE_KBYTES_FOR_SIZE =        Etw::EVENT_TRACE_USE_KBYTES_FOR_SIZE;
        /// > Uses sequence numbers that are unique across event tracing sessions. This mode only applies to events logged using the TraceMessage function. For more information, see TraceMessage for usage details.<br/>
        /// > EVENT_TRACE_USE_GLOBAL_SEQUENCE and EVENT_TRACE_USE_LOCAL_SEQUENCE are mutually exclusive.
        const EVENT_TRACE_USE_GLOBAL_SEQUENCE =        Etw::EVENT_TRACE_USE_GLOBAL_SEQUENCE;
        /// > Uses sequence numbers that are unique only for an individual event tracing session. This mode only applies to events logged using the TraceMessage function. For more information, see TraceMessage for usage details.<br/>
        /// > EVENT_TRACE_USE_GLOBAL_SEQUENCE and EVENT_TRACE_USE_LOCAL_SEQUENCE are mutually exclusive.
        const EVENT_TRACE_USE_LOCAL_SEQUENCE =         Etw::EVENT_TRACE_USE_LOCAL_SEQUENCE;
        // EVENT_TRACE_PRIVATE_IN_PROC
        // EVENT_TRACE_MODE_RESERVED
        // EVENT_TRACE_STOP_ON_HYBRID_SHUTDOWN
        // EVENT_TRACE_PERSIST_ON_HYBRID_SHUTDOWN
        // EVENT_TRACE_USE_PAGED_MEMORY
        // EVENT_TRACE_SYSTEM_LOGGER_MODE
        // EVENT_TRACE_INDEPENDENT_SESSION_MODE
        // EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING
        // EVENT_TRACE_ADDTO_TRIAGE_DUMP
    }
}

impl DumpFileLoggingMode {
    /// Constructs flags from their raw bits, preserving every bit.
    ///
    /// # Safety
    /// The caller must ensure that all bits correspond to defined flags or
    /// that any extra bits are valid for this flag type.
    #[inline]
    pub const unsafe fn from_bits_unchecked(bits: u32) -> Self {
        Self::from_bits_retain(bits)
    }
}

impl std::default::Default for DumpFileLoggingMode {
    fn default() -> Self {
        Self::EVENT_TRACE_FILE_MODE_NONE
    }
}

/// The data source the trace is subscribed to
#[derive(Clone, Debug)]
pub enum SubscriptionSource {
    /// Subscribe to a real-time session
    RealTimeSession(U16CString),
    /// Open an ETL file
    FromFile(U16CString),
}

/// Wrapper over an [EVENT_TRACE_PROPERTIES](https://docs.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_properties), and its allocated companion members
///
/// A native properties header followed by its UTF-16 strings.
/// The allocation remains stable when this wrapper is moved.
pub struct EventTraceProperties {
    storage: Vec<u64>,
}

const _: () =
    assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<Etw::EVENT_TRACE_PROPERTIES>());
pub(crate) const ETW_LOG_FILE_NAME_MAX_UNITS: usize = 1024;
const CONTROL_NAME_CAPACITY: usize = 1025;

impl std::fmt::Debug for EventTraceProperties {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventTraceProperties")
            .field("name", &self.name())
            .finish()
    }
}

impl EventTraceProperties {
    pub(crate) fn new<T>(
        trace_name: &U16CStr,
        etl_dump_file: Option<(&U16CStr, DumpFileLoggingMode, Option<u32>)>,
        trace_properties: &TraceProperties,
        clock_type: ClockType,
        enable_flags: Etw::EVENT_TRACE_FLAG,
    ) -> Self
    where
        T: RealTimeTraceTrait,
    {
        let mut header = Etw::EVENT_TRACE_PROPERTIES::default();
        header.Wnode.Guid = T::trace_guid();
        header.Wnode.Flags = Etw::WNODE_FLAG_TRACED_GUID;
        header.Wnode.ClientContext = clock_type as u32;
        header.BufferSize = trace_properties.buffer_size;
        header.MinimumBuffers = trace_properties.min_buffer;
        header.MaximumBuffers = trace_properties.max_buffer;
        header.FlushTimer = trace_properties
            .flush_timer
            .as_secs()
            .clamp(1, u32::MAX as u64) as u32;
        header.LogFileMode = if !trace_properties.log_file_mode.is_empty() {
            trace_properties.log_file_mode.bits()
        } else {
            (LoggingMode::EVENT_TRACE_REAL_TIME_MODE
                | LoggingMode::EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING)
                .bits()
        };
        header.LogFileMode |= T::augmented_file_mode();
        header.EnableFlags = enable_flags;
        let path = etl_dump_file.map(|(path, mode, max_size)| {
            header.LogFileMode |= mode.bits();
            if let Some(max_size) = max_size {
                header.MaximumFileSize = max_size;
            }
            path
        });
        // ETW may append a process ID or sequence number to these file names.
        let path_capacity = path.map_or(0, |p| {
            if header.LogFileMode
                & (Etw::EVENT_TRACE_PRIVATE_LOGGER_MODE | Etw::EVENT_TRACE_FILE_MODE_NEWFILE)
                != 0
            {
                CONTROL_NAME_CAPACITY
            } else {
                p.len() + 1
            }
        });
        Self::allocate(
            header,
            trace_name.as_slice_with_nul(),
            path.map(U16CStr::as_slice_with_nul),
            trace_name.len() + 1,
            path_capacity,
        )
    }

    fn allocate(
        mut header: Etw::EVENT_TRACE_PROPERTIES,
        name: &[u16],
        path: Option<&[u16]>,
        name_capacity: usize,
        path_capacity: usize,
    ) -> Self {
        let header_bytes = std::mem::size_of::<Etw::EVENT_TRACE_PROPERTIES>();
        let name_offset = header_bytes;
        let path_offset = name_offset + name_capacity * 2;
        let bytes = path_offset + path_capacity * 2;
        let mut storage = vec![0u64; bytes.div_ceil(std::mem::size_of::<u64>())];
        header.Wnode.BufferSize = (storage.len() * std::mem::size_of::<u64>()) as u32;
        header.LoggerNameOffset = name_offset as u32;
        header.LogFileNameOffset = if path_capacity == 0 {
            0
        } else {
            path_offset as u32
        };
        // Safety: the allocation is aligned for the header, fully initialized, and has room
        // for the header and both bounded, NUL-terminated UTF-16 strings.
        unsafe {
            let base = storage.as_mut_ptr().cast::<u8>();
            base.cast::<Etw::EVENT_TRACE_PROPERTIES>().write(header);
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                base.add(name_offset).cast::<u16>(),
                name.len(),
            );
            if let Some(path) = path {
                std::ptr::copy_nonoverlapping(
                    path.as_ptr(),
                    base.add(path_offset).cast::<u16>(),
                    path.len(),
                );
            }
        }
        Self { storage }
    }

    fn header(&self) -> &Etw::EVENT_TRACE_PROPERTIES {
        // Safety: allocate initializes the aligned header at the start of storage.
        unsafe { &*self.storage.as_ptr().cast::<Etw::EVENT_TRACE_PROPERTIES>() }
    }

    fn wide_at(&self, offset: u32) -> Option<&[u16]> {
        let offset = offset as usize;
        let bytes = self.storage.len() * std::mem::size_of::<u64>();
        if offset < std::mem::size_of::<Etw::EVENT_TRACE_PROPERTIES>()
            || offset >= bytes
            || offset & 1 != 0
        {
            return None;
        }
        // Safety: the offset is aligned for u16 and lies in the initialized allocation.
        let units = unsafe {
            std::slice::from_raw_parts(
                self.storage.as_ptr().cast::<u8>().add(offset).cast::<u16>(),
                (bytes - offset) / 2,
            )
        };
        let end = units.iter().position(|&unit| unit == 0)?;
        Some(&units[..=end])
    }

    /// ControlTrace may return both names, including a file name unknown to the caller.
    pub(crate) fn prepare_for_control(&mut self) {
        let header = *self.header();
        let name = self.wide_at(header.LoggerNameOffset).unwrap_or(&[0]);
        let path = self.wide_at(header.LogFileNameOffset).unwrap_or(&[0]);
        // ETW documents a maximum of 1024 characters for each name.
        let name = &name[..name.len().min(CONTROL_NAME_CAPACITY)];
        let path = &path[..path.len().min(CONTROL_NAME_CAPACITY)];
        let replacement = Self::allocate(
            header,
            name,
            Some(path),
            CONTROL_NAME_CAPACITY,
            CONTROL_NAME_CAPACITY,
        );
        *self = replacement;
    }

    /// Return the native header pointer for a synchronous ETW call.
    pub unsafe fn as_mut_ptr(&mut self) -> *mut Etw::EVENT_TRACE_PROPERTIES {
        self.storage.as_mut_ptr().cast()
    }

    pub fn name(&self) -> OsString {
        self.wide_at(self.header().LoggerNameOffset)
            .and_then(|units| U16CStr::from_slice_truncate(units).ok())
            .map(|name| name.to_os_string())
            .unwrap_or_else(|| OsString::from("<invalid name>"))
    }
}

/// Newtype wrapper over an [EVENT_TRACE_LOGFILEW]
///
/// Its lifetime is tied a to [`CallbackData`] because it contains raw pointers to it.
///
/// [EVENT_TRACE_LOGFILEW]: https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Diagnostics/Etw/struct.EVENT_TRACE_LOGFILEW.html
#[repr(C)]
#[derive(Clone)]
pub struct EventTraceLogfile<'callbackdata> {
    native: Etw::EVENT_TRACE_LOGFILEW,
    owned_subscription_source: SubscriptionSource,
    lifetime: PhantomData<&'callbackdata CallbackData>,
}

impl<'callbackdata> EventTraceLogfile<'callbackdata> {
    /// Create a new instance
    pub fn create(
        callback_data: &'callbackdata Arc<CallbackData>,
        subscription_source: SubscriptionSource,
        callback: unsafe extern "system" fn(*mut Etw::EVENT_RECORD),
        raw_timestamps: bool,
    ) -> Self {
        let not_really_mut_ptr = Arc::as_ptr(callback_data) as *const c_void as *mut c_void; // The registry owns the Arc while Windows may invoke the callback.

        let native = Etw::EVENT_TRACE_LOGFILEW {
            Anonymous2: Etw::EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(callback),
            },
            Context: not_really_mut_ptr,
            ..Default::default()
        };

        let mut log_file = Self {
            native,
            owned_subscription_source: subscription_source,
            lifetime: PhantomData,
        };

        let raw_mode = if raw_timestamps {
            Etw::PROCESS_TRACE_MODE_RAW_TIMESTAMP
        } else {
            0
        };

        // What should we subscribe to?
        match &mut log_file.owned_subscription_source {
            SubscriptionSource::RealTimeSession(wide_logger_name) => {
                log_file.native.LoggerName = PWSTR(wide_logger_name.as_mut_ptr());

                log_file.native.Anonymous1 = Etw::EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: Etw::PROCESS_TRACE_MODE_REAL_TIME
                        | Etw::PROCESS_TRACE_MODE_EVENT_RECORD
                        | raw_mode,
                };
            }
            SubscriptionSource::FromFile(wide_file_name) => {
                log_file.native.LogFileName = PWSTR(wide_file_name.as_mut_ptr());

                log_file.native.Anonymous1 = Etw::EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: Etw::PROCESS_TRACE_MODE_EVENT_RECORD | raw_mode,
                };
            }
        }

        log_file
    }

    /// Retrieve the windows-rs compatible pointer to the contained `EVENT_TRACE_LOGFILEA`
    ///
    /// # Safety
    ///
    /// This pointer is valid as long as [`Self`] is alive (and not modified elsewhere)<br/>
    /// Note that `OpenTraceW` **will** modify its content on output, and thus you should make sure to be the only user of this instance.
    pub(crate) unsafe fn as_mut_ptr(&mut self) -> *mut Etw::EVENT_TRACE_LOGFILEW {
        &mut self.native as *mut Etw::EVENT_TRACE_LOGFILEW
    }

    /// The current Context pointer.
    pub fn context_ptr(&self) -> *const std::ffi::c_void {
        self.native.Context
    }
}

/// Newtype wrapper over an [ENABLE_TRACE_PARAMETERS]
///
/// [ENABLE_TRACE_PARAMETERS]: https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Diagnostics/Etw/struct.ENABLE_TRACE_PARAMETERS.html
#[repr(C)]
#[derive(Clone, Default)]
pub struct EnableTraceParameters<'filters> {
    native: Etw::ENABLE_TRACE_PARAMETERS,
    /// `native` has pointers to an array of EVENT_FILTER_DESCRIPTOR, let's store it here
    array_of_event_filter_descriptor: Vec<EVENT_FILTER_DESCRIPTOR>,
    /// `array_of_event_filter_descriptor` points to data somewhere else. Let's bind it to their lifetime
    lifetime: PhantomData<&'filters EventFilterDescriptor>,
}

impl<'filters> EnableTraceParameters<'filters> {
    pub fn create(
        guid: GUID,
        trace_flags: TraceFlags,
        filters: &'filters [EventFilterDescriptor],
    ) -> Self {
        let mut params = EnableTraceParameters::default();
        params.native.ControlFlags = 0;
        params.native.Version = Etw::ENABLE_TRACE_PARAMETERS_VERSION_2;
        params.native.SourceId = guid;
        params.native.EnableProperty = trace_flags.bits();

        // Note: > Each type of filter (a specific Type member) may only appear once in a call to the EnableTraceEx2 function.
        //       https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2#remarks
        //       > The maximum number of filters that can be included in a call to EnableTraceEx2 is set by MAX_EVENT_FILTERS_COUNT
        params.array_of_event_filter_descriptor = filters
            .iter()
            .map(|efd| efd.as_event_filter_descriptor())
            .collect();
        params.native.FilterDescCount = params.array_of_event_filter_descriptor.len() as u32; // (let's assume we won't try to fit more than 4 billion filters)
        if filters.is_empty() {
            params.native.EnableFilterDesc = std::ptr::null_mut();
        } else {
            params.native.EnableFilterDesc = params.array_of_event_filter_descriptor.as_mut_ptr();
        }

        params
    }

    /// Returns an unsafe pointer over the wrapped `ENABLE_TRACE_PARAMETERS`
    ///
    /// # Safety
    ///
    /// This pointer is valid as long `self` is valid (and not mutated)
    pub fn as_ptr(&self) -> *const Etw::ENABLE_TRACE_PARAMETERS {
        &self.native as *const _
    }
}

/// Wrapper over the [DECODING_SOURCE] type
///
/// [DECODING_SOURCE]: https://learn.microsoft.com/en-us/windows/win32/api/tdh/ne-tdh-decoding_source
#[derive(Debug)]
pub enum DecodingSource {
    DecodingSourceXMLFile,
    DecodingSourceWbem,
    DecodingSourceWPP,
    DecodingSourceTlg,
    DecodingSourceMax,
    /// A schema explicitly registered with the locator.
    Custom,
}

impl From<Etw::DECODING_SOURCE> for DecodingSource {
    fn from(val: Etw::DECODING_SOURCE) -> Self {
        match val {
            Etw::DecodingSourceXMLFile => DecodingSource::DecodingSourceXMLFile,
            Etw::DecodingSourceWbem => DecodingSource::DecodingSourceWbem,
            Etw::DecodingSourceWPP => DecodingSource::DecodingSourceWPP,
            Etw::DecodingSourceTlg => DecodingSource::DecodingSourceTlg,
            _ => DecodingSource::DecodingSourceMax,
        }
    }
}

// Safe cast (EVENT_HEADER_FLAG_32_BIT_HEADER = 32)
#[doc(hidden)]
pub const EVENT_HEADER_FLAG_32_BIT_HEADER: u16 = Etw::EVENT_HEADER_FLAG_32_BIT_HEADER as u16;

const PERF_MASK_INDEX: u32 = 0xe000_0000;
const PERF_MASK_INDEX_SHIFT: u32 = 29;
const PERF_MASK_GROUP: u32 = !PERF_MASK_INDEX;
const PERF_NUM_MASKS: usize = 8;

/// Kernel group mask, as passed to `TraceSetInformation(TraceSystemTraceEnableFlagsInfo)`
///
/// `masks[0]` holds the classic `EVENT_TRACE_PROPERTIES::EnableFlags`. A `PERFINFO_MASK` value
/// encodes the index of the mask it belongs to in its top 3 bits, and the bits to set in that mask
/// in the remaining ones.
#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PERFINFO_GROUPMASK {
    pub masks: [u32; PERF_NUM_MASKS],
}

impl PERFINFO_GROUPMASK {
    /// Build a group mask whose first mask holds the given `EnableFlags`
    pub fn with_enable_flags(enable_flags: u32) -> Self {
        let mut gm = Self::default();
        gm.masks[0] = enable_flags;
        gm
    }

    /// Equivalent of the `PERFINFO_OR_GROUP_WITH_GROUPMASK` macro
    pub fn or_assign_with_groupmask(&mut self, group: u32) {
        let index = ((group & PERF_MASK_INDEX) >> PERF_MASK_INDEX_SHIFT) as usize;
        self.masks[index] |= group & PERF_MASK_GROUP;
    }
}

#[cfg(test)]
mod properties_buffer_test {
    use super::*;
    use crate::trace::UserTrace;

    #[test]
    fn short_realtime_session_does_not_reserve_two_fixed_names() {
        let name = U16CString::from_str("short").unwrap();
        let properties = EventTraceProperties::new::<UserTrace>(
            &name,
            None,
            &TraceProperties::default(),
            ClockType::default(),
            Etw::EVENT_TRACE_FLAG::default(),
        );
        let header = properties.header();
        assert_eq!(header.LogFileNameOffset, 0);
        assert_eq!(
            properties.wide_at(header.LoggerNameOffset),
            Some(name.as_slice_with_nul())
        );
        assert!(
            (header.Wnode.BufferSize as usize)
                < std::mem::size_of::<Etw::EVENT_TRACE_PROPERTIES>() + 64
        );
    }

    #[test]
    fn long_unicode_file_name_survives_control_buffer_preparation() {
        let name = U16CString::from_str("session").unwrap();
        let path = U16CString::from_str(format!("C:\\{}-😀.etl", "a".repeat(240))).unwrap();
        let mut properties = EventTraceProperties::new::<UserTrace>(
            &name,
            Some((&path, DumpFileLoggingMode::empty(), None)),
            &TraceProperties::default(),
            ClockType::default(),
            Etw::EVENT_TRACE_FLAG::default(),
        );
        for _ in 0..2 {
            let header = properties.header();
            assert!(header.LogFileNameOffset > header.LoggerNameOffset);
            assert_eq!(
                properties.wide_at(header.LoggerNameOffset),
                Some(name.as_slice_with_nul())
            );
            assert_eq!(
                properties.wide_at(header.LogFileNameOffset),
                Some(path.as_slice_with_nul())
            );
            properties.prepare_for_control();
        }
    }
    #[test]
    fn file_mode_reserves_space_for_etw_filename_suffix() {
        let name = U16CString::from_str("session").unwrap();
        let path = U16CString::from_str("C:\\trace%d.etl").unwrap();
        let properties = EventTraceProperties::new::<UserTrace>(
            &name,
            Some((
                &path,
                DumpFileLoggingMode::EVENT_TRACE_FILE_MODE_NEWFILE,
                Some(1),
            )),
            &TraceProperties::default(),
            ClockType::default(),
            Etw::EVENT_TRACE_FLAG::default(),
        );
        let header = properties.header();
        assert!(
            header.Wnode.BufferSize as usize
                >= header.LogFileNameOffset as usize + CONTROL_NAME_CAPACITY * 2
        );
        assert_eq!(
            properties.wide_at(header.LogFileNameOffset),
            Some(path.as_slice_with_nul())
        );
    }
}

#[cfg(test)]
mod clock_type_test {
    use super::*;
    use crate::trace::UserTrace;

    #[test]
    fn clock_type_sets_client_context() {
        let name = U16CString::from_str("clock-type-test").unwrap();

        for (clock_type, client_context) in [
            (ClockType::QueryPerformanceCounter, 1),
            (ClockType::SystemTime, 2),
            (ClockType::CpuCycleCounter, 3),
        ] {
            let properties = EventTraceProperties::new::<UserTrace>(
                &name,
                None,
                &TraceProperties::default(),
                clock_type,
                Etw::EVENT_TRACE_FLAG::default(),
            );

            assert_eq!(
                properties.header().Wnode.ClientContext,
                client_context,
                "clock type: {clock_type:?}"
            );
        }
    }
}

#[cfg(test)]
mod groupmask_test {
    use super::PERFINFO_GROUPMASK;

    #[test]
    fn enable_flags_go_to_first_mask() {
        let gm = PERFINFO_GROUPMASK::with_enable_flags(0xffff_ffff);
        assert_eq!(gm.masks, [0xffff_ffff, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn group_is_split_into_index_and_bits() {
        let mut gm = PERFINFO_GROUPMASK::default();
        // PERF_OB_HANDLE
        gm.or_assign_with_groupmask(0x8000_0040);
        assert_eq!(gm.masks, [0, 0, 0, 0, 0x40, 0, 0, 0]);

        gm.or_assign_with_groupmask(0xe000_0001);
        assert_eq!(gm.masks, [0, 0, 0, 0, 0x40, 0, 0, 1]);
    }

    #[test]
    fn groups_with_same_index_are_combined() {
        let mut gm = PERFINFO_GROUPMASK::with_enable_flags(0x4);
        gm.or_assign_with_groupmask(0x2000_0001);
        gm.or_assign_with_groupmask(0x2000_0100);
        gm.or_assign_with_groupmask(0x0000_0010);
        assert_eq!(gm.masks, [0x14, 0x101, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn has_native_layout() {
        assert_eq!(std::mem::size_of::<PERFINFO_GROUPMASK>(), 32);
    }
}

#[cfg(test)]
#[path = "etw_types/raw_mode_tests.rs"]
mod raw_mode_tests;
