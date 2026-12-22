use std::alloc::Layout;
use std::error::Error;

use windows::Win32::System::Diagnostics::Etw::{
    EVENT_FILTER_DESCRIPTOR, EVENT_FILTER_EVENT_ID, EVENT_FILTER_TYPE_EVENT_ID,
    EVENT_FILTER_TYPE_PID,
};
use windows::Win32::System::Diagnostics::Etw::{
    MAX_EVENT_FILTER_EVENT_ID_COUNT, MAX_EVENT_FILTER_PID_COUNT,
};

/// Specifies how this provider will filter its events
///
/// Some filters are not effective prior to Windows 8.1 ([source](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor#remarks))
#[derive(Debug, PartialEq, Eq)]
pub enum EventFilter {
    /// Filter by PID. Prefer [`Self::ByProcessIds`] for full 32-bit Windows PIDs.
    ///
    /// For a `KernelTrace`, filtering occurs at callback delivery using the event header's
    /// ProcessId. This does not reduce ETW collection, and the header may identify the
    /// emitting process rather than a process described in the payload. Separate PID
    /// filters are combined with AND. Trace-wide callbacks still receive all events.
    ///
    /// For a `UserTrace`, Windows applies a provider scope filter when enabling the provider.
    /// Windows supports at most eight PIDs in a native filter. Invalid filters
    /// cause provider enablement to fail.
    ByPids(Vec<u16>),
    /// PID filter with full-width Windows process IDs. See [`Self::ByPids`] for
    /// the different kernel and user trace semantics.
    ByProcessIds(Vec<u32>),
    /// Filter by ETW Event ID.
    ///
    /// For a KernelTrace this checks the event header at callback delivery.
    /// Classic events may use an opcode instead of a meaningful event ID.
    /// Windows ignores native event-ID filters for TraceLogging providers.
    ByEventIds(Vec<u16>),
    // TODO: see https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
    //       and https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2#remarks
    //       other filter types are possible
    //       I'm not always sure what they mean though
}

/// Normalize filters for EnableTraceEx2, which accepts one descriptor per type.
/// Repeated filters are intersections, including the two PID spellings.
pub(crate) fn normalize_native_filters(
    filters: &[EventFilter],
) -> Result<Vec<EventFilter>, Box<dyn Error>> {
    fn intersect<T: Copy + Ord>(
        slot: &mut Option<Vec<T>>,
        mut values: Vec<T>,
    ) -> Result<(), Box<dyn Error>> {
        values.sort_unstable();
        values.dedup();
        if let Some(previous) = slot {
            previous.retain(|value| values.binary_search(value).is_ok());
            if previous.is_empty() {
                return Err("filter intersection is empty".into());
            }
        } else {
            if values.is_empty() {
                return Err("filter must not be empty".into());
            }
            *slot = Some(values);
        }
        Ok(())
    }

    let mut pids = None;
    let mut ids = None;
    for filter in filters {
        // Preserve the native limits for each supplied filter.
        filter.to_event_filter_descriptor()?;
        match filter {
            EventFilter::ByPids(values) => {
                intersect(&mut pids, values.iter().copied().map(u32::from).collect())?
            }
            EventFilter::ByProcessIds(values) => intersect(&mut pids, values.clone())?,
            EventFilter::ByEventIds(values) => intersect(&mut ids, values.clone())?,
        }
    }
    let mut result = Vec::new();
    if let Some(pids) = pids {
        result.push(EventFilter::ByProcessIds(pids));
    }
    if let Some(ids) = ids {
        result.push(EventFilter::ByEventIds(ids));
    }
    Ok(result)
}

impl EventFilter {
    /// Builds an EventFilterDescriptor (which can in turn generate an EVENT_FILTER_DESCRIPTOR)
    pub fn to_event_filter_descriptor(&self) -> Result<EventFilterDescriptor, Box<dyn Error>> {
        match self {
            EventFilter::ByPids(pids) => EventFilterDescriptor::try_new_by_process_ids(pids),
            EventFilter::ByProcessIds(pids) => {
                EventFilterDescriptor::try_new_by_u32_process_ids(pids)
            }
            EventFilter::ByEventIds(ids) => EventFilterDescriptor::try_new_by_event_ids(ids),
        }
    }
}

/// Similar to windows' `EVENT_FILTER_DESCRIPTOR`, but with owned data
///
/// See [`Self::as_event_filter_descriptor`] to get a Windows-rs-compatible type
#[derive(Debug)]
pub struct EventFilterDescriptor {
    data: *mut u8,
    layout: Layout,
    ty: u32,
}

impl EventFilterDescriptor {
    /// Allocates a new instance, where the included data is `data_size` bytes, and is suitably aligned for type `T`
    fn try_new<T>(data_size: usize) -> Result<Self, Box<dyn Error>> {
        let data_size = match data_size {
            0 => return Err("Filter must not be empty".into()),
            1..=1024 => data_size as u32,
            _ => {
                // See https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
                return Err("Exceeded filter size limits".into());
            }
        };

        let layout = Layout::from_size_align(data_size as usize, std::mem::align_of::<T>())?;
        let data = unsafe {
            // Safety: layout size is non-zero
            std::alloc::alloc(layout)
        };
        if data.is_null() {
            return Err("Invalid allocation".into());
        }
        Ok(Self {
            data,
            layout,
            ty: 0,
        })
    }

    /// Build a new instance that will filter by event ID.
    ///
    /// Returns an `Err` in case the allocation failed, or if either zero or too many filter items were given
    pub fn try_new_by_event_ids(eids: &[u16]) -> Result<Self, Box<dyn Error>> {
        if eids.len() > MAX_EVENT_FILTER_EVENT_ID_COUNT as usize {
            // See https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_filter_descriptor
            return Err("Too many event IDs are filtered".into());
        }

        let data_size = std::mem::size_of::<EVENT_FILTER_EVENT_ID>()
            + ((eids.len().saturating_sub(1)) * std::mem::size_of::<u16>());
        let mut s = Self::try_new::<EVENT_FILTER_EVENT_ID>(data_size)?;
        s.ty = EVENT_FILTER_TYPE_EVENT_ID;

        // Fill the data with an array of `EVENT_FILTER_EVENT_ID`s
        let p = s.data.cast::<EVENT_FILTER_EVENT_ID>();
        unsafe {
            (*p).FilterIn = true;
            (*p).Reserved = 0;
            (*p).Count = eids.len() as u16; // we've checked the array was less than 1024 items
        }

        let evts = unsafe {
            std::slice::from_raw_parts_mut(
                &((*p).Events[0]) as *const u16 as *mut u16,
                std::cmp::max(1, eids.len()),
            )
        };

        if eids.is_empty() {
            // Just to avoid an unintialized data, but should never be accessed anyway since p->Count = 0
            evts[0] = 0;
            return Ok(s);
        }

        evts.copy_from_slice(eids);
        Ok(s)
    }

    /// Build a new instance that will filter by PIDs.
    ///
    /// Returns an `Err` in case the allocation failed, or if either zero or too many filter items were given
    pub fn try_new_by_process_ids(pids: &[u16]) -> Result<Self, Box<dyn Error>> {
        let pids: Vec<u32> = pids.iter().copied().map(u32::from).collect();
        Self::try_new_by_u32_process_ids(&pids)
    }

    /// Build a PID descriptor using Windows' 32-bit process IDs.
    pub fn try_new_by_u32_process_ids(pids: &[u32]) -> Result<Self, Box<dyn Error>> {
        if pids.len() > MAX_EVENT_FILTER_PID_COUNT as usize {
            return Err("Too many PIDs are filtered".into());
        }
        let mut descriptor = Self::try_new::<u32>(std::mem::size_of_val(pids))?;
        descriptor.ty = EVENT_FILTER_TYPE_PID;
        // Safety: the allocation has the size and alignment of the nonempty u32 slice.
        unsafe {
            std::ptr::copy_nonoverlapping(pids.as_ptr(), descriptor.data.cast::<u32>(), pids.len());
        }
        Ok(descriptor)
    }

    /// Returns the EVENT_FILTER_DESCRIPTOR from this [`EventFilterDescriptor`]
    ///
    /// # Safety
    ///
    /// This will often be fed to an unsafe Windows function (e.g. [EnableTraceEx2](https://docs.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-enabletraceex2)).
    /// Note that this contains pointers to the current `EventFilterDescriptor`, that must remain valid until the called function is done.
    pub fn as_event_filter_descriptor(&self) -> EVENT_FILTER_DESCRIPTOR {
        EVENT_FILTER_DESCRIPTOR {
            Ptr: self.data as u64,
            Size: self.layout.size() as u32,
            Type: self.ty,
        }
    }
}

impl Drop for EventFilterDescriptor {
    fn drop(&mut self) {
        unsafe {
            // Safety:
            // * ptr is a block of memory currently allocated via alloc::alloc
            // * layout is th one that was used to allocate that block of memory
            std::alloc::dealloc(self.data, self.layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_filters_intersect_repeated_types_and_pid_aliases() {
        let filters = [
            EventFilter::ByPids(vec![7, 42]),
            EventFilter::ByProcessIds(vec![42, 70_000]),
            EventFilter::ByEventIds(vec![1, 2, 3]),
            EventFilter::ByEventIds(vec![2, 3, 4]),
        ];
        let combined = normalize_native_filters(&filters).expect("valid intersection");
        assert!(matches!(&combined[..], [
            EventFilter::ByProcessIds(pids), EventFilter::ByEventIds(ids)
        ] if pids == &[42] && ids == &[2, 3]));
        assert!(normalize_native_filters(&[
            EventFilter::ByEventIds(vec![1]),
            EventFilter::ByEventIds(vec![2]),
        ])
        .is_err());
        assert!(normalize_native_filters(&[EventFilter::ByEventIds(vec![])]).is_err());
        assert!(normalize_native_filters(&[])
            .expect("no filters")
            .is_empty());
    }

    #[test]
    fn pid_descriptor_uses_dwords_without_truncation() {
        let descriptor = EventFilter::ByProcessIds(vec![42, 70_000])
            .to_event_filter_descriptor()
            .expect("valid PID descriptor");
        let raw = descriptor.as_event_filter_descriptor();
        assert_eq!(raw.Type, EVENT_FILTER_TYPE_PID);
        assert_eq!(raw.Size, 8);
        // Safety: the descriptor owns an aligned allocation containing two initialized u32s.
        let pids = unsafe { std::slice::from_raw_parts(descriptor.data.cast::<u32>(), 2) };
        assert_eq!(pids, [42, 70_000]);
        let legacy = EventFilter::ByPids(vec![42])
            .to_event_filter_descriptor()
            .expect("valid legacy PID descriptor");
        assert_eq!(legacy.as_event_filter_descriptor().Size, 4);
        assert!(EventFilter::ByProcessIds(vec![])
            .to_event_filter_descriptor()
            .is_err());
        assert!(
            EventFilter::ByProcessIds(vec![1; MAX_EVENT_FILTER_PID_COUNT as usize + 1])
                .to_event_filter_descriptor()
                .is_err()
        );
    }
}
