//! Native API - Event Tracing tdh header
//!
//! The `tdh` module is an abstraction layer for the Windows tdh library. This module act as a
//! internal API that holds all `unsafe` calls to functions exported by the `tdh` Windows library.
//!
//! This module shouldn't be accessed directly. Modules from the the crate level provide a safe API to interact
//! with the crate
#[path = "tdh_custom.rs"]
mod custom;
#[path = "tdh_properties.rs"]
mod properties;
pub(crate) use properties::property_member_bytes;
#[path = "tdh_event_map.rs"]
mod event_map;
pub(crate) use event_map::event_map_bytes;

use std::alloc::Layout;
use std::mem::size_of;

use super::etw_types::*;
use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh_types::Property;
use crate::traits::*;
use windows::core::GUID;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::{
    self, TdhEnumerateProviders, EVENT_PROPERTY_INFO, PROVIDER_ENUMERATION_INFO, TRACE_EVENT_INFO,
    TRACE_PROVIDER_INFO,
};

/// Tdh native module errors
#[derive(Debug)]
pub enum TdhNativeError {
    /// Represents an allocation error
    AllocationError,
    /// Represents an standard IO Error
    IoError(std::io::Error),
}

impl std::error::Error for TdhNativeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IoError(error) => Some(error),
            Self::AllocationError => None,
        }
    }
}

pub type TdhNativeResult<T> = Result<T, TdhNativeError>;

impl std::fmt::Display for TdhNativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AllocationError => write!(f, "allocation error"),
            Self::IoError(e) => write!(f, "i/o error {}", e),
        }
    }
}

/// Read-only wrapper over an [TRACE_EVENT_INFO]
///
/// [TRACE_EVENT_INFO]: https://docs.microsoft.com/en-us/windows/win32/api/tdh/ns-tdh-trace_event_info
pub struct TraceEventInfo {
    /// Pointer to an owned TRACE_EVENT_INFO buffer (only mutable for deallocating the data)
    data: *mut u8,
    /// Layout used to allocate the TRACE_EVENT_INFO buffer
    layout: Layout,
}

// Safety: TraceEventInfo contains a pointer to data that is never mutated (except on deallocation), and that itself does not contain pointers
unsafe impl Send for TraceEventInfo {}
// Safety: see above
unsafe impl Sync for TraceEventInfo {}

/// Decode a null-terminated UTF-16 string only when it is fully inside the returned buffer.
fn extract_utf16_string(buffer: &[u8], offset: usize) -> Option<String> {
    if offset == 0 || (offset & 1) != 0 {
        return None;
    }

    let tail = buffer.get(offset..)?;
    let mut units = Vec::new();
    for pair in tail.chunks_exact(size_of::<u16>()) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }

    None
}

impl TraceEventInfo {
    /// Create a instance of `Self` suitable for the given event
    pub fn build_from_event(event: &EventRecord) -> TdhNativeResult<Self> {
        let mut buffer_size = 0;
        let status = unsafe {
            // Safety:
            //  * the `EVENT_RECORD` was passed by Microsoft and has not been modified: it is thus valid and correctly aligned
            Etw::TdhGetEventInformation(event.as_raw_ptr(), None, None, &mut buffer_size)
        };
        if status != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                status as i32,
            )));
        }

        if buffer_size == 0 {
            return Err(TdhNativeError::AllocationError);
        }

        let layout = Layout::from_size_align(
            buffer_size as usize,
            std::mem::align_of::<Etw::TRACE_EVENT_INFO>(),
        )
        .map_err(|_| TdhNativeError::AllocationError)?;
        let data = unsafe {
            // Safety: size is nonzero. Zeroing also initializes padding exposed by as_bytes().
            std::alloc::alloc_zeroed(layout)
        };
        if data.is_null() {
            return Err(TdhNativeError::AllocationError);
        }

        let status = unsafe {
            // Safety:
            //  * the `EVENT_RECORD` was passed by Microsoft and has not been modified: it is thus valid and correctly aligned
            //  * `data` has been successfully allocated, with the required size and the correct alignment
            Etw::TdhGetEventInformation(
                event.as_raw_ptr(),
                None,
                Some(data.cast::<TRACE_EVENT_INFO>()),
                &mut buffer_size,
            )
        };

        if status != ERROR_SUCCESS.0 {
            unsafe {
                // Safety:
                // * ptr is a block of memory currently allocated via alloc::alloc
                // * layout is the one that was used to allocate that block of memory
                std::alloc::dealloc(data, layout);
            }

            return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                status as i32,
            )));
        }

        Ok(Self { data, layout })
    }

    fn as_raw(&self) -> &TRACE_EVENT_INFO {
        let p = self.data.cast::<TRACE_EVENT_INFO>();
        unsafe {
            // Safety: the API enforces self.data to point to a valid, allocated TRACE_EVENT_INFO
            p.as_ref().unwrap()
        }
    }

    pub fn provider_guid(&self) -> GUID {
        self.as_raw().ProviderGuid
    }

    pub fn event_id(&self) -> u16 {
        self.as_raw().EventDescriptor.Id
    }

    pub fn event_version(&self) -> u8 {
        self.as_raw().EventDescriptor.Version
    }

    pub fn decoding_source(&self) -> DecodingSource {
        let ds = self.as_raw().DecodingSource;
        DecodingSource::from(ds)
    }

    fn as_bytes(&self) -> &[u8] {
        unsafe {
            // Safety: this slice covers the allocation owned by TraceEventInfo.
            std::slice::from_raw_parts(self.data, self.layout.size())
        }
    }

    pub fn provider_name(&self) -> String {
        extract_utf16_string(self.as_bytes(), self.as_raw().ProviderNameOffset as usize)
            .unwrap_or_default()
    }

    pub fn task_name(&self) -> String {
        extract_utf16_string(self.as_bytes(), self.as_raw().TaskNameOffset as usize)
            .unwrap_or_default()
    }

    pub fn opcode_name(&self) -> String {
        extract_utf16_string(self.as_bytes(), self.as_raw().OpcodeNameOffset as usize)
            .unwrap_or_default()
    }

    pub(crate) fn top_level_property_count(&self) -> usize {
        self.as_raw().TopLevelPropertyCount as usize
    }

    pub fn properties(&self) -> PropertyIterator<'_> {
        PropertyIterator::new(self)
    }
}

impl Drop for TraceEventInfo {
    fn drop(&mut self) {
        unsafe {
            // Safety:
            // * ptr is a block of memory currently allocated via alloc::alloc
            // * layout is the one that was used to allocate that block of memory
            std::alloc::dealloc(self.data, self.layout);
        }
    }
}

pub struct PropertyIterator<'info> {
    next_index: u32,
    count: u32,
    te_info: &'info TraceEventInfo,
}

impl<'info> PropertyIterator<'info> {
    fn new(te_info: &'info TraceEventInfo) -> Self {
        let count = te_info.as_raw().PropertyCount;
        Self {
            next_index: 0,
            count,
            te_info,
        }
    }
}

impl<'info> Iterator for PropertyIterator<'info> {
    type Item = Result<Property, crate::native::tdh_types::PropertyError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_index == self.count {
            return None;
        }

        let properties_array = &self.te_info.as_raw().EventPropertyInfoArray;
        let properties_array = properties_array as *const EVENT_PROPERTY_INFO;
        let cur_property_ptr = unsafe {
            // Safety:
            //  * index being in the right bounds, this guarantees the resulting pointer lies in the same allocated object
            properties_array.offset(self.next_index as isize) // we assume there will not be more than 2 billion properties for an event
        };
        let curr_prop = unsafe {
            // Safety:
            //  * this pointer has been allocated by a Microsoft API
            match cur_property_ptr.as_ref() {
                None => {
                    // This should not happen, as there is no reason the Microsoft API has put a null pointer at an index below self.count
                    // Ideally, I probably should return an `Err` here. But I prefer keeping a simple return type, and stop the iteration here in case this (normally impossible error) happens
                    return None;
                }
                Some(r) => r,
            }
        };

        let property_name =
            extract_utf16_string(self.te_info.as_bytes(), curr_prop.NameOffset as usize)?;

        self.next_index += 1;
        Some(Property::new(property_name, curr_prop))
    }
}

pub fn property_size(event: &EventRecord, name: &str) -> TdhNativeResult<u32> {
    let mut property_size = 0;

    let name = name.into_utf16();
    let desc = Etw::PROPERTY_DATA_DESCRIPTOR {
        ArrayIndex: u32::MAX,
        PropertyName: name.as_ptr() as u64,
        ..Default::default()
    };

    unsafe {
        let status = Etw::TdhGetPropertySize(event.as_raw_ptr(), None, &[desc], &mut property_size);
        if status != 0 {
            return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                status as i32,
            )));
        }
    }

    Ok(property_size)
}

/// Read-only wrapper over a `PROVIDER_ENUMERATION_INFO` buffer returned by TDH.
struct ProviderEnumerationInfo {
    storage: Vec<usize>,
    byte_len: usize,
}

const MAX_PROVIDER_ENUMERATION_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROVIDER_ENUMERATION_ATTEMPTS: usize = 8;

fn invalid_provider_data(message: &'static str) -> TdhNativeError {
    TdhNativeError::IoError(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        message,
    ))
}

fn parse_provider_enumeration(data: &[u8]) -> TdhNativeResult<Vec<(GUID, String)>> {
    let count_offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, NumberOfProviders);
    let count_end = count_offset
        .checked_add(size_of::<u32>())
        .ok_or_else(|| invalid_provider_data("provider count offset overflowed"))?;
    if data.len() < count_end {
        return Err(invalid_provider_data(
            "provider enumeration header is truncated",
        ));
    }

    let count = unsafe {
        // Safety: count_end above proves these four bytes are present; unaligned reads are allowed.
        data.as_ptr()
            .add(count_offset)
            .cast::<u32>()
            .read_unaligned() as usize
    };
    let entries_offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
    let entries_size = count
        .checked_mul(size_of::<TRACE_PROVIDER_INFO>())
        .ok_or_else(|| invalid_provider_data("provider count overflows the buffer size"))?;
    let strings_offset = entries_offset
        .checked_add(entries_size)
        .ok_or_else(|| invalid_provider_data("provider array size overflowed"))?;
    if strings_offset > data.len() {
        return Err(invalid_provider_data(
            "provider array extends past the returned buffer",
        ));
    }

    let mut providers = Vec::new();
    providers
        .try_reserve_exact(count)
        .map_err(|_| TdhNativeError::AllocationError)?;

    for index in 0..count {
        let row_offset = entries_offset + index * size_of::<TRACE_PROVIDER_INFO>();
        let row = unsafe {
            // Safety: checked multiplication and strings_offset prove the complete row is in data.
            data.as_ptr()
                .add(row_offset)
                .cast::<TRACE_PROVIDER_INFO>()
                .read_unaligned()
        };
        let name_offset = row.ProviderNameOffset as usize;
        if name_offset < strings_offset {
            return Err(invalid_provider_data(
                "provider name overlaps the provider array",
            ));
        }
        let name = extract_utf16_string(data, name_offset).ok_or_else(|| {
            invalid_provider_data("provider name is misaligned, truncated, or unterminated")
        })?;
        providers.push((row.ProviderGuid, name));
    }

    Ok(providers)
}

impl ProviderEnumerationInfo {
    pub fn build_full_enumeration() -> TdhNativeResult<Self> {
        Self::build_with(|buffer, buffer_size| unsafe {
            // Safety: the buffer and its size are owned by the caller and remain valid for the call.
            TdhEnumerateProviders(buffer, buffer_size)
        })
    }

    fn build_with(
        mut enumerate: impl FnMut(Option<*mut PROVIDER_ENUMERATION_INFO>, &mut u32) -> u32,
    ) -> TdhNativeResult<Self> {
        let mut required_size = 0u32;
        let status = enumerate(None, &mut required_size);
        if status != ERROR_INSUFFICIENT_BUFFER.0 && status != ERROR_SUCCESS.0 {
            return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                status as i32,
            )));
        }
        if required_size == 0 {
            if status == ERROR_SUCCESS.0 {
                return Ok(Self {
                    storage: Vec::new(),
                    byte_len: 0,
                });
            }
            return Err(invalid_provider_data(
                "TDH returned an empty required buffer size",
            ));
        }

        let mut capacity = required_size as usize;
        for _ in 0..MAX_PROVIDER_ENUMERATION_ATTEMPTS {
            if capacity > MAX_PROVIDER_ENUMERATION_BYTES {
                return Err(invalid_provider_data(
                    "provider enumeration exceeds the 16 MiB limit",
                ));
            }
            let word_size = size_of::<usize>();
            let word_count = capacity
                .checked_add(word_size - 1)
                .ok_or(TdhNativeError::AllocationError)?
                / word_size;
            let mut storage = Vec::<usize>::new();
            storage
                .try_reserve_exact(word_count)
                .map_err(|_| TdhNativeError::AllocationError)?;
            storage.resize(word_count, 0);

            let mut returned_size = capacity as u32;
            let status = enumerate(Some(storage.as_mut_ptr().cast()), &mut returned_size);
            if status == ERROR_SUCCESS.0 {
                let byte_len = returned_size as usize;
                if byte_len > capacity {
                    return Err(invalid_provider_data(
                        "TDH reported a successful buffer larger than the allocation",
                    ));
                }
                return Ok(Self { storage, byte_len });
            }
            if status != ERROR_INSUFFICIENT_BUFFER.0 {
                return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                    status as i32,
                )));
            }

            let reported_size = returned_size as usize;
            capacity = if reported_size > capacity {
                reported_size
            } else {
                capacity
                    .checked_mul(2)
                    .unwrap_or(MAX_PROVIDER_ENUMERATION_BYTES + 1)
            };
        }

        Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
            ERROR_INSUFFICIENT_BUFFER.0 as i32,
        )))
    }

    fn providers(&self) -> TdhNativeResult<Vec<(GUID, String)>> {
        if self.byte_len == 0 {
            return Ok(Vec::new());
        }
        let byte_count = self
            .storage
            .len()
            .checked_mul(size_of::<usize>())
            .ok_or(TdhNativeError::AllocationError)?;
        if self.byte_len > byte_count {
            return Err(invalid_provider_data(
                "returned length exceeds allocated storage",
            ));
        }
        let data = unsafe {
            // Safety: storage owns at least byte_count initialized bytes, and byte_len is checked.
            std::slice::from_raw_parts(self.storage.as_ptr().cast::<u8>(), self.byte_len)
        };
        parse_provider_enumeration(data)
    }
}

// https://github.com/microsoft/krabsetw/blob/f18605233f75e6ab207244a4b58f7d834835a25a/krabs/krabs/provider.hpp#L575
pub(crate) fn get_provider_guid(name: &str) -> TdhNativeResult<Option<GUID>> {
    Ok(ProviderEnumerationInfo::build_full_enumeration()?
        .providers()?
        .into_iter()
        .find_map(|(guid, provider_name)| (provider_name == name).then_some(guid)))
}
#[cfg(test)]
mod test {
    use super::*;
    use std::cell::Cell;

    fn provider_fixture(entries: &[(GUID, &str)]) -> Vec<u8> {
        let count_offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, NumberOfProviders);
        let entries_offset =
            std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
        let names_offset = entries_offset + entries.len() * size_of::<TRACE_PROVIDER_INFO>();
        let mut data = vec![0u8; names_offset];
        data[count_offset..count_offset + size_of::<u32>()]
            .copy_from_slice(&(entries.len() as u32).to_ne_bytes());

        let mut next_name_offset = names_offset;
        for (index, (guid, name)) in entries.iter().enumerate() {
            let row_offset = entries_offset + index * size_of::<TRACE_PROVIDER_INFO>();
            let name_offset_field =
                row_offset + std::mem::offset_of!(TRACE_PROVIDER_INFO, ProviderNameOffset);
            data[name_offset_field..name_offset_field + size_of::<u32>()]
                .copy_from_slice(&(next_name_offset as u32).to_ne_bytes());
            let guid_field = row_offset + std::mem::offset_of!(TRACE_PROVIDER_INFO, ProviderGuid);
            let guid_bytes = unsafe {
                // Safety: GUID is a plain C struct containing integer fields.
                std::slice::from_raw_parts((guid as *const GUID).cast::<u8>(), size_of::<GUID>())
            };
            data[guid_field..guid_field + size_of::<GUID>()].copy_from_slice(guid_bytes);

            for unit in name.encode_utf16().chain(std::iter::once(0)) {
                data.extend_from_slice(&unit.to_le_bytes());
                next_name_offset += size_of::<u16>();
            }
        }
        data
    }

    fn set_name_offset(data: &mut [u8], index: usize, value: u32) {
        let offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray)
            + index * size_of::<TRACE_PROVIDER_INFO>()
            + std::mem::offset_of!(TRACE_PROVIDER_INFO, ProviderNameOffset);
        data[offset..offset + size_of::<u32>()].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn test_get_provider() {
        let guid = get_provider_guid("Microsoft-Windows-Kernel-Process")
            .expect("Error enumerating providers")
            .expect("Provider not found");
        assert_eq!(
            GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716),
            guid
        );
    }

    #[test]
    fn provider_at_final_index_is_found() {
        let first = GUID::from_u128(1);
        let last = GUID::from_u128(2);
        let data = provider_fixture(&[(first, "first"), (last, "wanted")]);

        let providers = parse_provider_enumeration(&data).expect("valid provider fixture");
        assert_eq!(providers.last(), Some(&(last, String::from("wanted"))));
    }

    #[test]
    fn empty_provider_list_is_valid() {
        let data = provider_fixture(&[]);
        assert!(parse_provider_enumeration(&data)
            .expect("valid empty provider fixture")
            .is_empty());
    }

    #[test]
    fn rejects_short_provider_header() {
        assert!(parse_provider_enumeration(&[0, 0]).is_err());
    }

    #[test]
    fn rejects_provider_name_overlapping_the_header() {
        let mut data = provider_fixture(&[(GUID::from_u128(1), "provider")]);
        set_name_offset(&mut data, 0, 2);
        assert!(parse_provider_enumeration(&data).is_err());
    }
    #[test]
    fn rejects_provider_count_larger_than_returned_buffer() {
        let mut data = provider_fixture(&[]);
        data[..size_of::<u32>()].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_provider_enumeration(&data).is_err());
    }

    #[test]
    fn rejects_provider_name_offset_outside_returned_buffer() {
        let mut data = provider_fixture(&[(GUID::from_u128(1), "provider")]);
        set_name_offset(&mut data, 0, u32::MAX);
        assert!(parse_provider_enumeration(&data).is_err());
    }

    #[test]
    fn rejects_misaligned_provider_name_offset() {
        let mut data = provider_fixture(&[(GUID::from_u128(1), "provider")]);
        let name_offset = std::mem::offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray)
            + size_of::<TRACE_PROVIDER_INFO>();
        set_name_offset(&mut data, 0, name_offset as u32 + 1);
        assert!(parse_provider_enumeration(&data).is_err());
    }

    #[test]
    fn rejects_unterminated_provider_name() {
        let mut data = provider_fixture(&[(GUID::from_u128(1), "provider")]);
        data.truncate(data.len() - size_of::<u16>());
        assert!(parse_provider_enumeration(&data).is_err());
    }

    #[test]
    fn retries_when_provider_list_grows_between_tdh_calls() {
        let expected = provider_fixture(&[(GUID::from_u128(42), "grown")]);
        let calls = Cell::new(0);
        let result = ProviderEnumerationInfo::build_with(|buffer, buffer_size| {
            let call = calls.get();
            calls.set(call + 1);
            match call {
                0 => {
                    assert!(buffer.is_none());
                    *buffer_size = 8;
                    ERROR_INSUFFICIENT_BUFFER.0
                }
                1 => {
                    assert!(buffer.is_some());
                    *buffer_size = expected.len() as u32;
                    ERROR_INSUFFICIENT_BUFFER.0
                }
                _ => {
                    let destination = buffer.expect("allocated provider buffer").cast::<u8>();
                    assert!((*buffer_size as usize) >= expected.len());
                    unsafe {
                        // Safety: the fake TDH call copies only the fixture into the supplied buffer.
                        std::ptr::copy_nonoverlapping(
                            expected.as_ptr(),
                            destination,
                            expected.len(),
                        );
                    }
                    *buffer_size = expected.len() as u32;
                    ERROR_SUCCESS.0
                }
            }
        })
        .expect("enumeration retries after growth");

        assert_eq!(calls.get(), 3);
        assert_eq!(
            result.providers().expect("valid grown fixture"),
            vec![(GUID::from_u128(42), String::from("grown"))]
        );
    }

    #[test]
    fn test_provider_not_found() {
        let err = get_provider_guid("Not-A-Real-Provider");
        assert!(matches!(err, Ok(None)));
    }
}
