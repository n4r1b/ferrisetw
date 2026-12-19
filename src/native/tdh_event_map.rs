use super::{extract_utf16_string, TdhNativeError, TdhNativeResult, TraceEventInfo};
use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh_types::PropertyFlags;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::System::Diagnostics::Etw::{
    self, EVENT_MAP_INFO, EVENT_PROPERTY_INFO, TRACE_EVENT_INFO,
};

const MAX_MAP_BYTES: usize = 1024 * 1024;

fn invalid_metadata() -> TdhNativeError {
    TdhNativeError::IoError(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid TDH map metadata",
    ))
}

impl TraceEventInfo {
    fn map_property_info(&self, index: usize) -> TdhNativeResult<EVENT_PROPERTY_INFO> {
        if index >= self.as_raw().PropertyCount as usize {
            return Err(invalid_metadata());
        }
        let start = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray)
            .checked_add(
                index
                    .checked_mul(std::mem::size_of::<EVENT_PROPERTY_INFO>())
                    .ok_or_else(invalid_metadata)?,
            )
            .ok_or_else(invalid_metadata)?;
        let end = start
            .checked_add(std::mem::size_of::<EVENT_PROPERTY_INFO>())
            .ok_or_else(invalid_metadata)?;
        let bytes = self
            .as_bytes()
            .get(start..end)
            .ok_or_else(invalid_metadata)?;
        // Safety: the complete property lies within the allocated metadata buffer.
        Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<EVENT_PROPERTY_INFO>()) })
    }

    pub(crate) fn map_property_index(&self, name: &str) -> TdhNativeResult<Option<usize>> {
        let count = self.top_level_property_count();
        if count > self.as_raw().PropertyCount as usize {
            return Err(invalid_metadata());
        }
        for index in 0..count {
            let property = self.map_property_info(index)?;
            let property_name = extract_utf16_string(self.as_bytes(), property.NameOffset as usize)
                .ok_or_else(invalid_metadata)?;
            if property_name == name {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    pub(crate) fn property_map_name(&self, index: usize) -> TdhNativeResult<Option<String>> {
        let property = self.map_property_info(index)?;
        let flags = PropertyFlags::from(property.Flags);
        if flags.contains(PropertyFlags::PROPERTY_STRUCT)
            || flags.contains(PropertyFlags::PROPERTY_HAS_CUSTOM_SCHEMA)
        {
            return Ok(None);
        }
        // Safety: non-struct, non-custom properties use the nonStructType union member.
        let offset = unsafe { property.Anonymous1.nonStructType.MapNameOffset };
        if offset == 0 {
            return Ok(None);
        }
        extract_utf16_string(self.as_bytes(), offset as usize)
            .map(Some)
            .ok_or_else(invalid_metadata)
    }
}

pub(crate) fn event_map_bytes(event: &EventRecord, name: &str) -> TdhNativeResult<Vec<u8>> {
    if name.contains('\0') {
        return Err(invalid_metadata());
    }
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut size = 0u32;
    // Safety: the event and terminated map name remain valid for both calls.
    let status = unsafe {
        Etw::TdhGetEventMapInformation(event.as_raw_ptr(), PCWSTR(wide.as_ptr()), None, &mut size)
    };
    if status != ERROR_INSUFFICIENT_BUFFER.0 {
        return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
            status as i32,
        )));
    }
    if size as usize > MAX_MAP_BYTES || size < 16 {
        return Err(invalid_metadata());
    }
    let capacity = size as usize;
    // A u32 buffer supplies the alignment required by EVENT_MAP_INFO.
    let mut words = vec![0u32; capacity.div_ceil(4)];
    // Safety: the aligned allocation has at least capacity bytes and the pointers are live.
    let status = unsafe {
        Etw::TdhGetEventMapInformation(
            event.as_raw_ptr(),
            PCWSTR(wide.as_ptr()),
            Some(words.as_mut_ptr().cast::<EVENT_MAP_INFO>()),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS.0 {
        return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
            status as i32,
        )));
    }
    if size as usize > capacity {
        return Err(invalid_metadata());
    }
    Ok(words
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .take(size as usize)
        .collect())
}
#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0,
    };

    fn fixture(map_offset: u32) -> TraceEventInfo {
        let start = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let text_offset = start + std::mem::size_of::<EVENT_PROPERTY_INFO>();
        let text: Vec<u16> = "ExampleMap".encode_utf16().chain(Some(0)).collect();
        let size = text_offset + text.len() * 2;
        let layout =
            std::alloc::Layout::from_size_align(size, std::mem::align_of::<TRACE_EVENT_INFO>())
                .unwrap();
        // Safety: the allocation is nonempty, aligned and owned by TraceEventInfo.
        let data = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!data.is_null());
        let property = EVENT_PROPERTY_INFO {
            Anonymous1: EVENT_PROPERTY_INFO_0 {
                nonStructType: EVENT_PROPERTY_INFO_0_0 {
                    InType: 8,
                    OutType: 8,
                    MapNameOffset: if map_offset == 1 {
                        text_offset as u32
                    } else {
                        map_offset
                    },
                },
            },
            ..Default::default()
        };
        // Safety: the header, property and UTF-16 text fit in the allocation.
        unsafe {
            (*data.cast::<TRACE_EVENT_INFO>()).PropertyCount = 1;
            std::ptr::write_unaligned(data.add(start).cast::<EVENT_PROPERTY_INFO>(), property);
            for (index, unit) in text.iter().enumerate() {
                std::ptr::write_unaligned(data.add(text_offset + index * 2).cast::<u16>(), *unit);
            }
        }
        TraceEventInfo { data, layout }
    }

    #[test]
    fn map_lookup_ignores_unrelated_custom_schema() {
        let start = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let text_offset = start + 2 * std::mem::size_of::<EVENT_PROPERTY_INFO>();
        let text: Vec<u16> = "Custom\0Mapped\0ExampleMap\0".encode_utf16().collect();
        let size = text_offset + text.len() * 2;
        let layout =
            std::alloc::Layout::from_size_align(size, std::mem::align_of::<TRACE_EVENT_INFO>())
                .unwrap();
        // Safety: the allocation is nonempty, aligned and owned by TraceEventInfo.
        let data = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!data.is_null());
        let custom = EVENT_PROPERTY_INFO {
            Flags: windows::Win32::System::Diagnostics::Etw::PROPERTY_FLAGS(0x80),
            NameOffset: text_offset as u32,
            ..Default::default()
        };
        let mapped = EVENT_PROPERTY_INFO {
            NameOffset: (text_offset + 14) as u32,
            Anonymous1: EVENT_PROPERTY_INFO_0 {
                nonStructType: EVENT_PROPERTY_INFO_0_0 {
                    InType: 8,
                    OutType: 8,
                    MapNameOffset: (text_offset + 28) as u32,
                },
            },
            ..Default::default()
        };
        // Safety: the header, properties and text fit in the allocation.
        unsafe {
            (*data.cast::<TRACE_EVENT_INFO>()).PropertyCount = 2;
            (*data.cast::<TRACE_EVENT_INFO>()).TopLevelPropertyCount = 2;
            std::ptr::write_unaligned(data.add(start).cast::<EVENT_PROPERTY_INFO>(), custom);
            std::ptr::write_unaligned(
                data.add(start + std::mem::size_of::<EVENT_PROPERTY_INFO>())
                    .cast::<EVENT_PROPERTY_INFO>(),
                mapped,
            );
            for (index, unit) in text.iter().enumerate() {
                std::ptr::write_unaligned(data.add(text_offset + index * 2).cast::<u16>(), *unit);
            }
        }
        let info = TraceEventInfo { data, layout };
        assert!(info.properties().next().unwrap().is_err());
        assert_eq!(info.map_property_index("Mapped").unwrap(), Some(1));
        assert_eq!(
            info.property_map_name(1).unwrap().as_deref(),
            Some("ExampleMap")
        );
        assert_eq!(info.map_property_index("Missing").unwrap(), None);
    }

    #[test]
    fn reads_property_map_name_and_rejects_bad_offsets() {
        assert_eq!(
            fixture(1).property_map_name(0).unwrap().as_deref(),
            Some("ExampleMap")
        );
        assert!(fixture(0).property_map_name(0).unwrap().is_none());
        assert!(fixture(u32::MAX).property_map_name(0).is_err());
        assert!(fixture(1).property_map_name(1).is_err());
    }
}
