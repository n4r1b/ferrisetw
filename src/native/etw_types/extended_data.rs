//! A module to handle Extended Data from ETW traces

use std::{convert::TryInto, mem::size_of};

use windows::core::GUID;
use windows::Win32::Security::SID;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_EXTENDED_ITEM_RELATED_ACTIVITYID, EVENT_EXTENDED_ITEM_TS_ID,
};
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_EXTENDED_DATA_ITEM, EVENT_HEADER_EXT_TYPE_EVENT_KEY,
    EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL, EVENT_HEADER_EXT_TYPE_INSTANCE_INFO,
    EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY, EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID,
    EVENT_HEADER_EXT_TYPE_SID, EVENT_HEADER_EXT_TYPE_STACK_TRACE32,
    EVENT_HEADER_EXT_TYPE_STACK_TRACE64, EVENT_HEADER_EXT_TYPE_TS_ID,
};

// These types are returned by our public API. Let's use their re-exported versions
use crate::native::{
    EVENT_EXTENDED_ITEM_INSTANCE, EVENT_EXTENDED_ITEM_STACK_TRACE32,
    EVENT_EXTENDED_ITEM_STACK_TRACE64,
};

const OFFSET_OF_ADDRESS_IN_ITEM: usize = offset_of!(EVENT_EXTENDED_ITEM_STACK_TRACE64, Address);
const _: () =
    assert!(OFFSET_OF_ADDRESS_IN_ITEM == offset_of!(EVENT_EXTENDED_ITEM_STACK_TRACE32, Address));

/// A fixed-size representation of EVENT_EXTENDED_ITEM_STACK_TRACE32 (if Address is u32)
///                            and EVENT_EXTENDED_ITEM_STACK_TRACE64 (if Address is u64)
///
/// See <https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_extended_item_stack_trace32>
/// See <https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_extended_item_stack_trace64>
#[derive(Debug)]
pub struct StackTraceItem<Address>
where
    Address: Copy,
{
    match_id: u64,
    addresses: Box<[Address]>,
}

impl<Address> StackTraceItem<Address>
where
    Address: Copy,
{
    /// Accessor for the MatchId field
    pub fn match_id(&self) -> u64 {
        self.match_id
    }

    /// Accessor for the ANYSIZE_ARRAY Address field
    pub fn addresses(&self) -> &[Address] {
        self.addresses.as_ref()
    }

    fn from_bytes<const WIDTH: usize>(
        data: &[u8],
        decode: fn([u8; WIDTH]) -> Address,
    ) -> Option<Self> {
        let match_id = u64::from_le_bytes(data.get(..OFFSET_OF_ADDRESS_IN_ITEM)?.try_into().ok()?);
        let chunks = data[OFFSET_OF_ADDRESS_IN_ITEM..].chunks_exact(WIDTH);
        if !chunks.remainder().is_empty() {
            return None;
        }
        let addresses = chunks
            .map(|chunk| chunk.try_into().ok().map(decode))
            .collect::<Option<Box<[_]>>>()?;
        Some(Self {
            match_id,
            addresses,
        })
    }
}

/// A wrapper over [`windows::Win32::System::Diagnostics::Etw::EVENT_HEADER_EXTENDED_DATA_ITEM`]
#[repr(transparent)]
pub struct EventHeaderExtendedDataItem(EVENT_HEADER_EXTENDED_DATA_ITEM);

/// A safe representation of an ExtendedDataItem
///
/// See <https://docs.microsoft.com/en-us/windows/win32/api/relogger/ns-relogger-event_header_extended_data_item>
#[derive(Debug)]
pub enum ExtendedDataItem {
    /// Unexpected, invalid or not implemented yet
    Unsupported,
    /// Related activity identifier
    RelatedActivityId(GUID),
    /// Security identifier (SID) of the user that logged the event
    Sid(SID),
    /// Terminal session identifier
    TsId(u32),
    InstanceInfo(EVENT_EXTENDED_ITEM_INSTANCE),
    /// Call stack (if the event is captured on a 32-bit computer)
    StackTrace32(StackTraceItem<u32>),
    /// Call stack (if the event is captured on a 64-bit computer)
    StackTrace64(StackTraceItem<u64>),
    /// TraceLogging event metadata information
    TraceLogging(String),
    // /// Provider traits data
    // /// (for example traits set through EventSetInformation(EventProviderSetTraits) or specified through EVENT_DATA_DESCRIPTOR_TYPE_PROVIDER_METADATA)
    // ProvTraits,
    /// Unique event identifier
    EventKey(u64),
    /// Unique process identifier (unique across the boot session)
    ProcessStartKey(u64),
}

impl EventHeaderExtendedDataItem {
    /// Returns the `ExtType` of this extended data.
    ///
    /// See <https://docs.microsoft.com/en-us/windows/win32/api/relogger/ns-relogger-event_header_extended_data_item> for possible values
    pub fn data_type(&self) -> u16 {
        self.0.ExtType
    }

    pub fn is_tlg(&self) -> bool {
        self.0.ExtType as u32 == EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL
    }

    // The full TraceLogging metadata identifies the schema, not just its event name.
    pub(crate) fn tracelogging_metadata(&self) -> Option<&[u8]> {
        if !self.is_tlg() {
            return None;
        }
        self.data_bytes()
    }

    fn data_bytes(&self) -> Option<&[u8]> {
        let address: usize = self.0.DataPtr.try_into().ok()?;
        if address == 0 || self.0.DataSize == 0 {
            return None;
        }
        // ETW owns this buffer for the lifetime of the event record. DataSize bounds the slice.
        Some(unsafe {
            std::slice::from_raw_parts(address as *const u8, usize::from(self.0.DataSize))
        })
    }

    /// Returns this extended data as a variant of a Rust enum.
    pub fn to_extended_data_item(&self) -> ExtendedDataItem {
        self.decode().unwrap_or(ExtendedDataItem::Unsupported)
    }

    fn decode(&self) -> Option<ExtendedDataItem> {
        if self.is_tlg() {
            let metadata = self.tracelogging_metadata()?;
            return Some(ExtendedDataItem::TraceLogging(Self::get_event_name(
                metadata,
            )?));
        }
        let data = self.data_bytes()?;
        // SAFETY: Each fixed layout read below uses the matching Windows type.
        // These types contain only integers and GUIDs and accept every bit pattern.
        Some(match u32::from(self.0.ExtType) {
            EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID => {
                let item: EVENT_EXTENDED_ITEM_RELATED_ACTIVITYID = unsafe { read_fixed(data)? };
                ExtendedDataItem::RelatedActivityId(item.RelatedActivityId)
            }
            EVENT_HEADER_EXT_TYPE_SID => ExtendedDataItem::Sid(read_sid(data)?),
            EVENT_HEADER_EXT_TYPE_TS_ID => {
                let item: EVENT_EXTENDED_ITEM_TS_ID = unsafe { read_fixed(data)? };
                ExtendedDataItem::TsId(item.SessionId)
            }
            EVENT_HEADER_EXT_TYPE_INSTANCE_INFO => {
                ExtendedDataItem::InstanceInfo(unsafe { read_fixed(data)? })
            }
            EVENT_HEADER_EXT_TYPE_STACK_TRACE32 => ExtendedDataItem::StackTrace32(
                StackTraceItem::from_bytes(data, u32::from_le_bytes)?,
            ),
            EVENT_HEADER_EXT_TYPE_STACK_TRACE64 => ExtendedDataItem::StackTrace64(
                StackTraceItem::from_bytes(data, u64::from_le_bytes)?,
            ),
            EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY => {
                ExtendedDataItem::ProcessStartKey(unsafe { read_fixed(data)? })
            }
            EVENT_HEADER_EXT_TYPE_EVENT_KEY => {
                ExtendedDataItem::EventKey(unsafe { read_fixed(data)? })
            }
            _ => return None,
        })
    }

    ///
    /// This function will parse the `_tlgEventMetadata_t` to retrieve the EventName
    ///
    /// For more info see `_tlgEventMetadata_t` in `TraceLoggingProvider.h` (Windows SDK)
    ///
    /// ```cpp
    /// struct _tlgEventMetadata_t
    /// {
    ///     UINT8 Type; // = _TlgBlobEvent4
    ///     UCHAR Channel;
    ///     UCHAR Level;
    ///     UCHAR Opcode;
    ///     ULONGLONG Keyword;
    ///     UINT16 RemainingSize; // = sizeof(RemainingSize + Tags + EventName + Fields)
    ///     UINT8 Tags[]; // 1 or more bytes. Read until you hit a byte with high bit unset.
    ///     char EventName[sizeof("eventName")]; // UTF-8 nul-terminated event name
    ///     for each field {
    ///         char FieldName[sizeof("fieldName")];
    ///         UINT8 InType;
    ///         UINT8 OutType;
    ///         UINT8 Tags[];
    ///         UINT16 ValueCount;
    ///         UINT16 TypeInfoSize;
    ///         char TypeInfo[TypeInfoSize];
    ///     }
    /// }
    /// ```
    ///
    ///  We are only interested on `EventName` so we will only consider the first three members.
    ///
    /// # Safety
    ///
    /// As per the MS header 'This structure may change in future revisions of this header.'  
    /// **Keep an eye on it!**
    ///
    /// The ETW extended item starts at `RemainingSize`, which includes its own two bytes.
    fn get_event_name(metadata: &[u8]) -> Option<String> {
        let &[low, high, ..] = metadata else {
            return None;
        };
        let size = usize::from(u16::from_le_bytes([low, high]));
        let tags_and_name = metadata.get(2..size)?;
        let last_tag = tags_and_name.iter().position(|byte| byte & 0x80 == 0)?;
        let name_and_fields = &tags_and_name[last_tag + 1..];
        let name_end = name_and_fields.iter().position(|&byte| byte == 0)?;
        Some(String::from_utf8_lossy(&name_and_fields[..name_end]).into_owned())
    }
}

// SAFETY: T must be a fixed layout type valid for every bit pattern.
unsafe fn read_fixed<T: Copy>(data: &[u8]) -> Option<T> {
    let bytes = data.get(..size_of::<T>())?;
    Some(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

fn read_sid(data: &[u8]) -> Option<SID> {
    let header = data.get(..8)?;
    let count = header[1];
    let sub_authorities = data.get(8..8 + usize::from(count) * size_of::<u32>())?;
    // Preserve the public SID representation, which stores at most the first subauthority.
    let first = if count == 0 {
        0
    } else {
        u32::from_le_bytes(sub_authorities.get(..4)?.try_into().ok()?)
    };
    Some(SID {
        Revision: header[0],
        SubAuthorityCount: count,
        IdentifierAuthority: windows::Win32::Security::SID_IDENTIFIER_AUTHORITY {
            Value: header[2..].try_into().ok()?,
        },
        SubAuthority: [first],
    })
}

#[cfg(test)]
mod extended_data_bounds_regressions {
    use super::*;

    #[repr(align(8))]
    struct AlignedBytes([u8; 32]);

    fn decode(kind: u32, bytes: &[u8], size: usize) -> ExtendedDataItem {
        assert!(size <= bytes.len());
        EventHeaderExtendedDataItem(EVENT_HEADER_EXTENDED_DATA_ITEM {
            ExtType: kind as u16,
            DataPtr: bytes.as_ptr() as u64,
            DataSize: size as u16,
            ..Default::default()
        })
        .to_extended_data_item()
    }

    #[test]
    fn fixed_size_items_reject_truncated_values() {
        let bytes = AlignedBytes([0; 32]);
        for (kind, size) in [
            (EVENT_HEADER_EXT_TYPE_RELATED_ACTIVITYID, 16),
            (EVENT_HEADER_EXT_TYPE_TS_ID, 4),
            (EVENT_HEADER_EXT_TYPE_INSTANCE_INFO, 24),
            (EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY, 8),
            (EVENT_HEADER_EXT_TYPE_EVENT_KEY, 8),
        ] {
            assert!(
                matches!(
                    decode(kind, &bytes.0, size - 1),
                    ExtendedDataItem::Unsupported
                ),
                "type {}",
                kind
            );
            assert!(
                !matches!(decode(kind, &bytes.0, size), ExtendedDataItem::Unsupported),
                "type {}",
                kind
            );
        }
    }

    #[test]
    fn sid_requires_its_header_and_all_declared_subauthorities() {
        let mut bytes = AlignedBytes([0; 32]);
        bytes.0[..2].copy_from_slice(&[1, 2]);
        bytes.0[8..12].copy_from_slice(&42_u32.to_le_bytes());
        for size in [7, 11, 12, 15] {
            assert!(matches!(
                decode(EVENT_HEADER_EXT_TYPE_SID, &bytes.0, size),
                ExtendedDataItem::Unsupported
            ));
        }
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_SID, &bytes.0, 16), ExtendedDataItem::Sid(sid) if sid.SubAuthorityCount == 2 && sid.SubAuthority[0] == 42)
        );
        bytes.0[1] = 0;
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_SID, &bytes.0, 8), ExtendedDataItem::Sid(sid) if sid.SubAuthorityCount == 0)
        );
    }

    #[test]
    fn stack32_rejects_truncated_headers_and_addresses() {
        let mut bytes = AlignedBytes([0; 32]);
        bytes.0[..8].copy_from_slice(&7_u64.to_le_bytes());
        bytes.0[8..12].copy_from_slice(&0x1234_u32.to_le_bytes());
        for size in [7, 11] {
            assert!(matches!(
                decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE32, &bytes.0, size),
                ExtendedDataItem::Unsupported
            ));
        }
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE32, &bytes.0, 8), ExtendedDataItem::StackTrace32(stack) if stack.match_id() == 7 && stack.addresses().is_empty())
        );
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE32, &bytes.0, 12), ExtendedDataItem::StackTrace32(stack) if stack.match_id() == 7 && stack.addresses() == [0x1234])
        );
    }

    #[test]
    fn stack64_rejects_truncated_headers_and_addresses() {
        let mut bytes = AlignedBytes([0; 32]);
        bytes.0[..8].copy_from_slice(&9_u64.to_le_bytes());
        bytes.0[8..16].copy_from_slice(&0x1_0000_1234_u64.to_le_bytes());
        for size in [7, 15] {
            assert!(matches!(
                decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE64, &bytes.0, size),
                ExtendedDataItem::Unsupported
            ));
        }
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE64, &bytes.0, 8), ExtendedDataItem::StackTrace64(stack) if stack.match_id() == 9 && stack.addresses().is_empty())
        );
        assert!(
            matches!(decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE64, &bytes.0, 16), ExtendedDataItem::StackTrace64(stack) if stack.match_id() == 9 && stack.addresses() == [0x1_0000_1234])
        );
    }
}

#[cfg(test)]
mod tracelogging_metadata_tests {
    use super::*;

    fn event_name_with_visible_size(bytes: &[u8], visible_size: u16) -> ExtendedDataItem {
        let mut item = EVENT_HEADER_EXTENDED_DATA_ITEM::default();
        item.ExtType = EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL as u16;
        item.DataPtr = bytes.as_ptr() as u64;
        item.DataSize = visible_size;
        EventHeaderExtendedDataItem(item).to_extended_data_item()
    }

    #[test]
    fn short_tracelogging_metadata_does_not_read_past_data_size() {
        // The extra allocation keeps the old parser's erroneous read inside this test's buffer.
        let bytes = [4, 0, 0, b'X', 0];
        for visible_size in [0, 1, 2] {
            assert!(matches!(
                event_name_with_visible_size(&bytes, visible_size),
                ExtendedDataItem::Unsupported
            ));
        }
    }

    #[test]
    fn unterminated_tags_and_name_do_not_read_past_data_size() {
        let bytes = [3, 0, 0x80, 0, b'X', 0];
        assert!(matches!(
            event_name_with_visible_size(&bytes, 3),
            ExtendedDataItem::Unsupported
        ));

        let bytes = [4, 0, 0, b'X', 0];
        assert!(matches!(
            event_name_with_visible_size(&bytes, 4),
            ExtendedDataItem::Unsupported
        ));
    }
}

#[cfg(test)]
mod extended_data_size_tests {
    use super::*;
    fn decode(kind: u32, bytes: &[u8]) -> ExtendedDataItem {
        let mut item = EVENT_HEADER_EXTENDED_DATA_ITEM::default();
        item.ExtType = kind as u16;
        item.DataPtr = bytes.as_ptr() as u64;
        item.DataSize = bytes.len() as u16;
        EventHeaderExtendedDataItem(item).to_extended_data_item()
    }

    #[test]
    fn truncated_stack_items_reject_short_headers_and_partial_addresses() {
        let bytes = [0; 32];
        for (kind, width) in [
            (EVENT_HEADER_EXT_TYPE_STACK_TRACE32, 4),
            (EVENT_HEADER_EXT_TYPE_STACK_TRACE64, 8),
        ] {
            for size in (0..8).chain(9..8 + width).chain(9 + width..8 + 2 * width) {
                assert!(
                    matches!(decode(kind, &bytes[..size]), ExtendedDataItem::Unsupported),
                    "ETW item type {}, size {}",
                    kind,
                    size
                );
            }
        }
    }

    #[test]
    fn stack_items_decode_header_only_and_unaligned_addresses() {
        #[repr(align(8))]
        struct AlignedBytes([u8; 32]);

        let mut storage = AlignedBytes([0; 32]);
        let bytes = &mut storage.0[1..];
        bytes[..8].copy_from_slice(&7u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&0xfedc_ba98_7654_3210u64.to_le_bytes());
        match decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE32, &bytes[..8]) {
            ExtendedDataItem::StackTrace32(stack) => {
                assert_eq!(stack.match_id(), 7);
                assert!(stack.addresses().is_empty());
            }
            other => panic!("expected an empty 32-bit stack, got {:?}", other),
        }
        match decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE32, &bytes[..16]) {
            ExtendedDataItem::StackTrace32(stack) => {
                assert_eq!(stack.match_id(), 7);
                assert_eq!(stack.addresses(), &[0x7654_3210, 0xfedc_ba98]);
            }
            other => panic!("expected a 32-bit stack, got {:?}", other),
        }
        match decode(EVENT_HEADER_EXT_TYPE_STACK_TRACE64, &bytes[..16]) {
            ExtendedDataItem::StackTrace64(stack) => {
                assert_eq!(stack.match_id(), 7);
                assert_eq!(stack.addresses(), &[0xfedc_ba98_7654_3210]);
            }
            other => panic!("expected a 64-bit stack, got {:?}", other),
        }
    }
}
