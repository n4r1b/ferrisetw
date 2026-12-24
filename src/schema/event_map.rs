use crate::native::TdhNativeError;
use std::convert::TryInto;
use std::fmt;

/// The kind of mapping described by TDH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventMapKind {
    Value,
    Bitmap,
    Pattern,
}

/// An input value in an event map.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventMapValue {
    Integer(u32),
    String(String),
}

/// One input and its display text, as supplied by TDH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMapEntry {
    pub value: EventMapValue,
    pub label: String,
}

/// A copy of the map metadata returned by TDH.
#[derive(Debug, Clone)]
pub struct EventMap {
    pub name: String,
    pub kind: EventMapKind,
    /// Original MAP_FLAGS, including WMI qualifiers.
    pub flags: u32,
    pub entries: Vec<EventMapEntry>,
    /// Format string for a pattern map. Pattern evaluation is left to the caller.
    pub format: Option<String>,
}

/// Failure to retrieve or decode an event map.
#[derive(Debug)]
#[non_exhaustive]
pub enum EventMapError {
    PropertyNotFound,
    InvalidMetadata,
    UnsupportedFlags(u32),
    Native(TdhNativeError),
}

impl fmt::Display for EventMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PropertyNotFound => write!(f, "property not found"),
            Self::InvalidMetadata => write!(f, "invalid event map metadata"),
            Self::UnsupportedFlags(flags) => write!(f, "unsupported event map flags {flags:#x}"),
            Self::Native(error) => write!(f, "TDH map error: {error}"),
        }
    }
}

impl std::error::Error for EventMapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Native(error) => Some(error),
            _ => None,
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, EventMapError> {
    let end = offset
        .checked_add(4)
        .ok_or(EventMapError::InvalidMetadata)?;
    let data: [u8; 4] = bytes
        .get(offset..end)
        .ok_or(EventMapError::InvalidMetadata)?
        .try_into()
        .map_err(|_| EventMapError::InvalidMetadata)?;
    Ok(u32::from_le_bytes(data))
}

fn string_at(
    bytes: &[u8],
    offset: u32,
    table_end: usize,
    budget: &mut usize,
) -> Result<String, EventMapError> {
    let offset = offset as usize;
    if offset < table_end || offset & 1 != 0 {
        return Err(EventMapError::InvalidMetadata);
    }
    let tail = bytes.get(offset..).ok_or(EventMapError::InvalidMetadata)?;
    let mut units = Vec::new();
    for pair in tail.chunks_exact(2) {
        *budget = budget
            .checked_sub(2)
            .ok_or(EventMapError::InvalidMetadata)?;
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return String::from_utf16(&units).map_err(|_| EventMapError::InvalidMetadata);
        }
        units.push(unit);
    }
    Err(EventMapError::InvalidMetadata)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<EventMap, EventMapError> {
    let name_offset = word(bytes, 0)?;
    let flags = word(bytes, 4)?;
    let kind = match flags {
        0x1 | 0x8 | 0x48 => EventMapKind::Value,
        0x2 | 0x10 | 0x50 | 0x28 | 0x68 => EventMapKind::Bitmap,
        0x4 => EventMapKind::Pattern,
        _ => return Err(EventMapError::UnsupportedFlags(flags)),
    };
    let count = word(bytes, 8)? as usize;
    let value_type = word(bytes, 12)?;
    if count > 65_536 {
        return Err(EventMapError::InvalidMetadata);
    }
    let table_end = 16usize
        .checked_add(count.checked_mul(8).ok_or(EventMapError::InvalidMetadata)?)
        .ok_or(EventMapError::InvalidMetadata)?;
    if table_end > bytes.len() || (kind != EventMapKind::Pattern && value_type > 1) {
        return Err(EventMapError::InvalidMetadata);
    }
    let mut budget = 4 * 1024 * 1024;
    let name = string_at(bytes, name_offset, table_end, &mut budget)?;
    let format = if kind == EventMapKind::Pattern {
        Some(string_at(bytes, value_type, table_end, &mut budget)?)
    } else {
        None
    };
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let offset = 16 + index * 8;
        let label = string_at(bytes, word(bytes, offset)?, table_end, &mut budget)?;
        let raw = word(bytes, offset + 4)?;
        let value = if kind == EventMapKind::Pattern || value_type == 1 {
            EventMapValue::String(string_at(bytes, raw, table_end, &mut budget)?)
        } else {
            EventMapValue::Integer(raw)
        };
        entries.push(EventMapEntry { value, label });
    }
    Ok(EventMap {
        name,
        kind,
        flags,
        entries,
        format,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(flags: u32, string_value: bool) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        let mut add_string = |text: &str| {
            let offset = bytes.len() as u32;
            for unit in text.encode_utf16().chain(Some(0)) {
                bytes.extend(unit.to_le_bytes());
            }
            offset
        };
        let name = add_string("Map");
        let label = add_string("Enabled ");
        let input = add_string("input");
        let format = add_string("%1");
        bytes[0..4].copy_from_slice(&name.to_le_bytes());
        bytes[4..8].copy_from_slice(&flags.to_le_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        bytes[12..16].copy_from_slice(
            &(if flags == 4 {
                format
            } else {
                u32::from(string_value)
            })
            .to_le_bytes(),
        );
        bytes[16..20].copy_from_slice(&label.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &(if string_value || flags == 4 {
                input
            } else {
                42
            })
            .to_le_bytes(),
        );
        bytes
    }

    #[test]
    fn decodes_value_bitmap_and_pattern_maps() {
        for (flags, kind) in [
            (1, EventMapKind::Value),
            (2, EventMapKind::Bitmap),
            (4, EventMapKind::Pattern),
        ] {
            let map = decode(&fixture(flags, false)).unwrap();
            assert_eq!(map.kind, kind);
            assert_eq!(map.entries[0].label, "Enabled ");
            if kind == EventMapKind::Pattern {
                assert_eq!(map.format.as_deref(), Some("%1"));
                assert_eq!(map.entries[0].value, EventMapValue::String("input".into()));
            } else {
                assert_eq!(map.entries[0].value, EventMapValue::Integer(42));
            }
        }
        let map = decode(&fixture(8, true)).unwrap();
        assert_eq!(map.entries[0].value, EventMapValue::String("input".into()));
    }

    #[test]
    fn rejects_truncated_tables_invalid_offsets_and_unknown_flags() {
        let bytes = fixture(1, false);
        assert!(decode(&bytes[..20]).is_err());
        let mut invalid = bytes.clone();
        invalid[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode(&invalid),
            Err(EventMapError::InvalidMetadata)
        ));
        invalid = bytes.clone();
        invalid[0..4].copy_from_slice(&17u32.to_le_bytes());
        assert!(decode(&invalid).is_err());
        invalid = bytes;
        invalid[4..8].copy_from_slice(&0x8000u32.to_le_bytes());
        assert!(matches!(
            decode(&invalid),
            Err(EventMapError::UnsupportedFlags(0x8000))
        ));
    }
}
