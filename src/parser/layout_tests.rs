//! Tests for the per-schema parser layout.
//!
//! Most of these are differential: the parser must return exactly what [`sequential_walk`]
//! returns. That resolves a name by scanning from the first property and locates it by walking
//! the payload in order from the start, sizing each property with its own [`reference_size`].
//! It calls no parser or layout code, so a bug in either shows up as a difference.
//!
//! The reference and the layout could still share a misreading of the TDH size rules, so
//! [`fixed_sizes_match_hand_computed_values`], [`fixed_offsets_match_hand_computed_values`] and
//! [`values_match_hand_decoded_payload`] check sizes, offsets and values against constants.

use super::layout::EventLayout;
use super::*;
use crate::native::tdh_types::PropertyCount;
use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD};

fn value(name: &str, in_type: TdhInType, length: u16) -> Property {
    Property {
        name: name.to_owned(),
        flags: Default::default(),
        raw_types: None,
        info: PropertyInfo::Value {
            in_type,
            out_type: TdhOutType::default(),
            length: PropertyLength::Length(length),
        },
    }
}

fn array(name: &str, in_type: TdhInType, length: u16, count: u16) -> Property {
    Property {
        name: name.to_owned(),
        flags: Default::default(),
        raw_types: None,
        info: PropertyInfo::Array {
            in_type,
            out_type: TdhOutType::default(),
            length: PropertyLength::Length(length),
            count: PropertyCount::Count(count),
        },
    }
}

fn record(payload: &[u8], pointer_size: usize) -> EventRecord {
    let mut raw = EVENT_RECORD {
        UserData: payload.as_ptr() as *mut _,
        UserDataLength: payload.len() as u16,
        ..Default::default()
    };
    if pointer_size == 4 {
        raw.EventHeader.Flags = EVENT_HEADER_FLAG_32_BIT_HEADER as u16;
    }
    EventRecord(raw)
}

/// Size of `property` at the start of `remaining`, worked out from the TDH rules directly
/// rather than with [`layout::fixed_property_size`] or [`Parser::find_property_size`].
///
/// It covers only the property shapes these tests build, and panics on any other.
fn reference_size(
    property: &Property,
    remaining: &[u8],
    pointer_size: usize,
) -> Result<usize, ParserError> {
    Ok(match property.info {
        PropertyInfo::Value {
            in_type: TdhInType::InTypePointer,
            ..
        } => pointer_size,
        PropertyInfo::Value {
            in_type: TdhInType::InTypeUnicodeString,
            length: PropertyLength::Length(0),
            ..
        } => {
            // A null-terminated string must contain a complete terminator.
            let units = remaining.len() / 2;
            (0..units)
                .find(|&i| remaining[2 * i] == 0 && remaining[2 * i + 1] == 0)
                .map(|i| 2 * i + 2)
                .ok_or_else(|| ParserError::PropertyError("unterminated UTF-16 string".into()))?
        }
        PropertyInfo::Value {
            in_type: TdhInType::InTypeAnsiString,
            length: PropertyLength::Length(0),
            ..
        } => remaining
            .iter()
            .position(|&b| b == 0)
            .map(|i| i + 1)
            .ok_or_else(|| ParserError::PropertyError("unterminated ANSI string".into()))?,
        PropertyInfo::Value {
            length: PropertyLength::Length(length),
            ..
        } if length > 0 => usize::from(length),
        PropertyInfo::Array {
            in_type,
            length: PropertyLength::Length(length),
            count: PropertyCount::Count(count),
            ..
        } if in_type == TdhInType::InTypePointer || length > 0 => {
            let element = if in_type == TdhInType::InTypePointer {
                pointer_size
            } else {
                usize::from(length)
            };
            element * usize::from(count)
        }
        _ => panic!(
            "the reference doesn't model property {:?}; extend it before using it in a test",
            property.name
        ),
    })
}

/// The reference implementation: the raw bytes of the first property called `name`, found by
/// walking the payload in order from the start, or the error, in the same form as [`read`].
fn sequential_walk(
    record: &EventRecord,
    properties: &[Property],
    name: &str,
) -> Result<Vec<u8>, String> {
    let index = properties
        .iter()
        .position(|p| p.name == name)
        .ok_or_else(|| format!("{:?}", ParserError::NotFound))?;
    let pointer_size = record.pointer_size();

    let mut remaining = record.user_buffer();
    for property in &properties[..=index] {
        let size =
            reference_size(property, remaining, pointer_size).map_err(|e| format!("{e:?}"))?;
        if size > remaining.len() {
            return Err(format!(
                "{:?}",
                ParserError::PropertyError("Property length out of buffer bounds".to_owned())
            ));
        }
        let (bytes, rest) = remaining.split_at(size);
        if std::ptr::eq(property, &properties[index]) {
            return Ok(bytes.to_vec());
        }
        remaining = rest;
    }
    unreachable!("the walk stops at the property found above")
}

/// Raw bytes of a property, or the error, in a comparable form.
fn read(parser: &Parser, name: &str) -> Result<Vec<u8>, String> {
    parser
        .try_parse::<Vec<u8>>(name)
        .map_err(|e| format!("{e:?}"))
}

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Modelled on Microsoft-Windows-Kernel-File Create: fixed-size properties, including pointers
/// whose width shifts every later offset, then payload-dependent ones.
fn file_create_properties() -> Vec<Property> {
    vec![
        value("Irp", TdhInType::InTypePointer, 0),
        value("FileObject", TdhInType::InTypePointer, 0),
        value("IssuingThreadId", TdhInType::InTypeUInt32, 4),
        array("Pair", TdhInType::InTypeUInt16, 2, 2),
        value("FileName", TdhInType::InTypeUnicodeString, 0),
        value("ShareAccess", TdhInType::InTypeUInt32, 4),
        value("Tag", TdhInType::InTypeAnsiString, 0),
        value("Last", TdhInType::InTypeUInt64, 8),
    ]
}

fn file_create_payload(pointer_size: usize) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x1111_1111_1111_1111u64.to_le_bytes()[..pointer_size]);
    payload.extend_from_slice(&0x2222_2222_2222_2222u64.to_le_bytes()[..pointer_size]);
    payload.extend_from_slice(&1234u32.to_le_bytes());
    payload.extend_from_slice(&[1, 0, 2, 0]);
    payload.extend_from_slice(&wide("C:\\krabs\\test.txt"));
    payload.extend_from_slice(&7u32.to_le_bytes());
    payload.extend_from_slice(b"tag\0");
    payload.extend_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
    payload
}

/// Deterministic access orders: in order, reversed, every rotation, and pseudo-random shuffles
/// of subsets.
fn access_orders(count: usize) -> Vec<Vec<usize>> {
    let mut orders = vec![(0..count).collect::<Vec<_>>(), (0..count).rev().collect()];
    for r in 1..count {
        orders.push((0..count).map(|i| (i + r) % count).collect());
    }
    let mut seed = 0x2545_F491u32;
    for _ in 0..64 {
        let mut order: Vec<usize> = (0..count).collect();
        for i in (1..count).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            order.swap(i, seed as usize % (i + 1));
        }
        order.truncate(1 + seed as usize % count);
        orders.push(order);
    }
    orders
}

#[test]
fn values_match_hand_decoded_payload() {
    let properties = file_create_properties();
    let check = |parser: &Parser, name: &str, pointer_size: usize| {
        let pointer_mask = u64::MAX >> (64 - 8 * pointer_size);
        match name {
            "Irp" => assert_eq!(
                *parser.try_parse::<Pointer>(name).unwrap() as u64,
                0x1111_1111_1111_1111u64 & pointer_mask
            ),
            "FileObject" => assert_eq!(
                *parser.try_parse::<Pointer>(name).unwrap() as u64,
                0x2222_2222_2222_2222u64 & pointer_mask
            ),
            "IssuingThreadId" => assert_eq!(parser.try_parse::<u32>(name).unwrap(), 1234),
            "Pair" => assert_eq!(parser.try_parse::<&[u16]>(name).unwrap(), [1, 2]),
            "FileName" => assert_eq!(
                parser.try_parse::<String>(name).unwrap(),
                "C:\\krabs\\test.txt"
            ),
            "ShareAccess" => assert_eq!(parser.try_parse::<u32>(name).unwrap(), 7),
            "Tag" => assert_eq!(parser.try_parse::<String>(name).unwrap(), "tag"),
            "Last" => assert_eq!(
                parser.try_parse::<u64>(name).unwrap(),
                0x0123_4567_89AB_CDEF
            ),
            _ => unreachable!("{}", name),
        }
    };
    let names: Vec<&str> = properties.iter().map(|p| p.name.as_str()).collect();
    let reversed: Vec<&str> = names.iter().rev().copied().collect();
    let orders = [
        names.clone(),
        reversed,
        // Payload-dependent properties first, out of order, then the fixed prefix.
        vec!["Last", "FileName", "Tag", "ShareAccess", "Pair", "Irp"],
        // Only properties after the first payload-dependent one.
        vec!["ShareAccess", "Last", "Tag"],
    ];

    let layout = EventLayout::new(&properties);
    for pointer_size in [8, 4] {
        let payload = file_create_payload(pointer_size);
        let record = record(&payload, pointer_size);
        for order in &orders {
            let parser = Parser::with_layout(&record, &properties, &layout);
            for name in order.iter().chain(order.iter()) {
                check(&parser, name, pointer_size);
            }
        }
    }
}

fn with_info(name: &str, info: PropertyInfo) -> Property {
    Property {
        name: name.to_owned(),
        flags: Default::default(),
        raw_types: None,
        info,
    }
}

#[test]
fn fixed_sizes_match_hand_computed_values() {
    let indexed_length = with_info(
        "IndexedLength",
        PropertyInfo::Value {
            in_type: TdhInType::InTypeBinary,
            out_type: TdhOutType::default(),
            length: PropertyLength::Index(0),
        },
    );
    let indexed_count = with_info(
        "IndexedCount",
        PropertyInfo::Array {
            in_type: TdhInType::InTypeUInt32,
            out_type: TdhOutType::default(),
            length: PropertyLength::Length(4),
            count: PropertyCount::Index(0),
        },
    );
    let indexed_element_length = with_info(
        "IndexedElementLength",
        PropertyInfo::Array {
            in_type: TdhInType::InTypeBinary,
            out_type: TdhOutType::default(),
            length: PropertyLength::Index(0),
            count: PropertyCount::Count(3),
        },
    );
    let pointer_array_with_indexed_count = with_info(
        "PointerArrayWithIndexedCount",
        PropertyInfo::Array {
            in_type: TdhInType::InTypePointer,
            out_type: TdhOutType::default(),
            length: PropertyLength::Length(0),
            count: PropertyCount::Index(0),
        },
    );

    // (property, size for 8-byte pointers, size for 4-byte pointers)
    let cases = [
        (
            value("Pointer", TdhInType::InTypePointer, 0),
            Some(8),
            Some(4),
        ),
        // A pointer's size comes from the header flags, whatever length the schema gives.
        (
            value("PointerWithLength", TdhInType::InTypePointer, 2),
            Some(8),
            Some(4),
        ),
        (value("U8", TdhInType::InTypeUInt8, 1), Some(1), Some(1)),
        (value("U16", TdhInType::InTypeUInt16, 2), Some(2), Some(2)),
        (value("U32", TdhInType::InTypeUInt32, 4), Some(4), Some(4)),
        (value("U64", TdhInType::InTypeUInt64, 8), Some(8), Some(8)),
        (value("Guid", TdhInType::InTypeGuid, 16), Some(16), Some(16)),
        (
            value("Binary", TdhInType::InTypeBinary, 6),
            Some(6),
            Some(6),
        ),
        (value("ZeroLength", TdhInType::InTypeUInt32, 0), None, None),
        (
            value("Unicode", TdhInType::InTypeUnicodeString, 0),
            None,
            None,
        ),
        (value("Ansi", TdhInType::InTypeAnsiString, 0), None, None),
        (value("Sid", TdhInType::InTypeSid, 0), None, None),
        (indexed_length, None, None),
        (
            array("U16Array", TdhInType::InTypeUInt16, 2, 3),
            Some(6),
            Some(6),
        ),
        (
            array("U64Array", TdhInType::InTypeUInt64, 8, 2),
            Some(16),
            Some(16),
        ),
        (
            array("EmptyArray", TdhInType::InTypeUInt32, 4, 0),
            Some(0),
            Some(0),
        ),
        (
            array("PointerArray", TdhInType::InTypePointer, 0, 3),
            Some(24),
            Some(12),
        ),
        (
            array("ZeroLengthArray", TdhInType::InTypeUInt32, 0, 3),
            None,
            None,
        ),
        (indexed_count, None, None),
        (indexed_element_length, None, None),
        (pointer_array_with_indexed_count, None, None),
    ];
    for (property, size_8, size_4) in &cases {
        assert_eq!(
            layout::fixed_property_size(property, 8),
            *size_8,
            "{} with 8-byte pointers",
            property.name
        );
        assert_eq!(
            layout::fixed_property_size(property, 4),
            *size_4,
            "{} with 4-byte pointers",
            property.name
        );
    }
}

#[test]
fn fixed_offsets_match_hand_computed_values() {
    let properties = vec![
        value("Pointer", TdhInType::InTypePointer, 0),
        value("U16", TdhInType::InTypeUInt16, 2),
        array("PointerArray", TdhInType::InTypePointer, 0, 3),
        array("U32Array", TdhInType::InTypeUInt32, 4, 2),
        value("U8", TdhInType::InTypeUInt8, 1),
        value("U64", TdhInType::InTypeUInt64, 8),
        value("Name", TdhInType::InTypeUnicodeString, 0),
        value("After", TdhInType::InTypeUInt32, 4),
    ];
    // Start offsets, worked out by hand, of everything up to and including "Name".
    let expected_8 = [0, 8, 10, 34, 42, 43, 51];
    let expected_4 = [0, 4, 6, 18, 26, 27, 35];

    let layout = EventLayout::new(&properties);
    for (pointer_size, expected) in [(8, expected_8), (4, expected_4)] {
        assert_eq!(
            layout.first_dynamic(pointer_size),
            6,
            "{pointer_size}-byte pointers"
        );
        for (index, offset) in expected.iter().enumerate() {
            assert_eq!(
                layout.fixed_offset(index, pointer_size),
                *offset,
                "{} with {pointer_size}-byte pointers",
                properties[index].name
            );
        }

        // Every byte of the payload is its own offset, so each read shows where it started.
        let name = wide("n");
        let mut payload: Vec<u8> = (0..expected[6] as u8).collect();
        payload.extend_from_slice(&name);
        payload.extend_from_slice(&[0xA0, 0xA1, 0xA2, 0xA3]);
        let record = record(&payload, pointer_size);
        let parser = Parser::with_layout(&record, &properties, &layout);
        // Read the last property first, then the rest, so the walk starts from the layout.
        let mut reads = vec![("After", expected[6] + name.len(), 4)];
        for index in 0..6 {
            reads.push((
                properties[index].name.as_str(),
                expected[index],
                expected[index + 1] - expected[index],
            ));
        }
        reads.push(("Name", expected[6], name.len()));
        for (name, start, size) in reads {
            assert_eq!(
                read(&parser, name),
                Ok(payload[start..start + size].to_vec()),
                "{name} with {pointer_size}-byte pointers"
            );
        }
    }
}

#[test]
fn every_access_order_matches_sequential_walk() {
    let properties = file_create_properties();
    // One layout for both pointer widths, as the schema cache isn't keyed on pointer size.
    let layout = EventLayout::new(&properties);
    for order in access_orders(properties.len()) {
        for pointer_size in [8, 4] {
            let payload = file_create_payload(pointer_size);
            let record = record(&payload, pointer_size);
            let parser = Parser::with_layout(&record, &properties, &layout);
            for &i in order.iter().chain(order.iter()) {
                let name = &properties[i].name;
                let expected = sequential_walk(&record, &properties, name);
                assert!(expected.is_ok());
                assert_eq!(read(&parser, name), expected, "{name} in {order:?}");
            }
        }
    }
}

#[test]
fn truncated_payloads_match_sequential_walk() {
    let properties = file_create_properties();
    let layout = EventLayout::new(&properties);
    for pointer_size in [8, 4] {
        let full = file_create_payload(pointer_size);
        for len in 0..=full.len() {
            let record = record(&full[..len], pointer_size);
            for order in access_orders(properties.len()).iter().take(16) {
                let parser = Parser::with_layout(&record, &properties, &layout);
                for &i in order {
                    let name = &properties[i].name;
                    let expected = sequential_walk(&record, &properties, name);
                    assert_eq!(
                        read(&parser, name),
                        expected,
                        "{name} in {order:?}, {len} of {} bytes, {pointer_size}-byte pointers",
                        full.len()
                    );
                }
            }
        }
    }
}

#[test]
fn unknown_names_are_not_found_without_disturbing_later_reads() {
    let properties = file_create_properties();
    let layout = EventLayout::new(&properties);
    let payload = file_create_payload(8);
    for len in [payload.len(), 3] {
        let record = record(&payload[..len], 8);
        let parser = Parser::with_layout(&record, &properties, &layout);
        assert!(matches!(
            parser.try_parse::<u32>("NoSuchProperty"),
            Err(ParserError::NotFound)
        ));
        let _ = parser.try_parse::<u64>("Last");
        assert!(matches!(
            parser.try_parse::<u32>("NoSuchProperty"),
            Err(ParserError::NotFound)
        ));
        assert_eq!(
            read(&parser, "ShareAccess"),
            sequential_walk(&record, &properties, "ShareAccess")
        );
    }
}

#[test]
fn layout_indexes_every_property_name() {
    let properties = file_create_properties();
    let layout = EventLayout::new(&properties);
    for (index, property) in properties.iter().enumerate() {
        assert_eq!(layout.find(&property.name), Some(index));
    }
    assert_eq!(layout.find("NoSuchProperty"), None);
    assert_eq!(layout.find(""), None);
    // Names are matched exactly.
    assert_eq!(layout.find("irp"), None);
    assert_eq!(layout.find("Irp\0"), None);
}

#[test]
fn duplicate_names_resolve_to_the_first_property_whatever_the_access_order() {
    let properties = vec![
        value("A", TdhInType::InTypeUInt32, 4),
        value("Dup", TdhInType::InTypeUInt32, 4),
        value("B", TdhInType::InTypeUInt32, 4),
        value("Dup", TdhInType::InTypeUInt32, 4),
    ];
    let payload: Vec<u8> = [1u32, 2, 3, 4]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let layout = EventLayout::new(&properties);
    let record = record(&payload, 8);
    for _ in 0..3 {
        let parser = Parser::with_layout(&record, &properties, &layout);
        assert_eq!(parser.try_parse::<u32>("B").unwrap(), 3);
        assert_eq!(parser.try_parse::<u32>("Dup").unwrap(), 2);
        assert_eq!(parser.try_parse::<u32>("A").unwrap(), 1);
        assert_eq!(parser.try_parse::<u32>("Dup").unwrap(), 2);
    }
}

#[test]
fn many_properties_after_a_payload_dependent_one() {
    // More walked offsets than a parser holds inline.
    let mut properties = vec![
        value("Id", TdhInType::InTypeUInt32, 4),
        value("Name", TdhInType::InTypeUnicodeString, 0),
    ];
    let mut payload = 9u32.to_le_bytes().to_vec();
    payload.extend_from_slice(&wide("name"));
    for i in 0..(3 * INLINE_ENDS as u32) {
        properties.push(value(&format!("P{i}"), TdhInType::InTypeUInt32, 4));
        payload.extend_from_slice(&(100 + i).to_le_bytes());
    }
    let layout = EventLayout::new(&properties);
    let record = record(&payload, 8);
    let last = properties.len() - 3;

    let parser = Parser::with_layout(&record, &properties, &layout);
    assert_eq!(
        parser.try_parse::<u32>(&format!("P{last}")).unwrap(),
        100 + last as u32
    );
    assert_eq!(parser.try_parse::<String>("Name").unwrap(), "name");
    assert_eq!(parser.try_parse::<u32>("P0").unwrap(), 100);
    assert_eq!(parser.try_parse::<u32>("P20").unwrap(), 120);
    assert_eq!(parser.try_parse::<u32>("Id").unwrap(), 9);

    for order in access_orders(properties.len()).iter().take(24) {
        let parser = Parser::with_layout(&record, &properties, &layout);
        for &i in order {
            let name = &properties[i].name;
            assert_eq!(
                read(&parser, name),
                sequential_walk(&record, &properties, name)
            );
        }
    }
}

#[test]
fn layout_of_schema_without_properties() {
    let layout = EventLayout::new(&[]);
    let payload = [0u8; 4];
    let record = record(&payload, 8);
    let parser = Parser::with_layout(&record, &[], &layout);
    assert!(matches!(
        parser.try_parse::<u32>("Anything"),
        Err(ParserError::NotFound)
    ));
}

#[test]
fn schema_and_layout_remain_thread_safe() {
    // Schemas, and so their layouts, are shared between events and possibly between threads.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Schema>();
    assert_send_sync::<EventLayout>();
}

#[test]
fn concurrent_parsers_sharing_a_layout_return_correct_values() {
    // A SchemaLocator, and so a layout, can be shared between traces on different threads.
    let properties = file_create_properties();
    let layout = EventLayout::new(&properties);
    std::thread::scope(|scope| {
        for t in 0..4usize {
            let (properties, layout) = (&properties, &layout);
            scope.spawn(move || {
                let pointer_size = if t % 2 == 0 { 8 } else { 4 };
                let payload = file_create_payload(pointer_size);
                let record = record(&payload, pointer_size);
                let orders = access_orders(properties.len());
                for n in 0..2000 {
                    let order = &orders[(n * (t + 1)) % orders.len()];
                    let parser = Parser::with_layout(&record, properties, layout);
                    for &i in order {
                        let name = &properties[i].name;
                        assert_eq!(
                            read(&parser, name),
                            sequential_walk(&record, properties, name)
                        );
                    }
                }
            });
        }
    });
}

#[test]
fn parser_created_from_located_schema_uses_its_layout() {
    use windows::core::GUID;
    use windows::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_HEADER};

    // Microsoft-Windows-Kernel-Process ProcessStart (event 1, version 2), which TDH resolves
    // from the installed manifest without an ETW session:
    //   [0] UInt32 ProcessID, [1] FileTime CreateTime, [2] UInt32 ParentProcessID,
    //   [3] UInt32 SessionID, [4] UInt32 Flags, [5] UnicodeString ImageName,
    //   [6] UInt32 ImageChecksum, [7] UInt32 TimeDateStamp,
    //   [8] UnicodeString PackageFullName, [9] UnicodeString PackageRelativeAppId
    let mut payload = Vec::new();
    payload.extend_from_slice(&4242u32.to_le_bytes());
    payload.extend_from_slice(&0x01D9_0000_0000_0000u64.to_le_bytes());
    payload.extend_from_slice(&4u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&wide("\\Device\\HarddiskVolume3\\Windows\\notepad.exe"));
    payload.extend_from_slice(&0xABCDu32.to_le_bytes());
    payload.extend_from_slice(&0x5F5E_0F00u32.to_le_bytes());
    payload.extend_from_slice(&wide("Package"));
    payload.extend_from_slice(&wide("App"));

    let mut raw = EVENT_RECORD {
        UserData: payload.as_ptr() as *mut _,
        UserDataLength: payload.len() as u16,
        ..Default::default()
    };
    raw.EventHeader = EVENT_HEADER {
        ProviderId: GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716),
        EventDescriptor: EVENT_DESCRIPTOR {
            Id: 1,
            Version: 2,
            Opcode: 1,
            Level: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    let record = EventRecord(raw);
    let locator = crate::schema_locator::SchemaLocator::default();

    for _ in 0..3 {
        let schema = locator.event_schema(&record).unwrap();
        assert_eq!(schema.layout().first_dynamic(8), 5);

        let reversed = Parser::create(&record, &schema);
        assert_eq!(
            reversed
                .try_parse::<String>("PackageRelativeAppId")
                .unwrap(),
            "App"
        );
        assert_eq!(
            reversed.try_parse::<u32>("TimeDateStamp").unwrap(),
            0x5F5E_0F00
        );
        assert_eq!(
            reversed.try_parse::<String>("ImageName").unwrap(),
            "\\Device\\HarddiskVolume3\\Windows\\notepad.exe"
        );
        assert_eq!(reversed.try_parse::<u32>("SessionID").unwrap(), 1);
        assert_eq!(reversed.try_parse::<u32>("ProcessID").unwrap(), 4242);

        let in_order = Parser::create(&record, &schema);
        for property in schema.properties() {
            assert_eq!(
                read(&in_order, &property.name),
                sequential_walk(&record, schema.properties(), &property.name)
            );
        }
        assert_eq!(in_order.try_parse::<u32>("ImageChecksum").unwrap(), 0xABCD);
        assert_eq!(
            in_order.try_parse::<String>("PackageFullName").unwrap(),
            "Package"
        );
    }
}
