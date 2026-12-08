//! Tests for the per-schema parser layout.
//!
//! Most of these are differential: the parser must return exactly what [`sequential_walk`]
//! returns. That resolves a name by scanning from the first property and locates it by walking
//! the payload in order from the start, sizing each property with
//! [`Parser::find_property_size`]. It shares no code with the layout or the parser's per-event
//! walk, so a bug in either shows up as a difference. [`values_match_hand_decoded_payload`]
//! checks the values themselves.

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

fn with_layout<'s, 'r>(
    record: &'r EventRecord,
    properties: &'s [Property],
    layout: &'s EventLayout,
) -> Parser<'s, 'r> {
    Parser {
        properties,
        record,
        layout,
        cache: Mutex::new(ParseState::default()),
    }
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
    // Only used for `find_property_size`, which doesn't look at the layout.
    let no_layout = EventLayout::new(&[]);
    let sizer = with_layout(record, properties, &no_layout);

    let mut remaining = record.user_buffer();
    for property in &properties[..=index] {
        let size = sizer
            .find_property_size(property, remaining)
            .map_err(|e| format!("{e:?}"))?;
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
            let parser = with_layout(&record, &properties, &layout);
            for name in order.iter().chain(order.iter()) {
                check(&parser, name, pointer_size);
            }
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
            let parser = with_layout(&record, &properties, &layout);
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
                let parser = with_layout(&record, &properties, &layout);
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
        let parser = with_layout(&record, &properties, &layout);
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
        let parser = with_layout(&record, &properties, &layout);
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

    let parser = with_layout(&record, &properties, &layout);
    assert_eq!(
        parser.try_parse::<u32>(&format!("P{last}")).unwrap(),
        100 + last as u32
    );
    assert_eq!(parser.try_parse::<String>("Name").unwrap(), "name");
    assert_eq!(parser.try_parse::<u32>("P0").unwrap(), 100);
    assert_eq!(parser.try_parse::<u32>("P20").unwrap(), 120);
    assert_eq!(parser.try_parse::<u32>("Id").unwrap(), 9);

    for order in access_orders(properties.len()).iter().take(24) {
        let parser = with_layout(&record, &properties, &layout);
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
    let parser = with_layout(&record, &[], &layout);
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
                    let parser = with_layout(&record, properties, layout);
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
