use super::{PropSer, PropSerable};
use crate::native::tdh_types::{
    Property, PropertyCount, PropertyInfo, PropertyLength, TdhInType, TdhOutType,
};
use crate::parser::layout::EventLayout;
use crate::parser::Parser;
use crate::EventRecord;
use serde::ser::{SerializeMap, Serializer};
use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

#[repr(align(8))]
struct Aligned([u8; 32]);

fn serialize_unaligned(
    data: &[u8],
    in_type: TdhInType,
    element_size: u16,
    count: u16,
    flags: u16,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut storage = Aligned([0; 32]);
    storage.0[1..1 + data.len()].copy_from_slice(data);
    let bytes = &storage.0[1..1 + data.len()];
    assert_ne!((bytes.as_ptr() as usize) % 8, 0);
    let property = Property {
        name: "Values".into(),
        flags: Default::default(),
        raw_types: None,
        info: PropertyInfo::Array {
            in_type,
            out_type: TdhOutType::default(),
            length: PropertyLength::Length(element_size),
            count: PropertyCount::Count(count),
        },
    };
    let mut raw = EVENT_RECORD {
        UserData: bytes.as_ptr().cast_mut().cast(),
        UserDataLength: bytes.len() as u16,
        ..Default::default()
    };
    raw.EventHeader.Flags = flags;
    let record = EventRecord(raw);
    let properties = std::slice::from_ref(&property);
    let layout = EventLayout::new(properties);
    let parser = Parser::with_layout(&record, properties, &layout);
    let PropSer(handler) = property.get_parser().expect("array serializer");
    let mut map = serde_json::value::Serializer.serialize_map(Some(1))?;
    handler.ser::<serde_json::value::Serializer>(&mut map, &property, &parser, &record)?;
    map.end()
}

#[test]
fn json_serializes_unaligned_numeric_arrays_without_changing_values() {
    let cases = [
        (
            TdhInType::InTypeInt16,
            2,
            vec![0xff, 0xff, 0x02, 0x00],
            serde_json::json!([-1, 2]),
        ),
        (
            TdhInType::InTypeUInt16,
            2,
            vec![0xff, 0xff, 0x02, 0x00],
            serde_json::json!([65535, 2]),
        ),
        (
            TdhInType::InTypeInt32,
            4,
            vec![0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0],
            serde_json::json!([-1, 2]),
        ),
        (
            TdhInType::InTypeUInt32,
            4,
            vec![1, 0, 0, 0, 2, 0, 0, 0],
            serde_json::json!([1, 2]),
        ),
        (
            TdhInType::InTypeInt64,
            8,
            vec![0xff; 16],
            serde_json::json!([-1, -1]),
        ),
        (
            TdhInType::InTypeUInt64,
            8,
            vec![0xff; 16],
            serde_json::json!([u64::MAX, u64::MAX]),
        ),
    ];
    for (kind, size, data, expected) in cases {
        assert_eq!(
            serialize_unaligned(&data, kind, size, 2, 0).unwrap(),
            serde_json::json!({"Values": expected})
        );
    }
}

#[test]
fn json_serializes_unaligned_32_bit_pointer_array() {
    let data = [0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff];
    let flags = windows::Win32::System::Diagnostics::Etw::EVENT_HEADER_FLAG_32_BIT_HEADER as u16;
    assert_eq!(
        serialize_unaligned(&data, TdhInType::InTypePointer, 8, 2, flags).unwrap(),
        serde_json::json!({"Values": [0x12345678u32, u32::MAX]})
    );
}

#[test]
fn json_serializes_unaligned_64_bit_pointer_array() {
    let data = [
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff,
    ];
    let flags = windows::Win32::System::Diagnostics::Etw::EVENT_HEADER_FLAG_64_BIT_HEADER as u16;
    assert_eq!(
        serialize_unaligned(&data, TdhInType::InTypePointer, 4, 2, flags).unwrap(),
        serde_json::json!({"Values": [0x0102030405060708u64, u64::MAX]})
    );
}

#[test]
fn json_rejects_truncated_unaligned_array() {
    assert!(serialize_unaligned(&[1, 0, 0], TdhInType::InTypeUInt32, 4, 1, 0).is_err());
}
