use super::*;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0, EVENT_PROPERTY_INFO_1,
    EVENT_PROPERTY_INFO_2, PROPERTY_FLAGS,
};

fn make(flags: i32, count_or_index: u16) -> Property {
    let raw = EVENT_PROPERTY_INFO {
        Flags: PROPERTY_FLAGS(flags),
        Anonymous1: EVENT_PROPERTY_INFO_0 {
            nonStructType: EVENT_PROPERTY_INFO_0_0 {
                InType: 8,
                OutType: 8,
                MapNameOffset: 0,
            },
        },
        Anonymous2: EVENT_PROPERTY_INFO_1 {
            count: count_or_index,
        },
        Anonymous3: EVENT_PROPERTY_INFO_2 { length: 4 },
        ..Default::default()
    };
    Property::new("Values".into(), &raw).unwrap()
}

#[test]
fn variable_array_count_index_zero_is_an_array() {
    assert!(matches!(
        make(0x4, 0).info,
        PropertyInfo::Array {
            count: PropertyCount::Index(0),
            ..
        }
    ));
}

#[test]
fn variable_array_count_index_one_is_an_array() {
    assert!(matches!(
        make(0x4, 1).info,
        PropertyInfo::Array {
            count: PropertyCount::Index(1),
            ..
        }
    ));
}

#[test]
fn fixed_single_element_array_is_not_a_scalar() {
    assert!(matches!(
        make(0x20, 1).info,
        PropertyInfo::Array {
            count: PropertyCount::Count(1),
            ..
        }
    ));
}

#[test]
fn ordinary_scalar_and_legacy_multiple_count_keep_their_shape() {
    assert!(matches!(make(0, 1).info, PropertyInfo::Value { .. }));
    assert!(matches!(
        make(0, 2).info,
        PropertyInfo::Array {
            count: PropertyCount::Count(2),
            ..
        }
    ));
}
