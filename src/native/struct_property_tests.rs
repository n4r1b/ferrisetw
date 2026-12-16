use super::*;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_1, EVENT_PROPERTY_INFO_2,
    PROPERTY_FLAGS,
};

#[test]
fn structure_metadata_keeps_member_range_and_array_count() {
    let raw = EVENT_PROPERTY_INFO {
        Flags: PROPERTY_FLAGS(0x1 | 0x4),
        Anonymous1: EVENT_PROPERTY_INFO_0 {
            structType: EVENT_PROPERTY_INFO_0_1 {
                StructStartIndex: 3,
                NumOfStructMembers: 2,
                ..Default::default()
            },
        },
        Anonymous2: Etw::EVENT_PROPERTY_INFO_1 {
            countPropertyIndex: 0,
        },
        ..Default::default()
    };
    let property = Property::new("Items".into(), &raw).unwrap();
    assert!(matches!(
        property.info,
        PropertyInfo::Struct {
            start: 3,
            members: 2,
            count: Some(PropertyCount::Index(0))
        }
    ));
}

#[test]
fn parameter_length_keeps_the_referenced_property_index() {
    let raw = EVENT_PROPERTY_INFO {
        Flags: PROPERTY_FLAGS(0x2),
        Anonymous3: EVENT_PROPERTY_INFO_2 {
            lengthPropertyIndex: 1,
        },
        ..Default::default()
    };
    let property = Property::new("Payload".into(), &raw).unwrap();
    assert!(matches!(
        property.info,
        PropertyInfo::Value {
            length: PropertyLength::Index(1),
            ..
        }
    ));
}

#[test]
fn empty_structure_array_remains_an_array() {
    let raw = EVENT_PROPERTY_INFO {
        Flags: PROPERTY_FLAGS(0x1),
        Anonymous1: EVENT_PROPERTY_INFO_0 {
            structType: EVENT_PROPERTY_INFO_0_1 {
                StructStartIndex: 2,
                NumOfStructMembers: 1,
                ..Default::default()
            },
        },
        Anonymous2: Etw::EVENT_PROPERTY_INFO_1 { count: 0 },
        ..Default::default()
    };
    let property = Property::new("Items".into(), &raw).unwrap();
    assert!(matches!(
        property.info,
        PropertyInfo::Struct {
            count: Some(PropertyCount::Count(0)),
            ..
        }
    ));
}
