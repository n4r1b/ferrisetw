use super::*;
use crate::parser::Parser;
use crate::schema_locator::SchemaLocator;
use crate::EventRecord;
use windows::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_HEADER, EVENT_RECORD};

fn key() -> CustomEventKey {
    CustomEventKey {
        provider: GUID::from_u128(0x12345678_1234_5678_90ab_1234567890ab),
        id: 7,
        version: 2,
        opcode: 3,
        level: 4,
    }
}

fn definition() -> CustomSchema {
    CustomSchema::new(
        key(),
        "Example",
        "Task",
        "Opcode",
        vec![
            CustomProperty::new("Number", CustomType::U32),
            CustomProperty::new("Text", CustomType::UnicodeString),
            CustomProperty::new("Tail", CustomType::U16),
        ],
    )
    .unwrap()
}

fn record(payload: &mut [u8]) -> EventRecord {
    let k = key();
    EventRecord(EVENT_RECORD {
        EventHeader: EVENT_HEADER {
            ProviderId: k.provider,
            EventDescriptor: EVENT_DESCRIPTOR {
                Id: k.id,
                Version: k.version,
                Opcode: k.opcode,
                Level: k.level,
                ..Default::default()
            },
            ..Default::default()
        },
        UserData: payload.as_mut_ptr().cast(),
        UserDataLength: payload.len() as u16,
        ..Default::default()
    })
}

#[test]
fn registered_schema_decodes_without_a_tdh_manifest() {
    let locator = SchemaLocator::default();
    locator.register_custom_schema(definition()).unwrap();
    let mut payload = 42u32.to_le_bytes().to_vec();
    for unit in "hello".encode_utf16().chain(Some(0)) {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
    payload.extend_from_slice(&17u16.to_le_bytes());
    let event = record(&mut payload);
    let schema = locator.event_schema(&event).unwrap();
    assert!(schema.is_custom());
    assert!(matches!(
        schema.decoding_source(),
        crate::native::DecodingSource::Custom
    ));
    assert_eq!(schema.provider_name(), "Example");
    assert_eq!(schema.task_name(), "Task");
    assert_eq!(schema.opcode_name(), "Opcode");
    assert_eq!(schema.property_metadata().unwrap().len(), 3);
    assert!(schema.property_map(&event, "Number").unwrap().is_none());
    let parser = Parser::create(&event, &schema);
    assert_eq!(parser.try_parse::<u16>("Tail").unwrap(), 17);
    assert_eq!(parser.try_parse::<String>("Text").unwrap(), "hello");
    assert_eq!(parser.try_parse::<u32>("Number").unwrap(), 42);
    #[cfg(feature = "serde")]
    {
        let serializer = crate::EventSerializer::new(&event, &schema, Default::default());
        let value = serde_json::to_value(serializer).unwrap();
        assert_eq!(value["Event"]["Number"], 42);
        assert_eq!(value["Event"]["Text"], "hello");
        assert_eq!(value["Event"]["Tail"], 17);
    }
    let cached = locator.event_schema(&event).unwrap();
    assert!(std::sync::Arc::ptr_eq(&schema, &cached));
}

#[test]
fn rejects_duplicate_definitions_and_invalid_property_names() {
    let locator = SchemaLocator::default();
    locator.register_custom_schema(definition()).unwrap();
    assert_eq!(
        locator.register_custom_schema(definition()),
        Err(CustomSchemaError::AlreadyRegistered)
    );
    let duplicate = CustomSchema::new(
        key(),
        "P",
        "T",
        "O",
        vec![
            CustomProperty::new("x", CustomType::U8),
            CustomProperty::new("x", CustomType::U8),
        ],
    );
    assert!(matches!(
        duplicate,
        Err(CustomSchemaError::DuplicateProperty)
    ));
    let invalid = CustomSchema::new(
        key(),
        "P",
        "T",
        "O",
        vec![CustomProperty::new("", CustomType::U8)],
    );
    assert!(matches!(invalid, Err(CustomSchemaError::InvalidName)));
}

#[test]
fn permits_missing_task_and_opcode_names() {
    let schema = CustomSchema::new(key(), "Provider", "", "", vec![]).unwrap();
    let locator = SchemaLocator::default();
    locator.register_custom_schema(schema).unwrap();
    let mut payload = [0u8];
    let event = record(&mut payload);
    let schema = locator.event_schema(&event).unwrap();
    assert_eq!(schema.task_name(), "");
    assert_eq!(schema.opcode_name(), "");
    assert_eq!(schema.property_metadata().unwrap().len(), 0);
}
