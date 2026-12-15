//! Regression test for TraceLogging structure members and following fields.

use ferrisetw::{parser::Parser, provider::Provider, trace::UserTrace, GUID};
use std::convert::TryInto;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracelogging as tlg;

tlg::define_provider!(STRUCT_PROVIDER, "ferrisETW.StructProperties.Regression");

#[test]
#[ignore = "requires permission to create a real-time ETW session"]
fn structure_members_and_following_field_are_readable() {
    unsafe {
        STRUCT_PROVIDER.register();
    }
    let bytes = tlg::Guid::from_name("ferrisETW.StructProperties.Regression").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, locator| {
            if record.event_name() != "StructFields" {
                return;
            }
            let result = (|| -> Result<_, String> {
                let schema = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
                let fields: Vec<_> = schema
                    .struct_member_metadata(&["Details", "Nested"])
                    .map_err(|e| e.to_string())?
                    .map(|field| field.name().to_owned())
                    .collect();
                if fields != ["Code"] {
                    return Err(format!("unexpected nested fields: {fields:?}"));
                }
                let parser = Parser::create(record, &schema);
                if parser
                    .try_parse_struct_member::<u32>("Details", 1, "Id")
                    .is_ok()
                {
                    return Err("accepted an out-of-range structure index".into());
                }
                let id = parser
                    .try_parse_struct_member::<u32>("Details", 0, "Id")
                    .map_err(|e| e.to_string())?;
                let label = parser
                    .try_parse_struct_member::<String>("Details", 0, "Label")
                    .map_err(|e| e.to_string())?;
                let code = parser
                    .try_parse_struct_path::<u32>(&[("Details", 0), ("Nested", 0)], "Code")
                    .map_err(|e| e.to_string())?;
                let numbers = parser
                    .try_parse_struct_member::<Vec<u32>>("Details", 0, "Numbers")
                    .map_err(|e| e.to_string())?;
                if numbers != [3, 5] {
                    return Err(format!("incorrect numeric array: {numbers:?}"));
                }
                let item = parser
                    .try_parse_struct_member::<u32>("Items", 1, "Value")
                    .map_err(|e| e.to_string())?;
                if item != 22
                    || parser
                        .try_parse_struct_member::<u32>("Empty", 0, "Value")
                        .is_ok()
                {
                    return Err("incorrect structure array indexing".into());
                }
                let tail = parser.try_parse::<u32>("Tail").map_err(|e| e.to_string())?;
                #[cfg(feature = "serde")]
                {
                    let serialized = serde_json::to_value(ferrisetw::EventSerializer::new(
                        record,
                        &schema,
                        Default::default(),
                    ))
                    .map_err(|e| e.to_string())?;
                    if serialized["Event"]["Details"]["Id"] != 42
                        || serialized["Event"]["Details"]["Label"] != "hello"
                        || serialized["Event"]["Details"]["Nested"]["Code"] != 123
                        || serialized["Event"]["Details"]["Numbers"] != serde_json::json!([3, 5])
                        || serialized["Event"]["Items"][1]["Value"] != 22
                        || serialized["Event"]["Empty"] != serde_json::json!([])
                        || serialized["Event"]["Tail"] != 77
                    {
                        return Err(format!("unexpected serialization: {serialized}"));
                    }
                }
                Ok((id, label, code, tail))
            })();
            let _ = tx.send(result);
        })
        .build();
    let trace = UserTrace::new()
        .named(format!("ferrisetw-struct-{}-{suffix}", std::process::id()))
        .stop_if_exist(false)
        .enable(provider)
        .start_and_process()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        tlg::write_event!(STRUCT_PROVIDER, "StructFields", level(Informational),
            struct("Details", { u32("Id", &42), str8("Label", "hello"), struct("Nested", { u32("Code", &123) }), raw_field_slice("Numbers", U32, &[2, 0, 3, 0, 0, 0, 5, 0, 0, 0]) }),
            raw_struct_slice("Items", 1),
            raw_meta("Value", U32),
            raw_data(&[2, 0, 11, 0, 0, 0, 22, 0, 0, 0]),
            raw_struct_slice("Empty", 1),
            raw_meta("Value", U32),
            raw_data(&[0, 0]),
            u32("Tail", &77)
        );
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(result) => break Some(result),
            Err(_) if Instant::now() >= deadline => break None,
            Err(_) => (),
        }
    };
    trace.stop().unwrap();
    STRUCT_PROVIDER.unregister();
    assert_eq!(
        result
            .expect("event not observed")
            .expect("parse structure"),
        (42, "hello".to_owned(), 123, 77)
    );
}
