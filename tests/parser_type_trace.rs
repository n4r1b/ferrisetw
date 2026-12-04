use ferrisetw::{
    parser::{Parser, ParserError, Pointer},
    provider::Provider,
    trace::UserTrace,
    GUID,
};
use std::{
    convert::TryInto,
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;

tlg::define_provider!(TYPE_PROVIDER, "ferrisETW.ParserTypes.Regression");

#[test]
#[ignore = "requires permission to create a real-time ETW session"]
fn tracelogging_types_are_checked_without_breaking_pointers() {
    unsafe {
        TYPE_PROVIDER.register();
    }
    let bytes = tlg::Guid::from_name("ferrisETW.ParserTypes.Regression").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-parser-types-{}-{suffix}", std::process::id());
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, locator| {
            if record.event_name() != "Types" {
                return;
            }
            let result = (|| -> Result<_, String> {
                let schema = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
                let fields: Vec<_> = schema
                    .property_metadata()
                    .map_err(|e| e.to_string())?
                    .map(|p| (p.name().to_owned(), p.input_type()))
                    .collect();
                let parser = Parser::create(record, &schema);
                let integer = parser
                    .try_parse::<u32>("Integer")
                    .map_err(|e| e.to_string())?;
                let rejects_float = matches!(
                    parser.try_parse::<f32>("Integer"),
                    Err(ParserError::InvalidType)
                );
                let pointer = parser
                    .try_parse::<Pointer>("Ptr")
                    .map_err(|e| e.to_string())?;
                let hex = parser.try_parse::<i64>("Hex").map_err(|e| e.to_string())?;
                #[cfg(feature = "serde")]
                {
                    let json = serde_json::to_value(ferrisetw::EventSerializer::new(
                        record,
                        &schema,
                        ferrisetw::EventSerializerOptions::default(),
                    ))
                    .map_err(|e| e.to_string())?;
                    if json["Event"]["Ptr"] != 4660
                        || json["Event"]["Hex"] != 4660
                        || json["Event"]["Integer"] != 1065353216u32
                    {
                        return Err(format!("bad serialized data: {json}"));
                    }
                }
                Ok((fields, integer, rejects_float, *pointer, hex))
            })();
            let _ = tx.send(result);
        })
        .build();
    let trace = UserTrace::new()
        .named(name)
        .stop_if_exist(false)
        .enable(provider)
        .start_and_process()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let result = loop {
        tlg::write_event!(
            TYPE_PROVIDER,
            "Types",
            level(Informational),
            u32("Integer", &0x3f800000u32),
            pointer("Ptr", &0x1234usize),
            i64_hex("Hex", &0x1234i64)
        );
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(value) => break Some(value),
            Err(_) if Instant::now() >= deadline => break None,
            Err(_) => (),
        }
    };
    trace.stop().unwrap();
    TYPE_PROVIDER.unregister();
    let (fields, integer, rejects_float, pointer, hex) = result
        .expect("event not observed")
        .expect("could not read event");
    println!("metadata={fields:?}; pointer_width={}; integer={integer}; rejects_float={rejects_float}; pointer={pointer}; hex={hex}", std::mem::size_of::<usize>());
    assert_eq!(integer, 0x3f800000);
    assert!(rejects_float, "UInt32 was incorrectly accepted as f32");
    assert_eq!(pointer, 0x1234);
    assert_eq!(hex, 0x1234);
}
