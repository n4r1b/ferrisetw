use ferrisetw::{
    parser::Parser, provider::Provider, schema_locator::SchemaLocator, trace::UserTrace, GUID,
};
use std::{
    convert::TryInto,
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;
tlg::define_provider!(PROVIDER, "ferrisETW.SchemaCollision.Research");
#[test]
#[ignore = "requires permission to start an ETW session"]
fn same_name_different_fields_must_use_different_schemas() {
    unsafe {
        PROVIDER.register();
    }
    let bytes = tlg::Guid::from_name("ferrisETW.SchemaCollision.Research").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-schema-collision-{}-{suffix}", std::process::id());
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, locator| {
            if record.event_name() != "SameName" {
                return;
            }
            let result = (|| -> Result<_, String> {
                let schema = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
                let cached_again = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
                if !std::sync::Arc::ptr_eq(&schema, &cached_again) {
                    return Err("repeated lookup did not reuse the cached schema".into());
                }
                let fresh_locator = SchemaLocator::default();
                let fresh = fresh_locator
                    .event_schema(record)
                    .map_err(|e| format!("{e:?}"))?;
                let cached_fields: Vec<_> = schema
                    .property_metadata()
                    .map_err(|e| e.to_string())?
                    .map(|p| p.name().to_owned())
                    .collect();
                let actual_fields: Vec<_> = fresh
                    .property_metadata()
                    .map_err(|e| e.to_string())?
                    .map(|p| p.name().to_owned())
                    .collect();
                let parser = Parser::create(record, &schema);
                let marker = parser
                    .try_parse::<u32>("Marker")
                    .map_err(|e| e.to_string())?;
                let first = parser.try_parse::<u32>("First").map_err(|e| e.to_string());
                let second = parser.try_parse::<u32>("Second").map_err(|e| e.to_string());
                Ok((marker, cached_fields, actual_fields, first, second))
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
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut first = None;
    while Instant::now() < deadline && first.is_none() {
        tlg::write_event!(
            PROVIDER,
            "SameName",
            level(Informational),
            u32("Marker", &1),
            u32("First", &11)
        );
        if let Ok(v) = rx.recv_timeout(Duration::from_millis(200)) {
            first = Some(v);
        }
    }
    let mut second = None;
    while Instant::now() < deadline && second.is_none() {
        tlg::write_event!(
            PROVIDER,
            "SameName",
            level(Informational),
            u32("Marker", &2),
            u32("Second", &22)
        );
        if let Ok(Ok(v)) = rx.recv_timeout(Duration::from_millis(200)) {
            if v.0 == 2 {
                second = Some(v);
            }
        }
    }
    trace.stop().unwrap();
    PROVIDER.unregister();
    let first = first
        .expect("first event missing")
        .expect("first event failed");
    let second = second.expect("second event missing or unreadable");
    println!("first={first:?}\nsecond={second:?}");
    assert_eq!(first.2, ["Marker", "First"]);
    assert_eq!(second.2, ["Marker", "Second"]);
    assert_eq!(
        second.1, second.2,
        "cached schema must describe the second event"
    );
    assert_eq!(second.4.unwrap(), 22);
}
