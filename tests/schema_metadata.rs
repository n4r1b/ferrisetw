use ferrisetw::schema::Schema;

#[test]
fn metadata_is_public_and_independent_of_serde() {
    let _inspect = |schema: &Schema| {
        let properties = schema.property_metadata().expect("supported metadata");
        let _: Vec<_> = properties
            .map(|p| (p.name(), p.input_type(), p.output_type(), p.is_array()))
            .collect();
    };
}

#[test]
#[ignore = "requires permission to create a real-time ETW session"]
fn tracelogging_schema_exposes_field_names_and_types() {
    use ferrisetw::provider::Provider;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::GUID;
    use std::convert::TryInto;
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tracelogging as tlg;
    tlg::define_provider!(SCHEMA_PROVIDER, "ferrisETW.SchemaMetadata.Test");
    unsafe {
        SCHEMA_PROVIDER.register();
    }
    let bytes = tlg::Guid::from_name("ferrisETW.SchemaMetadata.Test").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-schema-{}-{suffix}", std::process::id());
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, locator| {
            if record.event_name() != "SchemaFields" {
                return;
            }
            let result = locator
                .event_schema(record)
                .map_err(|e| format!("{e:?}"))
                .and_then(|schema| {
                    schema
                        .property_metadata()
                        .map_err(|e| e.to_string())
                        .map(|props| {
                            props
                                .map(|p| (p.name().to_string(), p.input_type(), p.is_array()))
                                .collect::<Vec<_>>()
                        })
                });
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
            SCHEMA_PROVIDER,
            "SchemaFields",
            level(Informational),
            u32("Count", &42),
            str8("Label", "hello")
        );
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(value) => break Some(value),
            Err(_) if Instant::now() >= deadline => break None,
            Err(_) => (),
        }
    };
    trace.stop().unwrap();
    SCHEMA_PROVIDER.unregister();
    let fields = result
        .expect("event not observed")
        .expect("schema metadata");
    println!("metadata={fields:?}");
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0], ("Count".into(), 8, false));
    assert_eq!(fields[1].0, "Label");
    assert!(!fields[1].2);
}
