use super::{Schema, SchemaCache, SchemaLocator};
use crate::{parser::Parser, provider::Provider, trace::UserTrace};
use std::{
    convert::TryInto,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;
use windows::core::GUID;

tlg::define_provider!(PROVIDER, "FerrisETW.SchemaCache.Eviction.Test");

struct ProviderRegistration;

impl Drop for ProviderRegistration {
    fn drop(&mut self) {
        PROVIDER.unregister();
    }
}

#[test]
#[ignore = "requires permission to start a real-time ETW session"]
fn evicted_tracelogging_schema_is_resolved_again_for_the_right_event() {
    unsafe { PROVIDER.register() };
    let _registration = ProviderRegistration;
    let bytes = tlg::Guid::from_name("FerrisETW.SchemaCache.Eviction.Test").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let locator = Arc::new(SchemaLocator {
        schemas: Mutex::new(SchemaCache {
            tracelogging_capacity: 2,
            ..SchemaCache::default()
        }),
    });
    let callback_locator = Arc::clone(&locator);
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, _| {
            if record.event_name() != "SameName" {
                return;
            }
            let sample = (|| -> Result<_, String> {
                let schema = callback_locator
                    .event_schema(record)
                    .map_err(|error| format!("{error:?}"))?;
                let parser = Parser::create(record, &schema);
                let error_text = |error: crate::parser::ParserError| error.to_string();
                let sequence = parser.try_parse::<u32>("Sequence").map_err(error_text)?;
                let (field, value) = match sequence {
                    1 | 4 => (
                        "First",
                        u64::from(parser.try_parse::<u32>("First").map_err(error_text)?),
                    ),
                    2 => (
                        "Second",
                        parser.try_parse::<u64>("Second").map_err(error_text)?,
                    ),
                    3 => (
                        "Third",
                        u64::from(parser.try_parse::<u32>("Third").map_err(error_text)?),
                    ),
                    _ => return Err(format!("unexpected sequence {sequence}")),
                };
                let fields: Vec<_> = schema
                    .property_metadata()
                    .map_err(|error| error.to_string())?
                    .map(|property| property.name().to_owned())
                    .collect();
                if fields != ["Sequence", field] {
                    return Err(format!("event {sequence} got fields {fields:?}"));
                }
                Ok((sequence, value, schema))
            })();
            let _ = tx.send(sample);
        })
        .build();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let trace = UserTrace::new()
        .named(format!("ferrisetw-cache-{}-{suffix}", std::process::id()))
        .stop_if_exist(false)
        .enable(provider)
        .start_and_process()
        .expect("start test ETW session");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !PROVIDER.enabled(tlg::Level::Informational, 0) {
        assert!(Instant::now() < deadline, "provider was not enabled");
        std::thread::sleep(Duration::from_millis(10));
    }

    let read = |sequence, expected| {
        let (actual_sequence, value, schema) = rx
            .recv_timeout(Duration::from_secs(6))
            .unwrap_or_else(|error| panic!("event {} was not received: {}", sequence, error))
            .unwrap_or_else(|error| panic!("event {} could not be decoded: {}", sequence, error));
        assert_eq!((actual_sequence, value), (sequence, expected));
        schema
    };
    let is_cached = |schema: &Arc<Schema>| {
        let cache = locator.schemas.lock().unwrap();
        assert!(cache.len() <= 2);
        cache
            .entries
            .values()
            .any(|entry| Arc::ptr_eq(entry, schema))
    };

    let write_a = |sequence, value| {
        tlg::write_event!(
            PROVIDER,
            "SameName",
            level(Informational),
            u32("Sequence", &sequence),
            u32("First", &value)
        );
    };
    write_a(1, 11);
    let first_a = read(1, 11);
    assert!(is_cached(&first_a));

    tlg::write_event!(
        PROVIDER,
        "SameName",
        level(Informational),
        u32("Sequence", &2),
        u64("Second", &0x1_0000_0022)
    );
    let b = read(2, 0x1_0000_0022);
    assert!(is_cached(&first_a) && is_cached(&b));

    tlg::write_event!(
        PROVIDER,
        "SameName",
        level(Informational),
        u32("Sequence", &3),
        u32("Third", &33)
    );
    let c = read(3, 33);
    assert!(!is_cached(&first_a) && is_cached(&b) && is_cached(&c));

    write_a(4, 44);
    let next_a = read(4, 44);
    assert!(!Arc::ptr_eq(&first_a, &next_a));
    assert!(!is_cached(&b) && is_cached(&c) && is_cached(&next_a));
    trace.stop().expect("stop test ETW session");
}
