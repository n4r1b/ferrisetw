use ferrisetw::{
    parser::Parser,
    provider::Provider,
    trace::{CallbackSource, UserTrace},
    GUID,
};
use std::{
    convert::TryInto,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;

tlg::define_provider!(PROVIDER, "FerrisETW.CallbackIsolation.Test");

#[test]
#[ignore = "requires permission to start a real-time ETW session"]
fn callback_panics_leave_other_callbacks_and_etw_session_running() {
    struct Registration;
    impl Drop for Registration {
        fn drop(&mut self) {
            PROVIDER.unregister();
        }
    }

    unsafe { PROVIDER.register() };
    let _registration = Registration;
    let bytes = tlg::Guid::from_name("FerrisETW.CallbackIsolation.Test").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let (tx, rx) = mpsc::channel();
    let panics = Arc::new(AtomicUsize::new(0));
    let provider_panics = Arc::clone(&panics);
    let common_panics = Arc::clone(&panics);
    let provider_tx = tx.clone();
    let provider = Provider::by_guid(guid)
        .add_callback(move |_, _| {
            provider_panics.fetch_add(1, Ordering::Relaxed);
            panic!("test provider callback");
        })
        .add_callback(move |record, locator| {
            let schema = locator.event_schema(record).unwrap();
            let marker = Parser::create(record, &schema)
                .try_parse::<u32>("Marker")
                .unwrap();
            let _ = provider_tx.send(("provider", marker, record.event_id()));
        })
        .build();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let trace = UserTrace::new()
        .named(format!(
            "ferrisetw-callback-isolation-{}-{unique}",
            std::process::id()
        ))
        .stop_if_exist(false)
        .isolate_callback_panics()
        .add_callback(move |record, _| {
            if record.provider_id() == guid {
                common_panics.fetch_add(1, Ordering::Relaxed);
                panic!("test general callback");
            }
        })
        .add_callback(move |record, locator| {
            if record.provider_id() == guid {
                let schema = locator.event_schema(record).unwrap();
                let marker = Parser::create(record, &schema)
                    .try_parse::<u32>("Marker")
                    .unwrap();
                let _ = tx.send(("trace", marker, record.event_id()));
            }
        })
        .enable(provider)
        .start_and_process()
        .expect("start test ETW session");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !PROVIDER.enabled(tlg::Level::Informational, 0) {
        assert!(Instant::now() < deadline, "test provider was not enabled");
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut event_id = None;
    for marker in [11, 22] {
        tlg::write_event!(
            PROVIDER,
            "CallbackIsolation",
            level(Informational),
            u32("Marker", &marker)
        );
        for expected in ["trace", "provider"] {
            let (source, value, id) = rx
                .recv_timeout(Duration::from_secs(6))
                .expect("surviving callback did not receive the event");
            assert_eq!((source, value), (expected, marker));
            assert_eq!(id, *event_id.get_or_insert(id));
        }
    }

    let failures = trace.take_callback_failures();
    assert_eq!(panics.load(Ordering::Relaxed), 2);
    assert_eq!(failures.len(), 2);
    assert_eq!(
        failures[0].source,
        CallbackSource::Trace { callback_index: 0 }
    );
    assert_eq!(
        failures[1].source,
        CallbackSource::Provider {
            provider_index: 0,
            provider_guid: guid,
            callback_index: 0,
        }
    );
    assert!(failures
        .iter()
        .all(|failure| failure.event_provider_guid == guid && Some(failure.event_id) == event_id));
    assert!(trace.take_callback_failures().is_empty());
    trace.stop().expect("stop isolated ETW session");
}
