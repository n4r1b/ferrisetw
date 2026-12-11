use ferrisetw::{parser::Parser, provider::Provider, trace::TraceTrait, UserTrace, GUID};
use std::{
    convert::TryInto,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;

tlg::define_provider!(PROVIDER, "FerrisETW.Issue62.ShutdownProbe");

#[test]
#[ignore = "requires permission to start a real-time ETW session"]
fn shutdown_drains_callbacks_after_close_pending() {
    struct Registration;
    impl Drop for Registration {
        fn drop(&mut self) {
            PROVIDER.unregister();
        }
    }
    unsafe { PROVIDER.register() };
    let _registration = Registration;
    let bytes = tlg::Guid::from_name("FerrisETW.Issue62.ShutdownProbe").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    for (shutdown_early, explicit_close) in [(false, false), (true, false), (true, true)] {
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let mut first = true;
        let provider = Provider::by_guid(guid)
            .add_callback(move |record, locator| {
                let marker = locator.event_schema(record).ok().and_then(|schema| {
                    Parser::create(record, &schema)
                        .try_parse::<u32>("Value")
                        .ok()
                });
                let _ = seen_tx.send(marker);
                if first {
                    first = false;
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(10));
                }
            })
            .build();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let (trace, handle) = UserTrace::new()
            .named(format!("ferrisetw-issue62-{}-{unique}", std::process::id()))
            .stop_if_exist(false)
            .enable(provider)
            .start()
            .expect("start owned test session");
        let (finished_tx, finished_rx) = mpsc::channel();
        let consumer = std::thread::spawn(move || {
            let _ = finished_tx.send(UserTrace::process_from_handle(handle));
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !PROVIDER.enabled(tlg::Level::Informational, 0) {
            assert!(Instant::now() < deadline, "provider not enabled");
            std::thread::sleep(Duration::from_millis(10));
        }
        tlg::write_event!(
            PROVIDER,
            "Marker",
            level(Informational),
            u32("Value", &0u32)
        );
        let first = seen_rx
            .recv_timeout(Duration::from_secs(8))
            .expect("first event missing");
        for marker in 1u32..=64 {
            tlg::write_event!(
                PROVIDER,
                "Marker",
                level(Informational),
                u32("Value", &marker)
            );
        }
        // Give ETW's real-time buffers a flush interval while the first callback is held.
        std::thread::sleep(Duration::from_secs(2));
        let mut received = vec![first];
        if !shutdown_early {
            release_tx.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(8);
            while received.len() < 65 {
                received.push(
                    seen_rx
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .expect("control did not drain emitted events"),
                );
            }
            trace.stop().expect("stop control session");
        } else {
            let stopped = if explicit_close {
                trace.close()
            } else {
                trace.stop().map(|()| false)
            };
            release_tx.send(()).expect("release first callback");
            let pending = stopped.expect("shut down test session");
            if explicit_close {
                assert!(pending, "close should report the running callback");
            }
        }
        finished_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("ProcessTrace did not finish")
            .expect("ProcessTrace failed");
        consumer.join().unwrap();
        received.extend(seen_rx.try_iter());
        assert_eq!(
            received,
            (0..=64).map(Some).collect::<Vec<_>>(),
            "unexpected markers (early shutdown: {shutdown_early}, close: {explicit_close})"
        );
    }
}
