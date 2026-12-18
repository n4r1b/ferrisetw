//! Runtime provider changes on a session owned by this test.

use std::convert::TryInto;
use std::sync::mpsc;
use std::time::Duration;

use ferrisetw::provider::Provider;
use ferrisetw::{UserTrace, GUID};
use tracelogging as tlg;

const NAME: &str = "ferrisETW.RuntimeProviderTest";
tlg::define_provider!(TEST_PROVIDER, "ferrisETW.RuntimeProviderTest");

struct Registration;

impl Drop for Registration {
    fn drop(&mut self) {
        TEST_PROVIDER.unregister();
    }
}

fn wait_for_provider_state(enabled: bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while TEST_PROVIDER.enabled(tlg::Level::Informational, 0) != enabled {
        assert!(
            std::time::Instant::now() < deadline,
            "provider state did not change"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_event(rx: &mpsc::Receiver<String>, expected: &str, mut emit: impl FnMut()) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        emit();
        if let Ok(name) = rx.recv_timeout(Duration::from_millis(250)) {
            if name == expected {
                return;
            }
        }
    }
    panic!("did not receive {}", expected);
}

#[test]
#[ignore = "requires permission to start an ETW session"]
fn owned_session_can_change_provider_registration() {
    // Safety: the guard unregisters this test's provider after the trace is stopped.
    unsafe {
        TEST_PROVIDER.register();
    }
    let _registration = Registration;
    let guid: GUID = std::str::from_utf8(&tlg::Guid::from_name(NAME).to_utf8_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let name = format!("ferrisetw-runtime-{}", std::process::id());
    let mut trace = UserTrace::new()
        .named(name.clone())
        .stop_if_exist(false)
        .start_and_process()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let make_provider = || {
        let tx = tx.clone();
        Provider::by_guid(guid)
            .add_callback(move |record, _| {
                let _ = tx.send(record.event_name());
            })
            .build()
    };
    let (mut observer, _) = UserTrace::new().named(name).open_existing().unwrap();
    assert!(observer.enable_provider(make_provider()).is_err());
    assert!(observer.disable_provider(guid).is_err());
    observer.stop().unwrap();
    trace.enable_provider(make_provider()).unwrap();
    assert!(trace.enable_provider(make_provider()).is_err());
    wait_for_event(&rx, "Enabled", || {
        tlg::write_event!(TEST_PROVIDER, "Enabled", level(Informational));
    });
    assert!(trace.disable_provider(guid).unwrap());
    wait_for_provider_state(false);
    assert!(!trace.disable_provider(guid).unwrap());
    while rx.try_recv().is_ok() {}
    tlg::write_event!(TEST_PROVIDER, "Disabled", level(Informational));
    assert!(rx.recv_timeout(Duration::from_millis(750)).is_err());
    trace.enable_provider(make_provider()).unwrap();
    wait_for_provider_state(true);
    wait_for_event(&rx, "Reenabled", || {
        tlg::write_event!(TEST_PROVIDER, "Reenabled", level(Informational));
    });
    trace.stop().unwrap();
}
