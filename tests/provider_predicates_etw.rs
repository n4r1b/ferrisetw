//! Verify consumer-side predicates against events emitted by this test.

use ferrisetw::provider::Provider;
use ferrisetw::trace::UserTrace;
use ferrisetw::GUID;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Etw::{
    EventRegister, EventUnregister, EventWrite, EVENT_DESCRIPTOR, REGHANDLE,
};

struct Registration(REGHANDLE);

impl Drop for Registration {
    fn drop(&mut self) {
        // Safety: the handle was returned by EventRegister and is unregistered once.
        unsafe { EventUnregister(self.0) };
    }
}

#[test]
#[ignore = "requires Windows ETW session permissions"]
fn predicates_filter_real_events_only_for_the_registered_provider() {
    let provider = GUID::from_u128(rand::random());
    let mut handle = REGHANDLE::default();
    // Safety: both pointers are valid for this call.
    let status = unsafe { EventRegister(&provider, None, None, &mut handle) };
    assert_eq!(status, 0);
    let registration = Registration(handle);

    let (tx, rx) = mpsc::channel();
    let trace_tx = tx.clone();
    let trace = UserTrace::new()
        .add_callback(move |event, _| {
            if event.provider_id() == provider {
                let _ = trace_tx.send((false, event.event_id()));
            }
        })
        .enable(
            Provider::by_guid(provider)
                .add_predicate(|event, _| event.event_id() >= 2)
                .add_predicate(|event, _| event.event_id() <= 2)
                .add_callback(move |event, _| {
                    let _ = tx.send((true, event.event_id()));
                })
                .build(),
        )
        .start_and_process()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut seen = [false; 3];
    let mut accepted = Vec::new();
    while Instant::now() < deadline {
        for id in 1..=3 {
            let descriptor = EVENT_DESCRIPTOR {
                Id: id,
                Level: 4,
                ..Default::default()
            };
            // Safety: the registered handle and descriptor remain valid during EventWrite.
            let status = unsafe { EventWrite(registration.0, &descriptor, None) };
            assert_eq!(status, 0);
        }
        let until = Instant::now() + Duration::from_millis(100);
        while let Ok((filtered, id)) =
            rx.recv_timeout(until.saturating_duration_since(Instant::now()))
        {
            if filtered {
                accepted.push(id);
            } else if (1..=3).contains(&id) {
                seen[usize::from(id - 1)] = true;
            }
            if Instant::now() >= until {
                break;
            }
        }
        if seen.iter().all(|value| *value) && !accepted.is_empty() {
            break;
        }
    }
    trace.stop().unwrap();
    for (filtered, id) in rx.try_iter() {
        if filtered {
            accepted.push(id);
        }
    }
    assert_eq!(seen, [true; 3], "trace must receive every emitted event");
    assert!(!accepted.is_empty(), "the matching event must be delivered");
    assert!(
        accepted.iter().all(|id| *id == 2),
        "unexpected events: {:?}",
        accepted
    );
}

#[test]
#[ignore = "requires Windows ETW session permissions"]
fn repeated_native_filters_enable_only_their_intersection() {
    use ferrisetw::provider::EventFilter;

    let provider = GUID::from_u128(rand::random());
    let mut handle = REGHANDLE::default();
    // Safety: both pointers are valid for this call.
    let status = unsafe { EventRegister(&provider, None, None, &mut handle) };
    assert_eq!(status, 0);
    let registration = Registration(handle);
    let pid = std::process::id();
    let (tx, rx) = mpsc::channel();
    let trace = UserTrace::new()
        .add_callback(move |event, _| {
            if event.provider_id() == provider {
                let _ = tx.send(event.event_id());
            }
        })
        .enable(
            Provider::by_guid(provider)
                .add_filter(EventFilter::ByProcessIds(vec![pid, 0]))
                .add_filter(EventFilter::ByProcessIds(vec![pid]))
                .add_filter(EventFilter::ByEventIds(vec![1, 2]))
                .add_filter(EventFilter::ByEventIds(vec![2, 3]))
                .build(),
        )
        .start_and_process()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut received = Vec::new();
    while Instant::now() < deadline && received.is_empty() {
        for id in 1..=3 {
            let descriptor = EVENT_DESCRIPTOR {
                Id: id,
                Level: 4,
                ..Default::default()
            };
            // Safety: the registered handle and descriptor remain valid during EventWrite.
            let status = unsafe { EventWrite(registration.0, &descriptor, None) };
            assert_eq!(status, 0);
        }
        if let Ok(id) = rx.recv_timeout(Duration::from_millis(100)) {
            received.push(id);
        }
    }
    let until = Instant::now() + Duration::from_secs(2);
    while let Ok(id) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        received.push(id);
        if Instant::now() >= until {
            break;
        }
    }
    trace.stop().unwrap();
    received.extend(rx.try_iter());
    assert!(!received.is_empty(), "the matching event must be delivered");
    assert!(
        received.iter().all(|id| *id == 2),
        "native filters must deliver only the intersection"
    );
}

#[test]
#[ignore = "requires Windows ETW session permissions on the old implementation"]
fn conflicting_user_provider_settings_are_rejected() {
    use ferrisetw::provider::EventFilter;

    let guid = GUID::from_u128(rand::random());
    let result = UserTrace::new()
        .enable(
            Provider::by_guid(guid)
                .add_filter(EventFilter::ByEventIds(vec![1]))
                .build(),
        )
        .enable(
            Provider::by_guid(guid)
                .add_filter(EventFilter::ByEventIds(vec![2]))
                .build(),
        )
        .start();
    match result {
        Err(error) => assert!(format!("{:?}", error).contains("conflicting user provider")),
        Ok((trace, _)) => {
            trace.stop().unwrap();
            panic!("conflicting provider settings were accepted");
        }
    }

    let (trace, _) = UserTrace::new()
        .enable(
            Provider::by_guid(guid)
                .add_filter(EventFilter::ByEventIds(vec![1, 2]))
                .build(),
        )
        .enable(
            Provider::by_guid(guid)
                .add_filter(EventFilter::ByEventIds(vec![2, 1]))
                .build(),
        )
        .start()
        .unwrap();
    trace.stop().unwrap();
}
