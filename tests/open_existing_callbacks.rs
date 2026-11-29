use ferrisetw::provider::Provider;
use ferrisetw::trace::{TraceTrait, UserTrace};
use ferrisetw::GUID;
use std::convert::TryInto;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracelogging as tlg;

tlg::define_provider!(ISSUE159_A, "ferrisETW.Issue159.Test.A");
tlg::define_provider!(ISSUE159_B, "ferrisETW.Issue159.Test.B");

fn guid(name: &str) -> GUID {
    let bytes = tlg::Guid::from_name(name).to_utf8_bytes();
    std::str::from_utf8(&bytes).unwrap().try_into().unwrap()
}

#[test]
#[ignore = "requires permission to create a real-time ETW session"]
fn existing_session_dispatches_all_events_and_preserves_provider_callbacks() {
    unsafe {
        ISSUE159_A.register();
        ISSUE159_B.register();
    }
    let a = guid("ferrisETW.Issue159.Test.A");
    let b = guid("ferrisETW.Issue159.Test.B");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-159-{}-{suffix}", std::process::id());
    let (owner, _) = UserTrace::new()
        .named(name.clone())
        .stop_if_exist(false)
        .enable(Provider::by_guid(a).build())
        .enable(Provider::by_guid(b).build())
        .start()
        .expect("start test-owned session");
    let a_only = Arc::new(AtomicUsize::new(0));
    let observed_a = Arc::new(AtomicUsize::new(0));
    let observed_b = Arc::new(AtomicUsize::new(0));
    let order = Arc::new(Mutex::new(Vec::new()));
    let order1 = order.clone();
    let order2 = order.clone();
    let order_provider = order.clone();
    let count = a_only.clone();
    let (limited, limited_handle) = UserTrace::new()
        .named(name.clone())
        .add_callback(move |record, _| {
            order1.lock().unwrap().push((record.provider_id(), 1));
        })
        .add_callback(move |record, _| {
            order2.lock().unwrap().push((record.provider_id(), 2));
        })
        .enable(
            Provider::by_guid(a)
                .add_callback(move |_, _| {
                    count.fetch_add(1, Ordering::Relaxed);
                    order_provider.lock().unwrap().push((a, 3));
                })
                .build(),
        )
        .open_existing()
        .expect("open limited observer");
    let count_a = observed_a.clone();
    let count_b = observed_b.clone();
    let (control, control_handle) = UserTrace::new()
        .named(name.clone())
        .enable(
            Provider::by_guid(a)
                .add_callback(move |_, _| {
                    count_a.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        )
        .enable(
            Provider::by_guid(b)
                .add_callback(move |_, _| {
                    count_b.fetch_add(1, Ordering::Relaxed);
                })
                .build(),
        )
        .open_existing()
        .expect("open control observer");
    let t1 = std::thread::spawn(move || UserTrace::process_from_handle(limited_handle));
    let t2 = std::thread::spawn(move || UserTrace::process_from_handle(control_handle));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline
        && (a_only.load(Ordering::Relaxed) == 0
            || observed_a.load(Ordering::Relaxed) == 0
            || observed_b.load(Ordering::Relaxed) == 0)
    {
        tlg::write_event!(
            ISSUE159_A,
            "Issue159A",
            level(Informational),
            u32("Value", &1)
        );
        tlg::write_event!(
            ISSUE159_B,
            "Issue159B",
            level(Informational),
            u32("Value", &2)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let counts = (
        a_only.load(Ordering::Relaxed),
        observed_a.load(Ordering::Relaxed),
        observed_b.load(Ordering::Relaxed),
        limited.events_handled(),
    );
    println!(
        "session={name} limited_a={} control_a={} control_b={} limited_events_handled={}",
        counts.0, counts.1, counts.2, counts.3
    );
    limited.close().expect("close limited consumer");
    let r1 = t1.join().expect("limited process thread");
    let before_close = observed_b.load(Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && observed_b.load(Ordering::Relaxed) <= before_close {
        tlg::write_event!(
            ISSUE159_B,
            "Issue159B",
            level(Informational),
            u32("Value", &2)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let owner_still_running = observed_b.load(Ordering::Relaxed) > before_close;
    owner.stop().expect("stop only test-owned session");
    let r2 = t2.join().expect("control process thread");
    drop(control);
    ISSUE159_A.unregister();
    ISSUE159_B.unregister();
    println!("process results: {r1:?}, {r2:?}; owner session survived consumer close: {owner_still_running}");
    assert!(
        owner_still_running,
        "closing a consumer must not stop its owner session"
    );
    assert!(
        counts.0 > 0 && counts.1 > 0 && counts.2 > 0,
        "both providers must reach the control observer and A the limited observer"
    );
    let order = order.lock().unwrap();
    let mut i = 0;
    let mut seen_b = 0;
    while i < order.len() {
        let provider = order[i].0;
        assert_eq!(order.get(i), Some(&(provider, 1)));
        assert_eq!(order.get(i + 1), Some(&(provider, 2)));
        i += 2;
        if provider == a {
            assert_eq!(order.get(i), Some(&(provider, 3)));
            i += 1;
        } else if provider == b {
            seen_b += 1;
        }
    }
    assert!(
        seen_b > 0,
        "general callbacks must receive unregistered provider B"
    );
}
