//! Verify per-provider kernel callback filtering on a session owned by this test.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use ferrisetw::provider::{kernel_providers, EventFilter, Provider};
use ferrisetw::trace::KernelTrace;
use windows::core::HSTRING;
use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_FLAGS};

#[test]
#[ignore = "requires permission to start a kernel ETW session"]
fn kernel_pid_filter_delivers_only_matching_headers() {
    let pid = std::process::id();
    let rejected = Arc::new(AtomicUsize::new(0));
    let rejected_count = Arc::clone(&rejected);
    let (tx, rx) = mpsc::channel();
    let matching = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
        .add_filter(EventFilter::ByProcessIds(vec![pid]))
        .add_callback(move |record, _| {
            if record.process_id() == pid {
                let _ = tx.send(());
            }
        })
        .build();
    let nonmatching = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
        .add_filter(EventFilter::ByProcessIds(vec![0]))
        .add_callback(move |record, _| {
            if record.process_id() == pid {
                rejected_count.fetch_add(1, Ordering::Relaxed);
            }
        })
        .build();
    let trace = KernelTrace::new()
        .named(format!("ferrisetw-pid-{}-{}", pid, rand_suffix()))
        .stop_if_exist(false)
        .enable(nonmatching)
        .enable(matching)
        .start_and_process()
        .expect("start owned kernel trace");
    let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
        .join("System32");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut received = false;
    for dll in [
        "crypt32.dll",
        "winhttp.dll",
        "version.dll",
        "dbghelp.dll",
        "mswsock.dll",
    ] {
        let path = HSTRING::from(system.join(dll).to_string_lossy().as_ref());
        // Safety: the path names a Windows system DLL; the test process releases it on exit.
        let _loaded = unsafe { LoadLibraryExW(&path, None, LOAD_LIBRARY_FLAGS::default()) };
        if rx.recv_timeout(Duration::from_secs(2)).is_ok() {
            received = true;
            break;
        }
    }
    while !received && Instant::now() < deadline {
        received = rx.recv_timeout(Duration::from_millis(100)).is_ok();
    }
    trace.stop().expect("stop owned kernel trace");
    assert!(
        received,
        "no image-load event for this process was delivered"
    );
    assert_eq!(rejected.load(Ordering::Relaxed), 0);
}

fn rand_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos()
}
