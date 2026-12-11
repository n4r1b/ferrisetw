use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::trace::{CallbackSource, DumpFileParams, TraceTrait};
use ferrisetw::{EventRecord, FileTrace, SchemaLocator, UserTrace, GUID};
use std::convert::TryInto;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracelogging as tlg;

const PROVIDER_NAME: &str = "FerrisETW.FileCallbackIsolation.Test";
const PANIC_MESSAGE: &str = "file callback isolation test panic";
const CHILD_ETL: &str = "FERRISETW_FILE_CALLBACK_TEST_ETL";
tlg::define_provider!(PROVIDER, "FerrisETW.FileCallbackIsolation.Test");

fn provider_guid() -> GUID {
    let bytes = tlg::Guid::from_name(PROVIDER_NAME).to_utf8_bytes();
    std::str::from_utf8(&bytes).unwrap().try_into().unwrap()
}

struct TestEtl(PathBuf);

impl Drop for TestEtl {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn capture_test_etl() -> TestEtl {
    struct Registration;
    impl Drop for Registration {
        fn drop(&mut self) {
            PROVIDER.unregister();
        }
    }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let name = format!(
        "ferrisetw-file-isolation-{}-{}",
        std::process::id(),
        nonce.as_nanos()
    );
    let etl = TestEtl(std::env::temp_dir().join(format!("{name}.etl")));
    // The test provider has static storage and stays registered until the session stops.
    unsafe { PROVIDER.register() };
    let _registration = Registration;
    let (trace, _) = UserTrace::new()
        .named(name)
        .stop_if_exist(false)
        .enable(Provider::by_guid(provider_guid()).build())
        .set_etl_dump_file(DumpFileParams {
            file_path: etl.0.clone(),
            ..Default::default()
        })
        .start()
        .expect("start test-owned ETL capture");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !PROVIDER.enabled(tlg::Level::Informational, 0) {
        assert!(Instant::now() < deadline, "test provider was not enabled");
        std::thread::sleep(Duration::from_millis(10));
    }
    for marker in 0u32..=2 {
        tlg::write_event!(
            PROVIDER,
            "Marker",
            level(Informational),
            u32("Value", &marker)
        );
    }
    trace.stop().expect("stop session and flush ETL");
    etl
}

fn verify_isolation(path: &Path) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let observe = |index, fail| {
        let calls = Arc::clone(&calls);
        let guid = provider_guid();
        move |record: &EventRecord, locator: &SchemaLocator| {
            if record.provider_id() != guid {
                return;
            }
            let schema = locator.event_schema(record).unwrap();
            let marker = Parser::create(record, &schema)
                .try_parse::<u32>("Value")
                .unwrap();
            calls
                .lock()
                .unwrap()
                .push((marker, index, record.event_id()));
            if fail && marker == 1 {
                panic!("{}", PANIC_MESSAGE);
            }
        }
    };
    let (mut trace, handle) = FileTrace::new(path.to_path_buf(), observe(0, false))
        .add_callback(observe(1, true))
        .add_callback(observe(2, false))
        .isolate_callback_panics()
        .start()
        .expect("open test ETL");
    assert!(trace.take_callback_failures().is_empty());
    trace.process().expect("read through EOF after the panic");
    {
        let calls = calls.lock().unwrap();
        let observed: Vec<_> = calls
            .iter()
            .map(|&(marker, slot, _)| (marker, slot))
            .collect();
        assert_eq!(
            observed,
            [
                (0, 0),
                (0, 1),
                (0, 2),
                (1, 0),
                (1, 1),
                (1, 2),
                (2, 0),
                (2, 2)
            ]
        );
        let failures = trace.take_callback_failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].source,
            CallbackSource::Trace { callback_index: 1 }
        );
        assert_eq!(failures[0].event_provider_guid, provider_guid());
        assert_eq!(failures[0].event_id, calls[4].2);
    }
    trace.process().expect("read the same handle again");
    let calls = calls.lock().unwrap();
    let repeated: Vec<_> = calls[8..]
        .iter()
        .map(|&(marker, slot, _)| (marker, slot))
        .collect();
    assert_eq!(repeated, [(0, 0), (0, 2), (1, 0), (1, 2), (2, 0), (2, 2)]);
    drop(calls);
    assert!(trace.take_callback_failures().is_empty());
    assert!(!trace.close().expect("close completed file consumer"));
    assert!(FileTrace::process_from_handle(handle).is_err());
}

#[test]
#[ignore = "requires permission to capture a real ETL file"]
fn etl_callback_panics_are_isolated_only_when_requested() {
    let etl = capture_test_etl();
    verify_isolation(&etl.0);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "--nocapture",
            "file_callback_panic_child",
        ])
        .env(CHILD_ETL, &etl.0)
        .output()
        .expect("launch default-behavior probe in a separate process");
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert_eq!(child.status.code(), Some(1), "child stderr: {stderr}");
    assert!(stderr.contains(PANIC_MESSAGE), "child stderr: {}", stderr);
}

#[test]
#[ignore = "subprocess of etl_callback_panics_are_isolated_only_when_requested"]
fn file_callback_panic_child() {
    let Some(path) = std::env::var_os(CHILD_ETL) else {
        return;
    };
    let guid = provider_guid();
    let (mut trace, _) = FileTrace::new(PathBuf::from(path), move |record, _| {
        if record.provider_id() == guid {
            panic!("{}", PANIC_MESSAGE);
        }
    })
    .start()
    .expect("open test ETL in child");
    trace.process().expect("read test ETL in child");
    panic!("the default FileTrace callback should have exited the process");
}
