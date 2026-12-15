//! Regression coverage for the default behavior when a session name is already in use.

use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::TraceError;
use ferrisetw::{query_running_trace_names, UserTrace};
use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
#[ignore = "requires permission to create and query a real-time ETW session"]
fn default_start_preserves_an_existing_session() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-default-{}-{nonce}", std::process::id());
    let (owner, _) = UserTrace::new()
        .named(name.clone())
        .stop_if_exist(false)
        .start()
        .expect("start the test-owned session");

    let duplicate = UserTrace::new().named(name.clone()).start();
    assert!(matches!(
        duplicate,
        Err(TraceError::EtwNativeError(
            EvntraceNativeError::AlreadyExist
        ))
    ));
    assert!(query_running_trace_names()
        .expect("query the test-owned session")
        .iter()
        .any(|session| session.as_os_str() == OsStr::new(&name)));
    owner.stop().expect("stop the original test-owned session");
}
