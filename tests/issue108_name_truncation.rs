//! Regression coverage for trace names that would otherwise be silently truncated.

use ferrisetw::trace::TraceError;
use ferrisetw::{query_running_trace_names, UserTrace};
use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
#[ignore = "requires permission to create and query a real-time ETW session"]
fn issue108_long_names_do_not_replace_or_alias_an_existing_session() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut name = format!("ferrisetw-issue108-long-{}-{nonce}-", std::process::id());
    name.push_str(&"x".repeat(200 - name.len()));
    let (trace, _) = UserTrace::new()
        .named(name.clone())
        .stop_if_exist(false)
        .start()
        .expect("start the test-owned session at the supported name limit");

    let long_name = format!("{name}-suffix");
    for replace in [false, true] {
        let result = UserTrace::new()
            .named(long_name.clone())
            .stop_if_exist(replace)
            .start();
        assert!(matches!(result, Err(TraceError::InvalidTraceName)));
    }
    assert!(matches!(
        UserTrace::new().named(long_name).open_existing(),
        Err(TraceError::InvalidTraceName)
    ));
    assert!(query_running_trace_names()
        .expect("query the test-owned session")
        .iter()
        .any(|session| session.as_os_str() == OsStr::new(&name)));
    trace.stop().expect("stop the test-owned session");
}
