use ferrisetw::trace::UserTrace;
use ferrisetw::{query_running_trace_names, stop_trace_by_name};
use std::ffi::OsStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn query_and_stop_running_trace_by_name() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    let name = format!("ferrisetw-query-session-{}-{nonce}", std::process::id());

    let before_start = query_running_trace_names().expect("query sessions before creating ours");
    assert!(
        !before_start
            .iter()
            .any(|session| session.as_os_str() == OsStr::new(&name)),
        "the unique test session must not be present before it starts"
    );

    let (trace, _) = UserTrace::new()
        .named(name.clone())
        .start()
        .expect("start the test-owned ETW session");

    let while_running = query_running_trace_names().expect("query running ETW sessions");
    let matching_sessions = while_running
        .iter()
        .filter(|session| session.as_os_str() == OsStr::new(&name))
        .count();

    stop_trace_by_name(&name).expect("stop the explicitly named ETW session");

    let after_stop = query_running_trace_names().expect("query sessions after stopping ours");
    drop(trace);
    assert_eq!(
        matching_sessions, 1,
        "the active test-owned session should appear exactly once"
    );
    assert!(
        !after_stop
            .iter()
            .any(|session| session.as_os_str() == OsStr::new(&name)),
        "the stopped test-owned session must disappear from the next snapshot"
    );
}
