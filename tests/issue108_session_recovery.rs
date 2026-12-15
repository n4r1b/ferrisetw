//! Regression coverage for recovering a session left by an exited controller.

use ferrisetw::native::EvntraceNativeError;
use ferrisetw::trace::{TraceError, TraceTrait};
use ferrisetw::{query_running_trace_names, stop_trace_by_name, UserTrace};
use std::ffi::OsStr;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const CHILD_SESSION: &str = "FERRISETW_ISSUE108_CHILD_SESSION";

struct TestSession(String);

impl Drop for TestSession {
    fn drop(&mut self) {
        let _ = stop_trace_by_name(&self.0);
    }
}

fn is_running(name: &str) -> bool {
    query_running_trace_names()
        .expect("query sessions visible to the test process")
        .iter()
        .any(|session| session.as_os_str() == OsStr::new(name))
}

#[test]
#[ignore = "requires permission to create, query and stop a real-time ETW session"]
fn issue108_orphaned_session_can_be_restarted() {
    if let Ok(name) = std::env::var(CHILD_SESSION) {
        let (_trace, _) = UserTrace::new()
            .named(name)
            .stop_if_exist(false)
            .start()
            .expect("create the test-owned session in the child");
        // Simulate a controller exiting without running Rust destructors.
        std::process::exit(0);
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    for replace in [false, true] {
        let name = format!(
            "ferrisetw-issue108-{}-{nonce}-{replace}",
            std::process::id()
        );
        let _cleanup = TestSession(name.clone());
        assert!(!is_running(&name));
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "issue108_orphaned_session_can_be_restarted",
                "--ignored",
            ])
            .env(CHILD_SESSION, &name)
            .status()
            .expect("run the test controller");
        assert!(status.success(), "child controller failed");
        assert!(
            is_running(&name),
            "the session should outlive the controller"
        );

        let duplicate = UserTrace::new()
            .named(name.clone())
            .stop_if_exist(false)
            .start();
        assert!(matches!(
            duplicate,
            Err(TraceError::EtwNativeError(
                EvntraceNativeError::AlreadyExist
            ))
        ));

        let (observer, _) = UserTrace::new()
            .named(name.clone())
            .open_existing()
            .unwrap();
        observer.close().unwrap();
        assert!(
            is_running(&name),
            "closing an observer must leave the session running"
        );

        if !replace {
            stop_trace_by_name(&name).expect("stop the test-owned orphan by name");
            assert!(!is_running(&name));
        }
        let (restarted, _) = UserTrace::new()
            .named(name.clone())
            .stop_if_exist(replace)
            .start()
            .expect("restart the test-owned session");
        assert!(is_running(&name));
        restarted.stop().unwrap();
        assert!(!is_running(&name));
    }
}
