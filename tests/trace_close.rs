use ferrisetw::provider::{kernel_providers, Provider};
use ferrisetw::trace::{stop_trace_by_name, TraceTrait};
use ferrisetw::{KernelTrace, UserTrace};
use std::time::{SystemTime, UNIX_EPOCH};

struct TestSession(String);

impl Drop for TestSession {
    fn drop(&mut self) {
        let _ = stop_trace_by_name(&self.0);
    }
}

fn unique_name(kind: &str) -> String {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    format!(
        "ferrisetw-close-{kind}-{}-{}",
        std::process::id(),
        nonce.as_nanos()
    )
}

#[test]
#[ignore = "requires permission to start a real-time ETW session"]
fn user_close_releases_owned_session() {
    let name = unique_name("user");
    let start = || {
        UserTrace::new()
            .named(name.clone())
            .stop_if_exist(false)
            .start()
    };
    let (trace, _) = start().expect("start test-owned user session");
    let _cleanup = TestSession(name.clone());

    assert!(!trace
        .close()
        .expect("close user trace without a processing thread"));
    let (reopened, _) = start().expect("close must release the user session name");
    reopened.stop().unwrap();
}

#[test]
#[ignore = "requires permission to start a kernel ETW session on Windows 8 or later"]
fn kernel_close_releases_owned_session() {
    // Older Windows uses the shared NT Kernel Logger. Test only a named session we own.
    let name = unique_name("kernel");
    let start = || {
        KernelTrace::new()
            .named(name.clone())
            .stop_if_exist(false)
            .enable(Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER).build())
            .start()
    };
    let (trace, _) = start().expect("start test-owned kernel session");
    let _cleanup = TestSession(name.clone());

    assert!(!trace
        .close()
        .expect("close kernel trace without a processing thread"));
    let (reopened, _) = start().expect("close must release the kernel session name");
    reopened.stop().unwrap();
}
