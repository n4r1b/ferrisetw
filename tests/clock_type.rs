//! Use the image load provider to test a kernel trace that uses the system time clock

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrisetw::parser::Parser;
use ferrisetw::provider::kernel_providers;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{ClockType, KernelTrace};
use ferrisetw::EventRecord;

use windows::core::HSTRING;
use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_FLAGS};

mod utils;
use utils::{Status, TestKind};

const TEST_LIBRARY_NAME: &str = "crypt32.dll"; // this DLL is available on all Windows versions (so that the test can run everywhere)

/// Number of 100-ns intervals between the FILETIME epoch (1601) and the Unix epoch
const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const ONE_MINUTE: u64 = 60 * 10_000_000;

#[test]
fn system_time_trace_receives_event_stamped_with_current_time() {
    let passed = Status::new(TestKind::ExpectSuccess);
    let notifier = passed.notifier();
    let kernel_provider = Provider::kernel(&kernel_providers::IMAGE_LOAD_PROVIDER)
        .add_callback(
            move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let schema = schema_locator.event_schema(record).unwrap();
                let parser = Parser::create(record, &schema);
                if is_test_library_load(record, &parser) && is_stamped_now(record) {
                    notifier.notify_success();
                }
            },
        )
        .build();
    let trace = KernelTrace::new()
        .set_clock_type(ClockType::SystemTime)
        .enable(kernel_provider)
        .start_and_process()
        .unwrap();

    // Leave the session the time to start before the event it must report
    std::thread::sleep(Duration::from_secs(1));
    let widename = HSTRING::from(TEST_LIBRARY_NAME);
    // Safety: LoadLibraryExW expects a valid string in lpLibFileName.
    unsafe { LoadLibraryExW(&widename, None, LOAD_LIBRARY_FLAGS::default()) }.unwrap();

    passed.assert_passed();
    trace.stop().unwrap();
}

fn is_test_library_load(record: &EventRecord, parser: &Parser) -> bool {
    record.process_id() == std::process::id()
        && parser
            .try_parse::<String>("FileName")
            .is_ok_and(|filename| filename.ends_with(TEST_LIBRARY_NAME))
}

fn is_stamped_now(record: &EventRecord) -> bool {
    let unix_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let filetime_now = FILETIME_UNIX_EPOCH + (unix_now.as_nanos() / 100) as i64;
    record.raw_timestamp().abs_diff(filetime_now) < ONE_MINUTE
}
