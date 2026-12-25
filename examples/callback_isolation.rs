//! Receive events with opt-in callback panic isolation.
use ferrisetw::{provider::Provider, trace::UserTrace, GUID};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = Provider::by_guid(GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716))
        .add_callback(|record, _| println!("Provider event {}", record.event_id()))
        .build();

    let trace = UserTrace::new()
        .isolate_callback_panics()
        .add_callback(|record, _| println!("Trace event {}", record.event_id()))
        .enable(provider)
        .start_and_process()?;

    std::thread::sleep(Duration::from_secs(3));
    for failure in trace.take_callback_failures() {
        eprintln!("Callback disabled: {failure:?}");
    }
    trace.stop()?;
    Ok(())
}
