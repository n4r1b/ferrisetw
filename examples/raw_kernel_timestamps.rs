//! Receive raw QPC ticks from a newly created kernel trace.
use ferrisetw::{provider::kernel_providers, trace::KernelTrace};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let trace = KernelTrace::new_raw()
        .enable_kernel(&kernel_providers::IMAGE_LOAD_PROVIDER, |event| {
            println!(
                "Event {} at {} QPC ticks",
                event.event_id(),
                event.timestamp().ticks()
            );
        })
        .start_and_process()?;

    std::thread::sleep(Duration::from_secs(3));
    trace.stop()?;
    Ok(())
}
