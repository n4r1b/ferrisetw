//! Consume an existing session without stopping it. Pass its name as the first argument.
use ferrisetw::trace::{TraceTrait, UserTrace};
use std::io;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let name = std::env::args().nth(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "provide an ETW session name")
    })?;
    let (trace, handle) = UserTrace::new()
        .named(name)
        .add_callback(|record, _| {
            println!(
                "Event {} from {:?}",
                record.event_id(),
                record.provider_id()
            );
        })
        .open_existing()?;

    // Processing ends when the session stops or the consumer is closed.
    let processing = UserTrace::process_from_handle(handle);
    let closing = trace.stop();
    processing?;
    closing?;
    Ok(())
}
