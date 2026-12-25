# FerrisETW 🦀

This crate provides safe Rust abstractions over the ETW consumer APIs.

It started as a [KrabsETW](https://github.com/microsoft/krabsetw/) rip-off written in Rust (hence the name [`Ferris`](https://rustacean.net/) 🦀).
All credits go to the team at Microsoft who develop KrabsEtw, without it, this project probably wouldn't be a thing.<br/>
Since version 1.0, the API and internal architecture of this crate is slightly diverging from `krabsetw`, so that it is more Rust-idiomatic.

## Getting started

FerrisETW consumes Windows Event Tracing (ETW) events in real time or from an ETL file. Starting or opening a session may require an elevated Windows token or permissions granted by the session owner.

Add `ferrisetw` to your Cargo project. The following example starts a user trace, receives events on a background thread, and stops the owned session.

```rust
use ferrisetw::{provider::Provider, trace::UserTrace, EventRecord, GUID, SchemaLocator};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = Provider::by_guid(GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716))
        .add_callback(|record: &EventRecord, _: &SchemaLocator| {
            println!("Event {} from {:?}", record.event_id(), record.provider_id());
        })
        .build();

    let trace = UserTrace::new().enable(provider).start_and_process()?;
    std::thread::sleep(Duration::from_secs(3));
    trace.stop()?;
    Ok(())
}
```

Use `SchemaLocator::event_schema` and `Parser::create` to decode event properties. Call `try_parse::<T>(name)` with a supported Rust type and handle errors for missing or mismatched properties.

## Features

- `serde` enables `EventSerializer` and `EventSerializerOptions` for Serde serialization.
- `time_rs` enables conversion of timestamps to `time::OffsetDateTime`.

The APIs described below are available starting with 1.2.1. Both features are opt-in. For example, use `ferrisetw = { version = "1.2.1", features = ["serde", "time_rs"] }` in `Cargo.toml`.

## Trace management

- Use `query_running_trace_names()` to list sessions visible to the current Windows token. Use `open_existing()` to consume an existing session without taking ownership. Closing the consumer leaves that session running.
- New trace builders preserve existing sessions by default. `stop_if_exist(true)` can stop a session owned by another process, so enable it only when replacement is intended.
- `isolate_callback_panics()` disables only the failing callback or predicate and lets other callbacks continue. Read failures with `take_callback_failures()`. This requires unwinding and cannot recover from `panic = "abort"`.
- Kernel traces support configurable clocks and stack tracing. `KernelTrace::new_raw()` delivers raw QPC ticks for newly created sessions. Compare ticks only within the same clock domain.

## Examples and documentation

See the [examples](./examples) for [existing sessions](./examples/existing_session.rs), [callback isolation](./examples/callback_isolation.rs), [raw kernel timestamps](./examples/raw_kernel_timestamps.rs), and [custom schemas](./examples/custom_schema.rs). The [tests](./tests) include additional Windows ETW scenarios.

Run the existing-session example with `cargo run --example existing_session -- SESSION_NAME`. The example waits until the session ends. The kernel example requires appropriate Windows privileges. The [API documentation](https://docs.rs/ferrisetw) is available on docs.rs. See the [changelog](./CHANGELOG.md) for release changes and compatibility notes.

### Acknowledgments
- First of all, the team at MS who develop KrabsETW!!
- [Shaddy](https://github.com/Shaddy) for, pretty much, teaching me all the Rust I know 😃
- [n4r1b](https://github.com/n4r1b) for creating this great crate
- [daladim](https://github.com/daladim) for adding even more features

## License

FerrisETW is available under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
