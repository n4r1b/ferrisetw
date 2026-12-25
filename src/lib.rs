//! # Event Windows Tracing FTW!
//! This crate provides safe Rust abstractions over the ETW consumer APIs.
//!
//! It started as a [KrabsETW](https://github.com/microsoft/krabsetw/) rip-off written in Rust (hence the name [`Ferris`](https://rustacean.net/) 🦀).
//! All credits go to the team at Microsoft who develop KrabsEtw, without it, this project probably wouldn't be a thing.<br/>
//! Since version 1.0, the API and internal architecture of this crate is slightly diverging from `krabsetw`, so that it is more Rust-idiomatic.
//!
//! # What's ETW
//! Event Tracing for Windows (ETW) is an efficient kernel-level tracing facility that lets you log
//! kernel or application-defined events to a log file. You can consume the events in real time or
//! from a log file and use them to debug an application or to determine where performance issues
//! are occurring in the application. [Source]
//!
//! ETW is made out of three components:
//! * Controllers
//! * Providers
//! * Consumers
//!
//! This crate provides the means to start and stop a controller, enable/disable providers and
//! finally to consume the events within our own defined callback.<br/>
//! It is also able to process events from a file instead of a real-time trace session.
//!
//! # Motivation
//! Even though ETW is a extremely powerful tracing mechanism, interacting with it is not easy by any
//! means. There's a lot of details and caveats that have to be taken into consideration in order
//! to make it work. On the other hand, once we manage to start consuming a trace session in real-time
//! we have to deal with the process of finding the Schema and parsing the properties. All this process
//! can be tedious and cumbersome, therefore tools like KrabsETW come in very handy to simplify the
//! interaction with ETW.
//!
//! Since lately I've been working very closely with ETW and Rust, I thought that having a tool that
//! would simplify ETW management written in Rust and available as a crate for other to consume would
//! be pretty neat and that's where this crate comes into play 🔥
//!
//! # Getting started
//! The following example starts an owned user trace and processes events on a background thread.
//! Starting or opening ETW sessions may require an elevated Windows token or appropriate permissions.
//!
//! ```no_run
//! use ferrisetw::{provider::Provider, trace::UserTrace, EventRecord, GUID, SchemaLocator};
//! use std::time::Duration;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let provider = Provider::by_guid(GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716))
//!         .add_callback(|record: &EventRecord, _: &SchemaLocator| {
//!             println!("Event {} from {:?}", record.event_id(), record.provider_id());
//!         })
//!         .build();
//!
//!     let trace = UserTrace::new().enable(provider).start_and_process()?;
//!     std::thread::sleep(Duration::from_secs(3));
//!     trace.stop()?;
//!     Ok(())
//! }
//! ```
//!
//! Use [`SchemaLocator::event_schema`] and [`parser::Parser::create`] to decode properties.
//! Handle errors from `try_parse` when a property is missing or has a different type.
//!
//! # Session ownership and callbacks
//! A new trace preserves an existing session by default. Use [`trace::TraceBuilder::open_existing`]
//! to consume a session without owning it. Closing that consumer leaves the session running.
//! Set `stop_if_exist(true)` only when replacing an existing session is intended.
//!
//! User, kernel and file traces support opt-in callback panic isolation. Enable it with
//! `isolate_callback_panics()` and retrieve disabled callbacks through `take_callback_failures()`.
//! Isolation requires unwinding and cannot recover from `panic = "abort"`.
//! For raw kernel timestamps, use [`trace::KernelTrace::new_raw`]. Raw QPC ticks are comparable
//! only within the same clock domain.
//!
//! [KrabsETW]: https://github.com/microsoft/krabsetw/
//! [Source]: https://docs.microsoft.com/en-us/windows/win32/etw/about-event-tracing
//!
//! # Log messages
//! FerrisETW uses the [`log`](https://docs.rs/log/latest/log/) facade. The application chooses and initializes its logger, such as [`env_logger`](https://docs.rs/env_logger/latest/env_logger/).
//! Background trace processing errors are logged at error level. Cleanup failures during drop are logged at warning level because they cannot be returned to the caller.
//! Operations returning `Result` expose their errors to the caller. Trace, provider, schema and parser errors implement `std::error::Error` and expose nested causes where available. A startup rollback error includes both failures in its display, with the startup failure as its source.

#[macro_use]
extern crate memoffset;

#[macro_use]
extern crate bitflags;

#[macro_use]
extern crate num_derive;
extern crate num_traits;

pub mod native;
pub mod parser;
mod property;
pub mod provider;
pub mod query;
/// Typed access to raw kernel event timestamps.
pub mod raw;
pub mod schema;
pub mod schema_locator;
pub mod ser;
pub mod trace;
mod traits;
mod utils;

pub(crate) type EtwCallback = Box<dyn FnMut(&EventRecord, &SchemaLocator) + Send + Sync + 'static>;

// Convenience re-exports.
pub use crate::native::etw_types::event_record::EventRecord;
pub use crate::schema_locator::SchemaLocator;
#[cfg(feature = "serde")]
pub use crate::ser::{EventSerializer, EventSerializerOptions};
pub use crate::trace::FileTrace;
pub use crate::trace::KernelTrace;
pub use crate::trace::UserTrace;
pub use crate::trace::{query_running_trace_names, stop_trace_by_name};

// These types are returned by some public APIs of this crate.
// They must be re-exported, so that users of the crate have a way to avoid version conflicts
// (see https://github.com/n4r1b/ferrisetw/issues/46)
/// Re-exported `GUID` from `windows-rs`, which is used in return values for some functions of this crate
pub use windows::core::GUID;
/// Re-exported `SID` from `windows-rs`, which is used in return values for some functions of this crate
pub use windows::Win32::Security::SID;
