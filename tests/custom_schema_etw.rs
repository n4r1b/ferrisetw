//! An opt-in Windows integration test for an event with no installed manifest.

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema::{CustomEventKey, CustomProperty, CustomSchema, CustomType};
use ferrisetw::trace::UserTrace;
use ferrisetw::{SchemaLocator, GUID};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use windows::Win32::System::Diagnostics::Etw::{
    EventRegister, EventUnregister, EventWrite, EVENT_DATA_DESCRIPTOR, EVENT_DESCRIPTOR, REGHANDLE,
};

struct Registration(REGHANDLE);

impl Drop for Registration {
    fn drop(&mut self) {
        // Safety: the handle was returned by EventRegister and is unregistered once.
        unsafe { EventUnregister(self.0) };
    }
}

#[test]
#[ignore = "requires Windows ETW session permissions"]
fn registered_custom_schema_decodes_a_real_event() {
    let provider = GUID::from_u128(rand::random());
    let mut handle = REGHANDLE::default();
    // Safety: the provider GUID and output handle are valid for this call.
    let status = unsafe { EventRegister(&provider, None, None, &mut handle) };
    assert_eq!(status, 0);
    let registration = Registration(handle);

    let locator = Arc::new(SchemaLocator::default());
    locator
        .register_custom_schema(
            CustomSchema::new(
                CustomEventKey {
                    provider,
                    id: 7,
                    version: 1,
                    opcode: 0,
                    level: 4,
                },
                "FerrisETW test",
                "Test",
                "Info",
                vec![
                    CustomProperty::new("Number", CustomType::U32),
                    CustomProperty::new("Text", CustomType::UnicodeString),
                    CustomProperty::new("Tail", CustomType::U16),
                ],
            )
            .unwrap(),
        )
        .unwrap();

    let (tx, rx) = mpsc::channel();
    let callback = move |record: &ferrisetw::EventRecord, locator: &SchemaLocator| {
        let result = (|| {
            let schema = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
            if !schema.is_custom() {
                return Err("expected registered schema".to_owned());
            }
            let parser = Parser::create(record, &schema);
            let number = parser
                .try_parse::<u32>("Number")
                .map_err(|e| format!("{e:?}"))?;
            let text = parser
                .try_parse::<String>("Text")
                .map_err(|e| format!("{e:?}"))?;
            let tail = parser
                .try_parse::<u16>("Tail")
                .map_err(|e| format!("{e:?}"))?;
            Ok((number, text, tail))
        })();
        let _ = tx.send(result);
    };
    let trace = UserTrace::new()
        .with_schema_locator(locator)
        .enable(Provider::by_guid(provider).add_callback(callback).build())
        .start_and_process()
        .unwrap();

    let descriptor = EVENT_DESCRIPTOR {
        Id: 7,
        Version: 1,
        Level: 4,
        ..Default::default()
    };
    let number = 42u32.to_le_bytes();
    let text: Vec<u16> = "hello".encode_utf16().chain(Some(0)).collect();
    let tail = 17u16.to_le_bytes();
    let data = [
        EVENT_DATA_DESCRIPTOR {
            Ptr: number.as_ptr() as u64,
            Size: number.len() as u32,
            ..Default::default()
        },
        EVENT_DATA_DESCRIPTOR {
            Ptr: text.as_ptr() as u64,
            Size: (text.len() * 2) as u32,
            ..Default::default()
        },
        EVENT_DATA_DESCRIPTOR {
            Ptr: tail.as_ptr() as u64,
            Size: tail.len() as u32,
            ..Default::default()
        },
    ];
    let deadline = Instant::now() + Duration::from_secs(8);
    let result = loop {
        // Safety: all descriptor pointers refer to live buffers through EventWrite.
        let status = unsafe { EventWrite(registration.0, &descriptor, Some(&data)) };
        if status != 0 {
            break Err(format!("EventWrite failed: {status}"));
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => break result,
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(error) => break Err(format!("event not received: {error}")),
        }
    };
    trace.stop().unwrap();
    assert_eq!(result.unwrap(), (42, "hello".to_owned(), 17));
}
