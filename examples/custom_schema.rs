//! Decode KernelTraceControl ImageID events using the layout referenced in issue #8.
//! Usage: cargo run --example custom_schema -- path-to-trace.etl
//! The header identity and payload layout must match the trace being read.

use ferrisetw::parser::Parser;
use ferrisetw::schema::{CustomEventKey, CustomProperty, CustomSchema, CustomType};
use ferrisetw::trace::{FileTrace, TraceTrait};
use ferrisetw::{EventRecord, SchemaLocator, GUID};
use std::path::PathBuf;
use std::sync::Arc;

fn main() {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("provide an ETL file path"),
    );
    let locator = Arc::new(SchemaLocator::default());
    let image_id = CustomSchema::new(
        CustomEventKey {
            provider: GUID::from_u128(0xb3e675d7_2554_4f18_830b_2762732560de),
            id: 0,
            version: 2,
            opcode: 0,
            level: 0,
        },
        "KernelTraceControl",
        "ImageID",
        "",
        vec![
            CustomProperty::new("ImageBase", CustomType::Pointer),
            CustomProperty::new("ImageSize", CustomType::U32),
            CustomProperty::new("Unknown", CustomType::Pointer),
            CustomProperty::new("TimeDateStamp", CustomType::U32),
            CustomProperty::new("OriginalFileName", CustomType::UnicodeString),
        ],
    )
    .unwrap();
    locator.register_custom_schema(image_id).unwrap();

    let callback = |record: &EventRecord, locator: &SchemaLocator| {
        if let Ok(schema) = locator.event_schema(record) {
            if schema.is_custom() {
                let parser = Parser::create(record, &schema);
                if let Ok(name) = parser.try_parse::<String>("OriginalFileName") {
                    println!("{name}");
                }
            }
        }
    };
    let (mut trace, _) = FileTrace::new(path, callback)
        .with_schema_locator(locator)
        .start()
        .unwrap();
    trace.process().unwrap();
    trace.stop().unwrap();
}
