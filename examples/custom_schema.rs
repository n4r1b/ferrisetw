//! Decode KernelTraceControl ImageID events in a merged ETL.
//! Usage: cargo run --example custom_schema -- path-to-trace.etl

#[path = "support/image_id.rs"]
mod image_id;

use ferrisetw::parser::Parser;
use ferrisetw::trace::{FileTrace, TraceTrait};
use ferrisetw::{EventRecord, SchemaLocator};
use std::path::PathBuf;
use std::sync::Arc;

fn main() {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("provide an ETL file path"),
    );
    let locator = Arc::new(SchemaLocator::default());
    locator
        .register_custom_schema(image_id::image_id_schema().unwrap())
        .unwrap();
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
