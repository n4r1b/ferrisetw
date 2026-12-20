//! Regression against the pinned Microsoft PerfView sample below.
//! Set FERRISETW_IMAGEID_ETL to the extracted net.4.5.2.x64.etl.
//! https://github.com/microsoft/perfview/blob/60db56b23ebf8995fcd202012c5ff070f1fb52ef/src/TraceEvent/TraceEvent.Tests/inputs/net.4.5.2.x64.etl.zip
//! ZIP SHA-256: 7FF6701D6EFE27F755678D009E78C765AE7CDF2255610863DDF4605CFF29CBC8
//! Run: cargo test --features serde --test custom_schema_imageid -- --ignored
#[path = "../examples/support/image_id.rs"]
mod image_id;

use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::trace::{FileTrace, TraceTrait};
use ferrisetw::{SchemaLocator, GUID};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc,
};

// FNV-1a over little-endian fields and a length-prefixed UTF-8 name.
// This is a regression fingerprint, not a cryptographic integrity check.
fn fingerprint(base: u64, size: u64, timestamp: u32, name: &str) -> u64 {
    let mut hash = 14695981039346656037u64;
    let mut add = |bytes: &[u8]| {
        for &byte in bytes {
            hash = (hash ^ u64::from(byte)).wrapping_mul(1099511628211);
        }
    };
    add(&base.to_le_bytes());
    add(&size.to_le_bytes());
    add(&timestamp.to_le_bytes());
    add(&(name.len() as u32).to_le_bytes());
    add(name.as_bytes());
    hash
}

#[test]
#[ignore = "requires the pinned merged ETL in FERRISETW_IMAGEID_ETL"]
fn imageid_layout_matches_perfview_sample() {
    assert_eq!(
        usize::BITS,
        64,
        "use a 64-bit test process for the x64 sample"
    );
    let path = std::env::var_os("FERRISETW_IMAGEID_ETL").expect("set FERRISETW_IMAGEID_ETL");
    let locator = Arc::new(SchemaLocator::default());
    locator
        .register_custom_schema(image_id::image_id_schema().expect("valid schema"))
        .expect("register schema");
    let matched = Arc::new(AtomicUsize::new(0));
    let decoded = Arc::new(AtomicUsize::new(0));
    let sum = Arc::new(AtomicU64::new(0));
    let xor = Arc::new(AtomicU64::new(0));
    let (a, b, c, d) = (matched.clone(), decoded.clone(), sum.clone(), xor.clone());
    let provider = GUID::from_u128(0xb3e675d7_2554_4f18_830b_2762732560de);
    let callback = move |record: &ferrisetw::EventRecord, locator: &SchemaLocator| {
        if record.provider_id() != provider {
            return;
        }
        let Ok(schema) = locator.event_schema(record) else {
            return;
        };
        if !schema.is_custom() {
            return;
        }
        a.fetch_add(1, Ordering::Relaxed);
        let parser = Parser::create(record, &schema);
        let fields = (|| {
            let base = parser.try_parse::<Pointer>("ImageBase")?;
            let size = parser.try_parse::<Pointer>("ImageSize")?;
            let _pid = parser.try_parse::<u32>("ProcessId")?;
            let timestamp = parser.try_parse::<u32>("TimeDateStamp")?;
            let name = parser.try_parse::<String>("OriginalFileName")?;
            Ok::<_, ferrisetw::parser::ParserError>(fingerprint(
                *base as u64,
                *size as u64,
                timestamp,
                &name,
            ))
        })();
        if let Ok(hash) = fields {
            b.fetch_add(1, Ordering::Relaxed);
            c.fetch_add(hash, Ordering::Relaxed);
            d.fetch_xor(hash, Ordering::Relaxed);
        }
    };
    let (mut trace, _) = FileTrace::new(path.into(), callback)
        .with_schema_locator(locator)
        .start()
        .expect("open ETL");
    trace.process().expect("process ETL");
    trace.stop().expect("close ETL");
    let count = matched.load(Ordering::Relaxed);
    assert_eq!(
        count, 3590,
        "unexpected ImageID count for the pinned sample"
    );
    assert_eq!(
        decoded.load(Ordering::Relaxed),
        count,
        "ImageID decode failed"
    );
    // Microsoft.Diagnostics.Tracing.TraceEvent 4.0.0 SymbolTraceEventParser
    // produced these order-independent aggregates for the pinned sample.
    assert_eq!(sum.load(Ordering::Relaxed), 0x880B_3EAF_2CD7_8406);
    assert_eq!(xor.load(Ordering::Relaxed), 0);
}
