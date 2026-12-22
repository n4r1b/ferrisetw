use ferrisetw::native::{EvntraceNativeError, PlaError, TdhNativeError};
use ferrisetw::parser::ParserError;
use ferrisetw::provider::ProviderError;
use ferrisetw::schema::EventMapError;
use ferrisetw::schema_locator::SchemaError;
use ferrisetw::trace::TraceError;
use std::error::Error;
use std::io;

#[test]
fn trace_errors_preserve_native_causes_and_rollback_context() {
    let error = TraceError::StartupRollback {
        startup: EvntraceNativeError::IoError(io::Error::from_raw_os_error(5)),
        rollback: EvntraceNativeError::IoError(io::Error::from_raw_os_error(6)),
    };
    let message = error.to_string();
    assert!(message.contains("startup"));
    assert!(message.contains("rollback"));
    if let TraceError::StartupRollback { startup, rollback } = &error {
        assert!(message.contains(&startup.to_string()));
        assert!(message.contains(&rollback.to_string()));
    } else {
        panic!("expected startup rollback");
    }
    let startup = error.source().expect("startup cause");
    let native = startup.source().expect("Windows error");
    assert_eq!(
        native
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error),
        Some(5)
    );
}

#[test]
fn public_errors_support_standard_error_chains() {
    let provider = ProviderError::ComProvider(PlaError::NotFound);
    assert!(provider.source().is_some());
    let schema = SchemaError::TdhNativeError(TdhNativeError::AllocationError);
    assert!(schema.source().is_some());
    let map = EventMapError::Native(TdhNativeError::IoError(io::Error::from_raw_os_error(5)));
    let tdh = map.source().expect("TDH cause");
    assert_eq!(
        tdh.source()
            .and_then(|e| e.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error),
        Some(5)
    );
    let parser = ParserError::TdhNativeError(TdhNativeError::AllocationError);
    assert!(parser.source().is_some());
    assert!(ParserError::InvalidType.source().is_none());
}
