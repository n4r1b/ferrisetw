//! KernelTraceControl ImageID layout used by the example and its ETL regression test.
//! ImageSize has pointer width; ProcessId and TimeDateStamp are 32-bit.
//! Layout reference: https://github.com/microsoft/perfview/blob/main/src/TraceEvent/Parsers/SymbolTraceEventParser.cs
use ferrisetw::schema::{
    CustomEventKey, CustomProperty, CustomSchema, CustomSchemaError, CustomType,
};
use ferrisetw::GUID;

pub fn image_id_schema() -> Result<CustomSchema, CustomSchemaError> {
    CustomSchema::new(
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
            CustomProperty::new("ImageSize", CustomType::Pointer),
            // PerfView describes this payload field as usually zero. Use the event header for the PID.
            CustomProperty::new("ProcessId", CustomType::U32),
            CustomProperty::new("TimeDateStamp", CustomType::U32),
            CustomProperty::new("OriginalFileName", CustomType::UnicodeString),
        ],
    )
}
