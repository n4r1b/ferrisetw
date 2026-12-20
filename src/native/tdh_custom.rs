//! Build an owned TDH-compatible metadata buffer for an explicit custom schema.

use super::{Layout, TraceEventInfo, TRACE_EVENT_INFO};
use crate::schema::{CustomSchema, CustomSchemaError};
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_DESCRIPTOR, EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0,
    EVENT_PROPERTY_INFO_1, EVENT_PROPERTY_INFO_2,
};

impl TraceEventInfo {
    pub(crate) fn from_custom(schema: &CustomSchema) -> Result<Self, CustomSchemaError> {
        let start = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
        let strings_start = (start
            + schema.properties.len() * std::mem::size_of::<EVENT_PROPERTY_INFO>())
        .max(std::mem::size_of::<TRACE_EVENT_INFO>());
        let mut strings = Vec::new();
        let mut add_string = |value: &str| {
            let offset = (strings_start + strings.len()) as u32;
            for unit in value.encode_utf16().chain(Some(0)) {
                strings.extend_from_slice(&unit.to_le_bytes());
            }
            offset
        };
        let provider_name = add_string(&schema.provider_name);
        let task_name = add_string(&schema.task_name);
        let opcode_name = add_string(&schema.opcode_name);
        let names: Vec<_> = schema
            .properties
            .iter()
            .map(|p| add_string(&p.name))
            .collect();
        let layout = Layout::from_size_align(
            strings_start + strings.len(),
            std::mem::align_of::<TRACE_EVENT_INFO>(),
        )
        .map_err(|_| CustomSchemaError::AllocationFailed)?;
        // Safety: the allocation has the alignment and size of the header and all trailing data.
        let data = unsafe { std::alloc::alloc_zeroed(layout) };
        if data.is_null() {
            return Err(CustomSchemaError::AllocationFailed);
        }
        let info = Self { data, layout };
        let header = TRACE_EVENT_INFO {
            ProviderGuid: schema.key.provider,
            EventDescriptor: EVENT_DESCRIPTOR {
                Id: schema.key.id,
                Version: schema.key.version,
                Opcode: schema.key.opcode,
                Level: schema.key.level,
                ..Default::default()
            },
            ProviderNameOffset: provider_name,
            TaskNameOffset: task_name,
            OpcodeNameOffset: opcode_name,
            PropertyCount: schema.properties.len() as u32,
            TopLevelPropertyCount: schema.properties.len() as u32,
            ..Default::default()
        };
        // Safety: the header, property array and UTF-16 strings occupy disjoint allocated ranges.
        unsafe {
            std::ptr::write(data.cast::<TRACE_EVENT_INFO>(), header);
            for (index, (property, name)) in schema.properties.iter().zip(names).enumerate() {
                let (input, output, length) = property.kind.types();
                let raw = EVENT_PROPERTY_INFO {
                    NameOffset: name,
                    Anonymous1: EVENT_PROPERTY_INFO_0 {
                        nonStructType: EVENT_PROPERTY_INFO_0_0 {
                            InType: input as u16,
                            OutType: output as u16,
                            MapNameOffset: 0,
                        },
                    },
                    Anonymous2: EVENT_PROPERTY_INFO_1 { count: 1 },
                    Anonymous3: EVENT_PROPERTY_INFO_2 { length },
                    ..Default::default()
                };
                std::ptr::write_unaligned(
                    data.add(start + index * std::mem::size_of::<EVENT_PROPERTY_INFO>())
                        .cast(),
                    raw,
                );
            }
            std::ptr::copy_nonoverlapping(strings.as_ptr(), data.add(strings_start), strings.len());
        }
        Ok(info)
    }
}
