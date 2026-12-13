//! ETW Event Schema and handler
//!
//! This module contains the means needed to interact with the Schema of an ETW event
use crate::native::etw_types::DecodingSource;
use crate::native::tdh::TraceEventInfo;
use crate::native::tdh_types::{Property, PropertyError, PropertyInfo};
use crate::parser::layout::EventLayout;
use once_cell::sync::OnceCell;
use windows::core::GUID;

/// A schema suitable for parsing a given kind of event.
///
/// It is usually retrieved from [`crate::schema_locator::SchemaLocator::event_schema`].
///
/// This structure is basically a wrapper over a [TraceEventInfo](https://docs.microsoft.com/en-us/windows/win32/api/tdh/ns-tdh-trace_event_info),
/// with a few info parsed (and cached) out of it
pub struct Schema {
    te_info: TraceEventInfo,
    cached_properties: OnceCell<Result<Vec<Property>, PropertyError>>,
    /// Parser layout derived from `cached_properties`, shared by every event of this type.
    layout: OnceCell<EventLayout>,
}

/// Failure to expose the metadata for an event schema.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SchemaMetadataError {
    /// The schema contains a property shape that the current parser does not support.
    UnsupportedType(&'static str),
}

impl std::fmt::Display for SchemaMetadataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedType(kind) => write!(f, "unsupported property type: {kind}"),
        }
    }
}
impl std::error::Error for SchemaMetadataError {}

/// Read-only metadata for one property, borrowed from its event schema.
#[derive(Clone, Copy, Debug)]
pub struct PropertyMetadata<'a> {
    property: &'a Property,
}

impl<'a> PropertyMetadata<'a> {
    /// Property name, suitable for passing to `Parser::try_parse`.
    pub fn name(&self) -> &'a str {
        &self.property.name
    }
    /// Original Windows `TDH_IN_TYPE` value, including unrecognized codes.
    pub fn input_type(&self) -> u16 {
        if let Some((input, _)) = self.property.raw_types {
            return input;
        }
        match self.property.info {
            PropertyInfo::Value { in_type, .. } | PropertyInfo::Array { in_type, .. } => {
                in_type as u16
            }
        }
    }
    /// Original Windows `TDH_OUT_TYPE` value, including unrecognized codes.
    pub fn output_type(&self) -> u16 {
        if let Some((_, output)) = self.property.raw_types {
            return output;
        }
        match self.property.info {
            PropertyInfo::Value { out_type, .. } | PropertyInfo::Array { out_type, .. } => {
                out_type as u16
            }
        }
    }
    /// Whether the existing parser classifies this property as an array.
    pub fn is_array(&self) -> bool {
        matches!(self.property.info, PropertyInfo::Array { .. })
    }
}
impl Schema {
    pub(crate) fn new(te_info: TraceEventInfo) -> Self {
        Schema {
            te_info,
            cached_properties: OnceCell::new(),
            layout: OnceCell::new(),
        }
    }

    /// The parser layout for [`Self::properties`], built on first use.
    pub(crate) fn layout(&self) -> &EventLayout {
        // Not `properties()`, which logs unsupported types each time it is called.
        self.layout
            .get_or_init(|| EventLayout::new(self.try_properties().unwrap_or(&[])))
    }

    /// Use the `decoding_source` function to obtain the [DecodingSource] from the `TRACE_EVENT_INFO`
    ///
    /// This getter returns the DecodingSource from the event, this value identifies the source used
    /// parse the event data
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;

    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let decoding_source = schema.decoding_source();
    /// };
    /// ```
    pub fn decoding_source(&self) -> DecodingSource {
        self.te_info.decoding_source()
    }

    /// Use the `provider_name` function to obtain the Provider name from the `TRACE_EVENT_INFO`
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let provider_name = schema.provider_name();
    /// };
    /// ```
    pub fn provider_name(&self) -> String {
        self.te_info.provider_name()
    }

    /// Use the `provider_guid` function to obtain the Provider GUID from the `TRACE_EVENT_INFO`
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let provider_guid = schema.provider_guid();
    /// };
    /// ```
    pub fn provider_guid(&self) -> GUID {
        self.te_info.provider_guid()
    }

    /// Use the `task_name` function to obtain the Task name from the `TRACE_EVENT_INFO`
    ///
    /// See: [TaskType](https://docs.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-tasktype-complextype)
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let task_name = schema.task_name();
    /// };
    /// ```
    pub fn task_name(&self) -> String {
        self.te_info.task_name()
    }

    /// Use the `opcode_name` function to obtain the Opcode name from the `TRACE_EVENT_INFO`
    ///
    /// See: [OpcodeType](https://docs.microsoft.com/en-us/windows/win32/wes/eventmanifestschema-opcodetype-complextype)
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let opcode_name = schema.opcode_name();
    /// };
    /// ```
    pub fn opcode_name(&self) -> String {
        self.te_info.opcode_name()
    }

    /// Parses the list of properties of the wrapped `TRACE_EVENT_INFO`
    ///
    /// This is parsed on first call, and cached for later use
    pub(crate) fn properties(&self) -> &[Property] {
        match self.try_properties() {
            Err(PropertyError::UnimplementedType(_)) => {
                log::error!("Unable to list properties: a type is not implemented");
                &[]
            }
            Ok(p) => p,
        }
    }

    /// List property metadata in schema order, borrowed from this schema.
    ///
    /// Returns an error if any property is a structure or has a custom schema,
    /// which the current parser does not support. A successful empty iterator
    /// therefore represents a schema without properties, not a hidden error.
    /// Type codes are preserved even when the parser does not recognize them.
    /// Metadata does not guarantee a type is parseable.
    pub fn property_metadata(
        &self,
    ) -> Result<impl ExactSizeIterator<Item = PropertyMetadata<'_>> + '_, SchemaMetadataError> {
        metadata_view(self.try_properties())
    }
    pub(crate) fn try_properties(&self) -> Result<&[Property], PropertyError> {
        let cache = self.cached_properties.get_or_init(|| {
            let mut cache = Vec::new();
            for property in self.te_info.properties() {
                cache.push(property?)
            }
            Ok(cache)
        });

        match cache {
            Err(e) => Err(e.clone()),
            Ok(cache) => Ok(cache.as_slice()),
        }
    }
}

fn metadata_view(
    properties: Result<&[Property], PropertyError>,
) -> Result<impl ExactSizeIterator<Item = PropertyMetadata<'_>> + '_, SchemaMetadataError> {
    properties
        .map(|properties| {
            properties
                .iter()
                .map(|property| PropertyMetadata { property })
        })
        .map_err(|error| match error {
            PropertyError::UnimplementedType(kind) => SchemaMetadataError::UnsupportedType(kind),
        })
}

impl PartialEq for Schema {
    fn eq(&self, other: &Self) -> bool {
        self.te_info.event_id() == other.te_info.event_id()
            && self.te_info.provider_guid() == other.te_info.provider_guid()
            && self.te_info.event_version() == other.te_info.event_version()
    }
}

impl Eq for Schema {}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use crate::native::tdh_types::{PropertyCount, PropertyLength, TdhInType, TdhOutType};

    #[test]
    fn empty_and_unsupported_metadata_are_distinct() {
        assert_eq!(metadata_view(Ok(&[])).unwrap().len(), 0);
        assert!(matches!(
            metadata_view(Err(PropertyError::UnimplementedType("structure"))),
            Err(SchemaMetadataError::UnsupportedType("structure"))
        ));
        assert!(matches!(
            metadata_view(Err(PropertyError::UnimplementedType("has custom schema"))),
            Err(SchemaMetadataError::UnsupportedType("has custom schema"))
        ));
    }

    #[test]
    fn metadata_preserves_order_types_and_array_shape() {
        let properties = [
            Property {
                name: "First".into(),
                flags: Default::default(),
                raw_types: None,
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeUInt32,
                    length: PropertyLength::Length(4),
                },
            },
            Property {
                name: "Second".into(),
                flags: Default::default(),
                raw_types: None,
                info: PropertyInfo::Array {
                    in_type: TdhInType::InTypeUInt16,
                    out_type: TdhOutType::OutTypeUInt16,
                    length: PropertyLength::Length(2),
                    count: PropertyCount::Count(2),
                },
            },
        ];
        let result: Vec<_> = metadata_view(Ok(&properties))
            .unwrap()
            .map(|p| (p.name(), p.input_type(), p.output_type(), p.is_array()))
            .collect();
        assert_eq!(result, [("First", 8, 8, false), ("Second", 6, 6, true)]);
    }
    #[test]
    fn metadata_preserves_unrecognized_tdh_codes_including_arrays() {
        use windows::Win32::System::Diagnostics::Etw::{
            EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0,
            EVENT_PROPERTY_INFO_1, EVENT_PROPERTY_INFO_2,
        };
        for count in [1, 2] {
            for (input, output) in [
                (0u16, 0u16),
                (8, 8),
                (0x7ffe, 8),
                (8, 0x7ffd),
                (0x7ffe, 0x7ffd),
            ] {
                let raw = EVENT_PROPERTY_INFO {
                    Anonymous1: EVENT_PROPERTY_INFO_0 {
                        nonStructType: EVENT_PROPERTY_INFO_0_0 {
                            InType: input,
                            OutType: output,
                            MapNameOffset: 0,
                        },
                    },
                    Anonymous2: EVENT_PROPERTY_INFO_1 { count },
                    Anonymous3: EVENT_PROPERTY_INFO_2 { length: 4 },
                    ..Default::default()
                };
                let property = Property::new("Field".into(), &raw).unwrap();
                let properties = [property];
                let metadata = metadata_view(Ok(&properties)).unwrap().next().unwrap();
                assert_eq!(
                    (
                        metadata.input_type(),
                        metadata.output_type(),
                        metadata.is_array()
                    ),
                    (input, output, count == 2)
                );
            }
        }
    }
}
