//! ETW Event Schema and handler
//!
//! This module contains the means needed to interact with the Schema of an ETW event
use crate::native::etw_types::DecodingSource;
use crate::native::tdh::TraceEventInfo;
use crate::native::tdh_types::{Property, PropertyError, PropertyInfo};
use crate::parser::layout::EventLayout;
use once_cell::sync::OnceCell;
use windows::core::GUID;

#[path = "schema/custom.rs"]
mod custom;
pub use custom::{CustomEventKey, CustomProperty, CustomSchema, CustomSchemaError, CustomType};

#[path = "schema/event_map.rs"]
mod event_map;
pub use event_map::{EventMap, EventMapEntry, EventMapError, EventMapKind, EventMapValue};

/// A schema suitable for parsing a given kind of event.
///
/// It is usually retrieved from [`crate::schema_locator::SchemaLocator::event_schema`].
///
/// This structure is basically a wrapper over a [TraceEventInfo](https://docs.microsoft.com/en-us/windows/win32/api/tdh/ns-tdh-trace_event_info),
/// with a few info parsed (and cached) out of it
pub struct Schema {
    te_info: TraceEventInfo,
    custom: bool,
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
    /// The requested path does not identify a structure.
    InvalidStructurePath,
}

impl std::fmt::Display for SchemaMetadataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedType(kind) => write!(f, "unsupported property type: {kind}"),
            Self::InvalidStructurePath => write!(f, "invalid structure path"),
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
    /// Original Windows `TDH_IN_TYPE` value, including unrecognized codes. Structures return zero.
    pub fn input_type(&self) -> u16 {
        if let Some((input, _)) = self.property.raw_types {
            return input;
        }
        match self.property.info {
            PropertyInfo::Struct { .. } => 0,
            PropertyInfo::Value { in_type, .. } | PropertyInfo::Array { in_type, .. } => {
                in_type as u16
            }
        }
    }
    /// Original Windows `TDH_OUT_TYPE` value, including unrecognized codes. Structures return zero.
    pub fn output_type(&self) -> u16 {
        if let Some((_, output)) = self.property.raw_types {
            return output;
        }
        match self.property.info {
            PropertyInfo::Struct { .. } => 0,
            PropertyInfo::Value { out_type, .. } | PropertyInfo::Array { out_type, .. } => {
                out_type as u16
            }
        }
    }
    /// Whether this property is a structure.
    pub fn is_struct(&self) -> bool {
        matches!(self.property.info, PropertyInfo::Struct { .. })
    }
    /// Whether the existing parser classifies this property as an array.
    pub fn is_array(&self) -> bool {
        matches!(
            self.property.info,
            PropertyInfo::Array { .. } | PropertyInfo::Struct { count: Some(_), .. }
        )
    }
}
impl Schema {
    pub(crate) fn new(te_info: TraceEventInfo) -> Self {
        Schema {
            te_info,
            custom: false,
            cached_properties: OnceCell::new(),
            layout: OnceCell::new(),
        }
    }

    pub(crate) fn new_custom(schema: &CustomSchema) -> Result<Self, CustomSchemaError> {
        let mut result = Self::new(TraceEventInfo::from_custom(schema)?);
        result.custom = true;
        Ok(result)
    }

    /// Whether this schema was explicitly registered instead of obtained from TDH.
    pub fn is_custom(&self) -> bool {
        self.custom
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
        if self.custom {
            DecodingSource::Custom
        } else {
            self.te_info.decoding_source()
        }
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

    /// Retrieve the TDH map for a top-level property, if it has one.
    ///
    /// The record must be the event from which this schema was obtained. Maps may
    /// be unavailable when the provider's manifest resources are not installed.
    /// Pattern maps are returned as metadata; their expressions are not evaluated.
    pub fn property_map(
        &self,
        record: &crate::EventRecord,
        name: &str,
    ) -> Result<Option<EventMap>, EventMapError> {
        let index = self
            .te_info
            .map_property_index(name)
            .map_err(EventMapError::Native)?
            .ok_or(EventMapError::PropertyNotFound)?;
        let map_name = self
            .te_info
            .property_map_name(index)
            .map_err(EventMapError::Native)?;
        let Some(map_name) = map_name else {
            return Ok(None);
        };
        let bytes = crate::native::tdh::event_map_bytes(record, &map_name)
            .map_err(EventMapError::Native)?;
        event_map::decode(&bytes).map(Some)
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

    /// List top-level property metadata in schema order, borrowed from this schema.
    ///
    /// Returns an error for unsupported custom schemas. A successful empty iterator
    /// represents a schema without top-level properties.
    /// Type codes are preserved even when the parser does not recognize them.
    /// Metadata does not guarantee a type is parseable.
    pub fn property_metadata(
        &self,
    ) -> Result<impl ExactSizeIterator<Item = PropertyMetadata<'_>> + '_, SchemaMetadataError> {
        metadata_view(self.try_properties())
    }
    /// List the members of a structure. Each path component names a structure,
    /// starting at the top level. Array indices are unnecessary for metadata.
    pub fn struct_member_metadata(
        &self,
        path: &[&str],
    ) -> Result<impl ExactSizeIterator<Item = PropertyMetadata<'_>> + '_, SchemaMetadataError> {
        if path.is_empty() {
            return Err(SchemaMetadataError::InvalidStructurePath);
        }
        let all = self.all_properties().map_err(|error| match error {
            PropertyError::UnimplementedType(kind) => SchemaMetadataError::UnsupportedType(kind),
        })?;
        let mut properties = self.try_properties().map_err(|error| match error {
            PropertyError::UnimplementedType(kind) => SchemaMetadataError::UnsupportedType(kind),
        })?;
        for name in path {
            let property = properties
                .iter()
                .find(|property| property.name == *name)
                .ok_or(SchemaMetadataError::InvalidStructurePath)?;
            let PropertyInfo::Struct { start, members, .. } = property.info else {
                return Err(SchemaMetadataError::InvalidStructurePath);
            };
            let start = usize::from(start);
            properties = all
                .get(start..start + usize::from(members))
                .ok_or(SchemaMetadataError::InvalidStructurePath)?;
        }
        metadata_view(Ok(properties))
    }

    pub(crate) fn try_properties(&self) -> Result<&[Property], PropertyError> {
        let all = self.all_properties()?;
        all.get(..self.te_info.top_level_property_count())
            .ok_or(PropertyError::UnimplementedType(
                "invalid top-level property count",
            ))
    }

    pub(crate) fn all_properties(&self) -> Result<&[Property], PropertyError> {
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

#[cfg(test)]
mod installed_map_tests {
    use super::*;
    use crate::native::tdh::TraceEventInfo;
    use crate::EventRecord;
    use windows::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_HEADER, EVENT_RECORD};

    #[test]
    #[ignore = "requires the installed Microsoft-Windows-DNS-Client manifest"]
    fn installed_dns_manifest_exposes_value_map() {
        // The manifest lookup uses only the provider and event descriptor.
        let record = EventRecord(EVENT_RECORD {
            EventHeader: EVENT_HEADER {
                ProviderId: GUID::from_u128(0x1c95_126e_7eea_49a9_a3fe_a378_b03d_db4d),
                EventDescriptor: EVENT_DESCRIPTOR {
                    Id: 1001,
                    Version: 0,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        });
        let schema = Schema::new(
            TraceEventInfo::build_from_event(&record).expect("installed DNS event schema"),
        );
        let map = schema
            .property_map(&record, "DynamicAddress")
            .expect("read TDH map")
            .expect("mapped property");
        assert_eq!(map.kind, EventMapKind::Value);
        assert!(map
            .entries
            .iter()
            .any(|entry| entry.value == EventMapValue::Integer(0) && !entry.label.is_empty()));
        assert!(map
            .entries
            .iter()
            .any(|entry| entry.value == EventMapValue::Integer(1) && !entry.label.is_empty()));
        assert!(schema
            .property_map(&record, "TotalServerCount")
            .expect("unmapped property")
            .is_none());
    }
}

#[cfg(test)]
#[path = "schema/custom_tests.rs"]
mod custom_tests;
