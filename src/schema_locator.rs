//! A way to cache and retrieve Schemas

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use windows::core::GUID;

use crate::native::etw_types::event_record::EventRecord;
use crate::native::tdh;
use crate::native::tdh::TraceEventInfo;
use crate::schema::{CustomSchema, CustomSchemaError, Schema};

/// Schema module errors
#[derive(Debug)]
pub enum SchemaError {
    /// Represents an internal [TdhNativeError]
    ///
    /// [TdhNativeError]: tdh::TdhNativeError
    TdhNativeError(tdh::TdhNativeError),
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TdhNativeError(error) => write!(f, "schema lookup failed: {error}"),
        }
    }
}

impl std::error::Error for SchemaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TdhNativeError(error) => Some(error),
        }
    }
}

impl From<tdh::TdhNativeError> for SchemaError {
    fn from(err: tdh::TdhNativeError) -> Self {
        SchemaError::TdhNativeError(err)
    }
}

pub(crate) type SchemaResult<T> = Result<T, SchemaError>;

/// A way to group events that share the same [`Schema`]
///
/// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor):
/// > For manifest-based ETW, the combination Provider.DecodeGuid + Event.Id + Event.Version should uniquely identify an event,
/// > i.e. all events with the same DecodeGuid, Id, and Version should have the same set of fields with no changes in field names, field types, or field ordering.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct SchemaKey {
    provider: GUID,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): A 16-bit number used to identify manifest-based events
    id: u16,
    /// From the [docs](https://docs.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor): An 8-bit number used to specify the version of a manifest-based event.
    // The version indicates a revision to the definition of an event with a particular Id.
    // All events with a given Id should have similar semantics, but a change in version
    // can be used to indicate a minor modification of the event details, e.g. a change to
    // the type of a field or the addition of a new field.
    version: u8,

    // TODO: not sure why these ones are required in a SchemaKey. If they are, document why.
    //       note that krabsetw also uses these fields (without an explanation)
    //       however, krabsetw's `schema::operator==` do not use them to compare schemas for equality.
    //       see https://github.com/microsoft/krabsetw/issues/195
    opcode: u8,
    level: u8,
    // TraceLogging metadata includes the event name and field layout. Share the allocation
    // between the cache key and the eviction queue.
    tracelogging_metadata: Option<Arc<[u8]>>,
}

impl SchemaKey {
    pub fn new(event: &EventRecord) -> Option<Self> {
        let metadata = match event.extended_data().iter().find(|item| item.is_tlg()) {
            Some(item) => Some(Arc::from(item.tracelogging_metadata()?)),
            None => None,
        };
        Some(SchemaKey {
            provider: event.provider_id(),
            id: event.event_id(),
            opcode: event.opcode(),
            version: event.version(),
            level: event.level(),
            tracelogging_metadata: metadata,
        })
    }
}

const MAX_TRACELOGGING_SCHEMAS: usize = 256;

struct SchemaCache {
    entries: HashMap<SchemaKey, Arc<Schema>>,
    custom: HashMap<SchemaKey, Arc<Schema>>,
    tracelogging_order: VecDeque<SchemaKey>,
    tracelogging_capacity: usize,
}

impl Default for SchemaCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            custom: HashMap::new(),
            tracelogging_order: VecDeque::new(),
            tracelogging_capacity: MAX_TRACELOGGING_SCHEMAS,
        }
    }
}

impl SchemaCache {
    fn get(&self, key: &SchemaKey) -> Option<&Arc<Schema>> {
        self.custom.get(key).or_else(|| self.entries.get(key))
    }

    // Called after a cache miss and successful schema resolution under the same lock.
    fn insert(&mut self, key: SchemaKey, schema: Arc<Schema>) {
        if key.tracelogging_metadata.is_some() {
            if self.tracelogging_order.len() == self.tracelogging_capacity {
                if let Some(oldest) = self.tracelogging_order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.tracelogging_order.push_back(key.clone());
        }
        self.entries.insert(key, schema);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Represents a cache of Schemas already located
///
/// This cache is implemented as a [HashMap] where the key is a combination of the following elements
/// of an [Event Record](https://docs.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_record)
/// * EventHeader.ProviderId
/// * EventHeader.EventDescriptor.Id
/// * EventHeader.EventDescriptor.Opcode
/// * EventHeader.EventDescriptor.Version
/// * EventHeader.EventDescriptor.Level
///
/// TraceLogging keys also include the full event metadata. Each locator retains up to 256
/// TraceLogging schemas and evicts the oldest inserted one when that limit is reached.
/// Schemas already returned to a caller remain usable, and other kinds of schemas do not
/// participate in this eviction policy.
///
/// Credits: [KrabsETW::schema_locator](https://github.com/microsoft/krabsetw/blob/master/krabs/krabs/schema_locator.hpp).
/// See also the code of `SchemaKey` for more info
#[derive(Default)]
pub struct SchemaLocator {
    schemas: Mutex<SchemaCache>,
}

impl std::fmt::Debug for SchemaLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaLocator")
            .field("len", &self.schemas.try_lock().map(|guard| guard.len()))
            .finish()
    }
}

impl SchemaLocator {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Register a schema for an exact event header identity.
    ///
    /// Registered schemas take precedence over cached or newly obtained TDH schemas.
    /// Embedded TraceLogging metadata is never overridden. Existing returned schemas
    /// remain valid. Register before processing events when possible.
    pub fn register_custom_schema(&self, schema: CustomSchema) -> Result<(), CustomSchemaError> {
        let identity = schema.key;
        let key = SchemaKey {
            provider: identity.provider,
            id: identity.id,
            version: identity.version,
            opcode: identity.opcode,
            level: identity.level,
            tracelogging_metadata: None,
        };
        let mut cache = self.schemas.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.custom.contains_key(&key) {
            return Err(CustomSchemaError::AlreadyRegistered);
        }
        let compiled = Arc::new(Schema::new_custom(&schema)?);
        cache.entries.remove(&key);
        cache.custom.insert(key, compiled);
        Ok(())
    }

    /// Retrieve the Schema of an ETW Event
    ///
    /// # Arguments
    /// * `event` - The [EventRecord] that's passed to the callback
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    /// };
    /// ```
    pub fn event_schema(&self, event: &EventRecord) -> SchemaResult<Arc<Schema>> {
        let Some(key) = SchemaKey::new(event) else {
            return Ok(Arc::new(Schema::new(TraceEventInfo::build_from_event(
                event,
            )?)));
        };

        let mut schemas = self.schemas.lock().unwrap_or_else(PoisonError::into_inner);
        match schemas.get(&key) {
            Some(s) => Ok(Arc::clone(s)),
            None => {
                let tei = TraceEventInfo::build_from_event(event)?;
                let new_schema = Arc::from(Schema::new(tei));
                schemas.insert(key, Arc::clone(&new_schema));
                Ok(new_schema)
            }
        }
    }
}

#[cfg(test)]
mod eviction_trace_test;

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::AssertUnwindSafe;
    use windows::Win32::System::Diagnostics::Etw::{EVENT_DESCRIPTOR, EVENT_HEADER, EVENT_RECORD};

    #[test]
    fn event_schema_recovers_poisoned_cache_lock() {
        let locator = SchemaLocator::new();
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = locator.schemas.lock().unwrap();
            panic!("poison the schema cache lock");
        }));
        assert!(locator.schemas.is_poisoned());

        // TDH has no schema for an empty record, so the lookup fails, but it must not panic.
        let record = EventRecord(EVENT_RECORD::default());
        assert!(locator.event_schema(&record).is_err());
    }

    fn process_start_record() -> EventRecord {
        // ProcessStart (event 1, version 0) from the Microsoft-Windows-Kernel-Process manifest,
        // which TDH resolves from the installed manifest without an ETW session.
        EventRecord(EVENT_RECORD {
            EventHeader: EVENT_HEADER {
                ProviderId: GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716),
                EventDescriptor: EVENT_DESCRIPTOR {
                    Id: 1,
                    Version: 0,
                    Opcode: 1,
                    Level: 4,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
    }

    #[test]
    fn cached_schema_survives_poisoned_cache_lock() {
        let record = process_start_record();
        let locator = SchemaLocator::new();
        let cached = locator.event_schema(&record).unwrap();

        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = locator.schemas.lock().unwrap();
            panic!("poison the schema cache lock");
        }));
        assert!(locator.schemas.is_poisoned());

        let after = locator.event_schema(&record).unwrap();
        assert!(Arc::ptr_eq(&cached, &after));
    }

    #[test]
    fn tracelogging_cache_evicts_oldest_without_evicting_manifest_schema() {
        let record = process_start_record();
        let locator = SchemaLocator::new();
        let manifest = locator.event_schema(&record).unwrap();
        let trace_key = |id: u16| {
            let mut key = SchemaKey::new(&record).unwrap();
            // These are cache keys only. TDH is not called with synthetic metadata.
            key.tracelogging_metadata = Some(id.to_le_bytes().as_slice().into());
            key
        };
        let schema = Arc::new(Schema::new(
            TraceEventInfo::build_from_event(&record).unwrap(),
        ));
        let mut cache = locator.schemas.lock().unwrap();
        for id in 0..=256 {
            cache.insert(trace_key(id), Arc::clone(&schema));
        }

        assert_eq!(
            cache.len(),
            257,
            "256 TraceLogging schemas plus one manifest schema"
        );
        assert!(cache.get(&trace_key(0)).is_none());
        let retained = Arc::clone(cache.get(&trace_key(1)).unwrap());
        assert!(cache.get(&trace_key(256)).is_some());

        cache.insert(trace_key(0), Arc::clone(&schema));
        assert_eq!(cache.len(), 257);
        assert!(cache.get(&trace_key(1)).is_none());
        assert!(cache.get(&trace_key(0)).is_some());
        assert!(Arc::ptr_eq(&retained, &schema));
        drop(cache);

        assert!(Arc::ptr_eq(
            &locator.event_schema(&record).unwrap(),
            &manifest
        ));
    }
}

#[cfg(test)]
mod malformed_tracelogging_metadata_tests {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_HEADER_EXTENDED_DATA_ITEM, EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL, EVENT_RECORD,
    };

    #[test]
    fn invalid_metadata_does_not_create_cache_key() {
        for (pointer, size) in [(0, 4), (1, 0)] {
            let mut item = EVENT_HEADER_EXTENDED_DATA_ITEM::default();
            item.ExtType = EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL as u16;
            item.DataPtr = pointer;
            item.DataSize = size;
            let mut record = EVENT_RECORD::default();
            record.ExtendedData = &mut item;
            record.ExtendedDataCount = 1;
            assert!(SchemaKey::new(&EventRecord(record)).is_none());
        }
    }
}
