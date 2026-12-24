use super::{EventSerializer, EventSerializerOptions, HeaderSer};
use crate::schema::{CustomEventKey, CustomSchema, Schema};
use crate::{EventRecord, GUID};
use serde::ser::{Impossible, Serialize, SerializeStruct, Serializer};
use windows::Win32::System::Diagnostics::Etw::{EVENT_HEADER, EVENT_RECORD};

struct CountSerializer;
struct CountFields {
    expected: usize,
    actual: usize,
}

impl SerializeStruct for CountFields {
    type Ok = ();
    type Error = serde_json::Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        self.actual += 1;
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        if self.actual != self.expected {
            return Err(serde::ser::Error::custom(format!(
                "declared {}, wrote {}",
                self.expected, self.actual
            )));
        }
        Ok(())
    }
}

impl Serializer for CountSerializer {
    type Ok = ();
    type Error = serde_json::Error;
    type SerializeSeq = Impossible<(), Self::Error>;
    type SerializeTuple = Impossible<(), Self::Error>;
    type SerializeTupleStruct = Impossible<(), Self::Error>;
    type SerializeTupleVariant = Impossible<(), Self::Error>;
    type SerializeMap = Impossible<(), Self::Error>;
    type SerializeStruct = CountFields;
    type SerializeStructVariant = Impossible<(), Self::Error>;

    fn serialize_bool(self, _: bool) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_i8(self, _: i8) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_i16(self, _: i16) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_i32(self, _: i32) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_i64(self, _: i64) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_i128(self, _: i128) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_u8(self, _: u8) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_u16(self, _: u16) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_u32(self, _: u32) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_u64(self, _: u64) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_u128(self, _: u128) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_f32(self, _: f32) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_f64(self, _: f64) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_char(self, _: char) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_str(self, _: &str) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Self::Error> {
        Err(serde::ser::Error::custom("unexpected scalar"))
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected none"))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected some"))
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected unit"))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected unit struct"))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected variant"))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected newtype"))
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(serde::ser::Error::custom("unexpected variant"))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(serde::ser::Error::custom("unexpected sequence"))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(serde::ser::Error::custom("unexpected tuple"))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(serde::ser::Error::custom("unexpected tuple struct"))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(serde::ser::Error::custom("unexpected tuple variant"))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(serde::ser::Error::custom("unexpected map"))
    }
    fn serialize_struct(self, name: &'static str, len: usize) -> Result<CountFields, Self::Error> {
        if name != "Record" {
            return Err(serde::ser::Error::custom("unexpected struct"));
        }
        Ok(CountFields {
            expected: len,
            actual: 0,
        })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(serde::ser::Error::custom("unexpected struct variant"))
    }
}

#[test]
fn header_serializes_event_property_independently_of_flags() {
    let header = EVENT_HEADER {
        Flags: 0x40,
        EventProperty: 0x12,
        ..Default::default()
    };
    let value = serde_json::to_value(HeaderSer::new(&header)).unwrap();
    assert_eq!(value["Flags"], 0x40);
    assert_eq!(value["EventProperty"], 0x12);
}

#[test]
fn record_declares_only_fields_it_writes() {
    let definition = CustomSchema::new(
        CustomEventKey {
            provider: GUID::from_u128(0),
            id: 0,
            version: 0,
            opcode: 0,
            level: 0,
        },
        "test",
        "",
        "",
        vec![],
    )
    .unwrap();
    let schema = Schema::new_custom(&definition).unwrap();
    let record = EventRecord(EVENT_RECORD::default());
    for include_schema in [false, true] {
        for include_header in [false, true] {
            let options = EventSerializerOptions {
                include_schema,
                include_header,
                ..Default::default()
            };
            EventSerializer::new(&record, &schema, options)
                .serialize(CountSerializer)
                .unwrap();
        }
    }
}
