//! ETW Types Parser
//!
//! This module act as a helper to parse the Buffer from an ETW Event

use crate::native::etw_types::event_record::EventRecord;
use crate::native::sddl;
use crate::native::tdh;
use crate::native::tdh_types::{Property, PropertyInfo, PropertyLength, TdhInType, TdhOutType};
use crate::native::time::{FileTime, SystemTime};
use crate::property::PropertySlice;
use crate::schema::Schema;
use std::convert::TryInto;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use windows::core::GUID;
use windows::Win32::Globalization::{MultiByteToWideChar, CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};

#[path = "parser/structures.rs"]
mod structures;

#[path = "parser/layout.rs"]
pub(crate) mod layout;
use layout::EventLayout;

#[cfg(test)]
#[path = "parser/reversed_counted_tests.rs"]
mod reversed_counted_tests;

#[cfg(test)]
#[path = "parser/layout_tests.rs"]
mod layout_tests;

/// Parser module errors
#[derive(Debug)]
pub enum ParserError {
    /// No property has this name
    NotFound,
    /// An invalid type
    InvalidType,
    /// Error parsing
    ParseError,
    /// Length mismatch when parsing a type
    LengthMismatch,
    PropertyError(String),
    /// An error while transforming an Utf-8 buffer into String
    Utf8Error(std::str::Utf8Error),
    /// An error trying to get an slice as an array
    SliceError(std::array::TryFromSliceError),
    /// Represents an internal [SddlNativeError](crate::native::SddlNativeError)
    SddlNativeError(crate::native::SddlNativeError),
    /// Represents an internal [TdhNativeError](crate::native::TdhNativeError)
    TdhNativeError(crate::native::TdhNativeError),
}

impl std::error::Error for ParserError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Utf8Error(error) => Some(error),
            Self::SliceError(error) => Some(error),
            Self::SddlNativeError(error) => Some(error),
            Self::TdhNativeError(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::native::TdhNativeError> for ParserError {
    fn from(err: crate::native::TdhNativeError) -> Self {
        ParserError::TdhNativeError(err)
    }
}

impl From<crate::native::SddlNativeError> for ParserError {
    fn from(err: crate::native::SddlNativeError) -> Self {
        ParserError::SddlNativeError(err)
    }
}

impl From<std::str::Utf8Error> for ParserError {
    fn from(err: std::str::Utf8Error) -> Self {
        ParserError::Utf8Error(err)
    }
}

impl From<std::array::TryFromSliceError> for ParserError {
    fn from(err: std::array::TryFromSliceError) -> Self {
        ParserError::SliceError(err)
    }
}

impl std::fmt::Display for ParserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::InvalidType => write!(f, "invalid type"),
            Self::ParseError => write!(f, "parse error"),
            Self::LengthMismatch => write!(f, "length mismatch"),
            Self::PropertyError(s) => write!(f, "property error {}", s),
            Self::Utf8Error(e) => write!(f, "utf-8 error {}", e),
            Self::SliceError(e) => write!(f, "slice error {}", e),
            Self::SddlNativeError(e) => write!(f, "sddl native error {}", e),
            Self::TdhNativeError(e) => write!(f, "tdh native error {}", e),
        }
    }
}

type ParserResult<T> = Result<T, ParserError>;

/// How many walked offsets a [`ParseState`] holds before it has to allocate.
const INLINE_ENDS: usize = 16;

/// Per-event parsing state: the offsets this event has walked so far.
///
/// Properties before the layout's first payload-dependent property are located directly from
/// the layout. The rest are located by walking the payload forward on demand, from the last
/// property whose end is known. The walk is lazy: we only walk forward to the requested index,
/// avoiding overhead when only a subset of properties is needed.
#[derive(Default)]
struct ParseState {
    /// How many payload-dependent properties have a known end offset.
    resolved: usize,
    /// End offsets of the first [`INLINE_ENDS`] payload-dependent properties, in order. Each
    /// is also the start of the next one. Held inline for the common case so that constructing
    /// and using a parser does not allocate. `u16` is enough: the payload length is a `u16`.
    inline_ends: [u16; INLINE_ENDS],
    /// End offsets of any further payload-dependent properties, continuing `inline_ends`.
    spill_ends: Vec<u16>,
}

impl ParseState {
    fn end(&self, slot: usize) -> usize {
        usize::from(match slot.checked_sub(INLINE_ENDS) {
            None => self.inline_ends[slot],
            Some(spill) => self.spill_ends[spill],
        })
    }

    /// Start offset of the `slot`-th payload-dependent property, whose first one starts at `base`.
    fn start(&self, slot: usize, base: usize) -> usize {
        match slot.checked_sub(1) {
            None => base,
            Some(previous) => self.end(previous),
        }
    }

    fn push_end(&mut self, end: u16) {
        if self.resolved < INLINE_ENDS {
            self.inline_ends[self.resolved] = end;
        } else {
            self.spill_ends.push(end);
        }
        // Only counted once stored, so a panic above leaves the state consistent.
        self.resolved += 1;
    }
}

/// Represents a Parser
///
/// This structure provides a way to parse an ETW event (= extract its properties).
/// Because properties may have variable length (e.g. strings), a `Parser` is only suited to a single [`EventRecord`]
///
/// # Example
/// ```
/// # use ferrisetw::EventRecord;
/// # use ferrisetw::schema_locator::SchemaLocator;
/// # use ferrisetw::parser::Parser;
/// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
///     let schema = schema_locator.event_schema(record).unwrap();
///     let parser = Parser::create(record, &schema);
///
///     // There are several ways to define the type requested for `try_parse`
///     // It is possible to use type inference...
///     let property1: Option<String> = parser.try_parse("PropertyName").ok();
///
///     // ...or to use the turbofish operator
///     match parser.try_parse::<u32>("OtherPropertyName") {
///         Ok(_) => println!("OtherPropertyName is a valid u32"),
///         Err(_) => println!("OtherPropertyName is invalid"),
///     }
/// };
/// ```
#[allow(dead_code)]
pub struct Parser<'schema, 'record> {
    properties: &'schema [Property],
    all_properties: &'schema [Property],
    single_property: Option<PropertySlice<'schema, 'record>>,
    pub(crate) record: &'record EventRecord,
    /// Layout cached by the schema.
    layout: &'schema EventLayout,
    cache: Mutex<ParseState>,
}

impl<'schema, 'record> Parser<'schema, 'record> {
    /// Use the `create` function to create an instance of a Parser
    ///
    /// # Arguments
    /// * `schema` - The [Schema] from the ETW Event we want to parse
    ///
    /// # Example
    /// ```
    /// # use ferrisetw::EventRecord;
    /// # use ferrisetw::schema_locator::SchemaLocator;
    /// # use ferrisetw::parser::Parser;
    /// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
    ///     let schema = schema_locator.event_schema(record).unwrap();
    ///     let parser = Parser::create(record, &schema);
    /// };
    /// ```
    pub fn create(event_record: &'record EventRecord, schema: &'schema Schema) -> Self {
        Parser {
            record: event_record,
            properties: schema.properties(),
            all_properties: schema.all_properties().unwrap_or(&[]),
            single_property: None,
            layout: schema.layout(),
            cache: Mutex::new(ParseState::default()),
        }
    }

    /// A parser for `properties` without a [`Schema`], for tests. `layout` must be built from
    /// `properties`.
    #[cfg(test)]
    pub(crate) fn with_layout(
        event_record: &'record EventRecord,
        properties: &'schema [Property],
        layout: &'schema EventLayout,
    ) -> Self {
        Parser {
            record: event_record,
            properties,
            all_properties: properties,
            single_property: None,
            layout,
            cache: Mutex::new(ParseState::default()),
        }
    }

    fn find_property_size(
        &self,
        property: &Property,
        remaining_user_buffer: &[u8],
    ) -> ParserResult<usize> {
        // The regular case, where the size is in the schema. Pointer sizes come from the
        // header flags.
        if let Some(size) = layout::fixed_property_size(property, self.record.pointer_size()) {
            return Ok(size);
        }

        // Otherwise we'll have to ask TDH for the right length. This includes lengths and
        // counts that refer to another field, e.g.: the WinInet provider manifest has fields
        // such as `<data name="Verb" inType="win:AnsiString" length="_VerbLength"/>`.
        // TODO optimize to cache that lookup. The problem is that this is called under an
        // exclusive mutex, so attempting to extract and cache a related property would deadlock.
        //
        // However, before doing so, the following _very_ common property types without a
        // length can be short-circuited to prevent the expensive call.
        // (that's taken from krabsetw)
        if let PropertyInfo::Value {
            in_type,
            length: PropertyLength::Length(0),
            ..
        } = property.info
        {
            match in_type {
                TdhInType::InTypeAnsiString => {
                    return remaining_user_buffer
                        .iter()
                        .position(|byte| *byte == 0)
                        .map(|position| position + 1)
                        .ok_or_else(|| {
                            ParserError::PropertyError("unterminated ANSI string".into())
                        });
                }
                TdhInType::InTypeUnicodeString => {
                    return remaining_user_buffer
                        .chunks_exact(2)
                        .position(|bytes| bytes[0] == 0 && bytes[1] == 0)
                        .map(|position| (position + 1) * 2)
                        .ok_or_else(|| {
                            ParserError::PropertyError("unterminated UTF-16 string".into())
                        });
                }
                _ => (),
            }
        }

        Ok(tdh::property_size(self.record, &property.name)? as usize)
    }

    fn find_property(&self, name: &str) -> ParserResult<PropertySlice<'schema, 'record>> {
        if let Some(property) = self.single_property {
            return if property.property.name == name {
                Ok(property)
            } else {
                Err(ParserError::NotFound)
            };
        }
        // Resolve the name to the index of the first property with that name.
        let index = self.layout.find(name).ok_or(ParserError::NotFound)?;

        let buffer = self.record.user_buffer();
        let pointer_size = self.record.pointer_size();
        let out_of_bounds =
            || ParserError::PropertyError("Property length out of buffer bounds".to_owned());

        // Fast path: every property before the first payload-dependent one has a start and
        // size that are fixed by the schema. No per-event state is needed.
        let first_dynamic = self.layout.first_dynamic(pointer_size);
        if index < first_dynamic {
            let start = self.layout.fixed_offset(index, pointer_size);
            let end = self.layout.fixed_offset(index + 1, pointer_size);
            // Offsets are cumulative, so this also covers every property before this one.
            return Ok(PropertySlice {
                property: &self.properties[index],
                buffer: buffer.get(start..end).ok_or_else(out_of_bounds)?,
            });
        }
        let base = self.layout.fixed_offset(first_dynamic, pointer_size);

        // Slow path: walk the payload forward from the last property whose end is known.
        //
        // A poisoned cache is safe to reuse: a walked offset is only counted in `resolved` once
        // it is stored, after every fallible step for that property. A panic while the lock is
        // held therefore leaves `resolved` offsets that all describe the user buffer.
        let mut state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = index - first_dynamic;
        while state.resolved <= slot {
            let start = state.start(state.resolved, base);
            // A fixed-size prefix that overruns the payload means the payload-dependent
            // properties can't be located.
            let remaining = buffer.get(start..).ok_or_else(out_of_bounds)?;
            let property = &self.properties[first_dynamic + state.resolved];
            let size = self.find_property_size(property, remaining)?;
            if size > remaining.len() {
                return Err(out_of_bounds());
            }
            // Within the payload, whose length is a `u16`, so this can't fail.
            let end = <u16 as std::convert::TryFrom<usize>>::try_from(start + size)
                .map_err(|_| out_of_bounds())?;
            state.push_end(end);
        }

        Ok(PropertySlice {
            property: &self.properties[index],
            buffer: &buffer[state.start(slot, base)..state.end(slot)],
        })
    }

    #[cfg(feature = "serde")]
    pub(crate) fn array_bytes(&self, name: &str) -> ParserResult<&'record [u8]> {
        let property = self.find_property(name)?;
        match property.property.info {
            PropertyInfo::Array { .. } => Ok(property.buffer),
            _ => Err(ParserError::InvalidType),
        }
    }

    /// Return a property from the event, or an error in case the parsing failed.
    ///
    /// You must explicitly define `T`, the type you want to parse the property into.<br/>
    /// In case this type is not compatible with the ETW type, [`ParserError::InvalidType`] is returned.
    ///
    /// Numeric values and arrays must use the corresponding TDH input type. Hexadecimal integer
    /// input types support both signed and unsigned integers of the same width. Pointer input types
    /// support an unsigned integer matching the pointer size recorded in the event header. The
    /// output type describes presentation and does not change the underlying numeric representation.
    /// [`Pointer`] also accepts hexadecimal pointer representations, provided the event and host
    /// pointer widths can represent the value.
    pub fn try_parse<T>(&self, name: &str) -> ParserResult<T>
    where
        Parser<'schema, 'record>: private::TryParse<T>,
    {
        use crate::parser::private::TryParse;
        self.try_parse_impl(name)
    }
}

mod private {
    use super::*;

    /// Trait to try and parse a type
    ///
    /// This trait has to be implemented in order to be able to parse a type we want to retrieve from
    /// within an Event.
    ///
    /// An implementation for most of the Primitive Types is created by using a Macro, any other needed type
    /// requires this trait to be implemented
    pub trait TryParse<T> {
        /// Implement the `try_parse` function to provide a way to Parse `T` from an ETW event or
        /// return an Error in case the type `T` can't be parsed
        ///
        /// # Arguments
        /// * `name` - Name of the property to be found in the Schema
        fn try_parse_impl(&self, name: &str) -> Result<T, ParserError>;
    }
}

// Pointer and hexadecimal representations are also used by the serializer.
fn primitive_type_matches(
    in_type: TdhInType,
    expected: TdhInType,
    size: usize,
    record: &EventRecord,
) -> bool {
    in_type == expected
        || (in_type == TdhInType::InTypePointer
            && (expected == TdhInType::InTypeUInt32 || expected == TdhInType::InTypeUInt64)
            && size == record.pointer_size())
        || (in_type == TdhInType::InTypeHexInt32
            && (expected == TdhInType::InTypeInt32 || expected == TdhInType::InTypeUInt32))
        || (in_type == TdhInType::InTypeHexInt64
            && (expected == TdhInType::InTypeInt64 || expected == TdhInType::InTypeUInt64))
}
macro_rules! impl_try_parse_primitive {
    ($T:ident, $expected:ident) => {
        impl private::TryParse<$T> for Parser<'_, '_> {
            fn try_parse_impl(&self, name: &str) -> ParserResult<$T> {
                let prop_slice = self.find_property(name)?;

                match prop_slice.property.info {
                    PropertyInfo::Value { in_type, .. } => {
                        if !primitive_type_matches(
                            in_type,
                            TdhInType::$expected,
                            std::mem::size_of::<$T>(),
                            self.record,
                        ) {
                            return Err(ParserError::InvalidType);
                        }
                        if std::mem::size_of::<$T>() != prop_slice.buffer.len() {
                            return Err(ParserError::LengthMismatch);
                        }
                        Ok($T::from_ne_bytes(prop_slice.buffer.try_into()?))
                    }
                    _ => Err(ParserError::InvalidType),
                }
            }
        }
    };
}

macro_rules! impl_try_parse_primitive_array {
    ($T:ident, $expected:ident) => {
        impl<'schema, 'record> private::TryParse<&'record [$T]> for Parser<'schema, 'record> {
            fn try_parse_impl(&self, name: &str) -> ParserResult<&'record [$T]> {
                let prop_slice = self.find_property(name)?;

                match prop_slice.property.info {
                    PropertyInfo::Array { in_type, .. } => {
                        if !primitive_type_matches(
                            in_type,
                            TdhInType::$expected,
                            std::mem::size_of::<$T>(),
                            self.record,
                        ) {
                            return Err(ParserError::InvalidType);
                        }

                        // This property type has not been tested yet as I don't have a
                        // provider that uses it. It's possible that the buffer is not
                        // aligned correctly, which would cause this to fail.
                        let size = std::mem::size_of::<$T>();
                        let align = std::mem::align_of::<$T>();

                        if prop_slice.buffer.len() % size != 0 {
                            return Err(ParserError::LengthMismatch);
                        }

                        let count = prop_slice.buffer.len() / size;

                        if prop_slice.buffer.as_ptr() as usize % align != 0 {
                            return Err(ParserError::PropertyError(
                                "buffer alignment mismatch".into(),
                            ));
                        }

                        if size.checked_mul(count).is_none() || (size * count) > isize::MAX as usize
                        {
                            return Err(ParserError::PropertyError("size overflow".into()));
                        }

                        let slice = unsafe {
                            std::slice::from_raw_parts(
                                prop_slice.buffer.as_ptr() as *const $T,
                                count,
                            )
                        };

                        Ok(slice)
                    }
                    _ => Err(ParserError::InvalidType),
                }
            }
        }
    };
}

impl_try_parse_primitive!(u8, InTypeUInt8);
impl_try_parse_primitive!(i8, InTypeInt8);
impl_try_parse_primitive!(u16, InTypeUInt16);
impl_try_parse_primitive!(i16, InTypeInt16);
impl_try_parse_primitive!(u32, InTypeUInt32);
impl_try_parse_primitive!(i32, InTypeInt32);
impl_try_parse_primitive!(u64, InTypeUInt64);
impl_try_parse_primitive!(i64, InTypeInt64);
impl_try_parse_primitive!(f32, InTypeFloat);
impl_try_parse_primitive!(f64, InTypeDouble);

impl_try_parse_primitive_array!(u16, InTypeUInt16);
impl_try_parse_primitive_array!(i16, InTypeInt16);
impl_try_parse_primitive_array!(u32, InTypeUInt32);
impl_try_parse_primitive_array!(i32, InTypeInt32);
impl_try_parse_primitive_array!(u64, InTypeUInt64);
impl_try_parse_primitive_array!(i64, InTypeInt64);
// Owned arrays allow structure members returned by TDH to be decoded without
// relying on the alignment or lifetime of the temporary property buffer.
macro_rules! impl_try_parse_owned_primitive_array {
    ($T:ident, $expected:ident) => {
        impl private::TryParse<Vec<$T>> for Parser<'_, '_> {
            fn try_parse_impl(&self, name: &str) -> ParserResult<Vec<$T>> {
                let property = self.find_property(name)?;
                match property.property.info {
                    PropertyInfo::Array { in_type, .. }
                        if primitive_type_matches(
                            in_type,
                            TdhInType::$expected,
                            std::mem::size_of::<$T>(),
                            self.record,
                        ) =>
                    {
                        let mut chunks = property.buffer.chunks_exact(std::mem::size_of::<$T>());
                        let values = chunks
                            .by_ref()
                            .map(|chunk| {
                                let mut bytes = [0; std::mem::size_of::<$T>()];
                                bytes.copy_from_slice(chunk);
                                <$T>::from_le_bytes(bytes)
                            })
                            .collect();
                        if !chunks.remainder().is_empty() {
                            return Err(ParserError::LengthMismatch);
                        }
                        Ok(values)
                    }
                    _ => Err(ParserError::InvalidType),
                }
            }
        }
    };
}

impl_try_parse_owned_primitive_array!(u16, InTypeUInt16);
impl_try_parse_owned_primitive_array!(i16, InTypeInt16);
impl_try_parse_owned_primitive_array!(u32, InTypeUInt32);
impl_try_parse_owned_primitive_array!(i32, InTypeInt32);
impl_try_parse_owned_primitive_array!(u64, InTypeUInt64);
impl_try_parse_owned_primitive_array!(i64, InTypeInt64);

/// The `String` impl of the `TryParse` trait should be used to retrieve the following [TdhInTypes]:
///
/// * InTypeUnicodeString
/// * InTypeAnsiString
/// * InTypeCountedString
/// * InTypeGuid
///
/// On success a `String` with the with the data from the `name` property will be returned
///
/// # Arguments
/// * `name` - Name of the property to be found in the Schema
///
/// # Example
/// ```
/// # use ferrisetw::EventRecord;
/// # use ferrisetw::schema_locator::SchemaLocator;
/// # use ferrisetw::parser::Parser;
/// let my_callback = |record: &EventRecord, schema_locator: &SchemaLocator| {
///     let schema = schema_locator.event_schema(record).unwrap();
///     let parser = Parser::create(record, &schema);
///     let image_name: String = parser.try_parse("ImageName").unwrap();
/// };
/// ```
///
/// [TdhInTypes]: TdhInType
impl private::TryParse<String> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<String> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value {
                in_type, out_type, ..
            } => match in_type {
                TdhInType::InTypeUnicodeString => {
                    if prop_slice.buffer.len() % 2 != 0 {
                        return Err(ParserError::PropertyError(
                            "odd length in bytes for a wide string".into(),
                        ));
                    }

                    // std::slice::from_raw_parts requires a pointer to be aligned, but we can't
                    // guarantee that the buffer is aligned. In testing, I found that the buffer
                    // is in fact never aligned appropriately, so a cheap workaround is to copy
                    // the buffer into a new Vec<u16> and use that as the source for the slice
                    // until we can find a better solution.
                    let mut aligned_buffer = Vec::with_capacity(prop_slice.buffer.len() / 2);
                    for chunk in prop_slice.buffer.chunks_exact(2) {
                        let part = u16::from_ne_bytes([chunk[0], chunk[1]]);
                        aligned_buffer.push(part);
                    }

                    let mut wide = aligned_buffer.as_slice();

                    match wide.last() {
                        // remove the null terminator from the slice
                        Some(c) if c == &0 => wide = &wide[..wide.len() - 1],
                        _ => (),
                    }

                    // Decode UTF-16 to String
                    Ok(widestring::decode_utf16_lossy(wide.iter().copied()).collect::<String>())
                }
                TdhInType::InTypeAnsiString => {
                    let string = std::str::from_utf8(prop_slice.buffer)?;
                    Ok(string.trim_matches(char::default()).to_string())
                }
                TdhInType::InTypeSid => parse_sid(prop_slice.buffer),
                TdhInType::InTypeWbemSid => {
                    let flags = self.record.event_flags();
                    let pointer_size = if flags & 0x20 != 0 {
                        4
                    } else if flags & 0x40 != 0 {
                        8
                    } else {
                        std::mem::size_of::<usize>()
                    };
                    let sid = prop_slice
                        .buffer
                        .get(pointer_size * 2..)
                        .ok_or(ParserError::LengthMismatch)?;
                    parse_sid(sid)
                }
                TdhInType::InTypeCountedString => parse_counted_utf16(prop_slice.buffer, false),
                TdhInType::InTypeReversedCountedString => {
                    parse_counted_utf16(prop_slice.buffer, true)
                }
                TdhInType::InTypeReversedCountedAnsiString => {
                    parse_reversed_counted_ansi(prop_slice.buffer, out_type)
                }
                TdhInType::InTypeCountedAnsiString => {
                    if prop_slice.buffer.len() < 2 {
                        return Err(ParserError::PropertyError(
                            "counted ANSI string does not have length".into(),
                        ));
                    }
                    let str_length = u16::from_le_bytes(
                        prop_slice.buffer[..std::mem::size_of::<u16>()]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    if prop_slice.buffer[std::mem::size_of::<u16>()..].len() < str_length {
                        return Err(ParserError::PropertyError(
                            "invalid counted ANSI string length".into(),
                        ));
                    }
                    let string = std::str::from_utf8(
                        &prop_slice.buffer
                            [std::mem::size_of::<u16>()..std::mem::size_of::<u16>() + str_length],
                    )?;
                    Ok(string.to_string())
                }
                _ => Err(ParserError::InvalidType),
            },
            _ => Err(ParserError::InvalidType),
        }
    }
}

/// Decodes a TDH counted UTF-16 string. The byte count is little-endian for ordinary
/// types and big-endian for reversed types; the text is UTF-16LE in both cases.
/// Anything after the counted bytes is ignored.
fn parse_counted_utf16(data: &[u8], reversed: bool) -> ParserResult<String> {
    if data.len() < 2 {
        return Err(ParserError::PropertyError(
            "counted string does not have length".into(),
        ));
    }
    let (prefix, rest) = data.split_at(2);
    let count = [prefix[0], prefix[1]];
    let byte_len = usize::from(if reversed {
        u16::from_be_bytes(count)
    } else {
        u16::from_le_bytes(count)
    });
    if byte_len % 2 != 0 {
        return Err(ParserError::PropertyError(
            "UTF-16 counted string length is not even".into(),
        ));
    }
    let bytes = rest
        .get(..byte_len)
        .ok_or_else(|| ParserError::PropertyError("invalid counted string length".into()))?;

    // The event buffer can be unaligned, so code units are assembled from bytes rather than
    // reinterpreting the buffer as `[u16]`.
    let units = (0..byte_len)
        .step_by(2)
        .map(|i| u16::from_le_bytes([bytes[i], bytes[i + 1]]));
    Ok(widestring::decode_utf16_lossy(units).collect())
}

/// WBEM reversed counted ANSI: big-endian byte count followed by that many bytes.
/// XML, JSON and UTF-8 output types are UTF-8; other output types use the decoding
/// machine's ANSI code page because the event does not identify its original code page.
fn parse_reversed_counted_ansi(data: &[u8], out_type: TdhOutType) -> ParserResult<String> {
    let prefix = data.get(..2).ok_or_else(|| {
        ParserError::PropertyError("counted ANSI string does not have length".into())
    })?;
    let length = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
    let bytes = data
        .get(2..2 + length)
        .ok_or_else(|| ParserError::PropertyError("invalid counted ANSI string length".into()))?;
    if matches!(
        out_type,
        TdhOutType::OutTypeUtf8 | TdhOutType::OutTypeJson | TdhOutType::OutTypeXml
    ) {
        return Ok(std::str::from_utf8(bytes)?.to_owned());
    }
    if bytes.is_empty() {
        return Ok(String::new());
    }
    // SAFETY: input is a valid bounded slice and the first call only queries the required length.
    let length =
        unsafe { MultiByteToWideChar(CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
    if length == 0 {
        return Err(ParserError::PropertyError(format!(
            "ANSI conversion failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut wide = vec![0u16; length as usize];
    // SAFETY: `wide` has the size returned by the preceding call and both slices are valid.
    let written = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        )
    };
    if written == 0 {
        return Err(ParserError::PropertyError(format!(
            "ANSI conversion failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    wide.truncate(written as usize);
    Ok(String::from_utf16_lossy(&wide))
}

fn parse_sid(data: &[u8]) -> ParserResult<String> {
    let header = data
        .get(..sddl::SID_HEADER_SIZE)
        .ok_or(ParserError::LengthMismatch)?;
    let length = sddl::SID_HEADER_SIZE + usize::from(header[1]) * 4;
    // A property may be longer than the SID it holds; never read past the property.
    let sid = data.get(..length).ok_or(ParserError::LengthMismatch)?;
    Ok(sddl::sid_to_string(sid)?)
}

impl private::TryParse<GUID> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> Result<GUID, ParserError> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeGuid {
                    return Err(ParserError::InvalidType);
                }

                if prop_slice.buffer.len() != 16 {
                    return Err(ParserError::LengthMismatch);
                }

                Ok(GUID {
                    data1: u32::from_le_bytes(prop_slice.buffer[0..4].try_into()?),
                    data2: u16::from_le_bytes(prop_slice.buffer[4..6].try_into()?),
                    data3: u16::from_le_bytes(prop_slice.buffer[6..8].try_into()?),
                    data4: prop_slice.buffer[8..].try_into()?,
                })
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<IpAddr> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<IpAddr> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { out_type, .. } => {
                if out_type != TdhOutType::OutTypeIpv4 && out_type != TdhOutType::OutTypeIpv6 {
                    return Err(ParserError::InvalidType);
                }

                // Hardcoded values for now
                let res = match prop_slice.buffer.len() {
                    16 => {
                        let tmp: [u8; 16] = prop_slice.buffer.try_into()?;
                        IpAddr::V6(Ipv6Addr::from(tmp))
                    }
                    4 => {
                        let tmp: [u8; 4] = prop_slice.buffer.try_into()?;
                        IpAddr::V4(Ipv4Addr::from(tmp))
                    }
                    _ => return Err(ParserError::LengthMismatch),
                };

                Ok(res)
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<bool> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<bool> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeBoolean {
                    return Err(ParserError::InvalidType);
                }

                match prop_slice.buffer.len() {
                    1 => Ok(prop_slice.buffer[0] != 0),
                    4 => Ok(u32::from_ne_bytes(prop_slice.buffer.try_into()?) != 0),
                    8 => Ok(u64::from_ne_bytes(prop_slice.buffer.try_into()?) != 0),
                    _ => Err(ParserError::LengthMismatch),
                }
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<FileTime> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<FileTime> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeFileTime {
                    return Err(ParserError::InvalidType);
                }

                Ok(FileTime::from_slice(prop_slice.buffer.try_into()?))
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

impl private::TryParse<SystemTime> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<SystemTime> {
        let prop_slice = self.find_property(name)?;

        match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => {
                if in_type != TdhInType::InTypeSystemTime {
                    return Err(ParserError::InvalidType);
                }

                Ok(SystemTime::from_slice(prop_slice.buffer.try_into()?))
            }
            _ => Err(ParserError::InvalidType),
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct Pointer(usize);

impl std::ops::Deref for Pointer {
    type Target = usize;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Pointer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::fmt::LowerHex for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::LowerHex::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl std::fmt::UpperHex for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::UpperHex::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl std::fmt::Display for Pointer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let val = self.0;

        std::fmt::Display::fmt(&val, f) // delegate to u32/u64 implementation
    }
}

impl private::TryParse<Pointer> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> ParserResult<Pointer> {
        let prop_slice = self.find_property(name)?;

        let in_type = match prop_slice.property.info {
            PropertyInfo::Value { in_type, .. } => in_type,
            _ => return Err(ParserError::InvalidType),
        };
        let pointer_size = self.record.pointer_size();
        let compatible = match in_type {
            TdhInType::InTypePointer => true,
            TdhInType::InTypeHexInt32 => pointer_size == 4,
            TdhInType::InTypeHexInt64 => pointer_size == 8,
            _ => false,
        };
        if !compatible {
            return Err(ParserError::InvalidType);
        }
        if prop_slice.buffer.len() != pointer_size {
            return Err(ParserError::LengthMismatch);
        }
        let value = match pointer_size {
            4 => u64::from(u32::from_ne_bytes(prop_slice.buffer.try_into()?)),
            8 => u64::from_ne_bytes(prop_slice.buffer.try_into()?),
            _ => return Err(ParserError::LengthMismatch),
        };
        let value = <usize as std::convert::TryFrom<u64>>::try_from(value)
            .map_err(|_| ParserError::PropertyError("pointer value exceeds host width".into()))?;
        Ok(Pointer(value))
    }
}

impl private::TryParse<Vec<u8>> for Parser<'_, '_> {
    fn try_parse_impl(&self, name: &str) -> Result<Vec<u8>, ParserError> {
        let prop_slice = self.find_property(name)?;
        Ok(prop_slice.buffer.to_vec())
    }
}

// TODO: Implement SocketAddress
// TODO: Study if we can use primitive types for HexInt64, HexInt32 and Pointer

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    fn parse_sid_property(data: &[u8], in_type: TdhInType, flags: u16) -> ParserResult<String> {
        let mut raw_record = EVENT_RECORD::default();
        raw_record.UserData = data.as_ptr() as *const _ as *mut _;
        raw_record.UserDataLength = data.len() as u16;
        raw_record.EventHeader.Flags = flags;
        let record = EventRecord(raw_record);
        let property = Property {
            name: "Sid".to_owned(),
            flags: Default::default(),
            raw_types: None,
            info: PropertyInfo::Value {
                in_type,
                out_type: TdhOutType::default(),
                length: PropertyLength::Length(data.len() as u16),
            },
        };
        let layout = EventLayout::new(std::slice::from_ref(&property));
        let parser = Parser::with_layout(&record, std::slice::from_ref(&property), &layout);
        parser.try_parse::<String>("Sid")
    }

    #[test]
    fn wbem_sid_uses_event_pointer_width() {
        let sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        for (flags, prefix) in [(0x20, 8), (0x40, 16)] {
            let mut data = vec![0; prefix];
            data.extend_from_slice(&sid);
            assert_eq!(
                parse_sid_property(&data, TdhInType::InTypeWbemSid, flags).unwrap(),
                "S-1-5-32-544"
            );
        }
    }

    #[test]
    fn wbem_sid_rejects_truncated_sid() {
        let sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        for (flags, prefix) in [(0x20, 8), (0x40, 16)] {
            for len in 0..sid.len() {
                let mut data = vec![0; prefix];
                data.extend_from_slice(&sid[..len]);
                assert!(parse_sid_property(&data, TdhInType::InTypeWbemSid, flags).is_err());
            }
        }
    }

    #[test]
    fn wbem_sid_rejects_truncated_prefix() {
        for (flags, prefix) in [(0x20, 8), (0x40, 16)] {
            for len in 1..prefix {
                let data = vec![0; len];
                assert!(matches!(
                    parse_sid_property(&data, TdhInType::InTypeWbemSid, flags),
                    Err(ParserError::LengthMismatch)
                ));
            }
        }
    }

    #[test]
    fn sid_rejects_truncated_subauthorities() {
        let sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        for len in 1..sid.len() {
            assert!(parse_sid_property(&sid[..len], TdhInType::InTypeSid, 0).is_err());
        }
        assert_eq!(
            parse_sid_property(&sid, TdhInType::InTypeSid, 0).unwrap(),
            "S-1-5-32-544"
        );
    }

    #[test]
    fn sid_ignores_bytes_after_the_sid() {
        let mut data = vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        data.extend_from_slice(&[0xFF; 7]);
        assert_eq!(
            parse_sid_property(&data, TdhInType::InTypeSid, 0).unwrap(),
            "S-1-5-32-544"
        );
    }

    #[test]
    fn sid_rejects_invalid_revision() {
        let sid = [2, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0];
        match parse_sid_property(&sid, TdhInType::InTypeSid, 0) {
            Err(ParserError::SddlNativeError(crate::native::SddlNativeError::IoError(e))) => {
                assert_eq!(
                    e.raw_os_error(),
                    Some(windows::Win32::Foundation::ERROR_INVALID_SID.0 as i32)
                )
            }
            other => panic!("expected ERROR_INVALID_SID, got {:?}", other),
        }
    }

    fn with_guid_parser(data: &[u8], in_type: TdhInType, check: impl FnOnce(&Parser<'_, '_>)) {
        let mut raw_record = EVENT_RECORD::default();
        raw_record.UserData = data.as_ptr() as *const _ as *mut _;
        raw_record.UserDataLength = data.len() as u16;

        let record = EventRecord(raw_record);
        let property = Property {
            name: "Guid".to_owned(),
            flags: Default::default(),
            raw_types: None,
            info: PropertyInfo::Value {
                in_type,
                out_type: TdhOutType::OutTypeGuid,
                length: PropertyLength::Length(data.len() as u16),
            },
        };
        let layout = EventLayout::new(std::slice::from_ref(&property));
        let parser = Parser::with_layout(&record, std::slice::from_ref(&property), &layout);

        check(&parser);
    }

    #[test]
    fn guid_property_uses_windows_little_endian_layout() {
        let data = [
            0x40, 0xfc, 0x29, 0x6b, 0x47, 0xca, 0x67, 0x10, 0xb3, 0x1d, 0x00, 0xdd, 0x01, 0x06,
            0x62, 0xda,
        ];

        with_guid_parser(&data, TdhInType::InTypeGuid, |parser| {
            assert_eq!(
                parser.try_parse::<GUID>("Guid").unwrap(),
                GUID::from_u128(0x6b29_fc40_ca47_1067_b31d_00dd010662da),
            );
        });
    }

    #[test]
    fn guid_property_rejects_non_guid_type() {
        let data = [0; 16];

        with_guid_parser(&data, TdhInType::InTypeUInt32, |parser| {
            assert!(matches!(
                parser.try_parse::<GUID>("Guid"),
                Err(ParserError::InvalidType)
            ));
        });
    }

    #[test]
    fn guid_property_rejects_non_sixteen_byte_payload() {
        for data in [&[0; 15][..], &[0; 17][..]] {
            with_guid_parser(data, TdhInType::InTypeGuid, |parser| {
                assert!(matches!(
                    parser.try_parse::<GUID>("Guid"),
                    Err(ParserError::LengthMismatch)
                ));
            });
        }
    }

    fn parse_counted_string_property(data: &[u8]) -> ParserResult<String> {
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr() as *mut _,
            UserDataLength: data.len() as u16,
            ..Default::default()
        });
        let property = Property {
            name: "Str".to_owned(),
            flags: Default::default(),
            raw_types: None,
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeCountedString,
                out_type: TdhOutType::OutTypeString,
                length: PropertyLength::Length(data.len() as u16),
            },
        };
        let layout = EventLayout::new(std::slice::from_ref(&property));
        let parser = Parser::with_layout(&record, std::slice::from_ref(&property), &layout);
        parser.try_parse::<String>("Str")
    }

    fn counted_utf16(s: &str) -> Vec<u8> {
        let units: Vec<u16> = s.encode_utf16().collect();
        let mut data = ((units.len() * 2) as u16).to_le_bytes().to_vec();
        data.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        data
    }

    #[test]
    fn counted_string_decodes_non_bmp_text() {
        let text = "caf\u{e9} \u{1f980}";
        assert_eq!(
            parse_counted_string_property(&counted_utf16(text)).unwrap(),
            text
        );
    }

    #[test]
    fn counted_string_decodes_empty_string() {
        assert_eq!(parse_counted_string_property(&[0, 0]).unwrap(), "");
    }

    #[test]
    fn counted_string_rejects_truncated_length_prefix() {
        assert!(matches!(
            parse_counted_string_property(&[4]),
            Err(ParserError::PropertyError(_))
        ));
    }

    #[test]
    fn counted_string_rejects_length_beyond_data() {
        let mut data = counted_utf16("abc");
        data[0] += 2;
        assert!(matches!(
            parse_counted_string_property(&data),
            Err(ParserError::PropertyError(_))
        ));
    }

    #[test]
    fn counted_string_rejects_odd_byte_length() {
        let mut data = counted_utf16("abc");
        data[0] -= 1;
        assert!(matches!(
            parse_counted_string_property(&data),
            Err(ParserError::PropertyError(_))
        ));
    }

    #[test]
    fn counted_string_ignores_bytes_after_declared_length() {
        let mut data = counted_utf16("ab");
        data.extend("cd".encode_utf16().flat_map(|u| u.to_le_bytes()));
        assert_eq!(parse_counted_string_property(&data).unwrap(), "ab");
    }

    /// A zero-length UnicodeString, so every property after it is located by the walk under
    /// the cache lock rather than from the layout's fixed offsets.
    fn leading_name_property() -> Property {
        Property {
            name: "Name".to_owned(),
            flags: Default::default(),
            raw_types: None,
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeUnicodeString,
                out_type: TdhOutType::default(),
                length: PropertyLength::Length(0),
            },
        }
    }

    fn u32_property(name: &str) -> Property {
        Property {
            name: name.to_owned(),
            flags: Default::default(),
            raw_types: None,
            info: PropertyInfo::Value {
                in_type: TdhInType::InTypeUInt32,
                out_type: TdhOutType::default(),
                length: PropertyLength::Length(4),
            },
        }
    }

    fn poison(parser: &Parser) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = parser.cache.lock().unwrap();
            panic!("poison the property cache lock");
        }));
        assert!(parser.cache.is_poisoned());
    }

    #[test]
    fn property_cache_recovers_poisoned_lock() {
        let mut data: Vec<u8> = "ab\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        data.extend_from_slice(&7u32.to_le_bytes());
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr() as *mut _,
            UserDataLength: data.len() as u16,
            ..Default::default()
        });
        let properties = [leading_name_property(), u32_property("Value")];
        let layout = EventLayout::new(&properties);
        assert_eq!(layout.first_dynamic(8), 0);
        let parser = Parser::with_layout(&record, &properties, &layout);

        poison(&parser);

        assert_eq!(parser.try_parse::<u32>("Value").unwrap(), 7);
        assert_eq!(parser.try_parse::<String>("Name").unwrap(), "ab");
    }

    #[test]
    fn populated_property_cache_recovers_poisoned_lock() {
        let mut data: Vec<u8> = "ab\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        data.extend([11u32, 22, 33].iter().flat_map(|v| v.to_le_bytes()));
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr() as *mut _,
            UserDataLength: data.len() as u16,
            ..Default::default()
        });
        let properties = [
            leading_name_property(),
            u32_property("First"),
            u32_property("Second"),
            u32_property("Third"),
        ];
        let layout = EventLayout::new(&properties);
        assert_eq!(layout.first_dynamic(8), 0);
        let parser = Parser::with_layout(&record, &properties, &layout);

        // Walks "Name" and "First", and caches where they end.
        assert_eq!(parser.try_parse::<u32>("First").unwrap(), 11);

        poison(&parser);

        // "Third" is walked from the cached end of "First", past the uncached "Second".
        assert_eq!(parser.try_parse::<u32>("Third").unwrap(), 33);
        assert_eq!(parser.try_parse::<u32>("Second").unwrap(), 22);
        assert_eq!(parser.try_parse::<u32>("First").unwrap(), 11);
        assert_eq!(parser.try_parse::<String>("Name").unwrap(), "ab");
    }
}

#[cfg(test)]
#[path = "parser/reversed_ansi_out_type_tests.rs"]
mod reversed_ansi_out_type_tests;

#[cfg(test)]
#[path = "parser/afd_probe.rs"]
mod afd_probe;

#[cfg(test)]
#[path = "parser/array_count_tests.rs"]
mod array_count_tests;

#[cfg(test)]
#[path = "parser/type_mismatch_tests.rs"]
mod type_mismatch_tests;

#[cfg(test)]
#[path = "parser/review_tests.rs"]
mod review_tests;
