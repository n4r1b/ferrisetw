//! Explicit schemas for events without a usable TDH manifest.

use std::collections::HashSet;
use std::fmt;

use crate::native::tdh_types::{TdhInType, TdhOutType};
use crate::GUID;

/// The exact event header fields used to match a registered schema.
/// TraceLogging events with embedded metadata continue to use TDH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CustomEventKey {
    pub provider: GUID,
    pub id: u16,
    pub version: u8,
    pub opcode: u8,
    pub level: u8,
}

/// Input representations supported by custom schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustomType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Bool,
    Guid,
    Pointer,
    AnsiString,
    UnicodeString,
}

impl CustomType {
    pub(crate) fn types(self) -> (TdhInType, TdhOutType, u16) {
        use TdhInType::*;
        use TdhOutType::*;
        match self {
            Self::I8 => (InTypeInt8, OutTypeInt8, 1),
            Self::U8 => (InTypeUInt8, OutTypeUInt8, 1),
            Self::I16 => (InTypeInt16, OutTypeInt16, 2),
            Self::U16 => (InTypeUInt16, OutTypeUInt16, 2),
            Self::I32 => (InTypeInt32, OutTypeInt32, 4),
            Self::U32 => (InTypeUInt32, OutTypeUInt32, 4),
            Self::I64 => (InTypeInt64, OutTypeInt64, 8),
            Self::U64 => (InTypeUInt64, OutTypeUInt64, 8),
            Self::F32 => (InTypeFloat, OutTypeFloat, 4),
            Self::F64 => (InTypeDouble, OutTypeDouble, 8),
            Self::Bool => (InTypeBoolean, OutTypeBoolean, 4),
            Self::Guid => (InTypeGuid, OutTypeGuid, 16),
            Self::Pointer => (InTypePointer, OutTypeHexInt64, 0),
            Self::AnsiString => (InTypeAnsiString, OutTypeString, 0),
            Self::UnicodeString => (InTypeUnicodeString, OutTypeString, 0),
        }
    }
}

/// One scalar field in payload order. Strings are null-terminated.
#[derive(Debug, Clone)]
pub struct CustomProperty {
    pub(crate) name: String,
    pub(crate) kind: CustomType,
}

impl CustomProperty {
    pub fn new(name: impl Into<String>, kind: CustomType) -> Self {
        Self {
            name: name.into(),
            kind,
        }
    }
}

/// A caller-supplied layout for one event header identity.
#[derive(Debug, Clone)]
pub struct CustomSchema {
    pub(crate) key: CustomEventKey,
    pub(crate) provider_name: String,
    pub(crate) task_name: String,
    pub(crate) opcode_name: String,
    pub(crate) properties: Vec<CustomProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustomSchemaError {
    InvalidName,
    DuplicateProperty,
    TooManyProperties,
    AlreadyRegistered,
    AllocationFailed,
}

impl fmt::Display for CustomSchemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "custom schema error: {self:?}")
    }
}
impl std::error::Error for CustomSchemaError {}

impl CustomSchema {
    /// Define scalar fields in their exact on-wire order. Provider and property names
    /// must be nonempty. Names contain no nulls and fit in 256 UTF-16 code units.
    /// Task and opcode names may be empty.
    pub fn new(
        key: CustomEventKey,
        provider_name: impl Into<String>,
        task_name: impl Into<String>,
        opcode_name: impl Into<String>,
        properties: Vec<CustomProperty>,
    ) -> Result<Self, CustomSchemaError> {
        fn valid(name: &str) -> bool {
            !name.contains('\0') && name.encode_utf16().count() <= 256
        }
        let provider_name = provider_name.into();
        let task_name = task_name.into();
        let opcode_name = opcode_name.into();
        if provider_name.is_empty()
            || !valid(&provider_name)
            || !valid(&task_name)
            || !valid(&opcode_name)
        {
            return Err(CustomSchemaError::InvalidName);
        }
        if properties.len() > 1024 {
            return Err(CustomSchemaError::TooManyProperties);
        }
        let mut names = HashSet::new();
        for property in &properties {
            if property.name.is_empty() || !valid(&property.name) {
                return Err(CustomSchemaError::InvalidName);
            }
            if !names.insert(&property.name) {
                return Err(CustomSchemaError::DuplicateProperty);
            }
        }
        Ok(Self {
            key,
            provider_name,
            task_name,
            opcode_name,
            properties,
        })
    }
}
