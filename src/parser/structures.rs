//! Access to members of TDH structures.

use super::*;
use crate::native::tdh_types::PropertyCount;
use std::convert::TryFrom;

impl<'schema, 'record> Parser<'schema, 'record> {
    fn members_of(&self, property: &Property) -> ParserResult<&'schema [Property]> {
        match property.info {
            PropertyInfo::Struct { start, members, .. } => {
                let start = usize::from(start);
                let end = start + usize::from(members);
                self.all_properties
                    .get(start..end)
                    .ok_or(ParserError::InvalidType)
            }
            _ => Err(ParserError::InvalidType),
        }
    }

    fn count_of(&self, property: &Property, parents: &[(&str, u32)]) -> ParserResult<usize> {
        let count = match property.info {
            PropertyInfo::Struct { count: None, .. } => 1,
            PropertyInfo::Struct {
                count: Some(PropertyCount::Count(count)),
                ..
            } => usize::from(count),
            PropertyInfo::Struct {
                count: Some(PropertyCount::Index(index)),
                ..
            } => {
                let source = self
                    .all_properties
                    .get(usize::from(index))
                    .ok_or(ParserError::InvalidType)?;
                let bytes = if usize::from(index) < self.properties.len() {
                    self.find_property(&source.name)?.buffer.to_vec()
                } else if !parents.is_empty() {
                    tdh::property_member_bytes(self.record, parents, &source.name)?
                } else {
                    return Err(ParserError::InvalidType);
                };
                let count = match bytes.len() {
                    1 => u64::from(bytes[0]),
                    2 => u64::from(u16::from_le_bytes(bytes.as_slice().try_into()?)),
                    4 => u64::from(u32::from_le_bytes(bytes.as_slice().try_into()?)),
                    8 => u64::from_le_bytes(bytes.as_slice().try_into()?),
                    _ => return Err(ParserError::LengthMismatch),
                };
                usize::try_from(count).map_err(|_| ParserError::LengthMismatch)?
            }
            _ => return Err(ParserError::InvalidType),
        };
        if count > usize::from(u16::MAX) {
            return Err(ParserError::LengthMismatch);
        }
        Ok(count)
    }

    pub(crate) fn struct_members_at(
        &self,
        path: &[(&str, u32)],
    ) -> ParserResult<&'schema [Property]> {
        if path.is_empty() {
            return Err(ParserError::InvalidType);
        }
        let mut properties = self.properties;
        for (depth, (name, index)) in path.iter().enumerate() {
            let property = properties
                .iter()
                .find(|p| p.name == *name)
                .ok_or(ParserError::NotFound)?;
            if *index as usize >= self.count_of(property, &path[..depth])? {
                return Err(ParserError::NotFound);
            }
            properties = self.members_of(property)?;
        }
        Ok(properties)
    }

    pub(crate) fn struct_property_at(
        &self,
        parents: &[(&str, u32)],
        name: &str,
    ) -> ParserResult<&'schema Property> {
        let properties = if parents.is_empty() {
            self.properties
        } else {
            self.struct_members_at(parents)?
        };
        properties
            .iter()
            .find(|p| p.name == name)
            .ok_or(ParserError::NotFound)
    }

    pub(crate) fn struct_count_at(
        &self,
        parents: &[(&str, u32)],
        name: &str,
    ) -> ParserResult<usize> {
        let property = self.struct_property_at(parents, name)?;
        self.count_of(property, parents)
    }

    pub(crate) fn with_struct_path_member<R>(
        &self,
        path: &[(&str, u32)],
        member: &str,
        read: impl FnOnce(&Parser<'_, '_>, &Property) -> R,
    ) -> ParserResult<R> {
        let property = self
            .struct_members_at(path)?
            .iter()
            .find(|property| property.name == member)
            .ok_or(ParserError::NotFound)?;
        if matches!(property.info, PropertyInfo::Struct { .. }) {
            return Err(ParserError::InvalidType);
        }
        let bytes = tdh::property_member_bytes(self.record, path, member)?;
        let parser = Parser {
            properties: self.properties,
            all_properties: self.all_properties,
            single_property: Some(PropertySlice {
                property,
                buffer: &bytes,
            }),
            record: self.record,
            layout: self.layout,
            cache: Mutex::new(ParseState::default()),
        };
        Ok(read(&parser, property))
    }

    /// Parse a member of a structure or an element of a structure array.
    /// Numeric arrays can be read into an owned `Vec<T>`.
    /// Use index zero for a structure that is not an array.
    pub fn try_parse_struct_member<T>(
        &self,
        structure: &str,
        index: u32,
        member: &str,
    ) -> ParserResult<T>
    where
        for<'s, 'r> Parser<'s, 'r>: private::TryParse<T>,
    {
        self.try_parse_struct_path(&[(structure, index)], member)
    }

    /// Parse a member using a path of structure names and array indices.
    /// Each non-array structure uses index zero.
    pub fn try_parse_struct_path<T>(&self, path: &[(&str, u32)], member: &str) -> ParserResult<T>
    where
        for<'s, 'r> Parser<'s, 'r>: private::TryParse<T>,
    {
        self.with_struct_path_member(path, member, |parser, _| parser.try_parse::<T>(member))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::tdh_types::PropertyLength;
    use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

    #[test]
    fn structure_array_count_uses_the_referenced_property() {
        let properties = [
            Property {
                name: "Count".into(),
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt32,
                    out_type: TdhOutType::OutTypeNull,
                    length: PropertyLength::Length(4),
                },
                ..Default::default()
            },
            Property {
                name: "Items".into(),
                info: PropertyInfo::Struct {
                    start: 2,
                    members: 1,
                    count: Some(PropertyCount::Index(0)),
                },
                ..Default::default()
            },
            Property {
                name: "Id".into(),
                ..Default::default()
            },
        ];
        let bytes = 2u32.to_le_bytes();
        let record = EventRecord(EVENT_RECORD {
            UserData: bytes.as_ptr() as *mut _,
            UserDataLength: bytes.len() as u16,
            ..Default::default()
        });
        let layout = EventLayout::new(&properties[..2]);
        let mut parser = Parser::with_layout(&record, &properties[..2], &layout);
        parser.all_properties = &properties;
        assert_eq!(parser.struct_count_at(&[], "Items").unwrap(), 2);
        assert_eq!(
            parser.struct_members_at(&[("Items", 1)]).unwrap()[0].name,
            "Id"
        );
        assert!(matches!(
            parser.struct_members_at(&[("Items", 2)]),
            Err(ParserError::NotFound)
        ));
    }

    #[test]
    fn owned_array_decodes_unaligned_values_and_rejects_wrong_type() {
        #[repr(align(8))]
        struct Aligned([u8; 9]);
        let storage = Aligned([0, 1, 0, 0, 0, 2, 0, 0, 0]);
        let data = &storage.0[1..];
        assert_ne!(data.as_ptr() as usize % 4, 0);
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr() as *mut _,
            UserDataLength: data.len() as u16,
            ..Default::default()
        });
        let property = Property {
            name: "Values".into(),
            info: PropertyInfo::Array {
                in_type: TdhInType::InTypeUInt32,
                out_type: TdhOutType::OutTypeNull,
                length: PropertyLength::Length(4),
                count: PropertyCount::Count(2),
            },
            ..Default::default()
        };
        let properties = std::slice::from_ref(&property);
        let layout = EventLayout::new(properties);
        let parser = Parser::with_layout(&record, properties, &layout);
        assert_eq!(parser.try_parse::<Vec<u32>>("Values").unwrap(), [1, 2]);
        assert!(matches!(
            parser.try_parse::<Vec<i64>>("Values"),
            Err(ParserError::InvalidType)
        ));
    }
}
