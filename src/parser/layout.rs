//! Per-schema parser layout
//!
//! Everything the [`Parser`](super::Parser) needs to know about an event's properties that can be
//! derived from its schema alone. It is built once per [`Schema`](crate::schema::Schema), so that
//! each event only pays for the properties it actually reads.
//!
//! Credits: [krabsetw#289](https://github.com/microsoft/krabsetw/pull/289).

use std::collections::HashMap;

use crate::native::tdh_types::{Property, PropertyCount, PropertyInfo, PropertyLength, TdhInType};

/// Returns the size of a property if it can be determined from the schema alone, i.e. without
/// inspecting the event payload, or `None` if it depends on the payload.
///
/// This must agree with [`Parser::find_property_size`](super::Parser::find_property_size), which calls it first.
pub(crate) fn fixed_property_size(property: &Property, pointer_size: usize) -> Option<usize> {
    match property.info {
        PropertyInfo::Struct { .. } => None,
        PropertyInfo::Value {
            in_type, length, ..
        } => {
            // For pointer input type we can immediately infer the size based on the header flags.
            if in_type == TdhInType::InTypePointer {
                return Some(pointer_size);
            }
            // EVENT_PROPERTY_INFO.length is a union, and in its lengthPropertyIndex form it
            // refers to another field, whose value is in the payload.
            match length {
                PropertyLength::Length(l) if l > 0 => Some(usize::from(l)),
                _ => None,
            }
        }
        PropertyInfo::Array {
            in_type,
            length,
            count,
            ..
        } => {
            let element_size = if in_type == TdhInType::InTypePointer {
                pointer_size
            } else {
                match length {
                    PropertyLength::Length(l) => usize::from(l),
                    PropertyLength::Index(_) => return None,
                }
            };
            let count = match count {
                PropertyCount::Count(c) => usize::from(c),
                PropertyCount::Index(_) => return None,
            };
            if element_size > 0 {
                Some(element_size * count)
            } else {
                None
            }
        }
    }
}

/// Start offsets of the leading run of properties whose sizes are fixed by the schema.
struct FixedOffsets {
    /// Index of the first property whose size depends on the payload, or the property count if
    /// there is none. Every property before it has a fixed start and size; its own start is
    /// fixed too.
    first_dynamic: usize,
    /// `offsets[i]` is the start of property `i`, for `i <= first_dynamic`.
    offsets: Box<[usize]>,
}

impl FixedOffsets {
    fn new(properties: &[Property], pointer_size: usize) -> Self {
        let mut offsets = Vec::with_capacity(properties.len() + 1);
        offsets.push(0usize);
        for property in properties {
            match fixed_property_size(property, pointer_size) {
                // Saturating: an offset that large can never fit in a payload, so reads of it
                // fail the bounds check rather than wrapping around.
                Some(size) => offsets.push(offsets[offsets.len() - 1].saturating_add(size)),
                None => break,
            }
        }
        Self {
            first_dynamic: offsets.len() - 1,
            offsets: offsets.into_boxed_slice(),
        }
    }
}

/// See the [module documentation](self).
///
/// * Properties are laid out back to back in the payload. Until the first property whose size
///   depends on the payload, every start offset is fixed and is precomputed here. Most events
///   put their fixed-width properties first, so most reads skip the per-event walk entirely.
/// * POINTER properties are 4 or 8 bytes depending on the emitting process, and the schema
///   cache is not keyed on pointer size, so the fixed offsets are precomputed for both widths.
/// * Property names are indexed, so a lookup takes the same time whatever order the caller
///   reads properties in.
///
/// It is immutable once built, so it can be shared freely between events and threads.
pub(crate) struct EventLayout {
    /// `[0]` for 64-bit events, `[1]` for 32-bit events.
    fixed: [FixedOffsets; 2],
    /// Property name to index. Where names are duplicated, the first property wins.
    indices: HashMap<Box<str>, usize>,
}

impl EventLayout {
    pub(crate) fn new(properties: &[Property]) -> Self {
        let mut indices = HashMap::with_capacity(properties.len());
        for (index, property) in properties.iter().enumerate() {
            indices
                .entry(property.name.as_str().into())
                .or_insert(index);
        }

        Self {
            fixed: [
                FixedOffsets::new(properties, 8),
                FixedOffsets::new(properties, 4),
            ],
            indices,
        }
    }

    fn fixed(&self, pointer_size: usize) -> &FixedOffsets {
        &self.fixed[usize::from(pointer_size == 4)]
    }

    /// Index of the first property whose size depends on the payload.
    pub(crate) fn first_dynamic(&self, pointer_size: usize) -> usize {
        self.fixed(pointer_size).first_dynamic
    }

    /// Start offset of property `index`, for `index <= first_dynamic(pointer_size)`.
    pub(crate) fn fixed_offset(&self, index: usize, pointer_size: usize) -> usize {
        self.fixed(pointer_size).offsets[index]
    }

    /// Index of the first property called `name`, or `None` if there is none.
    pub(crate) fn find(&self, name: &str) -> Option<usize> {
        self.indices.get(name).copied()
    }
}
