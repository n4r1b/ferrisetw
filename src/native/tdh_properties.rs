//! TDH access to members of structures and structure arrays.

use super::{TdhNativeError, TdhNativeResult};
use crate::native::etw_types::event_record::EventRecord;
use windows::Win32::System::Diagnostics::Etw::{
    TdhGetProperty, TdhGetPropertySize, PROPERTY_DATA_DESCRIPTOR,
};

pub(crate) fn property_member_bytes(
    event: &EventRecord,
    structures: &[(&str, u32)],
    member: &str,
) -> TdhNativeResult<Vec<u8>> {
    if structures.is_empty()
        || structures.iter().any(|(name, _)| name.contains('\0'))
        || member.contains('\0')
    {
        return Err(TdhNativeError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid structure path",
        )));
    }
    let names: Vec<Vec<u16>> = structures
        .iter()
        .map(|(name, _)| *name)
        .chain(std::iter::once(member))
        .map(|name| name.encode_utf16().chain(Some(0)).collect())
        .collect();
    let mut descriptors = Vec::with_capacity(names.len());
    for (name, (_, index)) in names.iter().zip(structures.iter()) {
        descriptors.push(PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name.as_ptr() as u64,
            ArrayIndex: *index,
            ..Default::default()
        });
    }
    descriptors.push(PROPERTY_DATA_DESCRIPTOR {
        PropertyName: names.last().expect("member name").as_ptr() as u64,
        ArrayIndex: u32::MAX,
        ..Default::default()
    });
    let mut size = 0;
    // Safety: the event and all null-terminated names remain valid for the call.
    let status = unsafe { TdhGetPropertySize(event.as_raw_ptr(), None, &descriptors, &mut size) };
    if status != 0 {
        return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
            status as i32,
        )));
    }
    if size as usize > event.user_buffer().len() {
        return Err(TdhNativeError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "property exceeds event payload",
        )));
    }
    let mut bytes = vec![0; size as usize];
    if !bytes.is_empty() {
        // Safety: the descriptors and output buffer remain valid for the call.
        let status = unsafe { TdhGetProperty(event.as_raw_ptr(), None, &descriptors, &mut bytes) };
        if status != 0 {
            return Err(TdhNativeError::IoError(std::io::Error::from_raw_os_error(
                status as i32,
            )));
        }
    }
    Ok(bytes)
}
