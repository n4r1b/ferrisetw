use super::*;
use windows::Win32::System::Diagnostics::Etw::{
    EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0, EVENT_PROPERTY_INFO_1,
    EVENT_PROPERTY_INFO_2, EVENT_RECORD, PROPERTY_FLAGS,
};

#[test]
fn fixed_single_element_array_is_read_as_an_array_without_shifting_tail() {
    let raw = EVENT_PROPERTY_INFO {
        Flags: PROPERTY_FLAGS(0x20),
        Anonymous1: EVENT_PROPERTY_INFO_0 {
            nonStructType: EVENT_PROPERTY_INFO_0_0 {
                InType: 8,
                OutType: 8,
                MapNameOffset: 0,
            },
        },
        Anonymous2: EVENT_PROPERTY_INFO_1 { count: 1 },
        Anonymous3: EVENT_PROPERTY_INFO_2 { length: 4 },
        ..Default::default()
    };
    let array = Property::new("Values".into(), &raw).unwrap();
    let tail = Property::new(
        "Tail".into(),
        &EVENT_PROPERTY_INFO {
            Flags: PROPERTY_FLAGS(0),
            ..raw
        },
    )
    .unwrap();
    let properties = [array, tail];
    let data = [11u32, 77];
    let record = EventRecord(EVENT_RECORD {
        UserData: data.as_ptr().cast_mut().cast(),
        UserDataLength: 8,
        ..Default::default()
    });
    let parser = Parser {
        properties: &properties,
        record: &record,
        cache: Mutex::new(CachedSlices::default()),
    };
    assert_eq!(parser.try_parse::<&[u32]>("Values").unwrap(), &[11]);
    assert_eq!(parser.try_parse::<u32>("Tail").unwrap(), 77);
}
