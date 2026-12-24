use super::*;
use windows::Win32::System::Diagnostics::Etw::EVENT_RECORD;

#[test]
fn unterminated_strings_do_not_shift_the_next_field() {
    for (in_type, data) in [
        (TdhInType::InTypeAnsiString, &b"AB"[..]),
        (TdhInType::InTypeUnicodeString, &[b'A', 0, b'B'][..]),
    ] {
        let properties = [
            Property {
                name: "Name".into(),
                flags: Default::default(),
                raw_types: None,
                info: PropertyInfo::Value {
                    in_type,
                    out_type: TdhOutType::default(),
                    length: PropertyLength::Length(0),
                },
            },
            Property {
                name: "Tail".into(),
                flags: Default::default(),
                raw_types: None,
                info: PropertyInfo::Value {
                    in_type: TdhInType::InTypeUInt8,
                    out_type: TdhOutType::default(),
                    length: PropertyLength::Length(1),
                },
            },
        ];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr() as *mut _,
            UserDataLength: data.len() as u16,
            ..Default::default()
        });
        let layout = EventLayout::new(&properties);
        let parser = Parser::with_layout(&record, &properties, &layout);
        assert!(matches!(
            parser.try_parse::<String>("Name"),
            Err(ParserError::PropertyError(_))
        ));
        assert!(matches!(
            parser.try_parse::<u8>("Tail"),
            Err(ParserError::PropertyError(_))
        ));
    }
}
