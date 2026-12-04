#[cfg(test)]
mod type_mismatch_probe {
    use super::super::*;
    use windows::Win32::System::Diagnostics::Etw::{
        EVENT_PROPERTY_INFO, EVENT_PROPERTY_INFO_0, EVENT_PROPERTY_INFO_0_0, EVENT_PROPERTY_INFO_1,
        EVENT_PROPERTY_INFO_2, EVENT_RECORD,
    };

    fn property(input: u16, count: u16) -> Property {
        Property::new(
            "Value".into(),
            &EVENT_PROPERTY_INFO {
                Anonymous1: EVENT_PROPERTY_INFO_0 {
                    nonStructType: EVENT_PROPERTY_INFO_0_0 {
                        InType: input,
                        OutType: 0,
                        MapNameOffset: 0,
                    },
                },
                Anonymous2: EVENT_PROPERTY_INFO_1 { count },
                Anonymous3: EVENT_PROPERTY_INFO_2 { length: 4 },
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn unsigned_integer_is_not_a_float() {
        let data = [0x3f800000u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            ..Default::default()
        });
        let prop = property(8, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        let correct = parser.try_parse::<u32>("Value");
        let wrong = parser.try_parse::<f32>("Value");
        println!("SCALAR u32={correct:?} f32={wrong:?}");
        assert_eq!(correct.unwrap(), 0x3f800000);
        assert!(
            matches!(wrong, Err(ParserError::InvalidType)),
            "u32 property must not parse as f32"
        );
    }

    #[test]
    fn unsigned_integer_array_is_not_a_signed_array() {
        let data = [0x3f800000u32, 0x40000000];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 8,
            ..Default::default()
        });
        let prop = property(8, 2);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        let correct = parser.try_parse::<&[u32]>("Value");
        let wrong = parser.try_parse::<&[i32]>("Value");
        println!("ARRAY u32={correct:?} i32={wrong:?}");
        assert_eq!(correct.unwrap(), data);
        assert!(
            matches!(wrong, Err(ParserError::InvalidType)),
            "u32 array must not parse as i32 array"
        );
    }

    #[test]
    fn unknown_tdh_type_must_not_parse_as_unsigned_integer() {
        let data = [0x3f800000u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            ..Default::default()
        });
        let prop = property(0x7ffe, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        let value = parser.try_parse::<u32>("Value");
        println!("UNKNOWN u32={value:?}");
        assert!(
            matches!(value, Err(ParserError::InvalidType)),
            "unknown input type must not parse as u32"
        );
    }

    #[test]
    fn hexadecimal_int32_remains_readable_as_signed_integer() {
        let data = [42u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            ..Default::default()
        });
        let prop = property(20, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert_eq!(parser.try_parse::<i32>("Value").unwrap(), 42);
    }

    #[test]
    fn pointer32_remains_readable_as_u32() {
        let data = [42u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            EventHeader: windows::Win32::System::Diagnostics::Etw::EVENT_HEADER {
                Flags: 0x20,
                ..Default::default()
            },
            ..Default::default()
        });
        let prop = property(16, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert_eq!(parser.try_parse::<u32>("Value").unwrap(), 42);
    }

    #[test]
    fn pointer64_remains_readable_as_u64() {
        let data = [0x1234_5678_9abc_def0u64];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 8,
            EventHeader: windows::Win32::System::Diagnostics::Etw::EVENT_HEADER {
                Flags: 0x40,
                ..Default::default()
            },
            ..Default::default()
        });
        let prop = property(16, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert_eq!(parser.try_parse::<u64>("Value").unwrap(), data[0]);
        assert!(matches!(
            parser.try_parse::<u32>("Value"),
            Err(ParserError::InvalidType)
        ));
    }

    #[test]
    fn hexadecimal_int64_remains_readable_as_signed_integer() {
        let data = [0x1234_5678_9abc_def0i64];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 8,
            ..Default::default()
        });
        let mut prop = property(21, 1);
        if let PropertyInfo::Value { ref mut length, .. } = prop.info {
            *length = PropertyLength::Length(8);
        }
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert_eq!(parser.try_parse::<i64>("Value").unwrap(), data[0]);
        assert_eq!(parser.try_parse::<u64>("Value").unwrap(), data[0] as u64);
    }

    #[test]
    fn pointer_rejects_plain_unsigned_integer() {
        let data = [42u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            ..Default::default()
        });
        let prop = property(8, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert!(matches!(
            parser.try_parse::<Pointer>("Value"),
            Err(ParserError::InvalidType)
        ));
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn pointer_refuses_value_too_large_for_host_usize() {
        let data = [0x1_0000_0000u64];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 8,
            EventHeader: windows::Win32::System::Diagnostics::Etw::EVENT_HEADER {
                Flags: 0x40,
                ..Default::default()
            },
            ..Default::default()
        });
        let prop = property(16, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert!(parser.try_parse::<Pointer>("Value").is_err());
    }
    #[test]
    fn matching_array_with_incomplete_element_returns_length_mismatch() {
        let data = [1u32, 2u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 6,
            ..Default::default()
        });
        let mut prop = property(8, 2);
        if let PropertyInfo::Array { ref mut length, .. } = prop.info {
            *length = PropertyLength::Length(3);
        }
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert!(matches!(
            parser.try_parse::<&[u32]>("Value"),
            Err(ParserError::LengthMismatch)
        ));
    }

    #[test]
    fn matching_array_with_unaligned_data_reports_alignment_error() {
        let data = [1u32, 2u32, 3u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: unsafe { data.as_ptr().cast::<u8>().add(1).cast_mut().cast() },
            UserDataLength: 8,
            ..Default::default()
        });
        let prop = property(8, 2);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert!(
            matches!(parser.try_parse::<&[u32]>("Value"), Err(ParserError::PropertyError(message)) if message == "buffer alignment mismatch")
        );
    }
    #[test]
    fn unsigned_integer_is_not_signed_integer() {
        let data = [u32::MAX];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 4,
            ..Default::default()
        });
        let prop = property(8, 1);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert_eq!(parser.try_parse::<u32>("Value").unwrap(), u32::MAX);
        assert!(matches!(
            parser.try_parse::<i32>("Value"),
            Err(ParserError::InvalidType)
        ));
    }

    #[test]
    fn unknown_input_type_cannot_be_read_as_integer_array() {
        let data = [1u32, 2u32];
        let record = EventRecord(EVENT_RECORD {
            UserData: data.as_ptr().cast_mut().cast(),
            UserDataLength: 8,
            ..Default::default()
        });
        let prop = property(0x7ffe, 2);
        let parser = Parser {
            properties: std::slice::from_ref(&prop),
            record: &record,
            cache: Mutex::new(CachedSlices::default()),
        };
        assert!(matches!(
            parser.try_parse::<&[u32]>("Value"),
            Err(ParserError::InvalidType)
        ));
    }
}
