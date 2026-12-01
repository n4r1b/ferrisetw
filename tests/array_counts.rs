use ferrisetw::{parser::Parser, provider::Provider, trace::UserTrace, GUID};
use std::{
    convert::TryInto,
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracelogging as tlg;

tlg::define_provider!(ARRAY_PROVIDER, "ferrisETW.ArrayCount.Regression");

#[test]
#[ignore = "requires permission to create a real-time ETW session"]
fn variable_arrays_with_count_indices_zero_and_one_keep_following_field() {
    unsafe {
        ARRAY_PROVIDER.register();
    }
    let bytes = tlg::Guid::from_name("ferrisETW.ArrayCount.Regression").to_utf8_bytes();
    let guid: GUID = std::str::from_utf8(&bytes).unwrap().try_into().unwrap();
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("ferrisetw-array-count-{}-{suffix}", std::process::id());
    let (tx, rx) = mpsc::channel();
    let provider = Provider::by_guid(guid)
        .add_callback(move |record, locator| {
            let event_name = record.event_name();
            if event_name != "IndexZero" && event_name != "IndexOne" {
                return;
            }
            let result = (|| -> Result<_, String> {
                let schema = locator.event_schema(record).map_err(|e| format!("{e:?}"))?;
                let fields: Vec<_> = schema
                    .property_metadata()
                    .map_err(|e| e.to_string())?
                    .map(|p| (p.name().to_owned(), p.is_array()))
                    .collect();
                let parser = Parser::create(record, &schema);
                let values = parser
                    .try_parse::<&[u16]>("Values")
                    .map_err(|e| e.to_string())?
                    .to_vec();
                let tail = parser.try_parse::<u32>("Tail").map_err(|e| e.to_string())?;
                Ok((fields, values, tail))
            })();
            let _ = tx.send((event_name.to_owned(), result));
        })
        .build();
    let trace = UserTrace::new()
        .named(name)
        .stop_if_exist(false)
        .enable(provider)
        .start_and_process()
        .unwrap();
    let mut zero = None;
    let mut one = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && (zero.is_none() || one.is_none()) {
        tlg::write_event!(
            ARRAY_PROVIDER,
            "IndexZero",
            level(Informational),
            u16_slice("Values", &[11, 22]),
            u32("Tail", &77)
        );
        tlg::write_event!(
            ARRAY_PROVIDER,
            "IndexOne",
            level(Informational),
            u16("Prefix", &99),
            u16_slice("Values", &[11, 22]),
            u32("Tail", &77)
        );
        while let Ok((event, result)) = rx.recv_timeout(Duration::from_millis(100)) {
            if event == "IndexZero" && zero.is_none() {
                zero = Some(result);
            } else if event == "IndexOne" && one.is_none() {
                one = Some(result);
            }
            if zero.is_some() && one.is_some() {
                break;
            }
        }
    }
    trace.stop().unwrap();
    ARRAY_PROVIDER.unregister();
    for (event, result, expected_count_index) in [("IndexZero", zero, 0), ("IndexOne", one, 1)] {
        let (fields, values, tail) = result
            .expect("event was not observed")
            .unwrap_or_else(|e| panic!("{}: {}", event, e));
        assert_eq!(
            fields.iter().position(|(name, _)| name == "Values.Count"),
            Some(expected_count_index),
            "{} count property index",
            event
        );
        assert_eq!(
            fields
                .iter()
                .find(|(name, _)| name == "Values")
                .map(|(_, is_array)| *is_array),
            Some(true),
            "{event}"
        );
        assert_eq!(values, [11, 22], "{event}");
        assert_eq!(tail, 77, "{event}");
    }
}
