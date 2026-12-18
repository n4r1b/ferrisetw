use std::path::PathBuf;

use ferrisetw::trace::DumpFileParams;
use ferrisetw::UserTrace;

struct TestDirectory(PathBuf);

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires permission to start an ETW session"]
fn long_etl_path_is_used_without_truncation() {
    let unique = format!(
        "ferrisetw-path-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(&unique);
    std::fs::create_dir(&root).expect("create test-owned directory");
    let directory = TestDirectory(root);
    let first = directory.0.join("a".repeat(70));
    let prefix_units = first.as_os_str().to_string_lossy().encode_utf16().count();
    let padding = 210usize
        .saturating_sub(prefix_units + 1 + 1 + "trace.etl".len())
        .max(1);
    let path = first.join("b".repeat(padding)).join("trace.etl");
    std::fs::create_dir_all(path.parent().unwrap()).expect("create nested directories");
    assert!(path.as_os_str().to_string_lossy().encode_utf16().count() > 200);
    let (trace, _) = UserTrace::new()
        .named(unique)
        .stop_if_exist(false)
        .set_etl_dump_file(DumpFileParams {
            file_path: path.clone(),
            ..Default::default()
        })
        .start()
        .expect("start trace with long ETL path");
    trace.stop().expect("stop test-owned trace");
    assert!(std::fs::metadata(path).expect("ETL at full path").len() > 0);
}
