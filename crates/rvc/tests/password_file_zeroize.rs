//! #1195: the `--password-file` read of rvc leaves no copy of a password in
//! freed heap memory.
//!
//! `CanaryScan` counts each heap block that still holds `CANARY` (the start of
//! each password) when it is freed or reallocated. `Config::load_passwords`
//! reads the file into `Zeroizing` buffers and keeps each password in a
//! `SecretString`, which is zeroized on drop, so it must count zero. The same
//! scan counts the plain `String` of `std::fs::read_to_string`.
//!
//! This binary holds one test: the counters are process-global.

use crypto::test_utils::{canary_copies_freed_by, CanaryScan};
use rvc::config::Config;
use secrecy::ExposeSecret;

#[global_allocator]
static GLOBAL: CanaryScan = CanaryScan;

const CANARY: &[u8] = b"rvc-1195-canary!";
const CONTENT: &[u8] = b"# test values\n\
    * = rvc-1195-canary!-wildcard-test-value\n\
    0xabcd1234 = rvc-1195-canary!-per-key-test-value\r\n";

#[test]
#[allow(clippy::disallowed_methods)] // Gate 1: the test compares the loaded passwords; not a logging surface
fn test_load_passwords_leaves_no_plain_copy_in_freed_memory() {
    let dir = tempfile::tempdir().expect("create a temp dir");
    let path = dir.path().join("passwords.txt");
    std::fs::write(&path, CONTENT).expect("write the password file");

    let plain_read = canary_copies_freed_by(CANARY, || {
        let content = std::fs::read_to_string(&path).expect("read the password file");
        assert!(content.contains("rvc-1195-canary!"));
    });
    assert!(plain_read > 0, "the scan must see the plain String of read_to_string");

    let config = Config {
        keystore_path: dir.path().to_path_buf(),
        password_file: Some(path.clone()),
        ..Default::default()
    };
    let load = canary_copies_freed_by(CANARY, || {
        let passwords = config.load_passwords().expect("load the passwords");
        assert_eq!(passwords.len(), 2);
        assert_eq!(passwords["*"].expose_secret(), "rvc-1195-canary!-wildcard-test-value");
        assert_eq!(passwords["abcd1234"].expose_secret(), "rvc-1195-canary!-per-key-test-value");
    });
    assert_eq!(load, 0, "load_passwords left a plain copy of a password");
}
