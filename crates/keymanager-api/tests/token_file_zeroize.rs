//! #1195: the API token read leaves no copy of the token in freed heap memory.
//!
//! `CanaryScan` counts each heap block that still holds `CANARY` (the start of
//! the token) when it is freed or reallocated. `read_token_file` keeps the
//! token only in `Zeroizing` buffers, so it must count zero. A file without a
//! size (a FIFO) makes `std::fs::read_to_string` grow its buffer, and the scan
//! counts the old buffers, also when the result goes into `Zeroizing`.
//!
//! This binary holds one test: the counters are process-global.

use crypto::test_utils::{canary_copies_freed_by, CanaryScan};
use rvc_keymanager_api::auth::read_token_file;

#[global_allocator]
static GLOBAL: CanaryScan = CanaryScan;

const CANARY: &[u8] = b"c0ffee1195c0ffee";
/// A valid token after the trim: 64 hex characters that start with `CANARY`,
/// with whitespace at both ends.
const CONTENT: &[u8] = b"  c0ffee1195c0ffee0123456789abcdef0123456789abcdef0123456789abcdef\r\n";
const TOKEN: &[u8] = b"c0ffee1195c0ffee0123456789abcdef0123456789abcdef0123456789abcdef";

/// Makes a FIFO at `path` and writes `CONTENT` to it from a thread.
#[cfg(unix)]
fn fifo_with_token(path: &std::path::Path) -> std::thread::JoinHandle<()> {
    let status = std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo");
    assert!(status.success(), "mkfifo failed: {status}");
    let writer_path = path.to_path_buf();
    std::thread::spawn(move || std::fs::write(&writer_path, CONTENT).expect("write the FIFO"))
}

#[test]
fn test_read_token_file_leaves_no_plain_copy_in_freed_memory() {
    let dir = tempfile::tempdir().expect("create a temp dir");
    let path = dir.path().join("api-token.txt");
    std::fs::write(&path, CONTENT).expect("write the token file");

    let token_read = canary_copies_freed_by(CANARY, || {
        let token = read_token_file(&path).expect("read the token file");
        assert_eq!(token.as_bytes(), TOKEN);
    });
    assert_eq!(token_read, 0, "read_token_file left a plain copy of the token");

    #[cfg(unix)]
    {
        let fifo = dir.path().join("plain.fifo");
        let writer = fifo_with_token(&fifo);
        let plain_read = canary_copies_freed_by(CANARY, || {
            let contents =
                zeroize::Zeroizing::new(std::fs::read_to_string(&fifo).expect("read the FIFO"));
            assert_eq!(contents.trim().as_bytes(), TOKEN);
        });
        writer.join().expect("the FIFO writer");
        assert!(plain_read > 0, "the scan must see the grown buffers of read_to_string");

        let fifo = dir.path().join("token.fifo");
        let writer = fifo_with_token(&fifo);
        let fifo_read = canary_copies_freed_by(CANARY, || {
            let token = read_token_file(&fifo).expect("read the FIFO");
            assert_eq!(token.as_bytes(), TOKEN);
        });
        writer.join().expect("the FIFO writer");
        assert_eq!(fifo_read, 0, "read_token_file left a plain copy of a FIFO token");
    }
}
