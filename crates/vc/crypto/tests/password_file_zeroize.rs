//! #1195: a password-file read leaves no copy of the password in freed heap
//! memory.
//!
//! `CanaryScan` counts each heap block that still holds `CANARY` (the start
//! of the password) when it is freed or reallocated. A `Zeroizing` buffer is
//! cleared before it is freed, so `rvc_crypto::read_password_file` must count
//! zero. The same scan counts the plain `String` of `std::fs::read_to_string`,
//! which shows that the scan sees a copy that is not zeroized.
//!
//! This binary holds one test: the counters are process-global.

use rvc_crypto::test_utils::{canary_copies_freed_by, CanaryScan};

#[global_allocator]
static GLOBAL: CanaryScan = CanaryScan;

const CANARY: &[u8] = b"rvc-1195-canary!";
/// The password file: `CANARY`, more text, and the end-of-line bytes that the
/// trim removes. It is longer than the 64-byte first buffer of a read from a
/// FIFO, so that read grows its buffer.
const CONTENT: &[u8] =
    b"rvc-1195-canary!-a-password-that-is-longer-than-the-first-read-buffer-of-a-fifo\r\n\n";

/// Bytes before `CONTENT` that a trim of the start removes. It is longer than
/// `CANARY`, so the kept text holds `CANARY` whole.
const LEADING: &[u8] = b"leading-bytes-that-the-trim-removes:";

const STALE_BLOCKS: usize = 64;
const STALE_BLOCK_LEN: usize = 256;

fn keygen_trim(text: &str) -> &str {
    text.trim_end_matches('\n').trim_end_matches('\r')
}

#[cfg(unix)]
fn read_from_fifo(dir: &std::path::Path) -> usize {
    let fifo = dir.join("password.fifo");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status().expect("run mkfifo");
    assert!(status.success(), "mkfifo failed: {status}");
    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        std::fs::write(&writer_path, CONTENT).expect("write the FIFO");
    });

    let copies = canary_copies_freed_by(CANARY, || {
        let password = rvc_crypto::read_password_file(&fifo, keygen_trim).expect("read the FIFO");
        assert!(password.as_bytes().starts_with(CANARY));
        assert!(password.len() > 64, "the FIFO read must grow its first buffer");
    });
    writer.join().expect("the FIFO writer");
    copies
}

#[test]
fn test_read_password_file_leaves_no_plain_copy_in_freed_memory() {
    let dir = tempfile::tempdir().expect("create a temp dir");
    let path = dir.path().join("password.txt");
    std::fs::write(&path, CONTENT).expect("write the password file");

    // Blocks that held the canary before the scan was armed are zeroed when
    // the allocator gives them again, so the scan does not count them. The
    // canary is past the start of each block, where malloc can keep its
    // free-list data.
    let earlier: Vec<Vec<u8>> = (0..STALE_BLOCKS)
        .map(|_| {
            let mut block = vec![b'x'; STALE_BLOCK_LEN];
            block[64..64 + CANARY.len()].copy_from_slice(CANARY);
            block
        })
        .collect();
    drop(earlier);
    let reused = canary_copies_freed_by(CANARY, || {
        let blocks: Vec<Vec<u8>> =
            (0..STALE_BLOCKS).map(|_| Vec::with_capacity(STALE_BLOCK_LEN)).collect();
        drop(blocks);
    });
    assert_eq!(reused, 0, "the scan counted a canary from an earlier use of a block");

    // A panic in the scanned code disarms the scan.
    let panicked = std::panic::catch_unwind(|| canary_copies_freed_by(CANARY, || panic!("scan")));
    assert!(panicked.is_err());

    let plain_read = canary_copies_freed_by(CANARY, || {
        let content = std::fs::read_to_string(&path).expect("read the password file");
        let password = zeroize::Zeroizing::new(keygen_trim(&content).to_string());
        assert!(password.as_bytes().starts_with(CANARY));
    });
    assert!(plain_read > 0, "the scan must see the plain String of read_to_string");

    let zeroizing_read = canary_copies_freed_by(CANARY, || {
        let password = rvc_crypto::read_password_file(&path, keygen_trim).expect("read the file");
        assert_eq!(password.as_bytes(), &CONTENT[..CONTENT.len() - 3]);
    });
    assert_eq!(zeroizing_read, 0, "a regular-file read left a plain copy of the password");

    let leading = dir.path().join("leading.txt");
    std::fs::write(&leading, [LEADING, CONTENT].concat()).expect("write the password file");
    let start_trimmed = canary_copies_freed_by(CANARY, || {
        let password =
            rvc_crypto::read_password_file(&leading, |text| &text[LEADING.len()..text.len() - 3])
                .expect("read the file");
        assert_eq!(password.as_bytes(), &CONTENT[..CONTENT.len() - 3]);
    });
    assert_eq!(start_trimmed, 0, "a trim of the start left a plain copy of the password");

    let not_utf8 = dir.path().join("not-utf8.txt");
    std::fs::write(&not_utf8, [CONTENT, &b"\xff"[..]].concat()).expect("write the password file");
    let refused_read = canary_copies_freed_by(CANARY, || {
        let err = rvc_crypto::read_password_file(&not_utf8, keygen_trim).expect_err("not UTF-8");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    });
    assert_eq!(refused_read, 0, "a refused non-UTF-8 read left a plain copy of the password");

    #[cfg(unix)]
    assert_eq!(read_from_fifo(dir.path()), 0, "a growing read left a plain copy of the password");
}
