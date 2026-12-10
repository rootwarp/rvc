//! ARCH-5c / ARCH-P1-6: one `DEFAULT_SIGN_TIMEOUT` and one non-slashable flow.
//!
//! `SigningGate` and `SignerService` must differ only in policy inputs, not in a
//! duplicated timeout constant or a second copy of the non-slashable sign path.
//! These source-text assertions are the workspace grep gate the PRD names.
//! The delegation and `timeout(sign)` checks parse the source with `syn`, so
//! they are in `crates/tools/architecture-tests/tests/nonslashable_delegation.rs`.

use std::path::{Path, PathBuf};

fn signer_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let read_dir = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// `rg -c 'const DEFAULT_SIGN_TIMEOUT' crates/vc/signer/src` must return 1.
#[test]
fn test_one_default_sign_timeout_declaration() {
    let mut files = Vec::new();
    collect_rs(&signer_src_dir(), &mut files);
    files.sort();

    let mut hits = Vec::new();
    for path in &files {
        let source = std::fs::read_to_string(path).expect("read signer src");
        for (idx, line) in source.lines().enumerate() {
            if line.contains("const DEFAULT_SIGN_TIMEOUT") {
                hits.push(format!("{}:{}: {}", path.display(), idx + 1, line.trim()));
            }
        }
    }

    assert_eq!(
        hits.len(),
        1,
        "ARCH-P1-6: expected exactly one `const DEFAULT_SIGN_TIMEOUT` in crates/vc/signer/src; found:\n{}",
        hits.join("\n")
    );
}
