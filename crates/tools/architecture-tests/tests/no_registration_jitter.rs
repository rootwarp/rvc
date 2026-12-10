//! W4-E6a (654-AC7): builder registration has no random delay.
//!
//! The scan reads each tracked `*.rs` file under `crates/vc` (`git ls-files`)
//! through [`rvc_architecture_tests::tracked_files`], so a tracked symlink, a
//! symlink on disk, or a symlinked directory fails the scan.
//! A file fails when it contains the name of the old delay helper or the old
//! delay log text. The scan skips this file, because the name of its test
//! contains the helper name. The file builds the two strings from parts.

use std::path::{Path, PathBuf};

use rvc_architecture_tests::{tracked_files, FixtureRepo, TrackedFile};

/// The strings that must not come back.
const FORBIDDEN: [&str; 2] = [concat!("jitter", "_seconds"), concat!("with", " jitter")];

/// This file, relative to the workspace root.
const THIS_FILE: &str = "crates/tools/architecture-tests/tests/no_registration_jitter.rs";

fn workspace_root() -> PathBuf {
    rvc_architecture_tests::workspace_root()
}

/// The tracked `*.rs` files under the validator client, relative to the workspace root.
///
/// A fixture repo has no `crates/vc` directory. The scan then reads `crates/`.
fn tracked_rs_files(root: &Path) -> Result<Vec<TrackedFile>, String> {
    let dirs: &[&str] = if root.join("crates/vc").is_dir() { &["crates/vc"] } else { &["crates"] };
    let files = tracked_files(root, "jitter", dirs)?;
    Ok(files
        .into_iter()
        .filter(|file| file.path().ends_with(".rs") && file.path() != THIS_FILE)
        .collect())
}

/// The number of scanned files, and each `path: needle` hit.
fn jitter_offenders(root: &Path) -> Result<(usize, Vec<String>), String> {
    let files = tracked_rs_files(root)?;
    let mut offenders = Vec::new();
    for file in &files {
        let source = file.read()?;
        for needle in FORBIDDEN.iter().filter(|needle| source.contains(**needle)) {
            offenders.push(format!("{}: {needle}", file.path()));
        }
    }
    Ok((files.len(), offenders))
}

#[test]
fn no_jitter_seconds_in_crates() {
    let root = workspace_root();
    let (scanned, offenders) = jitter_offenders(&root).unwrap_or_else(|err| panic!("{err}"));
    assert!(
        scanned > 100,
        "The scan must read the tracked crate sources, but it read {scanned} files."
    );
    assert!(
        offenders.is_empty(),
        "Builder registration must not have a random delay. Found:\n  {}",
        offenders.join("\n  ")
    );
}

#[test]
fn jitter_scan_refuses_a_symlinked_source() {
    let decoy_source = format!("fn f() {{ {}(); }}\n", FORBIDDEN[0]);
    let outside = FixtureRepo::new(&[("decoy.rs", decoy_source.as_str())]);
    let decoy = outside.root().join("decoy.rs");

    let repo = FixtureRepo::new(&[("crates/a/src/lib.rs", "fn a() {}\n")]);
    let scanned = jitter_offenders(repo.root());
    assert!(
        scanned.is_ok(),
        "a fixture with no crates/vc directory must still be scanned: {scanned:?}"
    );
    assert_eq!(scanned.unwrap(), (1, Vec::new()));

    repo.symlink(&decoy, "crates/a/src/link.rs");
    repo.add_all();
    let err = jitter_offenders(repo.root()).unwrap_err();
    assert!(
        err.contains("crates/a/src/link.rs") && err.contains("not a tracked regular file"),
        "{err}"
    );

    let repo = FixtureRepo::new(&[("crates/a/src/lib.rs", "fn a() {}\n")]);
    std::fs::remove_file(repo.root().join("crates/a/src/lib.rs")).unwrap();
    repo.symlink(&decoy, "crates/a/src/lib.rs");
    let err = jitter_offenders(repo.root()).unwrap_err();
    assert!(
        err.contains("crates/a/src/lib.rs") && err.contains("not a tracked regular file"),
        "{err}"
    );
}
