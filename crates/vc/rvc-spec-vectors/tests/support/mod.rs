//! Env-resolved vector root for integration tests.
//!
//! Lives under `tests/` so G-3 (`env_allowlist.rs`) never sees a production
//! `RVC_SPEC_VECTORS_*` read. Do not move this into `src/`.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use rvc_spec_vectors::loader::VectorRoot;

/// `RVC_SPEC_VECTORS_DIR` when set (a directory whose child is `tests/`).
/// Otherwise `<SPEC_VECTORS_DIR or target/spec-vectors>/consensus-specs/<tag>/<preset>`,
/// the tree `testing/fetch-vectors.sh` extracts. `tag` is `SPEC_TAG` in
/// `testing/generated.lock`. `preset` is `PRESET`, or `minimal`.
///
/// Missing cache: `RVC_SPEC_VECTORS_REQUIRED=1` panics (names the dir and
/// `make spec-vectors`); otherwise prints a skip line and returns `None`.
pub fn vector_root_from_env() -> Option<VectorRoot> {
    let dir = std::env::var("RVC_SPEC_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_vector_dir());
    // `is_dir()` alone is not enough: an empty mkdir would green REQUIRED=1.
    if is_vector_cache(&dir) {
        Some(VectorRoot::new(&dir).unwrap_or_else(|e| panic!("vector root {}: {e}", dir.display())))
    } else if vectors_required() {
        panic!("{}", cache_absent_message(&dir));
    } else {
        eprintln!("skipping: {}", cache_absent_message(&dir));
        None
    }
}

fn is_vector_cache(dir: &Path) -> bool {
    dir.join("tests").is_dir()
}

fn vectors_required() -> bool {
    matches!(std::env::var("RVC_SPEC_VECTORS_REQUIRED"), Ok(v) if v == "1")
}

fn cache_absent_message(dir: &Path) -> String {
    format!("vector cache missing at {}; run `make spec-vectors`", dir.display())
}

/// Fetch root plus `consensus-specs/<tag>/<preset>`. `RVC_SPEC_VECTORS_DIR` does not apply.
pub(crate) fn default_vector_dir() -> PathBuf {
    let preset = std::env::var("PRESET").unwrap_or_else(|_| "minimal".to_owned());
    assert!(
        is_safe_tag(&preset),
        "PRESET `{preset}` must match [A-Za-z0-9._-]+ and must not be `.` or `..`"
    );
    fetch_root().join("consensus-specs").join(spec_tag()).join(preset)
}

fn fetch_root() -> PathBuf {
    if let Ok(dir) = std::env::var("SPEC_VECTORS_DIR") {
        return PathBuf::from(dir);
    }
    workspace_root().join("target/spec-vectors")
}

fn workspace_root() -> PathBuf {
    repo_root::workspace_root_from(Path::new(env!("CARGO_MANIFEST_DIR")))
        .expect("workspace Cargo.toml")
}

pub(crate) fn spec_tag() -> String {
    let lock = workspace_root().join("testing/generated.lock");
    let text =
        std::fs::read_to_string(&lock).unwrap_or_else(|e| panic!("read {}: {e}", lock.display()));
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(tag) = line.strip_prefix("SPEC_TAG=") else {
            continue;
        };
        let tag = tag.trim();
        if tag.is_empty() {
            continue;
        }
        assert!(
            is_safe_tag(tag),
            "SPEC_TAG `{tag}` in {} must match [A-Za-z0-9._-]+ and must not be `.` or `..`",
            lock.display()
        );
        return tag.to_owned();
    }
    panic!("SPEC_TAG missing from {}", lock.display());
}

/// Same constraints as a cache path segment: one component, no slashes.
pub(crate) fn is_safe_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag != "."
        && tag != ".."
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
