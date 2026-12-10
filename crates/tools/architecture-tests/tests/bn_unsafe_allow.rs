//! Reviewed allow-list for production `unsafe` in beacon-node crates.
//!
//! The workspace lint is `unsafe_code = "deny"`.
//! A file on this list sets `#![allow(unsafe_code)]`.
//! Each `unsafe` block has a `// SAFETY:` comment.
//! The decision record is `docs/decisions/eth-swarm-monorepo.md`.

use std::fs;
use std::path::Path;

/// Production files that may contain `unsafe`. The list is sorted.
const PRODUCTION_UNSAFE: &[&str] = &["crates/bn/cl-verify-cache/src/persist.rs"];

fn code_of(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

fn is_allow_attribute(code: &str) -> bool {
    code.contains("allow(unsafe_code)")
}

fn file_has_production_unsafe(text: &str) -> bool {
    text.lines().any(|line| {
        let code = code_of(line);
        code.contains("unsafe") && !is_allow_attribute(code)
    })
}

fn has_file_level_allow(text: &str) -> bool {
    text.lines().any(|line| {
        let code = code_of(line).trim();
        code == "#![allow(unsafe_code)]" || code.starts_with("#![allow(unsafe_code)]")
    })
}

fn walk_src(dir: &Path, root: &Path, hits: &mut Vec<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_src(&path, root, hits);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if !rel.contains("/src/") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {rel}: {err}"));
        if file_has_production_unsafe(&text) {
            hits.push(rel);
        }
    }
}

fn assert_safety_on_each_block(text: &str, path: &str) {
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let code = code_of(line);
        if !code.contains("unsafe") || is_allow_attribute(code) {
            continue;
        }
        let start = index.saturating_sub(5);
        let has_safety = lines[start..=index].iter().any(|near| near.contains("// SAFETY:"));
        assert!(has_safety, "{path}:{} unsafe block has no // SAFETY: comment", index + 1);
    }
}

#[test]
fn production_unsafe_files_are_on_the_reviewed_list() {
    let root = rvc_architecture_tests::workspace_root();
    let mut hits = Vec::new();
    walk_src(&root.join("crates/bn"), &root, &mut hits);
    hits.sort();
    let mut listed: Vec<&str> = PRODUCTION_UNSAFE.to_vec();
    listed.sort_unstable();
    assert_eq!(listed, PRODUCTION_UNSAFE, "PRODUCTION_UNSAFE must stay sorted");

    for hit in &hits {
        assert!(
            PRODUCTION_UNSAFE.contains(&hit.as_str()),
            "production unsafe is not on the reviewed allow-list: {hit}"
        );
    }
    for path in PRODUCTION_UNSAFE {
        let text =
            fs::read_to_string(root.join(path)).unwrap_or_else(|err| panic!("read {path}: {err}"));
        assert!(has_file_level_allow(&text), "{path} must set #![allow(unsafe_code)]");
        assert!(
            hits.iter().any(|hit| hit == path),
            "{path} is on the allow-list and has no production unsafe"
        );
        assert_safety_on_each_block(&text, path);
    }
}
