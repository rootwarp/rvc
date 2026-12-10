//! Source lock: every slot and epoch bind goes through `to_sql_i64`.
//!
//! Scans `crates/vc/slashing/src/**/*.rs`, including `#[cfg(test)]` modules, and
//! rejects an `as i64` cast in code. Comments and strings are ignored.

use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};

#[test]
fn no_as_i64_cast_remains_in_slashing_src() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    walk(&root, &mut hits);
    assert!(
        hits.is_empty(),
        "unchecked `as i64` casts remain in crates/vc/slashing/src:\n{}",
        hits.join("\n")
    );
}

fn walk(dir: &Path, hits: &mut Vec<String>) {
    let mut entries: Vec<_> =
        fs::read_dir(dir).expect("read_dir").map(|e| e.expect("entry")).collect();
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, hits);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            scan(&path, hits);
        }
    }
}

fn scan(path: &Path, hits: &mut Vec<String>) {
    let text = fs::read_to_string(path).expect("read source");
    for line in i64_cast_lines(&text) {
        hits.push(format!("{}:{line}", path.display()));
    }
}

/// Lines with an `as i64` cast. The Rust lexer drops comments and keeps a
/// string as one token, so neither can hide or fake a cast.
fn i64_cast_lines(src: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    collect(src.parse().expect("Rust source"), &mut lines);
    lines
}

fn collect(tokens: TokenStream, lines: &mut Vec<usize>) {
    let mut after_as = false;
    for token in tokens {
        let ident = match &token {
            TokenTree::Ident(ident) => ident.to_string(),
            _ => String::new(),
        };
        if after_as && ident == "i64" {
            lines.push(token.span().start().line);
        }
        after_as = ident == "as";
        if let TokenTree::Group(group) = token {
            collect(group.stream(), lines);
        }
    }
}

#[test]
fn scan_finds_a_cast_next_to_comments_and_strings() {
    let src = r#"
fn f(x: u64) -> i64 {
    let _ = "//"; let _ = x as /* c */ i64;
    let _ = "x as i64"; // x as i64
    g(x as
        i64)
}
"#;
    assert_eq!(i64_cast_lines(src), [3, 6]);
}
