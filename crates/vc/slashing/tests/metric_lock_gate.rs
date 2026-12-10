//! Source lock: a test that moves a process-global metric holds its lock.
//!
//! `cargo test` runs the tests of one binary as threads of one process, and
//! nextest runs each test in its own process. A delta assertion on a global
//! counter or histogram is correct under both runners only when every test of
//! that binary that moves the metric holds the same lock across the call.
//!
//! The scan reads the tokens of each `fn` body, also inside macros such as
//! `proptest!`. A body that calls a trigger method must bind the lock to a
//! named guard in its first statement, so no metric read comes before the
//! lock. `let _ = …` drops the guard at once, and a guard in an inner block
//! drops at the end of that block.

use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

struct Rule {
    /// A file, or a directory that is scanned with all of its `.rs` files.
    path: &'static str,
    triggers: &'static [&'static str],
    lock: &'static str,
}

/// Import moves the conflict counter and both import histograms. Export moves
/// the synthetic-record counter. Prune moves the source-bound counter, and
/// every unit test in `src` shares one test binary, so the prune rule scans
/// all of `src`. A module other than `db::watermarks` imports the lock with
/// `use crate::db::watermarks::PRUNE_SOURCE_METRIC_LOCK;`.
const RULES: [Rule; 2] = [
    Rule {
        path: "tests/interchange.rs",
        triggers: &["import", "export", "export_pubkeys"],
        lock: "metrics_lock()",
    },
    Rule {
        path: "src",
        triggers: &["prune_below_watermarks"],
        lock: "PRUNE_SOURCE_METRIC_LOCK.lock()",
    },
];

/// Asserts that the import histograms are empty, so no test in it may import.
const IMPORT_FREE_FILE: &str = "tests/import_metrics_init.rs";

#[test]
fn every_test_that_moves_a_global_metric_holds_its_lock() {
    let mut hits = Vec::new();
    for rule in &RULES {
        for file in rust_files(rule.path) {
            let src = read(&file);
            for name in unguarded_fns(&src, rule.triggers, rule.lock) {
                hits.push(format!("{file}: fn {name} does not hold `{}` first", rule.lock));
            }
        }
    }
    assert!(hits.is_empty(), "unguarded metric tests:\n{}", hits.join("\n"));
}

#[test]
fn the_prune_rule_scans_every_src_module() {
    let files = rust_files(RULES[1].path);
    for module in ["src/lib.rs", "src/db/mod.rs", "src/db/watermarks.rs", "src/history.rs"] {
        assert!(files.iter().any(|file| file == module), "{module} is not scanned: {files:?}");
    }
}

#[test]
fn the_import_metrics_init_binary_does_not_import() {
    let src = read(IMPORT_FREE_FILE);
    let tokens: TokenStream = src.parse().expect("Rust source");
    assert!(!calls(tokens, &["import"]), "{IMPORT_FREE_FILE} must not call `.import(`");
}

fn read(relative: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative))
        .unwrap_or_else(|err| panic!("read {relative}: {err}"))
}

/// `relative` if it is a file, else each `.rs` file below it, sorted.
fn rust_files(relative: &str) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    collect_rust_files(root, &root.join(relative), &mut out);
    out.sort();
    out
}

fn collect_rust_files(root: &Path, path: &PathBuf, out: &mut Vec<String>) {
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("read_dir") {
            collect_rust_files(root, &entry.expect("entry").path(), out);
        }
    } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
        let relative = path.strip_prefix(root).expect("below the manifest dir");
        out.push(relative.to_str().expect("UTF-8 path").to_string());
    }
}

/// Names of the functions that call a trigger and do not take the lock first.
fn unguarded_fns(src: &str, triggers: &[&str], lock: &str) -> Vec<String> {
    let mut out = Vec::new();
    visit(src.parse().expect("Rust source"), triggers, lock, &mut out);
    out
}

fn visit(tokens: TokenStream, triggers: &[&str], lock: &str, out: &mut Vec<String>) {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    for (index, token) in tokens.iter().enumerate() {
        if let Some((name, body)) = fn_at(&tokens, index) {
            if calls(body.clone(), triggers) && !guarded(body, lock) {
                out.push(name);
            }
        }
        if let TokenTree::Group(group) = token {
            visit(group.stream(), triggers, lock, out);
        }
    }
}

/// `fn <name> … { body }`: the body is the first brace group after the name.
fn fn_at(tokens: &[TokenTree], index: usize) -> Option<(String, TokenStream)> {
    let is_fn = matches!(&tokens[index], TokenTree::Ident(ident) if ident == "fn");
    let Some(TokenTree::Ident(name)) = tokens.get(index + 1).filter(|_| is_fn) else {
        return None;
    };
    tokens[index + 2..].iter().find_map(|token| match token {
        TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
            Some((name.to_string(), group.stream()))
        }
        TokenTree::Punct(punct) if punct.as_char() == ';' => {
            Some((String::new(), TokenStream::new()))
        }
        _ => None,
    })
}

/// `.trigger(` anywhere in `tokens`, nested groups included.
fn calls(tokens: TokenStream, triggers: &[&str]) -> bool {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    tokens.iter().enumerate().any(|(index, token)| match token {
        TokenTree::Group(group) => calls(group.stream(), triggers),
        TokenTree::Punct(punct) if punct.as_char() == '.' => {
            matches!(
                (tokens.get(index + 1), tokens.get(index + 2)),
                (Some(TokenTree::Ident(method)), Some(TokenTree::Group(args)))
                    if args.delimiter() == Delimiter::Parenthesis
                        && triggers.iter().any(|trigger| method == trigger)
            )
        }
        _ => false,
    })
}

/// The first body statement is `let <name> = <lock>;`.
fn guarded(body: TokenStream, lock: &str) -> bool {
    statements(body).first().is_some_and(|statement| is_named_lock(statement, lock))
}

fn statements(body: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut out = vec![Vec::new()];
    for token in body {
        let end = matches!(&token, TokenTree::Punct(punct) if punct.as_char() == ';');
        out.last_mut().expect("one statement").push(token);
        if end {
            out.push(Vec::new());
        }
    }
    out
}

fn is_named_lock(statement: &[TokenTree], lock: &str) -> bool {
    let [TokenTree::Ident(keyword), TokenTree::Ident(binding), TokenTree::Punct(eq), rest @ ..] =
        statement
    else {
        return false;
    };
    let init: String = rest
        .iter()
        .take_while(|token| !matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
        .map(ToString::to_string)
        .collect();
    keyword == "let" && binding != "_" && eq.as_char() == '=' && init == lock
}

mod scan {
    use super::unguarded_fns;

    const TRIGGERS: &[&str] = &["import", "export"];
    const LOCK: &str = "metrics_lock()";

    fn flagged(src: &str) -> Vec<String> {
        unguarded_fns(src, TRIGGERS, LOCK)
    }

    #[test]
    fn a_guard_before_the_call_passes() {
        let src = r#"
fn ok() { let _guard = metrics_lock(); db.import(&file, &gvr).expect("x"); }
fn nested() { let _guard = metrics_lock(); { let file = db.export(&gvr); } }
fn none() { db.get_attestations(PUBKEY); }
fn text() { let _ = ".import(x)"; // db.export(&gvr)
}
"#;
        assert!(flagged(src).is_empty(), "{:?}", flagged(src));
    }

    #[test]
    fn a_missing_late_dropped_or_inner_guard_is_flagged() {
        let src = r#"
fn missing() { db.import(&file, &gvr).expect("x"); }
fn late() { db.export(&gvr); let _guard = metrics_lock(); }
fn dropped() { let _ = metrics_lock(); db.export(&gvr); }
fn inner() { { let _guard = metrics_lock(); } db.export(&gvr); }
fn other_lock() { let _guard = OTHER.lock(); db.import(&file, &gvr); }
fn read_first() { let before = synthetic_count(); let _guard = metrics_lock(); db.export(&gvr); }
"#;
        assert_eq!(
            flagged(src),
            ["missing", "late", "dropped", "inner", "other_lock", "read_first"]
        );
    }

    #[test]
    fn a_fn_inside_a_macro_or_closure_is_scanned() {
        let src = r#"
proptest! {
    #[test]
    fn in_macro(spec in strategy()) { let file = db.export(&gvr); }
}
fn closure() { let run = || db.import(&file, &gvr); run(); }
"#;
        assert_eq!(flagged(src), ["in_macro", "closure"]);
    }
}
