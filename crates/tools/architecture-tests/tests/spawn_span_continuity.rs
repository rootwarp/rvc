//! TRC-6c: pin production executor sites to tracing ADR-009.
//!
//! Scans **tracked** sources only: `crates/vc/rvc` and `bin/rvc`, through
//! [`rvc_architecture_tests::tracked_files`]. Each scan directory is a tracked
//! tree. Each tracked entry under it, of any name, is a regular file (`100644`
//! or `100755`) at index stage 0, and each read is of a regular file on disk
//! whose real path is its repo path. A non-UTF-8 path, a tracked symlink (also
//! a directory symlink without `.rs`), a submodule, an unmerged entry, a file
//! reached through a symlinked directory, or a file that cannot be read is an
//! error. The census and each loop file are read through
//! [`rvc_architecture_tests::read_tracked_file`], with the same checks.
//! A path is kept when it ends in `.rs`, unless it is under a `/tests/`
//! segment that is a crate's integration-test directory, or a `src/`
//! directory whose parent module files (`dir.rs` and `dir/mod.rs`, or
//! `lib.rs` and `main.rs` for `src/tests/`) declare `mod tests` at their top
//! level only with `#[cfg(test)]`. An ungated or other-cfg top-level
//! `mod tests` in any of them, or a parent that does not lex, keeps the path.
//! A `mod tests` inside a delimiter group does not count. `mod r#tests` is
//! `mod tests`. Any other `/tests/`
//! path is scanned as production code.
//!
//! A site is an executor call whose method is `spawn`, `spawn_result`,
//! `register`, `register_result`, or `register_opt`. The receiver is an ident
//! that ends in `executor`, ASCII case ignored, followed by any number of `?`,
//! `)`, `()` calls, or `.clone()`, then `.method`. A call with arguments in
//! that chain (`get_executor(x).spawn(..)`) fails the file: the scan would
//! have to read a call inside the receiver. So `(executor).spawn`,
//! `executor?.spawn`, `executor().spawn`, `Arc::clone(&executor).spawn` and
//! `EXECUTOR.spawn` count. UFCS `TaskExecutor::spawn(&executor, ..)` counts
//! when the ident before `::method` ends in `Executor`; its task is the second
//! argument. In a macro body, `$executor.spawn(..)` is read like
//! `executor.spawn(..)`. Any other `$name` receiver of those methods in the
//! production prefix fails the file, because the scan cannot tell what the
//! metavariable holds. An alias (`let ex = &executor`), another adapter
//! (`.as_ref()`), a `<T>::method` path, or a method value
//! (`let f = TaskExecutor::spawn`) is not seen: that needs types, not tokens.
//! `spawn_blocking` is not a site. `RawIdent` on a receiver or a method is that
//! ident with `r#` removed. Comments and strings are not idents.
//!
//! `register_opt` is a site unless its last argument is the `None` sentinel:
//! `None`, `Option::None`, or `std::option::Option::None` (also `core`, with a
//! leading `::`), each segment with an optional `::<...>`, and nothing after
//! it. One wrapped in `()` or `{}` is still the sentinel. `r#None` is `None`,
//! but the item resolver refuses a raw ident, so that file fails. Anything
//! else is a site and fails closed: `[None][0]`, `{ x; None }`,
//! `None::<()> as X`, `None.or(..)`. Commas split the argument list on `()`
//! `[]` `{}` depth only; `<` and `>` do not nest there.
//!
//! A turbofish `::<` skip treats `()` `[]` `{}` groups as opaque, and the `>`
//! of `->` does not close it, so `::<fn() -> u8>` and `::<{1 > 0}>` close on
//! their own `>`. An unmatched `)` `]` `}` or a `;` ends the skip without a
//! match (inside a recognized call, its own `)` is such a closer): that `::<`
//! is macro text, not a call, and the scan goes on at the next token. A `::<`
//! with no closer before the end of the file is `unclosed turbofish`. After a
//! call, the scan goes on from the method token, so a call nested in the
//! turbofish or the arguments is visited too. The input of a bare
//! `stringify!` is text and is skipped, but only in a file where the ident
//! `stringify` appears as nothing else (no path such as `std::stringify!`, no
//! `macro_rules! stringify`, no `use` of it) and with no glob import. In any
//! other file, `stringify!` input is read as code. A `use` tree that the scan
//! does not fully parse fails the file, and the error names its line and text:
//! the scan reads plain idents, `::`, `{ .. }` groups, `as name`, and one
//! `*` at the end outside a group. So a `*` in a group (`use m::{*}`), a `$`
//! metavariable or repetition, or a raw ident in the path is an error. The
//! bn-manager scan uses the same parser (`use_item`) and the same rule. Other
//! macro input is read as code.
//!
//! The production cut is the first token `#[cfg(test)]` followed by `mod`
//! (`bn_test_cut`). A bare `#[cfg(test)]` does not end the region.
//! `liveness_loop.rs` has method-level attributes above the production spawn.
//! A call at or after the attribute is not a site. `bn_test_cut` errors when a
//! non-gap token follows the module. This scan returns that error when a call
//! it recognizes starts at or after the module end, including one nested in an
//! earlier call's arguments. A tail with no such call still uses the cut. The
//! production prefix is checked with the lexer mask, so a multibyte
//! char literal or a `c"…"` literal there fails the file, and the error names
//! the line and the literal. One inside the test module is outside that
//! prefix. The `#[cfg(test)] mod` of the cut is at the file's top level, or the
//! file fails: a macro that hides the test module (`m!(#[cfg(test)] mod t {})`,
//! with `()`, `[]` or `{}`) or a test module inside another item cannot hide
//! the code after it.
//! A `///` or `//!` line is a comment, not a call, so the `run` doc comment in
//! `liveness_loop.rs` ("Spawns no tasks") is not a spawn. A call under a bare
//! `#[cfg(test)]` above the module, on a statement or on a function, is still
//! a production site. That over-counts and fails closed; a cut at the bare
//! attribute would drop the liveness spawn.
//!
//! A site passes only when:
//!
//! 1. the immediately preceding non-empty line is a `// detached:` line
//!    comment token (that text in a string or a block comment is not), or
//! 2. it is one of the six shape-B spawns in
//!    `plan/tracing-2026-08-06/spawn-census.md`, and the loop **file** named there
//!    contains `follows_from` and one `parent: None,` whose next argument is the
//!    task string, and the item that holds the root is the census loop item.
//!    The first `loop {` after the root inside the root's block must be
//!    provably in place, or the row fails (fail closed). The `loop` opens a
//!    statement (after `;` `{` `}`), is a match arm value, is the value of a
//!    statement `let NAME =`, or is one of those behind a label. Every opener
//!    between it and the root's block is a `{` (a `(` or `[` group fails) in
//!    one exact shape: a bare or labeled block in such a position, `else {`
//!    after an accepted `if`, `loop {`, or an `if`/`while`/`for`/`match` head
//!    whose keyword is in such a position and whose head tokens are idents,
//!    literals, `()`/`[]` groups, paths, and comparison or arithmetic
//!    operators (no `|`, `->`, `!` macro, `async`, `move`, `const`, `unsafe`,
//!    and `=` only in `if let`/`while let`). Any other block fails the row. A
//!    loop outside the root's block or above the root does not count.
//!    The scan does not prove that the loop runs: a `return;` above it passes.
//!    The loop file is a tracked regular file whose real path is its repo path.
//!
//! A window around the spawn line is not classification (2). `monitoring_push` and
//! `proposer_config_refresh` are spawned in `bootstrap/tasks.rs`; their loops live
//! in other files. The allow-list is empty. The pin is 18 (6 shape B, 12 detached,
//! shape A = 0).
//!
//! Census rows are content anchors. A production site is `(file, enclosing
//! item, task, call)`. A shape-B loop is `(loop file, item containing the
//! loop)`. A not-site is `(file, enclosing item, task)`. The task is the whole
//! first argument (the second for UFCS): a plain string literal, or the name of a `const` in the
//! production prefix. That const is an item outside every `()` `[]` `{}` (not
//! in an `impl`, `trait`, `mod`, function body, attribute, or macro call), has
//! no `#[cfg]` or `#[cfg_attr]`, and its initializer is a plain string
//! followed by `;`. A const generic parameter (`<const X: usize>`) is not a
//! declaration. A second `const` of that name at any depth, an initializer
//! that is not a plain string, a type that cannot be skipped before the next
//! item keyword, any other ident of that name in the prefix (a `let`,
//! `static`, `use`, parameter, pattern, or `$NAME`), or a glob `use` inside any
//! delimiter group fails the call that uses the name. The lookup is
//! lexical, not a scope resolver; those refusals close the shadowing gaps it
//! can see. The next token after the task argument is a comma.
//! `enclosing_item` resolves the item on that prefix. A `mod`, `impl`, `trait`,
//! or `macro_rules!` inside a function keeps that function as a prefix. A hit
//! inside an item whose name is declared twice, an untrusted token stream, a
//! raw or non-ASCII ident the resolver refuses, or a hit outside every fn and
//! `macro_rules!` fails the file. The call scan still sees a call in that file;
//! the anchor does not return a successful list that omitted it. A blank line
//! does not change an anchor.
//!
//! The census markdown is strict. Each table section is found by the one `#`
//! heading that contains its name; none or two is an error, and a heading in a
//! code fence does not count. The header names the expected columns, and the
//! separator follows it. An indented row, a later row with `---`, a code fence,
//! a second table, a short row, an empty cell, or a line pin is an error. A
//! census path cell is repo-relative.
//!
//! Physical lines still decide three things: the `// detached:` rule (the
//! preceding non-empty line, which must start with a line comment token), the
//! liveness column-0 module attribute, and the diagnostic line in a failure.
//! `SourceItems` parses bytes, not lexer tokens.
//!
//! Known gaps. Each one needs more than a token rule:
//! - An alias receiver (`let ex = &executor; ex.spawn(..)`) is not seen.
//! - The scan does not prove that a shape-B loop is reached: a `return;` above
//!   it or an `if false` around it still passes. That needs control flow, not
//!   tokens. A block the shape list does not name fails the row, so a
//!   closure, `async`, `const`, macro body, or `()`/`[]` group on the path is
//!   refused at the token layer.
//! - The task lookup is lexical. It cannot see a name that a macro expansion
//!   or a top-level glob import brings in where a call resolves it.
//! - `SourceItems` refuses a raw or non-ASCII ident in the prefix. That fails
//!   the file; resolving those idents needs a change to the shared resolver.
//! - A `macro_rules! stringify` from another file (`#[macro_use]`) is not
//!   seen, so a bare `stringify!` there is still skipped. Macro scope crosses
//!   files, and this scan reads one file at a time.
//!
//! `census_anchors_match_sources` checks those rows, the liveness content
//! shape, and the bn-manager section. The liveness shape is token order: the
//! first bare `#[cfg(test)]` sits on a function, a later bare `#[cfg(test)]`
//! does not, and a column-0 `#[cfg(test)]` is followed by `mod`. The production
//! spawn is after that first attribute and before the module attribute.
//!
//! The bn-manager section is separate. Its rows name the enclosing item.
//! An untrusted token stream fails that file. The production site list comes
//! from `find_production_sites`. Not-sites use the same `executor_calls` scan.
//!
//! The bn-manager scan (`bn_hits`) reads each tracked `.rs` file of
//! `crates/vc/bn-manager`, except test-only paths (`test_only_path`, the same rule
//! as the executor scan): the integration tests in `crates/vc/bn-manager/tests/`,
//! and a `src/**/tests/` module whose tracked parent module files declare
//! `mod tests` only with `#[cfg(test)]`. Any other module under
//! `src/**/tests/` is scanned. A hit is one of these:
//! - a `tokio::spawn` or `tokio::task::spawn` path with any next token,
//!   outside a `use` item;
//! - a `use` item (also a root-braced tree, for example `use {tokio::{spawn}};`)
//!   with a path that names `tokio` and ends in `spawn`, `task`, or `tokio`
//!   (with or without `as`), or ends in `*`;
//! - an `extern crate tokio`.
//!
//! A hit at module level fails the file, thus `use tokio::spawn as sp;` and
//! `use tokio as t;` fail it too. `spawn_blocking`, `spawn_local`,
//! `Handle::spawn`, and `JoinSet::spawn` are not raw tokio spawns and are not
//! counted. A `#[path = ..]` attribute, an `include!`, or a `use` of
//! `include` (with or without `as`) in production code fails the file,
//! because it can name a file that the tracked list does not. A `use` tree
//! that `use_item` does not parse (the rule above) also fails the file in
//! production code, because it can import a spawn or `include` under a name
//! the scan cannot see. The error names the line and the text of the item.
//!
//! Test code is a set of item regions, not a cut (`bn_test_regions`). An outer
//! `#[cfg(test)]`, `#[cfg(test,)]`, or `#[cfg(all(.., test, ..))]` covers the
//! body of the `mod NAME { .. }`, `fn NAME`, `impl`, or `trait NAME` after it,
//! at any depth, or the `{ .. }` block after it. A `fn` without a name is a
//! `fn()` type, and a `,` ends a header, so a gated field type does not open a
//! region. An inner `#![cfg(test)]` covers the file at the top level, or its
//! `mod NAME { .. }`. Code after a test module is scanned. No region opens
//! inside a macro body or a macro call, because a macro can move or drop the
//! attribute. Gated code that is not in a region is scanned as production.
//! That over-counts and fails closed: a gated statement or `let`, a `use` or
//! `const`, a body-less `mod NAME;`, an inner `#![cfg(test)]` in a function, a
//! test cfg in a macro, a `fn` or `impl` with a `,` in its generics, and a
//! `fn` whose generic default holds a `{ .. }` (the region is that default
//! only).
//!
//! bn-manager known gaps. Each one needs more than a token rule:
//! - Another crate that re-exports `tokio::spawn` under its own path
//!   (`other::spawn`) is not seen. That needs name resolution across crates.
//! - `SourceItems` refuses a raw ident in the names and bodies it reads
//!   (`mod r#tests`). It does not read headers or attributes, so a raw ident
//!   there does not fail the file.
//! - A `macro_rules!` in a parameter's const block resolves to the function,
//!   not to `fn::macro_rules!m`. The shared resolver skips the signature.

use ra_ap_rustc_lexer::{strip_shebang, tokenize, FrontmatterAllowed, LiteralKind, TokenKind};
use rvc_architecture_tests::{
    git_command, non_code_spans, read_tracked_file, repo_rel, tracked_files, SourceItems,
    TrackedFile,
};

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Production-site pin. 6 shape B + 12 detached + shape A = 0.
const PIN: usize = 18;
const SHAPE_B_PIN: usize = 6;
const DETACHED_PIN: usize = 12;
const SHAPE_A_PIN: usize = 0;

const CENSUS: &str = "plan/tracing-2026-08-06/spawn-census.md";
const SHAPE_B_HEADER: &[&str] = &["Task", "Spawn file", "Spawn item", "Loop file", "Loop item"];

/// Empty. A site is classified by a `// detached:` comment or a census shape-B
/// row. Entries are never an escape hatch.
const ALLOW_LIST: &[(&str, u32)] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Spawn,
    Register,
    RegisterOpt,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Register => "register",
            Self::RegisterOpt => "register_opt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Site {
    path: String,
    /// Diagnostic only. Census keys do not use it.
    line: usize,
    item: String,
    task: String,
    kind: Kind,
    /// Immediately preceding non-empty line is a `// detached:` comment.
    detached: bool,
    text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NotSite {
    path: String,
    item: String,
    task: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShapeBRow {
    task: String,
    spawn_path: String,
    spawn_item: String,
    loop_path: String,
    loop_item: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Detached,
    ShapeB,
    /// Census row matched, but the loop file lacks `parent: None` / `follows_from`.
    ShapeBLoopMissing,
    /// Shape-B spawn line also carries `// detached:`.
    ShapeBWithDetached,
    Unclassified,
}

fn workspace_root() -> PathBuf {
    rvc_architecture_tests::workspace_root()
}

// ---------------------------------------------------------------------------
// Tracked-file scan
// ---------------------------------------------------------------------------

/// Tracked `.rs` files, except test-only `/tests/` paths ([`test_only_path`]).
fn scanned_rs(root: &Path, files: Vec<TrackedFile>) -> Vec<TrackedFile> {
    files
        .into_iter()
        .filter(|file| file.path().ends_with(".rs") && !test_only_path(root, file.path()))
        .collect()
}

fn paths(files: Vec<TrackedFile>) -> Vec<String> {
    files.iter().map(|file| file.path().to_string()).collect()
}

fn read_all(files: Vec<TrackedFile>) -> Result<Vec<(String, String)>, String> {
    files.into_iter().map(|file| Ok((file.path().to_string(), file.read()?))).collect()
}

fn executor_files(root: &Path) -> Result<Vec<TrackedFile>, String> {
    Ok(scanned_rs(root, tracked_files(root, "executor", &["crates/vc/rvc", "bin/rvc"])?))
}

fn tracked_rs_files(root: &Path) -> Result<Vec<String>, String> {
    Ok(paths(executor_files(root)?))
}

/// The census, read as a tracked regular file.
fn census_text(root: &Path) -> Result<String, String> {
    read_tracked_file(root, CENSUS)
}

// The production cut is `executor_cut`: the first `#[cfg(test)]` followed by `mod`.
// A bare attribute does not end the region.

#[derive(Debug)]
struct ExecHit {
    at: usize,
    /// Token index just before the task argument: `open`, or the first comma of a UFCS call.
    task_from: usize,
    kind: Kind,
    is_site: bool,
    /// `$name.spawn(..)` in a macro body, where `name` does not end in `executor`.
    metavar: Option<String>,
}

fn exec_method(name: &str) -> Option<Kind> {
    match name {
        "spawn" | "spawn_result" => Some(Kind::Spawn),
        "register" | "register_result" => Some(Kind::Register),
        "register_opt" => Some(Kind::RegisterOpt),
        _ => None,
    }
}

/// `None`, `Option::None`, or `std::option::Option::None` (also `core`, with
/// a leading `::`), from `start` up to `end` and nothing else. Each segment can
/// carry `::<...>`. One wrapped in `()` or `{}` is still the sentinel.
fn none_sentinel(src: &str, toks: &[(usize, usize, TokenKind)], start: usize, end: usize) -> bool {
    let i = next_solid(toks, start);
    if i >= end {
        return false;
    }
    let group = match toks[i].2 {
        TokenKind::OpenParen => Some((TokenKind::OpenParen, TokenKind::CloseParen)),
        TokenKind::OpenBrace => Some((TokenKind::OpenBrace, TokenKind::CloseBrace)),
        _ => None,
    };
    if let Some((open, close)) = group {
        return skip_until_before(toks, i, end, open, close).is_some_and(|after| {
            next_solid(toks, after) >= end && none_sentinel(src, toks, i + 1, after - 1)
        });
    }
    let leading = path_sep(toks, i, end);
    let mut j = leading.unwrap_or(i);
    let mut segs = Vec::new();
    loop {
        let Some(word) = toks.get(j).filter(|_| j < end).and_then(|tok| call_word(src, tok)) else {
            return false;
        };
        segs.push(word);
        j = next_solid(toks, j + 1);
        if j >= end {
            break;
        }
        let Some(next) = path_sep(toks, j, end) else {
            return false;
        };
        j = next;
        if toks.get(j).is_some_and(|tok| tok.2 == TokenKind::Lt) {
            let Angles::Closed(after) = skip_angles(toks, j, end) else {
                return false;
            };
            j = next_solid(toks, after);
            if j >= end {
                break;
            }
            let Some(next) = path_sep(toks, j, end) else {
                return false;
            };
            j = next;
        }
    }
    match segs.as_slice() {
        ["None"] | ["Option", "None"] => leading.is_none(),
        ["std" | "core", "option", "Option", "None"] => true,
        _ => false,
    }
}

/// The index after a `::` at `i`, when both colons sit before `end`.
fn path_sep(toks: &[(usize, usize, TokenKind)], i: usize, end: usize) -> Option<usize> {
    let second = next_solid(toks, i + 1);
    (second < end
        && toks.get(i).is_some_and(|tok| tok.2 == TokenKind::Colon)
        && toks[second].2 == TokenKind::Colon)
        .then(|| next_solid(toks, second + 1))
}

/// How a `<...>` list that opens at `lt` ends.
#[derive(Debug, PartialEq)]
enum Angles {
    /// The index after the matching `>`.
    Closed(usize),
    /// An unmatched `)` `]` `}` or a `;` comes first, so the `<` does not
    /// open generic arguments. Inside a call, its own `)` is such a closer.
    Bounded,
    /// No closer before `end`: the end of the file, or of a `None` argument.
    Open,
}

/// `()` `[]` `{}` groups are opaque, and the `>` of `->` does not close.
fn skip_angles(toks: &[(usize, usize, TokenKind)], lt: usize, end: usize) -> Angles {
    let mut depth = 0usize;
    let mut n = lt;
    while n < end {
        let pair = match toks[n].2 {
            TokenKind::OpenParen => Some((TokenKind::OpenParen, TokenKind::CloseParen)),
            TokenKind::OpenBracket => Some((TokenKind::OpenBracket, TokenKind::CloseBracket)),
            TokenKind::OpenBrace => Some((TokenKind::OpenBrace, TokenKind::CloseBrace)),
            _ => None,
        };
        if let Some((open, close)) = pair {
            match skip_until(toks, n, open, close) {
                Some(after) if after <= end => n = after,
                Some(_) => return Angles::Bounded,
                None => return Angles::Open,
            }
            continue;
        }
        match toks[n].2 {
            TokenKind::Lt => depth += 1,
            TokenKind::Gt if is_arrow_head(toks, n) => {}
            TokenKind::Gt => {
                depth -= 1;
                if depth == 0 {
                    return Angles::Closed(n + 1);
                }
            }
            TokenKind::CloseParen
            | TokenKind::CloseBracket
            | TokenKind::CloseBrace
            | TokenKind::Semi => return Angles::Bounded,
            _ => {}
        }
        n += 1;
    }
    Angles::Open
}

/// The `>` of `->`: a `-` ends on the byte where this `>` starts.
fn is_arrow_head(toks: &[(usize, usize, TokenKind)], n: usize) -> bool {
    n > 0 && toks[n - 1].2 == TokenKind::Minus && toks[n - 1].1 == toks[n].0
}

/// Last argument, found from the end. `()` `[]` `{}` nest. `<` and `>` do not.
fn last_arg_is_none(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    open: usize,
    close: usize,
) -> bool {
    let mut paren = 0i32;
    let mut brack = 0i32;
    let mut brace = 0i32;
    let mut end = close;
    let mut saw = false;
    let mut i = close;
    while i > open {
        i -= 1;
        let kind = toks[i].2;
        let flat = paren == 0 && brack == 0 && brace == 0;
        // A closer at flat depth is part of the last argument (`{ Some(h) }`).
        if flat && !matches!(kind, TokenKind::Comma) && !is_gap(kind) {
            saw = true;
        }
        match kind {
            TokenKind::CloseParen => paren += 1,
            TokenKind::OpenParen => paren -= 1,
            TokenKind::CloseBracket => brack += 1,
            TokenKind::OpenBracket => brack -= 1,
            TokenKind::CloseBrace => brace += 1,
            TokenKind::OpenBrace => brace -= 1,
            TokenKind::Comma if flat => {
                if saw {
                    return none_sentinel(src, toks, i + 1, end);
                }
                end = i;
            }
            _ => {}
        }
    }
    saw && none_sentinel(src, toks, open + 1, end)
}

/// A bare `stringify!` in this file is the std macro: the ident `stringify`
/// appears only as a bare `stringify!`, never after `::`, in a `macro_rules!`,
/// or in a `use`, and the file has no glob import (`use m::*`). A `use` item
/// that [`use_item`] does not parse is an error.
fn stringify_is_std(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<bool, String> {
    let mut glob = false;
    let mut prev: Option<usize> = None;
    for (i, tok) in toks.iter().enumerate() {
        if is_gap(tok.2) {
            continue;
        }
        let after_path = prev.is_some_and(|p| toks[p].2 == TokenKind::Colon);
        if use_keyword(src, toks, i) {
            glob |= use_item(src, toks, i)?.0.iter().any(|(_, star)| *star);
        }
        if call_word(src, tok) == Some("stringify") {
            let bang = toks.get(next_solid(toks, i + 1)).is_some_and(|t| t.2 == TokenKind::Bang);
            if !bang || after_path || tok.2 == TokenKind::RawIdent {
                return Ok(false);
            }
        }
        prev = Some(i);
    }
    Ok(!glob)
}

/// The token after a `stringify!` group at `i`. Its input is text, not a call.
fn stringify_end(src: &str, toks: &[(usize, usize, TokenKind)], i: usize) -> Option<usize> {
    if !word_is(src, toks, i, "stringify") {
        return None;
    }
    let bang = next_solid(toks, i + 1);
    if toks.get(bang)?.2 != TokenKind::Bang {
        return None;
    }
    let open = next_solid(toks, bang + 1);
    match toks.get(open)?.2 {
        TokenKind::OpenParen => skip_until(toks, open, TokenKind::OpenParen, TokenKind::CloseParen),
        TokenKind::OpenBracket => {
            skip_until(toks, open, TokenKind::OpenBracket, TokenKind::CloseBracket)
        }
        TokenKind::OpenBrace => skip_until(toks, open, TokenKind::OpenBrace, TokenKind::CloseBrace),
        _ => None,
    }
}

/// The method token and kind of an executor call that starts at `i`, and
/// whether it is UFCS. A receiver is an ident that ends in `executor` (ASCII
/// case ignored), then `?`, `)`, a `(...)` call, or `.clone()`, any number of
/// times, then `.method`. UFCS is `<ident ending in Executor>::method`. A
/// `metavar` receiver (`$name`) skips the name and UFCS checks. The last
/// flag is set when a `(...)` call in the chain has arguments: the scan
/// cannot read a call there, so the caller fails the file.
fn exec_receiver(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    i: usize,
    metavar: bool,
) -> Option<(usize, Kind, bool, bool)> {
    let word = call_word(src, &toks[i])?;
    let ufcs = path_sep(toks, next_solid(toks, i + 1), toks.len());
    if let Some(name) = ufcs.filter(|_| !metavar && word.ends_with("Executor")) {
        let kind = toks.get(name).and_then(|tok| call_word(src, tok)).and_then(exec_method)?;
        return Some((name, kind, true, false));
    }
    if !metavar && !word.to_ascii_lowercase().ends_with("executor") {
        return None;
    }
    let mut r = i;
    let mut args = false;
    loop {
        let j = next_solid(toks, r + 1);
        match toks.get(j)?.2 {
            TokenKind::Question | TokenKind::CloseParen => r = j,
            TokenKind::OpenParen => {
                r = skip_until(toks, j, TokenKind::OpenParen, TokenKind::CloseParen)? - 1;
                args |= next_solid(toks, j + 1) != r;
            }
            TokenKind::Dot => {
                let name = next_solid(toks, j + 1);
                if word_is(src, toks, name, "clone") {
                    let open = next_solid(toks, name + 1);
                    let close = next_solid(toks, open + 1);
                    if toks.get(open).is_some_and(|tok| tok.2 == TokenKind::OpenParen)
                        && toks.get(close).is_some_and(|tok| tok.2 == TokenKind::CloseParen)
                    {
                        r = close;
                        continue;
                    }
                }
                let kind = call_word(src, toks.get(name)?).and_then(exec_method)?;
                return Some((name, kind, false, args));
            }
            _ => return None,
        }
    }
}

/// The first comma at `()` `[]` `{}` depth 0 between `open` and `close`.
fn first_comma(toks: &[(usize, usize, TokenKind)], open: usize, close: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (n, tok) in toks.iter().enumerate().take(close).skip(open + 1) {
        match tok.2 {
            TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth += 1,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => depth -= 1,
            TokenKind::Comma if depth == 0 => return Some(n),
            _ => {}
        }
    }
    None
}

fn executor_calls(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<Vec<ExecHit>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    // Exclusive token index of the call whose arguments we are inside.
    let mut limit = vec![toks.len()];
    let std_stringify = stringify_is_std(src, toks)?;
    while i < toks.len() {
        while limit.len() > 1 && i >= *limit.last().unwrap() {
            limit.pop();
        }
        if let Some(after) = std_stringify.then(|| stringify_end(src, toks, i)).flatten() {
            i = after;
            continue;
        }
        // `$executor` is read at its ident; any other `$name` receiver is kept for the caller.
        let (receiver, metavar) = if toks[i].2 == TokenKind::Dollar {
            let ident = next_solid(toks, i + 1);
            match toks.get(ident).and_then(|tok| call_word(src, tok)) {
                Some(word) if !word.to_ascii_lowercase().ends_with("executor") => {
                    (ident, Some(word.to_string()))
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        } else {
            (i, None)
        };
        let Some((name, kind, ufcs, args)) = exec_receiver(src, toks, receiver, metavar.is_some())
        else {
            i += 1;
            continue;
        };
        if args {
            return Err("call group in a receiver chain".to_string());
        }
        let mut open = next_solid(toks, name + 1);
        if matches!(toks.get(open).map(|tok| tok.2), Some(TokenKind::Colon)) {
            let colon2 = next_solid(toks, open + 1);
            let lt = next_solid(toks, colon2 + 1);
            if !matches!(toks.get(colon2).map(|tok| tok.2), Some(TokenKind::Colon))
                || !matches!(toks.get(lt).map(|tok| tok.2), Some(TokenKind::Lt))
            {
                i += 1;
                continue;
            }
            let end = *limit.last().unwrap();
            match skip_angles(toks, lt, end) {
                Angles::Closed(after) => open = next_solid(toks, after),
                // Not generic arguments: macro text such as `m!(executor.register_opt::<)`.
                Angles::Bounded => {
                    i += 1;
                    continue;
                }
                Angles::Open => return Err("unclosed turbofish".to_string()),
            }
        }
        if !matches!(toks.get(open).map(|tok| tok.2), Some(TokenKind::OpenParen)) {
            i += 1;
            continue;
        }
        let Some(after_close) = skip_until(toks, open, TokenKind::OpenParen, TokenKind::CloseParen)
        else {
            return Err("unclosed call".to_string());
        };
        let close = after_close - 1;
        let is_site = match kind {
            Kind::RegisterOpt => !last_arg_is_none(src, toks, open, close),
            Kind::Spawn | Kind::Register => true,
        };
        let task_from = if ufcs { first_comma(toks, open, close).unwrap_or(open) } else { open };
        out.push(ExecHit { at: toks[i].0, task_from, kind, is_site, metavar });
        // Keep scanning from the method, so a call in the turbofish or the
        // argument list is visited. The turbofish skip cannot run past this call.
        limit.push(after_close);
        i = name + 1;
    }
    Ok(out)
}

/// Attribute byte of the first `#[cfg(test)] mod`, and the byte after that module.
fn test_mod_span(src: &str, toks: &[(usize, usize, TokenKind)]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < toks.len() {
        if matches!(toks[i].2, TokenKind::Pound) {
            if let Some(after) = cfg_test_attr_end(src, toks, i) {
                if let Some(mod_i) = mod_after(src, toks, after) {
                    if let Some(end) = module_end(toks, mod_i) {
                        return Some((toks[i].0, end));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// `bn_test_cut`, except a non-gap token after the module is an error only
/// when a recognized call starts at or after the module end.
fn executor_cut(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<Option<usize>, String> {
    let cut = executor_cut_at(src, toks)?;
    if let Some(at) = cut {
        if delimiter_depth(toks, toks.partition_point(|tok| tok.0 < at)) > 0 {
            return Err("the test module is not at the file's top level".to_string());
        }
    }
    Ok(cut)
}

/// `()` `[]` `{}` nesting depth before token `end`.
fn delimiter_depth(toks: &[(usize, usize, TokenKind)], end: usize) -> usize {
    toks[..end].iter().fold(0usize, |depth, tok| match tok.2 {
        TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth + 1,
        TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
            depth.saturating_sub(1)
        }
        _ => depth,
    })
}

fn executor_cut_at(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<Option<usize>, String> {
    match bn_test_cut(src, toks) {
        Ok(cut) => Ok(cut),
        Err(msg) if msg == "production code follows the test module" => {
            let Some((cut, end)) = test_mod_span(src, toks) else {
                return Err(msg);
            };
            let calls = executor_calls(src, toks)?;
            if calls.iter().any(|hit| hit.at >= end) {
                Err(msg)
            } else {
                Ok(Some(cut))
            }
        }
        Err(msg) => Err(msg),
    }
}

type Lexed = Vec<(usize, usize, TokenKind)>;

/// Tokens for the whole file. The production prefix is checked with the mask.
fn executor_lex(src: &str) -> Result<(Lexed, Option<usize>), String> {
    let toks = lex_file(src, false)?;
    let cut = executor_cut(src, &toks)?;
    lex_file(&src[..cut.unwrap_or(src.len())], true)?;
    Ok((toks, cut))
}

fn is_detached_comment(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("// detached:") && !t.starts_with("///")
}

/// The preceding non-empty line is a `// detached:` line comment token. Text
/// inside a string or a block comment is not a marker.
fn detached_marker(
    toks: &[(usize, usize, TokenKind)],
    starts: &[usize],
    lines: &[&str],
    line_1based: usize,
) -> bool {
    let Some(line) = (1..line_1based).rev().find(|n| !lines[n - 1].trim().is_empty()) else {
        return false;
    };
    let text = lines[line - 1];
    let at = starts[line - 1] + (text.len() - text.trim_start().len());
    is_detached_comment(text)
        && toks
            .binary_search_by_key(&at, |tok| tok.0)
            .is_ok_and(|n| matches!(toks[n].2, TokenKind::LineComment { .. }))
}

/// Why a `const` is or is not a task source.
enum TaskConst {
    Plain(String),
    Ambiguous,
    /// Declared inside a block: an `impl`, `trait`, `mod`, or function body.
    Nested,
    /// Has a `#[cfg(..)]` or `#[cfg_attr(..)]` attribute.
    Gated,
    NotPlain,
    /// The type has no `=` or `;` at depth 0 before the prefix ends.
    Unskippable,
    /// The name is also an ident somewhere else in the production prefix.
    Shadowed,
}

impl TaskConst {
    fn refusal(&self, name: &str) -> String {
        let why = match self {
            Self::Plain(_) => "is a task source",
            Self::Ambiguous => return format!("ambiguous task const `{name}`"),
            Self::Nested => "is nested",
            Self::Gated => "is cfg-gated",
            Self::NotPlain => "is not a plain string",
            Self::Unskippable => "type cannot be skipped",
            Self::Shadowed => "is also named elsewhere in the production prefix",
        };
        format!("task const `{name}` {why}")
    }
}

struct TaskConsts {
    by_name: HashMap<String, TaskConst>,
    /// A `use` with `*` inside a block or a nested module: a name there can
    /// come from the glob, not from the top-level const.
    nested_glob: bool,
}

/// A plain `"..."` literal. Escapes, raw strings, and byte strings are `Err`
/// so a caller can fail closed instead of treating them as a different token.
fn plain_task_string(src: &str, tok: &(usize, usize, TokenKind)) -> Result<Option<String>, String> {
    match tok.2 {
        TokenKind::Literal { kind: LiteralKind::Str { terminated: true }, .. } => {
            let text = src.get(tok.0..tok.1).ok_or("task string is not a char boundary")?;
            if text.contains('\\') {
                return Err("escaped task string".to_string());
            }
            text.strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .map(|inner| Some(inner.to_string()))
                .ok_or_else(|| "task string is not a plain literal".to_string())
        }
        TokenKind::Literal { kind: LiteralKind::RawStr { .. }, .. }
        | TokenKind::Literal { kind: LiteralKind::ByteStr { .. }, .. }
        | TokenKind::Literal { kind: LiteralKind::RawByteStr { .. }, .. }
        | TokenKind::Literal { kind: LiteralKind::CStr { .. }, .. }
        | TokenKind::Literal { kind: LiteralKind::RawCStr { .. }, .. } => {
            Err("task string is not a plain literal".to_string())
        }
        TokenKind::Literal { kind: LiteralKind::Str { terminated: false }, .. } => {
            Err("unterminated task string".to_string())
        }
        _ => Ok(None),
    }
}

fn prev_solid(toks: &[(usize, usize, TokenKind)], mut i: usize) -> Option<usize> {
    while i > 0 {
        i -= 1;
        if !is_gap(toks[i].2) {
            return Some(i);
        }
    }
    None
}

/// Index of the opener that matches the closer at `close`, scanning back.
fn opener_before(
    toks: &[(usize, usize, TokenKind)],
    close: usize,
    open: TokenKind,
    shut: TokenKind,
) -> Option<usize> {
    let mut depth = 0usize;
    for i in (0..=close).rev() {
        if toks[i].2 == shut {
            depth += 1;
        } else if toks[i].2 == open {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// The item at `kw` carries `#[cfg(..)]` or `#[cfg_attr(..)]`, above an optional `pub(..)`.
fn cfg_gated(src: &str, toks: &[(usize, usize, TokenKind)], kw: usize) -> bool {
    let mut j = prev_solid(toks, kw);
    if let Some(close) = j.filter(|&k| toks[k].2 == TokenKind::CloseParen) {
        let open = opener_before(toks, close, TokenKind::OpenParen, TokenKind::CloseParen);
        j = open.and_then(|open| prev_solid(toks, open));
    }
    if let Some(k) = j.filter(|&k| word_is(src, toks, k, "pub")) {
        j = prev_solid(toks, k);
    }
    while let Some(close) = j.filter(|&k| toks[k].2 == TokenKind::CloseBracket) {
        let Some(open) =
            opener_before(toks, close, TokenKind::OpenBracket, TokenKind::CloseBracket)
        else {
            return false;
        };
        let name = next_solid(toks, open + 1);
        if word_is(src, toks, name, "cfg") || word_is(src, toks, name, "cfg_attr") {
            return true;
        }
        j = prev_solid(toks, open).filter(|&k| toks[k].2 == TokenKind::Pound);
        j = j.and_then(|hash| prev_solid(toks, hash));
    }
    false
}

/// A keyword that starts the next item or statement. `fn` counts only when a
/// name follows it, so a `fn()` pointer type is still part of the type.
fn item_boundary(src: &str, toks: &[(usize, usize, TokenKind)], j: usize) -> bool {
    const STARTS: &[&str] =
        &["static", "const", "struct", "enum", "impl", "trait", "mod", "use", "let", "type"];
    if STARTS.iter().any(|word| word_is(src, toks, j, word)) {
        return true;
    }
    word_is(src, toks, j, "fn")
        && toks.get(next_solid(toks, j + 1)).and_then(|tok| call_word(src, tok)).is_some()
}

/// The initializer after `const NAME:`. `()` `[]` `{}` nest while the type is
/// skipped. A closer or an item keyword at depth 0 ends the scan: the type
/// cannot be skipped, and no later item lends its `= "...";`.
fn const_initializer(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    colon: usize,
    prefix: usize,
) -> TaskConst {
    let mut depth = 0usize;
    let mut j = colon + 1;
    while j < toks.len() && toks[j].0 < prefix {
        match toks[j].2 {
            TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth += 1,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
                if depth == 0 {
                    return TaskConst::Unskippable;
                }
                depth -= 1;
            }
            TokenKind::Semi if depth == 0 => return TaskConst::NotPlain,
            _ if depth == 0 && item_boundary(src, toks, j) => return TaskConst::Unskippable,
            TokenKind::Eq if depth == 0 => {
                let at = next_solid(toks, j + 1);
                let semi = next_solid(toks, at + 1);
                let ends =
                    toks.get(semi).is_some_and(|tok| tok.2 == TokenKind::Semi && tok.0 < prefix);
                return match toks
                    .get(at)
                    .filter(|tok| tok.0 < prefix)
                    .map(|tok| plain_task_string(src, tok))
                {
                    Some(Ok(Some(text))) if ends => TaskConst::Plain(text),
                    _ => TaskConst::NotPlain,
                };
            }
            _ => {}
        }
        j += 1;
    }
    TaskConst::Unskippable
}

/// For each token, how many `(` `[` `{` hold it.
fn delimiter_depths(toks: &[(usize, usize, TokenKind)]) -> Vec<usize> {
    let mut depth = 0usize;
    let mut out = Vec::with_capacity(toks.len());
    for tok in toks {
        if matches!(tok.2, TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace)
        {
            depth = depth.saturating_sub(1);
        }
        out.push(depth);
        if matches!(tok.2, TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace) {
            depth += 1;
        }
    }
    out
}

/// `const` at depth 0 starts an item only after the file start, `;`, `}`,
/// an attribute's `]`, `pub`, or `pub(..)`. After `<` or `,` it is a const
/// generic parameter.
fn const_item_position(src: &str, toks: &[(usize, usize, TokenKind)], kw: usize) -> bool {
    let Some(prev) = prev_solid(toks, kw) else {
        return true;
    };
    match toks[prev].2 {
        TokenKind::Semi | TokenKind::CloseBrace | TokenKind::CloseBracket => true,
        TokenKind::CloseParen => {
            opener_before(toks, prev, TokenKind::OpenParen, TokenKind::CloseParen)
                .and_then(|open| prev_solid(toks, open))
                .is_some_and(|k| word_is(src, toks, k, "pub"))
        }
        _ => word_is(src, toks, prev, "pub"),
    }
}

/// Every `const NAME:` item in the production prefix. Only a const outside
/// every `()` `[]` `{}`, with no cfg attribute and a plain string initializer
/// followed by `;`, is a task source. A twin declaration, at any depth, makes the name ambiguous. The
/// name must not be an ident anywhere else in the prefix except as the first
/// argument of a recognized call. A refused const fails only the call that uses
/// it, so an unused one does not hide a later spawn.
fn const_strings(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    prefix: usize,
    task_args: &[usize],
) -> TaskConsts {
    let depths = delimiter_depths(toks);
    let mut by_name: HashMap<String, TaskConst> = HashMap::new();
    let mut decls = Vec::new();
    let mut nested_glob = false;
    let end = toks.partition_point(|tok| tok.0 < prefix);
    for i in 0..end {
        if word_is(src, toks, i, "use") && depths[i] > 0 {
            let stop = (i..end).find(|&k| toks[k].2 == TokenKind::Semi).unwrap_or(end);
            nested_glob |= toks[i..stop].iter().any(|tok| tok.2 == TokenKind::Star);
        }
        if !word_is(src, toks, i, "const") {
            continue;
        }
        let name_i = next_solid(toks, i + 1);
        let Some(name) = toks.get(name_i).and_then(|tok| call_word(src, tok)) else {
            continue;
        };
        let colon = next_solid(toks, name_i + 1);
        if colon >= end || toks[colon].2 != TokenKind::Colon {
            continue;
        }
        let nested = depths[i] > 0;
        if !nested && !const_item_position(src, toks, i) {
            // A const generic parameter (`<const X: usize>`), not an item.
            continue;
        }
        decls.push(name_i);
        let kind = if nested {
            TaskConst::Nested
        } else if cfg_gated(src, toks, i) {
            TaskConst::Gated
        } else {
            const_initializer(src, toks, colon, prefix)
        };
        by_name
            .entry(name.to_string())
            .and_modify(|have| *have = TaskConst::Ambiguous)
            .or_insert(kind);
    }
    for (i, tok) in toks.iter().enumerate().take(end) {
        if decls.contains(&i) || task_args.contains(&i) {
            continue;
        }
        if let Some(entry) = call_word(src, tok).and_then(|word| by_name.get_mut(word)) {
            if matches!(entry, TaskConst::Plain(_)) {
                *entry = TaskConst::Shadowed;
            }
        }
    }
    TaskConsts { by_name, nested_glob }
}

fn task_of(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    open: usize,
    consts: &TaskConsts,
) -> Result<String, String> {
    let i = next_solid(toks, open + 1);
    let Some(tok) = toks.get(i) else {
        return Err("call has no task argument".to_string());
    };
    let next = next_solid(toks, i + 1);
    let bare = matches!(toks.get(next).map(|tok| tok.2), Some(TokenKind::Comma));
    if let Some(text) = plain_task_string(src, tok)? {
        if !bare {
            return Err("task argument is not a bare string or ident".to_string());
        }
        return Ok(text);
    }
    let Some(name) = call_word(src, tok) else {
        return Err("unrecognised task argument".to_string());
    };
    if toks.get(next).map(|tok| tok.2) == Some(TokenKind::Bang) {
        return Err(format!("task macro `{name}`"));
    }
    if toks.get(next).map(|tok| tok.2) == Some(TokenKind::Colon) {
        let colon2 = next_solid(toks, next + 1);
        if toks.get(colon2).map(|tok| tok.2) == Some(TokenKind::Colon) {
            return Err(format!("task path `{name}`"));
        }
    }
    if !bare {
        return Err("task argument is not a bare string or ident".to_string());
    }
    match consts.by_name.get(name) {
        None => Err(format!("unresolved task const `{name}`")),
        Some(TaskConst::Plain(_)) if consts.nested_glob => {
            Err(format!("task const `{name}` with a glob import in a block or nested module"))
        }
        Some(TaskConst::Plain(text)) => Ok(text.clone()),
        Some(other) => Err(other.refusal(name)),
    }
}

fn item_name(items: &SourceItems, path: &str, at: usize) -> Result<String, String> {
    match items.enclosing(at) {
        Ok(id) => Ok(id.as_str().to_string()),
        Err(err) => Err(format!("row {path}: {err}")),
    }
}

struct Prepared {
    toks: Lexed,
    prefix: usize,
    items: SourceItems,
    consts: TaskConsts,
    calls: Vec<ExecHit>,
}

fn prepare_file(path: &str, src: &str) -> Result<Prepared, String> {
    let (toks, cut) = executor_lex(src).map_err(|err| format!("row {path}: {err}"))?;
    let prefix = cut.unwrap_or(src.len());
    let calls = executor_calls(src, &toks).map_err(|err| format!("row {path}: {err}"))?;
    if let Some(name) =
        calls.iter().filter(|hit| hit.at < prefix).find_map(|hit| hit.metavar.as_ref())
    {
        return Err(format!("row {path}: metavariable receiver `${name}` is not a known executor"));
    }
    let items = SourceItems::parse(&src[..prefix]).map_err(|err| format!("row {path}: {err}"))?;
    let task_args: Vec<usize> =
        calls.iter().map(|hit| next_solid(&toks, hit.task_from + 1)).collect();
    let consts = const_strings(src, &toks, prefix, &task_args);
    Ok(Prepared { toks, prefix, items, consts, calls })
}

fn find_production_sites(path: &str, src: &str) -> Result<Vec<Site>, String> {
    let prepared = prepare_file(path, src)?;
    let lines: Vec<&str> = src.lines().collect();
    let starts = line_starts(src);
    let mut sites = Vec::new();
    for hit in &prepared.calls {
        if hit.at >= prepared.prefix || !hit.is_site {
            continue;
        }
        let line = starts.partition_point(|start| *start <= hit.at);
        let text = lines[line - 1].trim().to_string();
        let detached = detached_marker(&prepared.toks, &starts, &lines, line);
        let item = item_name(&prepared.items, path, hit.at)?;
        let task = task_of(src, &prepared.toks, hit.task_from, &prepared.consts)
            .map_err(|err| format!("row {path}: {err}"))?;
        sites.push(Site {
            path: path.to_string(),
            line,
            item,
            task,
            kind: hit.kind,
            detached,
            text,
        });
    }
    Ok(sites)
}

fn not_site_anchors(path: &str, src: &str) -> Result<Vec<NotSite>, String> {
    let prepared = prepare_file(path, src)?;
    let mut out = Vec::new();
    for hit in &prepared.calls {
        if hit.at >= prepared.prefix || hit.is_site || hit.kind != Kind::RegisterOpt {
            continue;
        }
        let item = item_name(&prepared.items, path, hit.at)?;
        if item == "<module>" {
            return Err(format!("row {path}: refusing <module>"));
        }
        let task = task_of(src, &prepared.toks, hit.task_from, &prepared.consts)
            .map_err(|err| format!("row {path}: {err}"))?;
        out.push(NotSite { path: path.to_string(), item, task });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Census shape B
// ---------------------------------------------------------------------------

fn parse_shape_b(census: &str) -> Result<Vec<ShapeBRow>, String> {
    let mut rows = Vec::new();
    for cells in census_rows(&section_body(census, "Shape B loop sites")?, SHAPE_B_HEADER)? {
        repo_rel(&cells[1])?;
        repo_rel(&cells[3])?;
        if rows.iter().any(|row: &ShapeBRow| {
            row.task == cells[0] && row.spawn_path == cells[1] && row.spawn_item == cells[2]
        }) {
            return Err(format!("duplicate shape-B row {}", cells.join(" | ")));
        }
        rows.push(ShapeBRow {
            task: cells[0].clone(),
            spawn_path: cells[1].clone(),
            spawn_item: cells[2].clone(),
            loop_path: cells[3].clone(),
            loop_item: cells[4].clone(),
        });
    }
    Ok(rows)
}

/// `parent: None,` whose next argument is the task string. `follows_from`
/// anywhere. Two such roots for one task, or a string span that is not a char
/// boundary, fail the file. Physical lines do not matter.
fn shape_b_parents(loop_src: &str, task: &str) -> Result<Vec<usize>, String> {
    let toks = lex_file(loop_src, false)?;
    let kind = |i: usize| toks.get(i).map(|tok| tok.2);
    let mut parents = Vec::new();
    let mut follows = false;
    for i in 0..toks.len() {
        if word_is(loop_src, &toks, i, "follows_from") {
            follows = true;
        }
        if !word_is(loop_src, &toks, i, "parent") {
            continue;
        }
        let colon = next_solid(&toks, i + 1);
        let none = next_solid(&toks, colon + 1);
        let comma = next_solid(&toks, none + 1);
        let name = next_solid(&toks, comma + 1);
        if kind(colon) != Some(TokenKind::Colon)
            || !word_is(loop_src, &toks, none, "None")
            || kind(comma) != Some(TokenKind::Comma)
        {
            continue;
        }
        let Some(tok) = toks.get(name) else {
            continue;
        };
        if let TokenKind::Literal { kind: LiteralKind::Str { terminated: true }, .. } = tok.2 {
            let text = loop_src.get(tok.0..tok.1).ok_or_else(|| {
                format!("shape-B task string is not a char boundary at {}", tok.0)
            })?;
            let plain = text.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'));
            if !text.contains('\\') && plain == Some(task) {
                parents.push(toks[i].0);
            }
        }
    }
    if !follows {
        return Ok(Vec::new());
    }
    if parents.len() > 1 {
        return Err(format!("ambiguous shape-B parent for task `{task}`"));
    }
    Ok(parents)
}

fn loop_file_has_shape_b(loop_src: &str, task: &str) -> Result<bool, String> {
    Ok(!shape_b_parents(loop_src, task)?.is_empty())
}

/// For each token, the index of the innermost `(`, `[`, or `{` that holds it.
fn innermost_openers(toks: &[(usize, usize, TokenKind)]) -> Vec<Option<usize>> {
    let depths = delimiter_depths(toks);
    let mut open_at_depth: Vec<usize> = Vec::new();
    let mut out = Vec::with_capacity(toks.len());
    for (i, tok) in toks.iter().enumerate() {
        out.push(depths[i].checked_sub(1).and_then(|d| open_at_depth.get(d).copied()));
        if matches!(tok.2, TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace) {
            open_at_depth.truncate(depths[i]);
            open_at_depth.push(i);
        }
    }
    out
}

fn line_at(src: &str, byte: usize) -> usize {
    src.get(..byte).map_or(0, |head| head.matches('\n').count()) + 1
}

/// `=>` ends at token `k`.
fn is_fat_arrow(toks: &[(usize, usize, TokenKind)], k: usize) -> bool {
    toks[k].2 == TokenKind::Gt && k > 0 && toks[k - 1].2 == TokenKind::Eq
}

/// The token before `k`, stepping over a balanced `()` or `[]` group as one.
fn prev_over_groups(toks: &[(usize, usize, TokenKind)], k: usize) -> Option<usize> {
    let p = prev_solid(toks, k)?;
    let open = match toks[p].2 {
        TokenKind::CloseParen => {
            opener_before(toks, p, TokenKind::OpenParen, TokenKind::CloseParen)?
        }
        TokenKind::CloseBracket => {
            opener_before(toks, p, TokenKind::OpenBracket, TokenKind::CloseBracket)?
        }
        _ => return Some(p),
    };
    Some(open)
}

/// What a plain runtime block is. `If` and `Match` matter to `else` and `=>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainBlock {
    Bare,
    Else,
    Loop,
    If,
    While,
    For,
    Match,
}

/// Tokens that can open a statement before `k`: `;`, `{`, or `}`.
fn after_statement_end(toks: &[(usize, usize, TokenKind)], k: usize) -> bool {
    prev_solid(toks, k).is_some_and(|p| {
        matches!(toks[p].2, TokenKind::Semi | TokenKind::OpenBrace | TokenKind::CloseBrace)
    })
}

/// The `=` at `eq` is exactly `let NAME =` or `let mut NAME =`, and that
/// `let` opens a statement.
fn statement_let(src: &str, toks: &[(usize, usize, TokenKind)], eq: usize) -> bool {
    if toks[eq].2 != TokenKind::Eq
        || toks.get(eq + 1).is_some_and(|tok| matches!(tok.2, TokenKind::Eq | TokenKind::Gt))
    {
        return false;
    }
    let Some(name) = prev_solid(toks, eq) else {
        return false;
    };
    if toks[name].2 != TokenKind::Ident
        || ["mut", "let", "ref"].iter().any(|w| word_is(src, toks, name, w))
    {
        return false;
    }
    let mut kw = prev_solid(toks, name);
    if kw.is_some_and(|k| word_is(src, toks, k, "mut")) {
        kw = kw.and_then(|k| prev_solid(toks, k));
    }
    kw.is_some_and(|k| word_is(src, toks, k, "let") && after_statement_end(toks, k))
}

/// The expression that starts at token `k` runs where it stands: it opens a
/// statement (after `;`, `{`, or `}`), it is a match arm value (after `=>`
/// in a plain `match` body), it is the value of a statement `let NAME =`, or
/// it is one of those behind a label.
fn stands_in_place(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    openers: &[Option<usize>],
    k: usize,
) -> bool {
    let Some(p) = prev_solid(toks, k) else {
        return false;
    };
    match toks[p].2 {
        TokenKind::Semi | TokenKind::OpenBrace | TokenKind::CloseBrace => true,
        TokenKind::Gt if is_fat_arrow(toks, p) => openers[k].is_some_and(|open| {
            toks[open].2 == TokenKind::OpenBrace
                && plain_block(src, toks, openers, open) == Ok(PlainBlock::Match)
        }),
        TokenKind::Eq => statement_let(src, toks, p),
        TokenKind::Colon => prev_solid(toks, p).is_some_and(|label| {
            matches!(toks[label].2, TokenKind::Lifetime { .. })
                && stands_in_place(src, toks, openers, label)
        }),
        _ => false,
    }
}

/// Words that make a control-flow head unparseable by tokens.
const HEAD_REFUSED_WORDS: &[&str] = &[
    "async",
    "move",
    "const",
    "unsafe",
    "static",
    "fn",
    "impl",
    "struct",
    "enum",
    "trait",
    "mod",
    "type",
    "where",
    "use",
    "extern",
    "return",
    "break",
    "continue",
    "loop",
    "if",
    "else",
    "while",
    "for",
    "match",
    "yield",
    "macro_rules",
    "dyn",
    "union",
];

/// The head tokens `head` (in order, `()` `[]` groups as one token) of the
/// control keyword `kw` are all parseable: idents, literals, paths, field
/// access, calls, and comparison or arithmetic operators. `let` may open an
/// `if` or `while` head, which then has exactly one `=`.
fn head_is_parseable(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    kw: &str,
    head: &[usize],
) -> Result<(), String> {
    let let_head =
        matches!(kw, "if" | "while") && head.first().is_some_and(|&h| word_is(src, toks, h, "let"));
    let mut eqs = 0;
    for (n, &h) in head.iter().enumerate() {
        let next = toks.get(h + 1).map(|tok| tok.2);
        let prev = h.checked_sub(1).map(|p| toks[p].2);
        let ok = match toks[h].2 {
            TokenKind::Ident => {
                let word = src.get(toks[h].0..toks[h].1).unwrap_or("");
                if word == "let" {
                    let_head && n == 0
                } else {
                    !HEAD_REFUSED_WORDS.contains(&word)
                }
            }
            TokenKind::Literal { .. }
            | TokenKind::OpenParen
            | TokenKind::OpenBracket
            | TokenKind::Dot
            | TokenKind::Colon
            | TokenKind::And
            | TokenKind::Star
            | TokenKind::Plus
            | TokenKind::Slash
            | TokenKind::Percent
            | TokenKind::Caret
            | TokenKind::Question
            | TokenKind::At
            | TokenKind::Lt => true,
            TokenKind::Minus => next != Some(TokenKind::Gt),
            TokenKind::Gt => !matches!(prev, Some(TokenKind::Minus | TokenKind::Eq)),
            TokenKind::Bang => next == Some(TokenKind::Eq),
            TokenKind::Eq => {
                let comparison = matches!(
                    prev,
                    Some(TokenKind::Eq | TokenKind::Bang | TokenKind::Lt | TokenKind::Gt)
                ) || next == Some(TokenKind::Eq);
                if !comparison {
                    eqs += 1;
                }
                next != Some(TokenKind::Gt) && (comparison || let_head)
            }
            _ => false,
        };
        if !ok {
            let text = src.get(toks[h].0..toks[h].1).unwrap_or("?");
            return Err(format!(
                "`{kw}` head token `{text}` at line {} is not parseable",
                line_at(src, toks[h].0)
            ));
        }
    }
    if eqs != usize::from(let_head) {
        return Err(format!(
            "`{kw}` head at line {} is not a plain head",
            line_at(src, toks[head.first().copied().unwrap_or(0)].0)
        ));
    }
    Ok(())
}

/// The `else` at `els` follows the body of an accepted `if`.
fn else_follows_if(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    openers: &[Option<usize>],
    els: usize,
) -> bool {
    prev_solid(toks, els)
        .filter(|&close| toks[close].2 == TokenKind::CloseBrace)
        .and_then(|close| opener_before(toks, close, TokenKind::OpenBrace, TokenKind::CloseBrace))
        .is_some_and(|body| plain_block(src, toks, openers, body) == Ok(PlainBlock::If))
}

/// The `{` at `open` is a plain runtime block that runs where it stands. It
/// is accepted only in one of these exact shapes:
/// - a bare or labeled block that [`stands_in_place`], including a match arm
///   body (`=> {`) and `let NAME = {`;
/// - `else {` after the body of an accepted `if`;
/// - `loop {` where the `loop` stands in place;
/// - `if`, `while`, `for`, or `match` HEAD `{`, where the keyword stands in
///   place (or an `if` follows an accepted `else`) and the head passes
///   [`head_is_parseable`].
///
/// Any other block (an `async` block, a closure body, `const`, `unsafe`, an
/// item or macro body, a block behind an attribute) is refused.
fn plain_block(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    openers: &[Option<usize>],
    open: usize,
) -> Result<PlainBlock, String> {
    let line = line_at(src, toks[open].0);
    let refused = || Err(format!("the block at line {line} is not a plain runtime block"));
    if stands_in_place(src, toks, openers, open) {
        return Ok(PlainBlock::Bare);
    }
    let Some(prev) = prev_solid(toks, open) else {
        return refused();
    };
    if word_is(src, toks, prev, "else") {
        return if else_follows_if(src, toks, openers, prev) {
            Ok(PlainBlock::Else)
        } else {
            Err(format!("the `else` block at line {line} does not follow an accepted `if`"))
        };
    }
    if word_is(src, toks, prev, "loop") {
        return if stands_in_place(src, toks, openers, prev) {
            Ok(PlainBlock::Loop)
        } else {
            Err(format!("the `loop` block at line {line} does not stand in place"))
        };
    }
    let mut head = Vec::new();
    let mut at = prev_over_groups(toks, open);
    let (kw_at, kw) = loop {
        let Some(i) = at else {
            return refused();
        };
        if Some(i) == openers[open]
            || matches!(
                toks[i].2,
                TokenKind::Semi | TokenKind::Comma | TokenKind::OpenBrace | TokenKind::CloseBrace
            )
        {
            return refused();
        }
        if let Some(kw) =
            ["if", "while", "for", "match"].into_iter().find(|kw| word_is(src, toks, i, kw))
        {
            break (i, kw);
        }
        head.push(i);
        at = prev_over_groups(toks, i);
    };
    if head.is_empty() {
        return refused();
    }
    head.reverse();
    head_is_parseable(src, toks, kw, &head)?;
    let placed = match prev_solid(toks, kw_at) {
        Some(p) if kw == "if" && word_is(src, toks, p, "else") => {
            else_follows_if(src, toks, openers, p)
        }
        _ => stands_in_place(src, toks, openers, kw_at),
    };
    if !placed {
        return Err(format!(
            "the `{kw}` at line {} does not stand in place",
            line_at(src, toks[kw_at].0)
        ));
    }
    Ok(match kw {
        "if" => PlainBlock::If,
        "while" => PlainBlock::While,
        "for" => PlainBlock::For,
        _ => PlainBlock::Match,
    })
}

/// The `loop` at `i` stands in place, and every opener between it and the
/// root's block `root_block` is a `{` that [`plain_block`] accepts. A `(` or
/// `[` group on that path, or any other block, refuses the loop.
fn loop_path_is_plain(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    openers: &[Option<usize>],
    i: usize,
    root_block: usize,
) -> Result<(), String> {
    let line = line_at(src, toks[i].0);
    if !stands_in_place(src, toks, openers, i) {
        return Err(format!(
            "the `loop` at line {line} is not a statement, a match arm value, a statement `let` value, or labeled"
        ));
    }
    let mut at = openers[i];
    while let Some(open) = at.filter(|&open| open != root_block) {
        if toks[open].2 != TokenKind::OpenBrace {
            return Err(format!(
                "the `loop` at line {line} is inside a `(` or `[` group at line {}",
                line_at(src, toks[open].0)
            ));
        }
        plain_block(src, toks, openers, open)?;
        at = openers[open];
    }
    Ok(())
}

/// Item that holds the `parent: None` root for this task. The first `loop {`
/// after that root inside the root's block must pass [`loop_path_is_plain`];
/// if it does not, the row fails. A loop outside the root's block or above
/// the root does not count. `<module>` is refused.
fn loop_item(path: &str, src: &str, task: &str) -> Result<String, String> {
    let parents = shape_b_parents(src, task)?;
    if parents.len() != 1 {
        return Err(format!("shape-B parent count for `{task}` is {}", parents.len()));
    }
    let at = parents[0];
    let prepared = prepare_file(path, src)?;
    if at >= prepared.prefix {
        return Err(format!(
            "row {path}: shape-B parent for `{task}` is outside the production prefix"
        ));
    }
    let item = item_name(&prepared.items, path, at)?;
    if item == "<module>" {
        return Err(format!("row {path}: refusing <module> for shape-B task `{task}`"));
    }
    let toks = &prepared.toks;
    let openers = innermost_openers(toks);
    let parent = toks.partition_point(|tok| tok.0 < at);
    let mut up = openers[parent];
    let root_block = loop {
        match up {
            Some(open) if toks[open].2 == TokenKind::OpenBrace => break open,
            Some(open) => up = openers[open],
            None => {
                return Err(format!("row {path}: shape-B parent for `{task}` is not in a block"));
            }
        }
    };
    let inside_root = |i: usize| {
        let mut up = openers[i];
        while let Some(open) = up {
            if open == root_block {
                return true;
            }
            up = openers[open];
        }
        false
    };
    let first_loop =
        (parent + 1..toks.len()).take_while(|&i| toks[i].0 < prepared.prefix).find(|&i| {
            word_is(src, toks, i, "loop")
                && toks.get(next_solid(toks, i + 1)).map(|tok| tok.2) == Some(TokenKind::OpenBrace)
                && inside_root(i)
        });
    let Some(first_loop) = first_loop else {
        return Err(format!(
            "row {path}: item `{item}` has no `loop` after `parent: None` in its block for task `{task}`",
        ));
    };
    loop_path_is_plain(src, toks, &openers, first_loop, root_block).map_err(|why| {
        format!(
            "row {path}: item `{item}`: the first `loop` after `parent: None` for task `{task}` is not provably in place: {why}"
        )
    })?;
    Ok(item)
}

fn classify(site: &Site, rows: &[ShapeBRow], mut loop_ok: impl FnMut(&ShapeBRow) -> bool) -> Class {
    if let Some(row) = rows.iter().find(|row| {
        row.spawn_path == site.path && row.spawn_item == site.item && row.task == site.task
    }) {
        if site.detached {
            return Class::ShapeBWithDetached;
        }
        if loop_ok(row) {
            return Class::ShapeB;
        }
        return Class::ShapeBLoopMissing;
    }
    if site.detached {
        Class::Detached
    } else {
        Class::Unclassified
    }
}

// ---------------------------------------------------------------------------
// Failure text (count drift)
// ---------------------------------------------------------------------------

fn pin_failure(found: usize, detail: &str) -> String {
    format!(
        "production executor site count is {found}, pin is {PIN} \
         ({SHAPE_B_PIN} shape B, {DETACHED_PIN} detached, shape A = {SHAPE_A_PIN}).\n\
         Exclusion rule: end each file's production region at the first token \
         `#[cfg(test)]` followed by `mod` (do not truncate at the first bare \
         `#[cfg(test)]`); a `///` or `//!` line is a comment, not a call; \
         `register_opt(..., None)` is not a site; drop integration-test paths and \
         `src/**/tests/` directories under a `#[cfg(test)] mod tests`.\n\
         A site passes only when (1) the immediately preceding non-empty line is a \
         `// detached:` line comment, or (2) it is one of the six census shape-B spawns \
         and the loop file named in {CENSUS} contains `parent: None` and \
         `follows_from` for that task. A same-file window is not enough.\n\
         This pin is tracing ADR-009.\n\
         {detail}"
    )
}

fn load_executor(root: &Path) -> Result<Vec<(String, String)>, String> {
    read_all(executor_files(root)?)
}

fn scan_workspace(root: &Path) -> Result<(Vec<Site>, Vec<ShapeBRow>), String> {
    let files = load_executor(root)?;
    if files.len() <= 40 {
        return Err(format!(
            "scanned only {} tracked files under crates/vc/rvc and bin/rvc; git ls-files likely broke",
            files.len()
        ));
    }
    let census = census_text(root)?;
    let rows = parse_shape_b(&census)?;
    let mut sites = collect_anchored_sites(&files)?;
    sites.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
    Ok((sites, rows))
}

fn collect_anchored_sites(files: &[(String, String)]) -> Result<Vec<Site>, String> {
    let mut sites = Vec::new();
    for (rel, src) in files {
        for site in find_production_sites(rel, src)? {
            if site.item == "<module>" {
                return Err(format!("row {rel}: refusing <module> for task {}", site.task));
            }
            sites.push(site);
        }
    }
    Ok(sites)
}

fn loop_ok_for<'a>(root: &'a Path) -> impl Fn(&ShapeBRow) -> Result<bool, String> + 'a {
    move |row: &ShapeBRow| {
        let src = read_tracked_file(root, &row.loop_path)?;
        if !loop_file_has_shape_b(&src, &row.task)? {
            return Ok(false);
        }
        let item = loop_item(&row.loop_path, &src, &row.task)?;
        if item != row.loop_item {
            return Err(format!(
                "row {}: shape-B task `{}` loop item is `{item}`, census says `{}`",
                row.loop_path, row.task, row.loop_item
            ));
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Gate
// ---------------------------------------------------------------------------

#[test]
fn production_executor_sites_pin_seventeen() {
    assert!(
        ALLOW_LIST.is_empty(),
        "allow-list stays empty; classify with a // detached: comment or a census shape-B row"
    );

    let root = workspace_root();
    let (sites, rows) = scan_workspace(&root).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        rows.len(),
        SHAPE_B_PIN,
        "shape-B table in {CENSUS} must name {SHAPE_B_PIN} loop files; found {}",
        rows.len()
    );

    let loop_ok = loop_ok_for(&root);
    let mut detached = 0usize;
    let mut shape_b = 0usize;
    let shape_a = 0usize;
    let mut problems: Vec<String> = Vec::new();
    let mut rendered: Vec<String> = Vec::new();

    for site in &sites {
        let class = classify(site, &rows, |row| match loop_ok(row) {
            Ok(ok) => ok,
            Err(err) => {
                problems.push(err);
                false
            }
        });
        let label = match class {
            Class::Detached => {
                detached += 1;
                "detached"
            }
            Class::ShapeB => {
                shape_b += 1;
                "shape-B"
            }
            Class::ShapeBLoopMissing => "shape-B-loop-missing",
            Class::ShapeBWithDetached => "shape-B-has-detached-comment",
            Class::Unclassified => "unclassified",
        };
        rendered.push(format!(
            "{} {} `{}` {} {label} (line {})",
            site.path,
            site.item,
            site.task,
            site.kind.as_str(),
            site.line
        ));
        if !matches!(class, Class::Detached | Class::ShapeB) {
            problems.push(format!(
                "{} {} `{}`: {label} (line {})",
                site.path, site.item, site.task, site.line
            ));
        }
    }

    for row in &rows {
        let seen = sites.iter().any(|site| {
            site.path == row.spawn_path && site.item == row.spawn_item && site.task == row.task
        });
        if !seen {
            problems.push(format!(
                "census shape-B row {} {} ({}) is not a production site",
                row.spawn_path, row.spawn_item, row.task
            ));
        }
    }

    let ok = sites.len() == PIN
        && detached == DETACHED_PIN
        && shape_b == SHAPE_B_PIN
        && shape_a == SHAPE_A_PIN
        && problems.is_empty();
    assert!(
        ok,
        "{}",
        pin_failure(
            sites.len(),
            &format!(
                "counted {detached} detached, {shape_b} shape B, shape A = {shape_a}.\n\
                 problems:\n  {}\n\
                 sites:\n  {}",
                if problems.is_empty() { "(none)".to_string() } else { problems.join("\n  ") },
                rendered.join("\n  ")
            )
        )
    );
}

#[test]
fn allow_list_stays_empty() {
    assert!(
        ALLOW_LIST.is_empty(),
        "allow-list stays empty under tracing ADR-009; do not seed exemptions"
    );
}

#[test]
fn failure_names_the_exclusion_rule_and_tracing_adr_009() {
    let msg = pin_failure(15, "synthetic count drift");
    assert!(msg.contains("tracing ADR-009"), "{msg}");
    assert!(msg.contains("#[cfg(test)]"), "{msg}");
    assert!(msg.contains("followed by `mod`"), "{msg}");
    assert!(msg.contains("///"), "{msg}");
    assert!(msg.contains("register_opt(..., None)"), "{msg}");
    assert!(msg.contains("// detached:"), "{msg}");
    assert!(msg.contains("parent: None"), "{msg}");
    assert!(msg.contains("follows_from"), "{msg}");
    assert!(msg.contains(CENSUS), "{msg}");
    assert!(msg.contains("same-file window is not enough"), "{msg}");
    // The phrase must be the tracing decision, not a bare ADR-009.
    assert!(!msg.contains("architecture ADR-009"), "{msg}");
}

#[test]
fn bare_cfg_test_does_not_hide_the_liveness_loop_spawn() {
    let root = workspace_root();
    let src = read_tracked_file(&root, "crates/vc/rvc/src/liveness_loop.rs").unwrap();
    liveness_shape(&src).unwrap();
    assert!(
        src.contains("Spawns no tasks"),
        "re-locate the run() doc comment; it must not be scanned as a spawn"
    );
    let sites = find_production_sites("crates/vc/rvc/src/liveness_loop.rs", &src).unwrap();
    assert_eq!(sites.len(), 1, "doc comment and test-module spawns must not count: {sites:?}");
    assert_eq!(sites[0].item, "spawn_liveness_loop");
    assert_eq!(sites[0].task, "liveness_loop");
    assert!(!sites[0].detached, "the shape-B spawn has no // detached: comment");
    let shifted = format!("\n{src}");
    liveness_shape(&shifted).unwrap();
    let again = find_production_sites("crates/vc/rvc/src/liveness_loop.rs", &shifted).unwrap();
    assert_eq!(again[0].item, sites[0].item);
    assert_eq!(again[0].task, sites[0].task);
}

#[test]
fn doc_comment_mentioning_a_spawn_is_not_a_site() {
    let src = "\
/// Run until cancelled. Spawns no tasks — call from `tokio::spawn`.\n\
/// Also not a site: executor.spawn(\n\
//! module doc executor.register(\n\
pub async fn run(self) {}\n\
";
    let sites = find_production_sites("crates/vc/rvc/src/liveness_loop.rs", src).unwrap();
    assert!(sites.is_empty(), "doc comments are not spawns: {sites:?}");
}

#[test]
fn register_opt_none_is_not_a_site_and_some_is() {
    let src = "\
        executor.register_opt::<()>(SSE_TASK_NAME, ShutdownTier::Background, None);\n\
        executor.register_opt::<()>(\n\
            NAME,\n\
            ShutdownTier::Background,\n\
            None,\n\
        );\n\
        executor.register_opt(\"enabled\", ShutdownTier::Background, Some(handle));\n\
        executor.register_opt(\n\
            \"later\",\n\
            ShutdownTier::Background,\n\
            Some(handle),\n\
        );\n\
        executor.spawn_blocking(\"not-a-site\", || {});\n\
        executor.register_opt::<()>(\"typed\", tier, None::<()>);\n\
";
    let sites = find_production_sites("crates/vc/rvc/src/bootstrap/tasks.rs", src).unwrap();
    assert_eq!(
        sites.len(),
        2,
        "None is excluded, Some counts, spawn_blocking is not a site: {sites:?}"
    );
    assert!(sites.iter().all(|s| s.kind == Kind::RegisterOpt));
    assert_eq!(sites[0].line, 7, "single-line Some");
    assert_eq!(sites[1].line, 8, "multiline Some");
}

/// RR1-09: result-bearing entry points are the same sites as `spawn` / `register`.
#[test]
fn spawn_result_and_register_result_are_sites() {
    let src = "\
        // detached: result-bearing task.\n\
        executor.spawn_result(\"duty_orchestrator\", ShutdownTier::Orchestrator, async move {});\n\
        executor.register_result(\"metrics_like\", ShutdownTier::Telemetry, handle);\n\
        executor.spawn_blocking(\"not-a-site\", || {});\n\
";
    let sites = find_production_sites("crates/vc/rvc/src/bootstrap/run.rs", src).unwrap();
    assert_eq!(
        sites.len(),
        2,
        "spawn_result and register_result count; spawn_blocking does not: {sites:?}"
    );
    assert_eq!(sites[0].kind, Kind::Spawn);
    assert!(sites[0].detached, "preceding // detached: still classifies spawn_result");
    assert_eq!(sites[1].kind, Kind::Register);
    assert!(!sites[1].detached);
}

#[test]
fn cfg_test_mod_keeps_code_above_the_module_and_drops_the_module() {
    let src = "\
fn prod() {\n\
    #[cfg(test)]\n\
    async fn helper() {}\n\
    executor.spawn(\"liveness_loop\", ShutdownTier::Orchestrator, async move {});\n\
}\n\
#[cfg(test)]\n\
// gap\n\
#[allow(unsafe_code)]\n\
mod tests {\n\
    fn t() {\n\
        executor.spawn(\"hidden\", ShutdownTier::Background, async move {});\n\
    }\n\
}\n\
";
    let sites = find_production_sites("crates/vc/rvc/src/liveness_loop.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].line, 4);
    assert!(sites[0].text.contains("liveness_loop"));
}

#[test]
fn shape_b_reads_the_census_loop_file_not_a_spawn_window() {
    let spawn_file = "\
        executor.spawn(\"monitoring_push\", ShutdownTier::Background, async move {});\n\
";
    // A same-file window that looks like shape B must not classify the spawn
    // when the census names a different loop file.
    let window_only = "\
        executor.spawn(\"monitoring_push\", ShutdownTier::Background, async move {});\n\
        let loop_span = tracing::info_span!(parent: None, \"monitoring_push\");\n\
        tick.follows_from(&loop_span);\n\
";
    let loop_file = "\
        let loop_span = tracing::info_span!(parent: None, \"monitoring_push\");\n\
        let tick = tracing::info_span!(parent: None, \"monitoring_push.tick\");\n\
        tick.follows_from(&loop_span);\n\
";
    let other_task = "\
        let loop_span = tracing::info_span!(parent: None, \"other\");\n\
        tick.follows_from(&loop_span);\n\
";
    let row = ShapeBRow {
        task: "monitoring_push".to_string(),
        spawn_path: "crates/vc/rvc/src/bootstrap/tasks.rs".to_string(),
        spawn_item: "<module>".to_string(),
        loop_path: "crates/vc/rvc/src/background_tasks/monitoring.rs".to_string(),
        loop_item: "start_monitoring_push".to_string(),
    };
    let site = find_production_sites(&row.spawn_path, spawn_file).unwrap().pop().unwrap();
    assert!(!site.detached);
    assert_eq!(
        classify(&site, std::slice::from_ref(&row), |_| {
            loop_file_has_shape_b(loop_file, "monitoring_push").unwrap()
        }),
        Class::ShapeB
    );
    assert_eq!(
        classify(&site, std::slice::from_ref(&row), |_| {
            loop_file_has_shape_b(other_task, "monitoring_push").unwrap()
        }),
        Class::ShapeBLoopMissing,
        "parent: None for a different task is not shape B"
    );
    let window_site = find_production_sites(&row.spawn_path, window_only).unwrap().pop().unwrap();
    assert_eq!(
        classify(&window_site, std::slice::from_ref(&row), |_| false),
        Class::ShapeBLoopMissing,
        "a same-file window is not enough when the census loop file does not carry the spans"
    );
    assert!(loop_file_has_shape_b(loop_file, "monitoring_push").unwrap());
    assert!(!loop_file_has_shape_b(other_task, "monitoring_push").unwrap());
}

#[test]
fn detached_comment_is_the_preceding_nonempty_line() {
    let src = "\
\n\
    // detached: metrics server; out of scope.\n\
    executor.spawn(\"metrics_server\", ShutdownTier::Telemetry, async move {});\n\
    executor.spawn(\"bare\", ShutdownTier::Background, async move {});\n\
";
    let sites = find_production_sites("crates/vc/rvc/src/bootstrap/tasks.rs", src).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert!(sites[0].detached);
    assert!(!sites[1].detached);
    assert_eq!(classify(&sites[0], &[], |_| false), Class::Detached);
    assert_eq!(classify(&sites[1], &[], |_| false), Class::Unclassified);
}

#[test]
fn shape_b_spawn_must_not_carry_a_detached_comment() {
    let src = "\
    // detached: do not mark a shape-B spawn this way.\n\
    executor.spawn(\"liveness_loop\", ShutdownTier::Orchestrator, async move {});\n\
";
    let row = ShapeBRow {
        task: "liveness_loop".to_string(),
        spawn_path: "crates/vc/rvc/src/liveness_loop.rs".to_string(),
        spawn_item: "<module>".to_string(),
        loop_path: "crates/vc/rvc/src/liveness_loop.rs".to_string(),
        loop_item: "LivenessObservationLoop::run".to_string(),
    };
    let site = find_production_sites(&row.spawn_path, src).unwrap().pop().unwrap();
    assert!(site.detached);
    assert_eq!(classify(&site, &[row], |_| true), Class::ShapeBWithDetached);
}

#[test]
fn executor_keeps_a_spawn_after_a_raw_string_cfg_decoy() {
    let src = "\
fn item() {\n\
    let _ = r#\"\n\
#[cfg(test)]\n\
mod x\n\
\"#;\n\
    executor.spawn(\"kept\", tier, async {});\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains("kept"), "{sites:?}");
}

#[test]
fn executor_keeps_a_spawn_after_a_block_comment_cfg_decoy() {
    let src = "\
fn item() {\n\
    /*\n\
#[cfg(test)]\n\
mod x\n\
*/\n\
    executor.spawn(\"kept\", tier, async {});\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains("kept"), "{sites:?}");
}

#[test]
fn executor_accepts_r_hash_spawn_inside_a_macro() {
    let src = "macro_rules! m { () => { r#executor.r#spawn(\"t\", tier, async {}); }; }\n";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    let one = "macro_rules! m { () => { executor.r#spawn(\"t\", tier, async {}); }; }\n";
    let sites = find_production_sites("a.rs", one).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
}

#[test]
fn executor_rejects_production_code_after_the_test_module() {
    let src = "\
fn item() { executor.spawn(\"before\", tier, async {}); }\n\
#[cfg(test)]\n\
mod tests {}\n\
fn after() { executor.spawn(\"after\", tier, async {}); }\n\
";
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
    let semi = "fn item() { executor.spawn(\"before\", tier, async {}); }\n#[cfg(test)] mod tests;\nfn after() { executor.spawn(\"after\", tier, async {}); }\n";
    let err = find_production_sites("a.rs", semi).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
}

#[test]
fn executor_rejects_a_production_multibyte_char_literal() {
    let src = "fn item() {\n    let _ = '€';\n    executor.spawn(\"t\", tier, async {});\n}\n";
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs"), "{err}");
    assert!(err.contains("lexer mask disagreed"), "{err}");
}

#[test]
fn executor_keeps_a_multibyte_char_literal_inside_the_test_module() {
    let src = "\
fn item() { executor.spawn(\"kept\", tier, async {}); }\n\
#[cfg(test)]\n\
mod tests {\n\
    fn t() { let _ = '€'; }\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains("kept"), "{sites:?}");
}

#[test]
fn executor_keeps_a_spawn_inside_a_non_test_cfg_module() {
    let unix = "\
fn item() { executor.spawn(\"outer\", tier, async {}); }\n\
#[cfg(unix)]\n\
mod p {\n\
    pub fn g() { executor.spawn(\"inner\", tier, async {}); }\n\
}\n\
";
    let sites = find_production_sites("a.rs", unix).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    let not_test = "\
fn item() { executor.spawn(\"outer\", tier, async {}); }\n\
#[cfg(not(test))]\n\
mod p {\n\
    pub fn g() { executor.spawn(\"inner\", tier, async {}); }\n\
}\n\
";
    let sites = find_production_sites("a.rs", not_test).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
}

#[test]
fn executor_counts_a_receiver_whose_name_ends_in_executor() {
    let src = "\
fn item() {\n\
    task_executor.spawn(\"task\", tier, async {});\n\
    self.bg_executor.register(\"reg\", tier, handle);\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert_eq!(sites[0].kind, Kind::Spawn);
    assert_eq!(sites[1].kind, Kind::Register);
}

#[test]
fn executor_rejects_a_nested_call_after_the_test_module() {
    let src = "\
fn f() {\n\
    executor.spawn(\"a\", tier, async move {\n\
        #[cfg(test)] mod t {}\n\
        executor.spawn(\"b\", tier, async {});\n\
    });\n\
}\n\
";
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
}

#[test]
fn executor_counts_a_spawn_nested_in_register_opt_none() {
    let src = "\
fn item() {\n\
    executor.r#register_opt::<()>(\"n\", { executor.spawn(\"inner\", tier, async {}); tier }, None);\n\
}\n\
";
    let (toks, cut) = executor_lex(src).unwrap();
    assert!(cut.is_none());
    let calls = executor_calls(src, &toks).unwrap();
    let sites: Vec<_> = calls.iter().filter(|hit| hit.is_site).collect();
    assert_eq!(sites.len(), 1, "{calls:?}");
    // `enclosing_item` refuses a raw ident, so the anchor errors instead of
    // guessing an item or returning a successful list that dropped the spawn.
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("raw identifier"), "{err}");
}

#[test]
fn executor_counts_register_opt_past_a_comparison_in_an_earlier_arg() {
    let src = "\
fn item() {\n\
    executor.register_opt(\"t\", None.unwrap_or(if 0 < 1 { tier } else { tier }), Some(h));\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].kind, Kind::RegisterOpt);
}

#[test]
fn executor_counts_register_opt_when_none_is_not_the_whole_last_arg() {
    let src = "\
fn item() {\n\
    executor.register_opt(\"t\", tier, None.or(Some(h)));\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].kind, Kind::RegisterOpt);
}

#[test]
fn executor_does_not_nest_angles_when_splitting_arguments() {
    let src = "fn item() { executor.register_opt(\"t\", tier, None::<A, B>); }\n";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].kind, Kind::RegisterOpt);
}

#[test]
fn executor_counts_a_grouped_last_argument() {
    let src = "\
fn item() {\n\
    executor.register_opt(\"t\", None, { Some(h) });\n\
    executor.register_opt(\"t\", None, (Some(h)),);\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert!(sites.iter().all(|s| s.kind == Kind::RegisterOpt), "{sites:?}");
}

#[test]
fn executor_counts_none_turbofish_when_the_closer_is_outside_the_argument() {
    let src = "\
fn item() {\n\
    executor.register_opt(\"t\", tier, None::<JoinHandle<[u8; (0 < 1) as usize]>>.or(Some(h)));\n\
    fn ret() -> u8 { 0 }\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].kind, Kind::RegisterOpt);
}

#[test]
fn executor_keeps_a_spawn_after_an_unclosed_turbofish_in_an_argument() {
    let src = "\
fn f() {\n\
    executor.spawn(\"outer\", tier, async { m!(executor.register_opt::<); });\n\
    executor.spawn(\"real\", tier, async {});\n\
    let _ = Some(()) > (None);\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert!(sites.iter().any(|s| s.text.contains("\"real\"")), "{sites:?}");
}

#[test]
fn executor_rejects_a_post_module_spawn_past_an_unclosed_turbofish() {
    let src = "\
fn f() {\n\
    executor.spawn(\"outer\", tier, async { m!(executor.register_opt::<); });\n\
    #[cfg(test)]\n\
    mod t {}\n\
    executor.spawn(\"real\", tier, async {});\n\
    let _ = Some(()) > (None);\n\
}\n\
";
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
}

#[test]
fn executor_keeps_a_none_turbofish_that_contains_a_nested_comma() {
    let src = "\
fn item() {\n\
    executor.register_opt(\"t\", tier, None::<u8>.or(Some(h)));\n\
    executor.register_opt(\"t\", tier, None::<JoinHandle<(u8, u8)>>);\n\
    executor.register_opt(\"t\", tier, None::<[A, B]>);\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains(".or("), "{sites:?}");
}

#[test]
fn executor_rejects_a_call_that_starts_on_the_module_end_byte() {
    let src = "fn f() {\n    #[cfg(test)] mod t {}executor.spawn(\"after\", tier, async {});\n}\n";
    let err = find_production_sites("a.rs", src).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
}

#[test]
fn executor_keeps_a_call_inside_the_test_module_when_the_tail_has_none() {
    let src = "\
fn item() { executor.spawn(\"before\", tier, async {}); }\n\
#[cfg(test)]\n\
mod tests {\n\
    fn t() { executor.spawn(\"inside\", tier, async {}); }\n\
}\n\
fn after() {}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains("before"), "{sites:?}");
}

#[test]
fn shape_b_requires_follows_from() {
    let src = "let loop_span = tracing::info_span!(parent: None, \"monitoring_push\");\n";
    assert!(!loop_file_has_shape_b(src, "monitoring_push").unwrap());
}

#[test]
fn executor_requires_a_dot_before_the_method() {
    let src = "\
fn item() {\n\
    executor.spawn(\"kept\", tier, async {});\n\
    executor x spawn(\"no-dot\", tier, async {});\n\
}\n\
";
    let sites = find_production_sites("a.rs", src).unwrap();
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].text.contains("kept"), "{sites:?}");
}

#[test]
fn executor_reads_non_ascii_and_quoted_tracked_paths() {
    let cafe = "crates/vc/rvc/src/café.rs";
    let messy = "crates/vc/rvc/src/q\"b\\c\td.rs";
    let body = "fn h() { executor.spawn(\"t\", tier, async {}); }\n";
    let root = init_bn_repo(&[(cafe, body), (messy, body)]);
    let files = tracked_rs_files(&root).unwrap();
    assert!(files.iter().any(|path| path.contains("café")), "{files:?}");
    assert!(
        files.iter().any(|path| path.contains('"') && path.contains('\\') && path.contains('\t')),
        "{files:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "APFS rejects a file name that is not UTF-8")]
fn executor_names_a_non_utf8_tracked_path() {
    use std::os::unix::ffi::OsStringExt;
    let root = init_bn_repo(&[]);
    let mut name = b"bad".to_vec();
    name.push(0xff);
    name.extend(b".rs");
    let path = root.join("crates/vc/rvc/src").join(std::ffi::OsString::from_vec(name));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "fn h() { executor.spawn(\"t\", tier, async {}); }\n").unwrap();
    let out = git_command(&root).args(["add", "-A"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let err = tracked_rs_files(&root).unwrap_err();
    assert!(err.contains("non-utf8") && err.contains("executor") && err.contains("bad"), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn executor_names_an_unreadable_tracked_file() {
    let rel = "crates/vc/rvc/src/gone.rs";
    let root = init_bn_repo(&[(rel, "fn h() { executor.spawn(\"t\", tier, async {}); }\n")]);
    std::fs::remove_file(root.join(rel)).unwrap();
    let err = load_executor(&root).unwrap_err();
    assert!(err.contains(rel), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

fn site_tasks(src: &str) -> Vec<String> {
    let sites = find_production_sites("a.rs", src);
    assert!(sites.is_ok(), "{sites:?}");
    sites.unwrap().into_iter().map(|site| site.task).collect()
}

fn not_site_tasks(src: &str) -> Vec<String> {
    let rows = not_site_anchors("a.rs", src);
    assert!(rows.is_ok(), "{rows:?}");
    rows.unwrap().into_iter().map(|row| row.task).collect()
}

fn site_error(src: &str) -> String {
    let sites = find_production_sites("a.rs", src);
    assert!(sites.is_err(), "{sites:?}");
    sites.unwrap_err()
}

#[test]
fn executor_bounds_a_turbofish_skip_to_its_delimiter_group() {
    let y01 = "\
fn f() {\n\
    executor.spawn(\"outer\", tier, async move { m!(executor.register_opt::<); executor.spawn(\"inner\", tier, async {}); let _ = Some(()) > (None); });\n\
}\n";
    assert_eq!(site_tasks(y01), ["outer", "inner"]);
    assert!(not_site_tasks(y01).is_empty());
    let y02 = y01.replace("Some(()) > (None)", "a > (b)");
    assert_eq!(site_tasks(&y02), ["outer", "inner"]);
    let y17 = "\
fn f() {\n\
    foo(m!(executor.register_opt::<));\n\
    executor.spawn(\"x\", tier, async {});\n\
    let _ = a > (None);\n\
}\n";
    assert_eq!(site_tasks(y17), ["x"]);
    assert!(not_site_tasks(y17).is_empty());
    let g6a = "\
fn f() {\n\
    m!(executor.register_opt::<);\n\
    executor.spawn(\"x\", tier, async {});\n\
    let _ = a > (b);\n\
}\n";
    assert_eq!(site_tasks(g6a), ["x"]);
    let semi = "\
fn f() {\n\
    executor.register_opt::< ; executor.spawn(\"x\", tier, async {}) > (b);\n\
}\n";
    assert_eq!(site_tasks(semi), ["x"]);
    // No `;` after the decoy: only its unmatched `)` ends the skip.
    let tuple = "\
fn f() {\n\
    let _ = (m!(executor.register_opt::<), executor.spawn(\"x\", tier, async {}), a > (None));\n\
}\n";
    assert_eq!(site_tasks(tuple), ["x"]);
    assert!(not_site_tasks(tuple).is_empty());
    for (open, close) in [("[", "]"), ("{", "}")] {
        let src = tuple.replace(
            "m!(executor.register_opt::<)",
            &format!("m!{open}executor.register_opt::<{close}"),
        );
        assert_eq!(site_tasks(&src), ["x"], "{open}");
        assert!(not_site_tasks(&src).is_empty(), "{open}");
    }
}

#[test]
fn executor_rejects_a_post_module_spawn_past_a_bounded_turbofish() {
    let y03 = "\
fn f() {\n\
    executor.spawn(\"outer\", tier, async move { m!(executor.register_opt::<); #[cfg(test)] mod t {} executor.spawn(\"inner\", tier, async {}); let _ = Some(()) > (None); });\n\
}\n";
    let err = site_error(y03);
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
    let q4 = "\
fn f() { executor.spawn(\"a\", tier, async {}); }\n\
#[cfg(test)]\n\
mod t { fn g() { m!(executor.register_opt::<); } }\n\
fn h() { executor.spawn(\"b\", tier, async {}); let _ = a > (b); }\n";
    let err = site_error(q4);
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
    let tail = q4.replace("m!(executor.register_opt::<); }", "m!(executor.register_opt::<) }");
    let err = site_error(&tail);
    assert!(err.contains("a.rs") && err.contains("follows the test module"), "{err}");
}

#[test]
fn executor_errors_only_when_a_turbofish_reaches_end_of_file() {
    let eof = "fn f() {}\nexecutor.register_opt::<\n";
    let err = site_error(eof);
    assert!(err.contains("a.rs") && err.contains("unclosed turbofish"), "{err}");
    let in_call =
        "fn f() { executor.spawn(\"t\", tier, async { m!(executor.register_opt::<); }); }\n";
    assert_eq!(site_tasks(in_call), ["t"]);
}

#[test]
fn executor_counts_a_bracket_closed_last_argument() {
    let src = "fn f() { executor.register_opt(\"t\", None, [h]); }\n";
    assert_eq!(site_tasks(src), ["t"]);
}

#[test]
fn executor_skips_delimiter_groups_inside_a_turbofish() {
    let q1 = "fn f() { executor.spawn(\"o\", tier, async { executor.register::<[u8; (0 < 1) as usize]>(\"i\", tier, h); }); }\n";
    assert_eq!(site_tasks(q1), ["o", "i"]);
    let y05 = "fn f() { executor.spawn(\"o\", tier, async { executor.spawn::<{1>0}>(\"i\", tier, async {}); }); }\n";
    assert_eq!(site_tasks(y05), ["o", "i"]);
    let none = "fn f() { executor.register_opt(\"t\", tier, None::<[u8; (0 < 1) as usize]>); }\nfn ret() -> u8 { 0 }\n";
    assert!(site_tasks(none).is_empty());
    assert_eq!(not_site_tasks(none), ["t"]);
    let in_turbofish = "fn f() { executor.spawn::<{ executor.spawn(\"i\", tier, async {}); 1 }>(\"o\", tier, async {}); }\n";
    assert_eq!(site_tasks(in_turbofish), ["o", "i"]);
}

#[test]
fn executor_does_not_close_a_turbofish_on_an_arrow() {
    let q5 = "fn f() { drop(executor.register::<fn() -> u8>(\"i\", tier, h)); }\n";
    assert_eq!(site_tasks(q5), ["i"]);
    let stmt = "fn f() { executor.register::<fn() -> u8>(\"i\", tier, h); }\n";
    assert_eq!(site_tasks(stmt), ["i"]);
    let q6 = "fn f() { executor.register_opt::<fn() -> (None)>(\"i\", tier, Some(h)); }\n";
    assert_eq!(site_tasks(q6), ["i"]);
    let y04 = "fn f() { executor.spawn(\"o\", tier, async { executor.register_opt::<fn() -> u8>(\"i\", tier, Some(h)); }); }\n";
    assert_eq!(site_tasks(y04), ["o", "i"]);
    let none = "fn f() { executor.register_opt(\"t\", tier, None::<fn() -> u8>); }\n";
    assert!(site_tasks(none).is_empty());
    assert_eq!(not_site_tasks(none), ["t"]);
}

#[test]
fn executor_reads_a_wrapped_or_qualified_none_as_the_sentinel() {
    for arg in [
        "(None)",
        "{None}",
        "((None))",
        "{ (None) }",
        "Option::None",
        "std::option::Option::None",
        "::core::option::Option::None",
        "Option::<u8>::None",
        "Option::None::<u8>",
    ] {
        let src = format!("fn f() {{ executor.register_opt(\"t\", tier, {arg}); }}\n");
        assert!(site_tasks(&src).is_empty(), "{arg}");
        assert_eq!(not_site_tasks(&src), ["t"], "{arg}");
    }
    for arg in [
        "[None][0]",
        "{ x; None }",
        "foo::None",
        "::Option::None",
        "Option::Some",
        "None::<()> as X",
        "(None, h)",
        "Option::None.or(h)",
    ] {
        let src = format!("fn f() {{ executor.register_opt(\"t\", tier, {arg}); }}\n");
        assert_eq!(site_tasks(&src), ["t"], "{arg}");
    }
    // `SourceItems` refuses a raw ident, so the anchor fails; the scan reads `r#None` as `None`.
    let raw = "fn f() { executor.register_opt(\"t\", tier, r#None); }\n";
    let (toks, _) = executor_lex(raw).unwrap();
    let calls = executor_calls(raw, &toks).unwrap();
    assert!(calls.len() == 1 && !calls[0].is_site, "{calls:?}");
}

#[test]
fn executor_skips_stringify_input() {
    let x3 = "fn f() { executor.spawn(\"o\", tier, async { stringify!(executor.spawn(\"i\", tier, async {})); }); }\n";
    assert_eq!(site_tasks(x3), ["o"]);
    // A path-qualified, shadowed, or glob-importable `stringify!` is read as code.
    let stmt = "fn f() { std::stringify! { executor.spawn(\"i\", tier, async {}) }; }\n";
    assert_eq!(site_tasks(stmt), ["i"]);
    let body = "fn f() { stringify!(executor.spawn(\"i\", tier, async {})); }\n";
    assert!(site_tasks(body).is_empty());
    for head in [
        "macro_rules! stringify { ($e:expr) => { $e }; }\n",
        "use m::shadow as stringify;\n",
        "use m::{stringify};\n",
        "use m::*;\n",
        "fn g() { my_mod::stringify!(x); }\n",
    ] {
        assert_eq!(site_tasks(&format!("{head}{body}")), ["i"], "{head}");
    }
    let other = "fn f() { m!(executor.spawn(\"i\", tier, async {})); }\n";
    assert_eq!(site_tasks(other), ["i"]);
}

#[test]
fn executor_fails_a_use_tree_it_does_not_parse() {
    let body = "fn f() { stringify!(executor.spawn(\"i\", tier, async {})); }\n";
    for head in [
        "use m::{*};",
        "use m::{a, *};",
        "use $crate::m;",
        "use m::r#n;",
        "use m::{a b};",
        "use m::{a::b as c, d::*};",
    ] {
        let err = site_error(&format!("{head}\n{body}"));
        assert!(
            err.contains("a.rs") && err.contains(&format!("does not parse at line 1: `{head}`")),
            "{head}: {err}"
        );
    }
    let ok = "use m::T as _;\nuse ::m::{self, n::{o, p as q}};\nfn g() -> impl Sized + use<> {}\n";
    assert!(site_tasks(&format!("{ok}{body}")).is_empty());
}

#[test]
fn executor_counts_receiver_chains_and_ufcs() {
    let src = "\
fn f() {\n\
    executor.clone().spawn(\"clone\", tier, async {});\n\
    self.executor.clone().spawn(\"self_clone\", tier, async {});\n\
    executor?.spawn(\"try\", tier, async {});\n\
    (executor).spawn(\"paren\", tier, async {});\n\
    (*executor).spawn(\"deref\", tier, async {});\n\
    Arc::clone(&executor).spawn(\"arc\", tier, async {});\n\
    executor().spawn(\"call\", tier, async {});\n\
    EXECUTOR.spawn(\"upper\", tier, async {});\n\
    TaskExecutor::spawn(&executor, \"ufcs\", tier, async {});\n\
    crate::bootstrap::TaskExecutor::register_opt(&executor, \"ufcs_none\", tier, None);\n\
    TaskExecutor::register_opt::<()>(&self.executor, \"ufcs_some\", tier, Some(h));\n\
    machine.register(&pk, 0);\n\
    executor.handle().spawn(fut);\n\
    executor::spawn(x);\n\
}\n";
    assert_eq!(
        site_tasks(src),
        [
            "clone",
            "self_clone",
            "try",
            "paren",
            "deref",
            "arc",
            "call",
            "upper",
            "ufcs",
            "ufcs_some"
        ]
    );
    assert_eq!(not_site_tasks(src), ["ufcs_none"]);
    let group = "fn f() { get_executor(other_executor.spawn(\"inner\", tier, async {})).spawn(\"outer\", tier, async {}); }\n";
    let err = site_error(group);
    assert!(err.contains("a.rs") && err.contains("call group in a receiver chain"), "{err}");
    let args = "fn f() { get_executor(&ctx).spawn(\"t\", tier, async {}); }\n";
    assert!(site_error(args).contains("call group in a receiver chain"));
}

#[test]
fn executor_reads_the_detached_marker_from_a_comment_token() {
    let raw = "fn f() {\n    let _ = r#\"\n// detached: fake\n\"#; executor.spawn(\"t\", tier, async {});\n}\n";
    assert!(!find_production_sites("a.rs", raw).unwrap()[0].detached);
    let block =
        "fn f() {\n    /*\n// detached: fake\n*/ executor.spawn(\"t\", tier, async {});\n}\n";
    assert!(!find_production_sites("a.rs", block).unwrap()[0].detached);
    let real = "fn f() {\n    // detached: real\n    executor.spawn(\"t\", tier, async {});\n}\n";
    assert!(find_production_sites("a.rs", real).unwrap()[0].detached);
}

#[test]
fn executor_names_the_literal_the_mask_does_not_cover() {
    let src = "fn f() {\n    let _ = 'é';\n    executor.spawn(\"t\", tier, async {});\n}\n";
    let err = site_error(src);
    assert!(err.contains("a.rs") && err.contains("lexer mask disagreed"), "{err}");
    assert!(err.contains("line 2: `'é'`"), "{err}");
    let byte = "fn f() { let _ = (b\"x\", br#\"y\"#, c\"w\", cr#\"z\"#); executor.spawn(\"t\", tier, async {}); }\n";
    assert_eq!(site_tasks(byte), ["t"]);
}

#[test]
fn executor_fails_a_test_module_that_is_not_at_the_top_level() {
    for (open, close) in [("(", ")"), ("[", "]"), ("{", "}")] {
        let src = format!(
            "m!{open}#[cfg(test)] mod t {{ fn g() {{ executor.spawn(\"x\", tier, async {{}}); }} }}{close};\n"
        );
        let err = site_error(&src);
        assert!(
            err.contains("a.rs") && err.contains("not at the file's top level"),
            "{open}: {err}"
        );
    }
    let nested = "fn f() { executor.spawn(\"x\", tier, async {}); }\nmod outer {\n    #[cfg(test)]\n    mod tests {}\n}\n";
    assert!(site_error(nested).contains("not at the file's top level"));
}

#[test]
fn executor_fails_a_macro_that_hides_the_test_module() {
    let indented = "\
fn f() {\n\
    m! {\n\
        #[cfg(test)]\n\
        mod t {\n\
            fn g() { executor.spawn(\"x\", tier, async {}); }\n\
        }\n\
    }\n\
}\n";
    assert!(site_error(indented).contains("not at the file's top level"));
    let col0 = "\
m! {\n\
#[cfg(test)]\n\
mod t {\n\
    fn g() { executor.spawn(\"x\", tier, async {}); }\n\
}\n\
}\n";
    assert!(site_error(col0).contains("not at the file's top level"));
}

#[test]
fn bn_census_counts_a_test_module_in_a_macro_and_skips_a_nested_one() {
    let body = "#[cfg(test)] mod t { fn g() { tokio::spawn(async {}); } }";
    for (o, c) in [("(", ")"), ("[", "]"), ("{", "}")] {
        let src = format!("m!{o}{body}{c};\n");
        assert_eq!(bn_items(&src), Ok(vec!["t::g".to_string()]), "{src}");
    }
    let nested = format!("fn f() {{ tokio::spawn(async {{}}); }}\nmod outer {{ {body} }}\n");
    assert_eq!(bn_items(&nested), Ok(vec!["f".to_string()]), "{nested}");
}

#[test]
fn tracked_files_ignore_an_untracked_parent_module() {
    let body = "fn h() {}\n";
    let root = init_bn_repo(&[("crates/vc/rvc/src/tests/x.rs", body)]);
    std::fs::write(root.join("crates/vc/rvc/src/lib.rs"), "#[cfg(test)]\nmod tests;\n").unwrap();
    let files = tracked_rs_files(&root);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(files.unwrap(), ["crates/vc/rvc/src/tests/x.rs"]);
}

#[test]
fn mask_disagreement_names_the_earlier_span() {
    let src = "let a = 1;\nlet b = \"x\";\nlet c = 3;\n// late\n";
    let line2 = src.find('"').unwrap();
    let line4 = src.find("//").unwrap();
    let err = mask_disagreement(src, &[(line4, src.len() - 1)], &[(line2, line2 + 3)]);
    assert!(err.contains("line 2"), "{err}");
    let err = mask_disagreement(src, &[(line2, line2 + 3)], &[(line4, src.len() - 1)]);
    assert!(err.contains("line 2"), "{err}");
}

#[test]
fn tracked_files_drop_a_src_tests_dir_only_under_a_cfg_test_module() {
    let body = "fn h() {}\n";
    let root = init_bn_repo(&[
        ("crates/vc/rvc/tests/it.rs", body),
        ("crates/vc/rvc/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
        ("crates/vc/rvc/src/tests/top.rs", body),
        ("crates/vc/rvc/src/a/mod.rs", "#[cfg(test)]\npub(crate) mod tests;\n"),
        ("crates/vc/rvc/src/a/tests/mod.rs", body),
        ("crates/vc/rvc/src/a/tests/deep/x.rs", body),
        ("crates/vc/rvc/src/b.rs", "#[cfg(test)]\nmod tests {\n    mod x;\n}\n"),
        ("crates/vc/rvc/src/b/tests/x.rs", body),
        ("crates/vc/rvc/src/c/mod.rs", "mod tests;\n"),
        ("crates/vc/rvc/src/c/tests/kept.rs", body),
        ("crates/vc/rvc/src/d/tests/orphan.rs", body),
        ("crates/vc/rvc/src/e.rs", "// #[cfg(test)] mod tests;\nmod tests;\n"),
        ("crates/vc/rvc/src/e/tests/kept.rs", body),
        (
            "crates/vc/rvc/src/f/mod.rs",
            "mod inner {\n    #[cfg(test)]\n    mod tests {}\n}\npub mod tests;\n",
        ),
        ("crates/vc/rvc/src/f/tests/kept.rs", body),
        (
            "crates/vc/rvc/src/g/mod.rs",
            "#[cfg(test)]\nmod tests {}\n#[cfg(not(test))]\npub mod tests;\n",
        ),
        ("crates/vc/rvc/src/g/tests/kept.rs", body),
        ("crates/vc/rvc/src/h/mod.rs", "mod inner {\n    #[cfg(test)]\n    mod tests;\n}\n"),
        ("crates/vc/rvc/src/h/tests/kept.rs", body),
        (
            "crates/vc/rvc/src/i/mod.rs",
            "#[cfg(test)]\nmod tests {}\n#[cfg(not(test))]\npub mod r#tests;\n",
        ),
        ("crates/vc/rvc/src/i/tests/kept.rs", body),
        ("crates/vc/rvc/sub/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
        ("crates/vc/rvc/sub/src/main.rs", "mod tests;\n"),
        ("crates/vc/rvc/sub/src/tests/kept.rs", body),
    ]);
    let files = tracked_rs_files(&root).unwrap();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        files,
        [
            "crates/vc/rvc/src/a/mod.rs",
            "crates/vc/rvc/src/b.rs",
            "crates/vc/rvc/src/c/mod.rs",
            "crates/vc/rvc/src/c/tests/kept.rs",
            "crates/vc/rvc/src/d/tests/orphan.rs",
            "crates/vc/rvc/src/e.rs",
            "crates/vc/rvc/src/e/tests/kept.rs",
            "crates/vc/rvc/src/f/mod.rs",
            "crates/vc/rvc/src/f/tests/kept.rs",
            "crates/vc/rvc/src/g/mod.rs",
            "crates/vc/rvc/src/g/tests/kept.rs",
            "crates/vc/rvc/src/h/mod.rs",
            "crates/vc/rvc/src/h/tests/kept.rs",
            "crates/vc/rvc/src/i/mod.rs",
            "crates/vc/rvc/src/i/tests/kept.rs",
            "crates/vc/rvc/src/lib.rs",
            "crates/vc/rvc/sub/src/lib.rs",
            "crates/vc/rvc/sub/src/main.rs",
            "crates/vc/rvc/sub/src/tests/kept.rs",
        ]
    );
}

// ---------------------------------------------------------------------------
// Census tables and prose
// ---------------------------------------------------------------------------

/// The line after at most three leading spaces, as CommonMark reads a heading
/// or a fence. Four spaces make an indented code line.
fn block_text(line: &str) -> Option<&str> {
    let text = line.trim_start_matches(' ');
    (line.len() - text.len() <= 3).then_some(text)
}

fn is_fence(line: &str) -> bool {
    block_text(line).is_some_and(|text| text.starts_with("```"))
}

/// Body of the one `#` heading (indented by at most three spaces) that
/// contains `heading_contains`, up to the next heading. Headings inside a code
/// fence do not count. No match, or two, is an error.
fn section_body(census: &str, heading_contains: &str) -> Result<String, String> {
    let mut fenced = false;
    let mut collecting = false;
    let mut found = 0usize;
    let mut out = String::new();
    for line in census.lines() {
        if is_fence(line) {
            fenced = !fenced;
        }
        if !fenced && block_text(line).is_some_and(|text| text.starts_with('#')) {
            collecting = line.contains(heading_contains);
            if collecting {
                found += 1;
            }
            continue;
        }
        if collecting {
            out.push_str(line);
            out.push('\n');
        }
    }
    match found {
        0 => Err(format!("census section containing {heading_contains:?} not found")),
        1 => Ok(out),
        n => Err(format!("{n} census sections contain {heading_contains:?}")),
    }
}

fn line_cell(cell: &str) -> bool {
    if is_line_number(cell) {
        return true;
    }
    match cell.rsplit_once(':') {
        Some((_, tail)) => is_line_number(tail),
        None => false,
    }
}

fn cites_line(text: &str) -> bool {
    text.split(':').skip(1).any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

fn table_cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').to_string())
        .collect()
}

fn is_separator(line: &str, columns: usize) -> bool {
    let cells = table_cells(line);
    cells.len() == columns
        && cells.iter().all(|cell| {
            let dashes = cell.trim_start_matches(':').trim_end_matches(':');
            dashes.len() >= 3 && dashes.bytes().all(|b| b == b'-')
        })
}

/// Data rows of the one markdown table in `section`. The header must be
/// `header`, and the separator must come next. A short row, an empty cell, a
/// line pin, an indented row, a second separator, a code fence, or a second
/// table is an error, not a skipped row.
fn census_rows(section: &str, header: &[&str]) -> Result<Vec<Vec<String>>, String> {
    #[derive(PartialEq)]
    enum State {
        Before,
        Header,
        Rows,
        After,
    }
    let columns = header.len();
    let mut rows = Vec::new();
    let mut state = State::Before;
    for line in section.lines() {
        if is_fence(line) {
            return Err(format!("code fence in a census table section: {line}"));
        }
        if !line.starts_with('|') {
            if line.trim_start().starts_with('|') {
                return Err(format!("indented census row: {line}"));
            }
            if state == State::Header {
                return Err(format!("census header has no separator row: {line}"));
            }
            if state == State::Rows {
                state = State::After;
            }
            continue;
        }
        match state {
            State::Before => {
                let cells = table_cells(line);
                if cells.iter().any(|cell| cell == "Line") {
                    return Err(format!("census table still has a Line column: {line}"));
                }
                if cells != header {
                    return Err(format!("census header is not {header:?}: {line}"));
                }
                state = State::Header;
                continue;
            }
            State::Header => {
                if !is_separator(line, columns) {
                    return Err(format!("census header has no separator row: {line}"));
                }
                state = State::Rows;
                continue;
            }
            State::After => return Err(format!("second census table in one section: {line}")),
            State::Rows => {}
        }
        if line.contains("---") {
            return Err(format!("census row after the separator holds `---`: {line}"));
        }
        let cells = table_cells(line);
        if cells.len() != columns || cells.iter().any(|cell| cell.is_empty()) {
            return Err(format!("unrecognised census row: {line}"));
        }
        if cells.iter().any(|cell| line_cell(cell)) {
            return Err(format!("census row uses a line number as a pin: {line}"));
        }
        rows.push(cells);
    }
    match state {
        State::Before => Err("census table missing".to_string()),
        State::Header => Err("census header has no separator row".to_string()),
        State::Rows | State::After => Ok(rows),
    }
}

fn attr_on_fn(src: &str, toks: &[(usize, usize, TokenKind)], mut i: usize) -> bool {
    loop {
        let n = next_solid(toks, i);
        if !matches!(toks.get(n).map(|tok| tok.2), Some(TokenKind::Pound)) {
            i = n;
            break;
        }
        let bracket = next_solid(toks, n + 1);
        if !matches!(toks.get(bracket).map(|tok| tok.2), Some(TokenKind::OpenBracket)) {
            return false;
        }
        let Some(after) =
            skip_until(toks, bracket, TokenKind::OpenBracket, TokenKind::CloseBracket)
        else {
            return false;
        };
        i = after;
    }
    if word_is(src, toks, i, "pub") {
        let next = next_solid(toks, i + 1);
        if matches!(toks.get(next).map(|tok| tok.2), Some(TokenKind::OpenParen)) {
            let Some(after) = skip_until(toks, next, TokenKind::OpenParen, TokenKind::CloseParen)
            else {
                return false;
            };
            i = next_solid(toks, after);
        } else {
            i = next;
        }
    }
    if word_is(src, toks, i, "async")
        || word_is(src, toks, i, "unsafe")
        || word_is(src, toks, i, "const")
    {
        i = next_solid(toks, i + 1);
    }
    word_is(src, toks, i, "fn")
}

struct CfgAttr {
    at: usize,
    column0: bool,
    is_mod: bool,
    on_fn: bool,
}

/// First bare `#[cfg(test)]` on a function, a later one that is not, and a
/// column-0 `#[cfg(test)]` followed by `mod`, with the one production spawn
/// between the first attribute and that module attribute.
fn liveness_shape(src: &str) -> Result<(), String> {
    let (toks, cut) = executor_lex(src)?;
    let prefix = cut.unwrap_or(src.len());
    let starts = line_starts(src);
    let mut attrs = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if let Some(after) = cfg_test_attr_end(src, &toks, i) {
            let column0 = starts.binary_search(&toks[i].0).is_ok();
            let is_mod = mod_after(src, &toks, after).is_some();
            let on_fn = !is_mod && attr_on_fn(src, &toks, after);
            attrs.push(CfgAttr { at: toks[i].0, column0, is_mod, on_fn });
            i = after;
            continue;
        }
        i += 1;
    }
    let Some(first) = attrs.first() else {
        return Err("no bare #[cfg(test)]".to_string());
    };
    if first.column0 || first.is_mod || !first.on_fn {
        return Err(
            "first bare #[cfg(test)] is not an indented attribute on a function".to_string()
        );
    }
    let Some(mod_at) = attrs.iter().find(|attr| attr.column0 && attr.is_mod).map(|attr| attr.at)
    else {
        return Err("no column-0 #[cfg(test)] followed by mod".to_string());
    };
    if !attrs.iter().any(|attr| {
        attr.at > first.at && attr.at < mod_at && !attr.column0 && !attr.is_mod && !attr.on_fn
    }) {
        return Err("no later bare #[cfg(test)] off a function before the module".to_string());
    }
    let hits: Vec<_> = executor_calls(src, &toks)?
        .into_iter()
        .filter(|hit| hit.is_site && hit.at < prefix)
        .collect();
    if hits.len() != 1 {
        return Err(format!("liveness production site count is {}", hits.len()));
    }
    if !(first.at < hits[0].at && hits[0].at < mod_at) {
        return Err(
            "production spawn is not between the first bare attribute and the module attribute"
                .to_string(),
        );
    }
    Ok(())
}

fn push_unique(
    keys: &mut Vec<(String, String, String, String)>,
    key: (String, String, String, String),
) -> Result<(), String> {
    if keys.iter().any(|have| have == &key) {
        return Err(format!("duplicate anchor {key:?}"));
    }
    keys.push(key);
    Ok(())
}

fn census_anchors_match(census: &str, root: &Path) -> Result<(), String> {
    if census.contains("| Line |") {
        return Err("census still has a Line column".to_string());
    }
    if !census.contains(&format!("## Production sites ({PIN})")) {
        return Err(format!("production-sites heading must name the pin {PIN}"));
    }
    let (sites, _) = scan_workspace(root)?;
    let rows = parse_shape_b(census)?;
    if rows.len() != SHAPE_B_PIN {
        return Err(format!("shape-B table has {} rows, pin is {SHAPE_B_PIN}", rows.len()));
    }
    let mut scanned = Vec::new();
    for site in &sites {
        push_unique(
            &mut scanned,
            (
                site.path.clone(),
                site.item.clone(),
                site.task.clone(),
                site.kind.as_str().to_string(),
            ),
        )?;
    }
    let mut table = Vec::new();
    let mut buckets = Vec::new();
    for cells in census_rows(
        &section_body(census, "Production sites")?,
        &["File", "Item", "Task", "Call", "Bucket", "Reason"],
    )? {
        repo_rel(&cells[0])?;
        let call = cells[3].as_str();
        if call != "spawn" && call != "register" {
            return Err(format!("unrecognised production call `{call}`"));
        }
        let bucket = cells[4].as_str();
        if bucket != "detached" && bucket != "B" {
            return Err(format!("unrecognised bucket `{bucket}`"));
        }
        let key = (cells[0].clone(), cells[1].clone(), cells[2].clone(), cells[3].clone());
        push_unique(&mut table, key)?;
        buckets.push(bucket.to_string());
    }
    let mut left = scanned.clone();
    let mut right = table.clone();
    left.sort();
    right.sort();
    if left != right {
        return Err(format!("production anchors differ\nscanned: {left:?}\ntable: {right:?}"));
    }
    for site in &sites {
        let shape_b = rows.iter().any(|row| {
            row.spawn_path == site.path && row.spawn_item == site.item && row.task == site.task
        });
        let expect = match (site.detached, shape_b) {
            (true, false) => "detached",
            (false, true) => "B",
            (true, true) => {
                return Err(format!(
                    "{} {} `{}` is shape B and also detached",
                    site.path, site.item, site.task
                ));
            }
            (false, false) => {
                return Err(format!(
                    "{} {} `{}` is not detached and has no shape-B row",
                    site.path, site.item, site.task
                ));
            }
        };
        let found = table.iter().zip(&buckets).find(|(key, _)| {
            key.0 == site.path
                && key.1 == site.item
                && key.2 == site.task
                && key.3 == site.kind.as_str()
        });
        match found {
            Some((_, bucket)) if bucket == expect => {}
            Some((_, bucket)) => {
                return Err(format!(
                    "{} {} `{}` bucket is `{bucket}`, classification is `{expect}`",
                    site.path, site.item, site.task
                ));
            }
            None => return Err(format!("missing bucket for {} {}", site.path, site.task)),
        }
    }
    for row in &rows {
        let src = read_tracked_file(root, &row.loop_path)?;
        let item = loop_item(&row.loop_path, &src, &row.task)?;
        if item != row.loop_item {
            return Err(format!(
                "row {}: loop item is `{item}`, census says `{}`",
                row.loop_path, row.loop_item
            ));
        }
    }
    let mut not_scanned = Vec::new();
    for (rel, src) in load_executor(root)? {
        for site in not_site_anchors(&rel, &src)? {
            push_unique(
                &mut not_scanned,
                (site.path, site.item, site.task, "register_opt".to_string()),
            )?;
        }
    }
    let mut not_table = Vec::new();
    for cells in
        census_rows(&section_body(census, "Not sites")?, &["File", "Item", "Task", "Call"])?
    {
        repo_rel(&cells[0])?;
        if cells[3] != "register_opt" {
            return Err(format!("not-site call must be register_opt: {}", cells.join(" | ")));
        }
        push_unique(
            &mut not_table,
            (cells[0].clone(), cells[1].clone(), cells[2].clone(), cells[3].clone()),
        )?;
    }
    not_scanned.sort();
    not_table.sort();
    if not_scanned != not_table {
        return Err(format!(
            "not-site anchors differ\nscanned: {not_scanned:?}\ntable: {not_table:?}"
        ));
    }
    let live_path = "crates/vc/rvc/src/liveness_loop.rs";
    let live = read_tracked_file(root, live_path)?;
    liveness_shape(&live).map_err(|err| format!("row {live_path}: {err}"))?;
    let prose = section_body(census, "liveness_loop.rs")?;
    if cites_line(&prose) {
        return Err("liveness prose still cites a line number".to_string());
    }
    let bn = load_bn(root)?;
    bn_section_matches(census, &bn)?;
    Ok(())
}

fn anchor_keys(
    files: &[(String, String)],
) -> Result<Vec<(String, String, String, String)>, String> {
    let mut keys = Vec::new();
    for site in collect_anchored_sites(files)? {
        push_unique(&mut keys, (site.path, site.item, site.task, site.kind.as_str().to_string()))?;
    }
    for (path, src) in files {
        for site in not_site_anchors(path, src)? {
            push_unique(&mut keys, (site.path, site.item, site.task, "register_opt".to_string()))?;
        }
    }
    keys.sort();
    Ok(keys)
}

#[test]
fn census_anchors_match_sources() {
    let root = workspace_root();
    let census = census_text(&root).unwrap_or_else(|err| panic!("{err}"));
    census_anchors_match(&census, &root).unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn census_anchor_survives_a_blank_line_insert() {
    let root = workspace_root();
    let files = load_executor(&root).unwrap_or_else(|err| panic!("{err}"));
    let before = anchor_keys(&files).unwrap_or_else(|err| panic!("{err}"));
    let mut shifted = files.clone();
    for (path, src) in &mut shifted {
        if path.ends_with("bootstrap/tasks.rs") || path.ends_with("liveness_loop.rs") {
            src.insert(0, '\n');
        }
    }
    let after = anchor_keys(&shifted).unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(before, after, "a leading blank line changed an anchor");
    let live = shifted.iter().find(|(path, _)| path.ends_with("liveness_loop.rs")).unwrap();
    liveness_shape(&live.1).unwrap();
}

#[test]
fn liveness_content_shape_fails_closed() {
    let ok = "fn prod() {\n    #[cfg(test)]\n    async fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n    executor.spawn(\"liveness_loop\", tier, async {});\n}\n#[cfg(test)]\nmod tests {}\n";
    liveness_shape(ok).unwrap();
    let no_inner = "fn prod() {\n    #[cfg(test)]\n    async fn helper() {}\n    executor.spawn(\"liveness_loop\", tier, async {});\n}\n#[cfg(test)]\nmod tests {}\n";
    let err = liveness_shape(no_inner).unwrap_err();
    assert!(err.contains("off a function"), "{err}");
    let indented_mod = "fn prod() {\n    #[cfg(test)]\n    async fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n    executor.spawn(\"liveness_loop\", tier, async {});\n    #[cfg(test)]\n    mod tests {}\n}\n";
    let err = liveness_shape(indented_mod).unwrap_err();
    assert!(err.contains("not at the file's top level"), "{err}");
    let indented_top = "fn prod() {\n    #[cfg(test)]\n    async fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n    executor.spawn(\"liveness_loop\", tier, async {});\n}\n    #[cfg(test)]\n    mod tests {}\n";
    let err = liveness_shape(indented_top).unwrap_err();
    assert!(err.contains("column-0"), "{err}");
    let first_not_fn = "fn prod() {\n    #[cfg(test)]\n    let _x = 1;\n    #[cfg(test)]\n    async fn helper() {}\n    executor.spawn(\"liveness_loop\", tier, async {});\n}\n#[cfg(test)]\nmod tests {}\n";
    let err = liveness_shape(first_not_fn).unwrap_err();
    assert!(err.contains("not an indented attribute on a function"), "{err}");
    let column0 = "fn prod() {\n#[cfg(test)]\nasync fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n    executor.spawn(\"liveness_loop\", tier, async {});\n}\n#[cfg(test)]\nmod tests {}\n";
    let err = liveness_shape(column0).unwrap_err();
    assert!(err.contains("not an indented attribute on a function"), "{err}");
    let early = "fn prod() {\n    executor.spawn(\"liveness_loop\", tier, async {});\n    #[cfg(test)]\n    async fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n}\n#[cfg(test)]\nmod tests {}\n";
    let err = liveness_shape(early).unwrap_err();
    assert!(err.contains("not between"), "{err}");
    let two = "fn prod() {\n    #[cfg(test)]\n    async fn helper() {}\n    #[cfg(test)]\n    let _x = 1;\n    executor.spawn(\"liveness_loop\", tier, async {});\n    executor.spawn(\"other\", tier, async {});\n}\n#[cfg(test)]\nmod tests {}\n";
    let err = liveness_shape(two).unwrap_err();
    assert!(err.contains("site count"), "{err}");
}

#[test]
fn task_argument_fails_closed() {
    let resolved = "\
const NAME: &str = \"bn.sse\";\n\
fn f() { executor.spawn(NAME, tier, async {}); }\n\
";
    let sites = find_production_sites("a.rs", resolved).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].item, "f");
    assert_eq!(sites[0].task, "bn.sse");
    let missing = "fn f() { executor.spawn(MISSING, tier, async {}); }\n";
    let err = find_production_sites("a.rs", missing).unwrap_err();
    assert!(
        err.contains("unresolved task const") && err.contains("MISSING") && err.contains("a.rs"),
        "{err}"
    );
    let path = "fn f() { executor.spawn(crate::NAME, tier, async {}); }\n";
    let err = find_production_sites("a.rs", path).unwrap_err();
    assert!(err.contains("task path") && err.contains("crate"), "{err}");
    let raw = "fn f() { executor.spawn(r#\"bn.sse\"#, tier, async {}); }\n";
    let err = find_production_sites("a.rs", raw).unwrap_err();
    assert!(err.contains("not a plain literal"), "{err}");
    let mac = "fn f() { executor.spawn(name!(), tier, async {}); }\n";
    let err = find_production_sites("a.rs", mac).unwrap_err();
    assert!(err.contains("task macro"), "{err}");
    let trimmed =
        "const NAME: &str = \"bn.sse\".trim();\nfn f() { executor.spawn(NAME, tier, async {}); }\n";
    let err = find_production_sites("a.rs", trimmed).unwrap_err();
    assert!(err.contains("not a plain string") && err.contains("NAME"), "{err}");
    let expr = "fn f() { executor.spawn(\"bn.sse\".trim(), tier, async {}); }\n";
    let err = find_production_sites("a.rs", expr).unwrap_err();
    assert!(err.contains("not a bare string or ident"), "{err}");
    let method =
        "const NAME: &str = \"bn.sse\";\nfn f() { executor.spawn(NAME.trim(), tier, async {}); }\n";
    let err = find_production_sites("a.rs", method).unwrap_err();
    assert!(err.contains("not a bare string or ident"), "{err}");
    let escaped = "fn f() { executor.spawn(\"a\\nb\", tier, async {}); }\n";
    let err = find_production_sites("a.rs", escaped).unwrap_err();
    assert!(err.contains("escaped task string"), "{err}");
    let dup = "const NAME: &str = \"a\";\nconst NAME: &str = \"b\";\nfn f() { executor.spawn(NAME, tier, async {}); }\n";
    let err = find_production_sites("a.rs", dup).unwrap_err();
    assert!(err.contains("ambiguous task const") && err.contains("NAME"), "{err}");
}

fn task_err(src: &str) -> String {
    find_production_sites("a.rs", src).unwrap_err()
}

#[test]
fn task_const_must_be_a_lone_top_level_item() {
    let spawn = "fn f() { executor.spawn(NAME, tier, async {}); }\n";
    let assoc = "struct Z;\nimpl Z { const NAME: &str = \"metrics_server\"; }\nfn f() { let NAME = \"changed\"; executor.spawn(NAME, tier, async {}); }\n";
    let err = task_err(assoc);
    assert!(err.contains("task const `NAME` is nested"), "{err}");
    let nested = format!("mod m {{ pub const NAME: &str = \"t\"; }}\n{spawn}");
    let err = task_err(&nested);
    assert!(err.contains("task const `NAME` is nested"), "{err}");
    let local = "fn f() { const NAME: &str = \"t\"; executor.spawn(NAME, tier, async {}); }\n";
    let err = task_err(local);
    assert!(err.contains("task const `NAME` is nested"), "{err}");
    let gated = format!("#[cfg(any())]\nconst NAME: &str = \"t\";\n{spawn}");
    let err = task_err(&gated);
    assert!(err.contains("task const `NAME` is cfg-gated"), "{err}");
    let gated_pub =
        format!("#[cfg_attr(unix, cfg(any()))] pub(crate) const NAME: &str = \"t\";\n{spawn}");
    let err = task_err(&gated_pub);
    assert!(err.contains("task const `NAME` is cfg-gated"), "{err}");
    let allowed = format!("#[allow(dead_code)]\npub const NAME: &str = \"t\";\n{spawn}");
    assert_eq!(find_production_sites("a.rs", &allowed).unwrap()[0].task, "t");
}

#[test]
fn task_const_refuses_a_same_named_binding() {
    let top = "const NAME: &str = \"metrics_server\";\n";
    let cases = [
        "fn f() { let NAME = \"changed\"; executor.spawn(NAME, tier, async {}); }\n",
        "fn f(NAME: &str) { executor.spawn(NAME, tier, async {}); }\n",
        "static NAME: &str = \"changed\";\nfn f() { executor.spawn(NAME, tier, async {}); }\n",
        "fn f() { use other::NAME; executor.spawn(NAME, tier, async {}); }\n",
        "fn f() { let g = |NAME: &str| executor.spawn(NAME, tier, async {}); }\n",
        "fn f() { if let Some(NAME) = x { executor.spawn(NAME, tier, async {}); } }\n",
        "macro_rules! m { ($NAME:expr) => { executor.spawn(NAME, tier, async {}); }; }\nfn f() {}\n",
    ];
    for tail in cases {
        let err = task_err(&format!("{top}{tail}"));
        assert!(err.contains("task const `NAME` is also named elsewhere"), "{tail}: {err}");
    }
    let glob = format!("{top}fn f() {{ use other::*; executor.spawn(NAME, tier, async {{}}); }}\n");
    let err = task_err(&glob);
    assert!(err.contains("glob import"), "{err}");
    let two_calls = format!(
        "{top}fn f() {{ executor.spawn(NAME, tier, async {{}}); }}\nfn g() {{ executor.register_opt(NAME, tier, None); }}\n"
    );
    let sites = find_production_sites("a.rs", &two_calls).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].task, "metrics_server");
    let tests_only = format!(
        "{top}fn f() {{ executor.spawn(NAME, tier, async {{}}); }}\n#[cfg(test)]\nmod tests {{ use super::*; fn t() {{ let NAME = 1; }} }}\n"
    );
    assert_eq!(find_production_sites("a.rs", &tests_only).unwrap()[0].task, "metrics_server");
}

#[test]
fn task_const_twins_fail_only_when_used() {
    let twins = "#[cfg(unix)]\nconst A: &str = \"a\";\n#[cfg(not(unix))]\nconst A: &str = \"b\";\nstruct X;\nimpl X { const B: &str = \"x\"; }\nstruct Y;\nimpl Y { const B: &str = \"y\"; }\n";
    let unused = format!("{twins}fn f() {{ executor.spawn(\"t\", tier, async {{}}); }}\n");
    assert_eq!(find_production_sites("a.rs", &unused).unwrap()[0].task, "t");
    let used = format!("{twins}fn f() {{ executor.spawn(B, tier, async {{}}); }}\n");
    let err = task_err(&used);
    assert!(err.contains("ambiguous task const `B`"), "{err}");
}

#[test]
fn task_const_type_must_be_skippable() {
    let array =
        "const NAME: [&str; 1] = [\"t\"];\nfn f() { executor.spawn(NAME, tier, async {}); }\n";
    let err = task_err(array);
    assert!(err.contains("task const `NAME` is not a plain string"), "{err}");
    let no_init = "const NAME: &str;\nfn f() { executor.spawn(NAME, tier, async {}); }\n";
    let err = task_err(no_init);
    assert!(err.contains("task const `NAME` is not a plain string"), "{err}");
    let unended = "fn f() { executor.spawn(NAME, tier, async {}); }\nconst NAME: [u8; 2\n";
    let err = task_err(unended);
    assert!(err.contains("task const `NAME` type cannot be skipped"), "{err}");
    let braced = "const NAME: Wrap<{ 1 + 1 }> = Wrap;\nconst OTHER: &str = \"o\";\nfn f() { executor.spawn(OTHER, tier, async {}); }\n";
    assert_eq!(find_production_sites("a.rs", braced).unwrap()[0].task, "o");
}

#[test]
fn task_const_in_the_test_module_does_not_resolve() {
    let src = "fn f() { executor.spawn(NAME, tier, async {}); }\n#[cfg(test)]\nmod tests {\n    const NAME: &str = \"t\";\n}\n";
    let err = task_err(src);
    assert!(err.contains("unresolved task const `NAME`"), "{err}");
}

#[test]
fn metavar_receiver_fails_the_file() {
    let src = "macro_rules! m { ($e:expr) => { $e.spawn(\"t\", tier, async {}); }; }\n";
    let err = task_err(src);
    assert!(err.contains("metavariable receiver `$e`") && err.contains("a.rs"), "{err}");
    let named =
        "macro_rules! m { ($executor:expr) => { $executor.spawn(\"t\", tier, async {}); }; }\n";
    let sites = find_production_sites("a.rs", named).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].item, "macro_rules!m");
    let in_tests = "fn f() {}\n#[cfg(test)]\nmod tests {\n    macro_rules! m { ($e:expr) => { $e.spawn(\"t\", tier, async {}); }; }\n}\n";
    assert!(find_production_sites("a.rs", in_tests).unwrap().is_empty());
    let not_exec = "macro_rules! m { ($e:expr) => { $e.len(); }; }\n";
    assert!(find_production_sites("a.rs", not_exec).unwrap().is_empty());
}

#[test]
fn bare_cfg_test_on_a_call_or_fn_above_the_module_still_counts() {
    let src = "\
fn f() { executor.spawn(\"before\", tier, async {}); }\n\
#[cfg(test)]\n\
fn helper() { executor.spawn(\"helper\", tier, async {}); }\n\
fn g() {\n\
    #[cfg(test)]\n\
    executor.spawn(\"stmt\", tier, async {});\n\
}\n\
#[cfg(test)]\n\
mod tests { fn t() { executor.spawn(\"hidden\", tier, async {}); } }\n\
";
    let tasks: Vec<_> =
        find_production_sites("a.rs", src).unwrap().into_iter().map(|site| site.task).collect();
    assert_eq!(tasks, ["before", "helper", "stmt"]);
}

#[test]
fn shape_b_pairs_parent_none_with_its_own_task_argument() {
    let other_then_task = "fn a() { let s = info_span!(parent: None, \"x\"); let _ = \"t\"; loop {} }\nfn follows() { follows_from(); }\n";
    assert!(!loop_file_has_shape_b(other_then_task, "t").unwrap());
    let one_line = "fn a() { let s = info_span!(parent: None, \"t\"); loop {} } fn b() { let s = info_span!(parent: None, \"x\"); loop {} }\nfn follows() { follows_from(); }\n";
    assert_eq!(loop_item("a.rs", one_line, "t").unwrap(), "a");
    assert_eq!(loop_item("a.rs", one_line, "x").unwrap(), "b");
    let split = "fn a() {\n    let s = info_span!(\n        parent: None,\n        \"t\",\n    );\n    s.follows_from(x);\n    loop {}\n}\n";
    assert_eq!(loop_item("a.rs", split, "t").unwrap(), "a");
    let twice = "fn a() { let s = info_span!(parent: None, \"t\"); let u = info_span!(parent: None, \"t\"); follows_from(); loop {} }\n";
    let err = loop_item("a.rs", twice, "t").unwrap_err();
    assert!(err.contains("ambiguous shape-B parent"), "{err}");
}

#[test]
fn shape_b_loop_follows_parent_none_in_its_own_block() {
    let head = "fn run() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    tick.follows_from(&loop_span);\n";
    let ok = format!("{head}    loop {{ break; }}\n}}\n");
    assert_eq!(loop_item("a.rs", &ok, "t").unwrap(), "run");
    let unpolled = format!("{head}    let _f = async {{ loop {{}} }};\n}}\n");
    let err = loop_item("a.rs", &unpolled, "t").unwrap_err();
    assert!(err.contains("is not provably in place") && err.contains("`run`"), "{err}");
    let other_item = format!("{head}}}\nfn other() {{ loop {{}} }}\n");
    let err = loop_item("a.rs", &other_item, "t").unwrap_err();
    assert!(err.contains("has no `loop` after `parent: None`"), "{err}");
    let before = "fn run() {\n    loop { break; }\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    tick.follows_from(&loop_span);\n}\n";
    let err = loop_item("a.rs", before, "t").unwrap_err();
    assert!(err.contains("has no `loop` after `parent: None`"), "{err}");
    let spawned = "fn spawn_it() {\n    executor.spawn(\"t\", tier, async move {\n        let loop_span = tracing::info_span!(parent: None, \"t\");\n        loop { tick.follows_from(&loop_span); }\n    });\n}\n";
    assert_eq!(loop_item("a.rs", spawned, "t").unwrap(), "spawn_it");
}

#[test]
fn shape_b_loop_may_sit_in_a_nested_plain_block() {
    let head = "fn run() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    tick.follows_from(&loop_span);\n";
    for runs in [
        "    let exit = match self.wait().await {\n        Some(exit) => exit,\n        None => loop { break 1; },\n    };\n",
        "    if ready { loop { break; } }\n",
        "    if a { } else if b { } else { loop { break; } }\n",
        "    while go { loop { break; } }\n",
        "    for x in xs.iter().filter(|x| { x > &0 }) { loop { break; } }\n",
        "    { loop { break; } }\n",
        "    'outer: loop { break 'outer; }\n",
        "    'blk: { loop { break; } }\n",
        "    let v = loop { break 1; };\n",
        "    match x { _ => { loop { break; } } }\n",
        "    while let Some(x) = rx.recv().await { loop { break; } }\n",
    ] {
        let got = loop_item("a.rs", &format!("{head}{runs}}}\n"), "t");
        assert_eq!(got.as_deref(), Ok("run"), "{runs}");
    }
}

#[test]
fn shape_b_loop_under_any_other_block_does_not_count() {
    let head = "fn run() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    tick.follows_from(&loop_span);\n";
    for deferred in [
        "    let _f = async move { loop {} };\n",
        "    let _f = async { if ready { loop {} } };\n",
        "    let _c = || { loop {} };\n",
        "    let _c = move |x: u8| { loop {} };\n",
        "    let _c = || loop {};\n",
        "    fn inner() { loop {} }\n",
        "    let _c = || -> u8 { loop {} };\n",
        "    tokio::task::spawn_blocking(|| -> () { loop {} });\n",
        "    let _c = || if ready { loop {} };\n",
        "    std::thread::spawn(move || match x { _ => loop {} });\n",
        "    let _c = || unsafe { loop {} };\n",
        "    let _c = || #[allow(unused)] { loop {} };\n",
        "    let _c = || 'a: { loop {} };\n",
        "    let _c = || (loop {});\n",
        "    let _ = stringify! { loop {} };\n",
        "    const { loop { break; } };\n",
        "    const _X: () = { loop { break; } };\n",
        "    struct S;\n    impl S { const X: () = { loop { break; } }; }\n",
        "    mod m { const X: () = { loop { break; } }; }\n",
        "    #[cfg(any())] { loop {} }\n",
        "    unsafe { loop {} }\n",
    ] {
        let err = loop_item("a.rs", &format!("{head}{deferred}}}\n"), "t").unwrap_err();
        assert!(err.contains("is not provably in place"), "{deferred}: {err}");
    }
}

#[test]
fn shape_b_loop_refuses_unparseable_heads_lets_and_groups() {
    let head = "fn run() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    tick.follows_from(&loop_span);\n";
    for (case, why) in [
        ("    match async move { loop {} } { _f => {} }\n", "is not parseable"),
        ("    match || -> u8 { loop {} } { _c => {} }\n", "is not parseable"),
        (
            "    for _ in std::iter::empty::<u8>().filter(|_| { loop { break false; } }) {}\n",
            "not a plain runtime block",
        ),
        (
            "    if tokio::spawn(async move { loop {} }).is_finished() {}\n",
            "not a plain runtime block",
        ),
        ("    if const { loop { break true; } } {}\n", "is not parseable"),
        ("    if stringify! { loop {} }.is_empty() {}\n", "is not parseable"),
        ("    let mut x = ();\n    let _c = || x = loop {};\n", "is not a statement"),
        (
            "    let mut x = ();\n    let _h = std::thread::spawn(move || x = { loop {} });\n",
            "not a plain runtime block",
        ),
        ("    std::thread::spawn(|| if let _ = loop {} {});\n", "is not a statement"),
        ("    let _c = || if let _ = { loop {} } {};\n", "does not stand in place"),
        ("    let _ = stringify!(; loop {});\n", "inside a `(` or `[` group"),
        ("    let _ = stringify!(let _ = loop {});\n", "is not a statement"),
        ("    let _ = stringify![; loop {}];\n", "inside a `(` or `[` group"),
        ("    let _ = stringify!(; { loop {} });\n", "inside a `(` or `[` group"),
        ("    #[cfg_attr(any(), dummy(; loop {}))]\n    let _ = 1;\n", "inside a `(` or `[` group"),
        ("    let _f = async { loop {} };\n    loop { break; }\n", "not a plain runtime block"),
        ("    let Some(x) = y else { loop {} };\n", "does not follow an accepted `if`"),
        ("    { _ => loop {} }\n", "is not a statement"),
        ("    while go {} else { loop {} }\n", "does not follow an accepted `if`"),
    ] {
        let err = loop_item("a.rs", &format!("{head}{case}}}\n"), "t").unwrap_err();
        assert!(err.contains("is not provably in place") && err.contains(why), "{case}: {err}");
    }
}

#[test]
fn shape_b_loop_outside_the_root_block_does_not_count() {
    let outer = "fn run() {\n    if init {\n        let s = tracing::info_span!(parent: None, \"t\");\n        tick.follows_from(&s);\n    }\n    loop {}\n}\n";
    let err = loop_item("a.rs", outer, "t").unwrap_err();
    assert!(err.contains("has no `loop` after `parent: None`"), "{err}");
    let sibling = "fn run() {\n    if init {\n        let s = tracing::info_span!(parent: None, \"t\");\n        tick.follows_from(&s);\n    } else {\n        loop {}\n    }\n}\n";
    let err = loop_item("a.rs", sibling, "t").unwrap_err();
    assert!(err.contains("has no `loop` after `parent: None`"), "{err}");
}

#[test]
fn loop_item_surfaces_a_resolve_error() {
    let src = "fn f() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    follows_from();\n    loop {}\n}\nfn f() { let _ = 1; }\n";
    let err = loop_item("a.rs", src, "t").unwrap_err();
    assert!(err.contains("ambiguous") && !err.contains("has no `loop`"), "{err}");
    let elsewhere = "fn run() {\n    let loop_span = tracing::info_span!(parent: None, \"t\");\n    follows_from();\n    loop {}\n}\nfn g() { loop {} }\nfn g() {}\n";
    assert_eq!(loop_item("a.rs", elsewhere, "t").unwrap(), "run");
}

#[test]
fn shape_b_path_stays_inside_the_repo() {
    let header = "## Shape B loop sites\n\n| Task | Spawn file | Spawn item | Loop file | Loop item |\n|---|---|---|---|---|\n";
    let err = parse_shape_b(&format!("{header}| `t` | `../outside.rs` | `f` | `a.rs` | `g` |\n"))
        .unwrap_err();
    assert!(err.contains("not repo-relative") && err.contains(".."), "{err}");
    let err = parse_shape_b(&format!("{header}| `t` | `/etc/passwd` | `f` | `a.rs` | `g` |\n"))
        .unwrap_err();
    assert!(err.contains("not repo-relative") && err.contains("/etc/passwd"), "{err}");
}

#[test]
fn census_bucket_follows_the_shape_b_row() {
    let root = workspace_root();
    let census = census_text(&root).unwrap_or_else(|err| panic!("{err}"));
    let line = "| `index.resolve` | `crates/vc/rvc/src/index_resolver.rs` | `spawn_index_resolver` | `crates/vc/rvc/src/index_resolver.rs` | `IndexResolver::run` |";
    let missing = census.replace(
        line,
        "| `index.resolve` | `crates/vc/rvc/src/index_resolver.rs` | `other_item` | `crates/vc/rvc/src/index_resolver.rs` | `IndexResolver::run` |",
    );
    let err = census_anchors_match(&missing, &root).unwrap_err();
    assert!(err.contains("no shape-B row") && err.contains("index.resolve"), "{err}");
    let both = census.replace(
        line,
        "| `metrics_server` | `crates/vc/rvc/src/bootstrap/tasks.rs` | `spawn_background_tasks` | `crates/vc/rvc/src/index_resolver.rs` | `IndexResolver::run` |",
    );
    let err = census_anchors_match(&both, &root).unwrap_err();
    assert!(err.contains("shape B and also detached") && err.contains("metrics_server"), "{err}");
}

#[test]
fn census_value_checks_name_the_cell() {
    let root = workspace_root();
    let census = census_text(&root).unwrap_or_else(|err| panic!("{err}"));
    let edit = |from: &str, to: &str| {
        assert!(census.contains(from), "census no longer holds {from:?}");
        census_anchors_match(&census.replacen(from, to, 1), &root).unwrap_err()
    };
    let err = edit("## Production sites (18)", "## Production sites (17)");
    assert!(err.contains("production-sites heading must name the pin 18"), "{err}");
    let epoch = "| `epoch.boundary.runner` | `crates/vc/rvc/src/bootstrap/run.rs` | `run_with_clock` | `crates/vc/rvc/src/orchestrator/epoch_boundary.rs` | `EpochBoundaryTask::run` |\n";
    let err = edit(epoch, "");
    assert!(err.contains("shape-B table has 5 rows, pin is 6"), "{err}");
    let log = "| `log_reload` | spawn | detached |";
    let err = edit(log, "| `log_reload` | Spawn | detached |");
    assert!(err.contains("unrecognised production call `Spawn`"), "{err}");
    let err = edit(log, "| `log_reload` | spawn | Detached |");
    assert!(err.contains("unrecognised bucket `Detached`"), "{err}");
    let err = edit("| `bn.sse` | register_opt |", "| `bn.sse` | register |");
    assert!(err.contains("not-site call must be register_opt"), "{err}");
    let err = edit(
        "| `crates/vc/rvc/src/liveness_loop.rs` | `LivenessObservationLoop::run` |",
        "| `crates/vc/rvc/src/liveness_loop.rs` | `LivenessObservationLoop::other` |",
    );
    assert!(
        err.contains("loop item is `LivenessObservationLoop::run`, census says `LivenessObservationLoop::other`"),
        "{err}"
    );
    let err = edit(
        "The first bare `#[cfg(test)]` in `crates/vc/rvc/src/liveness_loop.rs` sits",
        "The first bare `#[cfg(test)]` in `crates/vc/rvc/src/liveness_loop.rs:926` sits",
    );
    assert!(err.contains("liveness prose still cites a line number"), "{err}");
}

#[test]
fn census_table_rejects_malformed_or_duplicate_copies() {
    let table = "| Task | Spawn file | Spawn item | Loop file | Loop item |\n|---|---|---|---|---|\n| `t` | `a.rs` | `f` | `b.rs` | `g` |\n";
    let section = |body: &str| format!("# Census\n\n## Shape B loop sites\n\n{body}\n## Next\n");
    let rows =
        census_rows(&section_body(&section(table), "Shape B").unwrap(), SHAPE_B_HEADER).unwrap();
    assert_eq!(rows.len(), 1);
    let rows_of = |body: &str| {
        section_body(&section(body), "Shape B").and_then(|text| census_rows(&text, SHAPE_B_HEADER))
    };
    let dashed = format!("{table}| `t` | `a.rs` | `f` | `b.rs` | `---` |\n");
    let err = rows_of(&dashed).unwrap_err();
    assert!(err.contains("separator"), "m05: {err}");
    let indented = format!("{table}  | `u` | `a.rs` | `f` | `b.rs` | `g` |\n");
    let err = rows_of(&indented).unwrap_err();
    assert!(err.contains("indented census row"), "m06: {err}");
    let fenced = format!("{table}```text\n| `u` | `a.rs` | `f` | `b.rs` | `g` |\n```\n");
    let err = rows_of(&fenced).unwrap_err();
    assert!(err.contains("code fence"), "m27: {err}");
    let second = format!("{table}\nMore text.\n\n{table}");
    let err = rows_of(&second).unwrap_err();
    assert!(err.contains("second census table"), "{err}");
    let renamed = table.replace("| Loop item |", "| Loop fn |");
    let err = rows_of(&renamed).unwrap_err();
    assert!(err.contains("census header") && err.contains("Loop fn"), "C10: {err}");
    let no_sep = table.replace("|---|---|---|---|---|\n", "");
    let err = rows_of(&no_sep).unwrap_err();
    assert!(err.contains("separator"), "{err}");
    let twice = format!("{}## Shape B loop sites\n\n{table}", section(table));
    let err = section_body(&twice, "Shape B").unwrap_err();
    assert!(err.contains("2 census sections contain \"Shape B\""), "m12: {err}");
    let missing = section_body("## Other\n", "Shape B").unwrap_err();
    assert!(missing.contains("not found"), "{missing}");
    let fenced_heading = format!("```text\n## Shape B decoy\n```\n{}", section(table));
    assert!(section_body(&fenced_heading, "Shape B").is_ok());
}

#[test]
fn census_loop_file_must_be_a_tracked_regular_file_inside_the_repo() {
    let rel = "crates/vc/rvc/src/loop.rs";
    let root = init_bn_repo(&[(rel, "fn run() {}\n")]);
    assert_eq!(read_tracked_file(&root, rel).unwrap(), "fn run() {}\n");
    std::fs::write(root.join("crates/vc/rvc/src/untracked.rs"), "fn x() {}\n").unwrap();
    let err = read_tracked_file(&root, "crates/vc/rvc/src/untracked.rs").unwrap_err();
    assert!(err.contains("not a tracked regular file"), "{err}");
    let outside = init_bn_repo(&[("crates/vc/rvc/src/loop.rs", "fn decoy() {}\n")]);
    let link = "crates/vc/rvc/src/link.rs";
    std::os::unix::fs::symlink(outside.join(rel), root.join(link)).unwrap();
    let out = git_command(&root).args(["add", "-A"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let err = read_tracked_file(&root, link).unwrap_err();
    assert!(err.contains("not a tracked regular file"), "{err}");
    std::fs::remove_dir_all(root.join("crates/vc/rvc/src")).unwrap();
    std::os::unix::fs::symlink(outside.join("crates/vc/rvc/src"), root.join("crates/vc/rvc/src"))
        .unwrap();
    let err = read_tracked_file(&root, rel).unwrap_err();
    assert!(err.contains("does not resolve to its tracked path"), "{err}");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn census_loop_file_must_not_be_redirected_inside_the_repo() {
    let rel = "crates/vc/rvc/src/loop.rs";
    let root = init_bn_repo(&[(rel, "fn run() {}\n")]);
    std::fs::create_dir_all(root.join("untracked_decoy")).unwrap();
    std::fs::write(root.join("untracked_decoy/loop.rs"), "fn decoy() {}\n").unwrap();
    std::fs::rename(root.join("crates/vc/rvc/src"), root.join("moved_src")).unwrap();
    std::os::unix::fs::symlink(root.join("untracked_decoy"), root.join("crates/vc/rvc/src"))
        .unwrap();
    let err = read_tracked_file(&root, rel).unwrap_err();
    assert!(err.contains("does not resolve to its tracked path"), "{err}");
    std::fs::remove_file(root.join("crates/vc/rvc/src")).unwrap();
    std::fs::rename(root.join("moved_src"), root.join("crates/vc/rvc/src")).unwrap();
    std::fs::remove_file(root.join(rel)).unwrap();
    std::fs::create_dir(root.join(rel)).unwrap();
    let err = read_tracked_file(&root, rel).unwrap_err();
    assert!(err.contains("not a tracked regular file"), "{err}");
    std::fs::remove_dir(root.join(rel)).unwrap();
    std::os::unix::fs::symlink(root.join("untracked_decoy/loop.rs"), root.join(rel)).unwrap();
    let err = read_tracked_file(&root, rel).unwrap_err();
    assert!(err.contains("not a tracked regular file"), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn task_const_inside_a_delimiter_group_is_nested() {
    let spawn = "fn f() { executor.spawn(NAME, tier, async {}); }\n";
    let cases = [
        "use other::*;\n#[cfg_attr(any(), dummy(const NAME: &str = \"metrics_server\";))]\n",
        "use other::*;\nignore!(const NAME: &str = \"metrics_server\";);\n",
        "use other::*;\nignore![const NAME: &str = \"metrics_server\";];\n",
    ];
    for head in cases {
        let err = task_err(&format!("{head}{spawn}"));
        assert!(err.contains("task const `NAME` is nested"), "{head}: {err}");
    }
    for paren_glob in [
        "const NAME: &str = \"t\";\nmacro_rules! m ( () => ( use other::*; ) );\n",
        "const NAME: &str = \"t\";\nignore!(use other::*;);\n",
    ] {
        let err = task_err(&format!("{paren_glob}{spawn}"));
        assert!(err.contains("glob import"), "{paren_glob}: {err}");
    }
}

#[test]
fn task_const_skips_generic_parameters_and_stops_at_an_item() {
    let generic = "use other::*;\nfn helper<const X: usize>() {}\nstatic OTHER: &str = \"metrics_server\";\nfn f() { executor.spawn(X, tier, async {}); }\n";
    let err = task_err(generic);
    assert!(err.contains("unresolved task const `X`"), "{err}");
    let impl_generic = "struct S<const N: usize>;\nimpl<const X: usize> S<X> {}\nfn f() { executor.spawn(X, tier, async {}); }\n";
    let err = task_err(impl_generic);
    assert!(err.contains("unresolved task const `X`"), "{err}");
    let runaway = "const X: Wrap<u8>\nstatic OTHER: &str = \"metrics_server\";\nfn f() { executor.spawn(X, tier, async {}); }\n";
    let err = task_err(runaway);
    assert!(err.contains("task const `X` type cannot be skipped"), "{err}");
    let fn_ptr = "const X: fn() -> u8 = make;\nconst T: &str = \"t\";\nfn f() { executor.spawn(T, tier, async {}); }\n";
    assert_eq!(find_production_sites("a.rs", fn_ptr).unwrap()[0].task, "t");
    let after_semi = "const A: &str = \"a\";\npub const T: &str = \"t\";\nfn f() { executor.spawn(T, tier, async {}); }\n";
    assert_eq!(find_production_sites("a.rs", after_semi).unwrap()[0].task, "t");
}

#[test]
fn metavar_receiver_with_a_gap_fails_the_file() {
    for body in ["$ e.spawn", "$/*c*/e.spawn", "$\n    e.spawn"] {
        let src =
            format!("macro_rules! m {{ ($e:expr) => {{ {body}(\"t\", tier, async {{}}); }}; }}\n");
        let err = task_err(&src);
        assert!(err.contains("metavariable receiver `$e`"), "{body}: {err}");
    }
}

#[test]
fn census_table_header_and_headings_are_strict() {
    let header = "| Task | Spawn file | Spawn item | Loop file | Loop item |\n";
    let rest = "|---|---|---|---|---|\n| `t` | `a.rs` | `f` | `b.rs` | `g` |\n";
    for gap in ["\n", "Prose.\n"] {
        let err = census_rows(&format!("{header}{gap}{rest}"), SHAPE_B_HEADER).unwrap_err();
        assert!(err.contains("census header has no separator row"), "{gap:?}: {err}");
    }
    let table = format!("{header}{rest}");
    for indent in [" ", "  ", "   "] {
        let census = format!(
            "## Shape B loop sites\n\n{table}\n## A-12 pin\n\n{indent}## Shape B loop sites\n\n{table}"
        );
        let err = section_body(&census, "Shape B").unwrap_err();
        assert!(err.contains("2 census sections contain"), "{indent:?}: {err}");
    }
    let code_block =
        format!("## Shape B loop sites\n\n{table}\n## A-12 pin\n\n    ## Shape B decoy\n");
    assert!(section_body(&code_block, "Shape B").is_ok());
}

#[test]
fn push_unique_rejects_a_duplicate_anchor() {
    let mut keys = Vec::new();
    let key = ("a".into(), "b".into(), "c".into(), "spawn".into());
    push_unique(&mut keys, key.clone()).unwrap();
    let err = push_unique(&mut keys, key).unwrap_err();
    assert!(err.contains("duplicate anchor"), "{err}");
}

#[test]
fn executor_anchor_rejects_an_ambiguous_item_and_module_level() {
    let ambiguous = "\
fn f() { executor.spawn(\"t\", tier, async {}); }\n\
fn f() { let _ = 1; }\n\
";
    let err = find_production_sites("a.rs", ambiguous).unwrap_err();
    assert!(err.contains("ambiguous") && err.contains("a.rs"), "{err}");
    let module = "executor.spawn(\"t\", tier, async {});\n";
    let sites = find_production_sites("a.rs", module).unwrap();
    assert_eq!(sites[0].item, "<module>");
    let err = collect_anchored_sites(&[("a.rs".to_string(), module.to_string())]).unwrap_err();
    assert!(err.contains("refusing <module>") && err.contains("a.rs"), "{err}");
    let good = "fn f() { executor.spawn(\"kept\", tier, async {}); }\n";
    let bad = "fn g() { executor.spawn(\"u\", tier, async {}); let _ = \"open; }\n";
    let err = collect_anchored_sites(&[
        ("good.rs".to_string(), good.to_string()),
        ("bad.rs".to_string(), bad.to_string()),
    ])
    .unwrap_err();
    assert!(err.contains("bad.rs"), "{err}");
    let none = "executor.register_opt::<()>(\"t\", tier, None);\n";
    let err = not_site_anchors("a.rs", none).unwrap_err();
    assert!(err.contains("refusing <module>"), "{err}");
    let unterminated = "fn f() { executor.spawn(\"t\", tier, async {}); let _ = \"open; }\n";
    let err = not_site_anchors("bad.rs", unterminated).unwrap_err();
    assert!(err.contains("bad.rs"), "{err}");
}

// ---------------------------------------------------------------------------
// bn-manager census: (file, enclosing item), lexer tokens only
// ---------------------------------------------------------------------------

/// Every tracked `.rs` file of the crate that [`test_only_path`] does not drop.
fn bn_files(root: &Path) -> Result<Vec<TrackedFile>, String> {
    Ok(scanned_rs(root, tracked_files(root, "bn-manager", &["crates/vc/bn-manager"])?))
}

/// A path under a `/tests/` segment is test code when that segment is a
/// crate's integration-test directory (not under `src/`), or when the parent
/// module file of the directory declares `#[cfg(test)] mod tests`. That file
/// is read with [`read_tracked_file`]: a parent that is untracked, or that
/// cannot be read, does not count.
fn test_only_path(root: &Path, path: &str) -> bool {
    let Some(cut) = path.find("/tests/") else {
        return false;
    };
    let dir = &path[..cut];
    let parents = if dir.ends_with("/src") {
        [format!("{dir}/lib.rs"), format!("{dir}/main.rs")]
    } else if dir.contains("/src/") {
        [format!("{dir}.rs"), format!("{dir}/mod.rs")]
    } else {
        return true;
    };
    let mut gated = false;
    for parent in &parents {
        let Ok(src) = read_tracked_file(root, parent) else {
            continue;
        };
        match top_level_tests_mods(&src) {
            Some((cfg_test, false)) => gated |= cfg_test,
            _ => return false,
        }
    }
    gated
}

/// Top-level `mod tests` declarations, read from lexer tokens: whether one
/// has `#[cfg(test)]`, and whether one does not. `None` when the file does not
/// lex. A `mod tests` inside a delimiter group is not counted.
fn top_level_tests_mods(src: &str) -> Option<(bool, bool)> {
    let toks = lex_file(src, false).ok()?;
    let mut depth = 0usize;
    let mut gated = Vec::new();
    let mut mods = Vec::new();
    for i in 0..toks.len() {
        match toks[i].2 {
            TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace => depth += 1,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace => {
                depth = depth.saturating_sub(1);
            }
            _ if depth > 0 => {}
            TokenKind::Pound => {
                if let Some(mod_i) =
                    cfg_test_attr_end(src, &toks, i).and_then(|after| mod_after(src, &toks, after))
                {
                    gated.push(mod_i);
                }
            }
            _ if word_is(src, &toks, i, "mod")
                && toks.get(next_solid(&toks, i + 1)).and_then(|tok| call_word(src, tok))
                    == Some("tests") =>
            {
                mods.push(i);
            }
            _ => {}
        }
    }
    Some((mods.iter().any(|m| gated.contains(m)), mods.iter().any(|m| !gated.contains(m))))
}

fn tracked_bn_files(root: &Path) -> Result<Vec<String>, String> {
    Ok(paths(bn_files(root)?))
}

fn lit_unterminated(kind: LiteralKind) -> Option<bool> {
    match kind {
        LiteralKind::Char { terminated }
        | LiteralKind::Byte { terminated }
        | LiteralKind::Str { terminated }
        | LiteralKind::ByteStr { terminated }
        | LiteralKind::CStr { terminated } => Some(!terminated),
        LiteralKind::RawStr { n_hashes }
        | LiteralKind::RawByteStr { n_hashes }
        | LiteralKind::RawCStr { n_hashes } => Some(n_hashes.is_none()),
        LiteralKind::Int { .. } | LiteralKind::Float { .. } => None,
    }
}

/// Lexer tokens, or why the file cannot be trusted.
///
/// Spans come from the lexer. A length that is not a char boundary is an
/// error, not a slice. Comment and string tokens are masked; a disagreement
/// with [`non_code_spans`] fails the file.
fn lex_file(src: &str, check_mask: bool) -> Result<Vec<(usize, usize, TokenKind)>, String> {
    if strip_shebang(src).is_some() {
        return Err("shebang".to_string());
    }
    let mut pos = 0usize;
    let mut toks = Vec::new();
    let mut masked = Vec::new();
    for tok in tokenize(src, FrontmatterAllowed::No) {
        let len = tok.len as usize;
        let end = pos.saturating_add(len);
        if len == 0 || end > src.len() || !src.is_char_boundary(end) {
            return Err("token stream broke".to_string());
        }
        let (mask, bad) = match tok.kind {
            TokenKind::LineComment { .. } => (true, false),
            TokenKind::BlockComment { terminated, .. } => (true, !terminated),
            TokenKind::Unknown
            | TokenKind::InvalidIdent
            | TokenKind::GuardedStrPrefix
            | TokenKind::UnknownPrefix
            | TokenKind::UnknownPrefixLifetime => (false, true),
            TokenKind::Literal { kind, .. } => match lit_unterminated(kind) {
                Some(bad) => (true, bad),
                None => (false, false),
            },
            _ => (false, false),
        };
        if bad {
            return Err("unterminated or unknown token".to_string());
        }
        if mask {
            masked.push((pos, end));
        }
        toks.push((pos, end, tok.kind));
        pos = end;
    }
    if pos != src.len() {
        return Err("token stream did not cover the file".to_string());
    }
    if check_mask {
        let mask = non_code_spans(src);
        if masked != mask {
            return Err(mask_disagreement(src, &masked, &mask));
        }
    }
    Ok(toks)
}

/// Names the first span where the lexer and [`non_code_spans`] differ, for
/// example a `c"…"` literal that the mask does not read as a string.
fn mask_disagreement(src: &str, lexed: &[(usize, usize)], mask: &[(usize, usize)]) -> String {
    let k = lexed.iter().zip(mask).take_while(|(a, b)| a == b).count();
    let first = match (lexed.get(k), mask.get(k)) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
        (a, b) => a.or(b),
    };
    let Some(&(start, end)) = first else {
        return "lexer mask disagreed".to_string();
    };
    let line = src.as_bytes()[..start].iter().filter(|b| **b == b'\n').count() + 1;
    let text: String =
        String::from_utf8_lossy(&src.as_bytes()[start..end]).chars().take(24).collect();
    format!("lexer mask disagreed at line {line}: `{text}`")
}

fn is_gap(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Whitespace | TokenKind::LineComment { .. } | TokenKind::BlockComment { .. }
    )
}

fn next_solid(toks: &[(usize, usize, TokenKind)], mut i: usize) -> usize {
    while i < toks.len() && is_gap(toks[i].2) {
        i += 1;
    }
    i
}

fn word_is(src: &str, toks: &[(usize, usize, TokenKind)], i: usize, want: &str) -> bool {
    toks.get(i)
        .is_some_and(|tok| matches!(tok.2, TokenKind::Ident) && src.get(tok.0..tok.1) == Some(want))
}

/// `Ident` or `RawIdent` with the `r#` prefix removed. Keywords stay `Ident` only.
fn call_word<'a>(src: &'a str, tok: &(usize, usize, TokenKind)) -> Option<&'a str> {
    let text = src.get(tok.0..tok.1)?;
    match tok.2 {
        TokenKind::Ident => Some(text),
        TokenKind::RawIdent => text.strip_prefix("r#").filter(|rest| !rest.is_empty()),
        _ => None,
    }
}

/// Solid token after a `::` at `colon`. The two colons are adjacent; `: :` is not a path.
fn path_sep_at(toks: &[(usize, usize, TokenKind)], colon: usize) -> Option<usize> {
    let second = toks.get(colon + 1)?;
    (matches!(toks.get(colon)?.2, TokenKind::Colon) && matches!(second.2, TokenKind::Colon))
        .then(|| next_solid(toks, colon + 2))
}

/// Token after a `::` that follows `i`.
fn after_path_sep(toks: &[(usize, usize, TokenKind)], i: usize) -> Option<usize> {
    path_sep_at(toks, next_solid(toks, i + 1))
}

/// The `spawn` token index when a `tokio::spawn` or `tokio::task::spawn` path starts at `i`.
fn tokio_spawn_path(src: &str, toks: &[(usize, usize, TokenKind)], i: usize) -> Option<usize> {
    if call_word(src, toks.get(i)?) != Some("tokio") {
        return None;
    }
    let mut name = after_path_sep(toks, i)?;
    if call_word(src, toks.get(name)?) == Some("task") {
        name = after_path_sep(toks, name)?;
    }
    (call_word(src, toks.get(name)?) == Some("spawn")).then_some(name)
}

/// One path of a flattened `use` tree: its segments (`self` removed), and
/// whether it ends in `*`.
type UsePath = (Vec<String>, bool);

/// A `use` item keyword at `i`: not `use<..>` (precise capturing in
/// `impl Trait + use<..>`). `use` is a strict keyword, so no path or field
/// can name it; `r#use` is a `RawIdent` and does not match.
fn use_keyword(src: &str, toks: &[(usize, usize, TokenKind)], i: usize) -> bool {
    word_is(src, toks, i, "use")
        && toks.get(next_solid(toks, i + 1)).is_some_and(|tok| tok.2 != TokenKind::Lt)
}

/// The paths of the `use` item whose keyword is at `at`, and the index of its
/// `;`. The scan reads only plain idents, `::`, `{ .. }` groups, `as name`,
/// and one ungrouped `*` at the end. Anything else (a `*` in a group, a `$`
/// metavariable or repetition, a raw ident) is an error that names the line
/// and the text of the item. Both scans use this one rule: the executor scan
/// for its glob check, and the bn-manager scan for its spawn imports.
fn use_item(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    at: usize,
) -> Result<(Vec<UsePath>, usize), String> {
    let mut paths = Vec::new();
    let end = match use_tree(src, toks, next_solid(toks, at + 1), &[], false, &mut paths) {
        Ok(end) if toks.get(end).is_some_and(|tok| tok.2 == TokenKind::Semi) => {
            return Ok((paths, end));
        }
        Ok(end) | Err(end) => end,
    };
    let start = toks.get(end).map_or(src.len(), |tok| tok.0);
    let stop = toks[end.min(toks.len() - 1)..]
        .iter()
        .find(|tok| tok.2 == TokenKind::Semi)
        .map_or(src.len(), |tok| tok.1);
    let line = src[..start].matches('\n').count() + 1;
    let text = src.get(toks[at].0..stop).unwrap_or("");
    Err(format!("use tree the scan does not parse at line {line}: `{text}`"))
}

/// Flattens the tree at `j` into `out`, under `prefix`. Returns the token after
/// the tree, or as the error the token it cannot read. In a group (`grouped`),
/// a `*` is an error.
fn use_tree(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    mut j: usize,
    prefix: &[String],
    grouped: bool,
    out: &mut Vec<UsePath>,
) -> Result<usize, usize> {
    let kind = |j: usize| toks.get(j).map(|tok| tok.2);
    let sep = |j: usize| kind(j) == Some(TokenKind::Colon) && kind(j + 1) == Some(TokenKind::Colon);
    let mut path = prefix.to_vec();
    if sep(j) {
        j = next_solid(toks, next_solid(toks, j + 1) + 1);
    }
    loop {
        match kind(j) {
            Some(TokenKind::OpenBrace) => {
                j = next_solid(toks, j + 1);
                while kind(j) != Some(TokenKind::CloseBrace) {
                    j = use_tree(src, toks, j, &path, true, out)?;
                    match kind(j) {
                        Some(TokenKind::Comma) => j = next_solid(toks, j + 1),
                        Some(TokenKind::CloseBrace) => {}
                        _ => return Err(j),
                    }
                }
                return Ok(next_solid(toks, j + 1));
            }
            Some(TokenKind::Star) if !grouped => {
                out.push((path, true));
                return Ok(next_solid(toks, j + 1));
            }
            Some(TokenKind::Ident) => {
                let word = &src[toks[j].0..toks[j].1];
                if word != "self" {
                    path.push(word.to_string());
                }
                let after = next_solid(toks, j + 1);
                if sep(after) {
                    j = next_solid(toks, next_solid(toks, after + 1) + 1);
                    continue;
                }
                let mut end = after;
                if word_is(src, toks, after, "as") {
                    let name = next_solid(toks, after + 1);
                    if kind(name) != Some(TokenKind::Ident) {
                        return Err(name);
                    }
                    end = next_solid(toks, name + 1);
                }
                out.push((path, false));
                return Ok(end);
            }
            _ => return Err(j),
        }
    }
}

/// A path that names `tokio` and can bring a spawn into scope: it ends in
/// `spawn`, `task`, or `tokio` (with or without `as`), or it is a glob.
fn imports_spawn((segments, glob): &UsePath) -> bool {
    segments.iter().any(|seg| seg == "tokio")
        && (*glob
            || matches!(segments.last().map(String::as_str), Some("spawn" | "task" | "tokio")))
}

/// Byte offset of each raw tokio spawn:
/// - a `tokio::spawn` or `tokio::task::spawn` path with any next token (a
///   call, a turbofish, `.map(tokio::spawn)`), outside a `use` item;
/// - a `use` item with a path that [`imports_spawn`];
/// - an `extern crate tokio`.
///
/// Comments and strings are not idents.
fn tokio_spawn_calls(src: &str, toks: &[(usize, usize, TokenKind)]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut uses = Vec::new();
    for u in 0..toks.len() {
        if word_is(src, toks, u, "extern")
            && word_is(src, toks, next_solid(toks, u + 1), "crate")
            && toks
                .get(next_solid(toks, next_solid(toks, u + 1) + 1))
                .is_some_and(|tok| call_word(src, tok) == Some("tokio"))
        {
            out.push(toks[u].0);
        }
        if !use_keyword(src, toks, u) {
            continue;
        }
        if let Ok((paths, end)) = use_item(src, toks, u) {
            uses.push(u..=end);
            if paths.iter().any(imports_spawn) {
                out.push(toks[u].0);
            }
        }
    }
    for i in 0..toks.len() {
        if tokio_spawn_path(src, toks, i).is_some() && !uses.iter().any(|item| item.contains(&i)) {
            out.push(toks[i].0);
        }
    }
    out.sort_unstable();
    out
}

/// Delimiter structure of a token stream.
struct Groups {
    /// Matching closer of each opener.
    close: Vec<Option<usize>>,
    /// Innermost group that holds each token (an opener's own group excluded).
    parent: Vec<Option<usize>>,
    /// The token is inside a macro body or a macro call's arguments.
    in_macro: Vec<bool>,
}

fn is_opener(kind: TokenKind) -> bool {
    matches!(kind, TokenKind::OpenParen | TokenKind::OpenBracket | TokenKind::OpenBrace)
}

fn closes(open: TokenKind, close: TokenKind) -> bool {
    matches!(
        (open, close),
        (TokenKind::OpenParen, TokenKind::CloseParen)
            | (TokenKind::OpenBracket, TokenKind::CloseBracket)
            | (TokenKind::OpenBrace, TokenKind::CloseBrace)
    )
}

/// `name!(..)`, `path::name! {..}`, or `macro_rules! name {..}` opens at `open`.
/// `if !(..)` also reads as a macro group: no test region opens in it, which
/// over-counts and fails closed.
fn opens_macro(src: &str, toks: &[(usize, usize, TokenKind)], open: usize) -> bool {
    let Some(prev) = prev_solid(toks, open) else {
        return false;
    };
    let bang = if matches!(toks[prev].2, TokenKind::Bang) {
        prev
    } else if call_word(src, &toks[prev]).is_some() {
        match prev_solid(toks, prev) {
            Some(bang) if matches!(toks[bang].2, TokenKind::Bang) => {
                return prev_solid(toks, bang)
                    .is_some_and(|m| word_is(src, toks, m, "macro_rules"));
            }
            _ => return false,
        }
    } else {
        return false;
    };
    prev_solid(toks, bang).is_some_and(|name| call_word(src, &toks[name]).is_some())
}

fn groups(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<Groups, String> {
    let mut close = vec![None; toks.len()];
    let mut parent = vec![None; toks.len()];
    let mut in_macro = vec![false; toks.len()];
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        parent[i] = stack.last().map(|(open, _)| *open);
        in_macro[i] = stack.last().is_some_and(|(_, inside)| *inside);
        if is_opener(tok.2) {
            stack.push((i, in_macro[i] || opens_macro(src, toks, i)));
        } else if matches!(
            tok.2,
            TokenKind::CloseParen | TokenKind::CloseBracket | TokenKind::CloseBrace
        ) {
            match stack.pop() {
                Some((open, _)) if closes(toks[open].2, tok.2) => close[open] = Some(i),
                _ => return Err(format!("unbalanced delimiter at byte {}", tok.0)),
            }
        }
    }
    if let Some((open, _)) = stack.last() {
        return Err(format!("unclosed delimiter at byte {}", toks[*open].0));
    }
    Ok(Groups { close, parent, in_macro })
}

/// Index of the first solid token at or after `from` when it is before `end`.
fn solid_before(toks: &[(usize, usize, TokenKind)], from: usize, end: usize) -> Option<usize> {
    let i = next_solid(toks, from);
    (i < end).then_some(i)
}

/// Nothing, or one trailing comma, from `from` up to `end`.
fn ends_list(toks: &[(usize, usize, TokenKind)], from: usize, end: usize) -> bool {
    match solid_before(toks, from, end) {
        None => true,
        Some(comma) => {
            matches!(toks[comma].2, TokenKind::Comma)
                && solid_before(toks, comma + 1, end).is_none()
        }
    }
}

/// The cfg predicate in `from..end` holds only in a test build: `test`, or an
/// `all(..)` with such a predicate. `any`, `not`, `test = ".."`, and two
/// predicates are not test-only.
fn test_only_pred(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
    from: usize,
    end: usize,
) -> bool {
    let Some(word) = solid_before(toks, from, end) else {
        return false;
    };
    if word_is(src, toks, word, "test") {
        return ends_list(toks, word + 1, end);
    }
    if !word_is(src, toks, word, "all") {
        return false;
    }
    let open = next_solid(toks, word + 1);
    let Some(close) =
        toks.get(open).filter(|tok| tok.2 == TokenKind::OpenParen).and_then(|_| g.close[open])
    else {
        return false;
    };
    if !ends_list(toks, close + 1, end) {
        return false;
    }
    let mut part = open + 1;
    for comma in
        (open + 1..close).filter(|&k| toks[k].2 == TokenKind::Comma && g.parent[k] == Some(open))
    {
        if test_only_pred(src, toks, g, part, comma) {
            return true;
        }
        part = comma + 1;
    }
    test_only_pred(src, toks, g, part, close)
}

/// `[cfg(<test-only predicate>)]` spans `bracket..=close`.
fn is_test_cfg(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
    bracket: usize,
    close: usize,
) -> bool {
    let cfg = next_solid(toks, bracket + 1);
    if !word_is(src, toks, cfg, "cfg") {
        return false;
    }
    let open = next_solid(toks, cfg + 1);
    let Some(end) =
        toks.get(open).filter(|tok| tok.2 == TokenKind::OpenParen).and_then(|_| g.close[open])
    else {
        return false;
    };
    next_solid(toks, end + 1) == close && test_only_pred(src, toks, g, open + 1, end)
}

const ITEM_QUALIFIERS: &[&str] = &["const", "async", "unsafe", "extern", "safe", "default", "auto"];

/// The `{` of the body of the item that starts at `k`, after its outer
/// attributes. A `mod NAME {`, the first `{` of a `fn NAME`, `impl`, or
/// `trait NAME` header outside `()` and `[]`, or a block. A `fn` without a
/// name is a `fn()` type, not an item. A `;` or `,` first, or any other item,
/// has no body. A `{` in a generic default is taken as the body, and a `,` in
/// generics ends the header: those regions are too small or absent, which
/// fails closed.
fn item_body(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
    mut k: usize,
) -> Option<usize> {
    while toks.get(k)?.2 == TokenKind::Pound {
        let bracket = next_solid(toks, k + 1);
        if toks.get(bracket)?.2 != TokenKind::OpenBracket {
            return None;
        }
        k = next_solid(toks, g.close[bracket]? + 1);
    }
    if word_is(src, toks, k, "pub") {
        k = next_solid(toks, k + 1);
        if toks.get(k)?.2 == TokenKind::OpenParen {
            k = next_solid(toks, g.close[k]? + 1);
        }
    }
    while ITEM_QUALIFIERS.iter().any(|q| word_is(src, toks, k, q))
        || matches!(toks.get(k)?.2, TokenKind::Literal { kind: LiteralKind::Str { .. }, .. })
    {
        k = next_solid(toks, k + 1);
    }
    if toks.get(k)?.2 == TokenKind::OpenBrace {
        return Some(k);
    }
    if word_is(src, toks, k, "mod") {
        let body = next_solid(toks, next_solid(toks, k + 1) + 1);
        return (toks.get(body)?.2 == TokenKind::OpenBrace).then_some(body);
    }
    let named = ["fn", "trait"].iter().any(|kw| word_is(src, toks, k, kw));
    if named {
        call_word(src, toks.get(next_solid(toks, k + 1))?)?;
    } else if !word_is(src, toks, k, "impl") {
        return None;
    }
    let mut m = k + 1;
    loop {
        m = next_solid(toks, m);
        match toks.get(m)?.2 {
            TokenKind::OpenBrace => return Some(m),
            TokenKind::OpenParen | TokenKind::OpenBracket => m = g.close[m]? + 1,
            TokenKind::Semi
            | TokenKind::Comma
            | TokenKind::CloseParen
            | TokenKind::CloseBracket
            | TokenKind::CloseBrace => return None,
            _ => m += 1,
        }
    }
}

/// Byte ranges that only a test build compiles, outside every macro body and
/// macro call. An outer `#[cfg(test)]` (or `cfg(test,)`, `cfg(all(.., test,
/// ..))`) covers the body that [`item_body`] finds. An inner `#![cfg(test)]`
/// covers the file at the top level, or the `mod NAME { .. }` that holds it.
/// Any other gated code is scanned as production, which fails closed.
fn bn_test_regions(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    for i in 0..toks.len() {
        if g.in_macro[i] {
            continue;
        }
        let Some((inner, bracket, close)) = attribute_at(toks, g, i) else {
            continue;
        };
        if !is_test_cfg(src, toks, g, bracket, close) {
            continue;
        }
        let body = if inner {
            match g.parent[i] {
                None => {
                    regions.push((0, src.len()));
                    continue;
                }
                Some(open) => {
                    let name = prev_solid(toks, open);
                    let is_mod = toks[open].2 == TokenKind::OpenBrace
                        && name.is_some_and(|n| call_word(src, &toks[n]).is_some())
                        && name
                            .and_then(|n| prev_solid(toks, n))
                            .is_some_and(|m| word_is(src, toks, m, "mod"));
                    is_mod.then_some(open)
                }
            }
        } else {
            item_body(src, toks, g, next_solid(toks, close + 1))
        };
        if let Some((open, end)) = body.and_then(|open| Some((open, g.close[open]?))) {
            regions.push((toks[open].0, toks[end].1));
        }
    }
    regions
}

/// `(inner, [, ])` of the attribute whose `#` is at `i`: `#[..]`, or `#![..]` when `inner`.
fn attribute_at(
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
    i: usize,
) -> Option<(bool, usize, usize)> {
    if toks[i].2 != TokenKind::Pound {
        return None;
    }
    let mut bracket = next_solid(toks, i + 1);
    let inner = toks.get(bracket)?.2 == TokenKind::Bang;
    if inner {
        bracket = next_solid(toks, bracket + 1);
    }
    (toks.get(bracket)?.2 == TokenKind::OpenBracket).then_some((inner, bracket, g.close[bracket]?))
}

const UNLISTED_INCLUDE: &str = "include! can name a file this scan does not list";
const UNLISTED_PATH: &str = "#[path] can name a file this scan does not list";

/// Byte offset and reason of each source the scan cannot follow: a
/// `#[path = ..]` attribute (also in `cfg_attr`), an `include!`, a `use` that
/// imports `include` (with or without `as`), and a `use` item that
/// [`use_item`] does not parse. The first three can name a file that the
/// tracked-file list does not; the last can import a spawn or `include` under
/// a name the scan cannot see.
fn unlisted_sources(
    src: &str,
    toks: &[(usize, usize, TokenKind)],
    g: &Groups,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for i in 0..toks.len() {
        if word_is(src, toks, i, "include")
            && toks.get(next_solid(toks, i + 1)).is_some_and(|tok| tok.2 == TokenKind::Bang)
        {
            out.push((toks[i].0, UNLISTED_INCLUDE.to_string()));
        }
        if use_keyword(src, toks, i) {
            match use_item(src, toks, i) {
                Err(reason) => out.push((toks[i].0, reason)),
                Ok((paths, _))
                    if paths.iter().any(|(segments, _)| {
                        segments.last().is_some_and(|seg| seg == "include")
                    }) =>
                {
                    out.push((toks[i].0, UNLISTED_INCLUDE.to_string()));
                }
                Ok(_) => {}
            }
        }
        let Some((_, bracket, close)) = attribute_at(toks, g, i) else {
            continue;
        };
        let names_path = (bracket + 1..close).any(|k| {
            word_is(src, toks, k, "path")
                && toks.get(next_solid(toks, k + 1)).is_some_and(|tok| tok.2 == TokenKind::Eq)
        });
        if names_path {
            out.push((toks[i].0, UNLISTED_PATH.to_string()));
        }
    }
    out
}

fn line_starts(src: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    starts.push(0);
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn line_text_at(src: &str, starts: &[usize], at: usize) -> String {
    let line = starts.partition_point(|start| *start <= at);
    let from = starts[line - 1];
    let to = starts.get(line).copied().unwrap_or(src.len());
    src[from..to].trim().to_string()
}

fn cfg_test_attr_end(src: &str, toks: &[(usize, usize, TokenKind)], i: usize) -> Option<usize> {
    if !matches!(toks.get(i)?.2, TokenKind::Pound) {
        return None;
    }
    let bracket = next_solid(toks, i + 1);
    if !matches!(toks.get(bracket)?.2, TokenKind::OpenBracket) {
        return None;
    }
    let cfg = next_solid(toks, bracket + 1);
    if !word_is(src, toks, cfg, "cfg") {
        return None;
    }
    let open = next_solid(toks, cfg + 1);
    if !matches!(toks.get(open)?.2, TokenKind::OpenParen) {
        return None;
    }
    let test = next_solid(toks, open + 1);
    if !word_is(src, toks, test, "test") {
        return None;
    }
    let close = next_solid(toks, test + 1);
    if !matches!(toks.get(close)?.2, TokenKind::CloseParen) {
        return None;
    }
    let end = next_solid(toks, close + 1);
    if !matches!(toks.get(end)?.2, TokenKind::CloseBracket) {
        return None;
    }
    Some(end + 1)
}

fn skip_until(
    toks: &[(usize, usize, TokenKind)],
    from: usize,
    open: TokenKind,
    close: TokenKind,
) -> Option<usize> {
    skip_until_before(toks, from, toks.len(), open, close)
}

/// Like [`skip_until`], but a closer at index `end` or later does not count.
fn skip_until_before(
    toks: &[(usize, usize, TokenKind)],
    from: usize,
    end: usize,
    open: TokenKind,
    close: TokenKind,
) -> Option<usize> {
    if end <= from {
        return None;
    }
    let mut depth = 0usize;
    for (n, tok) in toks.iter().enumerate().take(end).skip(from) {
        if tok.2 == open {
            depth += 1;
        } else if tok.2 == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(n + 1);
            }
        }
    }
    None
}

fn mod_after(src: &str, toks: &[(usize, usize, TokenKind)], mut i: usize) -> Option<usize> {
    loop {
        i = next_solid(toks, i);
        if matches!(toks.get(i)?.2, TokenKind::Pound) {
            let bracket = next_solid(toks, i + 1);
            if !matches!(toks.get(bracket)?.2, TokenKind::OpenBracket) {
                return None;
            }
            i = skip_until(toks, bracket, TokenKind::OpenBracket, TokenKind::CloseBracket)?;
            continue;
        }
        break;
    }
    if word_is(src, toks, i, "pub") {
        let next = next_solid(toks, i + 1);
        if matches!(toks.get(next).map(|tok| tok.2), Some(TokenKind::OpenParen)) {
            i = next_solid(
                toks,
                skip_until(toks, next, TokenKind::OpenParen, TokenKind::CloseParen)?,
            );
        } else {
            i = next;
        }
    }
    word_is(src, toks, i, "mod").then_some(i)
}

fn module_end(toks: &[(usize, usize, TokenKind)], mod_i: usize) -> Option<usize> {
    let name = next_solid(toks, mod_i + 1);
    toks.get(name)?;
    let after = next_solid(toks, name + 1);
    match toks.get(after).map(|tok| tok.2) {
        Some(TokenKind::Semi) => Some(toks[after].1),
        Some(TokenKind::OpenBrace) => {
            skip_until(toks, after, TokenKind::OpenBrace, TokenKind::CloseBrace)
                .map(|idx| toks[idx - 1].1)
        }
        _ => None,
    }
}

/// Byte where the test module's `#[cfg(test)]` starts, or an error when code follows it.
fn bn_test_cut(src: &str, toks: &[(usize, usize, TokenKind)]) -> Result<Option<usize>, String> {
    let mut i = 0;
    while i < toks.len() {
        if matches!(toks[i].2, TokenKind::Pound) {
            if let Some(after) = cfg_test_attr_end(src, toks, i) {
                if let Some(mod_i) = mod_after(src, toks, after) {
                    let end = module_end(toks, mod_i).ok_or("unclosed test module")?;
                    let follows = toks.iter().any(|tok| tok.0 >= end && !is_gap(tok.2));
                    if follows {
                        return Err("production code follows the test module".to_string());
                    }
                    return Ok(Some(toks[i].0));
                }
            }
        }
        i += 1;
    }
    Ok(None)
}

#[derive(Debug)]
struct BnHit {
    file: String,
    item: String,
    fp: String,
}

#[derive(Debug)]
struct BnRow {
    file: String,
    item: String,
    raw: String,
}

fn bn_hits(files: &[(String, String)]) -> Result<Vec<BnHit>, String> {
    let mut hits = Vec::new();
    let mut errors = Vec::new();
    for (path, src) in files {
        let toks = match lex_file(src, true) {
            Ok(toks) => toks,
            Err(err) => {
                errors.push(format!("row {path}: {err}"));
                continue;
            }
        };
        let (regions, unlisted) = match groups(src, &toks) {
            Ok(g) => (bn_test_regions(src, &toks, &g), unlisted_sources(src, &toks, &g)),
            Err(err) => {
                errors.push(format!("row {path}: {err}"));
                continue;
            }
        };
        let items = match SourceItems::parse(src) {
            Ok(items) => items,
            Err(err) => {
                errors.push(format!("row {path}: {err}"));
                continue;
            }
        };
        let starts = line_starts(src);
        let in_test = |at: usize| regions.iter().any(|(from, to)| (*from..*to).contains(&at));
        for (at, reason) in unlisted.into_iter().filter(|(at, _)| !in_test(*at)) {
            let fp = line_text_at(src, &starts, at);
            errors.push(format!("row {path} fingerprint {fp:?}: {reason}"));
        }
        for at in tokio_spawn_calls(src, &toks) {
            if in_test(at) {
                continue;
            }
            let fp = line_text_at(src, &starts, at);
            match items.enclosing(at) {
                Err(err) => errors.push(format!("row {path} fingerprint {fp:?}: {err}")),
                Ok(id) if id.as_str().is_empty() || id.as_str() == "<module>" => {
                    errors.push(format!("row {path} fingerprint {fp:?}: refusing <module>"));
                }
                Ok(id) => {
                    hits.push(BnHit { file: path.clone(), item: id.as_str().to_string(), fp })
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(hits)
    } else {
        Err(errors.join("\n"))
    }
}

fn is_line_number(cell: &str) -> bool {
    !cell.is_empty() && cell.chars().all(|c| c.is_ascii_digit())
}

fn parse_bn_rows(section: &str) -> Result<Vec<BnRow>, String> {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for cells in census_rows(section, &["File", "Item", "Call"])? {
        let raw = cells.join(" | ");
        if cells[2] != "tokio::spawn" {
            errors.push(format!("bn-manager row call must be tokio::spawn: {raw}"));
            continue;
        }
        rows.push(BnRow { file: cells[0].clone(), item: cells[1].clone(), raw });
    }
    if errors.is_empty() {
        Ok(rows)
    } else {
        Err(errors.join("\n"))
    }
}

fn reconcile_bn(rows: &[BnRow], hits: &[BnHit]) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut expected: HashMap<String, String> = HashMap::new();
    for row in rows {
        let detail = format!("bn-manager {} item `{}` ({})", row.file, row.item, row.raw);
        let key = format!("{}\n{}", row.file, row.item);
        if expected.insert(key, detail.clone()).is_some() {
            errors.push(format!("duplicate {detail}"));
        }
    }
    let mut seen: HashMap<String, String> = HashMap::new();
    for hit in hits {
        let detail =
            format!("bn-manager {} item `{}` fingerprint {:?}", hit.file, hit.item, hit.fp);
        let key = format!("{}\n{}", hit.file, hit.item);
        if let Some(prev) = seen.insert(key.clone(), detail.clone()) {
            errors.push(format!("duplicate hit {detail}; also {prev}"));
            continue;
        }
        if !expected.contains_key(&key) {
            errors.push(format!("extra {detail}"));
        }
    }
    for (key, detail) in &expected {
        if !seen.contains_key(key) {
            errors.push(format!("missing {detail}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn bn_section_matches(census: &str, files: &[(String, String)]) -> Result<(), String> {
    let rows = parse_bn_rows(&section_body(census, "bn-manager raw")?)?;
    reconcile_bn(&rows, &bn_hits(files)?)
}

fn check_bn(rows: &[(&str, &str)], files: &[(&str, &str)]) -> Result<(), String> {
    let owned: Vec<(String, String)> =
        files.iter().map(|(path, src)| ((*path).to_string(), (*src).to_string())).collect();
    let content: Vec<BnRow> = rows
        .iter()
        .map(|(file, item)| BnRow {
            file: (*file).to_string(),
            item: (*item).to_string(),
            raw: format!("{file} {item}"),
        })
        .collect();
    reconcile_bn(&content, &bn_hits(&owned)?)
}

fn load_bn(root: &Path) -> Result<Vec<(String, String)>, String> {
    read_all(bn_files(root)?)
}

#[test]
fn census_bn_manager_rows_match_sources() {
    let root = workspace_root();
    let census = census_text(&root).unwrap_or_else(|err| panic!("{err}"));
    let files = load_bn(&root).unwrap_or_else(|err| panic!("{err}"));
    bn_section_matches(&census, &files).unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn census_accepts_a_spawn_inside_a_closure() {
    let src = "fn outer() {\n    let _ = || { tokio::spawn(async {}); };\n}\n";
    check_bn(&[("a.rs", "outer")], &[("a.rs", src)]).unwrap();
    let err = check_bn(&[("a.rs", "<closure>")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("<closure>") && err.contains("outer"), "{err}");
}

#[test]
fn census_accepts_a_spawn_inside_a_macro() {
    let src = "macro_rules! m {\n    () => { tokio::spawn(async {}); };\n}\n";
    check_bn(&[("a.rs", "macro_rules!m")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_accepts_a_spawn_inside_a_nested_mod() {
    let src = "mod outer {\n    fn inner() {\n        tokio::spawn(async {});\n    }\n}\n";
    check_bn(&[("a.rs", "outer::inner")], &[("a.rs", src)]).unwrap();
    let err = check_bn(&[("a.rs", "inner")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("inner") && err.contains("outer::inner"), "{err}");
}

#[test]
fn census_accepts_spaced_tokio_spawn_tokens() {
    let src = "fn item() {\n    tokio /* gap */ :: spawn(async {});\n}\n";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_ignores_tokio_spawn_in_a_comment_or_string() {
    let src = "fn item() {\n    // tokio::spawn(async {});\n    let _ = \"tokio::spawn\";\n    tokio::spawn(async {});\n}\n";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_ignores_a_spawn_inside_a_cfg_test_module() {
    let src = "\
fn item() {\n\
    tokio::spawn(async {});\n\
}\n\
#[cfg(test)]\n\
mod tests {\n\
    fn hidden() { tokio::spawn(async {}); }\n\
}\n\
";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_rejects_a_row_whose_item_is_gone() {
    let src = "fn now() {\n    tokio::spawn(async {});\n}\n";
    let err = check_bn(&[("a.rs", "gone")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("gone") && err.contains("now"), "{err}");
}

#[test]
fn census_rejects_a_duplicated_row() {
    let src = "fn item() {\n    tokio::spawn(async {});\n}\n";
    let err = check_bn(&[("a.rs", "item"), ("a.rs", "item")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("duplicate"), "{err}");
    let twin = "fn item() {\n    tokio::spawn(async {});\n    tokio::spawn(async {});\n}\n";
    let err = check_bn(&[("a.rs", "item")], &[("a.rs", twin)]).unwrap_err();
    assert!(err.contains("duplicate hit"), "{err}");
}

#[test]
fn census_rejects_a_row_moved_to_another_file() {
    let src = "fn item() {\n    tokio::spawn(async {});\n}\n";
    let err = check_bn(&[("a.rs", "item")], &[("b.rs", src)]).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("b.rs"), "{err}");
}

#[test]
fn census_rejects_an_ambiguous_item() {
    let src = "fn f() {\n    tokio::spawn(async {});\n}\nfn f() {}\n";
    let err = check_bn(&[("a.rs", "f")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("ambiguous"), "{err}");
    assert!(!err.contains("<module>"), "{err}");
}

#[test]
fn census_rejects_an_untrusted_file() {
    let src = "fn f() {\n    tokio::spawn(async {});\n    let _ = \"unterminated;\n}\n";
    let err = check_bn(&[("a.rs", "f")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("a.rs"), "{err}");
    assert!(err.contains("unclosed") || err.contains("unterminated"), "{err}");
    assert!(!err.contains("<module>"), "{err}");
}

#[test]
fn census_rejects_a_shebang_file() {
    let src = "#!/usr/bin/env rust\nfn item() { tokio::spawn(async {}); }\n";
    let err = check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("a.rs") && err.contains("shebang"), "{err}");
}

#[test]
fn census_rejects_a_module_level_spawn() {
    let src = "tokio::spawn(async {});\n";
    let err = check_bn(&[("a.rs", "<module>")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("refusing <module>"), "{err}");
}

#[test]
fn census_rejects_a_line_numbered_item() {
    let section = "\
| File | Item | Call |\n\
|---|---|---|\n\
| `crates/vc/bn-manager/src/manager.rs` | 785 | `tokio::spawn` in `start_sse` |\n\
";
    let err = parse_bn_rows(section).unwrap_err();
    assert!(
        err.contains("line number") && err.contains("785") && err.contains("start_sse"),
        "{err}"
    );
}

#[test]
fn census_rejects_a_production_multibyte_char_literal() {
    let src = "fn item() {\n    let _ = '€';\n    tokio::spawn(async {});\n}\n";
    let err = check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap_err();
    assert!(err.contains("a.rs"), "{err}");
    assert!(err.contains("lexer mask disagreed"), "{err}");
    assert!(!err.contains("<module>"), "{err}");
}

#[test]
fn census_accepts_a_multibyte_char_inside_a_string() {
    let src = "fn item() {\n    let _ = \"€\";\n    tokio::spawn(async {});\n}\n";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

/// The scan directories. A fixture tracks a `Cargo.toml` in each, so each is a
/// tracked tree without a scanned `.rs` file.
const SCAN_DIRS: [&str; 3] = ["crates/vc/rvc", "bin/rvc", "crates/vc/bn-manager"];

fn bn_items(src: &str) -> Result<Vec<String>, String> {
    let files = vec![("a.rs".to_string(), src.to_string())];
    Ok(bn_hits(&files)?.into_iter().map(|hit| hit.item).collect())
}

const PROD: &str = "fn a() { tokio::spawn(async {}); }\n";

#[test]
fn census_cuts_each_test_module_at_any_depth() {
    let cases = [
        "#[cfg(test)]\nmod t1 { fn h() { tokio::spawn(async {}); } }\n#[cfg(test)]\nmod t2 { fn k() { tokio::spawn(async {}); } }\n",
        "mod o {\n    #[cfg(test)]\n    mod t { fn h() { tokio::spawn(async {}); } }\n}\n",
        "fn f() {\n    #[cfg(test)]\n    mod t { fn h() { tokio::spawn(async {}); } }\n}\n",
        "macro_rules! m { () => { #[cfg(test)] mod t {} } }\n",
    ];
    for tail in cases {
        assert_eq!(bn_items(&format!("{PROD}{tail}")), Ok(vec!["a".to_string()]), "F-9: {tail}");
    }
    let after = format!("#[cfg(test)]\nmod t {{}}\n{PROD}");
    assert_eq!(bn_items(&after), Ok(vec!["a".to_string()]), "code after a test module counts");
}

#[test]
fn census_ignores_test_gated_items_and_blocks() {
    let gated = [
        "#[cfg(test)]\nfn h() { tokio::spawn(async {}); }\n",
        "#[cfg(test)]\npub(crate) async unsafe fn h() { tokio::spawn(async {}); }\n",
        "#[cfg(test)]\nextern \"C\" fn h() { tokio::spawn(async {}); }\n",
        "struct S;\n#[cfg(test)]\nimpl S { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(test)]\nunsafe impl<T> Tr for W<T> where T: Copy { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(test)]\ntrait T { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(all(test, feature = \"x\"))]\nmod t { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(test,)]\nmod t { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(all(test))]\nmod t { fn h() { tokio::spawn(async {}); } }\n",
        "#[cfg(all(unix, all(test)))]\nmod t { fn h() { tokio::spawn(async {}); } }\n",
        "mod t {\n    #![cfg(test)]\n    fn h() { tokio::spawn(async {}); }\n}\n",
        "fn b() {\n    #[cfg(test)]\n    {\n        tokio::spawn(async {});\n    }\n}\n",
    ];
    for tail in gated {
        assert_eq!(bn_items(&format!("{PROD}{tail}")), Ok(vec!["a".to_string()]), "{tail}");
    }
    let file = "#![cfg(test)]\nfn h() { tokio::spawn(async {}); }\n";
    assert_eq!(bn_items(file), Ok(vec![]), "an inner #![cfg(test)] gates the file");
}

#[test]
fn census_counts_spawns_that_a_test_cfg_does_not_gate() {
    let counted = [
        ("#[cfg(any(test, unix))]\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(not(test))]\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(all(unix))]\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(test = \"x\")]\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(test, unix)]\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(test)]\nuse x;\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("#[cfg(test)]\nfn h<A, B>() { tokio::spawn(async {}); }\n", "h"),
        (
            "fn h(x: u8) {\n    match x {\n        #[cfg(test)]\n        0 => 1,\n        _ => { tokio::spawn(async {}); 2 }\n    };\n}\n",
            "h",
        ),
        (
            "trait T {\n    #[cfg(test)]\n    fn d();\n    fn h() { tokio::spawn(async {}); }\n}\n",
            "T::h",
        ),
        ("#[cfg(test)]\nmod t;\nfn h() { tokio::spawn(async {}); }\n", "h"),
        ("fn h() {\n    #[cfg(test)]\n    let _x = 1;\n    tokio::spawn(async {});\n}\n", "h"),
        ("fn h() {\n    #[cfg(test)]\n    tokio::spawn(async {});\n}\n", "h"),
        ("fn h() {\n    #![cfg(test)]\n    tokio::spawn(async {});\n}\n", "h"),
        ("#[cfg(test)]\nfn h<const N: usize = { 1 }>() { tokio::spawn(async {}); }\n", "h"),
        (
            "macro_rules! m {\n    () => { #[cfg(test)] { tokio::spawn(async {}); } };\n}\n",
            "macro_rules!m",
        ),
        (
            "fn h() {\n    m! { #[cfg(test)] mod t { fn k() { tokio::spawn(async {}); } } }\n}\n",
            "h::t::k",
        ),
    ];
    for (tail, item) in counted {
        assert_eq!(
            bn_items(&format!("{PROD}{tail}")),
            Ok(vec!["a".to_string(), item.to_string()]),
            "{tail}"
        );
    }
}

#[test]
fn census_item_body_needs_a_name_and_stops_at_a_comma() {
    let field = "trait R { fn run(); }\nstruct P;\nstruct A<const N: usize>;\nstruct S(#[cfg(test)] fn(), A<{ impl R for P { fn run() { tokio::spawn(async {}); } } 1 }>);\n";
    let found = bn_items(field);
    assert_ne!(found, Ok(vec![]), "a fn() field type is not an item: {found:?}");
    let fn_type = "struct S(#[cfg(test)] fn() -> A<{ fn h() { tokio::spawn(async {}); } 1 }>);\n";
    let found = bn_items(fn_type);
    assert_ne!(found, Ok(vec![]), "a fn() type before a const block: {found:?}");
}

#[test]
fn test_only_pred_at_the_end_of_the_stream_is_false() {
    let src = "all";
    let toks = lex_file(src, true).unwrap();
    let g = groups(src, &toks).unwrap_or_else(|err| panic!("{err}"));
    let found = std::panic::catch_unwind(|| test_only_pred(src, &toks, &g, 0, toks.len()));
    assert_eq!(found.ok(), Some(false), "no index past the token stream");
}

#[test]
fn census_skips_attributes_and_visibility_before_a_test_module() {
    for head in [
        "#[cfg(test)]\n#[allow(unused)]\nmod",
        "#[cfg(test)]\n#[cfg_attr(unix, allow(unused))]\npub mod",
        "#[cfg(test)]\npub(crate) mod",
        "#[allow(unused)]\n#[cfg(test)]\npub(in crate::x) mod",
    ] {
        let src = format!("{PROD}{head} t {{ fn h() {{ tokio::spawn(async {{}}); }} }}\n");
        assert_eq!(bn_items(&src), Ok(vec!["a".to_string()]), "N13/N14: {head}");
    }
}

#[test]
fn census_test_regions_reject_an_unclosed_delimiter() {
    let src = "fn a() { tokio::spawn(async {}); }\n#[cfg(test)]\nmod t {\n";
    let err = groups(src, &lex_file(src, true).unwrap()).err().unwrap_or_default();
    assert!(err.contains("unclosed delimiter at byte 54"), "N20: {err}");
    let stray = "fn a() { tokio::spawn(async {}); } }\n";
    let err = groups(stray, &lex_file(stray, true).unwrap()).err().unwrap_or_default();
    assert!(err.contains("unbalanced delimiter at byte 35"), "{err}");
    let crossed = "fn a() { (] }\n";
    let err = groups(crossed, &lex_file(crossed, true).unwrap()).err().unwrap_or_default();
    assert!(err.contains("unbalanced delimiter at byte 10"), "{err}");
    let err = bn_items(src).err().unwrap_or_default();
    assert!(err.contains("a.rs"), "{err}");
}

#[test]
fn census_error_names_the_fingerprint_line() {
    let src = "fn f() {}\n    tokio::spawn(async { 1 });\n";
    let err = bn_items(src).err().unwrap_or_default();
    assert!(err.contains("fingerprint \"tokio::spawn(async { 1 });\""), "N22: {err}");
    let hits = bn_hits(&[("a.rs".to_string(), PROD.to_string())]).unwrap();
    assert_eq!(hits[0].fp, PROD.trim(), "N22: {hits:?}");
}

#[test]
fn census_refuses_a_path_attribute_or_include_in_production() {
    for (src, what) in [
        ("#[path = \"x.inc\"]\nmod x;\n", "#[path]"),
        ("#[cfg_attr(unix, path = \"x.rs\")]\nmod x;\n", "#[path]"),
        ("mod y {\n    #![path = \"z\"]\n}\n", "#[path]"),
        ("fn f() { include!(\"x.rs\"); }\n", "include!"),
        ("include! { \"x.rs\" }\n", "include!"),
        ("use core::include as inc;\nfn f() { inc!(\"x.rs\"); }\n", "include!"),
        ("use std::{include};\n", "include!"),
    ] {
        let err = bn_items(&format!("{PROD}{src}")).err().unwrap_or_default();
        assert!(err.contains("a.rs") && err.contains(what), "F4/D04/D05: {src}: {err}");
    }
    let gated = "#[cfg(test)]\nmod t {\n    #[path = \"x.inc\"]\n    mod x;\n    fn f() { include!(\"x.rs\"); }\n}\n";
    assert_eq!(bn_items(&format!("{PROD}{gated}")), Ok(vec!["a".to_string()]));
    let fine =
        "#[doc = \"path = x\"]\nfn f() { let path = 1; let _ = path; include_str!(\"x\"); }\n";
    assert_eq!(bn_items(&format!("{PROD}{fine}")), Ok(vec!["a".to_string()]));
}

#[test]
fn census_counts_every_tokio_spawn_path() {
    for call in [
        "tokio::task::spawn(async {})",
        "tokio::spawn::<_>(async {})",
        "v.into_iter().map(tokio::spawn)",
        "::tokio::spawn(async {})",
        "tokio :: task :: spawn(async {})",
    ] {
        let src = format!("fn a() {{ {call}; }}\n");
        assert_eq!(bn_items(&src), Ok(vec!["a".to_string()]), "S03/S06/S07: {call}");
    }
    for call in [
        "tokio::task::spawn_blocking(|| {})",
        "tokio::task::spawn_local(async {})",
        "tokio::runtime::Handle::current().spawn(async {})",
        "set.spawn(async {})",
        "std::thread::spawn(|| {})",
        "let _h: tokio::task::JoinHandle<()> = todo!()",
        "tokio: :spawn(async {})",
        "tokio::task: :spawn(async {})",
    ] {
        let src = format!("fn a() {{ {call}; }}\n");
        assert_eq!(bn_items(&src), Ok(vec![]), "not a raw tokio spawn: {call}");
    }
}

#[test]
fn census_refuses_a_use_that_imports_tokio_spawn() {
    for import in [
        "use tokio::spawn;",
        "use tokio::spawn as sp;",
        "use tokio::task::spawn;",
        "use tokio::{spawn};",
        "use ::tokio::task::{self as t, spawn as s};",
        "pub(crate) use tokio::{sync::Notify, task::{spawn, JoinHandle}};",
        "use {tokio::{spawn}};",
        "use {x::y, tokio::task::spawn as s};",
        "use tokio::*;",
        "use tokio::task::*;",
        "use tokio::sync::*;",
        "use tokio as t;",
        "use {tokio as t};",
        "use tokio;",
        "use tokio::task;",
        "use tokio::task as tk;",
        "use tokio::task::{self};",
        "use self::tokio::spawn;",
        "extern crate tokio as t;",
    ] {
        let src = format!("{import}\nfn a() {{ sp(async {{}}); }}\n");
        let err = bn_items(&src).err().unwrap_or_default();
        assert!(err.contains("refusing <module>"), "S04/S05: {import}: {err}");
    }
    let local = "fn a() {\n    use tokio::spawn as sp;\n    sp(async {});\n}\n";
    assert_eq!(bn_items(local), Ok(vec!["a".to_string()]));
    let other = "use tokio::sync::Notify;\nuse tokio::task::JoinHandle;\nuse x::spawn;\nuse tokio::{sync::{Notify as N, RwLock}, time::Instant};\nuse x::*;\nfn a() {}\n";
    assert_eq!(bn_items(other), Ok(vec![]));
    let capture = "fn a() -> impl Sized + use<> {\n    tokio::spawn(async {});\n}\n";
    assert_eq!(bn_items(capture), Ok(vec!["a".to_string()]), "use<..> is not a use tree");
}

#[test]
fn census_reads_a_use_item_after_a_colon() {
    let run = "macro_rules! run {\n    ($l:ident : $i:item) => { $i };\n}\n";
    let local = format!(
        "{run}fn a() {{\n    run!(k: use tokio::{{spawn as sp}};);\n    sp(async {{}});\n}}\n"
    );
    assert_eq!(bn_items(&local), Ok(vec!["a".to_string()]), "tokio_spawn_calls");
    let module =
        format!("{run}run!(k: use tokio::{{spawn as sp}};);\nfn a() {{ sp(async {{}}); }}\n");
    let err = bn_items(&module).err().unwrap_or_default();
    assert!(err.contains("refusing <module>"), "{module}: {err}");
    let include = format!("{run}run!(k: use core::include as inc;);\ninc!(\"../outside.rs\");\n");
    let err = bn_items(&include).err().unwrap_or_default();
    assert!(err.contains("include! can name a file"), "unlisted_sources: {include}: {err}");
    let unparsed = format!("{run}run!(k: use tokio::{{*}};);\n");
    let err = bn_items(&unparsed).err().unwrap_or_default();
    assert!(err.contains("use tree the scan does not parse"), "{unparsed}: {err}");
}

#[test]
fn census_refuses_a_use_tree_it_cannot_parse() {
    let repetition = "macro_rules! m {\n    ($($p:ident ::)*) => { use $($p ::)* tokio::{spawn as sp}; };\n}\nm!();\nfn a() { sp(async {}); }\n";
    let aliased = "macro_rules! load {\n    ($inc:ident) => { use core::include as $inc; $inc!(\"../outside.rs\"); };\n}\nload!(my_inc);\n";
    let tail = "macro_rules! m {\n    ($($t:tt)*) => { use tokio::time $($t)*; };\n}\n";
    let alias = "macro_rules! m {\n    () => { use tokio::time as 1; };\n}\n";
    for src in [repetition, aliased, tail, alias] {
        let err = bn_items(src).err().unwrap_or_default();
        assert!(err.contains("use tree the scan does not parse at line 2"), "{src}: {err}");
    }
    let gated = format!("#[cfg(test)]\nmod t {{\n    {}\n}}\n", aliased.replace('\n', "\n    "));
    assert_eq!(bn_items(&gated), Ok(vec![]), "test code may hold any use tree");
}

#[test]
fn lex_file_reads_a_spaced_inner_attribute_as_code() {
    for src in ["#! [allow(dead_code)]\nfn a() {}\n", "#!/* c */[allow(dead_code)]\nfn a() {}\n"] {
        assert!(lex_file(src, true).is_ok(), "F8: {src:?}");
    }
    for src in ["#!/usr/bin/env rust\nfn a() {}\n", "#!\nfn a() {}\n", "#! // c\nfn a() {}\n"] {
        assert_eq!(lex_file(src, true).err().unwrap_or_default(), "shebang", "{src:?}");
    }
    let spaced = "#! [allow(dead_code)]\nfn a() { tokio::spawn(async {}); }\n";
    assert_eq!(bn_items(spaced), Ok(vec!["a".to_string()]));
}

#[test]
fn skip_until_returns_none_on_a_closer_before_its_opener() {
    let src = "} { }";
    let toks = lex_file(src, false).unwrap();
    let leading = std::panic::catch_unwind(|| {
        skip_until(&toks, 0, TokenKind::OpenBrace, TokenKind::CloseBrace)
    });
    assert_eq!(leading.ok(), Some(None), "F8: no underflow");
    assert_eq!(skip_until(&toks, 2, TokenKind::OpenBrace, TokenKind::CloseBrace), Some(5));
}

/// A fresh git repository under the cargo target directory, with `files` staged.
fn init_bn_repo(files: &[(&str, &str)]) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "bn-census-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("crates/vc/bn-manager/src")).unwrap();
    let run = |args: &[&str]| {
        let out = git_command(&root).args(args).output().expect("git");
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["init", "-q"]);
    let manifests = SCAN_DIRS.map(|dir| (format!("{dir}/Cargo.toml"), "[package]\n"));
    let manifests = manifests.iter().map(|(rel, src)| (rel.as_str(), *src));
    for (rel, src) in manifests.chain(files.iter().copied()) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, src).unwrap();
    }
    run(&["add", "-A"]);
    root
}

#[test]
fn census_reads_non_ascii_and_quoted_tracked_paths() {
    let cafe = "crates/vc/bn-manager/src/café.rs";
    let messy = "crates/vc/bn-manager/src/q\"b\\c\td.rs";
    let body = "fn h() { tokio::spawn(async {}); }\n";
    let root = init_bn_repo(&[(cafe, body), (messy, body)]);
    let hits = bn_hits(&load_bn(&root).unwrap()).unwrap();
    assert!(hits.iter().any(|hit| hit.file.contains("café")), "dropped non-ascii: {hits:?}");
    assert!(
        hits.iter().any(|hit| hit.file.contains('"')
            && hit.file.contains('\\')
            && hit.file.contains('\t')),
        "dropped quoted path: {hits:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
#[cfg_attr(target_os = "macos", ignore = "APFS rejects a file name that is not UTF-8")]
fn census_names_a_non_utf8_tracked_path() {
    use std::os::unix::ffi::OsStringExt;
    let root = init_bn_repo(&[]);
    let mut name = b"bad".to_vec();
    name.push(0xff);
    name.extend(b".rs");
    let path = root.join("crates/vc/bn-manager/src").join(std::ffi::OsString::from_vec(name));
    std::fs::write(&path, "fn h() { tokio::spawn(async {}); }\n").unwrap();
    let out = git_command(&root).args(["add", "-A"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let err = tracked_bn_files(&root).unwrap_err();
    assert!(err.contains("non-utf8") && err.contains("bad"), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn census_names_an_unreadable_tracked_file() {
    let rel = "crates/vc/bn-manager/src/gone.rs";
    let root = init_bn_repo(&[(rel, "fn h() { tokio::spawn(async {}); }\n")]);
    std::fs::remove_file(root.join(rel)).unwrap();
    let err = load_bn(&root).unwrap_err();
    assert!(err.contains(rel), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

type Lister = fn(&Path) -> Result<Vec<String>, String>;
type Loader = fn(&Path) -> Result<Vec<(String, String)>, String>;

const SCANS: [(&str, Lister, Loader); 2] = [
    ("crates/vc/rvc/src", tracked_rs_files, load_executor),
    ("crates/vc/bn-manager/src", tracked_bn_files, load_bn),
];

const DECOY: &str = "fn decoy() { executor.spawn(\"decoy\", tier, async {}); }\n";

fn git_in(root: &Path, args: &[&str], stdin: &str) -> String {
    use std::io::Write;
    let mut child = git_command(root)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn git_add_all(root: &Path) {
    git_in(root, &["add", "-A"], "");
}

#[test]
fn census_scans_a_module_under_src_tests_but_not_the_crate_tests_dir() {
    let inner = "crates/vc/bn-manager/src/tests/prod.rs";
    let outer = "crates/vc/bn-manager/tests/it.rs";
    let body = "fn h() { tokio::spawn(async {}); }\n";
    let root = init_bn_repo(&[(inner, body), (outer, body)]);
    assert_eq!(tracked_bn_files(&root).unwrap(), vec![inner.to_string()], "D03");
    let gated = init_bn_repo(&[
        ("crates/vc/bn-manager/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
        (inner, body),
    ]);
    let files = tracked_bn_files(&gated).unwrap();
    assert_eq!(files, vec!["crates/vc/bn-manager/src/lib.rs".to_string()], "gated parent");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(gated);
}

#[test]
fn init_bn_repo_lives_under_the_cargo_target_dir() {
    let root = init_bn_repo(&[]);
    assert!(root.starts_with(env!("CARGO_TARGET_TMPDIR")), "{}", root.display());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn scans_read_tracked_regular_and_executable_files() {
    use std::os::unix::fs::PermissionsExt;
    for (dir, _, load) in SCANS {
        let plain = format!("{dir}/plain.rs");
        let exec = format!("{dir}/exec.rs");
        let root = init_bn_repo(&[(&plain, "fn a() {}\n"), (&exec, "fn b() {}\n")]);
        std::fs::set_permissions(root.join(&exec), std::fs::Permissions::from_mode(0o755)).unwrap();
        git_add_all(&root);
        git_in(&root, &["update-index", "--chmod=+x", "--", &exec], "");
        let staged = git_in(&root, &["ls-files", "-s", "--", &exec], "");
        assert!(staged.starts_with("100755 "), "{staged}");
        let mut files = load(&root).unwrap();
        files.sort();
        assert_eq!(
            files,
            vec![(exec.clone(), "fn b() {}\n".to_string()), (plain, "fn a() {}\n".to_string())]
        );
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn scans_refuse_a_tracked_directory_symlink_without_rs_suffix() {
    for (dir, list, load) in SCANS {
        let krate = dir.strip_suffix("/src").unwrap();
        let hidden = format!("{krate}/tests/hidden/mod.rs");
        let link = format!("{dir}/hidden");
        let root = init_bn_repo(&[(&format!("{dir}/lib.rs"), "mod hidden;\n"), (&hidden, DECOY)]);
        std::os::unix::fs::symlink("../tests/hidden", root.join(&link)).unwrap();
        git_add_all(&root);
        let staged = git_in(&root, &["ls-files", "-s", "--", &link], "");
        assert!(staged.starts_with("120000 "), "{staged}");
        let err = list(&root).unwrap_err();
        assert!(err.contains(&link) && err.contains("not a tracked regular file"), "{err}");
        let err = load(&root).unwrap_err();
        assert!(err.contains(&link) && err.contains("not a tracked regular file"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn scans_refuse_an_unmerged_tracked_rs_file() {
    for (dir, list, _) in SCANS {
        let rel = format!("{dir}/real.rs");
        let root = init_bn_repo(&[(&rel, "fn run() {}\n")]);
        let sha = git_in(&root, &["hash-object", "-w", "--", &rel], "");
        let sha = sha.trim();
        let zero = "0".repeat(sha.len());
        let info = format!("0 {zero}\t{rel}\n100644 {sha} 1\t{rel}\n100644 {sha} 2\t{rel}\n");
        git_in(&root, &["update-index", "--index-info"], &info);
        let staged = git_in(&root, &["ls-files", "-s", "--", &rel], "");
        assert_eq!(staged.lines().count(), 2, "{staged}");
        let err = list(&root).unwrap_err();
        assert!(err.contains(&rel) && err.contains("unmerged"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn scans_refuse_a_scan_directory_that_is_a_tracked_symlink() {
    for (dir, list, load) in SCANS {
        let krate = dir.strip_suffix("/src").unwrap();
        let root = init_bn_repo(&[
            ("elsewhere/src/lib.rs", DECOY),
            ("bin/rvc/src/main.rs", "fn main() {}\n"),
        ]);
        let _ = std::fs::remove_dir_all(root.join(krate));
        std::os::unix::fs::symlink("../elsewhere", root.join(krate)).unwrap();
        git_add_all(&root);
        let staged = git_in(&root, &["ls-files", "-s", "--", krate], "");
        assert!(staged.starts_with("120000 "), "{staged}");
        let err = list(&root).unwrap_err();
        assert!(err.contains(&format!("{krate}: not a tracked tree")), "{err}");
        let err = load(&root).unwrap_err();
        assert!(err.contains(&format!("{krate}: not a tracked tree")), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn shape_b_loop_file_is_read_as_a_tracked_regular_file() {
    let rel = "crates/vc/rvc/src/loop.rs";
    let outside = init_bn_repo(&[("decoy.rs", DECOY)]);
    let root = init_bn_repo(&[("crates/vc/rvc/src/lib.rs", "fn a() {}\n")]);
    std::os::unix::fs::symlink(outside.join("decoy.rs"), root.join(rel)).unwrap();
    git_add_all(&root);
    let row = ShapeBRow {
        task: "t".to_string(),
        spawn_path: "crates/vc/rvc/src/lib.rs".to_string(),
        spawn_item: "a".to_string(),
        loop_path: rel.to_string(),
        loop_item: "run".to_string(),
    };
    let err = loop_ok_for(&root)(&row).unwrap_err();
    assert!(err.contains(rel) && err.contains("not a tracked regular file"), "{err}");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn census_is_read_as_a_tracked_regular_file() {
    let outside = init_bn_repo(&[("decoy.md", "## Shape B loop sites\n")]);
    let root = init_bn_repo(&[("plan/tracing-2026-08-06/real.md", "real\n")]);
    std::os::unix::fs::symlink(outside.join("decoy.md"), root.join(CENSUS)).unwrap();
    git_add_all(&root);
    let staged = git_in(&root, &["ls-files", "-s", "--", CENSUS], "");
    assert!(staged.starts_with("120000 "), "{staged}");
    let err = census_text(&root).unwrap_err();
    assert!(err.contains(CENSUS) && err.contains("not a tracked regular file"), "{err}");
    std::fs::remove_file(root.join(CENSUS)).unwrap();
    std::fs::write(root.join(CENSUS), "census\n").unwrap();
    git_add_all(&root);
    assert_eq!(census_text(&root).unwrap(), "census\n");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn scans_refuse_a_tracked_rs_symlink() {
    let outside = init_bn_repo(&[("decoy.rs", DECOY)]);
    for (dir, list, load) in SCANS {
        let link = format!("{dir}/link.rs");
        let root = init_bn_repo(&[(&format!("{dir}/real.rs"), "fn run() {}\n")]);
        std::os::unix::fs::symlink(outside.join("decoy.rs"), root.join(&link)).unwrap();
        git_add_all(&root);
        let err = list(&root).unwrap_err();
        assert!(err.contains(&link) && err.contains("not a tracked regular file"), "{err}");
        let err = load(&root).unwrap_err();
        assert!(err.contains(&link) && err.contains("not a tracked regular file"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn scans_refuse_a_symlink_on_disk_at_a_tracked_regular_path() {
    let outside = init_bn_repo(&[("decoy.rs", DECOY)]);
    for (dir, _, load) in SCANS {
        let rel = format!("{dir}/real.rs");
        let root = init_bn_repo(&[(&rel, "fn run() {}\n")]);
        std::fs::remove_file(root.join(&rel)).unwrap();
        std::os::unix::fs::symlink(outside.join("decoy.rs"), root.join(&rel)).unwrap();
        let err = load(&root).unwrap_err();
        assert!(err.contains(&rel) && err.contains("not a tracked regular file"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn scans_refuse_a_tracked_rs_file_under_a_redirected_directory() {
    for (dir, _, load) in SCANS {
        let rel = format!("{dir}/real.rs");
        let root = init_bn_repo(&[(&rel, "fn run() {}\n")]);
        let outside = init_bn_repo(&[(&rel, DECOY)]);
        std::fs::remove_dir_all(root.join(dir)).unwrap();
        std::os::unix::fs::symlink(outside.join(dir), root.join(dir)).unwrap();
        let err = load(&root).unwrap_err();
        assert!(
            err.contains(&rel) && err.contains("does not resolve to its tracked path"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }
}

#[test]
fn census_accepts_r_hash_tokio_spawn_inside_a_macro() {
    let src = "macro_rules! m { () => { r#tokio::spawn(async {}); }; }\n";
    check_bn(&[("a.rs", "macro_rules!m")], &[("a.rs", src)]).unwrap();
    let both = "macro_rules! m { () => { r#tokio::r#spawn(async {}); }; }\n";
    check_bn(&[("a.rs", "macro_rules!m")], &[("a.rs", both)]).unwrap();
}

#[test]
fn census_accepts_r_hash_spawn_inside_a_macro() {
    let src = "macro_rules! m { () => { tokio::r#spawn(async {}); }; }\n";
    check_bn(&[("a.rs", "macro_rules!m")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_keeps_a_spawn_after_a_raw_string_cfg_decoy() {
    let src = "\
fn item() {\n\
    let _ = r#\"\n\
#[cfg(test)]\n\
mod x\n\
\"#;\n\
    tokio::spawn(async {});\n\
}\n\
";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_keeps_a_spawn_after_a_block_comment_cfg_decoy() {
    let src = "\
fn item() {\n\
    /*\n\
#[cfg(test)]\n\
mod x\n\
*/\n\
    tokio::spawn(async {});\n\
}\n\
";
    check_bn(&[("a.rs", "item")], &[("a.rs", src)]).unwrap();
}

#[test]
fn census_scans_production_code_after_the_test_module() {
    let braced = "\
fn item() {\n\
    tokio::spawn(async {});\n\
}\n\
#[cfg(test)]\n\
mod tests {\n\
    fn hidden() { tokio::spawn(async {}); }\n\
}\n\
fn after() { tokio::spawn(async {}); }\n\
";
    assert_eq!(check_bn(&[("a.rs", "item"), ("a.rs", "after")], &[("a.rs", braced)]), Ok(()));
    let err = check_bn(&[("a.rs", "item")], &[("a.rs", braced)]).unwrap_err();
    assert!(err.contains("extra") && err.contains("after"), "{err}");
    let semi = "fn item() { tokio::spawn(async {}); }\n#[cfg(test)] mod tests;\nfn after() { tokio::spawn(async {}); }\n";
    assert_eq!(check_bn(&[("a.rs", "item"), ("a.rs", "after")], &[("a.rs", semi)]), Ok(()));
}

#[test]
fn census_keeps_a_spawn_inside_a_non_test_cfg_module() {
    let unix = "\
fn item() { tokio::spawn(async {}); }\n\
#[cfg(unix)]\n\
mod p {\n\
    pub fn g() { tokio::spawn(async {}); }\n\
}\n\
";
    check_bn(&[("a.rs", "item"), ("a.rs", "p::g")], &[("a.rs", unix)]).unwrap();
    let not_test = "\
fn item() { tokio::spawn(async {}); }\n\
#[cfg(not(test))]\n\
mod p {\n\
    pub fn g() { tokio::spawn(async {}); }\n\
}\n\
";
    check_bn(&[("a.rs", "item"), ("a.rs", "p::g")], &[("a.rs", not_test)]).unwrap();
}
