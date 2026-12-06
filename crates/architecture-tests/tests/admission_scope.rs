//! Production signer call sites install an admission scope.
//!
//! A new `self.signer.sign_*` in the validator client, block service, or
//! builder service must sit in the same block as `under_admission`,
//! `with_beacon_admission`, or `BeaconAdmission::unbound`. Whitespace and
//! newlines do not matter. A marker in another function, or in a nested block
//! that has already closed, does not cover the call. A previous call in the
//! same block does not cover the next one. Voluntary exit does not require an
//! admission scope: the signed message is the exit epoch and validator index.
//! The keymanager may still read the index from a beacon node. Trait bridges
//! in `traits.rs` only forward the call.
//!
//! `BeaconAdmission::unbound` is a scope that never revokes. Production code
//! may name it only in `crates/signer-server/src`, the process with no beacon
//! node, and at its definition in `crates/signer/src/lib.rs`. The one
//! exception is builder registration in `crates/builder/src/service.rs`: its
//! message is local config, and the scope must wrap exactly
//! `self.signer.sign_builder_registration(`. Any `::unbound` path counts, so a
//! type alias or `Self::unbound` is found too. Code after the bottom
//! `#[cfg(test)] mod tests` of a file is not production code.

use std::path::{Path, PathBuf};

const SIGN_METHODS: &[&str] = &[
    "sign_execution_payload_envelope_root",
    "sign_sync_committee_selection_proof",
    "sign_electra_aggregate_and_proof",
    "sign_aggregate_and_proof_root",
    "sign_contribution_and_proof",
    "sign_sync_committee_message",
    "sign_proposer_preferences",
    "sign_builder_request_auth",
    "sign_builder_registration",
    "sign_aggregate_and_proof",
    "sign_payload_attestation",
    "sign_randao_reveal",
    "sign_selection_proof",
    "sign_block_header",
    "sign_attestation",
    "sign_block",
];

const SCOPE_MARKERS: &[&str] =
    &["under_admission", "with_beacon_admission", "BeaconAdmission::unbound"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
            if name == "target" || name.starts_with('.') || name == "tests" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_cfg_test_attr(trimmed: &str) -> bool {
    let t = trimmed.trim_end_matches(',').trim();
    if !(t.starts_with("#[cfg(") || t.starts_with("#![cfg(")) {
        return false;
    }
    let inner_start = t.find('(').map(|index| index + 1).unwrap_or(0);
    let inner_end = t.rfind(')').unwrap_or(t.len());
    if inner_start >= inner_end {
        return false;
    }
    t[inner_start..inner_end]
        .split(|c: char| c == ',' || c == '(' || c == ')' || c.is_whitespace())
        .any(|token| token == "test")
}

/// Bottom `#[cfg(test)] mod tests`, not a mid-file `#[cfg(test)]` field.
fn tests_module_line(src: &str) -> Option<usize> {
    let lines: Vec<&str> = src.lines().collect();
    lines.iter().enumerate().find_map(|(index, line)| {
        let trimmed = line.trim();
        if trimmed != "mod tests {" && trimmed != "mod tests{" {
            return None;
        }
        let start = index.saturating_sub(4);
        lines[start..index].iter().any(|prev| is_cfg_test_attr(prev.trim())).then_some(index + 1)
    })
}

/// Code with comments and whitespace removed. Each kept byte maps back to `src`.
fn compact_code(src: &str) -> (String, Vec<usize>) {
    let mut out = String::new();
    let mut at = Vec::new();
    let mut chars = src.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        if ch == '/' {
            if matches!(chars.peek(), Some((_, '/'))) {
                for (_, next) in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
                continue;
            }
            if matches!(chars.peek(), Some((_, '*'))) {
                chars.next();
                while let Some((_, next)) = chars.next() {
                    if next == '*' && matches!(chars.peek(), Some((_, '/'))) {
                        chars.next();
                        break;
                    }
                }
                continue;
            }
        }
        if ch.is_whitespace() {
            continue;
        }
        out.push(ch);
        at.push(index);
    }
    (out, at)
}

fn line_of(src: &str, byte: usize) -> usize {
    src[..byte].bytes().filter(|b| *b == b'\n').count() + 1
}

fn skip_string(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut index = start + 1;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            index += 2;
            continue;
        }
        if bytes[index] == b'"' {
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

fn skip_line_comment(src: &str, start: usize) -> usize {
    src[start..].find('\n').map(|offset| start + offset).unwrap_or(src.len())
}

fn skip_block_comment(src: &str, start: usize) -> usize {
    src[start + 2..].find("*/").map(|offset| start + 2 + offset + 2).unwrap_or(src.len())
}

/// `{` of the block that directly contains `call_at`.
fn enclosing_brace(src: &str, call_at: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut index = 0;
    let mut stack = Vec::new();
    while index < call_at {
        if bytes[index] == b'"' {
            index = skip_string(src, index);
            continue;
        }
        if bytes[index] == b'/' && index + 1 < call_at && bytes[index + 1] == b'/' {
            index = skip_line_comment(src, index);
            continue;
        }
        if bytes[index] == b'/' && index + 1 < call_at && bytes[index + 1] == b'*' {
            index = skip_block_comment(src, index);
            continue;
        }
        match bytes[index] {
            b'{' => stack.push(index),
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
        index += 1;
    }
    stack.pop()
}

fn ends_with_sign_call(buf: &str) -> bool {
    SIGN_METHODS.iter().any(|method| buf.ends_with(&format!("self.signer.{method}(")))
}

/// Scope marker at this block's depth, after the previous `self.signer.sign_*` there.
fn scope_governs_call(src: &str, open_brace: usize, call_at: usize) -> bool {
    let bytes = src.as_bytes();
    let mut index = open_brace + 1;
    let mut depth = 1i32;
    let mut buf = String::new();
    while index < call_at && depth > 0 {
        if bytes[index] == b'"' {
            index = skip_string(src, index);
            continue;
        }
        if bytes[index] == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'/' {
            index = skip_line_comment(src, index);
            continue;
        }
        if bytes[index] == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'*' {
            index = skip_block_comment(src, index);
            continue;
        }
        match bytes[index] {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ if depth == 1 && !bytes[index].is_ascii_whitespace() => {
                buf.push(bytes[index] as char);
                if ends_with_sign_call(&buf) {
                    buf.clear();
                }
            }
            _ => {}
        }
        index += 1;
    }
    SCOPE_MARKERS.iter().any(|marker| buf.contains(marker))
}

fn sign_calls(compact: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    let mut from = 0;
    while from < compact.len() {
        let Some(rel) = compact[from..].find("self.signer.") else {
            break;
        };
        let at = from + rel;
        let after = at + "self.signer.".len();
        let method = SIGN_METHODS.iter().copied().find(|method| {
            compact[after..].starts_with(method) && compact[after + method.len()..].starts_with('(')
        });
        let Some(method) = method else {
            from = after;
            continue;
        };
        hits.push((at, method));
        from = after + method.len() + 1;
    }
    hits
}

fn unsigned_sites(rel: &str, src: &str) -> Vec<String> {
    if rel.ends_with("/traits.rs") {
        return Vec::new();
    }
    let cutoff = tests_module_line(src);
    let (compact, bytes) = compact_code(src);
    let mut misses = Vec::new();
    for (at, method) in sign_calls(&compact) {
        let byte = bytes[at];
        let line_no = line_of(src, byte);
        if cutoff.is_some_and(|cutoff| line_no >= cutoff) {
            break;
        }
        let Some(open) = enclosing_brace(src, byte) else {
            misses.push(format!("{rel}:{line_no} .{method}( has no admission scope"));
            continue;
        };
        if scope_governs_call(src, open, byte) {
            continue;
        }
        misses.push(format!("{rel}:{line_no} .{method}( has no admission scope"));
    }
    misses
}

#[test]
fn production_signer_calls_install_an_admission_scope() {
    let root = workspace_root();
    let mut files = Vec::new();
    for rel in ["crates/builder/src", "crates/block-service/src", "crates/rvc/src"] {
        collect_rs(&root.join(rel), &mut files);
    }
    let mut misses = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        misses.extend(unsigned_sites(&rel, &src));
    }
    assert!(
        misses.is_empty(),
        "signer call without under_admission, with_beacon_admission, or BeaconAdmission::unbound:\n{}",
        misses.join("\n")
    );
}

#[test]
fn multiline_call_needs_a_marker_in_its_own_block() {
    let src = r#"
        fn earlier() {
            under_admission(self.signer.sign_block(&header, pubkey, &schedule, &root));
        }
        fn sign_two() {
            {
                let _closed = "under_admission";
            }
            signer::with_beacon_admission(
                signer::BeaconAdmission::unbound(),
                self
                    .signer
                    .sign_builder_registration(&registration, &pk, fork),
            );
            match self
                .signer
                .sign_proposer_preferences(&prefs, &pk, &schedule, &root)
            {
                Ok(_) => {}
                Err(_) => {}
            }
        }
    "#;
    let misses = unsigned_sites("crates/builder/src/service.rs", src);
    assert!(misses.iter().any(|miss| miss.contains("sign_proposer_preferences")), "{misses:?}");
    assert!(!misses.iter().any(|miss| miss.contains("sign_builder_registration")), "{misses:?}");
    assert!(!misses.iter().any(|miss| miss.contains("sign_block")), "{misses:?}");
}

const UNBOUND_ALLOWED_DIRS: &[&str] = &["crates/signer-server/src/"];
const UNBOUND_DEFINITION: &str = "pubfnunbound()";
const UNBOUND_DEFINITION_FILE: &str = "crates/signer/src/lib.rs";
const UNBOUND_REGISTRATION_FILE: &str = "crates/builder/src/service.rs";
const UNBOUND_REGISTRATION_SCOPE: &str = "::unbound(),self.signer.sign_builder_registration(";

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The identifier that ends just before byte `at`.
fn ident_before(bytes: &[u8], at: usize) -> &[u8] {
    let start = bytes[..at].iter().rposition(|byte| !is_ident_byte(*byte)).map_or(0, |i| i + 1);
    &bytes[start..at]
}

/// Bytes of a char escape after its backslash: `\n`, `\x7f`, `\u{1F600}`.
fn char_escape_len(after: &[u8]) -> Option<usize> {
    match after.first()? {
        b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => Some(1),
        b'x' => after.get(1..3)?.iter().all(u8::is_ascii_hexdigit).then_some(3),
        b'u' => {
            if after.get(1) != Some(&b'{') {
                return None;
            }
            let digits = after[2..].iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
            ((1..=6).contains(&digits) && after.get(2 + digits) == Some(&b'}'))
                .then_some(3 + digits)
        }
        _ => None,
    }
}

/// `src` with each comment, string literal and char literal replaced by
/// spaces. Newlines stay, so a byte offset and a line number are the same as
/// in `src`. It knows plain, byte and C strings (`"…"`, `b"…"`, `c"…"`), their
/// raw forms (`r#"…"#`, `br`, `cr`), raw identifiers, char and byte literals,
/// lifetimes, and line and nested block comments. Any other literal form, and
/// any unterminated comment or literal, is an error: the caller fails closed.
fn mask_comments_and_literals(src: &str) -> Result<Vec<u8>, String> {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut index = 0;
    while index < bytes.len() {
        let rest = &bytes[index..];
        let prev_ident = index > 0 && is_ident_byte(bytes[index - 1]);
        if rest.starts_with(b"//") {
            let end = src[index..].find('\n').map_or(bytes.len(), |offset| index + offset);
            blank(&mut out, index, end);
            index = end;
        } else if rest.starts_with(b"/*") {
            let mut depth = 0usize;
            let mut at = index;
            loop {
                if at + 1 >= bytes.len() {
                    return Err(format!("unterminated block comment at byte {index}"));
                }
                if bytes[at..].starts_with(b"/*") {
                    depth += 1;
                    at += 2;
                } else if bytes[at..].starts_with(b"*/") {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    at += 1;
                }
            }
            blank(&mut out, index, at);
            index = at;
        } else if !prev_ident && [&b"r"[..], b"br", b"cr"].iter().any(|p| rest.starts_with(p)) {
            let prefix = if rest[0] == b'r' { 1 } else { 2 };
            let mut at = index + prefix;
            let hashes = bytes[at..].iter().take_while(|byte| **byte == b'#').count();
            at += hashes;
            match bytes.get(at) {
                Some(b'"') => {}
                // `r#ident`, a raw identifier.
                Some(next) if prefix == 1 && hashes == 1 && is_ident_byte(*next) => {
                    index = at;
                    continue;
                }
                // An identifier that starts with `r`, `br` or `cr`.
                _ if hashes == 0 => {
                    index += 1;
                    continue;
                }
                _ => return Err(format!("unknown raw literal form at byte {index}")),
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let Some(offset) = src[at + 1..].find(&close) else {
                return Err(format!("unterminated raw string at byte {index}"));
            };
            let end = at + 1 + offset + close.len();
            blank(&mut out, index, end);
            index = end;
        } else if rest[0] == b'"' {
            let prefix = ident_before(bytes, index);
            if !(prefix.is_empty() || prefix == b"b" || prefix == b"c") {
                return Err(format!("unknown string prefix at byte {index}"));
            }
            if index > 0 && bytes[index - 1] == b'#' {
                return Err(format!("unknown raw literal form at byte {index}"));
            }
            let mut at = index + 1;
            loop {
                match bytes.get(at) {
                    None => return Err(format!("unterminated string at byte {index}")),
                    Some(b'\\') => at += 2,
                    Some(b'"') => break,
                    Some(_) => at += 1,
                }
            }
            blank(&mut out, index, at + 1);
            index = at + 1;
        } else if rest[0] == b'\'' {
            let prefix = ident_before(bytes, index);
            if !(prefix.is_empty() || prefix == b"b") {
                return Err(format!("unknown char prefix at byte {index}"));
            }
            if rest.get(1) == Some(&b'\\') {
                let Some(escape) = char_escape_len(&rest[2..]) else {
                    return Err(format!("unknown char escape at byte {index}"));
                };
                if rest.get(2 + escape) != Some(&b'\'') {
                    return Err(format!("unterminated char literal at byte {index}"));
                }
                let end = index + 2 + escape + 1;
                blank(&mut out, index, end);
                index = end;
                continue;
            }
            let Some(next) = src[index + 1..].chars().next() else {
                return Err(format!("unterminated char literal at byte {index}"));
            };
            let width = next.len_utf8();
            if bytes.get(index + 1 + width) == Some(&b'\'') {
                blank(&mut out, index, index + width + 2);
                index += width + 2;
            } else if prefix.is_empty() && (next.is_alphabetic() || next == '_') {
                // A lifetime or a label.
                index += 1;
            } else {
                return Err(format!("unknown char literal form at byte {index}"));
            }
        } else {
            index += 1;
        }
    }
    Ok(out)
}

/// The code bytes from `from` on, without whitespace, up to `len` bytes.
fn compact_from(code: &[u8], from: usize, len: usize) -> Vec<u8> {
    code[from..].iter().copied().filter(|byte| !byte.is_ascii_whitespace()).take(len).collect()
}

/// Production `::unbound` paths of `rel`, outside the allowed directories.
fn unbound_sites(rel: &str, src: &str) -> Vec<String> {
    if UNBOUND_ALLOWED_DIRS.iter().any(|dir| rel.starts_with(dir)) {
        return Vec::new();
    }
    let code = match mask_comments_and_literals(src) {
        Ok(code) => code,
        Err(reason) => return vec![format!("{rel}: cannot parse ({reason}); fails closed")],
    };
    // Literals and comments are blanked byte for byte, so the masked text
    // is valid UTF-8 with the same lines.
    let cutoff = tests_module_line(&String::from_utf8_lossy(&code));
    let mut sites = Vec::new();
    let mut at = 0;
    while at + 1 < code.len() {
        if &code[at..at + 2] != b"::" {
            at += 1;
            continue;
        }
        let path_at = at;
        at += 2;
        let mut name = at;
        while code.get(name).is_some_and(u8::is_ascii_whitespace) {
            name += 1;
        }
        let named = code[name..].starts_with(b"unbound")
            && !code.get(name + "unbound".len()).copied().is_some_and(is_ident_byte);
        if !named {
            continue;
        }
        let line_no = line_of(src, path_at);
        if cutoff.is_some_and(|cutoff| line_no >= cutoff) {
            break;
        }
        let scope = UNBOUND_REGISTRATION_SCOPE.as_bytes();
        if rel == UNBOUND_REGISTRATION_FILE && compact_from(&code, path_at, scope.len()) == scope {
            continue;
        }
        sites.push(format!("{rel}:{line_no} names BeaconAdmission::unbound"));
    }
    let definition = UNBOUND_DEFINITION.as_bytes();
    let has_definition = compact_from(&code, 0, code.len())
        .windows(definition.len())
        .any(|window| window == definition);
    if rel == UNBOUND_DEFINITION_FILE && !has_definition {
        sites.push(format!("{rel}: the definition of BeaconAdmission::unbound moved"));
    }
    sites
}

#[test]
fn unbound_admission_is_named_only_in_the_signer_server() {
    let root = workspace_root();
    let mut files = Vec::new();
    for parent in ["crates", "bin"] {
        let Ok(entries) = std::fs::read_dir(root.join(parent)) else {
            continue;
        };
        for entry in entries.flatten() {
            collect_rs(&entry.path().join("src"), &mut files);
        }
    }
    assert!(
        files.iter().any(|path| path.ends_with("crates/signer-server/src/sign_plan.rs")),
        "the scan must reach the signer server"
    );
    let mut sites = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        sites.extend(unbound_sites(&rel, &src));
    }
    assert!(
        sites.is_empty(),
        "BeaconAdmission::unbound never revokes; only the signer server may use it:\n{}",
        sites.join("\n")
    );
}

#[test]
fn unbound_scan_finds_aliases_and_skips_comments_and_tests() {
    let src = r#"
        // BeaconAdmission::unbound() in a comment does not count.
        fn direct() {
            signer::with_beacon_admission(signer::BeaconAdmission::unbound(), fut);
        }
        fn aliased() {
            let scope = Scope :: unbound ();
            let made = None.unwrap_or_else(Scope::unbound);
            let gate = InflightGate::unbounded();
        }
        #[cfg(test)]
        mod tests {
            fn fixture() {
                let _ = BeaconAdmission::unbound();
            }
        }
    "#;
    let sites = unbound_sites("crates/rvc/src/example.rs", src);
    assert_eq!(sites.len(), 3, "{sites:?}");
    assert!(unbound_sites("crates/signer-server/src/sign_plan.rs", src).is_empty());
    let moved = unbound_sites(UNBOUND_DEFINITION_FILE, "fn other() {}");
    assert_eq!(moved.len(), 1, "{moved:?}");

    let registration = r#"
        fn sign_registration() {
            signer::with_beacon_admission(
                signer::BeaconAdmission::unbound(),
                self.signer.sign_builder_registration(&registration, &pk, fork),
            );
        }
        fn sign_preferences() {
            signer::with_beacon_admission(
                signer::BeaconAdmission::unbound(),
                self.signer.sign_proposer_preferences(&prefs, &pk, &schedule, &root),
            );
        }
    "#;
    let sites = unbound_sites(UNBOUND_REGISTRATION_FILE, registration);
    assert_eq!(sites.len(), 1, "only builder registration is the exception: {sites:?}");
    assert_eq!(
        unbound_sites("crates/builder/src/other.rs", registration).len(),
        2,
        "the exception holds only in the builder service file"
    );
}

/// Byte offsets stay right after non-ASCII text, so a production use just
/// above the tests module is still found.
#[test]
fn unbound_scan_keeps_byte_offsets_after_non_ascii_text() {
    let wide = format!(
        "fn production() {{\n    let note = \"{}\";\n    let scope = signer::BeaconAdmission::unbound();\n}}\n#[cfg(test)]\nmod tests {{\n}}\n",
        "\u{2014}".repeat(40)
    );
    let sites = unbound_sites("crates/rvc/src/wide.rs", &wide);
    assert_eq!(sites, vec!["crates/rvc/src/wide.rs:3 names BeaconAdmission::unbound"]);
}

/// A string or char literal that looks like a comment does not hide a
/// production use, and a literal that holds `::unbound` is not a use.
#[test]
fn unbound_scan_reads_string_and_char_literals() {
    let literals = r##"
        fn production<'a>(url: &'a str) {
            let url = "http://x"; let a = Scope::unbound();
            let open = "/*"; let b = Scope::unbound();
            let quote = '"'; let c = Scope::unbound();
            let text = "::unbound"; let raw = r#"::unbound "#;
            let escaped = "\"::unbound"; let byte = b'\'';
        }
    "##;
    let sites = unbound_sites("crates/rvc/src/literals.rs", literals);
    assert_eq!(sites.len(), 3, "the three calls count, the literals do not: {sites:?}");
}

/// A shape the scan cannot read fails closed.
#[test]
fn unbound_scan_fails_closed_on_an_unterminated_literal() {
    for broken in ["fn f() { let s = \"open; }", "fn f() { /* open }", "fn f() { r#\"open\" }"] {
        let sites = unbound_sites("crates/rvc/src/broken.rs", broken);
        assert!(
            sites.iter().any(|site| site.contains("cannot parse")),
            "{broken:?} must fail closed: {sites:?}"
        );
    }
}

/// An escaped quote char literal ends at its own closing quote, so the
/// tokens after it are read as code.
#[test]
fn unbound_scan_reads_escaped_char_literals() {
    let src = "fn production() {\n    foo!('\\'','\\\"'); let a = Scope::unbound(); let b = \"x\";\n    let c = b'\\''; let d = Scope::unbound(); let e = '\\u{1F600}';\n}\n";
    let sites = unbound_sites("crates/rvc/src/chars.rs", src);
    assert_eq!(sites.len(), 2, "both calls count: {sites:?}");
}

/// A raw C string is a raw literal: a backslash in it is no escape.
#[test]
fn unbound_scan_reads_raw_c_strings() {
    let src = "fn production() {\n    let s = cr#\"\\\"#; let a = Scope::unbound(); let b = \"x\";\n    let t = c\"y\"; let u = cr\"\\\"; let c = Scope::unbound();\n}\n";
    let sites = unbound_sites("crates/rvc/src/cstr.rs", src);
    assert_eq!(sites.len(), 2, "both calls count: {sites:?}");
}

/// Text inside a literal or a comment that looks like the tests module does
/// not end the production code.
#[test]
fn unbound_scan_finds_the_tests_module_in_code_only() {
    let src = "fn production() {\n    let doc = r#\"\n#[cfg(test)]\nmod tests {\n\"#;\n    /*\n#[cfg(test)]\nmod tests {\n*/\n    let a = Scope::unbound();\n}\n#[cfg(test)]\nmod tests {\n    fn fixture() { let _ = Scope::unbound(); }\n}\n";
    let sites = unbound_sites("crates/rvc/src/module.rs", src);
    assert_eq!(sites, vec!["crates/rvc/src/module.rs:10 names BeaconAdmission::unbound"]);
}

/// A literal form that the scan does not know fails closed.
#[test]
fn unbound_scan_fails_closed_on_an_unknown_literal_form() {
    for unknown in [
        "fn f() { let s = z\"x\"; }",
        "fn f() { let s = zr#\"x\"#; }",
        "fn f() { let c = '\\q'; }",
        "fn f() { let c = ' '; let d = ' ; }",
        "fn f() { let c = '\\u{zz}'; }",
    ] {
        let sites = unbound_sites("crates/rvc/src/unknown.rs", unknown);
        assert!(
            sites.iter().any(|site| site.contains("cannot parse")),
            "{unknown:?} must fail closed: {sites:?}"
        );
    }
}
