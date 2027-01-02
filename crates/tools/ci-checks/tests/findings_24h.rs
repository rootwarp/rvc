//! The findings list of the 24 h runs (`testing/findings/24h-runs.toml`): each finding is fixed
//! with a regression test that exists, waived with an acceptance, or tracked by an issue.

mod common;

use common::workspace_root;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use toml::value::Datetime;
use toml::{Table, Value};

const FINDINGS: &str = "testing/findings/24h-runs.toml";
const ISSUES: &str = "https://github.com/rootwarp/rvc/issues/";
const PULLS: &str = "https://github.com/rootwarp/rvc/pull/";

const REQUIRED: &[&str] = &[
    "id",
    "run",
    "slot_range",
    "symptom",
    "root_cause",
    "status",
    "evidence",
];
/// Links that an entry of any status may have.
const OPTIONAL: &[&str] = &["issue", "pr"];

/// The fields that a status requires. No other status may have them, except `OPTIONAL`.
fn status_fields(status: &str) -> Option<&'static [&'static str]> {
    match status {
        "fixed" => Some(&["issue", "pr", "fix_commit", "test"]),
        "waived" => Some(&["risk", "owner", "revisit", "acceptance"]),
        "tracked" => Some(&["issue"]),
        _ => None,
    }
}

fn is_number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_link(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(is_number)
}

fn is_slot_range(value: &str) -> bool {
    value.split_once("..").is_some_and(|(first, last)| {
        matches!((first.parse::<u64>(), last.parse::<u64>()), (Ok(a), Ok(b)) if a <= b)
    })
}

fn is_date(value: &str) -> bool {
    value
        .parse::<Datetime>()
        .is_ok_and(|at| at.date.is_some() && at.time.is_none() && at.offset.is_none())
}

fn is_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `source` has a function `name` with a test attribute.
fn has_test(source: &str, name: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim_start).collect();
    let signature = format!("fn {name}(");
    lines.iter().enumerate().any(|(at, line)| {
        line.strip_prefix("async ")
            .unwrap_or(line)
            .starts_with(&signature)
            && lines[..at]
                .iter()
                .rev()
                .take_while(|above| above.starts_with("#[") || above.starts_with("//"))
                .any(|above| *above == "#[test]" || above.starts_with("#[tokio::test"))
    })
}

/// `<file>::<test function>`, where the file is relative to the workspace root.
fn check_test(root: &Path, value: &str) -> Result<(), String> {
    let (file, name) = value
        .split_once("::")
        .ok_or_else(|| format!("test {value:?} is not <file>::<test function>"))?;
    let source =
        fs::read_to_string(root.join(file)).map_err(|e| format!("test file {file:?}: {e}"))?;
    if has_test(&source, name) {
        Ok(())
    } else {
        Err(format!("{file} has no test function {name:?}"))
    }
}

fn check_field(root: &Path, key: &str, value: &str) -> Result<(), String> {
    let is_valid = match key {
        "slot_range" => is_slot_range(value),
        "issue" => is_link(value, ISSUES),
        "pr" => is_link(value, PULLS),
        "fix_commit" => is_commit(value),
        "revisit" => is_date(value),
        "acceptance" => value.starts_with("https://"),
        "test" => return check_test(root, value),
        _ => true,
    };
    if is_valid {
        Ok(())
    } else {
        Err(format!("invalid {key} {value:?}"))
    }
}

fn check_finding(root: &Path, finding: &Table) -> Result<(), String> {
    let status = finding.get("status").and_then(Value::as_str).unwrap_or("");
    let extra = status_fields(status).ok_or_else(|| format!("invalid status {status:?}"))?;
    for key in REQUIRED.iter().chain(extra) {
        if !finding.contains_key(*key) {
            return Err(format!("missing field {key:?}"));
        }
    }
    for (key, value) in finding {
        let known = [REQUIRED, extra, OPTIONAL].concat();
        if !known.contains(&key.as_str()) {
            return Err(format!("unknown field {key:?} for status {status:?}"));
        }
        let text = value.as_str().map(str::trim).unwrap_or("");
        if text.is_empty() {
            return Err(format!("{key:?} is not a non-empty string"));
        }
        check_field(root, key, text)?;
    }
    Ok(())
}

/// Checks the whole list and returns its ids.
fn check_findings(root: &Path, text: &str) -> Result<BTreeSet<String>, String> {
    let list: Table = toml::from_str(text).map_err(|e| e.to_string())?;
    if let Some(key) = list.keys().find(|key| *key != "finding") {
        return Err(format!("unknown top-level field {key:?}"));
    }
    let findings = list
        .get("finding")
        .and_then(Value::as_array)
        .ok_or("no [[finding]] list")?;
    let mut ids = BTreeSet::new();
    for (at, finding) in findings.iter().enumerate() {
        let finding = finding.as_table().ok_or("a finding is not a table")?;
        let id = finding.get("id").and_then(Value::as_str).unwrap_or("");
        check_finding(root, finding).map_err(|e| format!("finding {at} ({id:?}): {e}"))?;
        if !ids.insert(id.to_owned()) {
            return Err(format!("duplicate id {id:?}"));
        }
    }
    Ok(ids)
}

#[test]
fn committed_findings_are_valid() {
    let root = workspace_root();
    let text = fs::read_to_string(root.join(FINDINGS)).expect("read the findings list");
    let ids = check_findings(&root, &text).unwrap_or_else(|e| panic!("{FINDINGS}: {e}"));
    for id in [
        "hoodi-chain-state-retention",
        "hoodi-verify-snapshot-clone",
        "hoodi-chain-restore-oom",
        "hoodi-validators-follow-decode",
        "hoodi-chain-rebuild-compress-spike",
        "hoodi-chain-memory-high-stall",
        "hoodi-range-sync-sleeps-past-verdict",
        "hoodi-range-sync-fetch-per-block",
        "hoodi-root-diff-compares-nothing",
        "hoodi-store-state-read-oom",
        "hoodi-import-recount-cold-rows",
        "hoodi-import-settle-cold-rows",
        "hoodi-import-snapshot-part-delete",
        "hoodi-sampling-columns-not-subscribed",
        "hoodi-early-envelope-lost",
        "hoodi-justified-state-after-restart",
        "hoodi-sync-last-slots-one-by-one",
        "hoodi-silent-peer-holds-payload",
    ] {
        assert!(ids.contains(id), "{FINDINGS} lost the finding {id}");
    }
}

const COMMON: &str = r#"
[[finding]]
id = "a"
run = "r"
slot_range = "1..2"
symptom = "s"
root_cause = "c"
evidence = "e"
"#;
const FIXED: &str = r#"status = "fixed"
issue = "https://github.com/rootwarp/rvc/issues/1"
pr = "https://github.com/rootwarp/rvc/pull/2"
fix_commit = "0123456789abcdef0123456789abcdef01234567"
test = "crates/tools/ci-checks/tests/findings_24h.rs::committed_findings_are_valid"
"#;
const WAIVED: &str = r#"status = "waived"
risk = "r"
owner = "o"
revisit = "2027-07-01"
acceptance = "https://github.com/rootwarp/rvc/issues/1#issuecomment-1"
"#;
const TRACKED: &str = r#"status = "tracked"
issue = "https://github.com/rootwarp/rvc/issues/1"
"#;

fn check_sample(text: &str) -> Result<BTreeSet<String>, String> {
    check_findings(&workspace_root(), text)
}

#[test]
fn a_complete_entry_of_each_status_is_accepted() {
    for status in [FIXED, WAIVED, TRACKED] {
        let ids = check_sample(&format!("{COMMON}{status}")).unwrap();
        assert_eq!(ids.len(), 1, "{status}");
    }
}

#[test]
fn an_entry_without_a_required_field_is_rejected() {
    for status in [FIXED, WAIVED, TRACKED] {
        let text = format!("{COMMON}{status}");
        for line in text.lines().filter(|line| line.contains(" = ")) {
            let key = line.split(" = ").next().unwrap();
            let without = text.replace(&format!("{line}\n"), "");
            let want = match key {
                "status" => "invalid status".to_owned(),
                _ => format!("missing field {key:?}"),
            };
            let err = check_sample(&without).unwrap_err();
            assert!(err.contains(&want), "without {key}: {err}");

            let blank = text.replace(line, &format!("{key} = \" \""));
            assert!(check_sample(&blank).is_err(), "blank {key}");
        }
    }
}

#[test]
fn a_malformed_entry_is_rejected() {
    let test = "findings_24h.rs::committed_findings_are_valid";
    for (status, from, to, want) in [
        (FIXED, "\"fixed\"", "\"done\"", "invalid status"),
        (FIXED, "issue =", "isue =", "missing field \"issue\""),
        (FIXED, "pr =", "note = \"n\"\npr =", "unknown field"),
        (TRACKED, "issue =", "risk = \"r\"\nissue =", "unknown field"),
        (FIXED, "\"1..2\"", "\"2..1\"", "invalid slot_range"),
        (FIXED, "\"r\"", "1", "not a non-empty string"),
        (FIXED, "89abcdef01234567\"", "\"", "invalid fix_commit"),
        (FIXED, "\"0123", "\"g123", "invalid fix_commit"),
        (FIXED, "/pull/2", "/pull/", "invalid pr"),
        (TRACKED, "/issues/1", "/pull/1", "invalid issue"),
        (WAIVED, "2027-07-01", "later", "invalid revisit"),
        (WAIVED, "\"https://", "\"", "invalid acceptance"),
        (FIXED, test, "findings_24h.rs", "is not <file>::<test"),
        (FIXED, test, "gone.rs::a", "test file"),
        (FIXED, test, "findings_24h.rs::gone", "no test function"),
        (FIXED, test, "findings_24h.rs::is_date", "no test function"),
    ] {
        let text = format!("{COMMON}{status}");
        assert!(text.contains(from), "{from} is not in the sample");
        let err = check_sample(&text.replacen(from, to, 1)).unwrap_err();
        assert!(err.contains(want), "{from} -> {to}: {err}");
    }
}

#[test]
fn a_malformed_list_is_rejected() {
    let entry = format!("{COMMON}{TRACKED}");
    for (text, want) in [
        (format!("{entry}{entry}"), "duplicate id"),
        (format!("extra = 1\n{entry}"), "unknown top-level field"),
        (String::new(), "no [[finding]] list"),
    ] {
        let err = check_sample(&text).unwrap_err();
        assert!(err.contains(want), "{err}");
    }
}

#[test]
fn only_a_function_with_a_test_attribute_is_a_test() {
    let source = "#[test]\n// why\nfn a() {}\n\n    #[tokio::test(start_paused = true)]\n    \
        async fn b() {}\n\nfn c() {}\n// #[test]\n// fn d() {}\n";
    let found = ["a", "b", "c", "d"].map(|name| has_test(source, name));
    assert_eq!(found, [true, true, false, false]);
}
