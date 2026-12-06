//! The source-tree gitleaks allow for the running-guide sample is one path plus
//! one exact secret. A line target is not set, so a secret beside `verify=false`
//! stays visible.
//!
//! The gate parses `.gitleaks.toml` as TOML, so a quoted, escaped, dotted or
//! inline key is checked as gitleaks reads it. Viper folds keys to lowercase.
//! The gate rejects a non-ASCII key, because Go folds some of those keys to an
//! ASCII key (`İ` to `i`), and folds the other keys in ASCII. It does not load
//! the allowlists that `useDefault` merges in from the default rules.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use toml::{Table, Value};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Return the keys of `table` in ASCII lowercase, as Viper reads them.
fn folded<'a>(
    table: &'a Table,
    at: &str,
    problems: &mut Vec<String>,
) -> BTreeMap<String, &'a Value> {
    let mut out = BTreeMap::new();
    for (key, value) in table {
        if !key.is_ascii() {
            problems.push(format!("{at}: non-ASCII key {key:?}"));
            continue;
        }
        let low = key.to_ascii_lowercase();
        if low == "regextarget" {
            problems.push(format!("{at}: regex-target key {key}"));
        }
        if out.insert(low, value).is_some() {
            problems.push(format!("{at}: case-only duplicate key {key}"));
        }
    }
    out
}

/// Fold the keys of each table in `value`, at each depth.
fn walk(value: &Value, at: &str, problems: &mut Vec<String>) {
    match value {
        Value::Table(table) => {
            folded(table, at, problems);
            for (key, item) in table {
                walk(item, &format!("{at}.{key}"), problems);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                walk(item, &format!("{at}[{index}]"), problems);
            }
        }
        _ => {}
    }
}

fn config_problems(text: &str) -> Vec<String> {
    let document: Table = match text.parse() {
        Ok(document) => document,
        Err(err) => return vec![format!("not TOML: {err}")],
    };
    let mut problems = Vec::new();
    walk(&Value::Table(document.clone()), "", &mut problems);
    // `walk` already reported the key problems of each table.
    let mut seen = Vec::new();
    let top = folded(&document, "", &mut seen);
    if top.contains_key("allowlists") {
        problems.push("a top-level [[allowlists]] array is a second global allowlist".to_string());
    }
    if !matches!(top.get("allowlist"), Some(Value::Table(_))) {
        problems.push("the global [allowlist] must be one table".to_string());
    }
    let Some(Value::Array(rules)) = top.get("rules") else {
        problems.push("rules must be an array of tables".to_string());
        return problems;
    };
    for (rule_index, rule) in rules.iter().enumerate() {
        let Value::Table(rule) = rule else {
            problems.push(format!("rules[{rule_index}] is not a table"));
            continue;
        };
        let rule = folded(rule, "", &mut seen);
        if rule.contains_key("allowlist") {
            problems.push(format!(
                "rules[{rule_index}]: [rules.allowlist] with [[rules.allowlists]] is a load error \
                 in gitleaks 8.21.2, and alone it is not checked here"
            ));
        }
        let entries = match rule.get("allowlists") {
            Some(Value::Array(entries)) if !entries.is_empty() => entries,
            _ => {
                problems.push(format!("rules[{rule_index}] needs [[rules.allowlists]]"));
                continue;
            }
        };
        for (entry_index, entry) in entries.iter().enumerate() {
            let at = format!("rules[{rule_index}].allowlists[{entry_index}]");
            let Value::Table(entry) = entry else {
                problems.push(format!("{at} is not a table"));
                continue;
            };
            let entry = folded(entry, "", &mut seen);
            match entry.get("condition") {
                Some(Value::String(condition)) if condition.eq_ignore_ascii_case("AND") => {}
                other => problems.push(format!("{at}: condition must be AND, got {other:?}")),
            }
        }
    }
    problems
}

#[test]
fn test_gitleaks_allow_is_path_scoped_and_false_lines_stay_scanned() {
    let root = workspace_root();
    let config = std::fs::read_to_string(root.join(".gitleaks.toml")).expect("gitleaks config");
    assert_eq!(config_problems(&config), Vec::<String>::new());
    assert!(
        !config.to_ascii_lowercase().contains("gitleaks:allow"),
        "the config prose must not embed the inline allow token"
    );
    assert!(config.contains("condition = \"AND\""));
    assert!(config.contains("docs/running-guide"));
    assert!(config.contains("^0x97f1d3a731\\.\\.\\.db22c6bb$"));

    let gitleaks = std::env::var("GITLEAKS_BIN").unwrap_or_else(|_| "gitleaks".to_string());
    let present = Command::new(&gitleaks).arg("version").output().is_ok();
    if !present {
        assert!(
            std::env::var_os("REQUIRE_GITLEAKS").is_none(),
            "REQUIRE_GITLEAKS is set but {gitleaks} is not runnable"
        );
        return;
    }

    let script = root.join("scripts/gitleaks_verify_false_canary.sh");
    let output =
        Command::new(&script).env("GITLEAKS_BIN", &gitleaks).output().expect("run gitleaks canary");
    assert!(
        output.status.success(),
        "canary failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

const VALID: &str = r#"
[extend]
useDefault = true

[allowlist]
paths = ['''(^|/)target/''']

[[rules]]
id = "generic-api-key"

[[rules.allowlists]]
condition = "AND"
paths = ['''^a\.rs$''']
regexes = ['''^abc$''']
"#;

const AND_LINE: &str = "condition = \"AND\"\n";

fn with_condition(line: &str) -> String {
    VALID.replace(AND_LINE, line)
}

#[test]
fn test_config_problems_accepts_the_valid_shape() {
    assert_eq!(config_problems(VALID), Vec::<String>::new());
    assert_eq!(config_problems(&with_condition("condition = \"and\"\n")), Vec::<String>::new());
}

#[test]
fn test_config_problems_rejects_each_condition_that_is_not_and() {
    for line in [
        "condition=\"OR\"\n",
        "condition = \"||\"\n",
        "condition = \"&&\"\n",
        "condition = \"\"\n",
        "",
        "\"condition\" = \"OR\"\n",
        "'condition' = 'OR'\n",
        "\"cond\\u0069tion\" = \"OR\"\n",
        "condition = \"AND \"\n",
        "condition = 1\n",
    ] {
        let problems = config_problems(&with_condition(line));
        assert!(
            problems.iter().any(|problem| problem.contains("condition must be AND")),
            "{line:?}: {problems:?}"
        );
    }
}

#[test]
fn test_config_problems_rejects_a_second_spelling_of_condition() {
    // `toml::Table` sorts its keys, so the problem names one of the two spellings.
    let problems = config_problems(&with_condition("condition = \"AND\"\nCondition = \"OR\"\n"));
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with(".rules[0].allowlists[0]: case-only duplicate key "));
}

#[test]
fn test_config_problems_rejects_an_inline_or_dotted_or_condition() {
    let inline = "rules = [{ id = \"generic-api-key\", allowlists = [{ condition = \"OR\", \
                  paths = ['''^a$'''], regexes = ['''^b$'''] }] }]\n\
                  [extend]\nuseDefault = true\n[allowlist]\npaths = ['''(^|/)target/''']\n";
    let dotted = "[extend]\nuseDefault = true\n[allowlist]\npaths = ['''(^|/)target/''']\n\
                  [[rules]]\nid = \"generic-api-key\"\nallowlists = [{ condition.x = \"AND\" }]\n";
    for text in [inline, dotted] {
        let problems = config_problems(text);
        assert!(
            problems.iter().any(|problem| problem.contains("condition must be AND")),
            "{text}: {problems:?}"
        );
    }
}

#[test]
fn test_config_problems_rejects_a_regex_target_key_in_each_spelling() {
    for key in ["regexTarget", "REGEXTARGET", "\"regex\\u0054arget\"", "'regextarget'"] {
        let problems = config_problems(&with_condition(&format!("{AND_LINE}{key} = \"line\"\n")));
        assert!(
            problems.iter().any(|problem| problem.contains("regex-target key")),
            "{key}: {problems:?}"
        );
    }
}

#[test]
fn test_config_problems_rejects_a_second_global_allowlist() {
    let cases = [
        ("[Allowlist]\npaths = ['''.*''']\n", "case-only duplicate key "),
        ("[\"allowl\\u0130st\"]\npaths = ['''.*''']\n", "non-ASCII key"),
        ("[[allowlists]]\npaths = ['''.*''']\n", "top-level [[allowlists]]"),
    ];
    for (extra, message) in cases {
        let problems = config_problems(&format!("{VALID}\n{extra}"));
        assert!(problems.iter().any(|problem| problem.contains(message)), "{extra}: {problems:?}");
    }
}

#[test]
fn test_config_problems_rejects_a_singular_rule_allowlist() {
    let problems = config_problems(&format!("{VALID}\n[rules.allowlist]\npaths = ['''.*''']\n"));
    assert!(
        problems.iter().any(|problem| problem.contains("is a load error in gitleaks 8.21.2")),
        "{problems:?}"
    );
}
