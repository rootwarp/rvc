//! #1405: `prometheus-client` is the only metrics library of the workspace.
//!
//! The decision is in `docs/decisions/metrics-library.md`. The `prometheus` crate must not
//! return to the root manifest or, through any crate, to `Cargo.lock`.

use toml::{Table, Value};

const REMOVED: &str = "prometheus";
const KEPT: &str = "prometheus-client";

fn read_root(name: &str) -> Table {
    let path = rvc_architecture_tests::workspace_root().join(name);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.parse().unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Package names in every `*dependencies` table of a manifest, at any depth.
///
/// A `package = "..."` rename gives the real package name, not the key.
fn declared_packages(table: &Table) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value) in table {
        let Some(inner) = value.as_table() else { continue };
        if key.ends_with("dependencies") {
            out.extend(inner.iter().map(|(name, spec)| {
                spec.get("package").and_then(Value::as_str).unwrap_or(name).to_owned()
            }));
        } else {
            out.extend(declared_packages(inner));
        }
    }
    out
}

fn locked_packages(lock: &Table) -> Vec<String> {
    lock.get("package")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|package| package.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect()
}

fn assert_single_metrics_library(source: &str, packages: &[String]) {
    assert!(
        packages.iter().any(|name| name == KEPT),
        "{source} must name `{KEPT}`, the one metrics library"
    );
    assert!(
        !packages.iter().any(|name| name == REMOVED),
        "{source} names `{REMOVED}`; use `{KEPT}` through `common-metrics` \
         (docs/decisions/metrics-library.md)"
    );
}

#[test]
fn root_manifest_declares_only_prometheus_client() {
    assert_single_metrics_library("Cargo.toml", &declared_packages(&read_root("Cargo.toml")));
}

#[test]
fn lockfile_holds_only_prometheus_client() {
    assert_single_metrics_library("Cargo.lock", &locked_packages(&read_root("Cargo.lock")));
}

#[test]
fn declared_packages_sees_each_table_and_a_rename() {
    let manifest: Table = r#"
        [workspace.dependencies]
        prometheus-client = "0.25.1"
        old-metrics = { package = "prometheus", version = "0.14" }
        [target.'cfg(unix)'.dev-dependencies]
        libc = "0.2"
    "#
    .parse()
    .expect("manifest");
    let mut packages = declared_packages(&manifest);
    packages.sort();
    assert_eq!(packages, ["libc", "prometheus", "prometheus-client"]);
}
