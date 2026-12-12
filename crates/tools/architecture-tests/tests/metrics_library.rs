//! #1405: `prometheus-client` is the only metrics library of the workspace.
//!
//! The decision is in `docs/decisions/metrics-library.md`. The `prometheus` crate must not
//! return to a manifest or, through any crate, to a `Cargo.lock`. `fuzz/` and `bench/verify-ipc/`
//! are standalone workspaces with their own lockfiles, and they need not use a metrics library.

use toml::{Table, Value};

const REMOVED: &str = "prometheus";
const KEPT: &str = "prometheus-client";
const STANDALONE_WORKSPACES: [&str; 2] = ["fuzz", "bench/verify-ipc"];
const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

fn read_root(name: &str) -> Table {
    let path = rvc_architecture_tests::workspace_root().join(name);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.parse().unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Package names in each dependency table that Cargo reads: at the top level, under `workspace`
/// and under each `target`. Cargo does not read a `metadata` table.
///
/// A `package = "..."` rename gives the real package name, not the key.
fn declared_packages(manifest: &Table) -> Vec<String> {
    let table = |key| manifest.get(key).and_then(Value::as_table);
    let targets = table("target").into_iter().flatten().filter_map(|(_, target)| target.as_table());
    std::iter::once(manifest)
        .chain(table("workspace"))
        .chain(targets)
        .flat_map(|parent| DEPENDENCY_TABLES.iter().filter_map(|key| parent.get(*key)?.as_table()))
        .flatten()
        .map(|(name, spec)| spec.get("package").and_then(Value::as_str).unwrap_or(name).to_owned())
        .collect()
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
    assert_removed_library_absent(source, packages);
}

fn assert_removed_library_absent(source: &str, packages: &[String]) {
    assert!(!packages.is_empty(), "{source} names no package, so the check proves nothing");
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
fn standalone_manifests_do_not_declare_prometheus() {
    for workspace in STANDALONE_WORKSPACES {
        let source = format!("{workspace}/Cargo.toml");
        assert_removed_library_absent(&source, &declared_packages(&read_root(&source)));
    }
}

#[test]
fn standalone_lockfiles_do_not_hold_prometheus() {
    for workspace in STANDALONE_WORKSPACES {
        let source = format!("{workspace}/Cargo.lock");
        assert_removed_library_absent(&source, &locked_packages(&read_root(&source)));
    }
}

#[test]
#[should_panic(expected = "names no package")]
fn an_empty_package_list_fails_the_absence_check() {
    assert_removed_library_absent("Cargo.lock", &locked_packages(&Table::new()));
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

#[test]
fn declared_packages_reads_only_cargo_dependency_tables() {
    let manifest: Table = r#"
        [dependencies]
        normal = "1"
        [dev-dependencies]
        dev = "1"
        [build-dependencies]
        build = "1"
        [target.'cfg(unix)'.dev_dependencies]
        dev-underscore = "1"
        [target.'cfg(unix)'.build_dependencies]
        renamed = { package = "prometheus", version = "0.14" }
        [workspace.dependencies]
        shared = "1"
        [workspace.metadata.foo-dependencies]
        ignored-suffix = "1"
        [package.metadata.foo.dependencies]
        ignored-metadata = "1"
    "#
    .parse()
    .expect("manifest");
    let mut packages = declared_packages(&manifest);
    packages.sort();
    assert_eq!(packages, ["build", "dev", "dev-underscore", "normal", "prometheus", "shared"]);
}

#[test]
fn locked_packages_names_each_package_and_not_its_dependencies() {
    let lock: Table = r#"
        version = 4
        [[package]]
        name = "app"
        version = "0.1.0"
        dependencies = ["only-an-edge", "prometheus"]
        [[package]]
        name = "prometheus"
        version = "0.14.0"
        [[package]]
        name = "prometheus-client"
        version = "0.25.2"
    "#
    .parse()
    .expect("lockfile");
    assert_eq!(locked_packages(&lock), ["app", "prometheus", "prometheus-client"]);
}

#[test]
#[should_panic(expected = "names `prometheus`")]
fn a_locked_prometheus_fails_the_absence_check() {
    let lock: Table = "[[package]]\nname = \"prometheus\"".parse().expect("lockfile");
    assert_removed_library_absent("Cargo.lock", &locked_packages(&lock));
}
