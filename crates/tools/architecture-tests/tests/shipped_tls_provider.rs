//! #632: the shipped validator-client binaries link one rustls provider, `ring`.
//!
//! rustls resolves its default provider only when exactly one provider is
//! compiled in, and panics otherwise. The `gcp-secret` feature of `rvc-bin`
//! also compiles `aws-lc-rs`, and so does `libp2p-quic` in the beacon node. A
//! ban in `deny.toml` applies to the whole workspace graph, so it cannot refuse
//! `aws-lc-rs` for one binary. This test reads the graph of each image build.
//!
//! `docs/running-guide.md`, "TLS crypto provider", tells operators which builds
//! have the second provider. Change it together with the lists below.

use std::collections::BTreeSet;
use std::process::Command;

use rvc_architecture_tests::workspace_root;

/// The package and the features of each `cargo build` in `Dockerfile` that must
/// not compile `aws-lc-rs`. The features are those that
/// `scripts/docker-cargo-features.sh` allows.
const RING_ONLY: [(&str, &str); 5] = [
    ("rvc-bin", ""),
    ("rvc-bin", "gcp-trace"),
    ("rvc-signer-bin", ""),
    ("rvc-signer-bin", "dvt"),
    ("rvc-keygen", ""),
];

/// The builds that compile both providers: google-cloud enables `aws-lc-rs`.
const BOTH_PROVIDERS: [(&str, &str); 2] =
    [("rvc-bin", "gcp-secret"), ("rvc-bin", "gcp-trace gcp-secret")];

/// The names of the crates that a release build of `package` compiles.
fn linked_crates(package: &str, features: &str) -> BTreeSet<String> {
    let output = Command::new("cargo")
        .args(["tree", "--locked", "-e", "normal,build", "--prefix", "none"])
        .args(["-p", package, "--features", features])
        .current_dir(workspace_root())
        .output()
        .expect("cargo tree must run; cargo must be on PATH");
    assert!(
        output.status.success(),
        "cargo tree -p {package} --features {features:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    crate_names(&String::from_utf8_lossy(&output.stdout))
}

fn crate_names(tree: &str) -> BTreeSet<String> {
    tree.lines().filter_map(|line| line.split_whitespace().next()).map(str::to_string).collect()
}

/// The crates of `aws-lc` in `crates`: `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`.
fn aws_lc(crates: &BTreeSet<String>) -> Vec<&str> {
    crates.iter().map(String::as_str).filter(|name| name.starts_with("aws-lc-")).collect()
}

#[test]
fn shipped_binaries_link_only_the_ring_provider() {
    for (package, features) in RING_ONLY {
        let crates = linked_crates(package, features);
        assert!(crates.contains(package), "{package} {features:?}: the tree names its root");
        assert!(crates.contains("ring"), "{package} {features:?}: ring is not in the tree");
        assert_eq!(
            aws_lc(&crates),
            Vec::<&str>::new(),
            "{package} {features:?} compiles a second rustls provider. Find the crate with \
             `cargo tree --locked -p {package} --features '{features}' -i aws-lc-rs` and set \
             default-features = false on it, with the `ring` feature"
        );
    }
}

/// The check above sees `aws-lc-rs` when a build has it.
#[test]
fn gcp_secret_builds_link_both_providers() {
    for (package, features) in BOTH_PROVIDERS {
        let crates = linked_crates(package, features);
        assert!(crates.contains("ring"), "{package} {features:?}: ring is not in the tree");
        assert!(
            aws_lc(&crates).contains(&"aws-lc-rs"),
            "{package} {features:?} no longer compiles aws-lc-rs: move it to RING_ONLY and \
             update docs/running-guide.md"
        );
    }
}

#[test]
fn running_guide_names_the_provider_of_each_build() {
    let guide = std::fs::read_to_string(workspace_root().join("docs/running-guide.md"))
        .expect("read docs/running-guide.md");
    let section = guide
        .split("\n## TLS crypto provider\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("docs/running-guide.md must have the section \"TLS crypto provider\"");
    for needle in ["`ring`", "`aws-lc-rs`", "`gcp-secret`", "process-global"] {
        assert!(section.contains(needle), "the section must name {needle}");
    }
}
