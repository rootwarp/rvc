//! `scripts/check-release-kzg-pin.sh` runs on the release binary in `release.yml`. This test runs
//! it on the binary of this build, so that a changed flag, network file or log line fails here.

use std::path::Path;
use std::process::Command;

#[test]
fn release_kzg_pin_check_passes_on_this_binary() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let out = Command::new("bash")
        .arg(root.join("scripts/check-release-kzg-pin.sh"))
        .arg(env!("CARGO_BIN_EXE_cl-verify"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
