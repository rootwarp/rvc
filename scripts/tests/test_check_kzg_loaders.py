"""crypto-kzg loader guard, workspace pin, and the CI step.

The script allows `KzgSettings::load_trusted_setup` only in
`crates/bn/crypto-kzg/src/setup.rs`. It rejects the other c-kzg loaders
under `crates/` and `bin/`. It also rejects blst's `portable` feature.
The check job runs the bash test and then the script.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
WORKSPACE = ROOT / "Cargo.toml"
CRATE = ROOT / "crates" / "bn" / "crypto-kzg" / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
SCRIPT = ROOT / "scripts" / "check-kzg-loaders.sh"
BASH_TEST = ROOT / "scripts" / "tests" / "check-kzg-loaders.test.sh"
CI_STEP = "bash scripts/tests/check-kzg-loaders.test.sh && bash scripts/check-kzg-loaders.sh"
ALLOWED = "crates/bn/crypto-kzg/src/setup.rs"


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    assert "shellcheck scripts/check-kzg-loaders.sh" in text
    assert "shellcheck scripts/tests/check-kzg-loaders.test.sh" in text


def test_workspace_pins_crypto_kzg_and_c_kzg() -> None:
    text = WORKSPACE.read_text(encoding="utf-8")
    assert '"crates/bn/crypto-kzg"' in text
    assert 'crypto-kzg = { path = "crates/bn/crypto-kzg", version = "1.0.0-rc.1" }' in text
    assert 'c-kzg = { version = "2.1.8", default-features = false }' in text
    assert 'trybuild = "=1.0.122"' in text
    _assert_no_portable_feature(text)


def test_crate_manifest_uses_the_workspace() -> None:
    assert CRATE.is_file(), "crates/bn/crypto-kzg/Cargo.toml is missing"
    text = CRATE.read_text(encoding="utf-8")
    assert "version.workspace = true" in text
    assert "[lints]\nworkspace = true\n" in text
    for name in ("c-kzg", "hex", "serde", "serde_json", "sha2", "thiserror", "tempfile", "trybuild"):
        assert f"{name}.workspace = true" in text, name
    _assert_no_portable_feature(text, CRATE)


def test_lockfile_has_one_c_kzg_and_no_portable_feature() -> None:
    versions = _package_versions(LOCK.read_text(encoding="utf-8"), "c-kzg")
    assert versions == ["2.1.8"], versions
    for path in (WORKSPACE, CRATE):
        _assert_no_portable_feature(path.read_text(encoding="utf-8"), path)


def test_script_and_bash_test_use_the_grouped_path_and_scan_bin() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    bash_test = BASH_TEST.read_text(encoding="utf-8")
    assert ALLOWED in script
    assert "for tree in crates bin; do" in script
    assert "crates/crypto-kzg" not in script
    assert "crates/bn/crypto-kzg" in bash_test
    assert "crates/crypto-kzg" not in bash_test
    assert "embedded settings in bin/" in bash_test
    assert "CARGO_NET_OFFLINE=true" not in bash_test


def _assert_no_portable_feature(text: str, path: Path | None = None) -> None:
    """A blst or c-kzg dependency line must not turn on the portable feature.

    Comments may name the feature. The check skips those lines.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "portable" in stripped and ("blst" in stripped or "c-kzg" in stripped):
            where = path or WORKSPACE
            raise AssertionError(f"{where}: {line}")


def _package_versions(lock: str, name: str) -> list[str]:
    versions: list[str] = []
    current: str | None = None
    for line in lock.splitlines():
        if line == "[[package]]":
            current = None
            continue
        if line.startswith("name = "):
            current = line.split("=", 1)[1].strip().strip('"')
            continue
        if current == name and line.startswith("version = "):
            versions.append(line.split("=", 1)[1].strip().strip('"'))
            current = None
    return versions
