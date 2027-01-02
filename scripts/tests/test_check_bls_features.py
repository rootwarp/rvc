"""crypto-bls feature guard, workspace pins, and the compile-fail CI step.

The script allows only spec-tests to enable crypto-bls/test-vectors.
The check job runs the script and the aggregate-only compile-fail test.
The lockfile keeps one blst. No manifest enables the portable feature.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
WORKSPACE = ROOT / "Cargo.toml"
CRATE = ROOT / "crates" / "common" / "crypto-bls" / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
COMPILE_FAIL = (
    "cargo test -p crypto-bls --no-default-features --features aggregate "
    "--test compile_fail --locked"
)


def test_ci_runs_the_feature_script_and_the_compile_fail_gate() -> None:
    text = CI.read_text(encoding="utf-8")
    assert "bash scripts/check-bls-features.sh" in text
    assert COMPILE_FAIL in text
    assert "shellcheck scripts/check-dep-cycles.sh scripts/check-bls-features.sh" in text


def test_workspace_pins_the_crate_blst_getrandom_and_trybuild() -> None:
    text = WORKSPACE.read_text(encoding="utf-8")
    assert '"crates/common/crypto-bls"' in text
    assert 'crypto-bls = { path = "crates/common/crypto-bls", version = "1.0.0-rc.1" }' in text
    assert 'blst = "0.3.17"' in text
    assert 'getrandom = "0.3"' in text
    assert 'trybuild = "=1.0.122"' in text
    _assert_no_portable_feature(text)


def test_crate_manifest_uses_the_workspace() -> None:
    assert CRATE.is_file(), "crates/common/crypto-bls/Cargo.toml is missing"
    text = CRATE.read_text(encoding="utf-8")
    assert "version.workspace = true" in text
    assert "[lints]\nworkspace = true\n" in text
    for name in ("blst", "thiserror", "hex", "tempfile", "trybuild"):
        assert f"{name}.workspace = true" in text, name
    assert "getrandom = { workspace = true, optional = true }" in text


def test_lockfile_has_one_blst_and_no_portable_feature() -> None:
    versions = _package_versions(LOCK.read_text(encoding="utf-8"), "blst")
    assert versions == ["0.3.17"], versions
    for path in ROOT.rglob("Cargo.toml"):
        if "target" in path.parts:
            continue
        _assert_no_portable_feature(path.read_text(encoding="utf-8"), path)


def _assert_no_portable_feature(text: str, path: Path | None = None) -> None:
    """A blst dependency line must not turn on the portable feature.

    Comments may name the feature. The check skips those lines.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "blst" in stripped and "portable" in stripped:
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
