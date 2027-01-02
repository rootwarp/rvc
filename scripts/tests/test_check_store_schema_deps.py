"""store-schema dependency guard, workspace pins, and the CI step.

The script allows only consensus-types, libmdbx, and thiserror as direct
normal dependencies. The check job runs the bash test and then the script.
The real-workspace case does not set CARGO_NET_OFFLINE. cargo tree --target all
needs the crates for every target.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
WORKSPACE = ROOT / "Cargo.toml"
CRATE = ROOT / "crates" / "bn" / "store-schema" / "Cargo.toml"
SCRIPT = ROOT / "scripts" / "check-store-schema-deps.sh"
BASH_TEST = ROOT / "scripts" / "tests" / "check-store-schema-deps.test.sh"
CI_STEP = (
    "bash scripts/tests/check-store-schema-deps.test.sh"
    " && bash scripts/check-store-schema-deps.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    assert "shellcheck scripts/check-store-schema-deps.sh" in text
    assert "shellcheck -x scripts/tests/check-store-schema-deps.test.sh" in text
    assert "shellcheck scripts/tests/workspace-fixture.sh" in text


def test_workspace_pins_store_schema_and_mdbx() -> None:
    text = WORKSPACE.read_text(encoding="utf-8")
    assert '"crates/bn/store-schema"' in text
    assert 'store-schema = { path = "crates/bn/store-schema", version = "1.0.0-rc.1" }' in text
    assert 'libmdbx = "=0.5.6"' in text
    assert 'mdbx-sys = "=12.13.2"' in text


def test_crate_manifest_uses_the_workspace() -> None:
    assert CRATE.is_file(), "crates/bn/store-schema/Cargo.toml is missing"
    text = CRATE.read_text(encoding="utf-8")
    assert "version.workspace = true" in text
    assert "[lints]\nworkspace = true\n" in text
    assert "consensus-types = { workspace = true }" in text
    assert "libmdbx.workspace = true" in text
    assert "thiserror.workspace = true" in text
    assert 'store-schema = { path = ".", features = ["test-hooks"] }' in text
    assert "store-schema.workspace = true" not in text


def test_script_allows_only_the_three_deps_and_stays_online() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    bash_test = BASH_TEST.read_text(encoding="utf-8")
    assert 'allowed="consensus-types libmdbx thiserror"' in script
    assert "--target all" in script
    assert "CARGO_NET_OFFLINE" not in script
    assert "CARGO_NET_OFFLINE" not in bash_test
    assert "crates/store-schema" not in script
    assert "crates/store-schema" not in bash_test
    assert 'check pass "real workspace"' in bash_test
