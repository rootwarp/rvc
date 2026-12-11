"""state-transition/testing stays a dev-dependency.

Fixture cases are path-only. The last case and the script check this workspace
with `cargo metadata --locked --no-deps`. Do not set CARGO_NET_OFFLINE. The
check job runs the bash test and then the script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-stf-testing.test.sh"
SCRIPT = ROOT / "scripts" / "check-stf-testing.sh"
CI_STEP = "bash scripts/tests/check-stf-testing.test.sh && bash scripts/check-stf-testing.sh"


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-stf-testing.sh" in line for line in shell_lines)
    assert any("scripts/tests/check-stf-testing.test.sh" in line for line in shell_lines)
    assert any(
        line.startswith("shellcheck -x ") and "check-stf-testing.test.sh" in line
        for line in shell_lines
    )
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-stf-testing" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_bash_test_accepts_only_dev_dependencies() -> None:
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "19 passed, 0 failed" in proc.stdout
    assert "real workspace" in proc.stdout


def test_script_checks_the_testing_feature_of_the_named_package() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'package=${2:-state-transition}' in text
    assert 'FEATURE = sys.argv[1], sys.argv[2], "testing"' in text
    assert 'metadata --locked --no-deps --format-version 1' in text
    assert "CARGO_NET_OFFLINE" not in text
