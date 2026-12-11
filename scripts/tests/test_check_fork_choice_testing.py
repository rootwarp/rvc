"""fork-choice/testing stays a dev-dependency.

The script is the state-transition guard with the package name fork-choice.
Fixture cases are path-only. The last case checks this workspace. Do not set
CARGO_NET_OFFLINE. The check job runs the bash test and then the script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-fork-choice-testing.test.sh"
SCRIPT = ROOT / "scripts" / "check-fork-choice-testing.sh"
CI_STEP = (
    "bash scripts/tests/check-fork-choice-testing.test.sh && "
    "bash scripts/check-fork-choice-testing.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-fork-choice-testing.sh" in line for line in shell_lines)
    assert any("scripts/tests/check-fork-choice-testing.test.sh" in line for line in shell_lines)
    assert any(
        line.startswith("shellcheck -x ") and "check-fork-choice-testing.test.sh" in line
        for line in shell_lines
    )
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-fork-choice-testing" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_script_delegates_to_the_state_transition_guard() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'exec bash "$here/check-stf-testing.sh"' in text
    assert '"${1:-$here/../Cargo.toml}" fork-choice' in text
    assert "CARGO_NET_OFFLINE" not in text


def test_bash_test_accepts_only_dev_dependencies() -> None:
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "21 passed, 0 failed" in proc.stdout
    assert "real workspace" in proc.stdout
