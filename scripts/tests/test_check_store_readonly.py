"""cl-store never opens the store env for write.

The bash test uses fixture trees, then checks this workspace.
The check job runs the bash test and then the script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-store-readonly.test.sh"
SCRIPT = ROOT / "scripts" / "check-store-readonly.sh"
CI_STEP = (
    "bash scripts/tests/check-store-readonly.test.sh && "
    "bash scripts/check-store-readonly.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any(line == "shellcheck scripts/check-store-readonly.sh" for line in shell_lines)
    assert any(
        line == "shellcheck scripts/tests/check-store-readonly.test.sh" for line in shell_lines
    )
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-store-readonly" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]


def test_script_scans_the_grouped_crate() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "dir=crates/bn/cl-store" in text
    assert "crates/cl-store" not in text


def test_bash_test_accepts_a_reader_and_rejects_a_writer() -> None:
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "failed 0" in proc.stdout
    assert "the real repo" in proc.stdout
