"""cl-chain links crypto-bls/aggregate only.

Fixture cases are path-only. The last case checks this workspace with
cargo tree --target all. Do not set CARGO_NET_OFFLINE. The check job runs
the bash test and then the script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-cl-chain-features.test.sh"
SCRIPT = ROOT / "scripts" / "check-cl-chain-features.sh"
CI_STEP = (
    "bash scripts/tests/check-cl-chain-features.test.sh && "
    "bash scripts/check-cl-chain-features.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-cl-chain-features.sh" in line for line in shell_lines)
    assert any(
        line.startswith("shellcheck -x ") and "check-cl-chain-features.test.sh" in line
        for line in shell_lines
    )
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-cl-chain-features" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_script_reads_the_resolved_feature_set() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'package=cl-chain' in text
    assert "--all-features --target all" in text
    assert "CARGO_NET_OFFLINE" not in text


def test_bash_test_accepts_aggregate_and_rejects_verify() -> None:
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "failed 0" in proc.stdout or "0 failed" in proc.stdout
    assert "real workspace" in proc.stdout
