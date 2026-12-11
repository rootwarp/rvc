"""Store-env commits go through store_schema::txn::commit.

The scan is crates/{common,bn,tools}/*/src and bin/*/src. crates/vc stays
out: those crates call .commit() on SQLite and signer types. The check job
runs the bash test and then the script.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-stamped-commits.test.sh"
SCRIPT = ROOT / "scripts" / "check-stamped-commits.sh"
CI_STEP = (
    "bash scripts/tests/check-stamped-commits.test.sh && "
    "bash scripts/check-stamped-commits.sh"
)


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-stamped-commits.sh" in line for line in shell_lines)
    assert any("scripts/tests/check-stamped-commits.test.sh" in line for line in shell_lines)
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-stamped-commits" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_script_scans_grouped_crates_and_bin_and_skips_vc() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "crates/common/*/src crates/bn/*/src crates/tools/*/src bin/*/src" in text
    assert "crates/vc" in text
    assert "crates/bn/store-schema/src/txn.rs" in text
    assert "crates/bn/cl-chain/src" in text
    assert "for dir in crates/*/src" not in text


def test_bash_test_covers_bin_and_leaves_vc_out() -> None:
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "failed 0" in proc.stdout
    assert "a raw commit in bin/" in proc.stdout
    assert "crates/vc is outside the scan" in proc.stdout
    assert "the real repo" in proc.stdout
