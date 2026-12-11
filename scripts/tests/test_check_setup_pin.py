"""cl-verify is the only production caller of load_pinned.

The call lives in crates/bn/cl-verify/src/kzg.rs and passes
BETA4_MAINNET_SHA256. The script scans crates/ and bin/, and it skips
crypto-kzg, spec-tests, and tests/. The check job runs the bash test and
then the script. Do not set CARGO_NET_OFFLINE.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "scripts" / "check-setup-pin.sh"
BASH_TEST = ROOT / "scripts" / "tests" / "check-setup-pin.test.sh"
CI_STEP = "bash scripts/tests/check-setup-pin.test.sh && bash scripts/check-setup-pin.sh"
CALLER = "crates/bn/cl-verify/src/kzg.rs"


def test_ci_runs_the_bash_test_the_script_and_shellcheck() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    assert "shellcheck scripts/check-setup-pin.sh" in text
    assert "shellcheck scripts/tests/check-setup-pin.test.sh" in text
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-setup-pin" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_script_and_bash_test_use_the_grouped_path_and_scan_bin() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    bash_test = BASH_TEST.read_text(encoding="utf-8")
    assert CALLER in script
    assert "for tree in crates bin; do" in script
    assert "crates/bn/crypto-kzg" in script
    assert "crates/tools/spec-tests" in script
    assert "crates/cl-verify" not in script
    assert "crates/crypto-kzg" not in script
    assert "crates/bn/cl-verify" in bash_test
    assert "crates/bn/crypto-kzg" in bash_test
    assert "crates/tools/spec-tests" in bash_test
    assert "a caller in bin/" in bash_test
    assert "crates/cl-verify" not in bash_test
    assert "crates/crypto-kzg" not in bash_test
    assert "CARGO_NET_OFFLINE=true" not in bash_test
