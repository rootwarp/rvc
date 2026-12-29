"""mdbx_chk is built from the pinned libmdbx sources and run on written envs.

The check job builds mdbx_chk, then runs the bash test and the env script.
Do not set CARGO_NET_OFFLINE. cargo metadata --locked reads the lockfile.
-lrt is linked on Linux. macOS has clock_gettime in libc.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
SCRIPT = ROOT / "scripts" / "mdbx-chk-envs.sh"
BUILD = ROOT / "scripts" / "build-mdbx-chk.sh"
CI_BUILD = "bash scripts/build-mdbx-chk.sh"
CI_STEP = "bash scripts/tests/mdbx-chk-envs.test.sh && bash scripts/mdbx-chk-envs.sh"


def test_ci_builds_mdbx_chk_then_checks_envs() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_BUILD in text
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/build-mdbx-chk.sh" in line for line in shell_lines)
    assert any("scripts/mdbx-chk-envs.sh" in line for line in shell_lines)
    assert any("scripts/tests/mdbx-chk-envs.test.sh" in line for line in shell_lines)
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "mdbx" in line and line.strip().startswith("run:")
    ]
    assert f"run: {CI_BUILD}" in run_lines
    assert f"run: {CI_STEP}" in run_lines
    assert all("CARGO_NET_OFFLINE" not in line for line in run_lines)


def test_ci_runs_the_reader_list_with_mdbx_chk() -> None:
    text = CI.read_text(encoding="utf-8")
    assert "MDBX_CHK: ${{ github.workspace }}/target/mdbx-chk/mdbx_chk" in text
    assert (
        "cargo test -p cl-store --lib --locked -- "
        "--exact reader::tests::registered_in_reader_list --nocapture 2>&1 | "
        "tee target/reader-list.log"
    ) in text
    assert 'grep -F "the reader table lists cl-store\'s pid" target/reader-list.log' in text


def test_ci_checks_the_env_of_a_killed_writer() -> None:
    text = CI.read_text(encoding="utf-8")
    assert (
        "cargo test -p cl-store --lib --locked -- "
        "--exact reader::tests::a_crashed_env_opens_again_and_checks_clean --nocapture 2>&1 | "
        "tee target/crashed-env.log"
    ) in text
    assert 'grep -F "mdbx_chk finds the crashed env clean" target/crashed-env.log' in text


def test_scripts_use_the_grouped_fill_example_and_linux_lrt() -> None:
    envs = SCRIPT.read_text(encoding="utf-8")
    build = BUILD.read_text(encoding="utf-8")
    assert "crates/bn/cl-chain-columns/examples/fill_env.rs" in envs
    assert "crates/cl-chain-columns" not in envs
    assert '[[ "$(uname -s)" == Linux ]]' in build
    assert "libs+=(-lrt)" in build
    assert "CARGO_NET_OFFLINE" not in build
    assert "CARGO_NET_OFFLINE" not in envs


def test_bash_test_builds_the_pinned_tools_and_rejects_a_corrupt_env() -> None:
    proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "tests" / "mdbx-chk-envs.test.sh")],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "failed 0" in proc.stdout
