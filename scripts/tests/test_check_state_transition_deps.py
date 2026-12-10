"""state-transition links no blst.

Fixture cases are path-only and offline. The real workspace runs in the check
job, with `cargo tree --target all` and without CARGO_NET_OFFLINE. The Coverage
job caches host-target crates only, so an offline real-workspace run cannot
resolve every target.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
BASH_TEST = ROOT / "scripts" / "tests" / "check-state-transition-deps.test.sh"
SCRIPT = ROOT / "scripts" / "check-state-transition-deps.sh"
CI_STEP = (
    "bash scripts/tests/check-state-transition-deps.test.sh && "
    "bash scripts/check-state-transition-deps.sh"
)


def test_ci_runs_the_guard_without_forcing_offline() -> None:
    text = CI.read_text(encoding="utf-8")
    assert CI_STEP in text
    shell_lines = [line.strip() for line in text.splitlines() if "shellcheck " in line]
    assert any("scripts/check-state-transition-deps.sh" in line for line in shell_lines)
    assert any(
        "scripts/tests/check-state-transition-deps.test.sh" in line for line in shell_lines
    )
    run_lines = [
        line.strip()
        for line in text.splitlines()
        if "check-state-transition-deps" in line and line.strip().startswith("run:")
    ]
    assert run_lines == [f"run: {CI_STEP}"]
    assert "CARGO_NET_OFFLINE" not in run_lines[0]


def test_bash_fixtures_reject_blst_without_the_real_workspace() -> None:
    env = {
        **os.environ,
        "CARGO_NET_OFFLINE": "true",
        "STATE_TRANSITION_DEPS_SKIP_REAL": "1",
    }
    proc = subprocess.run(
        ["bash", str(BASH_TEST)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "real workspace" not in proc.stdout
    assert "9 passed, 0 failed" in proc.stdout


def test_script_checks_normal_build_and_dev_edges_on_every_target() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "-e normal,build,dev --all-features --target all" in text
    assert "grep -E '^blst v'" in text
    assert 'package=state-transition' in text
