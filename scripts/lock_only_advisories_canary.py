#!/usr/bin/env python3
"""Prove that check_lock_only_advisories.py fails when a feature compiles a lock-only crate.

The canary copies the manifests and sources of the workspace. The check must
pass on the copy. Then each probe adds a dependency to one member, with the
optional feature that compiles an ignored crate, and the check must fail.
"""

from __future__ import annotations

import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import check_lock_only_advisories as check

COPIED = ("Cargo.lock", "Cargo.toml", "*/Cargo.toml", "*.rs")
MEMBER = Path("bin/rvc/Cargo.toml")


@dataclass(frozen=True)
class Probe:
    """A dependency feature that brings `crate` into the build graph."""

    crate: str
    package: str
    version: str
    feature: str

    def manifest(self) -> str:
        return (
            "\n[dependencies.lock-only-probe]\n"
            f'package = "{self.package}"\n'
            f'version = "{self.version}"\n'
            "default-features = false\n"
            f'features = ["{self.feature}"]\n'
        )


PROBES = (
    Probe("heapless", "vsss-rs", "5.3", "serde"),
    Probe("heapless", "vsss-rs", "5.3", "elliptic-curve-tools"),
    Probe("chrono", "serde_with", "3", "chrono"),
    Probe("derivative", "ruint", "1", "ark-ff"),
    Probe("derivative", "ruint", "1", "ark-ff-04"),
)


def copy_workspace(target: Path) -> None:
    files = subprocess.run(
        ["git", "ls-files", "-z", "--", *COPIED],
        cwd=check.ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    for name in filter(None, files.split("\0")):
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(check.ROOT / name, target / name)


def update_lock(
    workspace: Path,
    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> None:
    """Add the probe to Cargo.lock. Use the network only if the local cargo cache is not enough."""
    command = ["cargo", "update", "--workspace", "--quiet"]
    offline = run([*command, "--offline"], cwd=workspace, check=False, capture_output=True)
    if offline.returncode != 0:
        run(command, cwd=workspace, check=True)


def run_check(workspace: Path) -> tuple[int, str]:
    """Run the check on `workspace`. Return its exit code and its stderr."""

    def run(args, **kwargs):
        return subprocess.run(args, **{**kwargs, "cwd": workspace})

    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
        code = check.main(run=run)
    return code, stderr.getvalue()


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        copy_workspace(workspace)
        code, stderr = run_check(workspace)
        if code != 0:
            failures.append(f"the check must pass on the unchanged workspace:\n{stderr}")
        manifest, lock = workspace / MEMBER, workspace / "Cargo.lock"
        clean = manifest.read_text(), lock.read_text()
        for probe in PROBES:
            manifest.write_text(clean[0] + probe.manifest())
            lock.write_text(clean[1])
            update_lock(workspace)
            code, stderr = run_check(workspace)
            name = f"{probe.package}/{probe.feature}"
            if code != 1 or f"error: {probe.crate} " not in stderr:
                failures.append(f"{name}: no failure for {probe.crate} (exit {code}):\n{stderr}")
            else:
                print(f"{name}: the check fails for {probe.crate}")
    for failure in failures:
        print(f"error: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
