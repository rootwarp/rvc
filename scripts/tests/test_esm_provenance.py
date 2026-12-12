"""Tests for the eth-swarm crate copy and the provenance check.

The copy script reads ``refs/esm/eth-swarm`` and writes ``crates/<group>/<crate>``.
The check script reads ``Migrated-From`` trailers in ``<base>..HEAD`` and compares
those trees with the same commit. A missing ref must fetch the pinned commit.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MIGRATE = ROOT / "scripts" / "esm" / "migrate-crate.sh"
CHECK = ROOT / "scripts" / "esm" / "check-provenance.sh"
CI = ROOT / ".github" / "workflows" / "ci.yml"
REAL_GIT = subprocess.check_output(["bash", "-lc", "command -v git"], text=True).strip()
PIN = "a0b8f2571410cac670fd2057ac356a7f05b3a688"
GITHUB_REMOTE = "https://github.com/rootwarp/eth-swarm"
# GitHub rejects `git fetch <url> a0b8f25`. The fetch ref is the full pin.
FETCH_REF = PIN
NODE_KEY_FILES = {
    "crates/node-key/Cargo.toml": b'[package]\nname = "node-key"\n',
    "crates/node-key/src/lib.rs": b"pub fn node_key() {}\n",
    "crates/node-key/tests/credential_acl.rs": b"fn acl() {}\n",
    "crates/node-key/tests/log_capture.rs": b"fn logs() {}\n",
}

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        [REAL_GIT, "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    return proc.stdout.decode()


def write_files(repo: Path, files: dict[str, bytes], executable: set[str] | None = None) -> None:
    for rel, data in files.items():
        dest = repo / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        if executable and rel in executable:
            dest.chmod(dest.stat().st_mode | stat.S_IXUSR)


def commit(
    repo: Path,
    message: str,
    files: dict[str, bytes] | None = None,
    executable: set[str] | None = None,
    gitlinks: dict[str, str] | None = None,
) -> str:
    write_files(repo, files or {}, executable)
    git(repo, "add", "-A")
    for path, target in (gitlinks or {}).items():
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{target},{path}")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD").strip()


def init_repo(path: Path) -> str:
    path.mkdir()
    git(path, "init", "-q", "-b", "develop")
    return commit(path, "base", {"README.md": b"base\n"})


def source_fixture(tmp: Path) -> tuple[Path, str, str]:
    """Return a local source repo, its pin, and a different commit.

    The commits exist only in this repo. The test does not read
    ``origin/develop`` or ``refs/esm/eth-swarm`` from the rvc checkout.
    """
    source = tmp / "eth-swarm"
    source.mkdir()
    git(source, "init", "-q", "-b", "develop")
    other = commit(source, "other", {"README.md": b"other\n"})
    pin = commit(source, "pin", NODE_KEY_FILES)
    return source, pin, other


def commit_source(
    repo: Path,
    files: dict[str, bytes],
    executable: set[str] | None = None,
    gitlinks: dict[str, str] | None = None,
) -> str:
    git(repo, "checkout", "-q", "-b", "source-tree")
    sha = commit(repo, "source", files, executable, gitlinks)
    git(repo, "checkout", "-q", "develop")
    git(repo, "update-ref", "refs/esm/eth-swarm", sha)
    return sha


def run(
    script: Path, repo: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(script), *args],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV, **(env or {})},
    )


def pin_env(sha: str, **extra: str) -> dict[str, str]:
    return {"ESM_ETH_SWARM_SHA": sha, **extra}


def trailer(sha: str, path: str) -> str:
    return f"Migrated-From: rootwarp/eth-swarm@{sha[:7]} {path}"


def parse_report(stdout: str) -> dict[str, object]:
    lines = stdout.splitlines()
    header: dict[str, object] = {}
    index = 0
    for key in ("verbatim", "adapted", "new", "adapted-lines"):
        label, value = lines[index].split(": ", 1)
        assert label == key, stdout
        header[key] = int(value)
        index += 1
    current: str | None = None
    sections: dict[str, list[str]] = {}
    for line in lines[index:]:
        if line.endswith(":") and not line.startswith(" "):
            current = line[:-1]
            sections[current] = []
            continue
        assert current is not None, stdout
        sections[current].append(line)
    header.update(sections)
    return header


def fetch_wrapper(
    tmp: Path,
    *,
    deny: bool = False,
    instead: Path | None = None,
    instead_ref: str = "",
) -> tuple[Path, dict[str, str]]:
    """Return a PATH shim that records ``git fetch`` and can avoid the network."""
    log = tmp / "fetch.log"
    bindir = tmp / "bin"
    bindir.mkdir()
    script = bindir / "git"
    instead_q = str(instead) if instead else ""
    script.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
real={REAL_GIT!r}
if [[ "$1" == fetch ]]; then
  printf '%s\\n' "$@" >> {str(log)!r}
  if [[ {1 if deny else 0} == 1 ]]; then
    echo "fetch denied" >&2
    exit 99
  fi
  if [[ "$2" == {GITHUB_REMOTE!r} && "$3" == {FETCH_REF!r} ]]; then
    exec "$real" fetch {instead_q!r} {instead_ref!r}
  fi
  if [[ "$2" == https://* ]]; then
    echo "unexpected fetch: $2 $3" >&2
    exit 99
  fi
fi
exec "$real" "$@"
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    env = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}"}
    return log, env


def fetch_records(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    lines = log.read_text(encoding="utf-8").splitlines()
    assert len(lines) % 3 == 0, lines
    return [lines[index : index + 3] for index in range(0, len(lines), 3)]


def test_default_fetch_uses_the_full_pin() -> None:
    text = (ROOT / "scripts" / "esm" / "lib.sh").read_text(encoding="utf-8")
    assert f"${{ESM_ETH_SWARM_FETCH_REF:-{PIN}}}" in text
    assert f"${{ESM_ETH_SWARM_REMOTE:-{GITHUB_REMOTE}}}" in text
    assert ":-a0b8f25}" not in text


def test_migrate_copies_the_tree_and_prints_the_trailer(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    blob = b"\x00\x01\x02"
    tool = b"#!/bin/sh\necho ok\n"
    sha = commit_source(
        repo,
        {
            "crates/demo/src/lib.rs": b"alpha\n",
            "crates/demo/bin/run": tool,
            "crates/demo/data.bin": blob,
        },
        executable={"crates/demo/bin/run"},
    )
    proc = run(MIGRATE, repo, "demo", "bn", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == f"{trailer(sha, 'crates/demo')}\n"
    copied = repo / "crates/bn/demo/src/lib.rs"
    binary = repo / "crates/bn/demo/data.bin"
    run_path = repo / "crates/bn/demo/bin/run"
    assert copied.is_file()
    assert binary.is_file()
    assert run_path.is_file()
    assert copied.read_bytes() == b"alpha\n"
    assert binary.read_bytes() == blob
    assert run_path.read_bytes() == tool
    assert run_path.stat().st_mode & stat.S_IXUSR

    parent = git(repo, "rev-parse", "HEAD").strip()
    message = f"copy demo\n\n{proc.stdout}"
    commit(repo, message)
    check = run(CHECK, repo, parent, env=pin_env(sha))
    assert check.returncode == 0, check.stderr
    report = parse_report(check.stdout)
    assert report["verbatim"] == 3
    assert report["adapted"] == 0
    assert report["new"] == 0
    assert report["adapted-lines"] == 0
    assert report["verbatim-files"] == [
        "crates/bn/demo/bin/run",
        "crates/bn/demo/data.bin",
        "crates/bn/demo/src/lib.rs",
    ]

    (repo / "crates/bn/demo/src/lib.rs").write_bytes(b"dirty\n")
    again = run(CHECK, repo, parent, env=pin_env(sha))
    assert again.returncode == 0, again.stderr
    assert parse_report(again.stdout)["verbatim"] == 3


@pytest.mark.parametrize("group", ["common", "bn", "vc", "tools"])
def test_migrate_accepts_each_group(tmp_path: Path, group: str) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    proc = run(MIGRATE, repo, "demo", group, env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    copied = repo / "crates" / group / "demo" / "src" / "lib.rs"
    assert copied.is_file()
    assert copied.read_bytes() == b"alpha\n"
    assert proc.stdout == f"{trailer(sha, 'crates/demo')}\n"


@pytest.mark.parametrize(
    ("crate", "group"),
    [
        ("../demo", "bn"),
        ("a/b", "bn"),
        (".hidden", "bn"),
        ("demo", "other"),
        ("demo", "crates"),
    ],
)
def test_migrate_rejects_a_bad_crate_or_group(tmp_path: Path, crate: str, group: str) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    proc = run(MIGRATE, repo, crate, group, env=pin_env(sha))
    assert proc.returncode == 2, proc.stderr
    assert not (repo / "crates" / "bn" / "demo").exists()
    assert proc.stdout == ""


def test_migrate_rejects_the_wrong_number_of_arguments(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    proc = run(MIGRATE, repo)
    assert proc.returncode == 2, proc.stderr
    assert "usage:" in proc.stderr
    assert proc.stdout == ""


def test_migrate_rejects_a_missing_crate_and_an_existing_destination(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    missing = run(MIGRATE, repo, "absent", "bn", env=pin_env(sha))
    assert missing.returncode == 1, missing.stderr
    assert "absent" in missing.stderr

    dest = repo / "crates" / "bn" / "demo" / "src" / "lib.rs"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"keep\n")
    clash = run(MIGRATE, repo, "demo", "bn", env=pin_env(sha))
    assert clash.returncode == 1, clash.stderr
    assert dest.read_bytes() == b"keep\n"


def test_migrate_does_not_fetch_when_the_ref_exists(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    log, env = fetch_wrapper(tmp_path, deny=True)
    proc = run(MIGRATE, repo, "demo", "bn", env={**pin_env(sha), **env})
    assert proc.returncode == 0, proc.stderr
    assert fetch_records(log) == []


def test_migrate_fetches_the_pinned_commit_when_the_ref_is_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    source, pin, _other = source_fixture(tmp_path)
    log, env = fetch_wrapper(tmp_path, instead=source, instead_ref=pin)
    proc = run(
        MIGRATE,
        repo,
        "node-key",
        "tools",
        env={**env, "ESM_ETH_SWARM_SHA": pin},
    )
    assert proc.returncode == 0, proc.stderr
    assert fetch_records(log) == [["fetch", GITHUB_REMOTE, FETCH_REF]]
    assert proc.stdout == f"Migrated-From: rootwarp/eth-swarm@{pin[:7]} crates/node-key\n"
    copied = repo / "crates" / "tools" / "node-key" / "src" / "lib.rs"
    assert copied.is_file()
    assert copied.read_bytes() == NODE_KEY_FILES["crates/node-key/src/lib.rs"]
    assert git(repo, "rev-parse", "refs/esm/eth-swarm").strip() == pin


def test_fetch_rejects_a_commit_that_is_not_the_pin(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    source, _pin, other = source_fixture(tmp_path)
    log, env = fetch_wrapper(tmp_path, instead=source, instead_ref=other)
    proc = run(MIGRATE, repo, "node-key", "tools", env=env)
    assert proc.returncode == 1, proc.stderr
    assert PIN in proc.stderr
    assert fetch_records(log) == [["fetch", GITHUB_REMOTE, FETCH_REF]]
    refused = subprocess.run(
        [REAL_GIT, "-C", str(repo), "rev-parse", "--verify", "--quiet", "refs/esm/eth-swarm"],
        check=False,
        capture_output=True,
        env={**os.environ, **GIT_ENV},
    )
    assert refused.returncode != 0


def test_resolve_rejects_a_ref_that_is_not_the_pin(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base = init_repo(repo)
    git(repo, "update-ref", "refs/esm/eth-swarm", base)
    log, env = fetch_wrapper(tmp_path, deny=True)
    proc = run(MIGRATE, repo, "demo", "bn", env=env)
    assert proc.returncode == 1, proc.stderr
    assert "points at" in proc.stderr
    assert base in proc.stderr
    assert fetch_records(log) == []


def test_check_splits_verbatim_adapted_new_and_deleted_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(
        repo,
        {
            "crates/demo/src/lib.rs": b"alpha\nbeta\n",
            "crates/demo/src/keep.rs": b"keep\n",
            "crates/demo/data.bin": b"\x00\x01",
            "crates/demo/src/gone.rs": b"one\ntwo\nthree\nfour\n",
        },
    )
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(
        repo,
        {
            "crates/bn/demo/src/lib.rs": b"alpha\nbeta2\ngamma\n",
            "crates/bn/demo/src/keep.rs": b"keep\n",
            "crates/bn/demo/data.bin": b"\x00\x01",
            "crates/bn/demo/src/extra.rs": b"new\n",
        },
    )
    message = "adapt demo\n\n" + trailer(sha, "crates/demo") + "\n"
    commit(repo, message)
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == (
        "verbatim: 2\n"
        "adapted: 2\n"
        "new: 1\n"
        "adapted-lines: 7\n"
        "verbatim-files:\n"
        "crates/bn/demo/data.bin\n"
        "crates/bn/demo/src/keep.rs\n"
        "adapted-files:\n"
        "crates/bn/demo/src/gone.rs\n"
        "crates/bn/demo/src/lib.rs\n"
        "new-files:\n"
        "crates/bn/demo/src/extra.rs\n"
        "unclassified-files:\n"
    )


def test_new_file_lines_do_not_count_as_adapted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(
        repo,
        {
            "crates/bn/demo/src/lib.rs": b"alpha\n",
            "crates/bn/demo/src/extra.rs": b"line\n" * 100,
        },
    )
    commit(repo, "add a file\n\n" + trailer(sha, "crates/demo") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["new"] == 1
    assert report["adapted-lines"] == 0
    assert report["verbatim"] == 1


def test_binary_byte_change_is_adapted_and_adds_no_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(
        repo,
        {
            "crates/demo/data.bin": b"\x00\x01",
            "crates/demo/old.bin": b"\x00\xff",
        },
    )
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(
        repo,
        {
            "crates/bn/demo/data.bin": b"\x00\x02",
            "crates/bn/demo/extra.txt": b"new\n",
        },
    )
    commit(repo, "bytes\n\n" + trailer(sha, "crates/demo") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["adapted-lines"] == 0
    assert report["adapted-files"] == [
        "crates/bn/demo/data.bin",
        "crates/bn/demo/old.bin",
    ]
    assert report["new-files"] == ["crates/bn/demo/extra.txt"]
    assert report["verbatim-files"] == []


def test_mode_only_change_is_adapted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"crates/bn/demo/src/lib.rs": b"alpha\n"}, executable={"crates/bn/demo/src/lib.rs"})
    commit(repo, "mode\n\n" + trailer(sha, "crates/demo") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["adapted"] == 1
    assert report["adapted-lines"] == 0
    assert report["verbatim"] == 0
    assert report["adapted-files"] == ["crates/bn/demo/src/lib.rs"]


def _migration_of_n_lines(tmp_path: Path, count: int) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    init_repo(repo)
    body = b"a\n" * count
    sha = commit_source(repo, {"crates/demo/src/lib.rs": body, "crates/demo/src/keep.rs": b"k\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"crates/bn/demo/src/keep.rs": b"k\n"})
    commit(repo, "drop lines\n\n" + trailer(sha, "crates/demo") + "\n")
    return run(CHECK, repo, "develop", env=pin_env(sha))


def test_adapted_lines_at_1800_pass(tmp_path: Path) -> None:
    proc = _migration_of_n_lines(tmp_path, 1800)
    assert proc.returncode == 0, proc.stderr
    assert parse_report(proc.stdout)["adapted-lines"] == 1800


def test_adapted_lines_above_1800_fail(tmp_path: Path) -> None:
    proc = _migration_of_n_lines(tmp_path, 1801)
    assert proc.returncode == 1, proc.stderr
    assert parse_report(proc.stdout)["adapted-lines"] == 1801
    assert "1800" in proc.stderr


def test_many_trailers_cover_proto_testing_fuzz_ops_and_a_crate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    files = {
        "proto/README.md": b"proto\n",
        "testing/README.md": b"testing\n",
        "fuzz/Cargo.toml": b"[package]\n",
        "ops/probe/README.md": b"ops\n",
        "crates/demo/src/lib.rs": b"alpha\n",
    }
    sha = commit_source(repo, files)
    git(repo, "checkout", "-q", "-b", "pr")
    first = {
        "proto/README.md": b"proto\n",
        "testing/README.md": b"testing\n",
    }
    commit(
        repo,
        "part one\n\n" + trailer(sha, "proto") + "\n" + trailer(sha, "testing") + "\n",
        first,
    )
    rest = {
        "fuzz/Cargo.toml": b"[package]\n",
        "ops/probe/README.md": b"ops\n",
        "crates/common/demo/src/lib.rs": b"alpha\n",
    }
    commit(
        repo,
        "part two\n\n"
        + trailer(sha, "fuzz")
        + "\n"
        + trailer(sha, "ops/probe")
        + "\n"
        + trailer(sha, "crates/demo")
        + "\n",
        rest,
    )
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["verbatim"] == 5
    assert report["adapted-lines"] == 0
    assert report["verbatim-files"] == [
        "crates/common/demo/src/lib.rs",
        "fuzz/Cargo.toml",
        "ops/probe/README.md",
        "proto/README.md",
        "testing/README.md",
    ]


def test_bench_tree_is_an_allowed_source(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    files = {"bench/verify-ipc/Cargo.toml": b"[package]\nname = \"verify-ipc\"\n"}
    sha = commit_source(repo, files)
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, files)
    commit(repo, "bench\n\n" + trailer(sha, "bench/verify-ipc") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["verbatim"] == 1
    assert report["adapted-lines"] == 0
    assert report["verbatim-files"] == ["bench/verify-ipc/Cargo.toml"]


def test_workflow_file_is_an_allowed_source(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    files = {".github/workflows/mock-el.yml": b"name: mock-el\n"}
    sha = commit_source(repo, files)
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, files)
    commit(repo, "workflow\n\n" + trailer(sha, ".github/workflows/mock-el.yml") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["verbatim"] == 1
    assert report["adapted-lines"] == 0
    assert report["verbatim-files"] == [".github/workflows/mock-el.yml"]


def test_gitlink_is_not_verbatim_adapted_or_new(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base = init_repo(repo)
    sha = commit_source(
        repo,
        {"crates/demo/src/lib.rs": b"alpha\n"},
        gitlinks={"crates/demo/vendor": base},
    )
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"crates/bn/demo/src/lib.rs": b"alpha\n"})
    commit(repo, "link\n\n" + trailer(sha, "crates/demo") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    report = parse_report(proc.stdout)
    assert report["unclassified-files"] == ["crates/bn/demo/vendor"]
    listed = []
    for key in ("verbatim-files", "adapted-files", "new-files"):
        listed.extend(report[key])  # type: ignore[arg-type]
    assert "crates/bn/demo/vendor" not in listed
    assert "neither verbatim" in proc.stderr


def test_two_destinations_for_one_crate_fail(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"crates/demo/src/lib.rs": b"alpha\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(
        repo,
        {
            "crates/demo/src/lib.rs": b"alpha\n",
            "crates/bn/demo/src/lib.rs": b"alpha\n",
        },
    )
    commit(repo, "two\n\n" + trailer(sha, "crates/demo") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "More than one destination" in proc.stderr


@pytest.mark.parametrize(
    "line",
    [
        "Migrated-From: other/repo@a0b8f25 proto",
        "Migrated-From: rootwarp/eth-swarm@a0b8f25 docs/readme",
        "Migrated-From: rootwarp/eth-swarm@abc proto",
        "Migrated-From:",
    ],
)
def test_trailer_rejects_a_path_or_repo_outside_the_rule(tmp_path: Path, line: str) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"proto/README.md": b"proto\n"})
    commit(repo, "bad\n\n" + line + "\n")
    log, env = fetch_wrapper(tmp_path, deny=True)
    proc = run(CHECK, repo, "develop", env={**pin_env(sha), **env})
    assert proc.returncode == 2, proc.stderr
    assert fetch_records(log) == []


def test_trailer_sha_must_match_the_pin(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"proto/README.md": b"proto\n"})
    commit(repo, "sha\n\nMigrated-From: rootwarp/eth-swarm@deadbee proto\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "deadbee" in proc.stderr


def test_check_rejects_extra_arguments(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    proc = run(CHECK, repo, "develop", "extra")
    assert proc.returncode == 2, proc.stderr
    assert "usage:" in proc.stderr


def test_missing_destination_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    commit(repo, "absent\n\n" + trailer(sha, "proto") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "No destination for proto." in proc.stderr


def test_destination_blob_is_not_a_tree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"proto": b"not a tree\n"})
    commit(repo, "blob\n\n" + trailer(sha, "proto") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "not a tree" in proc.stderr


def test_missing_source_tree_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    commit(repo, "missing\n\n" + trailer(sha, "crates/missing") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "crates/missing" in proc.stderr


def test_check_fetches_the_pinned_commit_when_the_ref_is_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    parent = init_repo(repo)
    source, pin, _other = source_fixture(tmp_path)
    git(repo, "checkout", "-q", "-b", "pr")
    for rel, data in NODE_KEY_FILES.items():
        name = rel.removeprefix("crates/node-key/")
        dest = repo / "crates" / "tools" / "node-key" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    commit(
        repo,
        "copy node-key\n\n" + f"Migrated-From: rootwarp/eth-swarm@{pin[:7]} crates/node-key\n",
    )
    log, env = fetch_wrapper(tmp_path, instead=source, instead_ref=pin)
    proc = run(CHECK, repo, parent, env={**env, "ESM_ETH_SWARM_SHA": pin})
    assert proc.returncode == 0, proc.stderr
    assert fetch_records(log) == [["fetch", GITHUB_REMOTE, FETCH_REF]]
    report = parse_report(proc.stdout)
    assert report["verbatim"] == 4
    assert report["adapted"] == 0
    assert report["new"] == 0


def test_no_trailer_prints_zeros_and_does_not_fetch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    git(repo, "checkout", "-q", "-b", "pr")
    commit(repo, "ordinary", {"notes.md": b"hi\n"})
    log, env = fetch_wrapper(tmp_path, deny=True)
    proc = run(CHECK, repo, "develop", env=env)
    assert proc.returncode == 0, proc.stderr
    assert parse_report(proc.stdout)["verbatim"] == 0
    assert parse_report(proc.stdout)["adapted-lines"] == 0
    assert fetch_records(log) == []


def test_default_base_prefers_origin_develop(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base = init_repo(repo)
    sha = commit_source(repo, {"proto/README.md": b"proto\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    write_files(repo, {"proto/README.md": b"proto\n"})
    commit(repo, "proto\n\n" + trailer(sha, "proto") + "\n")
    git(repo, "update-ref", "refs/remotes/origin/develop", base)
    git(repo, "update-ref", "refs/heads/develop", "HEAD")
    proc = run(CHECK, repo, env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    assert parse_report(proc.stdout)["verbatim-files"] == ["proto/README.md"]


def test_missing_default_base_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "side")
    commit(repo, "only")
    proc = run(CHECK, repo)
    assert proc.returncode == 2, proc.stderr


def test_unknown_base_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    proc = run(CHECK, repo, "does-not-exist")
    assert proc.returncode == 2, proc.stderr


def test_file_trailer_classifies_one_blob_and_ignores_siblings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(
        repo,
        {
            "testing/fetch-vectors.sh": b"#!/bin/sh\necho fetch\n",
            "testing/skip.toml": b"skip\n",
            "testing/kurtosis/README.md": b"later\n",
        },
    )
    git(repo, "checkout", "-q", "-b", "pr")
    commit(
        repo,
        "files\n\n" + trailer(sha, "testing/fetch-vectors.sh") + "\n",
        {"testing/fetch-vectors.sh": b"#!/bin/sh\necho fetch\n"},
    )
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["verbatim"] == 1
    assert report["adapted"] == 0
    assert report["new"] == 0
    assert report["adapted-lines"] == 0
    assert report["verbatim-files"] == ["testing/fetch-vectors.sh"]


def test_file_trailer_counts_adapted_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"testing/skip.toml": b"keep\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    commit(
        repo,
        "edit\n\n" + trailer(sha, "testing/skip.toml") + "\n",
        {"testing/skip.toml": b"kept\n"},
    )
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 0, proc.stderr
    report = parse_report(proc.stdout)
    assert report["adapted"] == 1
    assert report["adapted-lines"] == 2
    assert report["adapted-files"] == ["testing/skip.toml"]


def test_file_trailer_missing_destination_fails(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_repo(repo)
    sha = commit_source(repo, {"testing/README.md": b"readme\n"})
    git(repo, "checkout", "-q", "-b", "pr")
    commit(repo, "absent\n\n" + trailer(sha, "testing/README.md") + "\n")
    proc = run(CHECK, repo, "develop", env=pin_env(sha))
    assert proc.returncode == 1, proc.stderr
    assert "No destination for testing/README.md." in proc.stderr


def test_ci_runs_the_provenance_check_for_a_migration_pull_request() -> None:
    text = CI.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    steps = doc["jobs"]["check"]["steps"]
    matched = [step for step in steps if "check-provenance.sh" in str(step.get("run", ""))]
    assert len(matched) == 1
    step = matched[0]
    assert step["if"] == "github.event_name == 'pull_request'"
    assert "uses" not in step
    assert "Migrated-From:" in step["run"]
    assert 'scripts/esm/check-provenance.sh "$base"' in step["run"]
    checkout = next(item for item in steps if str(item.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    assert checkout["with"]["persist-credentials"] is False
    scripts = doc["jobs"]["scripts"]["steps"]
    shell = next(item["run"] for item in scripts if item.get("name") == "Shellcheck")
    assert "shellcheck scripts/devnet/" in shell
    assert "scripts/devnet/lib/common.sh" in shell
    assert "shellcheck -x scripts/esm/migrate-crate.sh scripts/esm/check-provenance.sh" in shell
    assert "shellcheck testing/fetch-vectors.sh" in shell
