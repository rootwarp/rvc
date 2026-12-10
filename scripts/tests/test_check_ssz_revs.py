"""scripts/check-ssz-revs.sh pins the sigp SSZ git revisions.

Each fixture is a temporary git repository. The tests do not read
origin/develop or refs/esm/eth-swarm. The workspace checks read the
checkout that CI builds.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-ssz-revs.sh"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"

ETH_SSZ = "974f78f421fbf70cba4e8f84e0fa28c23ad54f34"
SSZ_TYPES = "8955d22edc7633f26fe3b5ac933facb5121d717a"
TREE_HASH = "e5ea1875edddf12438506c3751cbb313f9c52d08"
MILHOUSE = "d67aabd2a7c405b3c16f4aaff159b137dc5b5e38"
OTHER = "0123456789abcdef0123456789abcdef01234567"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _bash4(candidates: list[str] | None = None) -> str:
    if candidates is None:
        which = shutil.which("bash")
        candidates = [
            path
            for path in (
                which,
                "/usr/bin/bash",
                "/bin/bash",
                "/opt/homebrew/bin/bash",
                "/usr/local/bin/bash",
            )
            if path is not None
        ]
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_file():
            continue
        proc = subprocess.run(
            [str(path), "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
            check=False,
            capture_output=True,
            text=True,
        )
        major = proc.stdout.strip()
        if proc.returncode == 0 and major.isdigit() and int(major) >= 4:
            return str(path)
    pytest.fail("bash 4 or newer is not installed")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **GIT_ENV},
    )


def _manifest(
    eth: str = ETH_SSZ,
    types: str = SSZ_TYPES,
    tree: str = TREE_HASH,
    *,
    eth_rev_key: bool = True,
) -> str:
    eth_rev = f', rev = "{eth}"' if eth_rev_key else ""
    return (
        "[patch.crates-io]\n"
        "ethereum_ssz = { git = "
        f'"https://github.com/sigp/ethereum_ssz"{eth_rev} }}\n'
        "ethereum_ssz_derive = { git = "
        f'"https://github.com/sigp/ethereum_ssz", rev = "{eth}" }}\n'
        "ssz_types = { git = "
        f'"https://github.com/sigp/ssz_types", rev = "{types}" }}\n'
        "tree_hash = { git = "
        f'"https://github.com/sigp/tree_hash", rev = "{tree}" }}\n'
        "tree_hash_derive = { git = "
        f'"https://github.com/sigp/tree_hash", rev = "{tree}" }}\n'
    )


def _lock_source(repo: str, requested: str, resolved: str) -> str:
    return f'source = "git+https://github.com/sigp/{repo}?rev={requested}#{resolved}"'


def _lock(
    eth: str = ETH_SSZ,
    types: str = SSZ_TYPES,
    tree: str = TREE_HASH,
    *,
    eth_resolved: str | None = None,
    eth_requested: str | None = None,
) -> str:
    resolved = eth if eth_resolved is None else eth_resolved
    requested = eth if eth_requested is None else eth_requested
    blocks = [
        ("ethereum_ssz", "ethereum_ssz", requested, resolved),
        ("ethereum_ssz_derive", "ethereum_ssz", requested, resolved),
        ("ssz_types", "ssz_types", types, types),
        ("tree_hash", "tree_hash", tree, tree),
        ("tree_hash_derive", "tree_hash", tree, tree),
    ]
    lines: list[str] = []
    for name, repo, req, got in blocks:
        lines.append("[[package]]")
        lines.append(f'name = "{name}"')
        lines.append(_lock_source(repo, req, got))
        lines.append("")
    return "\n".join(lines)


def _fixture(
    tmp_path: Path,
    manifest: str,
    lock: str | None,
    *,
    git: bool = True,
    track: bool = True,
) -> Path:
    assert SCRIPT.is_file(), f"missing {SCRIPT}"
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    script = repo / "scripts" / "check-ssz-revs.sh"
    script.write_bytes(SCRIPT.read_bytes())
    script.chmod(0o755)
    (repo / "Cargo.toml").write_text(manifest, encoding="utf-8")
    if lock is not None:
        (repo / "Cargo.lock").write_text(lock, encoding="utf-8")
    if git:
        _git(repo, "init", "-q", "-b", "main")
        if track:
            _git(repo, "add", "-A")
            _git(repo, "commit", "-q", "-m", "fixture")
        else:
            _git(repo, "commit", "-q", "--allow-empty", "-m", "empty")
    return repo


def _run(repo: Path, bash: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [bash or _bash4(), str(repo / "scripts" / "check-ssz-revs.sh")],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )


def test_pinned_revisions_pass(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(), _lock()))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "ssz revs OK" in proc.stdout


def test_missing_cargo_lock_fails(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(), None))
    assert proc.returncode == 1
    assert "Cargo.lock must be committed" in proc.stdout + proc.stderr


def test_cargo_toml_rev_that_is_not_the_pin_fails(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(eth=OTHER), _lock()))
    assert proc.returncode == 1
    assert "ethereum_ssz not pinned" in proc.stdout + proc.stderr


def test_git_dep_without_rev_fails(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(eth_rev_key=False), _lock()))
    assert proc.returncode == 1
    assert "without rev" in proc.stdout + proc.stderr


def test_lock_resolved_sha_that_is_not_the_pin_fails(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(), _lock(eth_resolved=OTHER)))
    assert proc.returncode == 1
    assert "resolved to" in proc.stdout + proc.stderr
    assert OTHER in proc.stdout + proc.stderr


def test_lock_requested_rev_that_is_not_the_pin_fails(tmp_path: Path):
    proc = _run(
        _fixture(tmp_path, _manifest(), _lock(eth_requested=OTHER, eth_resolved=ETH_SSZ))
    )
    assert proc.returncode == 1
    assert "requested rev differs" in proc.stdout + proc.stderr


def test_absent_milhouse_pin_passes(tmp_path: Path):
    repo = _fixture(tmp_path, _manifest(), _lock())
    assert "milhouse" not in (repo / "Cargo.toml").read_text(encoding="utf-8")
    proc = _run(repo)
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_wrong_milhouse_pin_fails(tmp_path: Path):
    manifest = _manifest() + (
        "milhouse = { git = "
        f'"https://github.com/sigp/milhouse", rev = "{OTHER}" }}\n'
    )
    lock = _lock() + "[[package]]\n" + 'name = "milhouse"\n' + _lock_source("milhouse", OTHER, OTHER) + "\n"
    proc = _run(_fixture(tmp_path, manifest, lock))
    assert proc.returncode == 1
    assert "milhouse not pinned" in proc.stdout + proc.stderr


def test_directory_without_git_reads_cargo_toml(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(eth=OTHER), _lock(), git=False))
    assert proc.returncode == 1
    assert "ethereum_ssz not pinned" in proc.stdout + proc.stderr


def test_git_with_no_tracked_manifest_ignores_an_untracked_file(tmp_path: Path):
    proc = _run(_fixture(tmp_path, _manifest(eth=OTHER), _lock(), track=False))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "ssz revs OK" in proc.stdout


def _bash_major(path: str) -> int | None:
    proc = subprocess.run(
        [path, "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=False,
        capture_output=True,
        text=True,
    )
    major = proc.stdout.strip()
    if proc.returncode != 0 or not major.isdigit():
        return None
    return int(major)


def test_bash4_skips_missing_candidates_and_selects_bash_4(tmp_path: Path):
    missing = tmp_path / "opt" / "homebrew" / "bin" / "bash"
    assert not missing.is_file()
    bash3: list[str] = []
    bash4: list[str] = []
    for path in ("/bin/bash", "/usr/bin/bash", "/opt/homebrew/bin/bash", "/usr/local/bin/bash"):
        if not Path(path).is_file():
            continue
        major = _bash_major(path)
        if major is None:
            continue
        if major >= 4:
            bash4.append(path)
        else:
            bash3.append(path)
    if not bash4:
        pytest.skip("bash 4 or newer is not installed")
    candidates = [str(missing), "/opt/homebrew/bin/no-such-bash"]
    homebrew = Path("/opt/homebrew/bin/bash")
    if not homebrew.is_file():
        candidates.append(str(homebrew))
    candidates.extend([*bash3, bash4[0]])
    chosen = _bash4(candidates)
    assert chosen == bash4[0]
    assert Path(chosen).is_file()
    assert _bash_major(chosen) is not None
    assert _bash_major(chosen) >= 4


def test_bash3_fails_when_the_reexec_binary_is_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    system = Path("/bin/bash")
    if not system.is_file():
        pytest.skip("this check needs bash 3")
    version = subprocess.run(
        [str(system), "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=False,
        capture_output=True,
        text=True,
    )
    if not version.stdout.strip().isdigit() or int(version.stdout.strip()) >= 4:
        pytest.skip("system bash is already 4 or newer")
    monkeypatch.setenv("SSZ_REVS_BASH4", str(tmp_path / "missing-bash"))
    proc = _run(_fixture(tmp_path, _manifest(), _lock()), bash=str(system))
    assert proc.returncode == 1
    assert "bash 4 or newer is required" in proc.stderr


def test_system_bash_3_reexecs_homebrew_bash(tmp_path: Path):
    system = Path("/bin/bash")
    if not system.is_file() or not Path("/opt/homebrew/bin/bash").is_file():
        pytest.skip("this check needs macOS bash 3.2 and Homebrew bash")
    version = subprocess.run(
        [str(system), "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=False,
        capture_output=True,
        text=True,
    )
    major = version.stdout.strip()
    if not major.isdigit() or int(major) >= 4:
        pytest.skip("system bash is already 4 or newer")
    proc = _run(_fixture(tmp_path, _manifest(), _lock()), bash=str(system))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "ssz revs OK" in proc.stdout


def test_ci_runs_the_revision_script():
    text = CI_YML.read_text(encoding="utf-8")
    assert "bash scripts/check-ssz-revs.sh" in text


def _patch_table(text: str) -> str:
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line == "[patch.crates-io]")
    end = start + 1
    while end < len(lines) and not lines[end].startswith("["):
        end += 1
    return "\n".join(lines[start + 1 : end])


def test_workspace_patch_pins_milhouse_and_the_lighthouse_revs():
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    patch = _patch_table(text)
    assert (
        'milhouse = { git = "https://github.com/sigp/milhouse", rev = '
        f'"{MILHOUSE}" }}' in patch
    )
    for rev in (ETH_SSZ, SSZ_TYPES, TREE_HASH, MILHOUSE):
        assert rev in patch
    assert "ssz08" not in text
    assert 'ethereum_ssz = "0.10"' in text
    assert 'ethereum_ssz_derive = "0.10"' in text
    assert 'ssz_types = "0.14"' in text
    assert 'tree_hash = "0.12"' in text
    assert 'tree_hash_derive = "0.12"' in text


def _packages(lock_text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    name = ""
    source = ""
    for line in lock_text.splitlines():
        if line == "[[package]]":
            if name:
                found.append((name, source))
            name = ""
            source = ""
            continue
        if line.startswith('name = "'):
            name = line.split('"', 2)[1]
        elif line.startswith("source = "):
            source = line.split("=", 1)[1].strip().strip('"')
    if name:
        found.append((name, source))
    return found


def _repo(package: str) -> str:
    if package in {"ethereum_ssz", "ethereum_ssz_derive"}:
        return "ethereum_ssz"
    if package in {"tree_hash", "tree_hash_derive"}:
        return "tree_hash"
    return package


def test_lockfile_has_one_git_pin_for_each_ssz_crate():
    packages = _packages((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    expected = {
        "ethereum_ssz": ETH_SSZ,
        "ethereum_ssz_derive": ETH_SSZ,
        "ssz_types": SSZ_TYPES,
        "tree_hash": TREE_HASH,
        "tree_hash_derive": TREE_HASH,
        "milhouse": MILHOUSE,
    }
    for name, rev in expected.items():
        matches = [source for pkg, source in packages if pkg == name]
        assert matches == [f"git+https://github.com/sigp/{_repo(name)}?rev={rev}#{rev}"], matches


def test_workspace_script_accepts_the_checkout():
    assert SCRIPT.is_file()
    proc = subprocess.run(
        [_bash4(), str(SCRIPT)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert proc.stdout.strip() == "ssz revs OK"
