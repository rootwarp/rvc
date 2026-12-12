"""The RustSec ignore lists of cargo-audit and cargo-deny agree, and CI runs both."""

from __future__ import annotations

import re
import tomllib
from datetime import date
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AUDIT_TOML = ROOT / ".cargo" / "audit.toml"
DENY_TOML = ROOT / "deny.toml"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"

DENY_RUN = "cargo --locked deny check advisories bans sources"
AUDIT_RUN = "cargo --locked audit"
CRATES_IO_INDEX = "https://github.com/rust-lang/crates.io-index"

_ADVISORY_ID_RE = re.compile(r"RUSTSEC-\d{4}-\d{4}")
_REVIEW_RE = re.compile(r"Review by (\S+?)\.?$")


def _entry_id(entry: str | dict) -> str:
    """cargo-deny and cargo-audit accept a bare ID or a table with an `id` key."""
    return entry if isinstance(entry, str) else entry["id"]


def _ignores(path: Path) -> list[str | dict]:
    return tomllib.loads(path.read_text())["advisories"]["ignore"]


def _ignore_ids(path: Path) -> list[str]:
    return [_entry_id(entry) for entry in _ignores(path)]


def _deny_config() -> dict:
    return tomllib.loads(DENY_TOML.read_text())


def test_deny_and_audit_ignore_the_same_advisories():
    audit_ids = _ignore_ids(AUDIT_TOML)
    deny_ids = _ignore_ids(DENY_TOML)
    assert len(set(audit_ids)) == len(audit_ids), "duplicate id in .cargo/audit.toml"
    assert len(set(deny_ids)) == len(deny_ids), "duplicate id in deny.toml"
    assert sorted(audit_ids) == sorted(deny_ids)


def test_every_deny_ignore_has_a_reason():
    missing = [
        _entry_id(entry)
        for entry in _ignores(DENY_TOML)
        if isinstance(entry, str) or not str(entry.get("reason", "")).strip()
    ]
    assert not missing, f"deny.toml ignores without a reason: {missing}"


def _comment_lines(path: Path, advisory_id: str) -> list[str]:
    """The comment lines above the entry, the nearest line first."""
    lines = path.read_text().splitlines()
    entry_lines = [
        i
        for i, line in enumerate(lines)
        if not line.lstrip().startswith("#") and f'"{advisory_id}"' in line
    ]
    assert len(entry_lines) == 1, f"{path.name}: {advisory_id} is not on exactly one line"
    index = entry_lines[0]
    others = set(_ADVISORY_ID_RE.findall(lines[index])) - {advisory_id}
    assert not others, f"{path.name}: line {index + 1} has more than one id: {others}"

    comment = []
    for line in reversed(lines[:index]):
        if not line.strip().startswith("#"):
            break
        comment.append(line.strip())
    return comment


def _review_date(path: Path, advisory_id: str) -> date:
    comment = _comment_lines(path, advisory_id)
    review = next((m for line in comment if (m := _REVIEW_RE.search(line))), None)
    assert review is not None, f"{path.name}: {advisory_id} has no 'Review by <date>' comment"
    return date.fromisoformat(review.group(1))


def _rationale(path: Path, advisory_id: str) -> str:
    """The comment block above the entry, as one line of text."""
    lines = reversed(_comment_lines(path, advisory_id))
    return " ".join(line.removeprefix("#").strip() for line in lines)


def _review_dates(path: Path) -> dict[str, date]:
    return {advisory_id: _review_date(path, advisory_id) for advisory_id in _ignore_ids(path)}


def test_every_ignore_has_the_same_review_date_in_both_files():
    assert _review_dates(AUDIT_TOML) == _review_dates(DENY_TOML)


# Issue #1029 AC3: these ignores must stay in both files until their review date.
ISSUE_1029_IGNORES = ("RUSTSEC-2026-0543",) + tuple(
    f"RUSTSEC-2026-{n:04d}" for n in range(574, 583)
)
ISSUE_1029_REVIEW = date(2027, 1, 26)


def test_issue_1029_ignores_are_in_both_files_with_the_review_date():
    for path in (AUDIT_TOML, DENY_TOML):
        ids = _ignore_ids(path)
        missing = [advisory_id for advisory_id in ISSUE_1029_IGNORES if advisory_id not in ids]
        assert not missing, f"{path.name}: missing #1029 ignores {missing}"
        for advisory_id in ISSUE_1029_IGNORES:
            review = _review_date(path, advisory_id)
            assert review == ISSUE_1029_REVIEW, f"{path.name}: {advisory_id} review date {review}"


# The path and the reachability of each #1029 ignore. The first heapless entry has the text for all.
ISSUE_1029_RATIONALE = {
    "RUSTSEC-2026-0543": (
        "serde_with 3.21 (google-cloud-* crates, ark-serialize) -> chrono 0.4.44",
        "No crate enables the serde_with `chrono` feature, so chrono is not compiled",
        "Lock-resident only.",
    ),
    "RUSTSEC-2026-0574": (
        "vsss-rs 5.3.0 -> elliptic-curve-tools 0.2.0 -> heapless 0.8.0",
        "`serde`, and `elliptic-curve-tools` directly",
        'features = ["std"], so heapless is not compiled',
        "Lock-resident only.",
    ),
    "RUSTSEC-2026-0580": ("heapless::pool < 0.8.0", "package-level scanner match"),
}


@pytest.mark.parametrize("path", [AUDIT_TOML, DENY_TOML], ids=lambda path: path.name)
@pytest.mark.parametrize("advisory_id", ISSUE_1029_RATIONALE)
def test_issue_1029_ignores_give_the_path_and_the_reachability(path, advisory_id):
    rationale = _rationale(path, advisory_id)
    for text in ISSUE_1029_RATIONALE[advisory_id]:
        assert text in rationale, f"{path.name}: {advisory_id} does not say: {text}"


def test_issue_1029_deny_reasons_say_that_the_crate_is_not_compiled():
    reasons = {_entry_id(entry): entry["reason"] for entry in _ignores(DENY_TOML)}
    for advisory_id in ISSUE_1029_IGNORES:
        reason = reasons[advisory_id]
        assert "Lock-resident only through" in reason, advisory_id
        assert ", not compiled." in reason, advisory_id


def test_deny_fails_on_every_unsound_unmaintained_or_yanked_crate():
    advisories = _deny_config()["advisories"]
    assert advisories.get("unsound") == "all"
    assert advisories.get("unmaintained") == "all"
    assert advisories.get("yanked") == "deny"


# Git sources stay denied except the sigp repos that publish the pinned
# SSZ crates, and the rust-libp2p commit pinned for the gossipsub PRUNE fix.
# consensus-types adds milhouse. scripts/check-libp2p-revs.sh checks the rev.
ALLOWED_GIT = [
    "https://github.com/sigp/ethereum_ssz",
    "https://github.com/sigp/ssz_types",
    "https://github.com/sigp/tree_hash",
    "https://github.com/sigp/milhouse",
    "https://github.com/libp2p/rust-libp2p",
]


def test_deny_allows_only_the_crates_io_registry_and_the_pinned_git_repos():
    sources = _deny_config().get("sources", {})
    assert sources.get("unknown-registry") == "deny"
    assert sources.get("unknown-git") == "deny"
    assert sources.get("allow-registry") == [CRATES_IO_INDEX]
    assert sources.get("allow-git") == ALLOWED_GIT


def test_deny_bans_wildcard_versions_and_allows_path_wildcards():
    bans = _deny_config().get("bans", {})
    assert bans.get("wildcards") == "deny"
    assert bans.get("allow-wildcard-paths") is True


def test_deny_bans_openssl_and_openssl_sys():
    denied = {
        entry["crate"]: str(entry.get("reason", ""))
        for entry in _deny_config().get("bans", {}).get("deny", [])
        if isinstance(entry, dict) and "crate" in entry
    }
    assert denied.get("openssl") == "use rustls"
    assert denied.get("openssl-sys") == "use rustls"


def test_deny_fails_when_one_crate_has_two_versions():
    bans = _deny_config().get("bans", {})
    assert bans.get("multiple-versions") == "deny"
    assert bans.get("multiple-versions-include-dev") is True
    assert "skip-tree" not in bans, "skip-tree hides versions that no entry names"


def test_deny_skips_only_exact_locked_versions_with_a_reason():
    """A skip names one version of a split, so a new version of that crate still fails."""
    locked: dict[str, set[str]] = {}
    for package in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]:
        locked.setdefault(package["name"], set()).add(package["version"])
    skipped: dict[str, set[str]] = {}
    for entry in _deny_config()["bans"]["skip"]:
        name, _, version = entry["crate"].partition("@")
        assert version in locked.get(name, set()), f"{entry['crate']} is not in Cargo.lock"
        assert entry.get("reason", "").strip(), f"{entry['crate']} has no reason"
        assert version not in skipped.get(name, set()), f"{entry['crate']} is skipped twice"
        skipped.setdefault(name, set()).add(version)
    covered = [name for name, versions in skipped.items() if versions >= locked[name]]
    assert not covered, f"every version is skipped: {covered}"
    libp2p = [name for name in skipped if name.startswith("libp2p")]
    assert not libp2p, f"a libp2p* crate is skipped: {libp2p}"


NEGATIVE_RUN = (
    "bash scripts/tests/check-deny-negative.test.sh && bash scripts/check-deny-negative.sh"
)


def test_ci_proves_that_cargo_deny_fails_on_a_duplicate():
    workflow = yaml.safe_load(CI_YML.read_text())
    steps, negative = _job_with_run(workflow, NEGATIVE_RUN)
    deny_steps, deny = _job_with_run(workflow, DENY_RUN)
    assert steps is deny_steps, "cargo-deny is installed in a different job"
    assert deny < negative
    assert steps[negative].get("if") == steps[deny].get("if")
    assert "continue-on-error" not in steps[negative]


def test_negative_check_copies_bin_and_injects_into_the_grouped_crate():
    script = (ROOT / "scripts" / "check-deny-negative.sh").read_text()
    assert "Cargo.toml Cargo.lock deny.toml crates bin)" in script
    assert '"$ws/crates/bn/cl-p2p/Cargo.toml"' in script
    assert "rust-toolchain" not in script


def test_deny_does_not_set_a_licenses_policy():
    assert "licenses" not in _deny_config()


def test_public_path_dependencies_name_the_workspace_version():
    """A public crate cannot use a path dependency with no version.

    cargo-deny treats that dependency as a wildcard. `allow-wildcard-paths`
    does not cover a normal dependency of a public crate.
    """
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())
    workspace_version = cargo["workspace"]["package"]["version"]
    deps = cargo["workspace"]["dependencies"]
    missing = sorted(
        name
        for name, spec in deps.items()
        if isinstance(spec, dict) and "path" in spec and spec.get("version") != workspace_version
    )
    assert missing == []


def _job_with_run(workflow: dict, command: str) -> tuple[list[dict], int]:
    for job in workflow["jobs"].values():
        steps = job.get("steps", [])
        index = next(
            (i for i, step in enumerate(steps) if step.get("run", "").strip() == command),
            None,
        )
        if index is not None:
            return steps, index
    raise AssertionError(f"no CI step runs `{command}`")


def test_ci_fails_when_cargo_deny_or_cargo_audit_fails():
    workflow = yaml.safe_load(CI_YML.read_text())
    for command in (AUDIT_RUN, DENY_RUN):
        steps, index = _job_with_run(workflow, command)
        job = next(job for job in workflow["jobs"].values() if job.get("steps") is steps)
        for part in (job, steps[index]):
            assert "continue-on-error" not in part, f"`{command}` can fail without a red job"


def test_ci_runs_cargo_deny_where_it_runs_cargo_audit():
    workflow = yaml.safe_load(CI_YML.read_text())
    audit_steps, audit_index = _job_with_run(workflow, AUDIT_RUN)
    steps, deny_index = _job_with_run(workflow, DENY_RUN)
    assert steps is audit_steps, "cargo deny and cargo audit run in different jobs"
    audit_if = audit_steps[audit_index].get("if")
    assert steps[deny_index].get("if") == audit_if

    install_index = next(
        (
            i
            for i, step in enumerate(steps)
            if "uses" in step and step.get("with", {}).get("tool") == "cargo-deny"
        ),
        None,
    )
    assert install_index is not None, "the cargo deny job does not install cargo-deny"
    assert install_index < deny_index, "cargo-deny is installed after it runs"
    assert steps[install_index].get("if") == audit_if
