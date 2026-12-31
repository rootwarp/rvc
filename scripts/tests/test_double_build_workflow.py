"""The double-build jobs in release.yml, and the Scripts job that tests them."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from test_workflow_hardening import action_name, iter_use_steps, load_workflow

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"

WHEN = (
    "github.event_name == 'schedule' "
    "|| startsWith(github.ref, 'refs/tags/v') "
    "|| (github.event_name == 'workflow_dispatch' && inputs.double_build)"
)
# The commit that the left builder built. A tag or develop can move after that.
BUILT_COMMIT = "${{ needs.double-build-left.outputs.commit }}"
RIGHT_COMMIT = "${{ needs.double-build-right.outputs.commit }}"
# The ref of the run: the tag, develop on the schedule, or the ref of a manual run.
CHECKOUT_REF = "${{ github.event_name == 'schedule' && 'develop' || github.ref }}"
# The commit of that ref, which one job reads for the two builders.
FOUND_COMMIT = "${{ needs.double-build-commit.outputs.commit }}"


def _load(path: Path) -> tuple[str, dict]:
    text = path.read_text(encoding="utf-8")
    return text, load_workflow(text)


def _runs(job: dict) -> list[str]:
    return [str(step.get("run", "")) for step in job.get("steps") or [] if "run" in step]


def _checkout(job: dict) -> dict:
    steps = [step for step in iter_use_steps(job) if action_name(step["uses"]) == "actions/checkout"]
    assert len(steps) == 1
    return steps[0]


def test_double_build_runs_on_tags_and_the_develop_nightly() -> None:
    text, doc = _load(RELEASE)
    assert "secrets." not in text

    triggers = doc["on"]
    assert triggers["push"]["tags"] == ["v*"]
    assert triggers["schedule"] == [{"cron": "45 6 * * *"}]
    assert doc["permissions"] == {"contents": "read"}
    dispatch = triggers["workflow_dispatch"]["inputs"]["double_build"]
    assert dispatch["type"] == "boolean"
    assert dispatch["default"] is False

    group = doc["concurrency"]["group"]
    assert "github.event_name" in group
    cancel = doc["concurrency"]["cancel-in-progress"]
    assert cancel is not True
    assert "refs/tags/v" in str(cancel)

    jobs = doc["jobs"]
    assert jobs["inputs"]["if"] == "github.event_name != 'schedule'"
    assert "bash scripts/release-repro-build.sh" in _runs(jobs["inputs"])

    left = jobs["double-build-left"]
    right = jobs["double-build-right"]
    compare = jobs["double-build-compare"]
    assert left["if"] == WHEN
    assert right["if"] == WHEN
    assert WHEN in compare["if"]
    assert "needs.double-build-left.result == 'success'" in compare["if"]
    assert "needs.double-build-right.result == 'success'" in compare["if"]
    assert compare["needs"] == ["double-build-left", "double-build-right"]
    assert left["runs-on"] == right["runs-on"] == "ubuntu-24.04"
    assert left["timeout-minutes"] >= 180
    assert right["timeout-minutes"] >= 180
    assert compare["timeout-minutes"] >= 20
    assert "continue-on-error" not in left
    assert "continue-on-error" not in right
    assert "continue-on-error" not in compare
    assert "permissions" not in left
    assert "permissions" not in right
    assert "permissions" not in compare

    for job in (left, right):
        checkout = _checkout(job)
        assert checkout["with"]["persist-credentials"] is False
        assert checkout["with"]["ref"] == FOUND_COMMIT
        assert checkout["with"]["path"] == "src"
        names = [action_name(step["uses"]) for step in iter_use_steps(job)]
        assert "Swatinem/rust-cache" not in names
        assert "actions/cache" not in names
        assert "dtolnay/rust-toolchain" not in names
        assert "actions/upload-artifact" in names
        runs = "\n".join(_runs(job))
        assert "cache-from" not in runs
        assert "bash scripts/source-date-epoch.sh" in runs
        assert "bash scripts/double-build-one.sh" in runs
        upload = next(step for step in job["steps"] if "uses" in step and action_name(step["uses"]) == "actions/upload-artifact")
        assert upload["with"]["if-no-files-found"] == "error"
        build = next(step for step in job["steps"] if step.get("run") == "bash scripts/double-build-one.sh")
        assert build["env"].get("OUT_DIR") == upload["with"]["path"]

    assert left["env"]["BUILD_HOME"] == "/var/lib/double-build-left"
    assert right["env"]["BUILD_HOME"] == "/var/lib/double-build-right"
    assert left["env"]["BUILD_USER"] == "builder-left"
    assert right["env"]["BUILD_USER"] == "builder-right"
    assert left["env"]["BUILD_HOME"] != right["env"]["BUILD_HOME"]
    assert left["env"]["BUILD_USER"] != right["env"]["BUILD_USER"]

    compare_checkout = _checkout(compare)
    assert left["outputs"] == {"commit": "${{ steps.commit.outputs.value }}"}
    commit = next(step for step in left["steps"] if step.get("id") == "commit")
    assert commit["working-directory"] == "src"
    assert "git rev-parse HEAD" in commit["run"]
    assert compare_checkout["with"]["ref"] == BUILT_COMMIT
    assert compare_checkout["with"]["persist-credentials"] is False
    names = [action_name(step["uses"]) for step in iter_use_steps(compare)]
    assert names.count("actions/download-artifact") == 2
    runs = _runs(compare)
    install = next(run for run in runs if "diffoscope" in run)
    assert "--no-install-recommends" in install
    compare_run = next(run for run in runs if "compare-build-artifacts.sh" in run)
    assert compare_run == (
        "bash scripts/compare-build-artifacts.sh --require-files "
        "--report ../mismatch/diffoscope.txt ../left ../right"
    )
    assert runs.index(install) < runs.index(compare_run)
    failed_upload = [
        step
        for step in compare["steps"]
        if step.get("if") == "failure()" and "uses" in step and action_name(step["uses"]) == "actions/upload-artifact"
    ]
    assert len(failed_upload) == 1
    uploaded = failed_upload[0]["with"]["path"]
    assert "left" in uploaded
    assert "right" in uploaded
    assert "mismatch/diffoscope.txt" in uploaded
    assert failed_upload[0]["with"]["if-no-files-found"] == "error"


def _same_commit_step() -> dict:
    _text, doc = _load(RELEASE)
    return doc["jobs"]["double-build-compare"]["steps"][0]


def test_each_builder_gives_its_commit_and_the_compare_job_reads_both() -> None:
    _text, doc = _load(RELEASE)
    jobs = doc["jobs"]
    for side in ("left", "right"):
        job = jobs[f"double-build-{side}"]
        # Each side has its own checkout, and gives the commit that it built.
        assert job["outputs"] == {"commit": "${{ steps.commit.outputs.value }}"}
        # Before, a builder had no `needs` and read the ref by itself. Then develop
        # could move between the two, and both built for hours before the compare
        # job failed. Now each needs only the job that reads the commit one time.
        assert job["needs"] == ["double-build-commit"]
        steps = job["steps"]
        checkout = steps.index(_checkout(job))
        commit = next(i for i, step in enumerate(steps) if step.get("id") == "commit")
        build = next(i for i, step in enumerate(steps) if step.get("run") == "bash scripts/double-build-one.sh")
        assert checkout < commit < build
        assert steps[commit]["working-directory"] == "src"
        assert steps[commit]["run"] == jobs["double-build-left"]["steps"][commit]["run"]
        assert "git rev-parse HEAD" in steps[commit]["run"]
        assert steps[commit]["env"] == {"WANT": FOUND_COMMIT}
        assert "${{" not in steps[commit]["run"]
        assert "if" not in steps[commit]
        assert "continue-on-error" not in steps[commit]

    # The first step: a difference fails before a checkout, a download or the manifest.
    step = _same_commit_step()
    assert step["env"] == {"LEFT": BUILT_COMMIT, "RIGHT": RIGHT_COMMIT}
    assert "${{" not in step["run"]
    assert not {"if", "continue-on-error", "shell", "uses"} & set(step)


SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("left", "right", "code"),
    [
        (SHA, SHA, 0),
        (SHA, "f" * 40, 1),
        # A job that gives no output gives two equal empty strings.
        ("", "", 1),
        (SHA, "", 1),
        ("", SHA, 1),
        ("develop", "develop", 1),
        (SHA[:39], SHA[:39], 1),
        ("z" * 40, "z" * 40, 1),
        (SHA + "\n" + SHA, SHA + "\n" + SHA, 1),
        # 40 characters. A command substitution drops the newline at the end.
        (SHA[:39] + "\n", SHA[:39] + "\n", 1),
        (SHA + "\n", SHA + "\n", 1),
        ("\n" + SHA[:39], "\n" + SHA[:39], 1),
        (SHA[:39] + "F", SHA[:39] + "F", 1),
    ],
)
def test_the_compare_job_refuses_two_different_commits(left: str, right: str, code: int) -> None:
    # GitHub runs a step without `shell` as `bash -e {0}`.
    done = subprocess.run(
        ["bash", "-e", "-c", _same_commit_step()["run"]],
        env={"PATH": os.environ["PATH"], "LEFT": left, "RIGHT": right},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == code, done.stdout + done.stderr
    if code:
        assert "ERROR" in done.stderr


def test_one_job_finds_the_commit_for_both_builders() -> None:
    text, doc = _load(RELEASE)
    jobs = doc["jobs"]
    find = jobs["double-build-commit"]
    # It runs when the builders run, and at no other time.
    assert find["if"] == WHEN
    assert "needs" not in find
    assert find["runs-on"] == "ubuntu-24.04"
    assert find["permissions"] == {"contents": "read"}
    assert find["timeout-minutes"] <= 10
    assert find["outputs"] == {"commit": "${{ steps.commit.outputs.value }}"}
    assert not {"env", "continue-on-error", "environment", "container", "services"} & set(find)
    assert "secrets." not in text

    checkout, commit = find["steps"]
    assert action_name(checkout["uses"]) == "actions/checkout"
    # No token and no key: the default token of the job reads the commit.
    assert checkout["with"] == {"persist-credentials": False, "ref": CHECKOUT_REF}
    assert not {"if", "continue-on-error", "env"} & set(checkout)
    assert set(commit) == {"name", "id", "run"}
    assert commit["id"] == "commit"
    assert "git rev-parse HEAD" in commit["run"]
    assert "${{" not in commit["run"]

    # Only this job reads the ref. Each other job of the double build gets a commit.
    for name in ("double-build-left", "double-build-right", "double-build-compare", "release-manifest"):
        refs = [
            step["with"]["ref"]
            for step in iter_use_steps(jobs[name])
            if action_name(step["uses"]) == "actions/checkout"
        ]
        assert CHECKOUT_REF not in refs
        assert "github.ref }}" not in " ".join(refs)


def _run_in_checkout(step: dict, tmp_path: Path, want: str | None) -> tuple[subprocess.CompletedProcess, str, str]:
    """Run the script of a step in a new repository with one commit."""
    repo = tmp_path / "src"
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    base = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run([*git, "init", "--quiet", str(repo)], env=base, check=True)
    subprocess.run([*git, "-C", str(repo), "commit", "--quiet", "--allow-empty", "-m", "test"], env=base, check=True)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], env=base, check=True, capture_output=True, text=True
    ).stdout.strip()
    output = tmp_path / "output"
    output.touch()
    env = {**base, "GITHUB_OUTPUT": str(output)}
    if want is not None:
        env["WANT"] = want.replace("HEAD", head)
    # GitHub runs a step without `shell` as `bash -e {0}`.
    done = subprocess.run(
        ["bash", "-e", "-c", step["run"]], cwd=repo, env=env, capture_output=True, text=True, check=False
    )
    return done, head, output.read_text(encoding="utf-8")


def test_the_commit_job_gives_the_commit_of_its_checkout(tmp_path: Path) -> None:
    _text, doc = _load(RELEASE)
    step = doc["jobs"]["double-build-commit"]["steps"][1]
    done, head, output = _run_in_checkout(step, tmp_path, None)
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(head) == 40
    assert output == f"value={head}\n"

    # Not a repository: the step fails and gives no output.
    done = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "GIT_CEILING_DIRECTORIES": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "none")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode != 0
    assert not (tmp_path / "none").exists()


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize(
    ("want", "code"),
    [
        ("HEAD", 0),
        ("f" * 40, 1),
        # With an empty ref, the checkout action takes the ref of the run: main on the schedule.
        ("", 1),
        (None, 1),
        ("develop", 1),
        ("HEAD\n", 1),
        (" HEAD", 1),
    ],
)
def test_a_builder_stops_when_it_did_not_check_out_the_found_commit(
    tmp_path: Path, side: str, want: str | None, code: int
) -> None:
    _text, doc = _load(RELEASE)
    step = next(step for step in doc["jobs"][f"double-build-{side}"]["steps"] if step.get("id") == "commit")
    done, head, output = _run_in_checkout(step, tmp_path, want)
    assert done.returncode == code, done.stdout + done.stderr
    if code:
        assert "ERROR" in done.stderr
        assert output == ""
    else:
        assert output == f"value={head}\n"


def test_the_compared_binaries_get_a_manifest_and_the_setup_check() -> None:
    _text, doc = _load(RELEASE)
    steps = doc["jobs"]["double-build-compare"]["steps"]
    runs = [str(step.get("run", "")) for step in steps]
    compare = next(i for i, run in enumerate(runs) if "compare-build-artifacts.sh" in run)
    kzg = runs.index("bash scripts/check-release-kzg-pin.sh ../left/cl-verify")
    write = runs.index("bash scripts/release-manifest.sh ../left > ../release-manifest.txt")
    upload = next(i for i, step in enumerate(steps) if (step.get("with") or {}).get("name") == "release-manifest")
    assert 0 < compare < kzg < write < upload
    for index in (compare, kzg, write, upload):
        assert "if" not in steps[index]
        assert "continue-on-error" not in steps[index]
    assert steps[upload]["with"]["path"] == "release-manifest.txt"
    assert steps[upload]["with"]["if-no-files-found"] == "error"


def test_a_tag_needs_a_signed_manifest() -> None:
    _text, doc = _load(RELEASE)
    jobs = doc["jobs"]
    job = jobs["release-manifest"]
    assert job["if"] == "startsWith(github.ref, 'refs/tags/v')"
    assert job["needs"] == ["double-build-left", "double-build-compare"]
    assert "permissions" not in job
    assert "continue-on-error" not in job
    assert not any("if" in step or "continue-on-error" in step for step in job["steps"])

    tag, published = (
        step["with"] for step in iter_use_steps(job) if action_name(step["uses"]) == "actions/checkout"
    )
    # The key comes from the built commit. Only the manifest and its signature come from develop.
    assert tag == {"persist-credentials": False, "ref": BUILT_COMMIT, "path": "src"}
    assert published == {
        "persist-credentials": False,
        "ref": "develop",
        "path": "published",
        "sparse-checkout": "release/manifests",
    }
    verify = job["steps"][-1]
    assert verify["working-directory"] == "src"
    assert verify["env"] == {"RELEASE_MANIFEST": "../published/release/manifests/${{ github.ref_name }}.txt"}
    assert verify["run"] == "bash scripts/verify-release-manifest.sh ../left"
    # A person signs after the build. The signed files must still be there for the re-run.
    upload = next(
        step
        for step in iter_use_steps(jobs["double-build-left"])
        if action_name(step["uses"]) == "actions/upload-artifact"
    )
    assert upload["with"]["retention-days"] == "${{ startsWith(github.ref, 'refs/tags/v') && 30 || 7 }}"


def test_scripts_job_runs_the_double_build_tests() -> None:
    _text, doc = _load(CI)
    commands = _runs(doc["jobs"]["scripts"])
    parallel = [run.split() for run in commands if run.startswith("bash scripts/run-parallel.sh ")]
    assert len(parallel) == 1
    # After the script and the number of jobs.
    suites = parallel[0][3:]
    assert suites.count("scripts/tests/compare-build-artifacts.test.sh") == 1
    assert suites.count("scripts/tests/double-build-one.test.sh") == 1
    assert suites.count("scripts/tests/release-manifest.test.sh") == 1
    assert suites.count("scripts/tests/check-release-kzg-pin.test.sh") == 1
    runs = "\n".join(commands)
    for name in ("release-manifest", "check-release-kzg-pin"):
        assert f"scripts/{name}.sh" in runs
        assert f"scripts/tests/{name}.test.sh" in runs
    assert "scripts/verify-release-manifest.sh" in runs
    assert "shellcheck scripts/compare-build-artifacts.sh" in runs
    assert "shellcheck scripts/double-build-one.sh" in runs
    assert "shellcheck scripts/tests/compare-build-artifacts.test.sh" in runs
    assert "shellcheck scripts/tests/double-build-one.test.sh" in runs
