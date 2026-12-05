"""AGENTS.md runs the same clippy commands as the CI `check` job."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
AGENTS = ROOT / "AGENTS.md"

_ENV_ASSIGN = re.compile(r"""[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+""")
_CLIPPY = re.compile(r"cargo\s+clippy\b")
_TRAILING_COMMENT = re.compile(r"\s+#.*$")
_AGENTS_CMD = re.compile(r"`(cargo clippy\b[^`]*)`")


def shell_commands(run: str) -> list[str]:
    """Split a `run:` script into commands: join `\\` continuations, drop comments."""
    commands: list[str] = []
    pending = ""
    for raw in run.splitlines():
        line = _TRAILING_COMMENT.sub("", raw.strip())
        if line.startswith("#"):
            line = ""
        if line.endswith("\\"):
            pending += line[:-1].strip() + " "
            continue
        command = (pending + line).strip()
        pending = ""
        if command:
            commands.append(command)
    if pending.strip():
        commands.append(pending.strip())
    return commands


def is_clippy(command: str) -> bool:
    rest = command
    while match := _ENV_ASSIGN.match(rest):
        rest = rest[match.end() :]
    return _CLIPPY.match(rest) is not None


def ci_clippy_commands(text: str, job: str = "check") -> list[str]:
    steps = yaml.safe_load(text)["jobs"][job]["steps"]
    return [
        command
        for step in steps
        if isinstance(step.get("run"), str)
        for command in shell_commands(step["run"])
        if is_clippy(command)
    ]


def agents_clippy_commands(text: str) -> list[str]:
    section = text.split("## Before opening the PR", 1)[1].split("\n## ", 1)[0]
    return _AGENTS_CMD.findall(section)


def test_ci_has_clippy_commands():
    assert len(ci_clippy_commands(CI.read_text(encoding="utf-8"))) >= 2


def test_agents_pre_pr_clippy_commands_match_ci():
    ci = ci_clippy_commands(CI.read_text(encoding="utf-8"))
    agents = agents_clippy_commands(AGENTS.read_text(encoding="utf-8"))
    assert agents == ci


def _workflow(check_steps: str, other_steps: str = "") -> str:
    text = "on: pull_request\njobs:\n  check:\n    steps:\n" + check_steps
    if other_steps:
        text += "  other:\n    steps:\n" + other_steps
    return text


def test_ci_clippy_commands_skips_comments():
    text = _workflow(
        "      # - name: Old clippy\n"
        "      #   run: cargo clippy --yaml-comment\n"
        "      - name: Run clippy\n"
        "        run: cargo clippy --workspace -- -D warnings  # trailing note\n"
    )
    assert ci_clippy_commands(text) == ["cargo clippy --workspace -- -D warnings"]


def test_ci_clippy_commands_skips_shell_comments_in_run_blocks():
    text = _workflow(
        "      - name: Lint\n"
        "        run: |\n"
        "          # cargo clippy --shell-comment \\\n"
        "          cargo clippy --lib -- -D warnings # why\n"
    )
    assert ci_clippy_commands(text) == ["cargo clippy --lib -- -D warnings"]


def test_ci_clippy_commands_skips_name_lines():
    text = _workflow(
        "      - name: >-\n"
        "          run: cargo clippy --in-name\n"
        "        run: cargo clippy --workspace -- -D warnings\n"
        "      - name: cargo clippy --name-only\n"
        "        run: cargo fmt --all -- --check\n"
    )
    assert ci_clippy_commands(text) == ["cargo clippy --workspace -- -D warnings"]


def test_ci_clippy_commands_reads_multi_line_run_blocks():
    text = _workflow(
        "      - name: Lint\n"
        "        run: |\n"
        "          cargo fmt --all -- --check\n"
        "          cargo clippy --locked --workspace \\\n"
        "            --all-targets -- -D warnings\n"
        "          RUSTFLAGS=\"-D dead_code\" cargo clippy --lib -- -D warnings\n"
    )
    assert ci_clippy_commands(text) == [
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        'RUSTFLAGS="-D dead_code" cargo clippy --lib -- -D warnings',
    ]


def test_ci_clippy_commands_reads_check_job_only():
    text = _workflow(
        "      - name: Run clippy\n"
        "        run: cargo clippy --workspace -- -D warnings\n",
        "      - name: Run clippy\n"
        "        run: cargo clippy --other-job -- -D warnings\n",
    )
    assert ci_clippy_commands(text) == ["cargo clippy --workspace -- -D warnings"]


def test_agents_clippy_commands_reads_pre_pr_section_only():
    text = (
        "## Commands\n- `cargo clippy --other`\n"
        "## Before opening the PR\n- `cargo clippy --workspace -- -D warnings`\n"
        "## Tests\n- `cargo clippy --later`\n"
    )
    assert agents_clippy_commands(text) == ["cargo clippy --workspace -- -D warnings"]
