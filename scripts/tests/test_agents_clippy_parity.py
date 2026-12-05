"""AGENTS.md and `make clippy` run the same clippy commands as the CI `check`
job. The other developer docs name no other clippy command."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
AGENTS = ROOT / "AGENTS.md"
MAKEFILE = ROOT / "Makefile"
DOCS = (
    ROOT / "CLAUDE.md",
    ROOT / "README.md",
    ROOT / ".cursor" / "rules" / "workflow.mdc",
)

_ENV_ASSIGN = re.compile(r"""[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+""")
_CLIPPY = re.compile(r"cargo\s+clippy\b")
_TRAILING_COMMENT = re.compile(r"\s+#.*$")
_AGENTS_CMD = re.compile(r"`(cargo clippy\b[^`]*)`")
_DOC_CMD = re.compile(r"cargo\s+clippy\b[^`\n#]*")
_RECIPE_PREFIX = re.compile(r"^[@+-]*")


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


def _recipe_command(line: str) -> str:
    """Remove the `@` and `+` prefixes. Keep `-` (ignore errors) as one `-`,
    so a command that cannot fail does not match a CI command."""
    prefix = _RECIPE_PREFIX.match(line).group()
    return ("-" if "-" in prefix else "") + line[len(prefix) :]


def makefile_clippy_commands(text: str, target: str = "clippy") -> list[str]:
    """Clippy commands of the recipe of `target`. GNU Make ends a recipe at
    the first line that is not a tab-indented line, a blank line or a
    comment line."""
    lines = text.splitlines()
    header = re.compile(rf"^{re.escape(target)}\s*:(?!=)")
    start = next(i for i, line in enumerate(lines) if header.match(line))
    recipe: list[str] = []
    for line in lines[start + 1 :]:
        if not line.strip() or line.lstrip(" ").startswith("#"):
            continue
        if not line.startswith("\t"):
            break
        line = line[1:].strip()
        continued = bool(recipe) and recipe[-1].endswith("\\")
        recipe.append(line if continued else _recipe_command(line))
    return [
        c for c in shell_commands("\n".join(recipe)) if is_clippy(c.removeprefix("-"))
    ]


def doc_clippy_commands(text: str) -> list[str]:
    return [match.strip() for match in _DOC_CMD.findall(text)]


def test_ci_has_clippy_commands():
    assert len(ci_clippy_commands(CI.read_text(encoding="utf-8"))) >= 2


NO_DEV_DEPS_CLIPPY = "cargo clippy --locked --workspace --lib --bins -- -D warnings"


def test_ci_has_lib_and_bins_clippy_without_dev_dependencies():
    """#1220: `--lib --bins` with no `--all-features` builds no
    dev-dependencies. A helper that only test-gated code calls is dead code
    in this step, and a binary cannot call a `test-utils` item."""
    assert NO_DEV_DEPS_CLIPPY in ci_clippy_commands(CI.read_text(encoding="utf-8"))


def test_agents_pre_pr_clippy_commands_match_ci():
    ci = ci_clippy_commands(CI.read_text(encoding="utf-8"))
    agents = agents_clippy_commands(AGENTS.read_text(encoding="utf-8"))
    assert agents == ci


def test_makefile_clippy_commands_match_ci():
    ci = ci_clippy_commands(CI.read_text(encoding="utf-8"))
    make = makefile_clippy_commands(MAKEFILE.read_text(encoding="utf-8"))
    assert make == ci


def test_docs_name_only_ci_clippy_commands():
    """A doc points to the AGENTS.md list or gives a CI command verbatim."""
    ci = set(ci_clippy_commands(CI.read_text(encoding="utf-8")))
    other = {
        doc.relative_to(ROOT).as_posix(): sorted(
            set(doc_clippy_commands(doc.read_text(encoding="utf-8"))) - ci
        )
        for doc in DOCS
    }
    assert other == {doc: [] for doc in other}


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


def test_makefile_clippy_commands_reads_target_recipe_only():
    text = (
        ".PHONY: clippy\n"
        "fmt:\n\tcargo clippy --fmt-target\n\n"
        "clippy:\n"
        "\t@cargo clippy --locked --workspace \\\n"
        "\t\t--lib -- -D warnings\n"
        "\t# cargo clippy --commented\n"
        "\t+cargo clippy -p a -- -D warnings\n"
        "\n"
        "test:\n\tcargo clippy --test-target\n"
    )
    assert makefile_clippy_commands(text) == [
        "cargo clippy --locked --workspace --lib -- -D warnings",
        "cargo clippy -p a -- -D warnings",
    ]


def test_makefile_clippy_commands_keeps_ignore_errors_prefix():
    """`-` makes make ignore the exit status, so the command is not a gate."""
    text = (
        "clippy:\n"
        "\t-cargo clippy -p a -- -D warnings\n"
        "\t@-cargo clippy -p b -- -D warnings\n"
        "\t+@cargo clippy -p c -- -D warnings\n"
    )
    assert makefile_clippy_commands(text) == [
        "-cargo clippy -p a -- -D warnings",
        "-cargo clippy -p b -- -D warnings",
        "cargo clippy -p c -- -D warnings",
    ]


def test_makefile_clippy_commands_reads_past_blank_and_comment_lines():
    """A blank line or a column-0 `#` comment does not end a GNU Make recipe."""
    text = (
        "clippy:\n"
        "\tcargo clippy -p a -- -D warnings\n"
        "\n"
        "# a make comment inside the recipe\n"
        "  # an indented make comment\n"
        "\tcargo clippy -p b -- -D warnings\n"
        "\n"
        "# the comment of the next rule\n"
        "next:\n"
        "\tcargo clippy -p z -- -D warnings\n"
    )
    assert makefile_clippy_commands(text) == [
        "cargo clippy -p a -- -D warnings",
        "cargo clippy -p b -- -D warnings",
    ]


def test_doc_clippy_commands_finds_bare_and_inline_commands():
    text = (
        "cargo clippy\n"
        "- Run `cargo clippy --all-targets -- -D warnings` before the PR\n"
        "make clippy   # cargo clippy list: AGENTS.md\n"
    )
    assert doc_clippy_commands(text) == [
        "cargo clippy",
        "cargo clippy --all-targets -- -D warnings",
        "cargo clippy list: AGENTS.md",
    ]
