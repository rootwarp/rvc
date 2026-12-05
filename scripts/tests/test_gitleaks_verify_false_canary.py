"""Tests for scripts/gitleaks_verify_false_canary.sh.

CI runs the canary itself in the secret-scan job against gitleaks 8.21.2.
These tests use ``fake_gitleaks.py`` and weaken the strict config one way at a
time. The canary must name the probe that the weaker config hides.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "gitleaks_verify_false_canary.sh"
GUIDE_PATH = r"'''^docs/running\-guide\.md$'''"
GUIDE_VALUE = r"'''^0x97f1d3a731\.\.\.db22c6bb$'''"


def replace_once(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


def allow_any_depth(text: str) -> str:
    return replace_once(text, GUIDE_PATH, r"'''(^|/)docs/running\-guide\.md$'''")


def allow_the_whole_line(text: str) -> str:
    text = replace_once(text, GUIDE_VALUE, r"'''0x97f1d3a731\.\.\.db22c6bb'''")
    paths = f"paths = [\n  {GUIDE_PATH}"
    return replace_once(text, paths, f'regexTarget = "line"\n{paths}')


def allow_lines_with(word: str, path: str = GUIDE_PATH):
    entry = (
        '[[rules.allowlists]]\ncondition = "AND"\nregexTarget = "line"\n'
        f"paths = [{path}]\nregexes = ['''{word}''']\n\n"
    )

    def weaken(text: str) -> str:
        head, mark, tail = text.partition("\n[[rules.allowlists]]\n")
        assert mark
        return head + "\n" + entry + mark.lstrip("\n") + tail

    return weaken


def drop_the_allowed_value(text: str) -> str:
    return replace_once(text, GUIDE_VALUE, "'''^__removed__$'''")


def allow_any_value(text: str) -> str:
    return replace_once(text, GUIDE_VALUE, "'''.*'''")


def allow_any_path(text: str) -> str:
    return replace_once(text, GUIDE_PATH, "'''.*'''")


def run_canary(gitleaks: Path, config: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT)],
        check=False,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GITLEAKS_BIN": str(gitleaks),
            "RVC_GITLEAKS_CONFIG": str(config),
            **env,
        },
    )


def test_canary_passes_with_the_strict_config(fake_gitleaks, strict_gitleaks_config):
    proc = run_canary(fake_gitleaks, strict_gitleaks_config)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(
    ("weaken", "label"),
    [
        (allow_lines_with("false", "'''.*'''"), "code-false-line"),
        (drop_the_allowed_value, "guide-sample"),
        (allow_any_depth, "guide-nested-path"),
        (allow_the_whole_line, "guide-same-line"),
        (allow_lines_with("false"), "guide-false-line"),
        (allow_lines_with("null"), "guide-null-line"),
        (allow_any_value, "guide-other-secret"),
        (allow_any_path, "sample-other-path"),
    ],
)
def test_canary_names_the_probe_that_a_weaker_config_hides(
    fake_gitleaks, strict_gitleaks_config, weaken, label
):
    text = strict_gitleaks_config.read_text(encoding="utf-8")
    strict_gitleaks_config.write_text(weaken(text), encoding="utf-8")
    proc = run_canary(fake_gitleaks, strict_gitleaks_config)
    assert proc.returncode == 1
    assert f"{label}: " in proc.stderr


def test_canary_fails_when_gitleaks_does_not_finish(fake_gitleaks, strict_gitleaks_config):
    proc = run_canary(fake_gitleaks, strict_gitleaks_config, FAKE_GITLEAKS_CRASH="1")
    assert proc.returncode == 1
    assert "gitleaks did not finish" in proc.stderr


@pytest.mark.parametrize("table", ["[allowlist]", "[[rules.allowlists]]"])
@pytest.mark.parametrize(
    ("target", "hidden"),
    [
        ('regexTarget = "line"', True),
        ('regextarget = "line"', True),
        ('regexTarget = "LINE"', False),
        ("", False),
    ],
)
def test_fake_gitleaks_reads_regex_target_as_8_21_2_does(
    fake_gitleaks, tmp_path, table, target, hidden
):
    """8.21.2 takes the key in any case, and the value only as ``line``."""
    entry = f"{table}\n{target}\nregexes = ['''MARKER''']\n"
    rule = "[[rules]]\nid = 'generic-api-key'\n"
    config = tmp_path / "config.toml"
    config.write_text(rule + entry if "rules" in table else entry + rule, encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a.rs").write_text('let api_key = "value1"; // MARKER\n', encoding="utf-8")
    proc = subprocess.run(
        [str(fake_gitleaks), "detect", "--no-git", "--source", "."]
        + ["--config", str(config), "--exit-code", "1"],
        cwd=tree,
        check=False,
    )
    assert proc.returncode == (0 if hidden else 1)
