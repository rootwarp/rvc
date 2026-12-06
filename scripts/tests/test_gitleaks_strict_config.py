"""Tests for scripts/gitleaks_strict_config.py.

The builder swaps the default global allowlist of gitleaks 8.21.2 for a
strict one and points ``.gitleaks.toml`` at that file. These tests use a
small default-shaped document. The real default file is not in the tree.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import tomllib
from pathlib import Path

import pytest

from conftest import load_script

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SCRIPT = ROOT / "scripts" / "install_gitleaks.sh"
AGENTS = ROOT / "AGENTS.md"

MINI_DEFAULT = """title = "gitleaks config"

[allowlist]
description = "global allow lists"
regexes = [
    '''(?i)^true|false|null$''',
]
paths = [
    '''gitleaks\\.toml''',
]
stopwords = [
    "abc",
]

[[rules]]
id = "generic-api-key"
regex = '''(?i)key\\s*=\\s*([a-z0-9]{10,})'''
keywords = ["key"]

[[rules]]
id = "private-key"
regex = '''(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY'''
keywords = ["-----begin"]
"""


@pytest.fixture(scope="module")
def gsc():
    return load_script("gitleaks_strict_config")


def _strict_allowlist(gsc) -> dict:
    return tomllib.loads(gsc.STRICT_ALLOWLIST)["allowlist"]


def test_replace_global_allowlist_swaps_only_the_global_table(gsc):
    original = tomllib.loads(MINI_DEFAULT)
    replaced = tomllib.loads(gsc.replace_global_allowlist(MINI_DEFAULT))
    assert replaced["allowlist"] == _strict_allowlist(gsc)
    assert replaced["rules"] == original["rules"]
    assert replaced["title"] == original["title"]


@pytest.mark.parametrize(
    "text",
    [
        MINI_DEFAULT.replace("[allowlist]", "[allowlist-x]"),
        MINI_DEFAULT + "\n[allowlist]\npaths = ['''x''']\n",
        MINI_DEFAULT.replace("[allowlist]", "[Allowlist]"),
        MINI_DEFAULT + "\n[extend]\nuseDefault = true\n",
    ],
    ids=["missing", "twice", "case-variant", "extend"],
)
def test_replace_global_allowlist_rejects_other_shapes(gsc, text):
    with pytest.raises(gsc.StrictConfigError):
        gsc.replace_global_allowlist(text)


SHAPES_THE_DEFAULT_HIDES = [
    "k7Qm9pL2xV8nfalseR4wT6yH3cB5dF1aE0sZ",
    "truek7Qm9pL2xV8nR4wT6yH3cB5dF1aE0sZ",
    "k7Qm9pL2xV8nR4wT6yH3cB5dF1aE0sZnull",
]


def test_strict_regexes_match_only_whole_placeholder_values(gsc):
    regexes = [re.compile(item) for item in _strict_allowlist(gsc)["regexes"]]
    bad_default = re.compile(r"(?i)^true|false|null$")
    for secret in SHAPES_THE_DEFAULT_HIDES:
        assert bad_default.search(secret), secret
        assert not any(rx.search(secret) for rx in regexes), secret
    for placeholder in ["false", "TRUE", "null", "${API_KEY}", "aaaaaaaaaa"]:
        assert any(rx.search(placeholder) for rx in regexes), placeholder


def test_strict_allowlist_has_no_path_or_stopword_entries(gsc):
    allowlist = _strict_allowlist(gsc)
    assert sorted(allowlist) == ["description", "regexes"]
    assert r"(?i)^true|false|null$" not in allowlist["regexes"]


def test_extend_by_path_changes_only_the_use_default_line(gsc, tmp_path):
    for name in (".gitleaks.toml", ".gitleaks-emitted.toml"):
        text = (ROOT / name).read_text(encoding="utf-8")
        base = tmp_path / "gitleaks-default.toml"
        strict = gsc.extend_by_path(text, base)
        before = tomllib.loads(text)
        after = tomllib.loads(strict)
        assert after.pop("extend") == {"path": str(base)}
        before.pop("extend")
        assert after == before
        changed = [
            (old, new)
            for old, new in zip(text.splitlines(), strict.splitlines(), strict=True)
            if old != new
        ]
        assert changed == [("useDefault = true", f"path = '{base}'")]


@pytest.mark.parametrize(
    "text",
    [
        "[extend]\npath = 'x'\n",
        "[extend]\nuseDefault = true\nuseDefault = true\n",
        "[extend]\nUseDefault = true\n",
        "[extend]\nuseDefault = false\n",
    ],
    ids=["missing", "twice", "case-variant", "false"],
)
def test_extend_by_path_rejects_other_extend_shapes(gsc, tmp_path, text):
    with pytest.raises(gsc.StrictConfigError):
        gsc.extend_by_path(text, tmp_path / "base.toml")


@pytest.mark.parametrize(
    "base",
    [Path("/tmp/it's.toml"), Path("/tmp/line\nbreak.toml"), Path("target/gitleaks/base.toml")],
    ids=["quote", "newline", "relative"],
)
def test_extend_by_path_rejects_a_base_path_it_cannot_use(gsc, base):
    text = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    with pytest.raises(gsc.StrictConfigError):
        gsc.extend_by_path(text, base)


def test_verify_digest_accepts_only_the_pinned_bytes(gsc):
    data = MINI_DEFAULT.encode()
    good = hashlib.sha256(data).hexdigest()
    assert gsc.verify_digest(data, good) == MINI_DEFAULT
    with pytest.raises(gsc.StrictConfigError):
        gsc.verify_digest(data + b"\n", good)


def test_write_strict_configs_writes_base_and_one_file_per_config(gsc, tmp_path):
    configs = [ROOT / ".gitleaks.toml", ROOT / ".gitleaks-emitted.toml"]
    out = tmp_path / "out"
    written = gsc.write_strict_configs(MINI_DEFAULT, configs, out)
    assert [path.name for path in written] == ["gitleaks.toml", "gitleaks-emitted.toml"]
    base = out / gsc.BASE_NAME
    assert tomllib.loads(base.read_text(encoding="utf-8"))["allowlist"] == _strict_allowlist(gsc)
    for path in written:
        assert path.parent == out.resolve()
        assert tomllib.loads(path.read_text(encoding="utf-8"))["extend"] == {
            "path": str(base.resolve())
        }


def test_main_fails_closed_on_a_default_file_with_other_bytes(gsc, tmp_path, capsys):
    fake = tmp_path / "default.toml"
    fake.write_text(MINI_DEFAULT, encoding="utf-8")
    code = gsc.main(["--default", str(fake), "--out-dir", str(tmp_path / "out")])
    assert code == 1
    assert "sha256" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_pinned_default_matches_the_installed_release(gsc):
    assert gsc.DEFAULT_CONFIG_COMMIT in gsc.DEFAULT_CONFIG_URL
    assert re.fullmatch(r"[0-9a-f]{40}", gsc.DEFAULT_CONFIG_COMMIT)
    assert re.fullmatch(r"[0-9a-f]{64}", gsc.DEFAULT_CONFIG_SHA256)
    install = INSTALL_SCRIPT.read_text(encoding="utf-8")
    assert f"GITLEAKS_VERSION={gsc.GITLEAKS_VERSION}\n" in install


def test_require_strict_config_accepts_only_a_copy_that_extends_by_path(gsc, tmp_path):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    gsc.require_strict_config(strict)
    broken = tmp_path / "broken.toml"
    broken.write_text("[extend\n", encoding="utf-8")
    for config in (ROOT / ".gitleaks.toml", tmp_path / "absent.toml", broken):
        with pytest.raises(SystemExit, match="RVC_GITLEAKS_CONFIG"):
            gsc.require_strict_config(config)


def _repointed(strict: Path, extend: str, out: Path) -> Path:
    """Return a copy of ``strict`` whose ``[extend]`` table is ``extend``."""
    lines = strict.read_text(encoding="utf-8").splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if line.startswith("path = '"))
    lines[index] = extend
    out.write_text("".join(lines), encoding="utf-8")
    return out


def _base_text(gsc, case: str) -> str:
    strict_base = gsc.replace_global_allowlist(MINI_DEFAULT)
    return {
        "weak-default-allowlist": MINI_DEFAULT,
        "no-global-allowlist": MINI_DEFAULT.split("[allowlist]", 1)[0]
        + "[[rules]]" + MINI_DEFAULT.split("[[rules]]", 1)[1],
        "strict-base-extends-the-default": strict_base + "\n[extend]\nuseDefault = true\n",
        "strict-base-extends-a-path": strict_base + "\n[extend]\npath = '/abs/weak.toml'\n",
        "broken-toml": "[allowlist\n",
        "strict-base-extends-by-case-variant": strict_base + "\n[Extend]\nuseDefault = true\n",
        "strict-base-has-a-second-allowlist-spelling": strict_base
        + "\n[Allowlist]\nregexes = ['.*']\n",
        "strict-base-has-an-allowlists-array": strict_base + "\n[[allowlists]]\nregexes = ['.*']\n",
        "strict-base-has-a-non-ascii-key": strict_base + '\n["allowlİst"]\nregexes = [".*"]\n',
    }[case]


@pytest.mark.parametrize(
    "case",
    [
        "weak-default-allowlist",
        "no-global-allowlist",
        "strict-base-extends-the-default",
        "strict-base-extends-a-path",
        "broken-toml",
        "strict-base-extends-by-case-variant",
        "strict-base-has-a-second-allowlist-spelling",
        "strict-base-has-an-allowlists-array",
        "strict-base-has-a-non-ascii-key",
    ],
)
def test_require_strict_config_rejects_a_base_without_only_the_strict_allowlist(
    gsc, tmp_path, case
):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    base = tmp_path / "other-base.toml"
    base.write_text(_base_text(gsc, case), encoding="utf-8")
    config = _repointed(strict, f"path = '{base}'\n", tmp_path / "config.toml")
    with pytest.raises(SystemExit, match="RVC_GITLEAKS_CONFIG"):
        gsc.require_strict_config(config)


def test_require_strict_config_rejects_a_base_path_that_is_absent_or_relative(gsc, tmp_path):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    base = tmp_path / gsc.BASE_NAME
    relative = os.path.relpath(base)
    assert Path(relative).is_file() and not Path(relative).is_absolute()
    for extend in (f"path = '{tmp_path / 'absent.toml'}'\n", f"path = '{relative}'\n"):
        config = _repointed(strict, extend, tmp_path / "config.toml")
        with pytest.raises(SystemExit, match="RVC_GITLEAKS_CONFIG"):
            gsc.require_strict_config(config)


def test_require_strict_config_rejects_another_extend_key_beside_the_path(gsc, tmp_path):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    base = tmp_path / gsc.BASE_NAME
    for extra in ('disabledRules = ["private-key"]\n', "useDefault = true\n"):
        config = _repointed(strict, f"path = '{base}'\n{extra}", tmp_path / "config.toml")
        with pytest.raises(SystemExit, match="RVC_GITLEAKS_CONFIG"):
            gsc.require_strict_config(config)


def _refusal(gsc, config: Path) -> str:
    """Return the SystemExit message. Any other exception fails the test."""
    try:
        gsc.require_strict_config(config)
    except SystemExit as refused:
        return str(refused)
    except Exception as crash:  # noqa: BLE001 - the claim is "no crash"
        pytest.fail(f"require_strict_config crashed: {type(crash).__name__}")
    pytest.fail("require_strict_config accepted the config")


@pytest.mark.parametrize(
    "extend",
    [
        "path = '{base}'\n\n[Extend]\nuseDefault = true\n",
        "Path = '{base}'\npath = '{base}'\n",
        "path = 123\n",
    ],
    ids=["case-variant-table", "case-variant-key", "path-not-a-string"],
)
def test_require_strict_config_rejects_a_second_spelling_or_a_wrong_type(gsc, tmp_path, extend):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    text = extend.format(base=tmp_path / gsc.BASE_NAME)
    config = _repointed(strict, text, tmp_path / "config.toml")
    assert "RVC_GITLEAKS_CONFIG" in _refusal(gsc, config)


@pytest.mark.parametrize(
    "text",
    ['extend = ["path"]\n', "extend = 1\n", "[extend\n"],
    ids=["extend-array", "extend-integer", "broken"],
)
def test_require_strict_config_rejects_an_extend_that_is_not_a_table(gsc, tmp_path, text):
    config = tmp_path / "config.toml"
    config.write_text(text, encoding="utf-8")
    assert "RVC_GITLEAKS_CONFIG" in _refusal(gsc, config)


@pytest.mark.parametrize("target", ["config", "base"])
def test_require_strict_config_rejects_bytes_that_are_not_utf8(gsc, tmp_path, target):
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    victim = strict if target == "config" else tmp_path / gsc.BASE_NAME
    victim.write_bytes(victim.read_bytes() + b"\n# \xff\xfe\n")
    assert "RVC_GITLEAKS_CONFIG" in _refusal(gsc, strict)


@pytest.mark.parametrize(
    "extra",
    ["[Extend]\nuseDefault = true\n\n", '["allowl\u0130st"]\npaths = [".*"]\n\n'],
    ids=["weak-spelling-before-the-strict-one", "non-ascii-global-allowlist"],
)
def test_require_strict_config_rejects_a_config_key_that_viper_folds_onto_another(
    gsc, tmp_path, extra
):
    """Viper reads one of the two spellings. Go folds ``\u0130`` to ``i``."""
    strict = gsc.write_strict_configs(MINI_DEFAULT, [ROOT / ".gitleaks.toml"], tmp_path)[0]
    text = strict.read_text(encoding="utf-8")
    assert text.count("\n[extend]\n") == 1
    strict.write_text(text.replace("\n[extend]\n", "\n" + extra + "[extend]\n"), encoding="utf-8")
    assert "RVC_GITLEAKS_CONFIG" in _refusal(gsc, strict)


CANARIES = ("gitleaks_scope_canary", "gitleaks_line_shift_canary")


def test_synthetic_pem_is_one_rsa_private_key_block(gsc):
    dashes = "-" * 5
    lines = gsc.synthetic_pem().decode("ascii").split("\n")
    assert lines[0] == gsc.pem_marker("BEGIN") == dashes + "BEGIN RSA PRIVATE KEY" + dashes
    assert lines[2] == gsc.pem_marker("END") == dashes + "END RSA PRIVATE KEY" + dashes
    assert lines[3:] == [""]
    assert re.fullmatch(r"[A-Za-z0-9]{40,}", lines[1])


@pytest.mark.parametrize("name", CANARIES)
def test_each_canary_takes_the_pem_helper_from_the_shared_module(name):
    tree = ast.parse((ROOT / "scripts" / f"{name}.py").read_text(encoding="utf-8"))
    defined = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    assert defined.isdisjoint({"pem_marker", "synthetic_pem", "_pem"}), name
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "gitleaks_strict_config"
        for alias in node.names
    }
    assert "synthetic_pem" in imported, name


def test_scope_canary_puts_the_shared_pem_across_the_chunk_boundary(gsc):
    canary = load_script("gitleaks_scope_canary")
    assert gsc.synthetic_pem() in canary.chunk_boundary_files()["pem.rs"]


def test_agents_md_names_only_the_pinned_gitleaks_release(gsc):
    text = AGENTS.read_text(encoding="utf-8")
    assert f"gitleaks {gsc.GITLEAKS_VERSION}" in text
    named = set(re.findall(r"gitleaks v?(\d+\.\d+\.\d+)", text))
    assert named == {gsc.GITLEAKS_VERSION}


@pytest.mark.parametrize("reported", ["8.21.2", "8.21.2\n", "v8.21.2"])
def test_version_warning_is_silent_for_the_pinned_release(gsc, reported):
    assert gsc.GITLEAKS_VERSION == "8.21.2"
    assert gsc.version_warning(reported) is None


@pytest.mark.parametrize("reported", ["8.30.1", "8.21.20", "8.21.1"])
def test_version_warning_names_the_local_and_the_pinned_release(gsc, reported):
    warning = gsc.version_warning(reported)
    assert warning is not None
    assert f"gitleaks {reported}" in warning
    assert f"gitleaks {gsc.GITLEAKS_VERSION}" in warning
    assert "scripts/install_gitleaks.sh" in warning


def test_version_warning_reports_a_missing_binary(gsc):
    warning = gsc.version_warning(None)
    assert warning is not None
    assert "no gitleaks" in warning
    assert f"gitleaks {gsc.GITLEAKS_VERSION}" in warning


def _fake_gitleaks(tmp_path: Path, output: str, code: int = 0) -> Path:
    binary = tmp_path / "fake-gitleaks"
    binary.write_text(
        f"#!/bin/sh\n[ \"$1\" = version ] || exit 9\nprintf '{output}'\nexit {code}\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    return binary


def test_installed_version_runs_the_binary_that_the_scans_use(gsc, tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS_BIN", str(_fake_gitleaks(tmp_path, "8.99.7\\n")))
    assert gsc.installed_version() == "8.99.7"


def test_installed_version_is_none_without_a_working_binary(gsc, tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS_BIN", str(tmp_path / "absent"))
    assert gsc.installed_version() is None
    monkeypatch.setenv("GITLEAKS_BIN", str(_fake_gitleaks(tmp_path, "8.21.2", code=1)))
    assert gsc.installed_version() is None


def _main_with(gsc, tmp_path, monkeypatch, version):
    monkeypatch.setattr(gsc, "verify_digest", lambda data: data.decode("utf-8"))
    monkeypatch.setattr(gsc, "installed_version", lambda: version)
    default = tmp_path / "default.toml"
    default.write_text(MINI_DEFAULT, encoding="utf-8")
    return gsc.main(["--default", str(default), "--out-dir", str(tmp_path / "out")])


def test_main_warns_on_another_gitleaks_release_and_still_writes(gsc, tmp_path, monkeypatch, capsys):
    assert _main_with(gsc, tmp_path, monkeypatch, "8.30.1") == 0
    out, err = capsys.readouterr()
    assert "warning" in err
    assert "gitleaks 8.30.1" in err
    assert (tmp_path / "out" / "gitleaks.toml").is_file()
    assert "gitleaks.toml" in out


def test_main_is_quiet_for_the_pinned_release(gsc, tmp_path, monkeypatch, capsys):
    assert _main_with(gsc, tmp_path, monkeypatch, gsc.GITLEAKS_VERSION) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    "reported, drops",
    [
        ("8.21.2", True),
        ("v8.23.9\n", True),
        ("8.24.0", False),
        ("8.30.1", False),
        ("9.0.0", False),
        (None, False),
        ("dev", False),
        ("8.21", False),
    ],
)
def test_drops_digitless_generic_only_before_8_24_0(gsc, reported, drops):
    assert gsc.drops_digitless_generic(reported) is drops


def test_installed_version_takes_an_explicit_binary(gsc, tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS_BIN", str(tmp_path / "absent"))
    assert gsc.installed_version(str(_fake_gitleaks(tmp_path, "8.99.7"))) == "8.99.7"


def test_installed_version_treats_an_empty_gitleaks_bin_as_unset(gsc, tmp_path, monkeypatch):
    fake = _fake_gitleaks(tmp_path, "8.21.2")
    fake.rename(tmp_path / "gitleaks")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("GITLEAKS_BIN", "")
    assert gsc.installed_version() == "8.21.2"


def test_installed_version_is_none_for_empty_output(gsc, tmp_path, monkeypatch):
    monkeypatch.setenv("GITLEAKS_BIN", str(_fake_gitleaks(tmp_path, "  \\n")))
    assert gsc.installed_version() is None
