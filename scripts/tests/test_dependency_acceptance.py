"""The crates that `docs/dependency-acceptance.md` accepts are locked as the record says.

A change of the version, the checksum, the source or the dependency edges of an accepted crate in
Cargo.lock fails this test. The person who makes that change must vet the change and update the
record.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CARGO_LOCK = ROOT / "Cargo.lock"
RECORD = ROOT / "docs" / "dependency-acceptance.md"

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
SECTION = "## Accepted releases"
COLUMNS = 7

# Issue #981 (RSA N1 on #979): the wasm-only crates that rusqlite 0.41 added to Cargo.lock.
ISSUE_981_CRATES = {"sqlite-wasm-rs", "rsqlite-vfs"}

_NAME_RE = re.compile(r"`([A-Za-z0-9_-]+)`")
# SemVer 2.0.0, with the prerelease and build parts. crates.io versions can have both.
_VERSION_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
_CHECKSUM_RE = re.compile(r"`([0-9a-f]{64})`")
_REVIEWED_RE = re.compile(r"(\d{4}-\d{2}-\d{2})(?: .*)?")
_SEPARATOR_RE = re.compile(r"-{3,}")


class RecordError(ValueError):
    """A line of the Accepted releases table does not obey the record format."""


@dataclass(frozen=True)
class Row:
    name: str
    version: str
    checksum: str
    dependencies: frozenset[str]
    dependents: frozenset[str]


def _section(text: str) -> list[str]:
    lines = text.splitlines()
    if SECTION not in lines:
        raise RecordError(f"no '{SECTION}' section")
    start = lines.index(SECTION) + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
    return lines[start:end]


def _cells(line: str) -> list[str]:
    stripped = line.strip()
    if not stripped.endswith("|"):
        raise RecordError(f"the row does not end with '|': {line!r}")
    cells = [cell.strip() for cell in stripped[1:-1].split("|")]
    if len(cells) != COLUMNS:
        raise RecordError(f"the row has {len(cells)} cells, not {COLUMNS}: {line!r}")
    return cells


def _match(pattern: re.Pattern, cell: str, what: str, line: str) -> str:
    match = pattern.fullmatch(cell)
    if match is None:
        raise RecordError(f"bad {what} {cell!r}: {line!r}")
    return match.group(match.lastindex or 0)


def _names(cell: str, what: str, line: str) -> frozenset[str]:
    if cell == "none":
        return frozenset()
    names = [_match(_NAME_RE, part.strip(), what, line) for part in cell.split(",")]
    if len(set(names)) != len(names):
        raise RecordError(f"duplicate {what}: {line!r}")
    return frozenset(names)


def _row(line: str) -> Row:
    name, version, checksum, dependencies, dependents, added_by, reviewed = _cells(line)
    row = Row(
        name=_match(_NAME_RE, name, "crate", line),
        version=_match(_VERSION_RE, version, "version", line),
        checksum=_match(_CHECKSUM_RE, checksum, "checksum", line),
        dependencies=_names(dependencies, "dependency", line),
        dependents=_names(dependents, "dependent", line),
    )
    if not added_by:
        raise RecordError(f"blank 'Added by': {line!r}")
    try:
        date.fromisoformat(_match(_REVIEWED_RE, reviewed, "review date", line))
    except ValueError as error:
        raise RecordError(f"bad review date {reviewed!r}: {line!r}") from error
    return row


def parse_record(text: str) -> list[Row]:
    """Parse each row of the Accepted releases table.

    A row that does not parse, or a non-blank section line that is not a table line, is an error.
    """
    lines = [line for line in _section(text) if line.strip()]
    stray = [line for line in lines if not line.startswith("|")]
    if stray:
        raise RecordError(f"a line of the Accepted releases section is not a table line: {stray}")
    table = lines
    if len(table) < 3:
        raise RecordError("the Accepted releases table has no row")
    separator = _cells(table[1])
    if not all(_SEPARATOR_RE.fullmatch(cell) for cell in separator):
        raise RecordError(f"the second table line is not a separator: {table[1]!r}")
    rows = [_row(line) for line in table[2:]]
    keys = [(row.name, row.version) for row in rows]
    if len(set(keys)) != len(keys):
        raise RecordError("duplicate row in the Accepted releases table")
    return rows


def _dep_name(spec: str) -> str:
    return spec.split(" ")[0]


def _depends_on(package: dict, row: Row) -> bool:
    for spec in package.get("dependencies", []):
        parts = spec.split(" ")
        if parts[0] == row.name and (len(parts) == 1 or parts[1] == row.version):
            return True
    return False


def release_mismatches(rows: list[Row], packages: list[dict]) -> list[str]:
    """Each locked release of an accepted crate must be a row, with the same checksum."""
    problems = []
    for name in sorted({row.name for row in rows}):
        recorded = {(row.version, row.checksum) for row in rows if row.name == name}
        locked = {(p["version"], p.get("checksum", "")) for p in packages if p["name"] == name}
        if locked != recorded:
            problems.append(
                f"{name}: Cargo.lock has {sorted(locked)}, the record has {sorted(recorded)}"
            )
    return problems


def source_mismatches(rows: list[Row], packages: list[dict]) -> list[str]:
    names = {row.name for row in rows}
    return [
        f"{p['name']} {p['version']} is locked from {p.get('source')!r}"
        for p in packages
        if p["name"] in names and p.get("source") != CRATES_IO
    ]


def edge_mismatches(rows: list[Row], packages: list[dict]) -> list[str]:
    """The dependencies and the dependents of each accepted release, by crate name."""
    problems = []
    for row in rows:
        locked = [p for p in packages if (p["name"], p["version"]) == (row.name, row.version)]
        if not locked:
            continue  # release_mismatches reports it.
        dependencies = frozenset(_dep_name(spec) for spec in locked[0].get("dependencies", []))
        dependents = frozenset(p["name"] for p in packages if _depends_on(p, row))
        if dependencies != row.dependencies:
            problems.append(
                f"{row.name} {row.version}: dependencies {sorted(dependencies)} in Cargo.lock, "
                f"{sorted(row.dependencies)} in the record"
            )
        if dependents != row.dependents:
            problems.append(
                f"{row.name} {row.version}: dependents {sorted(dependents)} in Cargo.lock, "
                f"{sorted(row.dependents)} in the record"
            )
    return problems


def _lock_packages(text: str) -> list[dict]:
    return tomllib.loads(text)["package"]


def _record_rows() -> list[Row]:
    return parse_record(RECORD.read_text())


VET_AGAIN = "Vet the change and update docs/dependency-acceptance.md."


# The record and Cargo.lock of this tree.


def test_record_accepts_the_wasm_crates_of_issue_981():
    names = {row.name for row in _record_rows()}
    missing = ISSUE_981_CRATES - names
    assert not missing, f"docs/dependency-acceptance.md does not accept {sorted(missing)}"


def test_each_locked_release_of_an_accepted_crate_has_the_recorded_checksum():
    problems = release_mismatches(_record_rows(), _lock_packages(CARGO_LOCK.read_text()))
    assert not problems, f"{problems}. {VET_AGAIN}"


def test_each_accepted_crate_comes_from_crates_io():
    problems = source_mismatches(_record_rows(), _lock_packages(CARGO_LOCK.read_text()))
    assert not problems, problems


def test_each_accepted_release_has_the_recorded_dependency_edges():
    problems = edge_mismatches(_record_rows(), _lock_packages(CARGO_LOCK.read_text()))
    assert not problems, f"{problems}. {VET_AGAIN}"


# The record parser: a row that does not parse fails, it is never skipped.

HEADER = (
    "| Crate | Version | Checksum | Dependencies | Dependents | Added by | Reviewed |\n"
    "|---|---|---|---|---|---|---|\n"
)
CHECKSUM = "a" * 64
GOOD_ROW = f"| `demo` | 1.2.3 | `{CHECKSUM}` | `cc`, `libc` | `rusqlite` | #1 | 2026-12-05 (#981) |"


def _record(*rows: str) -> str:
    table = "".join(f"{row}\n" for row in rows)
    return f"# Record\n\n{SECTION}\n\n{HEADER}{table}\n## Next\n"


def test_parse_record_reads_every_cell_of_a_good_row():
    assert parse_record(_record(GOOD_ROW)) == [
        Row("demo", "1.2.3", CHECKSUM, frozenset({"cc", "libc"}), frozenset({"rusqlite"}))
    ]


def test_parse_record_reads_none_as_no_edge():
    row = f"| `demo` | 1.2.3 | `{CHECKSUM}` | none | none | #1 | 2026-12-05 |"
    assert parse_record(_record(row))[0].dependencies == frozenset()


@pytest.mark.parametrize(
    "version", ["1.0.0-rc.1", "2.0.9+zstd.1.5.5", "1.0.0-alpha.1+build.5", "0.0.0-x-y"]
)
def test_parse_record_reads_prerelease_and_build_versions(version):
    row = GOOD_ROW.replace("1.2.3", version)
    assert parse_record(_record(row))[0].version == version


def test_a_prerelease_row_is_checked_against_cargo_lock():
    row = GOOD_ROW.replace("1.2.3", "1.2.3-rc.1")
    packages = [{"name": "demo", "version": "1.2.3", "checksum": CHECKSUM}]
    assert release_mismatches(parse_record(_record(row)), packages)


# Another good row, so that a skipped bad row cannot pass as "the table has no row".
OTHER_ROW = GOOD_ROW.replace("`demo`", "`other`")

BAD_ROWS = {
    "63-digit checksum": (GOOD_ROW.replace(CHECKSUM, "a" * 63), "bad checksum"),
    "65-digit checksum": (GOOD_ROW.replace(CHECKSUM, "a" * 65), "bad checksum"),
    "uppercase checksum": (GOOD_ROW.replace(CHECKSUM, "A" * 64), "bad checksum"),
    "checksum without backticks": (GOOD_ROW.replace(f"`{CHECKSUM}`", CHECKSUM), "bad checksum"),
    "crate without backticks": (GOOD_ROW.replace("`demo`", "demo"), "bad crate"),
    "dependency without backticks": (GOOD_ROW.replace("`cc`", "cc"), "bad dependency"),
    "dependent without backticks": (GOOD_ROW.replace("`rusqlite`", "rusqlite"), "bad dependent"),
    "blank dependencies": (GOOD_ROW.replace("`cc`, `libc`", ""), "bad dependency"),
    "duplicate dependency": (
        GOOD_ROW.replace("`cc`, `libc`", "`cc`, `cc`"),
        "duplicate dependency",
    ),
    "two-part version": (GOOD_ROW.replace("1.2.3", "1.2"), "bad version"),
    "leading-zero version": (GOOD_ROW.replace("1.2.3", "01.2.3"), "bad version"),
    "empty prerelease": (GOOD_ROW.replace("1.2.3", "1.2.3-"), "bad version"),
    "empty build": (GOOD_ROW.replace("1.2.3", "1.2.3+"), "bad version"),
    "blank Added by": (GOOD_ROW.replace("| #1 |", "|  |"), "blank 'Added by'"),
    "blank Reviewed": (GOOD_ROW.replace("2026-12-05 (#981)", ""), "bad review date"),
    "Reviewed without a date": (GOOD_ROW.replace("2026-12-05 (#981)", "#981"), "bad review date"),
    "Reviewed with an impossible date": (
        GOOD_ROW.replace("2026-12-05", "2026-13-05"),
        "bad review date",
    ),
    "missing cell": (GOOD_ROW.replace(" #1 |", ""), "6 cells, not 7"),
    "extra cell": (GOOD_ROW + " x |", "8 cells, not 7"),
    "no closing pipe": (GOOD_ROW.removesuffix(" |"), "does not end with"),
}


@pytest.mark.parametrize("case", BAD_ROWS.values(), ids=BAD_ROWS.keys())
def test_parse_record_fails_on_a_row_that_does_not_parse(case):
    row, reason = case
    with pytest.raises(RecordError, match=re.escape(reason)):
        parse_record(_record(OTHER_ROW, row))


NOT_TABLE_LINES = {
    "row without the leading pipe": GOOD_ROW.removeprefix("| "),
    "row with an indented pipe": "  " + GOOD_ROW,
    "prose line": "Accepted after review.",
}


@pytest.mark.parametrize("line", NOT_TABLE_LINES.values(), ids=NOT_TABLE_LINES.keys())
def test_parse_record_fails_on_a_section_line_that_is_not_a_table_line(line):
    with pytest.raises(RecordError, match="not a table line"):
        parse_record(_record(OTHER_ROW, line))


def test_parse_record_fails_on_a_duplicate_row():
    with pytest.raises(RecordError, match="duplicate row"):
        parse_record(_record(GOOD_ROW, GOOD_ROW))


def test_parse_record_fails_on_a_table_without_rows():
    with pytest.raises(RecordError, match="no row"):
        parse_record(_record())


def test_parse_record_fails_without_the_section():
    with pytest.raises(RecordError, match="no '## Accepted releases' section"):
        parse_record(_record(GOOD_ROW).replace(SECTION, "## Accepted"))


def test_a_dependent_counts_only_for_the_release_it_names():
    rows = parse_record(
        _record(
            GOOD_ROW.replace("`rusqlite`", "none"),
            GOOD_ROW.replace("1.2.3", "2.0.0").replace("`rusqlite`", "`app`"),
        )
    )
    packages = [
        {"name": "demo", "version": "1.2.3", "dependencies": ["cc", "libc"]},
        {"name": "demo", "version": "2.0.0", "dependencies": ["cc", "libc"]},
        {"name": "app", "version": "0.1.0", "dependencies": ["demo 2.0.0"]},
    ]
    assert edge_mismatches(rows, packages) == []


# Modified Cargo.lock fixtures: each edge change trips a re-vet trigger of the record.


def _replaced(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, f"the fixture anchor is not unique in the lock: {old!r}"
    return text.replace(old, new)


def _locked_version(text: str, name: str) -> str:
    versions = [p["version"] for p in _lock_packages(text) if p["name"] == name]
    assert len(versions) == 1, f"{name}: expected one release in the lock, got {versions}"
    return versions[0]


def _package_head(text: str, name: str) -> str:
    """The first lines of a workspace package in the lock, with its version from that lock."""
    return f'name = "{name}"\nversion = "{_locked_version(text, name)}"\n'


SQLITE_WASM_RS_DEPS = 'dependencies = [\n "cc",\n "rsqlite-vfs",\n]'


def _bindgen_enabled(text: str) -> str:
    # rusqlite `buildtime_bindgen` enables `sqlite-wasm-rs/bindgen`.
    return _replaced(
        text, SQLITE_WASM_RS_DEPS, 'dependencies = [\n "bindgen",\n "cc",\n "rsqlite-vfs",\n]'
    )


def _workspace_crate_depends_directly(text: str) -> str:
    anchor = _package_head(text, "rvc-slashing") + "dependencies = [\n"
    return _replaced(text, anchor, anchor + ' "sqlite-wasm-rs",\n')


def _dependency_removed(text: str) -> str:
    return _replaced(text, SQLITE_WASM_RS_DEPS, 'dependencies = [\n "cc",\n]')


EDGE_CHANGES = {
    "bindgen enabled": (_bindgen_enabled, "dependencies ['bindgen', 'cc', 'rsqlite-vfs']"),
    "workspace crate depends directly": (
        _workspace_crate_depends_directly,
        "dependents ['rusqlite', 'rvc-slashing']",
    ),
    "dependency removed": (_dependency_removed, "dependencies ['cc']"),
}


def _edge_problems(text: str) -> list[str]:
    return edge_mismatches(_record_rows(), _lock_packages(text))


@pytest.mark.parametrize("change", EDGE_CHANGES.values(), ids=EDGE_CHANGES.keys())
def test_an_edge_change_in_cargo_lock_fails(change):
    modify, expected = change
    problems = _edge_problems(modify(CARGO_LOCK.read_text()))
    assert any(expected in problem for problem in problems), problems


def _workspace_version_bumped(text: str) -> str:
    head = _package_head(text, "rvc-slashing")
    return _replaced(text, head, 'name = "rvc-slashing"\nversion = "99.0.0"\n')


def test_a_workspace_version_bump_alone_keeps_the_edges():
    bumped = _workspace_version_bumped(CARGO_LOCK.read_text())
    assert _locked_version(bumped, "rvc-slashing") == "99.0.0"
    assert _edge_problems(bumped) == []


def test_the_direct_dependency_fixture_follows_a_workspace_version_bump():
    bumped = _workspace_version_bumped(CARGO_LOCK.read_text())
    problems = _edge_problems(_workspace_crate_depends_directly(bumped))
    assert any("dependents ['rusqlite', 'rvc-slashing']" in problem for problem in problems)
