"""Tests of scripts/storage_gate_export.py: what it refuses, and a resumed export (issue #1568)."""

from __future__ import annotations

import importlib.util
from itertools import count
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "storage_gate_export", ROOT / "scripts" / "storage_gate_export.py"
)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

COLUMNS = [4, 15]
TOPICS = ["beacon_block", "execution_payload", "data_column_sidecar_4", "data_column_sidecar_15"]


def le(value: int, size: int = 4) -> bytes:
    return value.to_bytes(size, "little")


def root_of(slot: int) -> bytes:
    return bytes([slot]) * 32


def hash_of(slot: int) -> bytes:
    return bytes([0x80 + slot]) * 32


def block(slot: int, parent: int, full: bool = True) -> bytes:
    """The SSZ layout of a Gloas block: only the fields that the exporter reads have values."""
    parent_hash = hash_of(parent) if full else bytes(32)
    bid = bytearray(224)
    bid[0:32], bid[64:96], bid[188:192] = parent_hash, hash_of(slot), le(224)
    signed_bid = le(100) + bytes(96) + bytes(bid) + bytes(48)
    body = bytearray(396)
    body[384:388], body[388:392] = le(396), le(396 + len(signed_bid))
    message = le(slot, 8) + bytes(8) + root_of(parent) + bytes(32) + le(84)
    return le(100) + bytes(96) + message + bytes(body) + signed_bid


def envelope(slot: int, root: bytes | None = None, block_hash: bytes | None = None) -> bytes:
    message = le(80) + le(0) + bytes(8) + (root or root_of(slot)) + bytes(32)
    return le(100) + bytes(96) + message + bytes(472) + (block_hash or hash_of(slot))


def sidecars(slot: int, indices: list[int]) -> bytes:
    items = [le(i, 8) + bytes(8) + le(slot, 8) + root_of(slot) + b"cells" for i in indices]
    offsets = [le(4 * len(items) + n * 61) for n in range(len(items))]
    return b"".join(offsets + items)


class Node:
    """An `Api` with the objects of `slots`. A path that is not there is a 404."""

    def __init__(self, blocks: dict[int, bytes], envelopes: dict[int, bytes], columns: list[int]):
        self.url, self.blocks, self.envelopes, self.columns = "", blocks, envelopes, columns

    def get(self, path: str) -> bytes | None:
        name, _, query = path.partition("?indices=")
        slot = int(name.split("/")[-1])
        if "/blocks/" in name:
            return self.blocks.get(slot)
        if "envelopes" in name:
            return self.envelopes.get(slot)
        wanted = [int(c) for c in query.split(",")]
        return sidecars(slot, [c for c in wanted if c in self.columns])

    def json(self, path: str):
        if "finality" in path:
            return {"finalized": {"epoch": "1"}}
        slot = int(path.split("/")[-2])
        return {"root": "0x" + root_of(slot).hex()} if slot in self.blocks else None


def source(local: Node, remote: Node) -> "gate.Source":
    made = gate.Source(local, remote, COLUMNS)
    made.once = local
    return made


def test_the_second_url_fills_what_the_local_node_does_not_have():
    local = Node({7: block(7, 6)}, {}, [4])
    remote = Node({}, {7: envelope(7)}, [4, 15])
    slot = source(local, remote).slot(7)
    assert list(slot.objects) == TOPICS
    assert slot.block.block_hash == hash_of(7)
    assert source(local, remote).slot(8) is None, "a slot with no block"

    failing = source(local, remote)
    failing.once = gate.Api("http://x", attempts=0)  # Each request fails, as with a 500.
    assert list(failing.slot(7).objects) == TOPICS

    for method in ("json", "get"):
        local = Node({7: block(7, 6)}, {}, COLUMNS)
        setattr(local, method, lambda _: None)
        with pytest.raises(gate.ExportError, match="slot 7: the node has the block or its root"):
            source(local, remote).slot(7)


def test_an_envelope_that_does_not_bind_is_refused():
    local = Node({7: block(7, 6)}, {}, COLUMNS)
    for given, why in [
        (envelope(7, root=root_of(9)), "the envelope is of block"),
        (envelope(7, block_hash=hash_of(9)), "the block hash of the bid"),
        (envelope(7)[:500], "the SSZ is too short"),
    ]:
        with pytest.raises(gate.ExportError, match=why):
            source(local, Node({}, {7: given}, [])).slot(7)


def test_columns_are_missing_only_with_the_payload():
    local = Node({7: block(7, 6)}, {}, [4])
    with pytest.raises(gate.ExportError, match=r"only the columns \[4\]"):
        source(local, Node({}, {7: envelope(7)}, [])).slot(7)
    withheld = source(local, Node({}, {}, [])).slot(7)
    assert list(withheld.objects) == ["beacon_block"]


def test_the_chain_of_a_window_is_checked():
    def at(slot: int, parent: int, full: bool, payload: bool) -> "gate.Slot":
        ssz = block(slot, parent, full)
        objects = {"execution_payload": b""} if payload else {}
        return gate.Slot(root_of(slot), gate.parse_block(ssz), objects)

    gate.check_chain([at(7, 6, True, True), at(8, 7, True, False), at(10, 8, False, True)])
    with pytest.raises(gate.ExportError, match="slot 9: the block is not on the block before"):
        gate.check_chain([at(7, 6, True, True), at(9, 8, True, True)])


def test_snappy_is_literals_of_at_most_64_kib():
    raw = bytes(range(256)) * 300
    first, second = b"\xf4\xff\xff" + raw[:65536], b"\xf4" + le(11263, 2) + raw[65536:]
    assert gate.snappy(raw) == b"\x80\xd8\x04" + first + second


@pytest.fixture
def exported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A node with the slots 1 to 6, the inputs of each segment, and an export of the slots up to
    `last` in windows of 2. The archiver is a stub here: its own tests cover it."""
    blocks = {slot: block(slot, slot - 1) for slot in range(1, 7)}
    node = Node(blocks, {slot: envelope(slot) for slot in blocks}, COLUMNS)
    calls = []

    def archiver(_: str, *args: str) -> str:
        if args[0] == "verify":
            return f"{args[1]}: ok, archive_sha256 {'ab' * 32}\n"
        flags = dict(zip(args[1::2], args[2::2]))
        calls.append(sorted(p.name for p in Path(flags["--input"]).iterdir()))
        # The first slot of the window. Each slot has a block.
        slots = count(int(Path(flags["--input"]).parent.name.removeprefix(".work-")))
        segment = Path(flags["--out"]) / "hoodi" / f"segment-{len(calls)}"
        for file in calls[-1]:
            topic = file.split("_", 2)[2].removesuffix(".ssz_snappy")
            slot = next(slots) if topic == "beacon_block" else slot  # noqa: F821
            (segment / topic).mkdir(parents=True, exist_ok=True)
            (segment / topic / f"{slot}_0x{root_of(slot).hex()}.ssz_snappy").touch()
        return f"{segment}\n"

    monkeypatch.setattr(gate, "Api", lambda *_, **__: node)
    monkeypatch.setattr(gate, "run_archiver", archiver)
    args = ["--anchor", "1", "--out", str(tmp_path), "--archiver", "x", "--window", "2",
            "--fork-digest", "5ad30129", "--columns", "4,15"]  # fmt: skip
    return node, calls, lambda last: gate.main([*args, "--last", str(last)])


def test_an_export_resumes_after_the_last_pin(tmp_path: Path, exported):
    _, calls, export = exported
    assert (export(4), export(5)) == (0, 0)
    pins = (tmp_path / "pins.txt").read_text(encoding="utf-8").splitlines()
    slots = ["1 1", "2 3", "4 4", "5 5"]
    assert pins == [f"{at} hoodi/segment-{n} {'ab' * 32}" for n, at in enumerate(slots, 1)]
    assert calls[3] == [f"{n:08}_5ad30129_{t}.ssz_snappy" for n, t in enumerate(TOPICS)]
    assert not list(tmp_path.glob(".work-*"))


@pytest.mark.parametrize("cut", [1, 40, 75])
def test_an_export_resumes_after_a_pin_that_is_cut_off(cut: int, tmp_path: Path, exported):
    """A stop during the write of the last line: only its end, its digest, or nearly all is missing."""
    _, calls, export = exported
    assert export(5) == 0
    pins = tmp_path / "pins.txt"
    whole = pins.read_text(encoding="utf-8")
    pins.write_text(whole[:-cut], encoding="utf-8")
    assert export(5) == 0
    lines, again = whole.splitlines(), pins.read_text(encoding="utf-8").splitlines()
    assert again[:-1] == lines[:-1], "the whole lines stay"
    assert again[-1] == lines[-1].replace("segment-3", "segment-4")
    assert calls[3] == calls[2], "the segment of the cut line comes again"


@pytest.mark.parametrize("hole", [1, 3])
def test_a_hole_at_the_border_of_two_windows_is_refused(hole: int, exported, capsys):
    """The payload of the anchor, or of the last block of a window, on which the next block builds."""
    node, calls, export = exported
    payload = node.envelopes.pop(hole)
    assert export(5) == 1
    assert f"slot {hole + 1}: the payload of slot {hole} is missing" in capsys.readouterr().err
    # The payload that comes later is not in the segment that is sealed.
    sealed, node.envelopes[hole] = len(calls), payload
    assert (export(5), len(calls)) == (1, sealed)
