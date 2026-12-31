#!/usr/bin/env python3
"""Export a Hoodi slice for the storage gate (issue #1568) into sealed, sha256-pinned segments.

Each window of finalized slots becomes one `archiver` segment. After it is sealed, one line goes
into `OUT/pins.txt`: `<first slot> <last slot> <directory relative to OUT> <archive_sha256>`.

What the local node does not have comes from `--remote`, which is not trusted: an envelope must name
the block root and have the block hash of the bid, and a column must name the block root. cl-verify
checks the KZG proofs in the replay.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

SLOTS_PER_EPOCH = 32
SNAPPY_CHUNK = 65536


class ExportError(Exception):
    """The slice cannot be exported."""


class Block(NamedTuple):
    """The fields of a Gloas block (mainnet preset) that bind the rest of its slot."""

    slot: int
    parent_root: bytes
    parent_block_hash: bytes
    block_hash: bytes
    has_blobs: bool


def field(ssz: bytes, at: int, length: int) -> bytes:
    got = ssz[at : at + length]
    if len(got) != length:
        raise ExportError("the SSZ is too short")
    return got


def uint(ssz: bytes, at: int, length: int = 4) -> int:
    return int.from_bytes(field(ssz, at, length), "little")


def parse_block(ssz: bytes) -> Block:
    """The binding fields of a `SignedBeaconBlock`."""
    message = uint(ssz, 0)
    body = message + uint(ssz, message + 80)
    signed_bid, bid_end = body + uint(ssz, body + 384), body + uint(ssz, body + 388)
    bid = signed_bid + uint(ssz, signed_bid)
    return Block(
        slot=uint(ssz, message, 8),
        parent_root=field(ssz, message + 16, 32),
        parent_block_hash=field(ssz, bid, 32),
        block_hash=field(ssz, bid + 64, 32),
        has_blobs=bid + uint(ssz, bid + 188) < bid_end,
    )


def parse_envelope(ssz: bytes) -> tuple[bytes, bytes]:
    """`beacon_block_root` and `payload.block_hash` of a `SignedExecutionPayloadEnvelope`."""
    message = uint(ssz, 0)
    payload = message + uint(ssz, message)
    return field(ssz, message + 16, 32), field(ssz, payload + 472, 32)


def split_sidecars(ssz: bytes) -> list[bytes]:
    """The items of an SSZ list of `DataColumnSidecar`."""
    first = uint(ssz, 0) if ssz else 0
    at = [uint(ssz, i) for i in range(0, first, 4)] + [len(ssz)]
    return [ssz[a:b] for a, b in zip(at, at[1:])]


def snappy(raw: bytes) -> bytes:
    """`raw` in the snappy block format, as literals only."""
    out, length = bytearray(), len(raw)
    while length >= 0x80:
        out.append(length & 0x7F | 0x80)
        length >>= 7
    out.append(length)
    for at in range(0, len(raw), SNAPPY_CHUNK):
        chunk = raw[at : at + SNAPPY_CHUNK]
        out += bytes([61 << 2]) + (len(chunk) - 1).to_bytes(2, "little") + chunk
    return bytes(out)


class Api:
    """A beacon API. `get` retries what can change and returns None for a 404."""

    def __init__(self, url: str, interval: float = 0.0, attempts: int = 6):
        self.url, self.interval, self.attempts = url.rstrip("/"), interval, attempts
        self.next_at, self.lock = 0.0, threading.Lock()

    def get(self, path: str, accept: str = "application/octet-stream") -> bytes | None:
        headers = {"Accept": accept, "User-Agent": "storage-gate-export"}
        request = urllib.request.Request(self.url + path, headers=headers)
        why = ""
        for attempt in range(self.attempts):
            with self.lock:
                at = max(self.next_at, time.monotonic() + (2 ** (attempt - 1) if attempt else 0))
                self.next_at = at + self.interval
            time.sleep(max(0.0, at - time.monotonic()))
            try:
                with urllib.request.urlopen(request, timeout=30) as answer:
                    return answer.read()
            except OSError as error:
                if getattr(error, "code", None) == 404:
                    return None
                why = str(error)
        raise ExportError(f"{path}: {why} after {self.attempts} attempts")

    def json(self, path: str):
        body = self.get(path, "application/json")
        return None if body is None else json.loads(body)["data"]


class Slot(NamedTuple):
    """The objects of one slot that has a block, checked against that block, by topic."""

    root: bytes
    block: Block
    objects: dict[str, bytes]


class Source:
    """Reads the objects of a slot and checks that they belong together."""

    def __init__(self, local: Api, remote: Api, columns: list[int]):
        self.local, self.remote, self.columns = local, remote, columns
        # Asked once: what the local node no longer has is a 404 or a 500, and a retry only waits.
        self.once = Api(local.url, attempts=1)
        # The last block of the segment before.
        self.before: list[Slot] = []

    def slot(self, slot: int) -> Slot | None:
        """The objects of `slot`; None for a slot with no block."""
        ssz = self.local.get(f"/eth/v2/beacon/blocks/{slot}")
        named = self.local.json(f"/eth/v1/beacon/blocks/{slot}/root")
        if (ssz is None) != (named is None):
            raise ExportError(f"slot {slot}: the node has the block or its root, not the two")
        if ssz is None:
            return None
        root, block = bytes.fromhex(named["root"][2:]), parse_block(ssz)
        objects = {"beacon_block": ssz}
        envelope = self.envelope(slot, root, block)
        if envelope is not None:
            objects["execution_payload"] = envelope
        if block.has_blobs:
            objects |= self.sidecars(slot, root, envelope is not None)
        return Slot(root, block, objects)

    def of_local(self, path: str) -> bytes | None:
        try:
            return self.once.get(path)
        except ExportError:
            return None

    def envelope(self, slot: int, root: bytes, block: Block) -> bytes | None:
        path = f"/eth/v1/beacon/execution_payload_envelopes/{slot}"
        ssz = self.of_local(path) or self.remote.get(path)
        if ssz is None:
            return None
        named, block_hash = parse_envelope(ssz)
        if named != root:
            raise ExportError(f"slot {slot}: the envelope is of block 0x{named.hex()}")
        if block_hash != block.block_hash:
            raise ExportError(f"slot {slot}: the payload does not have the block hash of the bid")
        return ssz

    def sidecars(self, slot: int, root: bytes, revealed: bool) -> dict[str, bytes]:
        found: dict[int, bytes] = {}
        for get in (self.of_local, self.remote.get):
            missing = [str(c) for c in self.columns if c not in found]
            if not missing:
                break
            path = f"/eth/v1/debug/beacon/data_column_sidecars/{slot}?indices={','.join(missing)}"
            for sidecar in split_sidecars(get(path) or b""):
                if field(sidecar, 24, 32) != root:
                    raise ExportError(f"slot {slot}: a column is of another block")
                found[uint(sidecar, 0, 8)] = sidecar
        if any(c not in found for c in self.columns):
            # The builder did not reveal the payload, so nobody published its columns.
            if not revealed:
                return {}
            raise ExportError(f"slot {slot}: only the columns {sorted(found)}")
        return {f"data_column_sidecar_{c}": found[c] for c in self.columns}


def check_chain(slots: list[Slot]) -> None:
    """Each block is on the one before it, and a payload that a block builds on is there."""
    for parent, child in zip(slots, slots[1:]):
        slot = child.block.slot
        if child.block.parent_root != parent.root:
            raise ExportError(f"slot {slot}: the block is not on the block before it")
        full = child.block.parent_block_hash == parent.block.block_hash
        if full and "execution_payload" not in parent.objects:
            raise ExportError(f"slot {slot}: the payload of slot {parent.block.slot} is missing")


def last_sealed(source: Source, segment: Path) -> Slot:
    """The last block of `segment`, read again. It has an envelope only if `segment` has it."""
    files = (segment / "beacon_block").iterdir()
    name = max((file.name for file in files), key=lambda name: int(name.split("_")[0]))
    slot = source.slot(int(name.split("_")[0]))
    if slot is None or slot.root.hex() not in name:
        raise ExportError(f"{segment}: the node does not have the last block, {name}")
    if not (segment / "execution_payload" / name).exists():
        slot.objects.pop("execution_payload", None)
    return slot


def run_archiver(archiver: str, *args: str) -> str:
    return subprocess.run([archiver, *args], stdout=subprocess.PIPE, text=True, check=True).stdout


def seal(args: argparse.Namespace, source: Source, first: int, last: int) -> tuple[str, str]:
    """Exports the slots `first..=last` into one segment: its directory and its digest."""
    work = args.out / f".work-{first}"
    shutil.rmtree(work, ignore_errors=True)
    raw = work / "raw"
    raw.mkdir(parents=True)
    with ThreadPoolExecutor(4) as pool:
        slots = [s for s in pool.map(source.slot, range(first, last + 1)) if s]
    if not slots:
        raise ExportError(f"slots {first}..={last}: no block, use a larger --window")
    check_chain(source.before + slots)
    source.before = slots[-1:]
    objects = (item for slot in slots for item in slot.objects.items())
    for count, (topic, ssz) in enumerate(objects):
        name = f"{count:08}_{args.fork_digest}_{topic}.ssz_snappy"
        (raw / name).write_bytes(snappy(ssz))
    # One window over the slice, so that a capture is one segment.
    [sealed] = run_archiver(
        args.archiver, "capture", "--network", "hoodi", "--input", str(raw),
        "--out", str(work / "sealed"), "--host", "local", "--clock-source", "none",
        "--peer-count", "0", "--slots-per-segment", str(1 << 40),
    ).split()  # fmt: skip
    segment = f"hoodi/{Path(sealed).name}"
    target = args.out / segment
    target.parent.mkdir(exist_ok=True)
    # A segment without a pin is of an export that stopped before its line.
    shutil.rmtree(target, ignore_errors=True)
    Path(sealed).rename(target)
    digest = run_archiver(args.archiver, "verify", str(target)).split()[-1]
    shutil.rmtree(work)
    return segment, digest


def export(args: argparse.Namespace) -> None:
    args.out.mkdir(parents=True, exist_ok=True)
    pins = args.out / "pins.txt"
    text = pins.read_text(encoding="utf-8") if pins.exists() else ""
    if text and not text.endswith("\n"):
        # A stop cut off the last line. The segment that it names is exported again.
        text = text[: text.rfind("\n") + 1]
        os.truncate(pins, len(text.encode()))
    done = text.splitlines()
    first = int(done[-1].split(" ")[1]) + 1 if done else args.anchor
    local = Api(args.local)
    columns = [int(column) for column in args.columns.split(",")]
    source = Source(local, Api(args.remote, interval=0.2), columns)
    if done:
        source.before = [last_sealed(source, args.out / done[-1].split(" ")[2])]
    while first <= args.last:
        # The anchor has a segment of its own: a replay needs its payload before the first block.
        last = first if first == args.anchor else min(first + args.window - 1, args.last)
        while True:
            finality = local.json("/eth/v1/beacon/states/head/finality_checkpoints")
            if finality and int(finality["finalized"]["epoch"]) * SLOTS_PER_EPOCH >= last:
                break
            time.sleep(30)
        segment, digest = seal(args, source, first, last)
        with pins.open("a", encoding="utf-8") as out:
            out.write(f"{first} {last} {segment} {digest}\n")
        print(f"{first}..={last} {digest}", flush=True)
        first = last + 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--anchor", type=int, required=True, help="the slot of the anchor block")
    parser.add_argument("--last", type=int, required=True, help="the last slot")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--archiver", required=True, help="the archiver binary of testkit")
    parser.add_argument("--fork-digest", required=True, help="8 hex digits, checked by archiver")
    parser.add_argument("--local", default="http://127.0.0.1:5052")
    parser.add_argument("--remote", default="https://ethereum-hoodi-beacon-api.publicnode.com")
    parser.add_argument("--columns", required=True, help="for example 4,15,22")
    parser.add_argument("--window", type=int, default=128, help="slots per segment")
    try:
        export(parser.parse_args(argv))
    except (ExportError, subprocess.CalledProcessError) as error:
        print(f"storage_gate_export: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
