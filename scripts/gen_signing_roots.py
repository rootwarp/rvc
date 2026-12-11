#!/usr/bin/env python3
"""Emit Gloas container and L3 signing-root vectors from eth-ssz-specs.

Pinned to eth-ssz-specs==0.1.0. Imports that package and the stdlib only.
Implements pyspec compute_domain / get_domain / compute_signing_root and the
Gloas containers using eth-ssz-specs types (the SSZ library pyspec uses at
the pinned SPEC_TAG). Fork version, genesis validators root, and spec tag come
from argv. DOMAIN_* bytes are parsed from the pinned beacon-chain spec
(not hardcoded).

--out is the 4.0 PTC / proposer-preferences artifact. --gloas-out is the
island L3 artifact (block, aggregate-and-proof, envelope, AttestationData
index=1). With --duty-roots, --out is the aggregate and sync-committee duty
artifact instead. This file must not name a destination.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from importlib.metadata import version
from pathlib import Path
from subprocess import run

if sys.version_info < (3, 12):
    raise SystemExit(
        f"error: python >= 3.12 required, got {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )

from ssz import BitList, BitVector, Boolean, ByteVector, Container, Root, Uint64, hash_tree_root

SPEC_TAG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SPEC_REL_RE = re.compile(r"^specs/[A-Za-z0-9._/-]+\.md$")
DOMAIN_ROW_RE = re.compile(
    r"`(DOMAIN_[A-Z0-9_]+)`\s*\|\s*"
    r"`DomainType\(['\"]0x([0-9A-Fa-f]{8})['\"]\)`"
)
LEGACY_DOMAIN_NAMES = (
    "DOMAIN_PTC_ATTESTER",
    "DOMAIN_PROPOSER_PREFERENCES",
)
ISLAND_DOMAIN_NAMES = (
    "DOMAIN_BEACON_PROPOSER",
    "DOMAIN_BEACON_ATTESTER",
    "DOMAIN_AGGREGATE_AND_PROOF",
    "DOMAIN_BEACON_BUILDER",
)
ALL_DOMAIN_NAMES = LEGACY_DOMAIN_NAMES + ISLAND_DOMAIN_NAMES

# Deterministic non-zero objects (not mix_in_length, not a random case).
DATA_BEACON_BLOCK_ROOT = bytes.fromhex("11" * 32)
DATA_SLOT = 1
DATA_PAYLOAD_PRESENT = True
DATA_BLOB_DATA_AVAILABLE = False
MESSAGE_VALIDATOR_INDEX = 7
MESSAGE_SIGNATURE = bytes.fromhex("22" * 96)
PREFS_DEPENDENT_ROOT = bytes.fromhex("33" * 32)
PREFS_PROPOSAL_SLOT = 32
PREFS_VALIDATOR_INDEX = 3
PREFS_FEE_RECIPIENT = bytes.fromhex("44" * 20)
PREFS_TARGET_GAS_LIMIT = 36_000_000

# Official ssz_static minimal gloas ssz_random/case_0 object roots at SPEC_TAG.
# BeaconBlock object root at v1.7.0-beta.2 (8.9b / #341 triage: official roots.yaml
# moved vs v1.7.0-beta.0; container schema unchanged — ssz_random fixtures regen).
OBJECT_BEACON_BLOCK_ROOT = bytes.fromhex(
    "48a53d64787571e6ebcc38394e3ee340e1345676d809b7eefe7dce9f1b79e9da"
)
OBJECT_AGGREGATE_AND_PROOF_ROOT = bytes.fromhex(
    "8e20d3aab21ae5374ec249d072afa489e501d89e5c098f6792b2771cf5509bd1"
)
OBJECT_EXECUTION_PAYLOAD_ENVELOPE_ROOT = bytes.fromhex(
    "98f593cc36356b342abda8c5d87daa12afb5ea0595eeeb7393bf04d39acc381a"
)

# Generated AttestationData row with index = 1 (ssz_static case_0 is not index=1).
DATA_ATTESTATION_SLOT = 1
DATA_ATTESTATION_INDEX = 1
DATA_ATTESTATION_BEACON_BLOCK_ROOT = bytes.fromhex("11" * 32)
DATA_ATTESTATION_SOURCE_EPOCH = 0
DATA_ATTESTATION_SOURCE_ROOT = bytes.fromhex("00" * 32)
DATA_ATTESTATION_TARGET_EPOCH = 0
DATA_ATTESTATION_TARGET_ROOT = bytes.fromhex("00" * 32)


class Bytes4(ByteVector):
    LENGTH = 4


class Bytes20(ByteVector):
    LENGTH = 20


class Bytes96(ByteVector):
    LENGTH = 96


class DomainType(Bytes4):
    pass


class Version(Bytes4):
    pass


class Domain(Root):
    pass


class ExecutionAddress(Bytes20):
    pass


class BLSSignature(Bytes96):
    pass


class ForkData(Container):
    current_version: Version
    genesis_validators_root: Root


class SigningData(Container):
    object_root: Root
    domain: Domain


class PayloadAttestationData(Container):
    beacon_block_root: Root
    slot: Uint64
    payload_present: Boolean
    blob_data_available: Boolean


class PayloadAttestationMessage(Container):
    validator_index: Uint64
    data: PayloadAttestationData
    signature: BLSSignature


class ProposerPreferences(Container):
    dependent_root: Root
    proposal_slot: Uint64
    validator_index: Uint64
    fee_recipient: ExecutionAddress
    target_gas_limit: Uint64


class Checkpoint(Container):
    epoch: Uint64
    root: Root


class AttestationData(Container):
    slot: Uint64
    index: Uint64
    beacon_block_root: Root
    source: Checkpoint
    target: Checkpoint


def hex_bytes(node: bytes) -> str:
    return "0x" + bytes(node).hex()


def hex32(node: bytes) -> str:
    raw = bytes(node)
    if len(raw) != 32:
        raise SystemExit(f"error: expected 32-byte node, got {len(raw)}")
    return hex_bytes(raw)


def load_consensus_spec(spec_tag: str, relpath: str) -> str:
    if not SPEC_TAG_RE.fullmatch(spec_tag) or spec_tag in {".", ".."}:
        raise SystemExit(f"error: invalid spec-tag {spec_tag!r}")
    if not SPEC_REL_RE.fullmatch(relpath) or ".." in relpath:
        raise SystemExit(f"error: invalid spec path {relpath!r}")
    url = (
        "https://raw.githubusercontent.com/ethereum/consensus-specs/"
        + spec_tag
        + "/"
        + relpath
    )
    result = run(
        [
            "curl",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "-fsSL",
            "--retry",
            "3",
            "--retry-delay",
            "1",
            "--connect-timeout",
            "30",
            url,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        err = (result.stderr or result.stdout or "curl failed").strip()
        raise SystemExit(f"error: failed to fetch {relpath}: {err}")
    if not result.stdout.strip():
        raise SystemExit(f"error: {relpath} was empty")
    return result.stdout


def parse_domain_types(markdown: str, names: tuple[str, ...]) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for match in DOMAIN_ROW_RE.finditer(markdown):
        found[match.group(1)] = bytes.fromhex(match.group(2))
    missing = [name for name in names if name not in found]
    if missing:
        raise SystemExit(
            "error: pyspec beacon-chain.md missing " + ", ".join(missing)
        )
    return {name: found[name] for name in names}


def parse_hex_bytes(label: str, raw: str, length: int) -> bytes:
    s = raw.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    try:
        out = bytes.fromhex(s)
    except ValueError as exc:
        raise SystemExit(f"error: {label} is not hex: {raw}") from exc
    if len(out) != length:
        raise SystemExit(f"error: {label} must be {length} bytes, got {len(out)}")
    return out


def compute_fork_data_root(current_version: Version, genesis_validators_root: Root) -> Root:
    """pyspec compute_fork_data_root (phase0)."""
    return hash_tree_root(
        ForkData(
            current_version=current_version,
            genesis_validators_root=genesis_validators_root,
        )
    )


def compute_domain(
    domain_type: DomainType,
    fork_version: Version | None = None,
    genesis_validators_root: Root | None = None,
) -> Domain:
    """pyspec compute_domain (phase0)."""
    if fork_version is None:
        fork_version = Version()
    if genesis_validators_root is None:
        genesis_validators_root = Root()
    fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root)
    return Domain(bytes(domain_type) + bytes(fork_data_root)[:28])


def get_domain(
    domain_type: DomainType,
    fork_version: Version,
    genesis_validators_root: Root,
) -> Domain:
    """pyspec get_domain at the current fork (KAT has no BeaconState)."""
    return compute_domain(domain_type, fork_version, genesis_validators_root)


def compute_signing_root(ssz_object: Container, domain: Domain) -> Root:
    """pyspec compute_signing_root (phase0)."""
    return hash_tree_root(
        SigningData(
            object_root=hash_tree_root(ssz_object),
            domain=domain,
        )
    )


def yaml_bool(value: bool) -> str:
    return "true" if value else "false"


def payload_attestation_data() -> PayloadAttestationData:
    return PayloadAttestationData(
        beacon_block_root=Root(DATA_BEACON_BLOCK_ROOT),
        slot=Uint64(DATA_SLOT),
        payload_present=Boolean(DATA_PAYLOAD_PRESENT),
        blob_data_available=Boolean(DATA_BLOB_DATA_AVAILABLE),
    )


def payload_attestation_message(data: PayloadAttestationData) -> PayloadAttestationMessage:
    return PayloadAttestationMessage(
        validator_index=Uint64(MESSAGE_VALIDATOR_INDEX),
        data=data,
        signature=BLSSignature(MESSAGE_SIGNATURE),
    )


def proposer_preferences() -> ProposerPreferences:
    return ProposerPreferences(
        dependent_root=Root(PREFS_DEPENDENT_ROOT),
        proposal_slot=Uint64(PREFS_PROPOSAL_SLOT),
        validator_index=Uint64(PREFS_VALIDATOR_INDEX),
        fee_recipient=ExecutionAddress(PREFS_FEE_RECIPIENT),
        target_gas_limit=Uint64(PREFS_TARGET_GAS_LIMIT),
    )


def attestation_data_index_one() -> AttestationData:
    return AttestationData(
        slot=Uint64(DATA_ATTESTATION_SLOT),
        index=Uint64(DATA_ATTESTATION_INDEX),
        beacon_block_root=Root(DATA_ATTESTATION_BEACON_BLOCK_ROOT),
        source=Checkpoint(
            epoch=Uint64(DATA_ATTESTATION_SOURCE_EPOCH),
            root=Root(DATA_ATTESTATION_SOURCE_ROOT),
        ),
        target=Checkpoint(
            epoch=Uint64(DATA_ATTESTATION_TARGET_EPOCH),
            root=Root(DATA_ATTESTATION_TARGET_ROOT),
        ),
    )


def python_version() -> str:
    return (
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )


def sha256_text(*parts: str) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(part.encode("utf-8"))
    return h.hexdigest()


def argv_record() -> str:
    return " ".join(sys.argv[1:])


def flipped_fork_version(fork_version: Version) -> Version:
    raw = bytearray(bytes(fork_version))
    raw[-1] ^= 0x01
    return Version(bytes(raw))


def write_yaml(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(body, encoding="utf-8", newline="\n")
    tmp.replace(path)


def emit_yaml(
    spec_tag: str,
    fork_version: Version,
    genesis_validators_root: Root,
    domains: dict[str, bytes],
) -> str:
    data = payload_attestation_data()
    message = payload_attestation_message(data)
    prefs = proposer_preferences()

    ptc_domain = get_domain(
        DomainType(domains["DOMAIN_PTC_ATTESTER"]),
        fork_version,
        genesis_validators_root,
    )
    prefs_domain = get_domain(
        DomainType(domains["DOMAIN_PROPOSER_PREFERENCES"]),
        fork_version,
        genesis_validators_root,
    )

    data_root = hash_tree_root(data)
    message_root = hash_tree_root(message)
    prefs_root = hash_tree_root(prefs)
    data_signing = compute_signing_root(data, ptc_domain)
    prefs_signing = compute_signing_root(prefs, prefs_domain)

    lines = [
        "# Gloas container roots and L3 signing roots from eth-ssz-specs==0.1.0.",
        "# compute_domain / get_domain / compute_signing_root match pyspec phase0.",
        "# DOMAIN_PTC_ATTESTER / DOMAIN_PROPOSER_PREFERENCES parsed from gloas beacon-chain.md.",
        "# Do not copy mix_in_length-wrapped list roots into this file.",
        "package: eth-ssz-specs==0.1.0",
        f"spec_tag: {spec_tag}",
        f"fork_version: '{hex_bytes(fork_version)}'",
        f"genesis_validators_root: '{hex32(genesis_validators_root)}'",
        f"domain_ptc_attester: '{hex_bytes(domains['DOMAIN_PTC_ATTESTER'])}'",
        f"domain_proposer_preferences: '{hex_bytes(domains['DOMAIN_PROPOSER_PREFERENCES'])}'",
        "containers:",
        "  - name: PayloadAttestationData",
        "    value:",
        f"      beacon_block_root: '0x{DATA_BEACON_BLOCK_ROOT.hex()}'",
        f"      slot: {DATA_SLOT}",
        f"      payload_present: {yaml_bool(DATA_PAYLOAD_PRESENT)}",
        f"      blob_data_available: {yaml_bool(DATA_BLOB_DATA_AVAILABLE)}",
        f"    root: '{hex32(data_root)}'",
        f"    signing_root: '{hex32(data_signing)}'",
        "  - name: PayloadAttestationMessage",
        "    value:",
        f"      validator_index: {MESSAGE_VALIDATOR_INDEX}",
        "      data:",
        f"        beacon_block_root: '0x{DATA_BEACON_BLOCK_ROOT.hex()}'",
        f"        slot: {DATA_SLOT}",
        f"        payload_present: {yaml_bool(DATA_PAYLOAD_PRESENT)}",
        f"        blob_data_available: {yaml_bool(DATA_BLOB_DATA_AVAILABLE)}",
        f"      signature: '0x{MESSAGE_SIGNATURE.hex()}'",
        f"    root: '{hex32(message_root)}'",
        "  - name: ProposerPreferences",
        "    value:",
        f"      dependent_root: '0x{PREFS_DEPENDENT_ROOT.hex()}'",
        f"      proposal_slot: {PREFS_PROPOSAL_SLOT}",
        f"      validator_index: {PREFS_VALIDATOR_INDEX}",
        f"      fee_recipient: '0x{PREFS_FEE_RECIPIENT.hex()}'",
        f"      target_gas_limit: {PREFS_TARGET_GAS_LIMIT}",
        f"    root: '{hex32(prefs_root)}'",
        f"    signing_root: '{hex32(prefs_signing)}'",
    ]
    return "\n".join(lines) + "\n"


def emit_island_yaml(
    spec_tag: str,
    fork_version: Version,
    genesis_validators_root: Root,
    domains: dict[str, bytes],
    input_digest: str,
) -> str:
    att = attestation_data_index_one()
    proposer_domain = get_domain(
        DomainType(domains["DOMAIN_BEACON_PROPOSER"]),
        fork_version,
        genesis_validators_root,
    )
    attester_domain = get_domain(
        DomainType(domains["DOMAIN_BEACON_ATTESTER"]),
        fork_version,
        genesis_validators_root,
    )
    aggregate_domain = get_domain(
        DomainType(domains["DOMAIN_AGGREGATE_AND_PROOF"]),
        fork_version,
        genesis_validators_root,
    )
    builder_domain = get_domain(
        DomainType(domains["DOMAIN_BEACON_BUILDER"]),
        fork_version,
        genesis_validators_root,
    )

    block_obj = Root(OBJECT_BEACON_BLOCK_ROOT)
    aggregate_obj = Root(OBJECT_AGGREGATE_AND_PROOF_ROOT)
    envelope_obj = Root(OBJECT_EXECUTION_PAYLOAD_ENVELOPE_ROOT)
    block_signing = compute_signing_root(block_obj, proposer_domain)
    aggregate_signing = compute_signing_root(aggregate_obj, aggregate_domain)
    envelope_signing = compute_signing_root(envelope_obj, builder_domain)
    att_root = hash_tree_root(att)
    att_signing = compute_signing_root(att, attester_domain)

    flip_domain = get_domain(
        DomainType(domains["DOMAIN_BEACON_PROPOSER"]),
        flipped_fork_version(fork_version),
        genesis_validators_root,
    )
    block_flip = compute_signing_root(block_obj, flip_domain)

    lines = [
        "# Gloas island L3 signing roots from eth-ssz-specs==0.1.0.",
        "# compute_domain / get_domain / compute_signing_root match pyspec phase0.",
        "# BeaconBlock / AggregateAndProof / ExecutionPayloadEnvelope object roots",
        "# are official ssz_static minimal gloas ssz_random/case_0.",
        "# AttestationData is a generated row with index = 1.",
        "# DOMAIN_* parsed from phase0 + gloas beacon-chain.md at spec_tag.",
        "# Do not copy mix_in_length-wrapped list roots into this file.",
        "package: eth-ssz-specs==0.1.0",
        f"python: {python_version()}",
        f"spec_tag: {spec_tag}",
        f"fork_version: '{hex_bytes(fork_version)}'",
        f"genesis_validators_root: '{hex32(genesis_validators_root)}'",
        f"argv: '{argv_record()}'",
        f"input_sha256: '{input_digest}'",
        f"domain_beacon_proposer: '{hex_bytes(domains['DOMAIN_BEACON_PROPOSER'])}'",
        f"domain_beacon_attester: '{hex_bytes(domains['DOMAIN_BEACON_ATTESTER'])}'",
        f"domain_aggregate_and_proof: '{hex_bytes(domains['DOMAIN_AGGREGATE_AND_PROOF'])}'",
        f"domain_beacon_builder: '{hex_bytes(domains['DOMAIN_BEACON_BUILDER'])}'",
        "containers:",
        "  - name: BeaconBlock",
        "    domain: DOMAIN_BEACON_PROPOSER",
        f"    object_root: '{hex32(OBJECT_BEACON_BLOCK_ROOT)}'",
        f"    root: '{hex32(OBJECT_BEACON_BLOCK_ROOT)}'",
        f"    signing_root: '{hex32(block_signing)}'",
        f"    argv_flip_signing_root: '{hex32(block_flip)}'",
        "  - name: AggregateAndProof",
        "    domain: DOMAIN_AGGREGATE_AND_PROOF",
        f"    object_root: '{hex32(OBJECT_AGGREGATE_AND_PROOF_ROOT)}'",
        f"    root: '{hex32(OBJECT_AGGREGATE_AND_PROOF_ROOT)}'",
        f"    signing_root: '{hex32(aggregate_signing)}'",
        "  - name: ExecutionPayloadEnvelope",
        "    domain: DOMAIN_BEACON_BUILDER",
        f"    object_root: '{hex32(OBJECT_EXECUTION_PAYLOAD_ENVELOPE_ROOT)}'",
        f"    root: '{hex32(OBJECT_EXECUTION_PAYLOAD_ENVELOPE_ROOT)}'",
        f"    signing_root: '{hex32(envelope_signing)}'",
        "  - name: AttestationData",
        "    domain: DOMAIN_BEACON_ATTESTER",
        "    value:",
        f"      slot: {DATA_ATTESTATION_SLOT}",
        f"      index: {DATA_ATTESTATION_INDEX}",
        f"      beacon_block_root: '0x{DATA_ATTESTATION_BEACON_BLOCK_ROOT.hex()}'",
        "      source:",
        f"        epoch: {DATA_ATTESTATION_SOURCE_EPOCH}",
        f"        root: '0x{DATA_ATTESTATION_SOURCE_ROOT.hex()}'",
        "      target:",
        f"        epoch: {DATA_ATTESTATION_TARGET_EPOCH}",
        f"        root: '0x{DATA_ATTESTATION_TARGET_ROOT.hex()}'",
        f"    root: '{hex32(att_root)}'",
        f"    signing_root: '{hex32(att_signing)}'",
    ]
    return "\n".join(lines) + "\n"


# Fixed ContributionAndProof. Subcommittee aggregation bits are Bitvector[128]
# (16 bytes), the mainnet sync subcommittee width. Selection proof is fixed
# so the signing root does not depend on a random key.
CONTRIB_AGGREGATOR_INDEX = 1
CONTRIB_BEACON_BLOCK_ROOT = bytes.fromhex("cd" * 32)
CONTRIB_SUBCOMMITTEE_INDEX = 0
CONTRIB_AGGREGATION_BITS = bytes.fromhex("ff" * 16)
CONTRIB_SIGNATURE = bytes.fromhex("01" * 96)
CONTRIB_SELECTION_PROOF = bytes.fromhex("22" * 96)
CONTRIB_FORK_RE = re.compile(r"^([A-Za-z0-9_-]+)=0x([0-9A-Fa-f]{8})@(\d+)$")


class SubcommitteeBits(BitVector):
    LENGTH = 128


class SyncCommitteeContribution(Container):
    slot: Uint64
    beacon_block_root: Root
    subcommittee_index: Uint64
    aggregation_bits: SubcommitteeBits
    signature: BLSSignature


class ContributionAndProof(Container):
    aggregator_index: Uint64
    contribution: SyncCommitteeContribution
    selection_proof: BLSSignature


def contribution_and_proof(slot: int) -> ContributionAndProof:
    return ContributionAndProof(
        aggregator_index=Uint64(CONTRIB_AGGREGATOR_INDEX),
        contribution=SyncCommitteeContribution(
            slot=Uint64(slot),
            beacon_block_root=Root(CONTRIB_BEACON_BLOCK_ROOT),
            subcommittee_index=Uint64(CONTRIB_SUBCOMMITTEE_INDEX),
            aggregation_bits=SubcommitteeBits.decode_bytes(CONTRIB_AGGREGATION_BITS),
            signature=BLSSignature(CONTRIB_SIGNATURE),
        ),
        selection_proof=BLSSignature(CONTRIB_SELECTION_PROOF),
    )


def parse_contribution_forks(raw: str) -> list[tuple[str, Version, int]]:
    rows: list[tuple[str, Version, int]] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        match = CONTRIB_FORK_RE.fullmatch(part)
        if match is None:
            raise SystemExit(
                f"error: contribution fork {part!r} is not name=0xVERSION@slot"
            )
        rows.append(
            (match.group(1), Version(bytes.fromhex(match.group(2))), int(match.group(3)))
        )
    if not rows:
        raise SystemExit("error: --contribution-forks is empty")
    return rows


def emit_contribution_yaml(
    spec_tag: str,
    genesis_validators_root: Root,
    domain_type: bytes,
    forks: list[tuple[str, Version, int]],
) -> str:
    lines = [
        "# ContributionAndProof signing roots from eth-ssz-specs==0.1.0.",
        "# DOMAIN_CONTRIBUTION_AND_PROOF parsed from altair beacon-chain.md.",
        "# compute_domain / get_domain / compute_signing_root match pyspec phase0.",
        "package: eth-ssz-specs==0.1.0",
        f"spec_tag: {spec_tag}",
        f"domain_contribution_and_proof: '{hex_bytes(domain_type)}'",
        f"genesis_validators_root: '{hex32(genesis_validators_root)}'",
        f"aggregator_index: {CONTRIB_AGGREGATOR_INDEX}",
        f"beacon_block_root: '{hex_bytes(CONTRIB_BEACON_BLOCK_ROOT)}'",
        f"subcommittee_index: {CONTRIB_SUBCOMMITTEE_INDEX}",
        f"aggregation_bits: '{hex_bytes(CONTRIB_AGGREGATION_BITS)}'",
        f"signature: '{hex_bytes(CONTRIB_SIGNATURE)}'",
        f"selection_proof: '{hex_bytes(CONTRIB_SELECTION_PROOF)}'",
        "forks:",
    ]
    for name, fork_version, slot in forks:
        proof = contribution_and_proof(slot)
        domain = get_domain(
            DomainType(domain_type),
            fork_version,
            genesis_validators_root,
        )
        signing = compute_signing_root(proof, domain)
        lines.extend(
            [
                f"  - name: {name}",
                f"    fork_version: '{hex_bytes(fork_version)}'",
                f"    slot: {slot}",
                f"    object_root: '{hex32(hash_tree_root(proof))}'",
                f"    signing_root: '{hex32(signing)}'",
            ]
        )
    return "\n".join(lines) + "\n"


# Duty objects of the remote-signer HTTP sign suite (routes/tests/mod.rs
# sample_aggregate_and_proof and sample_contribution_and_proof). The fork
# version and the genesis validators root come from argv.
DUTY_SLOT = 5
DUTY_AGGREGATOR_INDEX = 1
DUTY_SIGNATURE = bytes.fromhex("ab" * 96)
DUTY_SELECTION_PROOF = bytes.fromhex("cd" * 96)
DUTY_AGGREGATION_BITS = bytes.fromhex("01")
DUTY_SOURCE_EPOCH = 1
DUTY_TARGET_EPOCH = 2
DUTY_SYNC_BLOCK_ROOT = bytes.fromhex("22" * 32)
DUTY_CONTRIBUTION_BLOCK_ROOT = bytes.fromhex("11" * 32)
DUTY_CONTRIBUTION_BITS = bytes.fromhex("00" * 16)
DUTY_RANDAO_EPOCH = 42
DUTY_SUBCOMMITTEE_INDEX = 1
# eth-types EXTERNAL_DENEB_BLOCK_ROOT_HEX (remerkleable).
DUTY_DENEB_BLOCK_ROOT = bytes.fromhex(
    "86714640e5ee761d6ccc664996816f10ec496324bcac46a999f778abce1f906e"
)
PHASE0_DUTY_DOMAIN_NAMES = (
    "DOMAIN_BEACON_PROPOSER",
    "DOMAIN_RANDAO",
    "DOMAIN_AGGREGATE_AND_PROOF",
)
ALTAIR_DOMAIN_NAMES = (
    "DOMAIN_SYNC_COMMITTEE",
    "DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF",
    "DOMAIN_CONTRIBUTION_AND_PROOF",
)


class CommitteeBits(BitList):
    """phase0 Bitlist[MAX_VALIDATORS_PER_COMMITTEE]."""

    LIMIT = 2048


class Attestation(Container):
    aggregation_bits: CommitteeBits
    data: AttestationData
    signature: BLSSignature


class AggregateAndProof(Container):
    aggregator_index: Uint64
    aggregate: Attestation
    selection_proof: BLSSignature


class SyncAggregatorSelectionData(Container):
    slot: Uint64
    subcommittee_index: Uint64


def duty_aggregate_and_proof() -> AggregateAndProof:
    return AggregateAndProof(
        aggregator_index=Uint64(DUTY_AGGREGATOR_INDEX),
        aggregate=Attestation(
            aggregation_bits=CommitteeBits.decode_bytes(DUTY_AGGREGATION_BITS),
            data=AttestationData(
                slot=Uint64(DUTY_SLOT),
                index=Uint64(0),
                beacon_block_root=Root(),
                source=Checkpoint(epoch=Uint64(DUTY_SOURCE_EPOCH), root=Root()),
                target=Checkpoint(epoch=Uint64(DUTY_TARGET_EPOCH), root=Root()),
            ),
            signature=BLSSignature(DUTY_SIGNATURE),
        ),
        selection_proof=BLSSignature(DUTY_SELECTION_PROOF),
    )


def duty_contribution_and_proof() -> ContributionAndProof:
    return ContributionAndProof(
        aggregator_index=Uint64(DUTY_AGGREGATOR_INDEX),
        contribution=SyncCommitteeContribution(
            slot=Uint64(DUTY_SLOT),
            beacon_block_root=Root(DUTY_CONTRIBUTION_BLOCK_ROOT),
            subcommittee_index=Uint64(0),
            aggregation_bits=SubcommitteeBits.decode_bytes(DUTY_CONTRIBUTION_BITS),
            signature=BLSSignature(DUTY_SIGNATURE),
        ),
        selection_proof=BLSSignature(DUTY_SELECTION_PROOF),
    )


def emit_duty_yaml(
    spec_tag: str,
    fork_version: Version,
    genesis_validators_root: Root,
    domains: dict[str, bytes],
) -> str:
    # A sync-committee message signs the block root, not the message container.
    rows = (
        ("AggregateAndProof", "DOMAIN_AGGREGATE_AND_PROOF", duty_aggregate_and_proof()),
        ("SyncCommitteeMessage", "DOMAIN_SYNC_COMMITTEE", Root(DUTY_SYNC_BLOCK_ROOT)),
        (
            "ContributionAndProof",
            "DOMAIN_CONTRIBUTION_AND_PROOF",
            duty_contribution_and_proof(),
        ),
        ("BeaconBlock", "DOMAIN_BEACON_PROPOSER", Root(DUTY_DENEB_BLOCK_ROOT)),
        ("RandaoReveal", "DOMAIN_RANDAO", Uint64(DUTY_RANDAO_EPOCH)),
        (
            "SyncAggregatorSelectionData",
            "DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF",
            SyncAggregatorSelectionData(
                slot=Uint64(DUTY_SLOT),
                subcommittee_index=Uint64(DUTY_SUBCOMMITTEE_INDEX),
            ),
        ),
    )
    lines = [
        "# Aggregate and sync-committee duty signing roots from eth-ssz-specs==0.1.0.",
        "# compute_domain / get_domain / compute_signing_root match pyspec phase0.",
        "# DOMAIN_* parsed from phase0 + altair beacon-chain.md at spec_tag.",
        "package: eth-ssz-specs==0.1.0",
        f"spec_tag: {spec_tag}",
        f"fork_version: '{hex_bytes(fork_version)}'",
        f"genesis_validators_root: '{hex32(genesis_validators_root)}'",
        "containers:",
    ]
    for name, domain_name, signed_object in rows:
        domain = get_domain(
            DomainType(domains[domain_name]),
            fork_version,
            genesis_validators_root,
        )
        lines.extend(
            [
                f"  - name: {name}",
                f"    domain: {domain_name}",
                f"    root: '{hex32(hash_tree_root(signed_object))}'",
                f"    signing_root: '{hex32(compute_signing_root(signed_object, domain))}'",
            ]
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Gloas signing-root vectors.")
    parser.add_argument("--out", required=True, help="Destination YAML path")
    parser.add_argument(
        "--duty-roots",
        action="store_true",
        help="Write the aggregate and sync-committee duty artifact to --out, and nothing else.",
    )
    parser.add_argument(
        "--contribution-out",
        help="Optional ContributionAndProof signing-root YAML. Absent: not written.",
    )
    parser.add_argument(
        "--contribution-forks",
        default="",
        help="Comma-separated name=0xVERSION@slot rows. Required with --contribution-out.",
    )
    parser.add_argument(
        "--gloas-out",
        help="Island L3 signing-root YAML path (block, aggregate, envelope, AttestationData)",
    )
    parser.add_argument(
        "--fork-version",
        required=True,
        help="4-byte fork version (0x-prefixed hex); recorded in generated.lock argv",
    )
    parser.add_argument(
        "--genesis-validators-root",
        required=True,
        help="32-byte genesis validators root (0x-prefixed hex); recorded in generated.lock argv",
    )
    parser.add_argument(
        "--spec-tag",
        required=True,
        help="consensus-specs tag whose beacon-chain.md supplies DOMAIN_*",
    )
    args = parser.parse_args()

    try:
        pkg_ver = version("eth-ssz-specs")
    except Exception as exc:
        raise SystemExit(f"error: eth-ssz-specs==0.1.0 is required ({exc})") from exc
    if pkg_ver != "0.1.0":
        raise SystemExit(f"error: need eth-ssz-specs==0.1.0, got {pkg_ver}")

    fork_version = Version(parse_hex_bytes("fork-version", args.fork_version, 4))
    genesis_validators_root = Root(
        parse_hex_bytes("genesis-validators-root", args.genesis_validators_root, 32)
    )
    if args.duty_roots:
        if args.gloas_out or args.contribution_out or args.contribution_forks.strip():
            raise SystemExit("error: --duty-roots takes no other artifact option")
        markdown = "\n".join(
            load_consensus_spec(args.spec_tag, f"specs/{fork}/beacon-chain.md")
            for fork in ("phase0", "altair")
        )
        domains = parse_domain_types(
            markdown, PHASE0_DUTY_DOMAIN_NAMES + ALTAIR_DOMAIN_NAMES
        )
        write_yaml(
            Path(args.out),
            emit_duty_yaml(args.spec_tag, fork_version, genesis_validators_root, domains),
        )
        return 0

    gloas_md = load_consensus_spec(args.spec_tag, "specs/gloas/beacon-chain.md")
    phase0_md = load_consensus_spec(args.spec_tag, "specs/phase0/beacon-chain.md")
    domains = parse_domain_types(phase0_md + "\n" + gloas_md, ALL_DOMAIN_NAMES)
    input_digest = sha256_text(phase0_md, gloas_md)

    out_path = Path(args.out)
    gloas_path = Path(args.gloas_out) if args.gloas_out else None
    same_path = gloas_path is not None and out_path.resolve() == gloas_path.resolve()

    if not same_path:
        body = emit_yaml(
            args.spec_tag,
            fork_version,
            genesis_validators_root,
            domains,
        )
        write_yaml(out_path, body)

    if gloas_path is not None:
        island = emit_island_yaml(
            args.spec_tag,
            fork_version,
            genesis_validators_root,
            domains,
            input_digest,
        )
        write_yaml(gloas_path, island)

    if args.contribution_out:
        forks = parse_contribution_forks(args.contribution_forks)
        altair_md = load_consensus_spec(args.spec_tag, "specs/altair/beacon-chain.md")
        contribution_domain = parse_domain_types(
            altair_md, ("DOMAIN_CONTRIBUTION_AND_PROOF",)
        )["DOMAIN_CONTRIBUTION_AND_PROOF"]
        write_yaml(
            Path(args.contribution_out),
            emit_contribution_yaml(
                args.spec_tag,
                genesis_validators_root,
                contribution_domain,
                forks,
            ),
        )
    elif args.contribution_forks.strip():
        raise SystemExit("error: --contribution-forks requires --contribution-out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
