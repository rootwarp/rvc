"""The gRPC stack matches eth-swarm: one tonic 0.14.6 and one prost 0.14.4.

`refs/esm/eth-swarm` pins these versions. The workspace uses the same pins.
`rustls-pemfile` is not in the lock, and `RUSTSEC-2025-0134` is not ignored.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO = ROOT / "Cargo.toml"
LOCK = ROOT / "Cargo.lock"
AUDIT_TOML = ROOT / ".cargo" / "audit.toml"
DENY_TOML = ROOT / "deny.toml"
SIGNER_PROTO = ROOT / "crates" / "vc" / "signer-proto" / "Cargo.toml"
SIGNER_PROTO_BUILD = ROOT / "crates" / "vc" / "signer-proto" / "build.rs"

# eth-swarm Cargo.toml at refs/esm/eth-swarm (a0b8f25).
TONIC = "0.14.6"
PROST = "0.14.4"
REMOVED_ADVISORY = "RUSTSEC-2025-0134"

# Each of the seven crates names workspace `tonic` in this table.
SEVEN = (
    ("crates/vc/signer-proto/Cargo.toml", "dependencies"),
    ("crates/vc/grpc-signer/Cargo.toml", "dependencies"),
    ("crates/vc/signer-server/Cargo.toml", "dependencies"),
    ("crates/vc/telemetry/Cargo.toml", "dependencies"),
    ("crates/vc/rvc/Cargo.toml", "dev-dependencies"),
    ("crates/vc/signer/Cargo.toml", "dev-dependencies"),
    ("crates/vc/rvc-test-support/Cargo.toml", "dependencies"),
)

# These crates enable TLS. The feature name is `tls-ring`, not `tls`.
TLS_TABLES = (
    ("crates/vc/grpc-signer/Cargo.toml", "dependencies"),
    ("crates/vc/signer-server/Cargo.toml", "dependencies"),
    ("crates/vc/signer-server/Cargo.toml", "dev-dependencies"),
    ("crates/vc/rvc-test-support/Cargo.toml", "dependencies"),
)


def _toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _versions(name: str) -> list[str]:
    lock = _toml(LOCK)
    return [pkg["version"] for pkg in lock["package"] if pkg["name"] == name]


def test_workspace_pins_the_eth_swarm_grpc_versions():
    deps = _toml(CARGO)["workspace"]["dependencies"]
    assert deps["tonic"] == TONIC
    assert deps["prost"] == PROST
    assert deps["tonic-prost"] == TONIC
    assert deps["tonic-prost-build"] == TONIC
    assert "tonic-build" not in deps


def test_each_of_the_seven_crates_uses_workspace_tonic():
    for rel, table in SEVEN:
        tonic = _toml(ROOT / rel)[table]["tonic"]
        assert tonic.get("workspace") is True, rel


def test_signer_proto_depends_on_tonic_prost_and_ignores_it():
    manifest = _toml(SIGNER_PROTO)
    tonic_prost = manifest["dependencies"]["tonic-prost"]
    assert tonic_prost.get("workspace") is True
    build = manifest["build-dependencies"]["tonic-prost-build"]
    assert build.get("workspace") is True
    assert "tonic-build" not in manifest["build-dependencies"]
    ignored = manifest["package"]["metadata"]["cargo-machete"]["ignored"]
    assert "tonic-prost" in ignored
    assert "prost" in ignored
    build_rs = SIGNER_PROTO_BUILD.read_text(encoding="utf-8")
    assert "tonic_prost_build::configure" in build_rs
    assert "tonic_build::" not in build_rs


def test_tls_feature_is_tls_ring():
    for rel, table in TLS_TABLES:
        features = _toml(ROOT / rel)[table]["tonic"]["features"]
        assert "tls-ring" in features, f"{rel} [{table}]"
        assert "tls" not in features, f"{rel} [{table}]"


def test_rustls_pemfile_advisory_is_not_ignored():
    for path in (AUDIT_TOML, DENY_TOML):
        assert REMOVED_ADVISORY not in path.read_text(encoding="utf-8"), path.name


def test_lock_has_one_tonic_and_one_prost_and_no_pemfile():
    assert _versions("tonic") == [TONIC]
    assert _versions("prost") == [PROST]
    assert _versions("tonic-prost") == [TONIC]
    assert _versions("tonic-prost-build") == [TONIC]
    # tonic-prost-build depends on tonic-build. One copy, same tonic line.
    assert _versions("tonic-build") == [TONIC]
    assert _versions("prost-build") == [PROST]
    assert _versions("prost-types") == [PROST]
    assert _versions("prost-derive") == [PROST]
    assert _versions("rustls-pemfile") == []
