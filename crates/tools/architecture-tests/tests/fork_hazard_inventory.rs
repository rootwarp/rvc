//! Issue 2.2 / #216: CI inventory of fork-addition hazards.
//!
//! A new `ForkName` arm must not silently change behaviour. This gate scans
//! `crates/**` and `bin/**` for five greppable classes and asserts every hit
//! is in the checked-in inventory with a verdict — no `unclassified`, exact
//! per-class counts. The human table is `docs/gloas-fork-hazard-audit.md`;
//! this file is the machine copy. The two must agree.
//!
//! Classes: (1) a comparison with a fork variant as an operand
//! (2) `.index = 0` / `.index = "0"` (3) `match` on `ForkName` exhaustive vs
//! catch-all (4) string-literal fork dispatch (5) `.entries()` call sites. A
//! catch-all arm is `_ =>` or an irrefutable binding such as `other =>` or
//! `x @ _ =>`, with no guard.
//!
//! Identity is `(path, class, item, fingerprint)`. The fingerprint is the
//! normalised source line, plus a digest of the arm patterns and guards for a
//! `match` or `matches!` site. Issue and verdict are bound to that key, so two
//! hits in one function cannot swap Issue cells by reordering rows.
//!
//! Self-exclusion (D7): this file's inventory literals contain the snippets
//! it searches for, so the walker skips its own path
//! (`kat_policy.rs:381-386` precedent).
//!
//! Spans come from `ra_ap_rustc_lexer`. An untrusted file keeps every raw hit.
//! `syn` parses each `match` and `matches!` site, so the parser decides the
//! scrutinee, the arms, the patterns and the guards. A site or a file that syn
//! does not parse gives failing hits (fail closed).

use ra_ap_rustc_lexer::{strip_shebang, tokenize, FrontmatterAllowed, LiteralKind, TokenKind};
use rvc_architecture_tests::{
    byte_in_code, is_rust_ws, non_code_spans, tracked_repo, ResolveError, SourceItems, TrackedFile,
};
use syn::buffer::Cursor;
use syn::ext::IdentExt;
use syn::parse::{ParseStream, Parser};
use syn::visit::{self, Visit};
use syn::{braced, Arm, Attribute, Expr, LitByteStr, LitStr, Pat, Token, Type, UseTree};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Classes / verdicts / inventory
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Class {
    GeForkName = 1,
    IndexZero = 2,
    MatchForkName = 3,
    StringDispatch = 4,
    Entries = 5,
}

impl Class {
    fn n(self) -> u8 {
        self as u8
    }

    fn from_n(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::GeForkName),
            2 => Some(Self::IndexZero),
            3 => Some(Self::MatchForkName),
            4 => Some(Self::StringDispatch),
            5 => Some(Self::Entries),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::GeForkName => ">= ForkName::X",
            Self::IndexZero => "index = 0",
            Self::MatchForkName => "match ForkName",
            Self::StringDispatch => "string-literal fork dispatch",
            Self::Entries => ".entries()",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    InheritIntentionally,
    MustBound,
    DecidedNotInherited,
    TestOnly,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::InheritIntentionally => "inherit-intentionally",
            Self::MustBound => "must-bound",
            Self::DecidedNotInherited => "decided-not-inherited",
            Self::TestOnly => "test-only",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "inherit-intentionally" => Some(Self::InheritIntentionally),
            "must-bound" => Some(Self::MustBound),
            "decided-not-inherited" => Some(Self::DecidedNotInherited),
            "test-only" => Some(Self::TestOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Inv {
    path: &'static str,
    item: &'static str,
    class: Class,
    wildcard: bool,
    /// Normalised full source line: trim, then collapse each `is_rust_ws` run to one space.
    fp: &'static str,
    verdict: Verdict,
    issue: &'static str,
}

const fn inv(
    path: &'static str,
    item: &'static str,
    class: Class,
    wildcard: bool,
    fp: &'static str,
    verdict: Verdict,
    issue: &'static str,
) -> Inv {
    Inv { path, item, class, wildcard, fp, verdict, issue }
}

/// Exact per-class counts. Update together with [`INVENTORY`] and the audit doc.
const EXPECTED_COUNTS: [(Class, usize); 5] = [
    (Class::GeForkName, 68),
    (Class::IndexZero, 8),
    (Class::MatchForkName, 14),
    (Class::StringDispatch, 12),
    (Class::Entries, 9),
];

/// Checked-in content anchors. Sorted by (class, path, item, fingerprint).
const INVENTORY: &[Inv] = &[
    // Class 1
    inv(
        "bin/rvc-keygen/src/exit.rs",
        "tests::test_exit_round_trip_encrypt_decrypt_sign",
        Class::GeForkName,
        false,
        "let capped = if fork_name >= ForkName::Capella { ForkName::Capella } else { fork_name };",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/beacon/src/client.rs",
        "BeaconClient::proposer_duties_path",
        Class::GeForkName,
        false,
        "if ForkName::from_epoch(epoch, schedule) >= ForkName::Gloas { \"v2\" } else { \"v1\" };",
        Verdict::InheritIntentionally,
        "4.5",
    ),
    inv(
        "crates/vc/beacon/src/prepare_check.rs",
        "compute_preparable",
        Class::GeForkName,
        false,
        "&& (slot_fork >= ForkName::Gloas || response.consensus_version == \"gloas\")",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/beacon/src/prepare_check.rs",
        "compute_preparable",
        Class::GeForkName,
        false,
        "if slot_fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "BlockService<S, B>::propose_block_impl",
        Class::GeForkName,
        false,
        "let produce_result = if fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "BlockService<S, B>::propose_block_impl",
        Class::GeForkName,
        false,
        "let signed = if fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "local_only_because_builder_flag_off",
        Class::GeForkName,
        false,
        "fork < ForkName::Gloas",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "record_produced_response",
        Class::GeForkName,
        false,
        "if slot_fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "reject_blinded_at_gloas",
        Class::GeForkName,
        false,
        "if slot_fork >= ForkName::Gloas || consensus_version == \"gloas\" {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "reject_gloas_version_pre_gloas",
        Class::GeForkName,
        false,
        "if got >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "reject_gloas_version_pre_gloas",
        Class::GeForkName,
        false,
        "if slot_fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "6.4",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "if active == ForkName::Phase0 {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Altair {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Bellatrix {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Capella {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Deneb {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Electra {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_fork_schedule_for",
        Class::GeForkName,
        false,
        "} else if active == ForkName::Fulu {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/bn-manager/src/manager.rs",
        "hard_reject_reason",
        Class::GeForkName,
        false,
        "if checks.consensus_version < ForkName::Gloas",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/bn-manager/src/manager.rs",
        "is_builder_block",
        Class::GeForkName,
        false,
        "block.is_blinded || (checks.consensus_version >= ForkName::Gloas && !block.payload_included)",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/bn-manager/src/manager.rs",
        "log_produce_rejection",
        Class::GeForkName,
        false,
        "let op = if checks.consensus_version >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/builder/src/service.rs",
        "proposer_preferences_active",
        Class::GeForkName,
        false,
        "fork >= ForkName::Gloas",
        Verdict::InheritIntentionally,
        "6.10",
    ),
    inv(
        "crates/vc/builder/src/service.rs",
        "tests::test_proposer_preferences_active_reads_only_fork_name",
        Class::GeForkName,
        false,
        "if fork < ForkName::Gloas {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/crypto/src/signing_root.rs",
        "capella_capped_fork_version",
        Class::GeForkName,
        false,
        "let capped = if fork_name >= ForkName::Capella { ForkName::Capella } else { fork_name };",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/crypto/src/signing_root.rs",
        "tests::legacy_voluntary_exit_root",
        Class::GeForkName,
        false,
        "let capped = if fork_name >= ForkName::Capella { ForkName::Capella } else { fork_name };",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/crypto/src/typed_signer.rs",
        "<LocalSigner as TypedSigner>::sign_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ctx.fork_name >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/crypto/src/typed_signer.rs",
        "<LocalSigner as TypedSigner>::sign_electra_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ctx.fork_name >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::pre_deneb_body_fixed_len",
        Class::GeForkName,
        false,
        "if self == Self::Bellatrix {",
        Verdict::InheritIntentionally,
        "781",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::pre_deneb_body_fixed_len",
        Class::GeForkName,
        false,
        "} else if self == Self::Capella {",
        Verdict::InheritIntentionally,
        "781",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_gloas_identity",
        Class::GeForkName,
        false,
        "assert!(ForkName::Fulu < ForkName::Gloas);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering",
        Class::GeForkName,
        false,
        "assert!(ForkName::Altair < ForkName::Bellatrix);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering",
        Class::GeForkName,
        false,
        "assert!(ForkName::Bellatrix < ForkName::Capella);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering",
        Class::GeForkName,
        false,
        "assert!(ForkName::Capella < ForkName::Deneb);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering",
        Class::GeForkName,
        false,
        "assert!(ForkName::Deneb < ForkName::Electra);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering",
        Class::GeForkName,
        false,
        "assert!(ForkName::Phase0 < ForkName::Altair);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering_fulu",
        Class::GeForkName,
        false,
        "assert!(ForkName::Electra < ForkName::Fulu);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_name_ordering_fulu",
        Class::GeForkName,
        false,
        "assert!(ForkName::Fulu < ForkName::Gloas);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/hex_fixed.rs",
        "macro_rules!bytes_hex_mod",
        Class::GeForkName,
        false,
        "if decoded.len() != BYTES_LEN {",
        Verdict::InheritIntentionally,
        "781",
    ),
    inv(
        "crates/vc/eth-types/src/networks.rs",
        "tests::preset_forks_match_the_official_network_configs",
        Class::GeForkName,
        false,
        "let (version_key, want_epoch) = if fork == ForkName::Phase0 {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/grpc-signer/src/client.rs",
        "<GrpcRemoteSigner as TypedSigner>::sign_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ctx.fork_name >= ForkName::Electra {",
        Verdict::InheritIntentionally,
        "762",
    ),
    inv(
        "crates/vc/grpc-signer/src/client.rs",
        "<GrpcRemoteSigner as TypedSigner>::sign_electra_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ctx.fork_name < ForkName::Electra {",
        Verdict::InheritIntentionally,
        "1288",
    ),
    inv(
        "crates/vc/grpc-signer/src/client.rs",
        "GrpcRemoteSigner::uses_gloas_rpc",
        Class::GeForkName,
        false,
        "ctx.fork_name >= ForkName::Gloas",
        Verdict::InheritIntentionally,
        "4.20c",
    ),
    inv(
        "crates/vc/remote-signer-client/src/wire.rs",
        "build_aggregate_and_proof_v2_request",
        Class::GeForkName,
        false,
        "if version < ForkName::Electra {",
        Verdict::InheritIntentionally,
        "1292",
    ),
    inv(
        "crates/vc/remote-signer-client/src/wire.rs",
        "build_block_header_v2_request",
        Class::GeForkName,
        false,
        "if version < ForkName::Bellatrix {",
        Verdict::InheritIntentionally,
        "1292",
    ),
    inv(
        "crates/vc/rvc/benches/deadline_rebenchmark.rs",
        "main",
        Class::GeForkName,
        false,
        "assert!(fork >= ForkName::Gloas, \"6.14 must resolve a Gloas-epoch slot; got {}\", fork.as_ref());",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/config/builder.rs",
        "tests::resolve_with_forks",
        Class::GeForkName,
        false,
        "if fork == ForkName::Phase0 {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/config/builder.rs",
        "tests::test_attestation_due_bps_gloas_toml_moves_benchmark_deadline_without_rebuild",
        Class::GeForkName,
        false,
        "< ForkName::Gloas",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/liveness_loop.rs",
        "macro_rules!refresh_indices_from_pubkey_map_impl",
        Class::GeForkName,
        false,
        "if after > before {",
        Verdict::InheritIntentionally,
        "781",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "AggregationService::fetch_sign_aggregate",
        Class::GeForkName,
        false,
        "if fork_name >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "aggregate_fork_matches",
        Class::GeForkName,
        false,
        "VersionedAggregateAttestation::Fulu(_) => fork == ForkName::Fulu,",
        Verdict::DecidedNotInherited,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "aggregate_fork_matches",
        Class::GeForkName,
        false,
        "VersionedAggregateAttestation::Gloas(_) => fork >= ForkName::Gloas,",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "aggregate_fork_matches",
        Class::GeForkName,
        false,
        "VersionedAggregateAttestation::PreElectra(_) => fork < ForkName::Electra,",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/mod.rs",
        "DutyOrchestrator<C, S, B>::run_payload_attestation_phase",
        Class::GeForkName,
        false,
        "if fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "4.13",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/duty_management.rs",
        "DutyManagementService::check_reorg_at_epoch_boundary",
        Class::GeForkName,
        false,
        "if ForkName::from_epoch(epoch, &self.config.fork_schedule) >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/duty_management.rs",
        "DutyManagementService::fetch_epoch_duties",
        Class::GeForkName,
        false,
        "let ptc_active = ForkName::from_epoch(epoch, &self.config.fork_schedule) >= ForkName::Gloas;",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/duty_management.rs",
        "tests::test_fetch_epoch_duties_skips_ptc_before_gloas",
        Class::GeForkName,
        false,
        "ForkName::from_epoch(epoch, &service.config.fork_schedule) < ForkName::Gloas,",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/duty_management.rs",
        "tests::test_fetch_epoch_duties_skips_ptc_when_gloas_unscheduled",
        Class::GeForkName,
        false,
        "ForkName::from_epoch(epoch, &service.config.fork_schedule) < ForkName::Gloas,",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/utils.rs",
        "tests::test_zeroing_and_electra_wire_diverge_only_at_gloas",
        Class::GeForkName,
        false,
        "if fork == ForkName::Gloas {",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/utils.rs",
        "uses_electra_attestation_wire",
        Class::GeForkName,
        false,
        "fork >= ForkName::Electra",
        Verdict::InheritIntentionally,
        "2.8",
    ),
    inv(
        "crates/vc/rvc/tests/l5_sentinel_epoch_byte_identity.rs",
        "test_l5_sentinel_epoch_gloas_arm_unreachable",
        Class::GeForkName,
        false,
        "fork < ForkName::Gloas,",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/tests/l5_sentinel_epoch_byte_identity.rs",
        "test_l5_sentinel_epoch_v3_production_path",
        Class::GeForkName,
        false,
        "assert!(fork < ForkName::Gloas);",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/signer-server/src/dvt/peer_client.rs",
        "GrpcPeerRequester::uses_gloas_rpc",
        Class::GeForkName,
        false,
        "matches!(ForkName::try_from(fork_id), Ok(name) if name >= ForkName::Gloas)",
        Verdict::InheritIntentionally,
        "4.20c",
    ),
    inv(
        "crates/vc/signer-server/src/grpc_common.rs",
        "validate_legacy_aggregate_fork_id",
        Class::GeForkName,
        false,
        "if fork_id >= ForkName::Electra.id() {",
        Verdict::InheritIntentionally,
        "1288",
    ),
    inv(
        "crates/vc/signer/src/lib.rs",
        "<SignerService as ValidatorSigner>::sign_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ForkName::from_epoch(epoch, fork_schedule) >= ForkName::Electra {",
        Verdict::InheritIntentionally,
        "762",
    ),
    inv(
        "crates/vc/signer/src/lib.rs",
        "<SignerService as ValidatorSigner>::sign_block_header",
        Class::GeForkName,
        false,
        "if sign_ctx.fork_name >= ForkName::Gloas || header_owned.body_ssz.is_empty() {",
        Verdict::InheritIntentionally,
        "4.20c",
    ),
    inv(
        "crates/vc/signer/src/lib.rs",
        "<SignerService as ValidatorSigner>::sign_electra_aggregate_and_proof",
        Class::GeForkName,
        false,
        "if ForkName::from_epoch(epoch, fork_schedule) >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "4.20c",
    ),
    inv(
        "crates/vc/timing/src/clock.rs",
        "DeadlineSchedule::for_fork",
        Class::GeForkName,
        false,
        "if fork >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "4.19",
    ),
    inv(
        "crates/vc/web3signer-wire/src/lib.rs",
        "reject_gloas_http_wire",
        Class::GeForkName,
        false,
        "if version >= ForkName::Gloas {",
        Verdict::InheritIntentionally,
        "—",
    ),
    // Class 2
    inv(
        "crates/vc/rvc/src/orchestrator/attestation.rs",
        "AttestationService<C, S>::attest",
        Class::IndexZero,
        false,
        "single_data.index = \"0\".to_string();",
        Verdict::MustBound,
        "2.8",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/tests/fork_transition.rs",
        "test_electra_crypto_attestation_data_index_zeroed",
        Class::IndexZero,
        false,
        "crypto_data.index = 0;",
        Verdict::TestOnly,
        "2.3",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/tests/fork_transition.rs",
        "test_electra_signing_root_matches_submitted_data",
        Class::IndexZero,
        false,
        "crypto_data.index = 0; // EIP-7549",
        Verdict::TestOnly,
        "2.3",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/tests/fork_transition.rs",
        "test_electra_signing_root_matches_submitted_data",
        Class::IndexZero,
        false,
        "submitted_beacon_data.index = \"0\".to_string();",
        Verdict::TestOnly,
        "2.8",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/tests/fork_transition.rs",
        "test_pre_electra_data_index_preserved",
        Class::IndexZero,
        false,
        "crypto_data.index = 0;",
        Verdict::TestOnly,
        "2.3",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/utils.rs",
        "convert_and_normalize_attestation_data",
        Class::IndexZero,
        false,
        "data.index = 0;",
        Verdict::MustBound,
        "2.3",
    ),
    inv(
        "crates/vc/rvc/tests/gloas_data_index_round_trip.rs",
        "test_electra_and_fulu_still_zero_index_on_signing_and_submission",
        Class::IndexZero,
        false,
        "expected.index = 0;",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/tests/gloas_data_index_round_trip.rs",
        "test_gloas_data_index_0_and_1_round_trip",
        Class::IndexZero,
        false,
        "zeroed.index = 0;",
        Verdict::TestOnly,
        "—",
    ),
    // Class 3
    inv(
        "bin/rvc/tests/common/mock_bn.rs",
        "fork_version_hex",
        Class::MatchForkName,
        false,
        "match fork { #ed5c3cac",
        Verdict::TestOnly,
        "2.5b",
    ),
    inv(
        "crates/vc/beacon/src/client.rs",
        "BeaconClient::get_aggregate_attestation",
        Class::MatchForkName,
        false,
        "match fork { #e32a2c0c",
        Verdict::InheritIntentionally,
        "RR-3.2",
    ),
    inv(
        "crates/vc/beacon/src/client.rs",
        "decode_versioned_aggregate",
        Class::MatchForkName,
        false,
        "match requested { #82d11d66",
        Verdict::InheritIntentionally,
        "RR-3.2",
    ),
    inv(
        "crates/vc/beacon/src/prepare_check.rs",
        "ssz_format",
        Class::MatchForkName,
        false,
        "Ok(match fork { #df59f57e",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/mod.rs",
        "ssz_block_format",
        Class::MatchForkName,
        false,
        "let format = match fork { #6b2a6529",
        Verdict::InheritIntentionally,
        "6.4",
    ),
    inv(
        "crates/vc/eth-types/src/block.rs",
        "expected_kzg_proof_count",
        Class::MatchForkName,
        false,
        "match fork { #c7c5c935",
        Verdict::InheritIntentionally,
        "RR-3.9",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::body_layout",
        Class::MatchForkName,
        false,
        "match self { #338c5772",
        Verdict::InheritIntentionally,
        "2.7",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::id",
        Class::MatchForkName,
        false,
        "match self { #c0b20f88",
        Verdict::InheritIntentionally,
        "2.5b",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "AggregationService::produce_aggregations",
        Class::MatchForkName,
        false,
        "let fork_label: &'static str = match fork_name { #e32a2c0c",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "AggregationService::publish_aggregate_wave",
        Class::MatchForkName,
        false,
        "let (versioned, label) = match fork_name { #d46ea0fd",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/attestation.rs",
        "AttestationService<C, S>::attest",
        Class::MatchForkName,
        false,
        "match fork_name { #d46ea0fd",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/tests/gloas_data_index_round_trip.rs",
        "epoch_for",
        Class::MatchForkName,
        true,
        "match fork { #a91321ea",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/signer-server/src/dvt/peer_client.rs",
        "GrpcPeerRequester::uses_gloas_rpc",
        Class::MatchForkName,
        false,
        "matches!(ForkName::try_from(fork_id), Ok(name) if name >= ForkName::Gloas) #8558b6a2",
        Verdict::InheritIntentionally,
        "4.20c",
    ),
    inv(
        "crates/vc/signer-server/src/grpc_common.rs",
        "validate_electra_aggregate_fork_id",
        Class::MatchForkName,
        true,
        "match ForkName::try_from(fork_id) { #12238803",
        Verdict::DecidedNotInherited,
        "1288",
    ),
    // Class 4
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "build_ssz_bytes",
        Class::StringDispatch,
        false,
        "!is_blinded && matches!(consensus_version, \"deneb\" | \"electra\" | \"fulu\"); #77f18ebc",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_blinded_body_ssz_for_version",
        Class::StringDispatch,
        true,
        "match consensus_version { #430650b8",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/mocks.rs",
        "test_body_ssz_for_version",
        Class::StringDispatch,
        true,
        "match consensus_version { #2ed9be9c",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/propose.rs",
        "test_propose_block_gloas_slot_deneb_version_mismatch_drops_duty",
        Class::StringDispatch,
        false,
        "matches!( #5ab22df6",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/ssz.rs",
        "test_propose_block_ssz_gloas_slot_deneb_version_mismatch_drops_duty",
        Class::StringDispatch,
        false,
        "matches!( #5ab22df6",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/v4.rs",
        "test_fulu_slot_gloas_version_unblinded_json_drops_duty_before_hasher",
        Class::StringDispatch,
        false,
        "matches!( #e0cd8036",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/v4.rs",
        "test_fulu_slot_gloas_version_unblinded_ssz_drops_duty_before_hasher",
        Class::StringDispatch,
        false,
        "matches!( #e0cd8036",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/block-service/src/service/tests/v4.rs",
        "test_v4_consensus_version_mismatch_drops_duty_before_signer",
        Class::StringDispatch,
        false,
        "matches!( #07ebb0b2",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/bn-manager/src/manager.rs",
        "ssz_produce_format",
        Class::StringDispatch,
        true,
        "match consensus_version { #542d1d90",
        Verdict::MustBound,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/aggregation.rs",
        "AggregationService::produce_aggregations",
        Class::StringDispatch,
        false,
        "let fork_label: &'static str = match fork_name { #e32a2c0c",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/coordinator/tests/fork_transition.rs",
        "test_gloas_slot_dispatches_produce_block_v4",
        Class::StringDispatch,
        true,
        "match &envelopes[0] { #3f10add6",
        Verdict::TestOnly,
        "—",
    ),
    inv(
        "crates/vc/rvc/src/orchestrator/sync_committee.rs",
        "tests::contribution_kat",
        Class::StringDispatch,
        true,
        "match name { #7bda52f2",
        Verdict::TestOnly,
        "—",
    ),
    // Class 5
    inv(
        "crates/vc/beacon/src/types.rs",
        "compare_fork_schedule",
        Class::Entries,
        false,
        "expected.entries().into_iter().zip(FORK_SCHEDULE_KEYS)",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/crypto/src/typed_signer.rs",
        "SignContext::resolve",
        Class::Entries,
        false,
        ".entries()",
        Verdict::MustBound,
        "2.6",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::activation_epoch",
        Class::Entries,
        false,
        ".entries()",
        Verdict::InheritIntentionally,
        "2.5b",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::fork_version",
        Class::Entries,
        false,
        ".entries()",
        Verdict::InheritIntentionally,
        "2.5b",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkName::from_epoch",
        Class::Entries,
        false,
        ".entries()",
        Verdict::InheritIntentionally,
        "2.5b",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "ForkSchedule::next_activation",
        Class::Entries,
        false,
        "self.entries()",
        Verdict::InheritIntentionally,
        "—",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_entries_contains_each_all_variant_exactly_once",
        Class::Entries,
        false,
        "let entries = schedule.entries();",
        Verdict::TestOnly,
        "2.1",
    ),
    inv(
        "crates/vc/eth-types/src/fork.rs",
        "tests::test_fork_version_and_activation_epoch_unchanged_for_all_eight",
        Class::Entries,
        false,
        "let entries = schedule.entries();",
        Verdict::TestOnly,
        "2.5b",
    ),
    inv(
        "crates/vc/rvc-spec-vectors/src/bin/gen_spec_kat.rs",
        "load_gloas_from_tar",
        Class::Entries,
        false,
        "let entries = tar.entries().map_err(|e| format!(\"read {}: {e}\", archive.display()))?;",
        Verdict::TestOnly,
        "—",
    ),
];

const SCANNER_REL: &str = "crates/tools/architecture-tests/tests/fork_hazard_inventory.rs";
const AUDIT_DOC: &str = "docs/gloas-fork-hazard-audit.md";

/// Alias-gate findings allowed at the definition site in `impl ForkName`: the
/// variant list `ALL` (syn) and the name table `NAMES` (syn and the token
/// check). Each is anchored on its type text and must occur exactly once.
const ALIAS_EXEMPT: &[(&str, &str)] = &[
    ("crates/vc/eth-types/src/fork.rs", "impl ForkName: const ALL: [Self; 8]"),
    (
        "crates/vc/eth-types/src/fork.rs",
        "impl ForkName: const NAMES: [(ForkName, &str, u32); Self::COUNT]",
    ),
    ("crates/vc/eth-types/src/fork.rs", "const NAMES: [(ForkName, &str, u32); Self::COUNT]"),
];

/// Alias-gate errors for `(path, source)` files. An exempt finding that does
/// not occur exactly once is an error too.
fn alias_gate(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut exempt_seen = vec![0usize; ALIAS_EXEMPT.len()];
    for (rel, src) in files {
        for line in fork_name_aliases(src) {
            match ALIAS_EXEMPT.iter().position(|&(p, f)| p == rel && f == line) {
                Some(k) => exempt_seen[k] += 1,
                None => errors.push(format!("{rel}: {line}")),
            }
        }
    }
    for (&(path, finding), n) in ALIAS_EXEMPT.iter().zip(exempt_seen) {
        if n != 1 {
            errors.push(format!("{path}: exemption `{finding}` matched {n} times, not once"));
        }
    }
    errors
}
const BEGIN_INVENTORY: &str = "<!-- BEGIN INVENTORY -->";
const END_INVENTORY: &str = "<!-- END INVENTORY -->";

const FORK_STRINGS: &[&str] = &[
    "\"phase0\"",
    "\"altair\"",
    "\"bellatrix\"",
    "\"capella\"",
    "\"deneb\"",
    "\"electra\"",
    "\"fulu\"",
    "\"gloas\"",
];

// ---------------------------------------------------------------------------
// Workspace walk
// ---------------------------------------------------------------------------

fn workspace_root() -> PathBuf {
    rvc_architecture_tests::workspace_root()
}

fn is_scanner_path(rel: &str) -> bool {
    rel == SCANNER_REL
}

/// `path` at token `i` is the key of a `#[path = …]` attribute, or of a
/// `path = …` in a `cfg_attr(…)` of one.
fn path_attribute(src: &str, toks: &[CodeTok], i: usize) -> bool {
    let punct = |j: usize, c: u8| toks.get(j).is_some_and(|t| is_punct(src, t, c));
    let attr = |open: usize| {
        punct(open, b'[')
            && open > 0
            && (punct(open - 1, b'#')
                || (punct(open - 1, b'!') && open > 1 && punct(open - 2, b'#')))
    };
    let mut j = i;
    while j > 0 && punct(j - 1, b',') {
        let Some(open) = enclosing_open(src, toks, j - 1) else {
            return false;
        };
        if !(punct(open, b'(') && open > 0 && is_word(src, &toks[open - 1], "cfg_attr")) {
            return false;
        }
        j = open - 1;
        if j > 0 && attr(j - 1) {
            return true;
        }
    }
    j == i && j > 0 && attr(j - 1)
}

/// Index of the open token of the innermost group around token `i`.
fn enclosing_open(src: &str, toks: &[CodeTok], i: usize) -> Option<usize> {
    let mut depth = 0;
    for j in (0..i).rev() {
        if is_close(src, &toks[j]) {
            depth += 1;
        } else if is_open(src, &toks[j]) {
            if depth == 0 {
                return Some(j);
            }
            depth -= 1;
        }
    }
    None
}

/// `rel` joined to the directory of `from`, with `.` and `..` resolved.
fn join_rel(from: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            seg => parts.push(seg),
        }
    }
    Some(parts.join("/"))
}

/// Files that a code `include!` or a `path = …` attribute item loads, as
/// written. `None` is a load whose argument is not one string literal
/// (`include!(concat!(…))`, `#[path = $p]`): the walk fails on it.
fn loaded_paths(src: &str, toks: &[CodeTok]) -> Vec<Option<String>> {
    let lit = |j: usize| {
        toks.get(j)
            .filter(|t| t.kind == CodeKind::Lit)
            .and_then(|t| syn::parse_str::<LitStr>(&src[t.start..t.end]).ok())
            .map(|l| l.value())
    };
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        let punct = |j: usize, c: u8| toks.get(j).is_some_and(|n| is_punct(src, n, c));
        if is_name(src, t, "include")
            && punct(i + 1, b'!')
            && toks.get(i + 2).is_some_and(|n| is_open(src, n))
        {
            let closed = toks.get(i + 4).is_some_and(|n| is_close(src, n));
            out.push(lit(i + 3).filter(|_| closed));
        } else if is_name(src, t, "path") && punct(i + 1, b'=') && path_attribute(src, toks, i) {
            let closed = toks.get(i + 3).is_some_and(|n| is_close(src, n));
            out.push(lit(i + 2).filter(|_| closed));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Source helpers
// ---------------------------------------------------------------------------

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn ident_boundary_after(src: &str, after: usize) -> bool {
    after >= src.len() || !is_ident_char(src.as_bytes()[after])
}

fn line_start(src: &str, byte: usize) -> usize {
    src[..byte.min(src.len())].rfind('\n').map(|i| i + 1).unwrap_or(0)
}

fn line_end(src: &str, byte: usize) -> usize {
    src[byte.min(src.len())..].find('\n').map(|i| byte + i).unwrap_or(src.len())
}

/// Trim, then collapse each `is_rust_ws` run to a single space.
fn normalise_line(line: &str) -> String {
    let mut out = String::new();
    let mut blank = false;
    for c in line.trim().chars() {
        if c.is_ascii() && is_rust_ws(c as u8) {
            if !blank && !out.is_empty() {
                out.push(' ');
                blank = true;
            }
        } else {
            out.push(c);
            blank = false;
        }
    }
    out
}

fn skip_ws(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    while i < b.len() && is_rust_ws(b[i]) {
        i += 1;
    }
    i
}

/// One code token of a delimiter walk. Comments are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeKind {
    Ident,
    Lit,
    Punct,
}

#[derive(Debug, Clone, Copy)]
struct CodeTok {
    start: usize,
    end: usize,
    kind: CodeKind,
}

fn is_comment_span(src: &str, start: usize) -> bool {
    src[start..].starts_with("//") || src[start..].starts_with("/*")
}

fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn word_end(src: &str, from: usize) -> usize {
    src[from..].find(|c| !is_word_char(c)).map_or(src.len(), |n| from + n)
}

/// Code tokens of `src` under one non-code mask. A masked span is one literal
/// token or a dropped comment, so a delimiter in a string, char or comment never counts.
fn code_tokens(src: &str, non_code: &[(usize, usize)]) -> Vec<CodeTok> {
    let mut spans = non_code.iter().copied().peekable();
    let mut out = Vec::new();
    let mut i = 0;
    while i < src.len() {
        if !src.is_char_boundary(i) {
            i += 1;
            continue;
        }
        while spans.next_if(|&(_, end)| end <= i).is_some() {}
        if let Some(&(start, end)) = spans.peek() {
            if start <= i {
                if !is_comment_span(src, start) {
                    out.push(CodeTok { start: i, end, kind: CodeKind::Lit });
                }
                i = end;
                continue;
            }
        }
        let ch = src[i..].chars().next().expect("i is a char boundary");
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if !is_word_char(ch) {
            out.push(CodeTok { start: i, end: i + ch.len_utf8(), kind: CodeKind::Punct });
            i += ch.len_utf8();
            continue;
        }
        let mut end = word_end(src, i);
        let raw = &src[i..end] == "r" && src[end..].starts_with('#');
        if raw && src[end + 1..].starts_with(|c: char| c == '_' || c.is_alphabetic()) {
            end = word_end(src, end + 1);
        }
        out.push(CodeTok { start: i, end, kind: CodeKind::Ident });
        i = end;
    }
    out
}

fn is_punct(src: &str, t: &CodeTok, c: u8) -> bool {
    t.kind == CodeKind::Punct && src.as_bytes()[t.start] == c
}

fn is_word(src: &str, t: &CodeTok, word: &str) -> bool {
    t.kind == CodeKind::Ident && &src[t.start..t.end] == word
}

fn is_open(src: &str, t: &CodeTok) -> bool {
    b"([{".iter().any(|c| is_punct(src, t, *c))
}

fn is_close(src: &str, t: &CodeTok) -> bool {
    b")]}".iter().any(|c| is_punct(src, t, *c))
}

/// Index of the token that closes the group that `toks[open]` opens.
fn close_group(src: &str, toks: &[CodeTok], open: usize) -> Option<usize> {
    if !toks.get(open).is_some_and(|t| is_open(src, t)) {
        return None;
    }
    let mut depth = 0;
    for (i, t) in toks.iter().enumerate().skip(open) {
        if is_open(src, t) {
            depth += 1;
        } else if is_close(src, t) {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// An identifier token equal to `name` after `r#` is removed.
fn is_name(src: &str, t: &CodeTok, name: &str) -> bool {
    let text = &src[t.start..t.end];
    t.kind == CodeKind::Ident && text.strip_prefix("r#").unwrap_or(text) == name
}

/// Start byte of the token that closes the delimiter group around token `i`.
fn group_end(src: &str, toks: &[CodeTok], i: usize) -> usize {
    let mut depth = 0usize;
    for t in &toks[i..] {
        if is_open(src, t) {
            depth += 1;
        } else if is_close(src, t) {
            if depth == 0 {
                return t.start;
            }
            depth -= 1;
        }
    }
    src.len()
}

// ---------------------------------------------------------------------------
// Match sites (syn)
// ---------------------------------------------------------------------------

/// Fork string literals and `ForkName::` paths in a token cursor, macro bodies included.
#[derive(Default)]
struct TokenScan {
    fork_string: bool,
    fork_path: bool,
}

fn lit_is_fork_string(text: &str) -> bool {
    let value = syn::parse_str::<LitStr>(text).map(|l| l.value()).or_else(|_| {
        syn::parse_str::<LitByteStr>(text).map(|l| String::from_utf8_lossy(&l.value()).into_owned())
    });
    value.is_ok_and(|v| FORK_STRINGS.iter().any(|s| s.trim_matches('"') == v))
}

fn scan_cursor(mut c: Cursor<'_>, out: &mut TokenScan) {
    while !c.eof() {
        if let Some((lit, next)) = c.literal() {
            out.fork_string |= lit_is_fork_string(&lit.to_string());
            c = next;
        } else if let Some((ident, next)) = c.ident() {
            out.fork_path |= ident.unraw() == "ForkName"
                && next.punct().is_some_and(|(p, _)| p.as_char() == ':');
            c = next;
        } else if let Some((inner, _, _, next)) = c.any_group() {
            scan_cursor(inner, out);
            c = next;
        } else if let Some((_, next)) = c.token_tree() {
            c = next;
        } else {
            break;
        }
    }
}

fn skip_rest(input: ParseStream) -> syn::Result<()> {
    input.step(|c| {
        let mut rest = *c;
        while let Some((_, next)) = rest.token_tree() {
            rest = next;
        }
        Ok(((), rest))
    })
}

/// Paths that name a fork in arm patterns and guards: a `ForkName` segment
/// with a segment after it, a `<…ForkName>::` qualified self, or `Self::…`.
#[derive(Default)]
struct ArmPaths {
    fork: bool,
    self_path: bool,
}

impl<'ast> Visit<'ast> for ArmPaths {
    fn visit_path(&mut self, p: &'ast syn::Path) {
        let segs: Vec<_> = p.segments.iter().collect();
        self.fork |= segs.iter().rev().skip(1).any(|s| {
            let mut args = TypeNamesFork::default();
            args.visit_path_arguments(&s.arguments);
            s.ident.unraw() == "ForkName" || args.found
        });
        self.self_path |=
            segs.len() > 1 && segs[0].ident == "Self" && is_fork_variant(&segs[1].ident);
        visit::visit_path(self, p);
    }

    fn visit_expr_path(&mut self, e: &'ast syn::ExprPath) {
        self.qualified_self(e.qself.as_ref(), &e.path);
        visit::visit_expr_path(self, e);
    }

    fn visit_pat_tuple_struct(&mut self, p: &'ast syn::PatTupleStruct) {
        self.qualified_self(p.qself.as_ref(), &p.path);
        visit::visit_pat_tuple_struct(self, p);
    }

    fn visit_pat_struct(&mut self, p: &'ast syn::PatStruct) {
        self.qualified_self(p.qself.as_ref(), &p.path);
        visit::visit_pat_struct(self, p);
    }

    fn visit_qself(&mut self, q: &'ast syn::QSelf) {
        let mut names = TypeNamesFork::default();
        names.visit_type(&q.ty);
        self.fork |= names.found;
        visit::visit_qself(self, q);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let mut scan = TokenScan::default();
        let _ = m.parse_body_with(|input: ParseStream| {
            scan_cursor(input.cursor(), &mut scan);
            skip_rest(input)
        });
        self.fork |= scan.fork_path;
        visit::visit_macro(self, m);
    }
}

impl ArmPaths {
    /// `<Self>::X`, `<(Self)>::X` or `<Self as Tr>::X` where `X` is a fork variant.
    fn qualified_self(&mut self, qself: Option<&syn::QSelf>, path: &syn::Path) {
        let Some(q) = qself else {
            return;
        };
        let is_self = matches!(strip_type(&q.ty), Type::Path(tp) if tp.qself.is_none() && tp.path.is_ident("Self"));
        self.self_path |=
            is_self && path.segments.get(q.position).is_some_and(|s| is_fork_variant(&s.ident));
    }
}

/// `ty` without its `( … )` and invisible-group layers.
fn strip_type(mut ty: &Type) -> &Type {
    while let Type::Paren(syn::TypeParen { elem, .. }) | Type::Group(syn::TypeGroup { elem, .. }) =
        ty
    {
        ty = elem;
    }
    ty
}

/// Variant names of `pub enum ForkName` in `crates/vc/eth-types/src/fork.rs`,
/// read with syn at test time so a new fork is picked up.
fn fork_variants() -> &'static HashSet<String> {
    static VARIANTS: std::sync::OnceLock<HashSet<String>> = std::sync::OnceLock::new();
    VARIANTS.get_or_init(|| {
        let path = workspace_root().join("crates/vc/eth-types/src/fork.rs");
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let file =
            syn::parse_file(&src).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        let variants: HashSet<String> = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Enum(e) if e.ident.unraw() == "ForkName" => {
                    Some(e.variants.iter().map(|v| v.ident.unraw().to_string()).collect())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no `enum ForkName` in {}", path.display()));
        assert!(!variants.is_empty(), "`enum ForkName` has no variants");
        variants
    })
}

fn is_fork_variant(ident: &syn::Ident) -> bool {
    fork_variants().contains(&ident.unraw().to_string())
}

/// Last path segments of the tuple-struct and struct patterns in a pattern.
#[derive(Default)]
struct WrapperNames(HashSet<String>);

fn wrapper_names(p: &Pat) -> HashSet<String> {
    let mut names = WrapperNames::default();
    names.visit_pat(p);
    names.0
}

impl<'ast> Visit<'ast> for WrapperNames {
    fn visit_pat_tuple_struct(&mut self, p: &'ast syn::PatTupleStruct) {
        self.0.extend(p.path.segments.last().map(|s| s.ident.unraw().to_string()));
        visit::visit_pat_tuple_struct(self, p);
    }

    fn visit_pat_struct(&mut self, p: &'ast syn::PatStruct) {
        self.0.extend(p.path.segments.last().map(|s| s.ident.unraw().to_string()));
        visit::visit_pat_struct(self, p);
    }
}

/// Wrappers whose catch-all form takes every fork value only next to the same wrapper.
const SIBLING_WRAPPERS: &[&str] = &["Ok", "Err", "Some", "None"];

/// `true` if a pattern holds an or-pattern, so the wrapper around it has its own sibling case.
#[derive(Default)]
struct HasOr(bool);

impl<'ast> Visit<'ast> for HasOr {
    fn visit_pat_or(&mut self, _: &'ast syn::PatOr) {
        self.0 = true;
    }
}

/// A pattern that catches every fork value: `_`, `..`, a binding (any
/// identifier except `None`; a bare `Phase0` is a binding because source
/// must not import the variants), `name @ <catch-all>`, `&p`, a macro, a
/// tuple, slice or group of catch-alls, and an or-pattern with one catch-all
/// case. A tuple-struct or struct pattern whose fields are all catch-alls is a
/// catch-all. For `Ok`, `Err`, `Some` and `None` (last path segment) one more
/// condition applies: another arm, another case of an enclosing or-pattern
/// (at any depth), or an or-pattern in its own fields uses the same wrapper. Thus `Ok(got)` after
/// `Ok(ForkName::Fulu)` is a catch-all, but `Err(_)` next to `Ok(…)` arms is not.
fn pat_catch_all(p: &Pat, siblings: &HashSet<String>) -> bool {
    let all = |pats: Vec<&Pat>| pats.into_iter().all(|p| pat_catch_all(p, siblings));
    let shared = |path: &syn::Path, inner: &Pat| {
        let name = path.segments.last().map(|s| s.ident.unraw().to_string()).unwrap_or_default();
        let mut or = HasOr::default();
        or.visit_pat(inner);
        !SIBLING_WRAPPERS.contains(&name.as_str()) || siblings.contains(&name) || or.0
    };
    match p {
        Pat::Wild(_) | Pat::Rest(_) | Pat::Macro(_) | Pat::Verbatim(_) => true,
        Pat::Ident(i) => match &i.subpat {
            Some((_, sub)) => pat_catch_all(sub, siblings),
            None => i.ident.unraw() != "None",
        },
        Pat::Reference(r) => pat_catch_all(&r.pat, siblings),
        Pat::Paren(g) => pat_catch_all(&g.pat, siblings),
        Pat::Type(t) => pat_catch_all(&t.pat, siblings),
        Pat::Or(o) => o.cases.iter().enumerate().any(|(c, case)| {
            let mut own = siblings.clone();
            own.extend(
                o.cases
                    .iter()
                    .enumerate()
                    .filter(|(d, _)| *d != c)
                    .flat_map(|(_, p)| wrapper_names(p)),
            );
            pat_catch_all(case, &own)
        }),
        Pat::Tuple(t) => all(t.elems.iter().collect()),
        Pat::Slice(s) => all(s.elems.iter().collect()),
        Pat::TupleStruct(t) => shared(&t.path, p) && all(t.elems.iter().collect()),
        Pat::Struct(s) => shared(&s.path, p) && all(s.fields.iter().map(|f| &*f.pat).collect()),
        Pat::Lit(_) | Pat::Range(_) | Pat::Path(_) | Pat::Const(_) => false,
        _ => true,
    }
}

/// Alternatives of a const-only arm: a bare name, a one-segment path, a macro or `_`.
fn pat_const_names(p: &Pat) -> Option<usize> {
    match p {
        Pat::Or(o) => o.cases.iter().map(pat_const_names).sum(),
        Pat::Wild(_) => Some(0),
        Pat::Ident(i) if i.subpat.is_none() => Some(1),
        Pat::Path(e) if e.qself.is_none() && e.path.segments.len() == 1 => Some(1),
        Pat::Macro(_) => Some(1),
        _ => None,
    }
}

/// Elements of each tuple case of a pattern, under `|`, `&`, `( … )` and `x @ …`.
fn tuple_cases(p: &Pat) -> Vec<Vec<&Pat>> {
    match p {
        Pat::Or(o) => o.cases.iter().flat_map(tuple_cases).collect(),
        Pat::Reference(r) => tuple_cases(&r.pat),
        Pat::Paren(g) => tuple_cases(&g.pat),
        Pat::Ident(i) => i.subpat.iter().flat_map(|(_, sub)| tuple_cases(sub)).collect(),
        Pat::Tuple(t) => vec![t.elems.iter().collect()],
        _ => Vec::new(),
    }
}

/// The element of column `k` in a tuple of `width` elements. A `..` fills the gap.
fn tuple_column<'a>(case: &[&'a Pat], k: usize, width: usize) -> Option<&'a Pat> {
    let rest = case.iter().position(|p| matches!(p, Pat::Rest(_))).unwrap_or(case.len());
    let from_end = width - k;
    match case.len().checked_sub(from_end) {
        _ if k < rest => case.get(k).copied(),
        Some(at) if at > rest => Some(case[at]),
        _ => case.get(rest).copied(),
    }
}

/// `true` if an arm without a guard takes every fork in a tuple column where
/// another arm names a fork. `(_, true)` and `(_, false)` together are a
/// catch-all. A wrapper counts only if a case of the column names a fork in it,
/// so `Err(_)` next to `Ok(ForkName::Fulu)` is not a catch-all.
fn fork_column_catch_all(arms: &[Arm]) -> bool {
    let cases: Vec<(bool, Vec<&Pat>)> = arms
        .iter()
        .flat_map(|a| tuple_cases(&a.pat).into_iter().map(|c| (a.guard.is_none(), c)))
        .collect();
    let width = cases.iter().map(|(_, c)| c.len()).max().unwrap_or(0);
    (0..width).any(|k| {
        let column: Vec<(bool, &Pat)> = cases
            .iter()
            .filter_map(|(open, c)| Some((*open, tuple_column(c, k, width)?)))
            .collect();
        let named: Vec<&Pat> = column
            .iter()
            .map(|(_, p)| *p)
            .filter(|p| {
                let mut paths = ArmPaths::default();
                paths.visit_pat(p);
                paths.fork || paths.self_path
            })
            .collect();
        let wrappers: HashSet<String> = named.iter().flat_map(|p| wrapper_names(p)).collect();
        !named.is_empty() && column.iter().any(|(open, p)| *open && pat_catch_all(p, &wrappers))
    })
}

struct MatchFacts {
    fork: bool,
    self_path: bool,
    const_only: bool,
    catch_all: bool,
    fork_string: bool,
}

fn match_facts(arms: &[Arm], fork_string: bool) -> MatchFacts {
    let mut paths = ArmPaths::default();
    for arm in arms {
        paths.visit_pat(&arm.pat);
        if let Some((_, guard)) = &arm.guard {
            paths.visit_expr(guard);
        }
    }
    let names: Option<usize> = arms.iter().map(|a| pat_const_names(&a.pat)).sum();
    let wrappers: Vec<HashSet<String>> = arms.iter().map(|a| wrapper_names(&a.pat)).collect();
    let catch_all = arms.iter().enumerate().any(|(k, a)| {
        let siblings: HashSet<String> = wrappers
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != k)
            .flat_map(|(_, w)| w.clone())
            .collect();
        a.guard.is_none() && pat_catch_all(&a.pat, &siblings)
    });
    MatchFacts {
        fork: paths.fork,
        self_path: paths.self_path,
        const_only: names.is_some_and(|n| n > 0),
        catch_all: catch_all || fork_column_catch_all(arms),
        fork_string,
    }
}

/// Text of the tokens from `c` to `end`, without whitespace and comments.
fn token_text(mut c: Cursor<'_>, end: Cursor<'_>, out: &mut String) {
    while c != end && !c.eof() {
        if let Some((inner, delimiter, _, next)) = c.any_group() {
            out.push_str(&format!("{delimiter:?}("));
            token_text(inner, end, out);
            out.push(')');
            c = next;
        } else if let Some((tree, next)) = c.token_tree() {
            out.push_str(&tree.to_string());
            out.push(' ');
            c = next;
        } else {
            break;
        }
    }
}

/// FNV-1a digest of the arm patterns and guards, as ` #xxxxxxxx`.
fn arms_digest(text: &str) -> String {
    let hash =
        text.bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    format!(" #{hash:08x}")
}

/// Appends the attributes, pattern and guard of the next arm. Reads a fork of `input`.
fn arm_head(input: ParseStream, out: &mut String) -> syn::Result<()> {
    let ahead = input.fork();
    let start = ahead.cursor();
    ahead.call(Attribute::parse_outer)?;
    Pat::parse_multi_with_leading_vert(&ahead)?;
    if ahead.parse::<Option<Token![if]>>()?.is_some() {
        ahead.parse::<Expr>()?;
    }
    token_text(start, ahead.cursor(), out);
    out.push(';');
    Ok(())
}

/// A fork string in an `==` or `!=` of a scrutinee.
#[derive(Default)]
struct ComparesForkString(bool);

impl<'ast> Visit<'ast> for ComparesForkString {
    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        let literal = |e: &Expr| {
            matches!(e, Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. })
                if lit_is_fork_string(&s.token().to_string()))
        };
        self.0 |= matches!(b.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_))
            && (literal(&b.left) || literal(&b.right));
        visit::visit_expr_binary(self, b);
    }
}

/// Arms of `match <scrutinee> { … }` that starts `text`, if the body has a fork
/// string or the scrutinee compares one, and the digest of the arm heads.
fn parse_match_site(text: &str) -> syn::Result<(Vec<Arm>, bool, String)> {
    let parser = |input: ParseStream| {
        input.parse::<Token![match]>()?;
        let mut compares = ComparesForkString::default();
        compares.visit_expr(&Expr::parse_without_eager_brace(input)?);
        let content;
        braced!(content in input);
        let mut scan = TokenScan::default();
        scan_cursor(content.cursor(), &mut scan);
        content.call(Attribute::parse_inner)?;
        let mut arms = Vec::new();
        let mut heads = String::new();
        while !content.is_empty() {
            arm_head(&content, &mut heads)?;
            arms.push(content.parse::<Arm>()?);
        }
        skip_rest(input)?;
        Ok((arms, scan.fork_string || compares.0, arms_digest(&heads)))
    };
    parser.parse_str(text)
}

/// Pattern and guard of a `matches!` body (`expr, pat (if guard)?`) as one arm.
fn parse_matches_body(text: &str) -> syn::Result<(Arm, bool, String)> {
    let parser = |input: ParseStream| {
        let mut scan = TokenScan::default();
        scan_cursor(input.cursor(), &mut scan);
        input.parse::<Expr>()?;
        input.parse::<Token![,]>()?;
        let mut head = String::new();
        arm_head(input, &mut head)?;
        let pat = Pat::parse_multi_with_leading_vert(input)?;
        let guard = match input.parse::<Option<Token![if]>>()? {
            Some(kw) => Some((kw, Box::new(input.parse::<Expr>()?))),
            None => None,
        };
        input.parse::<Option<Token![,]>>()?;
        let body = Box::new(syn::parse_quote!(()));
        let arm = Arm {
            attrs: Vec::new(),
            pat,
            guard,
            fat_arrow_token: Default::default(),
            body,
            comma: None,
        };
        Ok((arm, scan.fork_string, arms_digest(&head)))
    };
    parser.parse_str(text)
}

/// `true` if a type names anything but plain values, so it can hold a fork.
#[derive(Default)]
struct CarrierType(bool);

impl<'ast> Visit<'ast> for CarrierType {
    fn visit_type_array(&mut self, a: &'ast syn::TypeArray) {
        self.visit_type(&a.elem);
    }

    fn visit_type_path(&mut self, p: &'ast syn::TypePath) {
        const PLAIN: &[&str] = &[
            "bool", "char", "str", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32",
            "i64", "i128", "isize", "f32", "f64", "Option",
        ];
        self.0 |= !p.path.segments.last().is_some_and(|s| PLAIN.iter().any(|n| s.ident == n));
        visit::visit_type_path(self, p);
    }
}

/// A path to a variant of `ForkName`, or to one of `Self` in an impl of `ForkName`.
struct FindVariant {
    self_is_fork: bool,
    found: bool,
}

impl<'ast> Visit<'ast> for FindVariant {
    fn visit_expr_path(&mut self, e: &'ast syn::ExprPath) {
        let segs: Vec<_> = e.path.segments.iter().collect();
        let fork = |i: &syn::Ident| i.unraw() == "ForkName" || (self.self_is_fork && i == "Self");
        self.found |= segs.windows(2).any(|w| fork(&w[0].ident) && is_fork_variant(&w[1].ident));
        if let Some(q) = &e.qself {
            let mut names = TypeNamesFork { found: false, self_is_fork: self.self_is_fork };
            names.visit_type(&q.ty);
            self.found |= names.found && segs.iter().any(|s| is_fork_variant(&s.ident));
        }
        visit::visit_expr_path(self, e);
    }

    /// `ForkName::Gloas as u64` is a number.
    fn visit_expr_cast(&mut self, _: &'ast syn::ExprCast) {}

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let text: String = m.tokens.to_string().split_whitespace().collect();
        let owner = if self.self_is_fork { vec!["ForkName", "Self"] } else { vec!["ForkName"] };
        self.found |= fork_variants()
            .iter()
            .any(|v| owner.iter().any(|o| text.contains(&format!("{o}::{v}"))));
    }
}

/// Alias, rename and variant-import findings of a parsed file.
#[derive(Default)]
struct AliasFinder {
    found: Vec<String>,
    /// For each enclosing `impl`, `true` if its self type ends in `ForkName`.
    impls: Vec<bool>,
}

fn use_tree_aliases(tree: &UseTree, prefix: &str, after_fork: bool, out: &mut Vec<String>) {
    let name = |ident: &syn::Ident| format!("use {prefix}{}", ident.unraw());
    match tree {
        UseTree::Path(p) if after_fork => out.push(name(&p.ident)),
        UseTree::Path(p) => {
            let next = format!("{prefix}{}::", p.ident.unraw());
            use_tree_aliases(&p.tree, &next, p.ident.unraw() == "ForkName", out);
        }
        UseTree::Name(n) if after_fork => out.push(name(&n.ident)),
        UseTree::Rename(r) if after_fork || r.ident.unraw() == "ForkName" => {
            out.push(name(&r.ident))
        }
        UseTree::Glob(_) if after_fork => out.push(format!("use {prefix}*")),
        UseTree::Group(g) => {
            g.items.iter().for_each(|t| use_tree_aliases(t, prefix, after_fork, out))
        }
        _ => {}
    }
}

/// A `ForkName` path segment that no `::` follows. With `self_is_fork`, a path
/// that starts with `Self` also counts. An array length is not read, so
/// `[u32; Self::N]` is not a finding.
#[derive(Default)]
struct TypeNamesFork {
    found: bool,
    /// Count a `Self` path too: inside an impl of `ForkName`, or in a trait.
    self_is_fork: bool,
}

impl<'ast> Visit<'ast> for TypeNamesFork {
    fn visit_type_array(&mut self, a: &'ast syn::TypeArray) {
        self.visit_type(&a.elem);
    }

    fn visit_path(&mut self, p: &'ast syn::Path) {
        self.found |= p.segments.last().is_some_and(|s| s.ident.unraw() == "ForkName");
        self.found |= self.self_is_fork && p.segments.first().is_some_and(|s| s.ident == "Self");
        visit::visit_path(self, p);
    }
}

/// Source-like text of a type for an anchored exemption: paths, generic
/// arguments, arrays, tuples, references and slices. Other parts print as `?`.
fn render_type(ty: &Type) -> String {
    let list =
        |tys: &mut dyn Iterator<Item = &Type>| tys.map(render_type).collect::<Vec<_>>().join(", ");
    match ty {
        Type::Path(tp) if tp.qself.is_none() => render_path(&tp.path),
        Type::Array(a) => format!("[{}; {}]", render_type(&a.elem), render_expr(&a.len)),
        Type::Slice(s) => format!("[{}]", render_type(&s.elem)),
        Type::Tuple(t) => format!("({})", list(&mut t.elems.iter())),
        Type::Paren(p) => format!("({})", render_type(&p.elem)),
        Type::Reference(r) => {
            format!("&{}{}", if r.mutability.is_some() { "mut " } else { "" }, render_type(&r.elem))
        }
        _ => "?".to_string(),
    }
}

fn render_path(p: &syn::Path) -> String {
    let segment = |s: &syn::PathSegment| match &s.arguments {
        syn::PathArguments::None => s.ident.unraw().to_string(),
        syn::PathArguments::AngleBracketed(a) => {
            let args: Vec<String> = a
                .args
                .iter()
                .map(|g| match g {
                    syn::GenericArgument::Type(t) => render_type(t),
                    _ => "?".to_string(),
                })
                .collect();
            format!("{}<{}>", s.ident.unraw(), args.join(", "))
        }
        syn::PathArguments::Parenthesized(_) => format!("{}(?)", s.ident.unraw()),
    };
    p.segments.iter().map(segment).collect::<Vec<_>>().join("::")
}

fn render_expr(e: &Expr) -> String {
    match e {
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(i), .. }) => i.base10_digits().to_string(),
        Expr::Path(p) if p.qself.is_none() => render_path(&p.path),
        _ => "?".to_string(),
    }
}

impl<'ast> Visit<'ast> for AliasFinder {
    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        use_tree_aliases(&u.tree, "", false, &mut self.found);
    }

    fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
        self.names_fork("type", &t.ident, &t.ty);
        visit::visit_item_type(self, t);
    }

    fn visit_type_param(&mut self, p: &'ast syn::TypeParam) {
        if let Some(ty) = &p.default {
            self.names_fork("default", &p.ident, ty);
        }
        visit::visit_type_param(self, p);
    }

    fn visit_impl_item_type(&mut self, t: &'ast syn::ImplItemType) {
        self.names_fork("type", &t.ident, &t.ty);
        visit::visit_impl_item_type(self, t);
    }

    fn visit_item_const(&mut self, c: &'ast syn::ItemConst) {
        self.names_fork("const", &c.ident, &c.ty);
        self.wraps_fork("const", &c.ident, &c.ty, &c.expr);
        visit::visit_item_const(self, c);
    }

    fn visit_item_static(&mut self, c: &'ast syn::ItemStatic) {
        self.names_fork("static", &c.ident, &c.ty);
        self.wraps_fork("static", &c.ident, &c.ty, &c.expr);
        visit::visit_item_static(self, c);
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let mut names = TypeNamesFork { found: false, self_is_fork: false };
        names.visit_type(&i.self_ty);
        self.impls.push(names.found);
        visit::visit_item_impl(self, i);
        self.impls.pop();
    }

    fn visit_impl_item_const(&mut self, c: &'ast syn::ImplItemConst) {
        let in_fork = self.impls.last() == Some(&true);
        let kw = if in_fork { "impl ForkName: const" } else { "const" };
        self.names_fork_or_self(kw, &c.ident, &c.ty, in_fork);
        self.wraps_fork(kw, &c.ident, &c.ty, &c.expr);
        visit::visit_impl_item_const(self, c);
    }

    fn visit_trait_item_const(&mut self, c: &'ast syn::TraitItemConst) {
        self.names_fork_or_self("trait const", &c.ident, &c.ty, true);
        if let Some((_, value)) = &c.default {
            self.wraps_fork("trait const", &c.ident, &c.ty, value);
        }
        visit::visit_trait_item_const(self, c);
    }
}

impl AliasFinder {
    fn names_fork(&mut self, kw: &str, ident: &syn::Ident, ty: &Type) {
        self.names_fork_or_self(kw, ident, ty, false);
    }

    /// A finding if `value` names a fork variant and `ty` can carry it. A plain
    /// value such as `ForkName::Gloas.id()` in a `u8` const cannot.
    fn wraps_fork(&mut self, kw: &str, ident: &syn::Ident, ty: &Type, value: &Expr) {
        let self_is_fork = self.impls.last() == Some(&true);
        let mut carrier = CarrierType::default();
        carrier.visit_type(ty);
        let mut names = TypeNamesFork { found: false, self_is_fork };
        names.visit_type(ty);
        let mut variant = FindVariant { self_is_fork, found: false };
        variant.visit_expr(value);
        if variant.found && carrier.0 && !names.found {
            self.found.push(format!("{kw} {} = … ForkName", ident.unraw()));
        }
    }

    /// A finding `<kw> <name>: <type>` if `ty` names `ForkName`, or `Self`
    /// when `self_is_fork` is set.
    fn names_fork_or_self(&mut self, kw: &str, ident: &syn::Ident, ty: &Type, self_is_fork: bool) {
        let mut names = TypeNamesFork { found: false, self_is_fork };
        names.visit_type(ty);
        if names.found {
            self.found.push(format!("{kw} {}: {}", ident.unraw(), render_type(ty)));
        }
    }
}

/// End of a type range that starts at `from`: the first top-level `;`, or
/// with `item` also a top-level `=` or `,`, or a close that leaves the range. A
/// `<` or `>` in a group is a shift or balanced, so it is not counted.
fn type_range_end(src: &str, toks: &[CodeTok], from: usize, item: bool) -> usize {
    let (mut groups, mut angles) = (0usize, 0usize);
    for (j, t) in toks.iter().enumerate().skip(from) {
        let arrow = j > 0 && is_punct(src, &toks[j - 1], b'-');
        let angle = groups == 0 && !arrow;
        if is_open(src, t) {
            groups += 1;
        } else if angle && is_punct(src, t, b'<') {
            angles += 1;
        } else if is_close(src, t) || (angle && is_punct(src, t, b'>')) {
            let level = if is_close(src, t) { &mut groups } else { &mut angles };
            match level.checked_sub(1) {
                Some(n) => *level = n,
                None => return j,
            }
        } else if groups + angles == 0
            && (is_punct(src, t, b';') || (item && b"=,".iter().any(|c| is_punct(src, t, *c))))
        {
            return j;
        }
    }
    toks.len()
}

/// A rename of one of these names hides a wrapper sibling or a `matches!` site.
const RENAME_HIDES: &[&str] = &["Ok", "Err", "Some", "None", "matches"];

/// Token check of every `use`, `type`, `const` and `static` in the lexer view,
/// macro bodies included.
/// In macro bodies (`name! { … }`, `macro_rules! name { … }`, not `if !x {`),
/// or in the whole file when `self_everywhere` is set, a `Self` type in a
/// `const` or `static` counts as `ForkName`, because syn cannot see the impl
/// around it. In a macro body, a `$` metavariable in the type also counts.
fn token_aliases(src: &str, self_everywhere: bool) -> Vec<String> {
    let toks = code_tokens(src, &lex_file(src).non_code);
    let fork = |j: usize| toks.get(j).is_some_and(|t| is_name(src, t, "ForkName"));
    let sep = |j: usize| toks.get(j).is_some_and(|n| is_punct(src, n, b':'));
    let named = |from: usize, to: usize| (from..to).any(|j| fork(j) && !sep(j + 1));
    let keyword = ["if", "while", "match", "return", "let", "in", "else", "break"];
    let macros: Vec<(usize, usize)> = (1..toks.len())
        .filter(|&j| is_punct(src, &toks[j], b'!') && toks[j - 1].kind == CodeKind::Ident)
        .filter(|&j| !keyword.iter().any(|k| is_word(src, &toks[j - 1], k)))
        .filter_map(|j| {
            let open = j + 1 + usize::from(is_word(src, &toks[j - 1], "macro_rules"));
            Some((open, close_group(src, &toks, open)?))
        })
        .collect();
    let in_macro = |j: usize| macros.iter().any(|&(o, c)| o < j && j < c);
    let self_type = |j: usize| is_word(src, &toks[j], "Self") && (self_everywhere || in_macro(j));
    let metavar = |j: usize| is_punct(src, &toks[j], b'$') && in_macro(j);
    let macro_call = |j: usize| {
        toks[j].kind == CodeKind::Ident
            && toks.get(j + 1).is_some_and(|n| is_punct(src, n, b'!'))
            && toks.get(j + 2).is_some_and(|n| is_open(src, n))
    };
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        // `$k NAME: Self = …` or `$k $n: Self = …`: the caller passes the `const` keyword.
        let colon = i + 3 + usize::from(toks.get(i + 2).is_some_and(|n| is_punct(src, n, b'$')));
        let ident = |j: usize| toks.get(j).is_some_and(|n| n.kind == CodeKind::Ident);
        let named_item = ident(i + 1) && ident(colon - 1);
        if metavar(i) && named_item && sep(colon) && !sep(colon + 1) {
            let end = type_range_end(src, &toks, colon + 1, true);
            let assigned = toks.get(end).is_some_and(|n| is_punct(src, n, b'='));
            let hidden = (colon + 1..end).any(|j| self_type(j) || metavar(j));
            if assigned && (named(colon + 1, end) || hidden) {
                out.push(normalise_line(&src[line_start(src, t.start)..line_end(src, t.start)]));
            }
        }
        if is_word(src, t, "use") {
            let end = type_range_end(src, &toks, i + 1, false);
            let as_kw = |j: usize| toks.get(j).is_some_and(|n| is_word(src, n, "as"));
            let renamed =
                |j: usize| as_kw(j + 1) && RENAME_HIDES.iter().any(|n| is_name(src, &toks[j], n));
            let built =
                |j: usize| metavar(j) && !toks.get(j + 1).is_some_and(|n| is_word(src, n, "crate"));
            if (i..end).any(|j| (fork(j) && (sep(j + 1) || as_kw(j + 1))) || renamed(j) || built(j))
            {
                out.push(normalise_line(&src[line_start(src, t.start)..line_end(src, t.start)]));
            }
            continue;
        }
        let kw = ["type", "const", "static"].into_iter().find(|k| is_word(src, t, k));
        let Some(kw) = kw else {
            continue;
        };
        let qualifier = ["mut", "ref"];
        let skip = toks.get(i + 1).is_some_and(|n| qualifier.iter().any(|q| is_word(src, n, q)));
        let name = i + 1 + usize::from(skip);
        if toks.get(name).is_some_and(|_| metavar(name)) {
            let plain = toks.get(name + 1).is_some_and(|n| n.kind == CodeKind::Ident)
                && (kw == "type" || (sep(name + 2) && !sep(name + 3)));
            if !plain {
                out.push(normalise_line(&src[line_start(src, t.start)..line_end(src, t.start)]));
                continue;
            }
        }
        let name = name + usize::from(toks.get(name).is_some_and(|n| is_punct(src, n, b'$')));
        let Some(ident) = toks.get(name).filter(|n| n.kind == CodeKind::Ident) else {
            continue;
        };
        let text = &src[ident.start..ident.end];
        let text = text.strip_prefix("r#").unwrap_or(text);
        if kw == "type" {
            let end = type_range_end(src, &toks, name + 1, false);
            if named(name + 1, end) || (name + 1..end).any(|j| metavar(j) || macro_call(j)) {
                out.push(format!("type {text}"));
            }
        } else if sep(name + 1) && !sep(name + 2) {
            let end = type_range_end(src, &toks, name + 2, true);
            let hidden = (name + 2..end).any(|j| self_type(j) || metavar(j) || macro_call(j));
            if (named(name + 2, end) || hidden) && end > name + 2 {
                let ty = normalise_line(&src[toks[name + 2].start..toks[end - 1].end]);
                out.push(format!("{kw} {text}: {ty}"));
            }
        }
    }
    out
}

/// Findings that alias `ForkName`, rename it, import its variants, or give a
/// `const`, `static` or associated const a type that names `ForkName`. syn
/// reads each file that it parses, and a token check reads every file, macro
/// bodies included.
fn fork_name_aliases(src: &str) -> Vec<String> {
    let parsed = syn::parse_file(src);
    let mut found = token_aliases(src, parsed.is_err());
    if let Ok(file) = parsed {
        let mut finder = AliasFinder::default();
        finder.visit_file(&file);
        found.extend(finder.found);
    }
    found.sort();
    found
}

fn body_has_fork_string(body: &str) -> bool {
    FORK_STRINGS.iter().any(|s| body.contains(s))
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hit {
    path: String,
    class: Class,
    /// `None` skips the wildcard check (doc rows whose Kind cell is `—`).
    wildcard: Option<bool>,
    item: String,
    fp: String,
    resolve_error: Option<String>,
    verdict: Option<Verdict>,
    issue: Option<String>,
}

struct Scan<'a> {
    path: &'a str,
    src: &'a str,
    parsed: &'a Result<SourceItems, ResolveError>,
    non_code: &'a [(usize, usize)],
    hand: &'a [(usize, usize)],
    uncertain: bool,
    toks: &'a [(u32, u32, u8)],
    /// See [`lex_views`].
    views: &'a [Vec<CodeTok>],
}

fn push_hit(out: &mut Vec<Hit>, scan: &Scan<'_>, at: usize, class: Class, wildcard: bool) {
    // Drop a comment or string hit only when the file is fully trusted.
    if !byte_in_code(scan.non_code, at) && !scan.uncertain {
        return;
    }
    let ls = line_start(scan.src, at);
    let le = line_end(scan.src, at);
    let (item, mut resolve_error) = match scan.parsed {
        Ok(items) => match items.enclosing(at) {
            Ok(id) => (id.as_str().to_string(), None),
            Err(e) => (String::new(), Some(e.to_string())),
        },
        Err(e) => (String::new(), Some(e.to_string())),
    };
    if scan.uncertain && resolve_error.is_none() {
        resolve_error = Some("lexer mask disagreed".to_string());
    }
    out.push(Hit {
        path: scan.path.to_string(),
        class,
        wildcard: Some(wildcard),
        item,
        fp: normalise_line(&scan.src[ls..le]),
        resolve_error,
        verdict: None,
        issue: None,
    });
}

const T_WS: u8 = 0;
const T_WS_HI: u8 = 1;
const T_COM: u8 = 2;
const T_ID: u8 = 3;
const T_COL: u8 = 4;

struct Lex {
    non_code: Vec<(usize, usize)>,
    hand: Vec<(usize, usize)>,
    uncertain: bool,
    toks: Vec<(u32, u32, u8)>,
}

fn lit_open(kind: LiteralKind) -> Option<bool> {
    match kind {
        LiteralKind::Char { terminated }
        | LiteralKind::Byte { terminated }
        | LiteralKind::Str { terminated }
        | LiteralKind::ByteStr { terminated }
        | LiteralKind::CStr { terminated } => Some(!terminated),
        LiteralKind::RawStr { n_hashes }
        | LiteralKind::RawByteStr { n_hashes }
        | LiteralKind::RawCStr { n_hashes } => Some(n_hashes.is_none()),
        LiteralKind::Int { .. } | LiteralKind::Float { .. } => None,
    }
}

fn shebang_untrusted(src: &str) -> bool {
    let line = src.lines().next().unwrap_or("");
    line.starts_with("#!") && !line.starts_with("#![")
}

/// rustc drops a UTF-8 byte-order mark at the start of a file.
const BOM: &str = "\u{feff}";

fn lex_file(src: &str) -> Lex {
    let bom = if src.starts_with(BOM) { BOM.len() } else { 0 };
    let skip = bom + strip_shebang(&src[bom..]).unwrap_or(0);
    let mut non_code = Vec::new();
    let mut toks = Vec::new();
    let mut uncertain = shebang_untrusted(&src[bom..]);
    let mut pos = skip;
    for tok in tokenize(&src[skip..], FrontmatterAllowed::No) {
        let len = tok.len as usize;
        let end = pos + len;
        assert!(len > 0 && end <= src.len(), "lexer token {pos}+{len} is outside the source");
        let (mask, bad, class) = match tok.kind {
            TokenKind::LineComment { .. } => (true, false, T_COM),
            TokenKind::BlockComment { terminated, .. } => (true, !terminated, T_COM),
            TokenKind::Whitespace => {
                let hi = src[pos..end].bytes().any(|b| b >= 0x80);
                (false, false, if hi { T_WS_HI } else { T_WS })
            }
            TokenKind::Ident => (false, false, T_ID),
            TokenKind::Colon => (false, false, T_COL),
            TokenKind::Unknown | TokenKind::InvalidIdent => (false, true, 5),
            TokenKind::GuardedStrPrefix
            | TokenKind::UnknownPrefix
            | TokenKind::UnknownPrefixLifetime => (false, true, 5),
            TokenKind::Literal { kind, .. } => match lit_open(kind) {
                Some(bad) => (true, bad, 5),
                None => (false, false, 5),
            },
            _ => (false, false, 5),
        };
        if mask {
            non_code.push((pos, end));
        }
        uncertain |= bad;
        toks.push((pos as u32, end as u32, class));
        pos = end;
    }
    assert_eq!(pos, src.len(), "the lexer stopped before the end of the source");
    let mut hand = non_code_spans(&src[skip..]);
    for span in &mut hand {
        span.0 += skip;
        span.1 += skip;
    }
    if non_code != hand {
        uncertain = true;
    }
    Lex { non_code, hand, uncertain, toks }
}

fn tok_at(toks: &[(u32, u32, u8)], pos: usize) -> Option<(usize, u8)> {
    let i = toks.binary_search_by_key(&pos, |t| t.0 as usize).ok()?;
    Some((toks[i].1 as usize, toks[i].2))
}

fn skip_gap(toks: &[(u32, u32, u8)], mut pos: usize) -> Result<usize, ()> {
    loop {
        match tok_at(toks, pos) {
            Some((end, T_WS | T_COM)) => pos = end,
            Some((_, T_WS_HI)) => return Err(()),
            _ => return Ok(pos),
        }
    }
}

fn gap_end(src: &str, mut i: usize) -> Result<usize, ()> {
    let b = src.as_bytes();
    while i < b.len() {
        if b[i] >= 0x80 || (b[i] == b'/' && matches!(b.get(i + 1), Some(b'*' | b'/'))) {
            return Err(());
        }
        if !is_rust_ws(b[i]) {
            break;
        }
        i += 1;
    }
    Ok(i)
}

/// A non-ASCII byte anywhere in the operand token: a confusable `ForkName`
/// fails closed.
fn non_ascii(token: &str) -> bool {
    token.bytes().any(|b| b >= 0x80)
}

/// Gap rule for a broken token stream: do not skip comments.
fn broken_ge(src: &str, at: usize) -> bool {
    let Ok(mut i) = gap_end(src, at + 2) else {
        return true;
    };
    if !src[i..].starts_with("ForkName") || !ident_boundary_after(src, i + 8) {
        return non_ascii(&src[i..word_end(src, i)]);
    }
    i += 8;
    for _ in 0..2 {
        let Ok(j) = gap_end(src, i) else {
            return true;
        };
        if !src[j..].starts_with(':') {
            return false;
        }
        i = j + 1;
    }
    true
}

fn token_ge(src: &str, toks: &[(u32, u32, u8)], at: usize) -> bool {
    let Ok(pos) = skip_gap(toks, at + 2) else {
        return true;
    };
    let Some((end, class)) = tok_at(toks, pos) else {
        return false;
    };
    if class != T_ID || &src[pos..end] != "ForkName" {
        return non_ascii(&src[pos..end]);
    }
    let mut pos = end;
    for _ in 0..2 {
        let Ok(next) = skip_gap(toks, pos) else {
            return true;
        };
        let Some((end, class)) = tok_at(toks, next) else {
            return false;
        };
        if class != T_COL {
            return false;
        }
        pos = end;
    }
    true
}

/// `ForkName`, or `Self` when the file names `ForkName` (`self_fork`).
fn is_fork_owner(src: &str, t: &CodeTok, self_fork: bool) -> bool {
    is_name(src, t, "ForkName") || (self_fork && is_word(src, t, "Self"))
}

/// `ForkName::X` or `<ForkName>::X` (or `Self::X`, see [`is_fork_owner`]) in
/// the operand that starts at token `i`, where `X` is a fork variant.
fn fork_operand_after(src: &str, toks: &[CodeTok], mut i: usize, self_fork: bool) -> bool {
    let punct = |j: usize, c: u8| toks.get(j).is_some_and(|t| is_punct(src, t, c));
    let mut qualified = false;
    while b"&(*<:$".iter().any(|c| punct(i, *c))
        || toks.get(i).is_some_and(|t| is_word(src, t, "mut"))
    {
        qualified |= punct(i, b'<');
        i += 1;
    }
    while let Some(t) = toks.get(i).filter(|t| t.kind == CodeKind::Ident) {
        let next = i + 1 + usize::from(qualified && punct(i + 1, b'>'));
        if !punct(next, b':') || !punct(next + 1, b':') {
            return false;
        }
        if is_fork_owner(src, t, self_fork) {
            return toks.get(next + 2).is_some_and(|v| is_variant_token(src, v));
        }
        i = next + 2;
    }
    false
}

/// `ForkName::X` or `<ForkName>::X` (or `Self::X`, see [`is_fork_owner`]) in
/// the operand that ends before token `i`, where `X` is a fork variant.
fn fork_operand_before(src: &str, toks: &[CodeTok], mut i: usize, self_fork: bool) -> bool {
    while i > 0 && is_punct(src, &toks[i - 1], b')') {
        i -= 1;
    }
    let back = |n: usize| i.checked_sub(n).map(|j| &toks[j]);
    let punct = |n: usize, c: u8| back(n).is_some_and(|t| is_punct(src, t, c));
    let owner = if punct(4, b'>') { 5 } else { 4 };
    back(1).is_some_and(|t| is_variant_token(src, t))
        && punct(2, b':')
        && punct(3, b':')
        && back(owner).is_some_and(|t| is_fork_owner(src, t, self_fork))
}

fn is_variant_token(src: &str, t: &CodeTok) -> bool {
    fork_variants().iter().any(|v| is_name(src, t, v))
}

/// Comparison methods of `PartialEq`, `PartialOrd` and `Ord`.
const COMPARE_METHODS: &[&str] = &["eq", "ne", "lt", "le", "gt", "ge", "cmp", "partial_cmp"];

/// Token index of each `<`, `<=`, `>`, `>=`, `==` and `!=`, with the token
/// index where its right operand starts. A shift, `->` and `=>` are not comparisons.
fn comparison_operators(src: &str, toks: &[CodeTok]) -> Vec<(usize, usize)> {
    let joined = |j: usize, c: u8| {
        toks.get(j).is_some_and(|t| is_punct(src, t, c) && toks[j - 1].end == t.start)
    };
    (1..toks.len())
        .filter(|&i| {
            let equality = b"=!".iter().any(|&c| is_punct(src, &toks[i], c)) && joined(i + 1, b'=');
            equality
                || b"<>".iter().any(|&c| {
                    let after = |p: u8| joined(i, c) && is_punct(src, &toks[i - 1], p);
                    is_punct(src, &toks[i], c)
                        && !joined(i + 1, c)
                        && !after(c)
                        && !(c == b'>' && (after(b'-') || after(b'=')))
                })
        })
        .map(|i| (i, i + 1 + usize::from(joined(i + 1, b'='))))
        .collect()
}

/// Token index of each `.ge(`-style call of a comparison method, see [`COMPARE_METHODS`].
fn comparison_methods(src: &str, toks: &[CodeTok]) -> Vec<usize> {
    (1..toks.len())
        .filter(|&i| {
            COMPARE_METHODS.iter().any(|m| is_name(src, &toks[i], m))
                && is_punct(src, &toks[i - 1], b'.')
                && toks.get(i + 1).is_some_and(|t| is_punct(src, t, b'('))
        })
        .collect()
}

/// Each `Path::ge(…)`-style call of a comparison method (`PartialOrd::ge`,
/// `Ord::cmp`, `ForkName::eq`): the token index of the method name and the
/// token range of each argument. When the `(` has no matching `)`, one
/// argument runs to the end of the file (fail closed).
fn path_comparison_calls(src: &str, toks: &[CodeTok]) -> Vec<(usize, Vec<(usize, usize)>)> {
    let punct = |j: usize, c: u8| toks.get(j).is_some_and(|t| is_punct(src, t, c));
    (2..toks.len())
        .filter(|&i| {
            COMPARE_METHODS.iter().any(|m| is_name(src, &toks[i], m))
                && punct(i - 1, b':')
                && punct(i - 2, b':')
                && punct(i + 1, b'(')
        })
        .map(|i| {
            let close = close_group(src, toks, i + 1).unwrap_or(toks.len());
            (i, arg_ranges(src, toks, i + 1, close))
        })
        .collect()
}

/// Token ranges of the comma-separated arguments between `open` and `close`.
fn arg_ranges(src: &str, toks: &[CodeTok], open: usize, close: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut start = open + 1;
    for (j, t) in toks.iter().enumerate().take(close).skip(open + 1) {
        if is_open(src, t) {
            depth += 1;
        } else if is_close(src, t) {
            depth -= 1;
        } else if depth == 0 && is_punct(src, t, b',') {
            out.push((start, j));
            start = j + 1;
        }
    }
    if start < close {
        out.push((start, close));
    }
    out
}

/// Byte offset of each comparison operator not in `skip`, comparison method
/// call and path comparison call with an operand that `after` (at the token
/// where the operand starts) or `before` (at the token after it ends) accepts.
fn comparison_sites(
    src: &str,
    toks: &[CodeTok],
    skip: &HashSet<usize>,
    after: impl Fn(usize) -> bool,
    before: impl Fn(usize) -> bool,
) -> Vec<usize> {
    let operators = comparison_operators(src, toks)
        .into_iter()
        .filter(|&(i, right)| !skip.contains(&i) && (after(right) || before(i)))
        .map(|(i, _)| i);
    let methods =
        comparison_methods(src, toks).into_iter().filter(|&i| after(i + 2) || before(i - 1));
    let calls = path_comparison_calls(src, toks)
        .into_iter()
        .filter(|(_, args)| args.iter().any(|&(start, end)| after(start) || before(end)))
        .map(|(i, _)| i);
    operators.chain(methods).chain(calls).map(|i| toks[i].start).collect()
}

/// Byte offset of each comparison that has a fork variant as an operand.
fn fork_comparisons(src: &str, toks: &[CodeTok]) -> Vec<usize> {
    let self_fork = toks.iter().any(|t| is_name(src, t, "ForkName"));
    comparison_sites(
        src,
        toks,
        &HashSet::new(),
        |i| fork_operand_after(src, toks, i, self_fork),
        |i| fork_operand_before(src, toks, i, self_fork),
    )
}

/// Byte offset of each comparison with an operand that the caller of a macro
/// can make a fork: an operand whose root is a `$x` metavariable, and in a
/// `macro_rules!` body also an operand whose root is a lower-case local name
/// (`let (a, b) = ($a, $b); a >= b`), a capitalised name that a `let` in a
/// body binds, or a block, because the scan does not follow bindings or
/// block values. See [`operand_root_before`] and [`operand_root_after`]. A
/// generic `<…>` (see [`generic_angles`]) is not a comparison.
fn macro_comparisons(src: &str, toks: &[CodeTok]) -> Vec<usize> {
    let bodies = macro_rules_bodies(src, toks);
    let bound = let_bound_names(src, toks, &bodies);
    let in_body = |i: usize| bodies.iter().any(|&(open, close)| open < i && i < close);
    let dynamic = |i: usize, root: Root| match root {
        Root::Metavar | Root::Unknown => true,
        Root::Local | Root::Block => in_body(i),
        Root::Capital(j) => in_body(i) && bound.contains(token_name(src, &toks[j])),
        Root::Other => false,
    };
    comparison_sites(
        src,
        toks,
        &generic_angles(src, toks),
        |i| dynamic(i, operand_root_after(src, toks, i)),
        |i| dynamic(i, operand_root_before(src, toks, i)),
    )
}

/// Token ranges of each `macro_rules! name { … }` body. A body with no
/// matching closer runs to the end of the file (fail closed).
fn macro_rules_bodies(src: &str, toks: &[CodeTok]) -> Vec<(usize, usize)> {
    (0..toks.len())
        .filter(|&i| {
            is_word(src, &toks[i], "macro_rules")
                && toks.get(i + 1).is_some_and(|t| is_punct(src, t, b'!'))
        })
        .map(|i| (i + 3, close_group(src, toks, i + 3).unwrap_or(toks.len())))
        .collect()
}

fn token_name<'s>(src: &'s str, t: &CodeTok) -> &'s str {
    src[t.start..t.end].trim_start_matches("r#")
}

/// Each name that a `let` pattern in a `macro_rules!` body binds, of any case.
fn let_bound_names<'s>(
    src: &'s str,
    toks: &[CodeTok],
    bodies: &[(usize, usize)],
) -> HashSet<&'s str> {
    let mut out = HashSet::new();
    for &(open, close) in bodies {
        let end = close.min(toks.len());
        let lets = (open..end).filter(|&j| is_word(src, &toks[j], "let"));
        for start in lets {
            let mut depth = 0;
            for t in &toks[start + 1..end] {
                if is_open(src, t) {
                    depth += 1;
                } else if is_close(src, t) {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                } else if depth == 0 && b"=:;".iter().any(|c| is_punct(src, t, *c)) {
                    break;
                } else if t.kind == CodeKind::Ident {
                    out.insert(token_name(src, t));
                }
            }
        }
    }
    out
}

/// What an operand starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    /// A `$x` metavariable (`$crate` is not one).
    Metavar,
    /// A lower-case value name: a local binding, a parameter or `self`.
    Local,
    /// A capitalised value name at this token: a constant, or a binding
    /// with a non-snake-case name.
    Capital(usize),
    /// A block expression (`{ $x }`): the scan does not read its value.
    Block,
    /// A literal, a path, or a function or macro call.
    Other,
    /// A group with no matching opener: the scan cannot read it (fail closed).
    Unknown,
}

fn is_metavar(src: &str, toks: &[CodeTok], dollar: usize) -> bool {
    is_punct(src, &toks[dollar], b'$')
        && toks
            .get(dollar + 1)
            .is_some_and(|t| t.kind == CodeKind::Ident && !is_word(src, t, "crate"))
}

/// The root class of the name at token `i`.
fn root_at(src: &str, toks: &[CodeTok], i: usize) -> Root {
    if i > 0 && is_metavar(src, toks, i - 1) {
        return Root::Metavar;
    }
    let t = &toks[i];
    let next = |n: usize, c: u8| toks.get(i + n).is_some_and(|t| is_punct(src, t, c));
    let name = token_name(src, t);
    let value = t.kind == CodeKind::Ident
        && !["true", "false", "crate", "super", "mut", "ref", "as", "in", "let"].contains(&name)
        && !next(1, b'(')
        && !next(1, b'!')
        && !(next(1, b':') && next(2, b':'));
    match name.chars().next() {
        Some(c) if value && (c.is_lowercase() || c == '_') => Root::Local,
        Some(c) if value && c.is_uppercase() => Root::Capital(i),
        _ => Root::Other,
    }
}

/// Root of the operand that starts at token `i`, after `&`, `&mut`, `*`,
/// `(`, `<`, `-` and `!`. A `{` starts a block.
fn operand_root_after(src: &str, toks: &[CodeTok], mut i: usize) -> Root {
    while toks
        .get(i)
        .is_some_and(|t| b"&*(<:-!".iter().any(|c| is_punct(src, t, *c)) || is_word(src, t, "mut"))
    {
        i += 1;
    }
    match toks.get(i) {
        Some(_) if is_metavar(src, toks, i) => Root::Metavar,
        Some(t) if t.kind == CodeKind::Ident => root_at(src, toks, i),
        Some(t) if is_punct(src, t, b'{') => Root::Block,
        _ => Root::Other,
    }
}

/// Root of the operand that ends before token `i`. The walk goes back over a
/// field, path, index and method chain (`$x.a[0].f()`, `$x.f::<T>()`) and
/// into a paren group (`($x)`). A block (`{ … }`) is its own root. A free call or a macro call (`f($x)`, `m!($x)`) is its own
/// root, so a name in its arguments does not count.
fn operand_root_before(src: &str, toks: &[CodeTok], mut i: usize) -> Root {
    let chain = |j: usize| is_punct(src, &toks[j], b'.') || is_punct(src, &toks[j], b':');
    let arrow = |gt: usize| {
        gt > 0
            && toks[gt - 1].end == toks[gt].start
            && (is_punct(src, &toks[gt - 1], b'=') || is_punct(src, &toks[gt - 1], b'-'))
    };
    let mut root = None;
    while i > 0 {
        let t = &toks[i - 1];
        if t.kind == CodeKind::Ident {
            if i >= 2 && is_metavar(src, toks, i - 2) {
                return Root::Metavar;
            }
            i -= 1;
            root = Some(i);
            if !(i > 0 && chain(i - 1)) {
                break;
            }
        } else if chain(i - 1) {
            i -= 1;
        } else if is_punct(src, t, b']') {
            let Some(open) = open_group(src, toks, i - 1) else {
                return Root::Unknown;
            };
            i = open;
        } else if is_punct(src, t, b')') {
            let Some(open) = open_group(src, toks, i - 1) else {
                return Root::Unknown;
            };
            let callee = open.checked_sub(1).map(|j| &toks[j]);
            let name = match callee {
                Some(c) if is_punct(src, c, b'>') && !arrow(open - 1) => {
                    match turbofish_name(src, toks, open - 1) {
                        Some(name) => Some(name),
                        None => return Root::Unknown,
                    }
                }
                Some(c) if c.kind == CodeKind::Ident || is_punct(src, c, b'!') => Some(open - 1),
                _ => None,
            };
            match name {
                Some(n) if toks[n].kind == CodeKind::Ident && n > 0 && chain(n - 1) => i = n + 1,
                Some(_) => return Root::Other,
                None => return operand_root_before(src, toks, i - 1),
            }
        } else if is_punct(src, t, b'}') {
            return Root::Block;
        } else {
            break;
        }
    }
    root.map_or(Root::Other, |r| root_at(src, toks, r))
}

/// The name token of a turbofish call whose generic list ends at the `>` at
/// `gt` (`name::<T>`), or `None` when the `<` or the `::` is missing.
fn turbofish_name(src: &str, toks: &[CodeTok], gt: usize) -> Option<usize> {
    let mut depth = 0;
    for j in (0..=gt).rev() {
        if is_punct(src, &toks[j], b'>') {
            depth += 1;
        } else if is_punct(src, &toks[j], b'<') {
            depth -= 1;
            if depth == 0 {
                let colons = j >= 3 && is_punct(src, &toks[j - 1], b':');
                let colons = colons && is_punct(src, &toks[j - 2], b':');
                return colons.then_some(j - 3).filter(|&n| toks[n].kind == CodeKind::Ident);
            }
        }
    }
    None
}

/// Index of the open token of the group that the close token `close` ends.
fn open_group(src: &str, toks: &[CodeTok], close: usize) -> Option<usize> {
    let mut depth = 0;
    for j in (0..=close).rev() {
        if is_close(src, &toks[j]) {
            depth += 1;
        } else if is_open(src, &toks[j]) {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
    }
    None
}

/// Token indices of each generic `<` and its `>`. Only a `<` and a `>` at the
/// same group depth pair. A `<` is generic when no operand is before it
/// (`<$t as Tr>`, `::<$t>`, `if <$t as Tr>::f()`, `impl<T>`), or when it
/// follows the name of an item (`fn f<T>`, `struct S<T>`). After a capitalised name
/// (`Vec<$t>`) it is generic when a matching `>` closes it before `;`, `{`,
/// `}`, `&&`, `||`, `=` or a closer it did not open, and no value follows that
/// `>` (`(F < $b, $b > F)` is two comparisons). Any other `<` is a comparison.
fn generic_angles(src: &str, toks: &[CodeTok]) -> HashSet<usize> {
    let punct = |j: usize, c: u8| toks.get(j).is_some_and(|t| is_punct(src, t, c));
    let joined = |j: usize| j > 0 && j < toks.len() && toks[j - 1].end == toks[j].start;
    let value_follows = |k: usize| {
        toks.get(k).is_some_and(|t| match t.kind {
            CodeKind::Lit => true,
            CodeKind::Ident => !["as", "where", "for"].iter().any(|w| is_word(src, t, w)),
            CodeKind::Punct => b"$([!-*&".iter().any(|c| is_punct(src, t, *c)),
        })
    };
    let keyword =
        ["if", "while", "match", "return", "in", "else", "break", "let", "mut", "impl", "for"];
    let item = ["fn", "struct", "enum", "union", "trait", "type"];
    let mut out = HashSet::new();
    for open in (0..toks.len()).filter(|&i| punct(i, b'<') && !punct(i + 1, b'=')) {
        let before = open.checked_sub(1).map(|j| &toks[j]);
        let header = open > 1 && item.iter().any(|k| is_word(src, &toks[open - 2], k));
        let operand = !header
            && before.is_some_and(|t| {
                (t.kind != CodeKind::Punct && !keyword.iter().any(|k| is_word(src, t, k)))
                    || b")]".iter().any(|c| is_punct(src, t, *c))
            });
        let typed = before.is_some_and(|t| {
            t.kind == CodeKind::Ident
                && src[t.start..].starts_with(|c: char| c.is_ascii_uppercase())
                && !(open > 1 && is_punct(src, &toks[open - 2], b'$'))
        });
        if operand && !typed {
            continue;
        }
        let (mut angle, mut group) = (1, 0i32);
        for j in open + 1..toks.len().min(open + 256) {
            let stop = (group == 0
                && (b";{}="
                    .iter()
                    .any(|c| punct(j, *c) && !(joined(j + 1) && punct(j + 1, b'>')))
                    || (punct(j, b'&') && punct(j + 1, b'&'))
                    || (punct(j, b'|') && punct(j + 1, b'|'))))
                || (punct(j, b'>') && punct(j + 1, b'=') && joined(j + 1));
            if stop {
                break;
            }
            if punct(j, b'(') || punct(j, b'[') {
                group += 1;
            } else if punct(j, b')') || punct(j, b']') {
                group -= 1;
                if group < 0 {
                    break;
                }
            } else if group > 0 {
                continue;
            } else if punct(j, b'<') {
                angle += 1;
            } else if punct(j, b'>') && !(joined(j) && (punct(j - 1, b'-') || punct(j - 1, b'='))) {
                angle -= 1;
                if angle == 0 {
                    if !operand || !value_follows(j + 1) {
                        out.extend([open, j]);
                    }
                    break;
                }
            }
        }
    }
    out
}

fn scan_ge_fork_name(scan: &Scan<'_>, out: &mut Vec<Hit>) {
    let src = scan.src;
    let mut seen = HashSet::new();
    let mut from = 0;
    while let Some(rel) = src[from..].find(">=") {
        let at = from + rel;
        from = at + 2;
        let hit = if tok_at(scan.toks, at).is_some() {
            token_ge(src, scan.toks, at)
        } else {
            broken_ge(src, at)
        };
        if hit {
            seen.insert(at);
            push_hit(out, scan, at, Class::GeForkName, false);
        }
    }
    for toks in scan.views {
        for at in fork_comparisons(src, toks).into_iter().chain(macro_comparisons(src, toks)) {
            if seen.insert(at) {
                push_hit(out, scan, at, Class::GeForkName, false);
            }
        }
    }
}

/// Code-token views of a lexed file: the lexer mask, and for an uncertain
/// file also the hand mask and no mask (fail closed).
fn lex_views(src: &str, lexed: &Lex) -> Vec<Vec<CodeTok>> {
    let masks: Vec<&[(usize, usize)]> = if lexed.uncertain {
        vec![&lexed.non_code, &lexed.hand, &[]]
    } else {
        vec![&lexed.non_code]
    };
    masks.into_iter().map(|mask| code_tokens(src, mask)).collect()
}

/// An integer literal whose value is zero (`0`, `00`, `0_0`, `0u64`, `0x0`), or `"0"`.
fn zero_literal(text: &str) -> bool {
    syn::parse_str::<syn::LitInt>(text).is_ok_and(|l| l.base10_digits() == "0")
        || syn::parse_str::<LitStr>(text).is_ok_and(|l| l.value() == "0")
}

/// `.` of each `.index = <zero>`. Comments and whitespace in the gaps do not count.
fn index_zero_sites(src: &str, toks: &[CodeTok]) -> Vec<usize> {
    (1..toks.len())
        .filter(|&i| {
            is_punct(src, &toks[i - 1], b'.')
                && is_name(src, &toks[i], "index")
                && toks.get(i + 1).is_some_and(|t| is_punct(src, t, b'='))
                && toks.get(i + 2).is_some_and(|t| zero_literal(&src[t.start..t.end]))
        })
        .map(|i| toks[i - 1].start)
        .collect()
}

/// `.entries(…)` (at the `.`) and `Path::entries(…)` (at `entries`).
fn entries_sites(src: &str, toks: &[CodeTok]) -> Vec<usize> {
    let punct = |j: usize, c: u8| toks.get(j).is_some_and(|t| is_punct(src, t, c));
    (1..toks.len())
        .filter(|&i| is_name(src, &toks[i], "entries") && punct(i + 1, b'('))
        .filter_map(|i| match () {
            _ if punct(i - 1, b'.') => Some(toks[i - 1].start),
            _ if i >= 2 && punct(i - 1, b':') && punct(i - 2, b':') => Some(toks[i].start),
            _ => None,
        })
        .collect()
}

fn scan_index_zero(scan: &Scan<'_>, out: &mut Vec<Hit>) {
    let src = scan.src;
    let mut seen = HashSet::new();
    for toks in scan.views {
        for at in index_zero_sites(src, toks) {
            if seen.insert(at) {
                push_hit(out, scan, at, Class::IndexZero, false);
            }
        }
    }
    // The no-mask view splits `"0"` into three tokens, so the byte scan
    // still reads `.index = "0"` in an uncertain file (fail closed).
    let mut from = 0;
    while let Some(rel) = src[from..].find(".index") {
        let at = from + rel;
        from = at + 6;
        if !ident_boundary_after(src, at + 6) {
            continue;
        }
        let i = skip_ws(src, at + 6);
        if src.as_bytes().get(i) != Some(&b'=') {
            continue;
        }
        let i = skip_ws(src, i + 1);
        let int_zero = src[i..].starts_with(|c: char| c.is_ascii_digit())
            && zero_literal(&src[i..word_end(src, i)]);
        if (int_zero || src[i..].starts_with("\"0\"")) && seen.insert(at) {
            push_hit(out, scan, at, Class::IndexZero, false);
        }
    }
}

fn scan_entries(scan: &Scan<'_>, out: &mut Vec<Hit>) {
    let src = scan.src;
    let mut seen = HashSet::new();
    for toks in scan.views {
        for at in entries_sites(src, toks) {
            if seen.insert(at) {
                push_hit(out, scan, at, Class::Entries, false);
            }
        }
    }
    let mut from = 0;
    while let Some(rel) = src[from..].find(".entries") {
        let at = from + rel;
        from = at + 8;
        let i = skip_ws(src, at + 8);
        let call = ident_boundary_after(src, at + 8) && src.as_bytes().get(i) == Some(&b'(');
        if call && seen.insert(at) {
            push_hit(out, scan, at, Class::Entries, false);
        }
    }
}

fn push_red_hit(out: &mut Vec<Hit>, scan: &Scan<'_>, at: usize, class: Class, why: &str) {
    let before = out.len();
    push_hit(out, scan, at, class, true);
    for hit in &mut out[before..] {
        hit.resolve_error.get_or_insert_with(|| why.to_string());
    }
}

/// What syn reads from one `match` or `matches!` site.
struct SiteHits {
    /// Class and catch-all flag.
    hits: Vec<(Class, bool)>,
    /// Digest of the arm patterns and guards.
    digest: String,
    /// `true` if a macro argument is in an arm pattern.
    metavar: bool,
}

fn has_metavar_pattern(arms: &[Arm]) -> bool {
    let mut found = MetavarPattern::default();
    arms.iter().for_each(|a| found.visit_pat(&a.pat));
    found.0
}

/// Class 3 and class 4 hits of the `matches!` site at token `i`, or `None` if
/// syn does not parse it.
fn syn_macro_hits(text: &str, names_fork: bool) -> Option<SiteHits> {
    let (arm, fork_string, digest) = parse_matches_body(text).ok()?;
    let arms = std::slice::from_ref(&arm);
    let facts = match_facts(arms, fork_string);
    let mut hits = Vec::new();
    if facts.fork || (facts.self_path && names_fork) {
        hits.push((Class::MatchForkName, facts.catch_all));
    }
    if facts.fork_string {
        hits.push((Class::StringDispatch, facts.catch_all));
    }
    Some(SiteHits { hits, digest, metavar: has_metavar_pattern(arms) })
}

/// Class 3 and class 4 hits of the `match` site at token `i`, or `None` if
/// syn does not parse the site.
fn syn_match_hits(text: &str, names_fork: bool) -> Option<SiteHits> {
    let (arms, fork_string, digest) = parse_match_site(text).ok()?;
    let facts = match_facts(&arms, fork_string);
    let self_scope = facts.self_path && names_fork;
    let mut hits = Vec::new();
    if facts.fork || self_scope || (facts.const_only && names_fork) {
        hits.push((Class::MatchForkName, facts.catch_all));
    }
    if facts.fork_string {
        hits.push((Class::StringDispatch, facts.catch_all));
    }
    Some(SiteHits { hits, digest, metavar: has_metavar_pattern(&arms) })
}

/// Name prefix of an expanded `$` metavariable.
const METAVAR: &str = "metavar_";

/// Source of tokens `from..to` for syn. `$x` becomes the identifier `metavar_x`
/// and `$( … ) sep op` becomes its content one time.
fn expand_metavars(src: &str, toks: &[CodeTok], from: usize, to: usize) -> String {
    let text = |i: usize| &src[toks[i].start..toks[i].end];
    let mut out = String::new();
    let mut i = from;
    while i < to {
        if i > from && toks[i - 1].end < toks[i].start {
            out.push(' ');
        }
        let dollar = is_punct(src, &toks[i], b'$') && i + 1 < to;
        if dollar && is_punct(src, &toks[i + 1], b'(') {
            let close = close_group(src, toks, i + 1).filter(|c| *c < to).unwrap_or(to - 1);
            out.push_str(&expand_metavars(src, toks, i + 2, close));
            let op = |j: &usize| b"*+?".iter().any(|c| is_punct(src, &toks[*j], *c));
            let end = (close + 1..to.min(close + 4)).find(op).unwrap_or(close);
            i = end + 1;
        } else if dollar && toks[i + 1].kind == CodeKind::Ident {
            let name = text(i + 1);
            out.push_str(&if name == "crate" {
                name.to_string()
            } else {
                format!("{METAVAR}{name}")
            });
            i += 2;
        } else {
            out.push_str(text(i));
            i += 1;
        }
    }
    out
}

/// The tokens `from..to` as syn input: the source text, or its expansion if it
/// has metavariables.
fn site_text(src: &str, toks: &[CodeTok], from: usize, to: usize) -> String {
    match toks.get(from..to) {
        Some([first, .., last]) if !has_metavar(src, toks, from, to) => {
            src[first.start..last.end].to_string()
        }
        _ => expand_metavars(src, toks, from, to),
    }
}

fn has_metavar(src: &str, toks: &[CodeTok], from: usize, to: usize) -> bool {
    toks[from..to].iter().any(|t| is_punct(src, t, b'$'))
}

/// Token range of the `match` or `matches!` site at token `i`, without the
/// `matches!(` and `)` around it.
fn site_range(src: &str, toks: &[CodeTok], i: usize, is_macro: bool) -> Option<(usize, usize)> {
    if is_macro {
        return Some((i + 3, close_group(src, toks, i + 2)?));
    }
    let end = group_end(src, toks, i + 1);
    Some((i, toks.partition_point(|t| t.start < end)))
}

/// A metavariable in a pattern: the caller of the macro decides which forks it takes.
#[derive(Default)]
struct MetavarPattern(bool);

impl<'ast> Visit<'ast> for MetavarPattern {
    fn visit_ident(&mut self, i: &'ast syn::Ident) {
        self.0 |= i.to_string().starts_with(METAVAR);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        self.0 |= m.tokens.to_string().contains(METAVAR);
    }
}

/// Each `match` and `matches!` site. syn decides the scrutinee, the arms, the
/// patterns and the guards. If the lexer is uncertain or syn rejects the file
/// or the site, the site is a failing class 3 hit when the file names
/// `ForkName` and a failing class 4 hit when the file has a fork string. An
/// uncertain file also walks the hand mask and no mask (fail closed).
fn scan_match_sites(scan: &Scan<'_>, out: &mut Vec<Hit>) {
    let src = scan.src;
    let parsed = !scan.uncertain && syn::parse_file(src).is_ok();
    let extra = if parsed || scan.uncertain {
        Vec::new()
    } else {
        vec![code_tokens(src, scan.hand), code_tokens(src, &[])]
    };
    let views: Vec<&[CodeTok]> = if parsed {
        vec![&scan.views[0]]
    } else {
        scan.views.iter().chain(&extra).map(Vec::as_slice).collect()
    };
    let crude_fork = src.contains("ForkName");
    let crude_string = body_has_fork_string(src);
    let mut seen = HashSet::new();
    for toks in views {
        let names_fork = toks.iter().any(|t| is_name(src, t, "ForkName"));
        for (i, t) in toks.iter().enumerate() {
            let is_macro = is_name(src, t, "matches")
                && toks.get(i + 1).is_some_and(|n| is_punct(src, n, b'!'))
                && toks.get(i + 2).is_some_and(|n| is_open(src, n));
            if !is_macro && !is_word(src, t, "match") && !(is_name(src, t, "matches") && !parsed) {
                continue;
            }
            let range = site_range(src, toks, i, is_macro).filter(|_| parsed);
            let site = range.and_then(|(from, to)| {
                let text = site_text(src, toks, from, to);
                if is_macro {
                    syn_macro_hits(&text, names_fork)
                } else {
                    syn_match_hits(&text, names_fork)
                }
            });
            let digest = site.as_ref().map(|s| s.digest.clone()).unwrap_or_default();
            // syn cannot read a site that a macro builds from its arguments.
            let metavar = range.is_some_and(|(from, to)| has_metavar(src, toks, from, to))
                && site.as_ref().is_none_or(|s| s.metavar);
            let why = match (parsed, metavar) {
                (false, _) => "syn rejected the file",
                (true, true) => "a macro argument decides the arms",
                (true, false) => "syn rejected the match site",
            };
            let mut hits: Vec<(Class, bool, bool)> = match site {
                Some(site) => site.hits.into_iter().map(|(c, w)| (c, w, false)).collect(),
                None => {
                    let fork = crude_fork && is_word(src, t, "match");
                    [(fork, Class::MatchForkName), (crude_string, Class::StringDispatch)]
                        .into_iter()
                        .filter(|(on, _)| *on)
                        .map(|(_, c)| (c, true, true))
                        .collect()
                }
            };
            if metavar {
                hits.retain(|(class, _, _)| *class != Class::MatchForkName);
                hits.push((Class::MatchForkName, true, true));
            }
            for (class, wildcard, red) in hits {
                if !seen.insert((t.start, class)) {
                    continue;
                }
                let before = out.len();
                if red {
                    push_red_hit(out, scan, t.start, class, why);
                } else {
                    push_hit(out, scan, t.start, class, wildcard);
                }
                out[before..].iter_mut().for_each(|hit| hit.fp.push_str(&digest));
            }
        }
    }
}

fn hit_ord(hit: &Hit) -> (Class, &str, &str, &str) {
    (hit.class, hit.path.as_str(), hit.item.as_str(), hit.fp.as_str())
}

/// All five classes in `src` attributed to workspace-relative `path`.
fn scan_source(path: &str, src: &str) -> Vec<Hit> {
    let lexed = lex_file(src);
    scan_lexed(path, src, &lexed, &lex_views(src, &lexed))
}

/// [`scan_source`] of a file that is already lexed, with its [`lex_views`].
fn scan_lexed(path: &str, src: &str, lexed: &Lex, views: &[Vec<CodeTok>]) -> Vec<Hit> {
    let parsed = SourceItems::with_non_code(src, &lexed.non_code);
    let scan = Scan {
        path,
        src,
        parsed: &parsed,
        non_code: &lexed.non_code,
        hand: &lexed.hand,
        uncertain: lexed.uncertain,
        toks: &lexed.toks,
        views,
    };
    let mut out = Vec::new();
    scan_ge_fork_name(&scan, &mut out);
    scan_index_zero(&scan, &mut out);
    scan_match_sites(&scan, &mut out);
    scan_entries(&scan, &mut out);
    out.sort_by(|a, b| hit_ord(a).cmp(&hit_ord(b)));
    out
}

struct WorkspaceScan {
    hits: Vec<Hit>,
    files: usize,
}

/// One tracked Rust source, read, lexed and tokenized once.
struct SourceFile {
    rel: String,
    src: String,
    lexed: Lex,
    views: Vec<Vec<CodeTok>>,
}

fn in_vc_tree(rel: &str) -> bool {
    rvc_architecture_tests::vc_tree_rel(rel)
}

/// Every tracked `*.rs` file under the validator client (`crates/vc` and `bin`),
/// and each tracked file in that tree that one of them loads with `include!`
/// or `#[path]`. The loads are read in each token view. In an uncertain file
/// the no-mask view has no literal tokens, so a load there is `None` and fails
/// the walk (fail closed). The loads of this scanner are not followed. A file
/// that does not read, a load that names no tracked file, and a load that is
/// not one string literal are errors. A load of a tracked file outside the
/// validator client stays in `by_path` and is not enqueued.
fn rust_sources(root: &Path) -> Result<Vec<SourceFile>, String> {
    collect_rust_sources(root, false)
}

/// Tracked Rust sources of this repository, limited to `crates/vc` and `bin`.
fn workspace_rust_sources() -> Result<Vec<SourceFile>, String> {
    collect_rust_sources(&workspace_root(), true)
}

fn collect_rust_sources(root: &Path, vc_only: bool) -> Result<Vec<SourceFile>, String> {
    let tracked = tracked_repo(root, "fork-hazard")?;
    let by_path: HashMap<&str, &TrackedFile> = tracked.iter().map(|f| (f.path(), f)).collect();
    let mut queue: Vec<&str> = tracked
        .iter()
        .map(|f| f.path())
        .filter(|p| p.ends_with(".rs") && (!vc_only || in_vc_tree(p)))
        .collect();
    let mut seen: HashSet<&str> = queue.iter().copied().collect();
    let mut errors = Vec::new();
    let mut out = Vec::new();
    while let Some(rel) = queue.pop() {
        let src = match by_path[rel].read() {
            Ok(src) => src,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let lexed = lex_file(&src);
        let views = lex_views(&src, &lexed);
        let mut loads = Vec::new();
        for toks in views.iter().filter(|_| !is_scanner_path(rel)) {
            for load in loaded_paths(&src, toks) {
                if !loads.contains(&load) {
                    loads.push(load);
                }
            }
        }
        for load in loads {
            let target = load.as_deref().and_then(|l| join_rel(rel, l));
            match target.as_deref().and_then(|t| by_path.get(t)) {
                Some(f) => {
                    if (!vc_only || in_vc_tree(f.path())) && seen.insert(f.path()) {
                        queue.push(f.path());
                    }
                }
                None => errors.push(format!("{rel}: loads {load:?}, which is not a tracked file")),
            }
        }
        out.push(SourceFile { rel: rel.to_string(), src, lexed, views });
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    Ok(out)
}

#[test]
fn fork_hazard_sources_stay_in_the_validator_client_tree() {
    assert!(in_vc_tree("crates/vc/rvc/src/lib.rs"));
    assert!(in_vc_tree("bin/rvc/src/main.rs"));
    assert!(!in_vc_tree("crates/bn/cl-node/src/lib.rs"));
    assert!(!in_vc_tree("crates/tools/architecture-tests/src/lib.rs"));
    let sources = workspace_rust_sources().expect("fork-hazard sources");
    assert!(sources.iter().any(|file| file.rel.starts_with("crates/vc/")));
    assert!(sources.iter().any(|file| file.rel.starts_with("bin/")));
    assert!(
        sources.iter().all(|file| in_vc_tree(&file.rel)),
        "a source left the validator-client tree"
    );
}

/// The five classes in every file of [`rust_sources`] except this scanner.
fn scan_tree(root: &Path) -> Result<WorkspaceScan, String> {
    Ok(finish_scan(rust_sources(root)?))
}

fn finish_scan(sources: Vec<SourceFile>) -> WorkspaceScan {
    let scanned: Vec<&SourceFile> = sources.iter().filter(|f| !is_scanner_path(&f.rel)).collect();
    let mut hits: Vec<Hit> =
        scanned.iter().flat_map(|f| scan_lexed(&f.rel, &f.src, &f.lexed, &f.views)).collect();
    hits.sort_by(|a, b| hit_ord(a).cmp(&hit_ord(b)));
    WorkspaceScan { hits, files: scanned.len() }
}

/// The alias gate of the files of [`rust_sources`]: the same list as the scan.
fn alias_gate_of_tree(root: &Path) -> Result<(usize, Vec<String>), String> {
    let files: Vec<(String, String)> =
        rust_sources(root)?.into_iter().map(|f| (f.rel, f.src)).collect();
    let tests = files.iter().filter(|(rel, _)| rel.contains("/tests/")).count();
    Ok((tests, alias_gate(&files)))
}

fn scan_workspace() -> WorkspaceScan {
    finish_scan(workspace_rust_sources().unwrap_or_else(|e| panic!("fork-hazard walk:\n{e}")))
}

// ---------------------------------------------------------------------------
// Audit-doc parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct DocRow {
    path: String,
    item: String,
    fp: String,
    class: Class,
    wildcard: Option<bool>,
    verdict: Verdict,
    issue: String,
}

/// Code spans, including a longer fence when the span contains a backtick.
fn code_spans(cell: &str) -> Vec<String> {
    let chars: Vec<char> = cell.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        if chars[i] != '`' {
            i += 1;
            continue;
        }
        let mut n = 0;
        while i < chars.len() && chars[i] == '`' {
            n += 1;
            i += 1;
        }
        let start = i;
        while i < chars.len() {
            if chars[i] != '`' {
                i += 1;
                continue;
            }
            let tick_at = i;
            let mut m = 0;
            while i < chars.len() && chars[i] == '`' {
                m += 1;
                i += 1;
            }
            if m == n {
                out.push(chars[start..tick_at].iter().collect());
                break;
            }
        }
    }
    out
}

fn parse_site_cell(cell: &str) -> Option<(String, String, String)> {
    let spans = code_spans(cell);
    if spans.len() != 3 || spans.iter().any(|s| s.is_empty()) {
        return None;
    }
    Some((spans[0].clone(), spans[1].clone(), spans[2].clone()))
}

/// Split a markdown row on `|` that is outside a code span.
fn split_table_row(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`' {
            let mut n = 0;
            while i < chars.len() && chars[i] == '`' {
                n += 1;
                cur.push('`');
                i += 1;
            }
            while i < chars.len() {
                if chars[i] != '`' {
                    cur.push(chars[i]);
                    i += 1;
                    continue;
                }
                let mut m = 0;
                while i < chars.len() && chars[i] == '`' {
                    m += 1;
                    cur.push('`');
                    i += 1;
                }
                if m == n {
                    break;
                }
            }
            continue;
        }
        if chars[i] == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(chars[i]);
        i += 1;
    }
    cells.push(cur.trim().to_string());
    cells.into_iter().filter(|c| !c.is_empty()).collect()
}

/// Kind cell: `_` or `exhaustive` for classes 3 and 4, `—` for the others.
fn parse_kind_wildcard(kind: &str, class: Class) -> Result<Option<bool>, String> {
    let wildcard = match kind {
        "_" => Some(true),
        "exhaustive" => Some(false),
        "—" => None,
        _ => return Err(format!("unknown Kind `{kind}`")),
    };
    let needs = matches!(class, Class::MatchForkName | Class::StringDispatch);
    if needs != wildcard.is_some() {
        return Err(format!("class {} cannot have Kind `{kind}`", class.n()));
    }
    Ok(wildcard)
}

const INVENTORY_HEADER: [&str; 6] = ["Site", "Class", "Kind", "Verdict", "Rationale", "Issue"];

fn parse_inventory_table(doc: &str) -> Result<Vec<DocRow>, String> {
    let start = doc.find(BEGIN_INVENTORY).ok_or("missing BEGIN INVENTORY marker")?;
    let rest = &doc[start + BEGIN_INVENTORY.len()..];
    let end = rest.find(END_INVENTORY).ok_or("missing END INVENTORY marker")?;
    let mut lines = rest[..end].lines().map(str::trim).filter(|l| l.starts_with('|'));
    let header = lines.next().map(split_table_row).unwrap_or_default();
    if header != INVENTORY_HEADER {
        return Err(format!("inventory header must be {INVENTORY_HEADER:?}, got {header:?}"));
    }
    let rule = lines.next().map(split_table_row).unwrap_or_default();
    let dashes = |c: &String| c.contains('-') && c.trim_matches(':').bytes().all(|b| b == b'-');
    if rule.len() != INVENTORY_HEADER.len() || !rule.iter().all(dashes) {
        return Err(format!("inventory header rule expected, got {rule:?}"));
    }
    let mut rows = Vec::new();
    for line in lines {
        let cells = split_table_row(line);
        if cells.len() != 6 {
            return Err(format!("inventory row needs 6 cells, got {}: {line}", cells.len()));
        }
        let (path, item, fp) =
            parse_site_cell(&cells[0]).ok_or_else(|| format!("bad Site cell: {}", cells[0]))?;
        let class_n: u8 = cells[1].parse().map_err(|_| format!("bad Class cell: {}", cells[1]))?;
        let class = Class::from_n(class_n).ok_or_else(|| format!("unknown class {class_n}"))?;
        let wildcard = parse_kind_wildcard(&cells[2], class).map_err(|e| format!("{e}: {line}"))?;
        let verdict = Verdict::parse(&cells[3])
            .ok_or_else(|| format!("unclassified or unknown verdict '{}'", cells[3]))?;
        let issue = cells[5].clone();
        rows.push(DocRow { path, item, fp, class, wildcard, verdict, issue });
    }
    Ok(rows)
}

fn row_key(path: &str, class: Class, item: &str, fp: &str) -> (String, u8, String, String) {
    (path.to_string(), class.n(), item.to_string(), fp.to_string())
}

/// Multiset equality of `(path, class, item, fingerprint)`, plus wildcard,
/// verdict, and issue when the hit carries them. A resolver error is a miss:
/// the gate does not substitute `<module>`.
fn reconcile(found: &[Hit], expected: &[Inv]) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut exp: HashMap<(String, u8, String, String), &Inv> = HashMap::new();
    for row in expected {
        let key = row_key(row.path, row.class, row.item, row.fp);
        if exp.insert(key, row).is_some() {
            errors.push(format!(
                "duplicate row {} class {} item {} fingerprint {:?}",
                row.path,
                row.class.n(),
                row.item,
                row.fp
            ));
        }
    }
    let mut seen = HashSet::new();
    for hit in found {
        if let Some(err) = &hit.resolve_error {
            errors.push(format!("resolver failed on {} fingerprint {:?}: {err}", hit.path, hit.fp));
            continue;
        }
        let key = row_key(&hit.path, hit.class, &hit.item, &hit.fp);
        match exp.get(&key) {
            None => errors.push(format!(
                "extra {} class {} item {} fingerprint {:?}",
                hit.path,
                hit.class.n(),
                hit.item,
                hit.fp
            )),
            Some(row) => {
                if !seen.insert(key) {
                    errors.push(format!(
                        "duplicate hit {} class {} item {} fingerprint {:?}",
                        hit.path,
                        hit.class.n(),
                        hit.item,
                        hit.fp
                    ));
                    continue;
                }
                if let Some(wc) = hit.wildcard {
                    if wc != row.wildcard {
                        errors.push(format!(
                            "wildcard mismatch {} class {} item {} fingerprint {:?}: scan={wc} inventory={}",
                            hit.path,
                            hit.class.n(),
                            hit.item,
                            hit.fp,
                            row.wildcard
                        ));
                    }
                }
                if let Some(verdict) = hit.verdict {
                    if verdict != row.verdict {
                        errors.push(format!(
                            "verdict mismatch {} class {} item {} fingerprint {:?}: {} vs {}",
                            hit.path,
                            hit.class.n(),
                            hit.item,
                            hit.fp,
                            verdict.as_str(),
                            row.verdict.as_str()
                        ));
                    }
                }
                if let Some(issue) = &hit.issue {
                    if issue != row.issue {
                        errors.push(format!(
                            "issue mismatch {} class {} item {} fingerprint {:?}: {issue} vs {}",
                            hit.path,
                            hit.class.n(),
                            hit.item,
                            hit.fp,
                            row.issue
                        ));
                    }
                }
            }
        }
    }
    for row in expected {
        let key = row_key(row.path, row.class, row.item, row.fp);
        if !seen.contains(&key) {
            errors.push(format!(
                "missing {} class {} item {} fingerprint {:?}",
                row.path,
                row.class.n(),
                row.item,
                row.fp
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

// ---------------------------------------------------------------------------
// Gates
// ---------------------------------------------------------------------------

#[test]
fn fork_hazard_inventory_matches_workspace() {
    let scan = scan_workspace();
    assert!(
        scan.files > 100,
        "scanned only {} tracked Rust files; the workspace walk likely broke",
        scan.files
    );
    assert!(
        scan.hits.iter().all(|h| !is_scanner_path(&h.path)),
        "scanner source must be self-excluded"
    );

    for (class, expected) in EXPECTED_COUNTS {
        let inv_n = INVENTORY.iter().filter(|r| r.class == class).count();
        let scan_n = scan.hits.iter().filter(|h| h.class == class).count();
        assert_eq!(
            inv_n,
            expected,
            "INVENTORY class {} ({}) count {inv_n} != pinned {expected}",
            class.n(),
            class.label()
        );
        assert_eq!(
            scan_n,
            expected,
            "scan class {} ({}) count {scan_n} != pinned {expected}",
            class.n(),
            class.label()
        );
    }
    assert_eq!(scan.hits.len(), INVENTORY.len(), "scan hit count != inventory len");
    reconcile(&scan.hits, INVENTORY).unwrap_or_else(|e| {
        panic!(
            "fork-hazard inventory (issue 2.2): every scan hit under crates/** and bin/** must \
             equal a classified row in INVENTORY (path, class, item, fingerprint).\n{e}"
        )
    });
}

#[test]
fn audit_doc_lists_every_inventory_row() {
    let root = workspace_root();
    let doc = std::fs::read_to_string(root.join(AUDIT_DOC))
        .unwrap_or_else(|e| panic!("read {AUDIT_DOC}: {e}"));
    let rows = parse_inventory_table(&doc).unwrap_or_else(|e| panic!("parse {AUDIT_DOC}: {e}"));
    assert_eq!(rows.len(), INVENTORY.len(), "{AUDIT_DOC} row count != INVENTORY");
    let found: Vec<Hit> = rows
        .into_iter()
        .map(|row| Hit {
            path: row.path,
            class: row.class,
            wildcard: row.wildcard,
            item: row.item,
            fp: row.fp,
            resolve_error: None,
            verdict: Some(row.verdict),
            issue: Some(row.issue),
        })
        .collect();
    reconcile(&found, INVENTORY)
        .unwrap_or_else(|e| panic!("{AUDIT_DOC} disagrees with INVENTORY:\n{e}"));
}

#[test]
fn inventory_is_sorted_and_counts_sum() {
    let mut prev: Option<(u8, &str, &str, &str)> = None;
    for row in INVENTORY {
        let cur = (row.class.n(), row.path, row.item, row.fp);
        if let Some(p) = prev {
            assert!(
                p < cur,
                "INVENTORY must stay sorted by (class, path, item, fingerprint): {p:?} then {cur:?}"
            );
        }
        prev = Some(cur);
    }
    let sum: usize = EXPECTED_COUNTS.iter().map(|(_, n)| n).sum();
    assert_eq!(sum, INVENTORY.len());
}

// ---------------------------------------------------------------------------
// Matcher unit tests (synthetic RED / self-exclusion)
// ---------------------------------------------------------------------------

#[test]
fn new_ge_fork_name_site_is_detected_outside_inventory() {
    // AC: a new `>= ForkName::` site not on the inventory fails membership.
    let src = "fn f(fork: ForkName) {\n    if fork >= ForkName::Electra {\n        let _ = 1;\n    }\n}\n";
    let rel = "crates/rvc/src/orphan_fork_guard.rs";
    let hits = scan_source(rel, src);
    let ge: Vec<_> = hits.iter().filter(|h| h.class == Class::GeForkName).collect();
    assert_eq!(ge.len(), 1, "expected one class-1 hit, got {hits:?}");
    assert_eq!(ge[0].path, rel);
    assert_eq!(ge[0].item, "f");
    assert!(ge[0].fp.contains(">= ForkName::Electra"));
    assert!(ge[0].resolve_error.is_none(), "{:?}", ge[0].resolve_error);
    let err = reconcile(&hits, INVENTORY).unwrap_err();
    assert!(err.contains("extra"), "{err}");
    assert!(err.contains(&ge[0].fp), "{err}");
    assert!(err.contains("f"), "{err}");
}

#[test]
fn scanner_path_is_self_excluded() {
    assert!(is_scanner_path(SCANNER_REL));
    assert!(!is_scanner_path("foo/architecture-tests/tests/fork_hazard_inventory.rs"));
    assert!(!is_scanner_path("crates/tools/architecture-tests/tests/kat_policy.rs"));

    let root = workspace_root();
    let src = std::fs::read_to_string(root.join(SCANNER_REL)).expect("read scanner");
    assert!(
        src.contains(">= ForkName::"),
        "inventory literals must contain the class-1 needle (that is why we self-exclude)"
    );
    let unfiltered = scan_source(SCANNER_REL, &src);
    assert!(
        unfiltered.iter().all(|h| h.class != Class::GeForkName),
        ">= ForkName:: inside a string is not a code hit; got {unfiltered:?}"
    );

    let walk = scan_workspace();
    assert!(
        walk.hits.iter().all(|h| h.path != SCANNER_REL),
        "workspace walk must skip {SCANNER_REL}"
    );
}

#[test]
fn class_matchers_on_synthetic_snippets() {
    let ge = scan_source("t.rs", "let x = fork >= ForkName::Fulu;\n");
    assert_eq!(ge.iter().filter(|h| h.class == Class::GeForkName).count(), 1);

    let idx = scan_source("t.rs", "data.index = 0;\nsingle.index = \"0\".to_string();\n");
    assert_eq!(idx.iter().filter(|h| h.class == Class::IndexZero).count(), 2);

    let ent = scan_source("t.rs", "schedule.entries().into_iter();\n");
    assert_eq!(ent.iter().filter(|h| h.class == Class::Entries).count(), 1);

    let exhaustive = scan_source(
        "bin/rvc/tests/common/mock_bn.rs",
        "fn f(fork: ForkName) {\n    match fork {\n        ForkName::Phase0 => 0,\n        ForkName::Fulu => 6,\n    }\n}\n",
    );
    let m: Vec<_> = exhaustive.iter().filter(|h| h.class == Class::MatchForkName).collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].wildcard, Some(false), "no _ => arm is exhaustive");

    let wild = scan_source(
        "bin/rvc/tests/common/mock_bn.rs",
        "fn f(fork: ForkName) {\n    match fork {\n        ForkName::Fulu => 6,\n        _ => 0,\n    }\n}\n",
    );
    let m: Vec<_> = wild.iter().filter(|h| h.class == Class::MatchForkName).collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].wildcard, Some(true), "_ => arm is wildcard");

    let ssz = scan_source(
        "crates/vc/block-service/src/service/mod.rs",
        "match consensus_version {\n    \"deneb\" | \"electra\" | \"fulu\" => A,\n    _ => B,\n}\n",
    );
    let s: Vec<_> = ssz.iter().filter(|h| h.class == Class::StringDispatch).collect();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].wildcard, Some(true));

    let matches_macro = scan_source(
        "t.rs",
        "let x = matches!(consensus_version, \"deneb\" | \"electra\" | \"fulu\");\n",
    );
    assert_eq!(matches_macro.iter().filter(|h| h.class == Class::StringDispatch).count(), 1);

    // Comments are not hits.
    let commented = scan_source("t.rs", "// if fork >= ForkName::Electra { }\n");
    assert!(commented.iter().all(|h| h.class != Class::GeForkName));
}

#[test]
fn self_fork_match_in_fork_rs_is_class_three() {
    let src = r#"
impl ForkName {
    pub fn id(self) -> u32 {
        match self {
            Self::Phase0 => 0,
            Self::Altair => 1,
            Self::Fulu => 6,
        }
    }
}
"#;
    let hits = scan_source("crates/vc/eth-types/src/fork.rs", src);
    let m: Vec<_> = hits.iter().filter(|h| h.class == Class::MatchForkName).collect();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].wildcard, Some(false));
}

fn negate_first_ge_in_fn(src: &str, fn_name: &str) -> String {
    let marker = format!("fn {fn_name}");
    let at = src.find(&marker).unwrap_or_else(|| panic!("missing {marker}"));
    let rel = src[at..].find(">=").unwrap_or_else(|| panic!("no >= after {marker}"));
    let mut out = src.to_string();
    out.replace_range(at + rel..at + rel + 2, "<");
    out
}

/// The real `slot_fork` line, then that line copied through `wrapper` (`{line}`)
/// inside the function, with the real `>=` negated.
fn copy_slot_fork_line_and_negate(src: &str, wrapper: &str) -> String {
    let fn_name = "reject_gloas_version_pre_gloas";
    let marker = format!("fn {fn_name}");
    let fn_at = src.find(&marker).unwrap_or_else(|| panic!("missing {marker}"));
    let needle = "if slot_fork >= ForkName::Gloas {";
    let rel = src[fn_at..].find(needle).unwrap_or_else(|| panic!("missing {needle}"));
    let at = fn_at + rel;
    let line = src[line_start(src, at)..line_end(src, at)].to_string();
    let negated = negate_first_ge_in_fn(src, fn_name);
    let fn_at = negated.find(&marker).unwrap();
    let brace = negated[fn_at..].find('{').unwrap_or_else(|| panic!("no brace"));
    let pos = fn_at + brace + 1;
    let snippet = wrapper.replace("{line}", &line);
    format!("{}{snippet}{}", &negated[..pos], &negated[pos..])
}

#[test]
fn negated_gloas_compare_fails_reconcile_on_the_fingerprint() {
    let path = "crates/vc/block-service/src/service/mod.rs";
    let src = std::fs::read_to_string(workspace_root().join(path)).expect("read block service");
    let rows: Vec<Inv> = INVENTORY.iter().copied().filter(|r| r.path == path).collect();
    let live = scan_source(path, &src);
    reconcile(&live, &rows).unwrap_or_else(|e| panic!("live file must reconcile:\n{e}"));
    let mutated = negate_first_ge_in_fn(&src, "reject_gloas_version_pre_gloas");
    assert_ne!(mutated, src);
    let err = reconcile(&scan_source(path, &mutated), &rows).unwrap_err();
    assert!(err.contains("missing"), "{err}");
    assert!(err.contains("reject_gloas_version_pre_gloas"), "{err}");
    assert!(err.contains("if slot_fork >= ForkName::Gloas {"), "{err}");
    assert!(!err.contains("if got >= ForkName::Gloas {"), "{err}");
}

#[test]
fn reject_gloas_issue_cells_are_bound_to_fingerprints() {
    let slot_fp = "if slot_fork >= ForkName::Gloas {";
    let got_fp = "if got >= ForkName::Gloas {";
    let slot = *INVENTORY
        .iter()
        .find(|r| r.item == "reject_gloas_version_pre_gloas" && r.fp == slot_fp)
        .expect("slot_fork row");
    let got = *INVENTORY
        .iter()
        .find(|r| r.item == "reject_gloas_version_pre_gloas" && r.fp == got_fp)
        .expect("got row");
    assert_eq!(slot.issue, "6.4");
    assert_eq!(got.issue, "—");
    assert_eq!(slot.item, got.item);
    assert_ne!(slot.fp, got.fp);
    assert!(
        (got.class.n(), got.path, got.item, got.fp)
            < (slot.class.n(), slot.path, slot.item, slot.fp),
        "fingerprint order fixes these two rows; swapping them fails the sort"
    );

    let src = std::fs::read_to_string(workspace_root().join(slot.path)).unwrap();
    let mut hits: Vec<Hit> = scan_source(slot.path, &src)
        .into_iter()
        .filter(|h| h.item == "reject_gloas_version_pre_gloas")
        .collect();
    assert_eq!(hits.len(), 2, "{hits:?}");
    for hit in &mut hits {
        let row = if hit.fp == slot_fp { slot } else { got };
        assert_eq!(hit.fp, row.fp, "fingerprint equality, not a substring");
        hit.issue = Some(row.issue.to_string());
        hit.verdict = Some(row.verdict);
    }
    reconcile(&hits, &[got, slot]).unwrap_or_else(|e| panic!("{e}"));
    let swapped = [Inv { issue: slot.issue, ..got }, Inv { issue: got.issue, ..slot }];
    let err = reconcile(&hits, &swapped).unwrap_err();
    assert!(err.contains("issue mismatch"), "{err}");
    assert!(err.contains(slot_fp), "{err}");
    assert!(err.contains(got_fp), "{err}");
    assert!(err.contains("6.4"), "{err}");
}

#[test]
fn non_ascii_item_fails_the_gate_closed() {
    let src = "fn é() {\n    if fork >= ForkName::Gloas {\n    }\n}\n";
    let hits = scan_source("crates/rvc/src/non_ascii_gate.rs", src);
    assert!(hits.iter().any(|h| h.class == Class::GeForkName));
    assert!(hits.iter().all(|h| h.item != "<module>"));
    let err = reconcile(&hits, &[]).unwrap_err();
    assert!(err.contains("resolver failed"), "{err}");
    assert!(err.contains("non-ascii"), "{err}");
}

#[test]
fn site_cell_keeps_pipes_and_backticks() {
    let doc = r#"
<!-- BEGIN INVENTORY -->
| Site | Class | Kind | Verdict | Rationale | Issue |
|---|---|---|---|---|---|
| `crates/t.rs` `build_ssz_bytes` `!is_blinded && matches!(consensus_version, "deneb" | "electra" | "fulu");` | 4 | exhaustive | test-only | r | — |
| `crates/t.rs` `f` ``"epoch `>= ForkName::Gloas`"`` | 1 | — | test-only | r | — |
<!-- END INVENTORY -->
"#;
    let rows = parse_inventory_table(doc).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].fp.contains("| \"electra\" |"), "{}", rows[0].fp);
    assert!(rows[1].fp.contains("`>= ForkName::Gloas`"), "{}", rows[1].fp);
}

#[test]
fn reconcile_rejects_wildcard_verdict_and_prefix_drift() {
    let row = *INVENTORY.iter().find(|r| r.wildcard).expect("a wildcard row");
    let base = Hit {
        path: row.path.to_string(),
        class: row.class,
        wildcard: Some(row.wildcard),
        item: row.item.to_string(),
        fp: row.fp.to_string(),
        resolve_error: None,
        verdict: Some(row.verdict),
        issue: Some(row.issue.to_string()),
    };
    let mut wild = base.clone();
    wild.wildcard = Some(!row.wildcard);
    let err = reconcile(std::slice::from_ref(&wild), std::slice::from_ref(&row)).unwrap_err();
    assert!(err.contains("wildcard mismatch"), "{err}");
    let mut verdict = base.clone();
    verdict.verdict = Some(match row.verdict {
        Verdict::TestOnly => Verdict::MustBound,
        _ => Verdict::TestOnly,
    });
    let err = reconcile(std::slice::from_ref(&verdict), std::slice::from_ref(&row)).unwrap_err();
    assert!(err.contains("verdict mismatch"), "{err}");
    let mut prefix = base;
    prefix.fp.push_str(" extra");
    let err = reconcile(std::slice::from_ref(&prefix), std::slice::from_ref(&row)).unwrap_err();
    assert!(err.contains("missing"), "{err}");
    assert!(err.contains("extra"), "{err}");
    assert!(err.contains(row.fp), "{err}");
}

#[test]
fn comment_mentions_of_entries_are_ignored() {
    let src = "/// Resolve from `schedule.entries()`.\nfn f() {}\n";
    let hits = scan_source("crates/vc/eth-types/src/fork.rs", src);
    assert!(hits.iter().all(|h| h.class != Class::Entries));
}

#[test]
fn negated_line_is_not_satisfied_by_a_comment_or_string_copy() {
    let path = "crates/vc/block-service/src/service/mod.rs";
    let src = std::fs::read_to_string(workspace_root().join(path)).expect("read block service");
    let rows: Vec<Inv> = INVENTORY.iter().copied().filter(|r| r.path == path).collect();
    let wrappers = [
        "\n/*\n{line}\n*/\n",
        "\n    let _s = \"\n{line}\n    \";\n",
        "\n    let _s = r#\"\n{line}\n    \"#;\n",
    ];
    for wrapper in wrappers {
        let edited = copy_slot_fork_line_and_negate(&src, wrapper);
        let err = reconcile(&scan_source(path, &edited), &rows).unwrap_err();
        assert!(err.contains("missing"), "{wrapper}\n{err}");
        assert!(err.contains("reject_gloas_version_pre_gloas"), "{wrapper}\n{err}");
        assert!(err.contains("if slot_fork >= ForkName::Gloas {"), "{wrapper}\n{err}");
        assert!(!err.contains("if got >= ForkName::Gloas {"), "{wrapper}\n{err}");
    }
}

#[test]
fn ge_gap_sees_vertical_tab_and_fails_closed_on_non_ascii() {
    let vt = "fn f() {\n    if slot_fork >=\u{000B}ForkName::Gloas { }\n}\n";
    let hits = scan_source("crates/block-service/src/gap.rs", vt);
    let ge: Vec<_> = hits.iter().filter(|h| h.class == Class::GeForkName).collect();
    assert_eq!(ge.len(), 1, "{hits:?}");
    assert!(ge[0].resolve_error.is_none(), "{:?}", ge[0].resolve_error);
    assert_eq!(ge[0].item, "f");
    assert_eq!(ge[0].fp, "if slot_fork >= ForkName::Gloas { }");
    let err = reconcile(&hits, &[]).unwrap_err();
    assert!(err.contains("extra"), "{err}");

    for (label, gap) in [("line-sep", '\u{2028}'), ("nel", '\u{0085}')] {
        let src = format!("fn f() {{\n    if slot_fork >={gap}ForkName::Gloas {{ }}\n}}\n");
        let hits = scan_source("crates/block-service/src/gap.rs", &src);
        let ge: Vec<_> = hits.iter().filter(|h| h.class == Class::GeForkName).collect();
        assert_eq!(ge.len(), 1, "{label}: {hits:?}");
        let resolve = ge[0].resolve_error.as_deref().unwrap_or("");
        assert!(resolve.contains("non-ascii"), "{label}: {resolve}");
        let err = reconcile(&hits, &[]).unwrap_err();
        assert!(err.contains("resolver failed"), "{label}: {err}");
    }

    let header = "#[derive(PartialEq, PartialOrd)]\nenum ForkName { Gloas }\n";
    for (name, gap) in [("vt", "\u{000B}"), ("line-sep", "\u{2028}"), ("nel", "\u{0085}")] {
        let src = format!("{header}pub fn b(slot_fork: ForkName) -> bool {{ slot_fork >={gap}ForkName::Gloas }}\n");
        assert_rustc_lib_accepts(name, &src);
    }
}

fn assert_rustc_lib_accepts(name: &str, src: &str) {
    if let Err(stderr) = rustc_lib(name, src) {
        panic!("{name}\n{src}\n{stderr}");
    }
}

fn rustc_lib(name: &str, src: &str) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("rvc-gap-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rs = dir.join("case.rs");
    std::fs::write(&rs, src).unwrap();
    let out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "--error-format", "short"])
        .arg(&rs)
        .arg("-o")
        .arg(dir.join("case.rlib"))
        .output()
        .expect("spawn rustc");
    let _ = std::fs::remove_dir_all(&dir);
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn fork_prog(body: &str) -> String {
    format!("#[derive(PartialEq, PartialOrd)]\nenum ForkName {{ Gloas }}\n{body}")
}

fn assert_one_ge(name: &str, src: &str) -> Hit {
    let hits = scan_source("crates/block-service/src/gap.rs", src);
    let ge: Vec<_> = hits.iter().filter(|h| h.class == Class::GeForkName).collect();
    assert_eq!(ge.len(), 1, "{name}: {hits:?}");
    let err = reconcile(&hits, &[]).unwrap_err();
    assert!(err.contains("extra") || err.contains("resolver failed"), "{name}: {err}");
    ge[0].clone()
}

#[test]
fn comment_and_spaced_path_in_the_ge_gap_are_hits() {
    let block = fork_prog(
        "pub fn f(slot_fork: ForkName) {\n    if slot_fork >= /* c */ ForkName::Gloas {}\n}\n",
    );
    assert_rustc_lib_accepts("gap-block", &block);
    let hit = assert_one_ge("gap-block", &block);
    assert!(hit.resolve_error.is_none(), "{:?}", hit.resolve_error);
    assert_eq!(hit.item, "f");
    assert!(hit.fp.contains("/* c */") && hit.fp.contains("ForkName::Gloas"), "{}", hit.fp);

    let line = fork_prog(
        "pub fn f(slot_fork: ForkName) {\n    if slot_fork >= // c\n ForkName::Gloas {}\n}\n",
    );
    assert_rustc_lib_accepts("gap-line", &line);
    let hit = assert_one_ge("gap-line", &line);
    assert_eq!(hit.item, "f");
    assert!(!hit.fp.contains("ForkName"), "{}", hit.fp);

    let spaced =
        fork_prog("pub fn f(slot_fork: ForkName) {\n    if slot_fork >= ForkName :: Gloas {}\n}\n");
    assert_rustc_lib_accepts("gap-spaced", &spaced);
    let hit = assert_one_ge("gap-spaced", &spaced);
    assert!(hit.fp.contains("ForkName :: Gloas"), "{}", hit.fp);
}

#[test]
fn lexer_keeps_the_hazard_after_a_confusable_literal() {
    let cases = [
        ("mm-pair", "pub fn f(slot_fork: ForkName) {\n    let _ = stringify!(0'\"');\n    if slot_fork >= ForkName::Gloas {}\n    let _ = stringify!(\"'\" );\n}\n"),
        ("mm-u8", "pub fn f(slot_fork: ForkName) {\n    let _ = stringify!(1u8'\"');\n    if slot_fork >= ForkName::Gloas {}\n}\n"),
        ("mm-ltraw", "pub fn f(slot_fork: ForkName) {\n    let _ = stringify!('r\"\\\"\");\n    if slot_fork >= ForkName::Gloas {}\n}\n"),
        ("mb-dq", "pub fn f(slot_fork: ForkName) {\n    let _ = ('é','\"');\n    if slot_fork >= ForkName::Gloas {}\n}\n"),
        ("mb-arr", "pub fn f(slot_fork: ForkName) {\n    let _ = ['é','\"'];\n    if slot_fork >= ForkName::Gloas {}\n}\n"),
        ("ignore-raw", "macro_rules! ignore { ($($t:tt)*) => {}; }\npub fn f(slot_fork: ForkName) {\n    ignore!(r#r\"\\\"\");\n    if slot_fork >= ForkName::Gloas {}\n}\n"),
        ("macro-num", "macro_rules! m { (0'\"' $($t:tt)*) => { $($t)* }; }\npub fn f(slot_fork: ForkName) {\n    m!(0'\"' if slot_fork >= ForkName::Gloas {});\n}\n"),
    ];
    for (name, body) in cases {
        let src = fork_prog(body);
        assert_rustc_lib_accepts(name, &src);
        let hit = assert_one_ge(name, &src);
        assert!(hit.resolve_error.is_some() || hit.item == "f", "{name}: {hit:?}");
    }
    let ls = fork_prog(&format!(
        "pub fn f(slot_fork: ForkName) {{\n    let _ = ('é','\"');\n    if slot_fork >={}\n}}\n",
        "\u{2028}ForkName::Gloas {}"
    ));
    assert_rustc_lib_accepts("mb-ls-gap", &ls);
    assert_one_ge("mb-ls-gap", &ls);
}

#[test]
fn unterminated_string_does_not_drop_the_hazard() {
    let src = "fn f() {\n    let _ = \"open\n    if slot_fork >= ForkName::Gloas { }\n}\n";
    let resolve = assert_one_ge("unterminated", src).resolve_error.unwrap_or_default();
    assert!(resolve.contains("unclosed"), "{resolve}");
}

#[test]
fn char_literal_span_is_not_code() {
    let src = "fn f() { let _ = '\"'; let _ = b'\"'; if slot_fork >= ForkName::Gloas {} }\n";
    let lexed = lex_file(src);
    for lit in ["'\"'", "b'\"'"] {
        let at = src.find(lit).unwrap();
        let quote = at + lit.find('"').unwrap();
        assert!(!byte_in_code(&lexed.non_code, quote), "{lit} interior is code");
    }
    assert!(byte_in_code(&lexed.non_code, src.find(">=").unwrap()));
}

#[test]
fn stringify_char_quote_does_not_promote_a_string_copy() {
    let mini = fork_prog(
        "pub fn reject_gloas_version_pre_gloas(slot_fork: ForkName) {\n    let _a = stringify!(0'\"');\n    let _s = \"\n    if slot_fork >= ForkName::Gloas {\n    \";\n    let _b = stringify!(0'\"');\n    if slot_fork < ForkName::Gloas {}\n}\n",
    );
    assert_rustc_lib_accepts("g2-mismask", &mini);
    for hit in scan_source("crates/vc/block-service/src/service/mod.rs", &mini) {
        if hit.class == Class::GeForkName {
            assert!(hit.resolve_error.is_some(), "string copy is a clean hit: {hit:?}");
        }
    }
    let path = "crates/vc/block-service/src/service/mod.rs";
    let src = std::fs::read_to_string(workspace_root().join(path)).expect("read block service");
    let rows: Vec<Inv> = INVENTORY.iter().copied().filter(|r| r.path == path).collect();
    let wrapper = "\n    let _a = stringify!(0'\"');\n    let _s = \"\n{line}\n    \";\n    let _b = stringify!(0'\"');\n";
    let edited = copy_slot_fork_line_and_negate(&src, wrapper);
    let err = reconcile(&scan_source(path, &edited), &rows).unwrap_err();
    assert!(err.contains("missing"), "{err}");
    assert!(err.contains("if slot_fork >= ForkName::Gloas {"), "{err}");
}

fn ge_count(src: &str) -> usize {
    scan_source("g.rs", src).iter().filter(|h| h.class == Class::GeForkName).count()
}

#[test]
fn shebang_does_not_hide_hits() {
    let quote = "#!\"\n#[derive(PartialEq, PartialOrd)]\nenum ForkName { Gloas }\npub fn f(slot_fork: ForkName) {\n    if slot_fork >= ForkName::Gloas {}\n}\n";
    assert_rustc_lib_accepts("sb-quote", quote);
    let at = quote.find(">=").unwrap();
    assert!(byte_in_code(&lex_file(quote).non_code, at), "shebang quote swallowed the hazard");
    assert_one_ge("sb-quote", quote);

    let clean = "#!/bin/x\n#[derive(PartialEq, PartialOrd)]\nenum ForkName { Gloas }\npub fn f(slot_fork: ForkName) {\n    if slot_fork >= ForkName::Gloas {}\n}\n";
    assert_rustc_lib_accepts("sb-clean", clean);
    let hit = assert_one_ge("sb-clean", clean);
    assert!(hit.resolve_error.is_some(), "{hit:?}");

    let idx = "#!/bin/x\nfn f() {\n    // x.index = 0\n}\n";
    assert_rustc_lib_accepts("sb-index", idx);
    let hits = scan_source("g.rs", idx);
    assert_eq!(hits.iter().filter(|h| h.class == Class::IndexZero).count(), 1, "{hits:?}");
    assert!(hits.iter().any(|h| h.class == Class::IndexZero && h.resolve_error.is_some()));
}

#[test]
fn guarded_prefix_keeps_a_later_hit() {
    let src = "fn f() {\n    let _ = stringify!(##);\n    // x.index = 0\n}\n";
    assert_rustc_lib_accepts("guard-hash", src);
    let lexed = lex_file(src);
    assert_eq!(lexed.non_code, non_code_spans(src), "prefix shifted the mask");
    assert!(lexed.uncertain, "guarded prefix left the file trusted");
    let hits = scan_source("g.rs", src);
    assert_eq!(hits.iter().filter(|h| h.class == Class::IndexZero).count(), 1, "{hits:?}");
}

#[test]
fn nested_comment_in_the_ge_gap_is_a_hit() {
    let nested = "s >= /* a /* b */ c */ ForkName::Gloas";
    let trusted = fork_prog(&format!("pub fn f(s: ForkName) -> bool {{ {nested} }}\n"));
    assert_rustc_lib_accepts("nest-trust", &trusted);
    let hit = assert_one_ge("nest-trust", &trusted);
    assert!(hit.resolve_error.is_none(), "{:?}", hit.resolve_error);
    assert_eq!(hit.item, "f");
    let other = fork_prog("pub fn f(s: ForkName) -> bool { s >= /* a /* b */ c */ s }\n");
    assert_rustc_lib_accepts("nest-other", &other);
    assert_eq!(ge_count(&other), 0);

    // A `c""` literal and a leading BOM are trusted: a clean hit in `f`. A
    // confusable literal and a non-ASCII gap still fail closed.
    let cases = [
        ("c", "pub fn f(s: ForkName) -> bool { let _ = c\"\"; s >= /* a /* b */ c */ ForkName::Gloas }\n", true),
        ("bom", "pub fn f(s: ForkName) -> bool { s >= /* a /* b */ c */ ForkName::Gloas }\n", true),
        ("str", "pub fn f(s: ForkName) -> bool { let _ = stringify!(0'\"'); s >= /* a /* b */ c */ ForkName::Gloas }\n", false),
        ("ls", "pub fn f(s: ForkName) -> bool { let _ = c\"\"; s >= ForkName\u{2028}::Gloas }\n", false),
    ];
    for (name, body, clean) in cases {
        let src =
            if name == "bom" { format!("\u{feff}{}", fork_prog(body)) } else { fork_prog(body) };
        assert_rustc_lib_accepts(name, &src);
        let hit = assert_one_ge(name, &src);
        assert_eq!(hit.resolve_error.is_none(), clean, "{name}: {hit:?}");
        if clean {
            assert_eq!(hit.item, "f", "{name}");
        }
    }
    let no =
        fork_prog("pub fn f(s: ForkName) -> bool { let _ = c\"\"; s >= /* a /* b */ c */ s }\n");
    assert_rustc_lib_accepts("c-no", &no);
    assert_eq!(ge_count(&no), 0, "nested comment is not ForkName");
}

#[test]
fn broken_token_gap_treats_comment_and_non_ascii_as_hits() {
    let block = "if s >= /* a /* b */ c */ ForkName::Gloas {}";
    assert!(broken_ge(block, block.find(">=").unwrap()));
    let line = "if s >= // c\n ForkName::Gloas {}";
    assert!(broken_ge(line, line.find(">=").unwrap()));
    let hi = "if s >= ForkName\u{2028}::Gloas {}";
    assert!(broken_ge(hi, hi.find(">=").unwrap()));
    let plain = "if s >= Other::Gloas {}";
    assert!(!broken_ge(plain, plain.find(">=").unwrap()));
}

// ---------------------------------------------------------------------------
// Delimiter walkers and arm patterns (code-only view)
// ---------------------------------------------------------------------------

fn class_hits(hits: &[Hit], class: Class) -> Vec<Hit> {
    hits.iter().filter(|h| h.class == class).cloned().collect()
}

fn one_class_hit(name: &str, path: &str, src: &str, class: Class) -> Hit {
    let hits = scan_source(path, src);
    let found = class_hits(&hits, class);
    assert_eq!(found.len(), 1, "{name}: {hits:?}");
    let err = reconcile(&hits, &[]).unwrap_err();
    assert!(err.contains("extra") || err.contains("resolver failed"), "{name}: {err}");
    found[0].clone()
}

/// The source-line part of a match fingerprint, without the arm digest.
fn line_of(hit: &Hit) -> &str {
    hit.fp.rsplit_once(" #").map_or(&hit.fp, |(line, _)| line)
}

fn fork_enum_prog(body: &str) -> String {
    format!(
        "#[derive(Clone, Copy, PartialEq, PartialOrd)]\npub enum ForkName {{ Fulu, Gloas }}\n{body}"
    )
}

#[test]
fn string_paren_after_a_guarded_prefix_is_a_hit() {
    let src =
        "fn f(s:&str)->bool{ let _ = stringify!(#\"a\"); matches!(s, \")\" | \"gloas\") }\n// \"\n";
    assert_rustc_lib_accepts("e01", src);
    assert!(lex_file(src).uncertain, "the guarded prefix makes e01 an uncertain file");
    let hit = one_class_hit("e01", "crates/t/src/e01.rs", src, Class::StringDispatch);
    assert!(hit.fp.contains("matches!(s, \")\" | \"gloas\")"), "{}", hit.fp);
}

#[test]
fn string_paren_in_a_trusted_matches_macro_is_a_clean_hit() {
    let src = "pub fn f(s: &str) -> bool {\n    matches!(s, \")\" | \"gloas\")\n}\n";
    assert_rustc_lib_accepts("e01b", src);
    assert!(!lex_file(src).uncertain, "e01b must be a trusted file");
    let hit = one_class_hit("e01b", "crates/t/src/e01b.rs", src, Class::StringDispatch);
    assert!(hit.resolve_error.is_none(), "{:?}", hit.resolve_error);
    assert_eq!(hit.item, "f");
    assert_eq!(hit.wildcard, Some(false));
}

#[test]
fn string_paren_in_a_trusted_match_is_a_clean_hit() {
    let src = "pub fn f(s: &str) -> u8 {\n    match (s, \")\") {\n        (\")\", _) => 0,\n        (\"gloas\", _) => 1,\n        _ => 2,\n    }\n}\n";
    assert_rustc_lib_accepts("e01c", src);
    assert!(!lex_file(src).uncertain, "e01c must be a trusted file");
    let hit = one_class_hit("e01c", "crates/t/src/e01c.rs", src, Class::StringDispatch);
    assert!(hit.resolve_error.is_none(), "{:?}", hit.resolve_error);
    assert_eq!(line_of(&hit), "match (s, \")\") {");
    assert_eq!(hit.wildcard, Some(true));
}

#[test]
fn matches_macro_with_bracket_or_brace_delimiters_is_a_hit() {
    for (name, call) in
        [("bracket", "matches![s, \"gloas\"]"), ("brace", "matches! { s, \"gloas\" }")]
    {
        let src = format!("pub fn f(s: &str) -> bool {{\n    {call}\n}}\n");
        assert_rustc_lib_accepts(name, &src);
        let hit = one_class_hit(name, "crates/t/src/m.rs", &src, Class::StringDispatch);
        assert_eq!(hit.wildcard, Some(false), "{name}");
    }
    let src = "pub fn f(p: (&str, u8)) -> bool {\n    matches!(p, (\"gloas\", _))\n}\n";
    assert_rustc_lib_accepts("macro-wildcard", src);
    let hit = one_class_hit("macro-wildcard", "crates/t/src/m.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(false), "`(\"gloas\", _)` is refutable");
}

#[test]
fn brace_in_a_comment_before_an_arm_keeps_the_wildcard() {
    let src = fork_enum_prog(
        "pub fn f(fork: ForkName) -> u8 {\n    match fork {\n        ForkName::Fulu => 1,\n        // }\n        _ => 0,\n    }\n}\n",
    );
    assert_rustc_lib_accepts("brace-cmt", &src);
    let hit = one_class_hit("brace-cmt", "crates/t/src/b.rs", &src, Class::MatchForkName);
    assert_eq!(hit.wildcard, Some(true), "the `_ =>` arm after the comment brace is in the body");
}

#[test]
fn paren_in_a_char_in_the_scrutinee_is_a_hit() {
    let src = fork_enum_prog(
        "pub fn f(fork: ForkName, c: char) -> u8 {\n    match (fork, c == '(') {\n        (ForkName::Gloas, true) => 1,\n        _ => 0,\n    }\n}\n",
    );
    assert_rustc_lib_accepts("paren-char", &src);
    let hit = one_class_hit("paren-char", "crates/t/src/p.rs", &src, Class::MatchForkName);
    assert_eq!(line_of(&hit), "match (fork, c == '(') {");
    assert_eq!(hit.wildcard, Some(true));
}

#[test]
fn brace_string_arm_keeps_the_string_dispatch() {
    let src = "pub fn f(v: &str) -> u8 {\n    match v {\n        \"}\" => 0,\n        \"gloas\" => 1,\n        _ => 2,\n    }\n}\n";
    assert_rustc_lib_accepts("brace-str", src);
    let hit = one_class_hit("brace-str", "crates/t/src/s.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(true));
}

#[test]
fn block_scrutinee_is_not_the_match_body() {
    let src = "pub fn f(s: &str) -> u8 {\n    match unsafe { s } {\n        \"gloas\" => 1,\n        _ => 0,\n    }\n}\n";
    assert_rustc_lib_accepts("block-scrutinee", src);
    let hit = one_class_hit("block-scrutinee", "crates/t/src/u.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(true));

    let src = "pub fn f(c: bool, s: &str, t: &str) -> u8 {\n    match if c { s } else { t } {\n        \"gloas\" => 1,\n        _ => 0,\n    }\n}\n";
    assert_rustc_lib_accepts("if-scrutinee", src);
    let hit = one_class_hit("if-scrutinee", "crates/t/src/u.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(true));
}

#[test]
fn uncertain_file_keeps_a_match_that_only_the_raw_walk_sees() {
    let src = "fn f(fork: ForkName) -> u8 {\n    let _ = \"open\n    match fork {\n        ForkName::Gloas => 1,\n        _ => 0,\n    }\n}\n";
    let lexed = lex_file(src);
    assert!(lexed.uncertain, "an unterminated string makes the file uncertain");
    let at = src.find("match fork").unwrap();
    assert!(!byte_in_code(&lexed.non_code, at), "the lexer mask hides the match");
    let hit = one_class_hit("raw-walk", "crates/t/src/o.rs", src, Class::MatchForkName);
    assert!(hit.resolve_error.is_some(), "{hit:?}");
    assert_eq!(line_of(&hit), "match fork {");
}

fn fork_arm_wildcard(name: &str, arm: &str) -> Option<bool> {
    let src = format!(
        "#![allow(unused, unreachable_patterns, non_snake_case)]\n#[derive(Clone, Copy, PartialEq)]\npub enum ForkName {{ Fulu, Gloas }}\nuse crate::ForkName::*;\nmacro_rules! any {{ () => {{ _ }}; }}\npub fn f(mut fork: ForkName, c: bool) -> u8 {{\n    match fork {{\n        ForkName::Fulu => 1,\n        {arm} => 2,\n        ForkName::Gloas => 3,\n    }}\n}}\n"
    );
    assert_rustc_lib_accepts(&format!("arm-{name}"), &src);
    let hits = scan_source("crates/t/src/w.rs", &src);
    let m = class_hits(&hits, Class::MatchForkName);
    assert_eq!(m.len(), 1, "{name}: {hits:?}");
    m[0].wildcard
}

#[test]
fn binding_catch_all_arms_are_wildcards() {
    let catch_all = [
        ("bare", "_"),
        ("binding", "other"),
        ("underscore-binding", "_other"),
        ("at-wildcard", "x @ _"),
        ("ref", "ref other"),
        ("mut", "mut other"),
        ("ref-mut", "ref mut other"),
        ("paren", "(other)"),
        ("or-wildcard", "ForkName::Gloas | _"),
        ("raw-ident", "r#other"),
        ("attr", "#[allow(unused_variables)] other"),
        ("multi-line", "other\n       "),
        ("comment", "/* c */ other"),
        ("upper-camel-binding", "#[allow(non_snake_case)] Other"),
        ("screaming-binding", "MAX_FORK"),
        ("pattern-macro", "any!()"),
        ("glob-variant", "Gloas"),
    ];
    for (name, arm) in catch_all {
        assert_eq!(fork_arm_wildcard(name, arm), Some(true), "{name}: `{arm}` is a catch-all");
    }
    let refutable = [
        ("guard", "other if c"),
        ("guard-at", "x @ _ if c"),
        ("fork-path", "ForkName::Gloas"),
        ("qualified-path", "<ForkName>::Gloas"),
        ("at-path", "x @ ForkName::Gloas"),
    ];
    for (name, arm) in refutable {
        assert_eq!(fork_arm_wildcard(name, arm), Some(false), "{name}: `{arm}` is not a catch-all");
    }
}

#[test]
fn tuple_and_reference_bindings_are_wildcards() {
    let src = "pub fn f(s: &str, t: &str) -> u8 {\n    match (s, t) {\n        (\"gloas\", _) => 1,\n        (a, ..) => { let _ = a; 0 }\n    }\n}\n";
    assert_rustc_lib_accepts("tuple-binding", src);
    let hit = one_class_hit("tuple-binding", "crates/t/src/t.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(true));

    let src = "pub fn f(s: &&str) -> u8 {\n    match s {\n        &\"gloas\" => 1,\n        &other => other.len() as u8,\n    }\n}\n";
    assert_rustc_lib_accepts("ref-binding", src);
    let hit = one_class_hit("ref-binding", "crates/t/src/r.rs", src, Class::StringDispatch);
    assert_eq!(hit.wildcard, Some(true));
}

fn kzg_mutant(src: &str, arm: &str) -> String {
    let fn_at = src.find("fn expected_kzg_proof_count").expect("expected_kzg_proof_count");
    let first = fn_at + src[fn_at..].find("ForkName::Phase0").expect("Phase0 arm");
    let arrow = first + src[first..].find("=>").expect("arm arrow");
    format!("{}{arm} {}", &src[..first], &src[arrow..])
}

#[test]
fn binding_catch_all_on_an_inventoried_match_fails_reconcile() {
    let path = "crates/vc/eth-types/src/block.rs";
    let src = std::fs::read_to_string(workspace_root().join(path)).expect("read block.rs");
    let rows: Vec<Inv> = INVENTORY.iter().copied().filter(|r| r.path == path).collect();
    assert!(rows.iter().any(|r| r.item == "expected_kzg_proof_count" && !r.wildcard));
    reconcile(&scan_source(path, &src), &rows).unwrap_or_else(|e| panic!("live block.rs:\n{e}"));
    let catch_all = [
        "_",
        "other",
        "x @ _",
        "ref other",
        "fork_name @ _",
        "#[allow(non_snake_case)] Other",
        "Phase0",
        "any!()",
    ];
    let kzg = |arm: &str| {
        let hits = scan_source(path, &kzg_mutant(&src, arm));
        let hit = hits.iter().find(|h| h.item == "expected_kzg_proof_count");
        let wildcard = hit.expect("expected_kzg_proof_count is a site").wildcard;
        (wildcard, reconcile(&hits, &rows).unwrap_err())
    };
    for arm in catch_all {
        let (wildcard, err) = kzg(arm);
        assert_eq!(wildcard, Some(true), "`{arm}`: {err}");
        assert!(err.contains("expected_kzg_proof_count"), "`{arm}`: {err}");
    }
    let (wildcard, err) = kzg("other if blobs > 0");
    assert_eq!(wildcard, Some(false), "a guarded binding is not a catch-all:\n{err}");
}

#[test]
fn fork_name_arm_split_across_lines_is_class_three() {
    let arms = [
        ("leading-vert", "        | ForkName::Fulu\n        => 1,\n        | ForkName::Gloas\n        => 2,"),
        ("split-path", "        ForkName\n            ::Fulu => 1,\n        ForkName\n            ::Gloas => 2,"),
        ("spaced-path", "        ForkName :: Fulu => 1,\n        ForkName :: Gloas => 2,"),
    ];
    for (name, body) in arms {
        let src = fork_enum_prog(&format!(
            "pub fn f(fork: ForkName) -> u8 {{\n    match fork {{\n{body}\n    }}\n}}\n"
        ));
        assert_rustc_lib_accepts(name, &src);
        let hit = one_class_hit(name, "crates/t/src/f.rs", &src, Class::MatchForkName);
        assert_eq!(hit.wildcard, Some(false), "{name}");
        assert_eq!(line_of(&hit), "match fork {", "{name}");
    }
}

#[test]
fn struct_pattern_brace_does_not_end_the_arm() {
    let src = fork_enum_prog(
        "pub struct S { pub f: ForkName }\npub fn f(s: S) -> u8 {\n    match s {\n        S { f: ForkName::Fulu } => 1,\n        S { f: ForkName::Gloas } | S { f: ForkName::Fulu } if false => 2,\n        S { f: ForkName::Gloas } => 3,\n    }\n}\n",
    );
    assert_rustc_lib_accepts("struct-pattern", &src);
    let hit = one_class_hit("struct-pattern", "crates/t/src/s.rs", &src, Class::MatchForkName);
    assert_eq!(hit.wildcard, Some(false));
    assert_eq!(line_of(&hit), "match s {");
}

#[test]
fn fork_name_outside_an_arm_pattern_is_not_class_three() {
    let cases = [
        ("comment", "pub fn f(x: u8) -> u8 {\n    match x {\n        // ForkName::Gloas => 9,\n        1 => 1,\n        _ => 0,\n    }\n}\n"),
        ("arm-body", "pub fn f(x: u8) -> ForkName {\n    match x {\n        1 => ForkName::Gloas,\n        _ => ForkName::Fulu,\n    }\n}\n"),
    ];
    for (name, body) in cases {
        let src = fork_enum_prog(body);
        assert_rustc_lib_accepts(name, &src);
        let hits = scan_source("crates/t/src/n.rs", &src);
        assert!(class_hits(&hits, Class::MatchForkName).is_empty(), "{name}: {hits:?}");
    }
}

const ALL_FORKS_PROG: &str = "#[derive(Clone, Copy, PartialEq)]\npub enum ForkName { Phase0, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas }\n#[derive(Clone, Copy)]\npub enum BodyForkLayout { Deneb, Electra, Gloas }\n";

#[test]
fn self_fork_rule_applies_to_impls_of_fork_name() {
    let one_arm = "impl ForkName {\n    pub fn last(self) -> bool {\n        match self {\n            Self::Gloas => true,\n            _ => false,\n        }\n    }\n}\n";
    let trait_impl = "impl std::fmt::Display for ForkName {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        match self {\n            Self::Gloas => f.write_str(\"g\"),\n            _ => f.write_str(\"o\"),\n        }\n    }\n}\n";
    for (name, body, path) in [
        ("self-one-arm", one_arm, "crates/vc/eth-types/src/fork.rs"),
        ("self-other-file", one_arm, "crates/eth-types/src/other.rs"),
        ("self-trait-impl", trait_impl, "crates/eth-types/src/display.rs"),
        ("self-trait-impl-outside", trait_impl, "crates/beacon/src/display.rs"),
    ] {
        let src = format!("{ALL_FORKS_PROG}{body}");
        assert_rustc_lib_accepts(name, &src);
        let hit = one_class_hit(name, path, &src, Class::MatchForkName);
        assert_eq!(hit.wildcard, Some(true), "{name}");
        assert_eq!(line_of(&hit), "match self {", "{name}");
    }
    let layout = "impl BodyForkLayout {\n    pub fn last(self) -> bool {\n        match self {\n            Self::Deneb | Self::Electra => false,\n            Self::Gloas => true,\n        }\n    }\n}\n";
    let src = format!(
        "#[derive(Clone, Copy)]\npub enum BodyForkLayout {{ Deneb, Electra, Gloas }}\n{layout}"
    );
    assert_rustc_lib_accepts("self-layout", &src);
    let hits = scan_source("crates/vc/eth-types/src/block.rs", &src);
    assert!(class_hits(&hits, Class::MatchForkName).is_empty(), "no ForkName token: {hits:?}");
}

fn assert_hits(name: &str, src: &str, class: Class, n: usize) -> Vec<Hit> {
    assert_rustc_lib_accepts(name, src);
    let hits = class_hits(&scan_source("crates/t/src/x.rs", src), class);
    assert_eq!(hits.len(), n, "{name}: {hits:?}");
    hits
}

#[test]
fn match_body_before_a_following_block_is_found() {
    let exhaustive = "match fork { ForkName::Fulu => true, ForkName::Gloas => false }";
    let cases = [
        ("if-cond", format!("pub fn a(fork: ForkName) -> u8 {{ if {exhaustive} {{ 1 }} else {{ 0 }} }}\n")),
        ("while-cond", format!("pub fn b(fork: ForkName) {{ while {exhaustive} {{}} }}\n")),
        ("stmt-then-block", "pub fn e(fork: ForkName) { match fork { ForkName::Fulu => {}, ForkName::Gloas => {} } { let _ = 1; } }\n".to_string()),
        ("async-await", "pub async fn f(fork: ForkName) -> u8 { match async { fork }.await { ForkName::Fulu => 1, ForkName::Gloas => 2 } }\n".to_string()),
    ];
    for (name, body) in cases {
        let hits = assert_hits(name, &fork_enum_prog(&body), Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(false), "{name}");
    }
    let nested = fork_enum_prog("pub fn c(fork: ForkName, s: &str) -> u8 { match match fork { ForkName::Fulu => s, ForkName::Gloas => \"x\" } { \"gloas\" => 1, _ => 0 } }\n");
    assert_hits("match-match", &nested, Class::MatchForkName, 1);
    assert_eq!(
        assert_hits("match-match", &nested, Class::StringDispatch, 1)[0].wildcard,
        Some(true)
    );
    let for_in = "pub fn d(s: &str) { for _ in match s { \"gloas\" => 0..1, _ => 0..0 } {} }\n";
    assert_hits("for-in", for_in, Class::StringDispatch, 1);
}

#[test]
fn guard_commas_and_braces_do_not_start_an_arm() {
    let header = "use std::collections::HashMap;\npub struct Cfg { pub on: bool }\npub fn g<A, B>() -> bool { true }\n";
    let guards = [
        ("turbofish-call", "g::<u8, u8>()"),
        ("turbofish-type", "HashMap::<u8, u8>::new().is_empty()"),
        ("struct-literal", "Cfg { on: c }.on"),
        ("block-guard", "{ c } && c"),
    ];
    for (name, guard) in guards {
        let src = fork_enum_prog(&format!(
            "{header}pub fn f(fork: ForkName, c: bool) -> u8 {{\n    match fork {{\n        ForkName::Gloas if {guard} => 1,\n        _ => 0,\n    }}\n}}\n"
        ));
        let hits = assert_hits(name, &src, Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(true), "{name}");
    }
    let vert = fork_enum_prog("pub fn v(fork: ForkName, c: bool) -> u8 {\n    match fork {\n        ForkName::Fulu => if c { 1 } else { 2 }\n        | other => { let _ = other; 3 }\n    }\n}\n");
    let hits = assert_hits("vert-after-if", &vert, Class::MatchForkName, 1);
    assert_eq!(hits[0].wildcard, Some(true), "`| other` after an if-else arm body is a catch-all");
}

#[test]
fn inner_attribute_does_not_join_the_first_arm() {
    let src = fork_enum_prog("pub fn f(fork: ForkName) -> u8 {\n    match fork {\n        #![allow(unreachable_patterns)]\n        _ => 0,\n        ForkName::Fulu => 1,\n    }\n}\n");
    let hits = assert_hits("inner-attr", &src, Class::MatchForkName, 1);
    assert_eq!(hits[0].wildcard, Some(true));
}

#[test]
fn catch_all_inside_a_wrapper_pattern_is_a_wildcard() {
    let header = "#[derive(Clone, Copy)]\npub struct S { pub f: ForkName, pub n: u8 }\n";
    let cases = [
        ("ok-binding", "r: Result<ForkName, ()>", "r", "Ok(ForkName::Gloas) => 1,\n        Ok(got) => { let _ = got; 2 }\n        Err(()) => 0,"),
        ("ok-wildcard", "r: Result<ForkName, ()>", "r", "Ok(ForkName::Gloas) => 1,\n        Ok(_) => 2,\n        Err(()) => 0,"),
        ("some-binding", "o: Option<ForkName>", "o", "Some(ForkName::Gloas) => 1,\n        Some(x) => { let _ = x; 2 }\n        None => 0,"),
        ("struct-rest", "s: S", "s", "S { f: ForkName::Gloas, .. } => 1,\n        S { .. } => 2,"),
        ("struct-fields", "s: S", "s", "S { f: ForkName::Gloas, .. } => 1,\n        S { f, n: _ } => { let _ = f; 2 }"),
    ];
    for (name, arg, scrutinee, arms) in cases {
        let src = fork_enum_prog(&format!(
            "{header}pub fn f({arg}) -> u8 {{\n    match {scrutinee} {{\n        {arms}\n    }}\n}}\n"
        ));
        let hits = assert_hits(name, &src, Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(true), "{name}");
    }
    let exhaustive = fork_enum_prog("pub fn f(o: Option<ForkName>) -> u8 {\n    match o {\n        Some(ForkName::Fulu) => 1,\n        Some(ForkName::Gloas) => 2,\n        None => 0,\n    }\n}\n");
    let hits = assert_hits("some-exhaustive", &exhaustive, Class::MatchForkName, 1);
    assert_eq!(hits[0].wildcard, Some(false));
}

#[test]
fn glob_and_qualified_fork_paths_are_class_three() {
    let glob = "#[derive(Clone, Copy, PartialEq)]\npub enum ForkName { Fulu, Gloas }\nuse crate::ForkName::*;\npub fn f(fork: ForkName) -> u8 {\n    match fork {\n        Fulu => 1,\n        Gloas => 2,\n    }\n}\n";
    let hits = assert_hits("glob-bare", glob, Class::MatchForkName, 1);
    assert_eq!(hits[0].wildcard, Some(true), "a bare variant name is a binding");
    let qualified = fork_enum_prog("pub fn f(fork: ForkName) -> u8 {\n    match fork {\n        <ForkName>::Fulu => 1,\n        <ForkName>::Gloas => 2,\n    }\n}\n");
    let hits = assert_hits("qualified", &qualified, Class::MatchForkName, 1);
    assert_eq!(hits[0].wildcard, Some(false));
    let layout = "#[derive(Clone, Copy)]\npub enum BodyForkLayout { Deneb, Gloas }\npub fn f(l: BodyForkLayout) -> u8 {\n    match l {\n        BodyForkLayout::Deneb => 1,\n        BodyForkLayout::Gloas => 2,\n    }\n}\n";
    assert_hits("other-enum-path", layout, Class::MatchForkName, 0);
}

#[test]
fn fork_name_alias_finder_sees_glob_alias_and_rename() {
    let cases = [
        ("alias-glob", "use crate::ForkName::*;\n", true),
        ("alias-list", "use crate::ForkName::{Fulu, Gloas};\n", true),
        ("alias-variant-rename", "use crate::ForkName::Gloas as G;\n", true),
        ("alias-raw-glob", "use crate::r#ForkName::*;\n", true),
        ("alias-rename", "use crate::ForkName as Fork;\n", true),
        ("alias-type", "pub type Fork = ForkName;\n", true),
        ("alias-type-path", "pub type Fork = crate::ForkName;\n", true),
        ("alias-type-paren", "#[allow(unused_parens)]\npub type Fork = (ForkName);\n", true),
        ("alias-type-empty-args", "pub type Fork = ForkName<>;\n", true),
        ("alias-type-raw", "pub type Fork = r#ForkName;\n", true),
        ("alias-type-default", "pub type Fork<T = ForkName> = T;\n", true),
        (
            "alias-macro-type",
            "macro_rules! a {\n    () => { pub type F = crate::ForkName; };\n}\n",
            true,
        ),
        ("alias-macro-use", "macro_rules! b {\n    () => { use crate::ForkName::*; };\n}\n", true),
        ("alias-const", "pub const EARLY: ForkName = ForkName::Fulu;\n", true),
        ("alias-static", "pub static LAST: Option<ForkName> = None;\n", true),
        (
            "alias-assoc-const",
            "impl ForkName {\n    pub const LAST: ForkName = ForkName::Gloas;\n}\n",
            true,
        ),
        ("alias-trait-const", "pub trait T {\n    const F: ForkName;\n}\n", true),
        ("alias-const-fn", "pub const fn f(x: ForkName) -> ForkName { x }\n", false),
        ("alias-const-generic", "pub fn g<const N: usize>(x: ForkName) -> ForkName { x }\n", false),
        ("alias-other-const", "pub const N: usize = 1;\n", false),
        ("alias-plain-use", "mod m {\n    pub use crate::ForkName;\n}\n", false),
        ("alias-comment", "// use crate::ForkName::*;\npub type Other = u8;\n", false),
        ("alias-path-use", "pub fn f() -> ForkName { crate::ForkName::Gloas }\n", false),
    ];
    for (name, body, flagged) in cases {
        let src = format!("#![allow(unused)]\n{}{body}", fork_enum_prog(""));
        assert_rustc_lib_accepts(name, &src);
        let found = fork_name_aliases(&src);
        assert_eq!(!found.is_empty(), flagged, "{name}: {found:?}");
        let broken = format!("{src}fn broken( {{\n");
        assert_eq!(!fork_name_aliases(&broken).is_empty(), flagged, "{name}: token fallback");
    }
}

#[test]
fn source_has_no_fork_name_alias_or_variant_import() {
    let files: Vec<(String, String)> = workspace_rust_sources()
        .unwrap_or_else(|e| panic!("{e}"))
        .into_iter()
        .map(|file| (file.rel, file.src))
        .collect();
    let tests = files.iter().filter(|(rel, _)| rel.contains("/tests/")).count();
    let errors = alias_gate(&files);
    assert!(tests > 10, "scan tests/ too");
    assert!(
        errors.is_empty(),
        "a ForkName alias, rename, variant import or fork constant hides class 3 arms:\n{}",
        errors.join("\n")
    );
}

#[test]
fn alias_exemption_is_the_name_table_in_impl_fork_name_once() {
    let all = "    pub const ALL: [Self; 8] = [Self::Phase0, Self::Altair, Self::Bellatrix, Self::Capella, Self::Deneb, Self::Electra, Self::Fulu, Self::Gloas];\n";
    let names = "    const NAMES: [(ForkName, &str, u32); Self::COUNT] = [(Self::Phase0, \"phase0\", 0), (Self::Altair, \"altair\", 1), (Self::Bellatrix, \"bellatrix\", 2), (Self::Capella, \"capella\", 3), (Self::Deneb, \"deneb\", 4), (Self::Electra, \"electra\", 5), (Self::Fulu, \"fulu\", 6), (Self::Gloas, \"gloas\", 7)];\n";
    let table = format!(
        "impl ForkName {{\n{all}    pub const COUNT: usize = Self::ALL.len();\n{names}}}\n"
    );
    let no_all = format!("impl ForkName {{\n    pub const COUNT: usize = 8;\n{names}}}\n");
    let shadow = "pub mod n {\n    use super::ForkName;\n    pub const NAMES: ForkName = ForkName::Gloas;\n}\n";
    let next = "impl ForkName {\n    pub const NEXT: Option<Self> = None;\n}\n";
    let cases = [
        ("exempt-table", table.clone(), true),
        ("exempt-shadow", format!("{table}{shadow}"), false),
        ("exempt-next", format!("{table}{next}"), false),
        ("exempt-no-all", no_all, false),
        ("exempt-missing", String::new(), false),
    ];
    for (name, body, clean) in cases {
        let src = format!("#![allow(unused)]\n{ALL_FORKS_PROG}{body}");
        assert_rustc_lib_accepts(name, &src);
        let errors = alias_gate(&[("crates/vc/eth-types/src/fork.rs".to_string(), src)]);
        assert_eq!(errors.is_empty(), clean, "{name}: {errors:?}");
    }
}

#[test]
fn matches_macro_binding_pattern_is_a_wildcard() {
    for (name, call) in [
        ("macro-at-group", "matches!(v, x @ (\"gloas\" | _))"),
        ("macro-at-binding", "matches!(v, x @ \"gloas\" | x)"),
    ] {
        let src = format!("pub fn f(v: &str) -> bool {{\n    {call}\n}}\n");
        let hits = assert_hits(name, &src, Class::StringDispatch, 1);
        assert_eq!(hits[0].wildcard, Some(true), "{name}");
    }
    let guarded =
        "pub fn f(v: &str, c: bool) -> bool {\n    matches!(v, x @ \"gloas\" | x if c)\n}\n";
    let hits = assert_hits("macro-guarded", guarded, Class::StringDispatch, 1);
    assert_eq!(hits[0].wildcard, Some(false));
}

#[test]
fn syn_decides_the_scrutinee_and_the_arm_bodies() {
    let header = "#[derive(Clone, Copy)]\npub struct S { pub f: u8 }\n";
    let cases = [
        ("if-let-struct", "ForkName::Fulu => if let S { f: 0 } = s { }"),
        ("while-let-struct", "ForkName::Fulu => while let S { f: 0 } = s { break }"),
        ("for-struct", "ForkName::Fulu => for S { f } in [s] { let _ = f; }"),
        ("for-open-range", "ForkName::Fulu => for _ in 0.. { break }"),
    ];
    for (name, arm) in cases {
        let src = fork_enum_prog(&format!(
            "{header}pub fn f(fork: ForkName, s: S) {{\n    match fork {{\n        {arm}\n        other => {{ let _ = other; }}\n    }}\n}}\n"
        ));
        let hits = assert_hits(name, &src, Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(true), "{name}: the `other` arm is a catch-all");
    }
    let cast = "pub fn f(s: &str) -> u8 {\n    match s.as_ptr() as *const u8 as usize {\n        _ if s == \"gloas\" => 1,\n        _ => 0,\n    }\n}\n";
    assert_eq!(assert_hits("const-cast", cast, Class::StringDispatch, 1)[0].wildcard, Some(true));
    let block = fork_enum_prog("pub fn f(fork: ForkName) -> u8 {\n    match &mut { fork } {\n        ForkName::Fulu => 1,\n        ForkName::Gloas => 2,\n    }\n}\n");
    assert_eq!(assert_hits("mut-block", &block, Class::MatchForkName, 1)[0].wildcard, Some(false));
}

#[test]
fn self_rule_follows_the_impl_self_type() {
    let body = "    pub fn last(self) -> bool {\n        match self {\n            Self::Gloas => true,\n            _ => false,\n        }\n    }\n";
    for (name, header) in [
        ("impl-crate-path", "impl crate::ForkName {\n"),
        ("impl-raw", "impl r#ForkName {\n"),
        ("impl-module-path", "mod m {\n    pub use crate::ForkName;\n}\nimpl m::ForkName {\n"),
    ] {
        let src = format!("{ALL_FORKS_PROG}{header}{body}}}\n");
        let hits = assert_hits(name, &src, Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(true), "{name}");
    }
}

#[test]
fn raw_and_qualified_fork_paths_are_class_three() {
    let cases = [
        ("raw-path", "r#ForkName::Fulu => 1,\n        r#ForkName::Gloas => 2,"),
        (
            "qualified-crate",
            "<crate::ForkName>::Fulu => 1,\n        <crate::ForkName>::Gloas => 2,",
        ),
        ("prefix-path", "crate::ForkName::Fulu => 1,\n        self::ForkName::Gloas => 2,"),
    ];
    for (name, arms) in cases {
        let src = fork_enum_prog(&format!(
            "pub fn f(fork: ForkName) -> u8 {{\n    match fork {{\n        {arms}\n    }}\n}}\n"
        ));
        let hits = assert_hits(name, &src, Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(false), "{name}");
    }
}

#[test]
fn kzg_shaped_mutants_compile_and_are_catch_alls() {
    let prog = |arm: &str| {
        format!(
            "#![allow(unused, non_snake_case, bindings_with_variant_name, unreachable_patterns)]\n{ALL_FORKS_PROG}macro_rules! any {{ () => {{ _ }}; }}\npub fn expected_kzg_proof_count(fork: ForkName, blobs: usize) -> Result<usize, ()> {{\n    match fork {{\n        ForkName::Deneb | ForkName::Electra => Ok(blobs),\n        ForkName::Fulu => {{\n            blobs.checked_mul(128).ok_or(())\n        }}\n        {arm} => Err(()),\n    }}\n}}\n"
        )
    };
    let original = "ForkName::Phase0\n        | ForkName::Altair\n        | ForkName::Bellatrix\n        | ForkName::Capella\n        | ForkName::Gloas";
    let guarded = format!("other if blobs > 0 => Err(()),\n        {original}");
    let cases = [
        ("kzg-original", original.to_string(), false),
        ("kzg-guarded", guarded, false),
        ("kzg-wild", "_".to_string(), true),
        ("kzg-binding", "other".to_string(), true),
        ("kzg-at", "fork_name @ _".to_string(), true),
        ("kzg-upper", "#[allow(non_snake_case)] Other".to_string(), true),
        ("kzg-macro", "any!()".to_string(), true),
        ("kzg-variant-binding", "Phase0".to_string(), true),
    ];
    for (name, arm, catch_all) in cases {
        let hits = assert_hits(name, &prog(&arm), Class::MatchForkName, 1);
        assert_eq!(hits[0].wildcard, Some(catch_all), "{name}");
    }
}

#[test]
fn turbofish_wrapper_with_a_binding_is_a_wildcard() {
    let src = fork_enum_prog("pub struct Wrap<T>(pub T);\npub fn f(w: Wrap<ForkName>) -> u8 {\n    match w {\n        Wrap::<ForkName>(ForkName::Gloas) => 1,\n        Wrap::<ForkName>(x) => { let _ = x; 2 }\n    }\n}\n");
    assert_eq!(
        assert_hits("turbofish-wrap", &src, Class::MatchForkName, 1)[0].wildcard,
        Some(true)
    );
}

#[test]
fn const_only_match_in_a_fork_file_is_class_three() {
    let fork = "#[derive(Clone, Copy, PartialEq, Eq)]\npub enum ForkName { Fulu, Gloas }\npub const EARLY: ForkName = ForkName::Fulu;\npub fn f(fork: ForkName) -> u8 {\n    match fork {\n        EARLY => 1,\n        _ => 0,\n    }\n}\n";
    assert_eq!(assert_hits("const-only", fork, Class::MatchForkName, 1)[0].wildcard, Some(true));
    let other = "pub const A: u8 = 1;\npub fn f(x: u8) -> u8 {\n    match x {\n        A => 1,\n        _ => 0,\n    }\n}\n";
    assert_hits("const-only-other", other, Class::MatchForkName, 0);
}

#[test]
fn match_site_that_syn_rejects_fails_closed() {
    let src = fork_enum_prog(
        "macro_rules! pick {\n    ($fork:expr) => {\n        match $fork {\n            ForkName::Gloas => 1,\n            _ => 0,\n        }\n    };\n}\npub fn f(fork: ForkName) -> u8 {\n    pick!(fork)\n}\n",
    );
    let hits = assert_hits("macro-rules-site", &src, Class::MatchForkName, 1);
    assert_eq!((hits[0].wildcard, &hits[0].resolve_error), (Some(true), &None), "fixed arms");
    let body = "macro_rules! pick {\n    ($e:expr, $arms:tt) => { match $e $arms };\n}\npub fn f(x: u8) -> u8 {\n    pick!(x, { 0 => 1, _ => 0 })\n}\n";
    let hits = assert_hits("macro-arms-site", body, Class::MatchForkName, 1);
    assert!(hits[0].resolve_error.is_some(), "syn cannot read the arms: {hits:?}");
}

#[test]
fn self_rule_reads_the_impl_around_an_associated_const() {
    let body = "impl ForkName {\n    pub const LAST: Self = Self::Gloas;\n    pub const LAST_IS_GLOAS: bool = match Self::LAST {\n        Self::Gloas => true,\n        Self::Phase0 | Self::Altair | Self::Bellatrix | Self::Capella | Self::Deneb | Self::Electra | Self::Fulu => false,\n    };\n}\n";
    let src = format!("{ALL_FORKS_PROG}{body}");
    assert_rustc_lib_accepts("assoc-const-match", &src);
    for path in ["crates/eth-types/src/x.rs", "crates/beacon/src/x.rs"] {
        let hits = class_hits(&scan_source(path, &src), Class::MatchForkName);
        assert_eq!(hits.len(), 1, "{path}: {hits:?}");
        assert_eq!(hits[0].wildcard, Some(false), "{path}");
    }
}

#[test]
fn raw_matches_macro_is_a_site() {
    let src = "pub fn f(s: &str) -> bool {\n    r#matches!(s, \"gloas\")\n}\n";
    assert_eq!(assert_hits("raw-matches", src, Class::StringDispatch, 1)[0].wildcard, Some(false));
}

#[test]
fn qualified_self_paths_count_inside_an_impl_of_fork_name() {
    let header = "#[derive(Clone, Copy, PartialEq, Eq)]\npub enum ForkName { Fulu, Gloas }\npub trait Tr {\n    const X: Self;\n}\nimpl Tr for ForkName {\n    const X: Self = Self::Fulu;\n}\n";
    let method = |arms: &str| {
        format!("{header}impl ForkName {{\n    pub fn f(self) -> u8 {{\n        match self {{\n            {arms}\n        }}\n    }}\n}}\n")
    };
    let qself = method("<Self>::Fulu => 1,\n            <Self>::Gloas => 2,");
    assert_eq!(assert_hits("qself-self", &qself, Class::MatchForkName, 1)[0].wildcard, Some(false));
    let assoc = method("<Self as Tr>::X => 1,\n            _ => 0,");
    assert_rustc_lib_accepts("qself-self-as", &assoc);
    let found = fork_name_aliases(&assoc);
    assert!(
        found.iter().any(|e| e.contains("const X")),
        "a Self-typed const hides the arm: {found:?}"
    );
}

#[test]
fn self_typed_consts_fail_the_alias_gate() {
    let cases = [
        ("self-const-last", "impl ForkName {\n    pub const LAST: Self = Self::Gloas;\n    pub fn f(self) -> u8 {\n        match self {\n            Self::LAST => 1,\n            _ => 0,\n        }\n    }\n}\n", "const LAST"),
        ("self-const-next", "impl ForkName {\n    pub const NEXT: Option<Self> = None;\n}\n", "const NEXT"),
        ("self-trait-const", "pub trait Tr {\n    const X: Self;\n}\n", "const X"),
        ("self-macro-const", "macro_rules! m {\n    () => { pub const LAST: Self = Self::Gloas; };\n}\nimpl ForkName {\n    m!();\n    pub fn f(self) -> u8 {\n        match self {\n            Self::LAST => 1,\n            _ => 0,\n        }\n    }\n}\n", "const LAST"),
        ("self-macro-impl", "macro_rules! m {\n    () => { impl ForkName { pub const LAST: Self = Self::Gloas; } };\n}\nm!();\n", "const LAST"),
        ("self-macro-trait", "macro_rules! m {\n    () => { pub trait Tr { const X: Self; } impl Tr for ForkName { const X: Self = Self::Fulu; } };\n}\nm!();\n", "const X"),
        ("self-impl-option", "pub trait Tr {\n    const X: Self;\n}\nimpl Tr for Option<ForkName> {\n    const X: Self = None;\n}\n", "impl ForkName: const X"),
        ("self-macro-metavar-name", "macro_rules! mm {\n    ($n:ident) => { pub const $n: Self = Self::Gloas; };\n}\nimpl ForkName {\n    mm!(LAST);\n    pub fn f(self) -> u8 {\n        match self {\n            Self::LAST => 1,\n            _ => 0,\n        }\n    }\n}\n", "const n: Self"),
        ("fork-macro-metavar-name", "macro_rules! mf {\n    ($n:ident) => { pub const $n: ForkName = ForkName::Gloas; };\n}\nmf!(EARLY);\n", "const n: ForkName"),
        ("self-macro-assoc", "macro_rules! m {\n    () => { pub trait Tr { type Me; const X: Self::Me; } impl Tr for ForkName { type Me = Self; const X: Self::Me = Self::Gloas; } };\n}\nm!();\nimpl ForkName {\n    pub fn f(self) -> u8 {\n        match self {\n            <Self as Tr>::X => 1,\n            _ => 0,\n        }\n    }\n}\n", "const X: Self::Me"),
        ("macro-dollar-type", "macro_rules! mt {\n    ($t:ty) => { pub const LAST: $t = <$t>::Gloas; };\n}\nimpl ForkName {\n    mt!(Self);\n}\n", "const LAST: $t"),
    ];
    for (name, body, finding) in cases {
        let src = format!("#![allow(unused)]\n#[derive(Clone, Copy, PartialEq, Eq)]\npub enum ForkName {{ Fulu, Gloas }}\n{body}");
        assert_rustc_lib_accepts(name, &src);
        let found = fork_name_aliases(&src);
        assert!(found.iter().any(|e| e.contains(finding)), "{name}: {found:?}");
    }
    let ids = "#[derive(Clone, Copy)]\npub enum ForkName { Fulu, Gloas }\nimpl ForkName {\n    pub const N: usize = 2;\n    pub const IDS: [u32; Self::N] = [6, 7];\n}\n";
    let other = "#[derive(Clone, Copy)]\npub struct Mode;\nimpl Mode {\n    pub const DEFAULT: Self = Mode;\n}\n";
    let not_macro = "pub fn g(x: bool) {\n    if !x {\n        struct Mode;\n        impl Mode {\n            const D: Self = Mode;\n        }\n    }\n}\n";
    for (name, src) in
        [("self-const-other", other), ("self-array-len", ids), ("self-not-macro", not_macro)]
    {
        assert_rustc_lib_accepts(name, src);
        assert!(fork_name_aliases(src).is_empty(), "{name}: {:?}", fork_name_aliases(src));
    }
}

#[test]
fn a_wrapper_is_a_catch_all_only_next_to_the_same_wrapper() {
    let arms = [
        (
            "ok-err-exhaustive",
            "Ok(ForkName::Fulu) => 1,\n        Ok(ForkName::Gloas) => 2,\n        Err(_) => 0,",
            false,
        ),
        ("ok-err-wild-mutant", "Ok(ForkName::Fulu) => 1,\n        _ => 2,", true),
        (
            "ok-binding-sibling",
            "Ok(ForkName::Fulu) => 1,\n        Ok(got) => { let _ = got; 2 }\n        Err(_) => 0,",
            true,
        ),
    ];
    for (name, arms, wildcard) in arms {
        let src = fork_enum_prog(&format!(
            "pub fn f(r: Result<ForkName, ()>) -> u8 {{\n    match r {{\n        {arms}\n    }}\n}}\n"
        ));
        assert_eq!(
            assert_hits(name, &src, Class::MatchForkName, 1)[0].wildcard,
            Some(wildcard),
            "{name}"
        );
    }
}

#[test]
fn self_path_counts_in_a_file_that_names_fork_name() {
    let arms = "Self::Gloas => 1,\n            _ => 0,";
    let tr = "pub trait Tr<const N: usize> {\n    fn f(self) -> u8;\n}\n";
    let tp = "pub trait Tp {\n    fn f(self) -> u8;\n}\n";
    let tq = "pub trait Tq<const N: usize> {}\nimpl Tq<0> for ForkName {}\n";
    let pubf = "pub fn f(self) -> u8";
    let cases = [
        ("self-const-arg", tr, "impl Tr<{ 0 }> for ForkName", "fn f(self) -> u8", arms),
        ("self-where-const", tq, "impl ForkName where Self: Tq<{ 0 }>", pubf, arms),
        ("self-paren-impl", "", "impl (ForkName)", pubf, arms),
        ("self-paren-trait", tp, "impl Tp for (ForkName)", "fn f(self) -> u8", arms),
        (
            "self-paren-qself",
            "",
            "impl ForkName",
            pubf,
            "<(Self)>::Gloas => 1,\n            _ => 0,",
        ),
    ];
    for (name, extra, header, f, arms) in cases {
        let src = format!(
            "#![allow(unused_parens, unused_braces)]\n{ALL_FORKS_PROG}{extra}{header} {{\n    {f} {{\n        match self {{\n            {arms}\n        }}\n    }}\n}}\n"
        );
        assert_rustc_lib_accepts(name, &src);
        let hits =
            class_hits(&scan_source("crates/vc/eth-types/src/fork.rs", &src), Class::MatchForkName);
        assert_eq!(hits.len(), 1, "{name}: {hits:?}");
    }
}

#[test]
fn or_cases_and_plain_wrappers_are_catch_alls() {
    let result = [
        (
            "or-ok-binding",
            "Ok(other @ ForkName::Fulu) | Ok(other) => { let _ = other; 1 }\n        Err(_) => 0,",
        ),
        ("or-ok-wild", "Ok(ForkName::Fulu) | Ok(_) => 1,\n        Err(_) => 0,"),
        ("nested-or", "Ok(ForkName::Fulu | _) => 1,\n        Err(_) => 0,"),
    ];
    for (name, arms) in result {
        let src = fork_enum_prog(&format!(
            "pub fn f(r: Result<ForkName, ()>) -> u8 {{\n    match r {{\n        {arms}\n    }}\n}}\n"
        ));
        assert_eq!(
            assert_hits(name, &src, Class::MatchForkName, 1)[0].wildcard,
            Some(true),
            "{name}"
        );
    }
    let wrappers = [
        ("self-tuple", "pub struct W(pub ForkName);\nimpl W {\n    pub fn f(self) -> u8 {\n        match self {\n            Self(ForkName::Gloas) => 1,\n            Self(_) => 0,\n        }\n    }\n}\n"),
        ("self-struct", "pub struct W { pub f: ForkName }\nimpl W {\n    pub fn f(self) -> u8 {\n        match self {\n            Self { f: ForkName::Gloas } => 1,\n            Self { .. } => 0,\n        }\n    }\n}\n"),
        ("alias-struct", "pub struct S { pub f: ForkName }\npub type A = S;\npub fn f(s: S) -> u8 {\n    match s {\n        S { f: ForkName::Gloas } => 1,\n        A { .. } => 0,\n    }\n}\n"),
        ("renamed-ok", "use Result::Ok as Good;\npub fn f(r: Result<ForkName, ()>) -> u8 {\n    match r {\n        Ok(ForkName::Gloas) => 1,\n        Good(_) => 2,\n        Err(_) => 0,\n    }\n}\n"),
        ("paren-or", "pub fn f(r: Result<ForkName, ()>) -> u8 {\n    match r {\n        (Ok(ForkName::Fulu) | Ok(_)) => 1,\n        Err(_) => 0,\n    }\n}\n"),
        ("ref-paren-or", "pub fn f(o: &Option<ForkName>) -> u8 {\n    match o {\n        &(Some(ForkName::Fulu) | Some(_)) => 1,\n        &None => 0,\n    }\n}\n"),
        ("at-paren-or", "pub fn f(r: Result<ForkName, ()>) -> u8 {\n    match r {\n        v @ (Ok(ForkName::Fulu) | Ok(_)) => { let _ = v; 1 }\n        Err(_) => 0,\n    }\n}\n"),
        ("tuple-or", "pub fn f(r: Result<ForkName, ()>) -> u8 {\n    match (r, 0u8) {\n        (Ok(ForkName::Fulu) | Ok(_), _x) => 1,\n        (Err(_), _x) => 0,\n    }\n}\n"),
    ];
    for (name, body) in wrappers {
        let src = format!("#![allow(unreachable_patterns)]\n{}", fork_enum_prog(body));
        assert_eq!(
            assert_hits(name, &src, Class::MatchForkName, 1)[0].wildcard,
            Some(true),
            "{name}"
        );
    }
}

#[test]
fn self_path_of_another_enum_is_not_class_three() {
    let src = fork_enum_prog("#[derive(Clone, Copy)]\npub enum Mode { A, B }\nimpl Mode {\n    pub fn f(self) -> u8 {\n        match self {\n            Self::A => 1,\n            Self::B => 2,\n        }\n    }\n}\n");
    assert_hits("self-other-enum", &src, Class::MatchForkName, 0);
    assert!(
        fork_variants().contains("Gloas") && fork_variants().len() >= 8,
        "{:?}",
        fork_variants()
    );
}

/// `(class 3 hits, class 4 hits)` of `body` after the `ForkName` enum.
fn site_hits(name: &str, body: &str) -> (Vec<Hit>, Vec<Hit>) {
    let src = fork_enum_prog(body);
    assert_rustc_lib_accepts(name, &src);
    let hits = scan_source("crates/t/src/x.rs", &src);
    (class_hits(&hits, Class::MatchForkName), class_hits(&hits, Class::StringDispatch))
}

#[test]
fn each_comparison_form_with_a_fork_path_is_class_one() {
    let cases = [
        ("order-crate-path", "fork >= crate::ForkName::Gloas", 1),
        ("order-qself", "fork >= <ForkName>::Gloas", 1),
        ("order-left", "ForkName::Gloas <= fork", 1),
        ("order-left-qself", "<ForkName>::Gloas <= fork", 1),
        ("order-gt", "fork > ForkName::Fulu", 1),
        ("order-lt", "fork < ForkName::Gloas", 1),
        ("order-raw", "fork >= r#ForkName::Gloas", 1),
        ("order-ref", "&fork >= &ForkName::Gloas", 1),
        ("order-macro", "{ assert!(fork < ForkName::Gloas); true }", 1),
        ("equal", "fork == ForkName::Gloas", 1),
        ("equal-left", "ForkName::Gloas == fork", 1),
        ("not-equal", "fork != ForkName::Gloas", 1),
        ("not-equal-left", "ForkName::Gloas != fork", 1),
        ("assignment", "{ let other = ForkName::Gloas; fork == other }", 0),
        ("equal-value", "{ let other = fork; fork == other }", 0),
        ("order-generics", "{ let v: Vec<ForkName> = Vec::<ForkName>::new(); v.len() > 1 }", 0),
        ("order-value", "Some(<ForkName>::Gloas).is_some() && 1 < 2", 0),
    ];
    for (name, expr, n) in cases {
        let src = fork_enum_prog(&format!("pub fn f(fork: ForkName) -> bool {{\n    {expr}\n}}\n"));
        assert_hits(name, &src, Class::GeForkName, n);
    }
}

#[test]
fn a_fork_that_moves_to_another_arm_changes_the_fingerprint() {
    let path = "crates/vc/eth-types/src/block.rs";
    let src = std::fs::read_to_string(workspace_root().join(path)).expect("read block.rs");
    let rows: Vec<Inv> = INVENTORY.iter().copied().filter(|r| r.path == path).collect();
    let at = src.find("fn expected_kzg_proof_count").expect("expected_kzg_proof_count");
    let moved = src[at..].replacen("ForkName::Fulu =>", "ForkName::Fulu | ForkName::Gloas =>", 1);
    let moved = format!("{}{moved}", &src[..at]);
    assert_ne!(moved, src, "the Fulu arm is gone");
    let err = reconcile(&scan_source(path, &moved), &rows).unwrap_err();
    assert!(err.contains("expected_kzg_proof_count"), "{err}");

    let digest = |arms: &str| {
        let body =
            format!("pub fn f(fork: ForkName) -> u8 {{\n    match fork {{\n{arms}\n    }}\n}}\n");
        site_hits("digest", &body).0.remove(0).fp
    };
    let plain = digest("ForkName::Fulu => 1,\nForkName::Gloas => 2,");
    assert_eq!(plain, digest("ForkName::Fulu  /* c */ => { 3 }\nForkName :: Gloas => 4"), "layout");
    assert_ne!(plain, digest("ForkName::Gloas => 1,\nForkName::Fulu => 2,"), "swapped arms");
    let guarded = |guard: &str| {
        digest(&format!("ForkName::Fulu => 1,\nForkName::Gloas if {guard} => 2,\n_ => 3,"))
    };
    assert_ne!(guarded("fork == ForkName::Gloas"), guarded("fork != ForkName::Gloas"), "guard");
}

#[test]
fn a_match_whose_patterns_come_from_the_macro_caller_fails_closed() {
    let site = |arm: &str| {
        format!("#[macro_export]\nmacro_rules! pick {{\n    ($e:expr, $p:pat) => {{\n        match $e {{\n            {arm} => 1,\n            _ => 0,\n        }}\n    }};\n}}\n")
    };
    let inner =
        "#[macro_export]\nmacro_rules! is {\n    ($e:expr, $p:pat) => { matches!($e, $p) };\n}\n"
            .to_string();
    for (name, src, n) in [
        ("macro-pattern", site("$p"), 1),
        ("macro-pattern-some", site("Some($p)"), 1),
        ("macro-matches", inner, 1),
        ("macro-scrutinee-only", site("0").replace(", $p:pat", ""), 0),
    ] {
        assert!(!src.contains("ForkName"), "{name}");
        for hit in assert_hits(name, &src, Class::MatchForkName, n) {
            assert!(hit.resolve_error.is_some(), "{name}: {hit:?}");
        }
    }
}

#[test]
fn matches_macro_and_string_scrutinee_are_sites() {
    let (three, _) = site_hits(
        "matches-fork",
        "pub fn f(fork: ForkName) -> bool {\n    matches!(fork, ForkName::Gloas)\n}\n",
    );
    assert_eq!(three.len(), 1, "{three:?}");
    let string = |op: &str| {
        format!("pub fn f(s: &str) -> u8 {{\n    match s {op} \"gloas\" {{\n        true => 1,\n        false => 0,\n    }}\n}}\n")
    };
    for op in ["==", "!="] {
        let (_, four) = site_hits("scrutinee-string", &string(op));
        assert_eq!(four.len(), 1, "{op}: {four:?}");
    }
    let (_, four) = site_hits("scrutinee-argument", "pub fn f() -> u8 {\n    match \"gloas\".len() {\n        5 => 1,\n        _ => 0,\n    }\n}\n");
    assert!(four.is_empty(), "a string argument is not a dispatch: {four:?}");
}

#[test]
fn generic_alias_paths_are_class_three() {
    for (name, path) in
        [("alias-turbofish", "Id::<ForkName>::Gloas"), ("alias-qself", "<Id<ForkName>>::Gloas")]
    {
        let body = format!("pub type Id<T> = T;\npub fn f(x: ForkName) -> u8 {{\n    match x {{\n        {path} => 1,\n        _ => 0,\n    }}\n}}\n");
        let (three, _) = site_hits(name, &body);
        assert_eq!(three.len(), 1, "{name}: {three:?}");
    }
}

#[test]
fn a_catch_all_split_by_a_second_element_is_a_wildcard() {
    let f = |ty: &str, arms: &str| {
        format!("pub fn f(x: {ty}) -> u8 {{\n    match x {{\n{arms}\n    }}\n}}\n")
    };
    let pair = "(ForkName, bool)";
    let result = "(ForkName, Result<u8, u8>)";
    for (name, body, wildcard) in [
        ("split-bool", f(pair, "(ForkName::Fulu, _) => 1,\n(_, true) => 2,\n(_, false) => 3,"), true),
        ("split-result", f(result, "(ForkName::Fulu, _) => 1,\n(_, Ok(_)) => 2,\n(_, Err(_)) => 3,"), true),
        ("split-named", f(pair, "(ForkName::Fulu, _) => 1,\n(ForkName::Gloas, true) => 2,\n(ForkName::Gloas, false) => 3,"), false),
    ] {
        let (three, _) = site_hits(name, &body);
        assert_eq!(three.len(), 1, "{name}: {three:?}");
        assert_eq!(three[0].wildcard, Some(wildcard), "{name}");
    }
}

#[test]
fn hidden_fork_types_fail_the_alias_gate() {
    let cases = [
        ("hide-matches", "#[allow(unused)]\nuse core::matches as m;\n"),
        ("hide-ok", "#[allow(unused)]\nuse Result::Ok as Good;\n"),
        ("hide-macro-type", "macro_rules! c {\n    ($t:ty) => { pub type F = $t; };\n}\nc!(ForkName);\n"),
        ("hide-macro-use", "pub mod n {\n    macro_rules! c {\n        ($i:ident) => { pub use crate::$i as F; };\n    }\n    c!(ForkName);\n}\n"),
        ("hide-type-macro", "macro_rules! fk {\n    () => { ForkName };\n}\npub const fn last() -> ForkName {\n    ForkName::Gloas\n}\npub const G: fk!() = last();\n"),
        ("hide-default", "pub trait Tr {\n    type I;\n}\npub struct H<T = ForkName>(pub T);\n"),
        ("hide-value", "pub struct W(pub ForkName);\npub const G: W = W(ForkName::Gloas);\n"),
        ("hide-repeat", "macro_rules! m {\n    ($($n:tt)*) => { impl ForkName { pub const $($n)*: Self = Self::Gloas; } };\n}\nm!(LAST);\n"),
        ("hide-colon", "macro_rules! m {\n    ($n:ident $c:tt) => { impl ForkName { pub const $n $c Self = Self::Gloas; } };\n}\nm!(LAST :);\n"),
        ("hide-whole", "macro_rules! m {\n    ($($d:tt)*) => { impl ForkName { pub const $($d)* = Self::Gloas; } };\n}\nm!(LAST: Self);\n"),
        ("hide-keyword", "macro_rules! m {\n    ($k:tt) => { impl ForkName { pub $k LAST: Self = Self::Gloas; } };\n}\nm!(const);\n"),
    ];
    for (name, body) in cases {
        let src = fork_enum_prog(body);
        assert_rustc_lib_accepts(name, &src);
        assert!(!fork_name_aliases(&src).is_empty(), "{name}");
    }
    let lazy = "lazy_static! { pub static ref LAST: ForkName = ForkName::Gloas; }\n";
    assert!(!fork_name_aliases(&fork_enum_prog(lazy)).is_empty(), "lazy_static");
    let clean = [
        ("clean-shl", "pub const N: [u8; 1 << 2] = [0; 4];\npub fn z(_: ForkName) {}\n"),
        ("clean-shr", "pub static N: [u8; 8 >> 1] = [0; 4];\npub fn z(_: ForkName) {}\n"),
        ("clean-crate-use", "pub mod n {\n    pub struct X;\n}\n#[macro_export]\nmacro_rules! u {\n    () => { use $crate::n::X; };\n}\n"),
        ("clean-macro-const", "macro_rules! m {\n    ($n:ident) => { pub const $n: u8 = 1; };\n}\nm!(ONE);\n"),
    ];
    for (name, body) in clean {
        let src = fork_enum_prog(body);
        assert_rustc_lib_accepts(name, &src);
        assert!(fork_name_aliases(&src).is_empty(), "{name}: {:?}", fork_name_aliases(&src));
    }
}

#[test]
fn a_tuple_column_is_a_catch_all_only_where_it_names_a_fork() {
    let f = |ty: &str, arms: &str| {
        format!("pub fn f(x: {ty}) -> u8 {{\n    match x {{\n{arms}\n    }}\n}}\n")
    };
    let pair = "(ForkName, bool)";
    let result = "(Result<ForkName, u8>, bool)";
    let mut bad = Vec::new();
    for (name, body, wildcard) in [
        ("column-err", f(result, "(Ok(ForkName::Fulu), _) => 1,\n(Ok(ForkName::Gloas), _) => 2,\n(Err(_), _) => 0,"), false),
        ("column-err-split", f(result, "(Ok(ForkName::Fulu), _) => 1,\n(Ok(ForkName::Gloas), _) => 2,\n(Err(_), true) => 0,\n(Err(_), false) => 3,"), false),
        ("column-ok-split", f(result, "(Ok(ForkName::Fulu), _) => 1,\n(Ok(_), true) => 2,\n(Ok(_), false) => 4,\n(Err(_), _) => 0,"), true),
        ("column-or", f(pair, "(ForkName::Fulu, _) => 1,\n(ForkName::Gloas | _, true) => 2,\n(ForkName::Gloas | _, false) => 3,"), true),
        ("column-binding", f(pair, "(ForkName::Fulu, _) => 1,\n_x @ (_, true) => 2,\n_y @ (_, false) => 3,"), true),
        ("column-rest", f("(u8, ForkName, bool)", "(_, ForkName::Fulu, _) => 1,\n(.., true) => 2,\n(.., false) => 3,"), true),
    ] {
        let (three, _) = site_hits(name, &body);
        if three.len() != 1 || three[0].wildcard != Some(wildcard) { bad.push(format!("{name}: {three:?}")); }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn a_const_value_is_a_finding_only_if_it_carries_a_fork() {
    let count = "impl ForkName {\n    pub const COUNT: usize = 2;\n    pub const fn id(self) -> u8 {\n        self as u8\n    }\n}\n";
    let mut bad = Vec::new();
    for (name, body, found) in [
        ("value-count", "pub const N: usize = ForkName::COUNT;\n", false),
        ("value-array", "pub const ARR: [u8; ForkName::COUNT] = [0; ForkName::COUNT];\n", false),
        ("value-assert", "const _: () = assert!(ForkName::COUNT == 2);\n", false),
        ("value-assert-variant", "const _: () = assert!(ForkName::Gloas as u8 == 1);\n", false),
        ("value-id", "pub const GLOAS_ID: u8 = ForkName::Gloas.id();\n", false),
        ("value-cast", "pub type Epoch = u64;\npub const GLOAS: Epoch = ForkName::Gloas as u64;\n", false),
        ("value-trait", "pub struct W(pub ForkName);\npub trait T {\n    const G: W = W(ForkName::Gloas);\n}\nimpl T for () {}\n", true),
        ("value-self", "pub struct W(pub ForkName);\nimpl ForkName {\n    pub const G: W = W(Self::Gloas);\n}\n", true),
        ("value-keyword-name", "macro_rules! m {\n    ($k:tt, $n:ident) => { impl ForkName { pub $k $n: Self = Self::Gloas; } };\n}\nm!(const, LAST);\n", true),
        ("value-type-repeat", "macro_rules! m {\n    ($($t:tt)*) => { pub type $($t)* = ForkName; };\n}\nm!(F);\n", true),
    ] {
        let src = fork_enum_prog(&format!("{count}{body}"));
        assert_rustc_lib_accepts(name, &src);
        let got = fork_name_aliases(&src);
        if got.is_empty() == found { bad.push(format!("{name}: {got:?}")); }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn syn_reads_the_arms_of_a_match_in_a_macro() {
    let m = |args: &str, body: &str| {
        format!("#[macro_export]\nmacro_rules! m {{\n    ({args}) => {{ {body} }};\n}}\n")
    };
    let mut bad = Vec::new();
    for (name, args, body, call, n) in [
        ("macro-tuple", "$a:expr, $b:expr", "matches!(($a, $b), (0, 1))", "m!(0, 1)", 0),
        ("macro-call", "$y:expr", "matches!(Some::<(u8, u8)>((1, $y)), Some(_))", "m!(1)", 0),
        ("macro-block-scrutinee", "$e:expr", "match { $e } { 0 => 1, _ => 0 } == 1", "m!(0)", 0),
        (
            "macro-body",
            "$e:expr, $($s:stmt)*",
            "match $e { 0 => { $($s;)* 1 } _ => 0 } == 1",
            "m!(0, let _a = 1)",
            0,
        ),
        (
            "macro-if-scrutinee",
            "$e:expr, $p:pat",
            "match if true { 0 } else { $e } { $p => 1, _ => 0 } == 1",
            "m!(0, 5)",
            1,
        ),
        ("macro-string", "$e:expr", "match $e { \"a\" => 1, _ => 0 } == 1", "m!(\"b\")", 0),
        ("macro-char", "$e:expr", "match $e { 'a' | '\\'' => 1, _ => 0 } == 1", "m!('b')", 0),
        ("macro-matches-string", "$e:expr", "matches!($e, \"a\" | r#\"b\"#)", "m!(\"b\")", 0),
        (
            "macro-string-body",
            "$e:expr",
            "match $e { 0 => \"x, $p {\", _ => \"\" } == \"\"",
            "m!(0)",
            0,
        ),
        ("macro-comment", "$e:expr", "match $e { 0 /* $p */ => 1, _ => 0 } == 1", "m!(0)", 0),
        (
            "macro-lifetime",
            "$e:expr",
            "match $e { 0 => 'a: loop { break 'a 1 }, _ => 0 } == 1",
            "m!(0)",
            0,
        ),
        (
            "macro-unsafe-arm",
            "$e:expr, $p:pat",
            "match $e { 0 => unsafe { 1 } $p => 2, _ => 0 } == 1",
            "m!(0, 5)",
            1,
        ),
        (
            "macro-repeat",
            "$e:expr, $($p:pat => $r:expr),*",
            "match $e { $($p => $r,)* _ => 0 } == 1",
            "m!(0, 5 => 1)",
            1,
        ),
        ("macro-matches-pattern", "$e:expr, $p:pat", "matches!(($e, 1), ($p, _))", "m!(0, 5)", 1),
    ] {
        let src = format!("#![allow(unused)]\n{}pub fn f() -> bool {{ {call} }}\n", m(args, body));
        assert_rustc_lib_accepts(name, &src);
        let hits = class_hits(&scan_source("crates/t/src/x.rs", &src), Class::MatchForkName);
        if hits.len() != n {
            bad.push(format!("{name}: want {n}, got {}", hits.len()));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let named =
        "pub fn f(x: u8) -> u8 {\n    match x {\n        metavar_x => metavar_x,\n    }\n}\n";
    assert_hits("metavar-name", named, Class::MatchForkName, 0);
    let plus = "pub fn f(e: u8, x: u8) -> u8 {\n    match e { 0 => { 1 } + x, _ => 0 }\n}\n";
    let err = rustc_lib("block-plus", plus).expect_err("a block arm body ends at its brace");
    assert!(err.contains("expected pattern, found `+`"), "{err}");
}

#[test]
fn shifts_and_fork_counts_are_not_orderings() {
    let count = "impl ForkName {\n    pub const COUNT: usize = 2;\n}\n";
    let mut bad = Vec::new();
    for (name, expr) in [
        ("shl", "1 << ForkName::COUNT"),
        ("shl-left", "ForkName::COUNT << 1"),
        ("shr", "x >> ForkName::COUNT"),
        ("shl-variant", "1 << ForkName::Gloas as usize"),
        ("shr-variant", "x >> ForkName::Gloas as usize"),
        ("shl-assign", "{ let mut y = x; y <<= ForkName::Gloas as usize; y }"),
        ("count-lt", "usize::from(x < ForkName::COUNT)"),
    ] {
        let src = fork_enum_prog(&format!(
            "{count}pub fn f(x: usize) -> usize {{\n    let _ = x;\n    {expr}\n}}\n"
        ));
        assert_rustc_lib_accepts(name, &src);
        let hits = class_hits(&scan_source("crates/t/src/x.rs", &src), Class::GeForkName);
        if !hits.is_empty() {
            bad.push(format!("{name}: {hits:?}"));
        }
    }
    if std::panic::catch_unwind(|| scan_source("crates/t/src/x.rs", ">::X < y")).is_err() {
        bad.push("broken stream panics".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------
// #781: operand shapes, class 2/5 tokens, lexer trust, walk and doc parser
// ---------------------------------------------------------------------------

const ORD_FORK_PROG: &str =
    "#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\npub enum ForkName { Fulu, Gloas }\n";

#[test]
fn self_and_method_comparisons_are_class_one() {
    for (name, expr, n) in [
        ("self-ge", "self >= Self::Gloas", 1),
        ("self-eq", "self == Self::Fulu", 1),
        ("self-left", "Self::Gloas <= self", 1),
        ("self-method", "self.ge(&Self::Gloas)", 1),
        ("self-method-mut", "self.eq(&mut Self::Fulu)", 1),
        ("self-count", "self as usize >= Self::COUNT", 0),
    ] {
        let src = format!(
            "{ORD_FORK_PROG}impl ForkName {{\n    pub const COUNT: usize = 2;\n    pub fn f(self) -> bool {{\n        {expr}\n    }}\n}}\n"
        );
        assert_hits(name, &src, Class::GeForkName, n);
    }
    for (name, expr, n) in [
        ("method-ge", "fork.ge(&ForkName::Gloas)", 1),
        ("method-receiver", "ForkName::Gloas.le(&fork)", 1),
        ("method-cmp", "fork.cmp(&ForkName::Gloas).is_ge()", 1),
        ("method-partial", "fork.partial_cmp(&crate::ForkName::Gloas).is_some()", 1),
        ("method-qself", "fork.eq(&<ForkName>::Fulu)", 1),
        ("method-value", "fork.ge(&fork)", 0),
        ("method-mut", "fork.ge(&mut ForkName::Gloas)", 1),
        ("path-call", "PartialOrd::ge(&fork, &ForkName::Gloas)", 1),
        ("path-cmp", "Ord::cmp(&ForkName::Gloas, &fork).is_le()", 1),
        ("path-qself", "<ForkName as PartialEq>::eq(&fork, &ForkName::Fulu)", 1),
        ("path-value", "PartialOrd::ge(&fork, &fork)", 0),
        ("method-other", "{ let m = fork.max(ForkName::Gloas); m.ge(&fork) }", 0),
    ] {
        let src = format!("{ORD_FORK_PROG}pub fn f(fork: ForkName) -> bool {{\n    {expr}\n}}\n");
        assert_hits(name, &src, Class::GeForkName, n);
    }
    let other = "#[derive(Clone, Copy, PartialEq)]\npub enum Layout { Gloas }\nimpl Layout {\n    pub fn f(self) -> bool {\n        self == Self::Gloas\n    }\n}\n";
    assert_hits("self-no-fork-name", other, Class::GeForkName, 0);
}

#[test]
fn macro_comparison_on_a_metavariable_is_class_one() {
    for (name, body, n) in [
        ("ge", "$a >= $b", 1),
        ("le-right", "ForkName::Fulu <= $b", 1),
        ("field", "$a.clone() == $b", 1),
        ("paren", "($a) != ForkName::Gloas", 1),
        ("ref", "*&$a > *&$b", 1),
        ("method", "$a.ge(&$b)", 1),
        ("cmp", "$a.cmp(&$b).is_ge()", 1),
        ("no-compare", "{ let _ = ($a, $b); true }", 0),
        ("lt-after-metavar", "$a < $b", 1),
        ("lt-lower", "{ let x = $a; x < $b }", 1),
        ("gt-pair", "$a < $b && $b > $a", 2),
        ("method-receiver", "$a.clone() > ForkName::Fulu.min($b)", 1),
        ("qself-generic", "{ let _ = <$t as Clone>::clone; true }", 0),
        ("qself-after-if", "if <$t as Clone>::clone(&$a) == $b { true } else { false }", 1),
        ("turbofish", "{ let _ = Vec::<$t>::new; true }", 0),
        ("type-generic", "{ let _: Option<$t> = Some($a); true }", 0),
        ("call-arg", "stringify!($a) == \"fork\"", 0),
        ("fn-arg", "core::convert::identity($a) == ForkName::Fulu", 1),
        ("left-only", "{ let x = $b; $a.clone() > x }", 1),
        ("left-paren", "{ let x = $b; ($a) != x }", 1),
        (
            "left-call-arg",
            "{ const F: ForkName = ForkName::Fulu; core::convert::identity($a) == F }",
            0,
        ),
        ("local-binding", "{ let (a, b) = ($a, $b); a >= b }", 1),
        ("capital-binding", "{ #[allow(non_snake_case)] let (A, B) = ($a, $b); A >= B }", 1),
        (
            "capital-const",
            "{ const A: ForkName = ForkName::Fulu; const B: ForkName = ForkName::Fulu; A >= B }",
            0,
        ),
        ("block", "{ $a } >= { $b }", 1),
        ("block-left", "{ const F: ForkName = ForkName::Fulu; let r = { $a } >= F; r }", 1),
        ("block-right", "{ const F: ForkName = ForkName::Fulu; F <= { $a } }", 1),
        ("block-let", "{ let a = $a; a } >= { let b = $b; b }", 1),
        ("arm-paren", "match $a { ForkName::Fulu => (1 - 1) < (2 - 1), _ => false }", 0),
        (
            "typed-ref-pair",
            "{ #[allow(non_snake_case)] let F = &$a; let p = (F < &$b, F > &$b); p.0 }",
            2,
        ),
        ("group-in-generic", "{ const G: bool = true; G < ($a > $b) }", 2),
        ("typed-pair", "{ #[allow(non_snake_case)] let F = $a; let p = (F < $b, $b > F); p.0 }", 2),
        ("mut-arg", "{ const F: ForkName = ForkName::Fulu; F.le(&mut $b) }", 1),
        ("path-call", "{ const F: ForkName = ForkName::Fulu; PartialOrd::ge(&F, &$b) }", 1),
        (
            "item-generic",
            "{ fn same<T: PartialEq>(_: T) -> bool { true } same::<ForkName>($a) }",
            0,
        ),
        ("lower-pair", "{ let x = $a; let p = (x < $b, $b > x); p.0 }", 2),
        ("crate-path", "$crate::ForkName::Fulu.clone() == $crate::ForkName::Fulu", 1),
    ] {
        let src = format!(
            "{ORD_FORK_PROG}macro_rules! at_least {{\n    ($a:expr, $b:expr, $t:ty) => {{\n        {body}\n    }};\n}}\npub fn f(fork: ForkName) -> bool {{\n    at_least!(fork, ForkName::Gloas, ForkName)\n}}\n"
        );
        let hits = assert_hits(name, &src, Class::GeForkName, n);
        if let [hit] = hits.as_slice() {
            assert_eq!(hit.item, "macro_rules!at_least", "{name}: {hit:?}");
            assert!(hit.resolve_error.is_none(), "{name}: {hit:?}");
        }
    }
    let index = format!("{ORD_FORK_PROG}const F: ForkName = ForkName::Fulu;\nmacro_rules! first_at_least {{\n    ($a:expr) => {{\n        $a[0] >= F\n    }};\n}}\npub fn f(fork: ForkName) -> bool {{\n    first_at_least!([fork])\n}}\n");
    assert_hits("index", &index, Class::GeForkName, 1);
    let sized = "macro_rules! sized {\n    ($a:expr, $b:expr) => {\n        Vec::<[u8; ($a > $b) as usize]>::new().is_empty()\n    };\n}\npub fn f() -> bool {\n    sized!(2, 1)\n}\n";
    assert_hits("comparison-in-a-generic-group", sized, Class::GeForkName, 1);
    let turbofish = format!("{ORD_FORK_PROG}pub trait Conv: Sized {{\n    fn conv<T: From<Self>>(self) -> T {{\n        T::from(self)\n    }}\n}}\nimpl<X> Conv for X {{}}\nconst F: ForkName = ForkName::Fulu;\nmacro_rules! m {{\n    ($a:expr) => {{\n        $a.conv::<ForkName>() >= F\n    }};\n}}\npub fn f(fork: ForkName) -> bool {{\n    m!(fork)\n}}\n");
    assert_hits("turbofish-method", &turbofish, Class::GeForkName, 1);
    let crate_only = "macro_rules! m {\n    () => {\n        $crate::X >= 1\n    };\n}\npub const X: u8 = 2;\npub fn f() -> bool {\n    m!()\n}\n";
    assert_hits("crate-only", crate_only, Class::GeForkName, 0);
    let hit = &assert_hits("ge", &format!("{ORD_FORK_PROG}macro_rules! at_least {{\n    ($a:expr, $b:expr) => {{\n        $a >= $b\n    }};\n}}\npub fn f(fork: ForkName) -> bool {{\n    at_least!(fork, ForkName::Gloas)\n}}\n"), Class::GeForkName, 1)[0];
    let row = inv(
        "crates/t/src/x.rs",
        "macro_rules!at_least",
        Class::GeForkName,
        false,
        "$a >= $b",
        Verdict::InheritIntentionally,
        "781",
    );
    reconcile(std::slice::from_ref(hit), &[row]).expect("an inventory row covers the macro");
    assert!(reconcile(std::slice::from_ref(hit), &[]).is_err(), "no row fails the gate");
}

#[test]
fn uncertain_file_reads_comparisons_and_loads_in_every_view() {
    for (name, code) in [
        ("operator", "fork < ForkName::Gloas"),
        ("method", "fork.ge(&ForkName::Gloas)"),
        ("path-call", "PartialOrd::ge(&fork, &ForkName::Gloas)"),
        ("macro", "macro_rules! m { ($a:expr) => { $a < 1 }; }"),
    ] {
        let src = format!("fn f() {{\n    let _ = \"{code}\";\n}}\n\\\n");
        assert!(lex_file(&src).uncertain, "{name}");
        let hits = class_hits(&scan_source("crates/t/src/x.rs", &src), Class::GeForkName);
        assert_eq!(hits.len(), 1, "{name}: {hits:?}");
        assert!(hits[0].resolve_error.is_some(), "{name}: {hits:?}");
    }
    for src in ["fn f() {}\n/*\ns.index = \"0\";\n", "fn f() {}\n\\\n// s.index = \"0\";\n"] {
        assert!(lex_file(src).uncertain, "{src}");
        let hits = class_hits(&scan_source("crates/t/src/x.rs", src), Class::IndexZero);
        assert_eq!(hits.len(), 1, "{src}: {hits:?}");
        assert!(hits[0].resolve_error.is_some(), "{src}: {hits:?}");
    }
    let lib = "fn f() {\n    let _ = \"include!(\\\"hidden.inc\\\")\";\n}\n\\\n";
    let hidden = "pub fn g(f: ForkName) -> bool { f >= ForkName::Gloas }\n";
    let repo = rvc_architecture_tests::FixtureRepo::new(&[
        ("crates/a/src/lib.rs", lib),
        ("crates/a/src/hidden.inc", hidden),
    ]);
    let err = scan_tree(repo.root()).err().expect("a load in an uncertain file fails the walk");
    assert!(err.contains("crates/a/src/lib.rs: loads None"), "{err}");
}

#[test]
fn alias_gate_reads_each_loaded_file() {
    let repo = rvc_architecture_tests::FixtureRepo::new(&[
        ("crates/a/src/lib.rs", "include!(\"alias.inc\");\n"),
        ("crates/a/src/alias.inc", "use crate::ForkName::*;\n"),
    ]);
    let (_, errors) = alias_gate_of_tree(repo.root()).unwrap_or_else(|e| panic!("{e}"));
    assert!(errors.iter().any(|e| e.starts_with("crates/a/src/alias.inc: ")), "{errors:?}");
}

#[test]
fn confusable_operand_token_fails_closed() {
    for name in ["ForkNаme", "Fоrk", "éForkName"] {
        let src = format!("fn f() -> bool {{ s >= {name}::Gloas }}\n");
        let at = src.find(">=").unwrap();
        assert!(token_ge(&src, &lex_file(&src).toks, at), "{name}: token stream");
        assert!(broken_ge(&src, at), "{name}: broken stream");
        assert_eq!(ge_count(&src), 1, "{name}");
    }
    let plain = "fn f() -> bool { s >= Other::Gloas }\n";
    assert!(!token_ge(plain, &lex_file(plain).toks, plain.find(">=").unwrap()));
}

#[test]
fn ge_matcher_needs_two_colons_after_fork_name() {
    for (tail, hit) in
        [("::Gloas", true), (" :: Gloas", true), (":Gloas", false), (" Gloas", false), ("", false)]
    {
        let src = format!("fn f() {{ m!(s >= ForkName{tail}) }}\n");
        let at = src.find(">=").unwrap();
        assert_eq!(token_ge(&src, &lex_file(&src).toks, at), hit, "token stream: {tail:?}");
        assert_eq!(broken_ge(&src, at), hit, "broken stream: {tail:?}");
    }
}

#[test]
fn comment_before_the_colons_in_a_broken_stream_is_a_hit() {
    // An uncertain file keeps a hit in a string, and only `broken_ge` reads it.
    let src = "fn f() {\n    let _ = \"s >= ForkName /* c */ ::Gloas\";\n}\n\\\n";
    let at = src.find(">=").unwrap();
    assert!(lex_file(src).uncertain, "the unknown `\\` token makes the file uncertain");
    assert!(tok_at(&lex_file(src).toks, at).is_none(), "the >= is inside a literal");
    assert!(broken_ge(src, at));
    let hits = class_hits(&scan_source("crates/t/src/e02.rs", src), Class::GeForkName);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].resolve_error.is_some(), "{:?}", hits[0]);
}

#[test]
fn lexer_trust_rules_are_pinned() {
    assert_eq!(ge_count("fn f() -> bool { x >=\u{2028}y }\n"), 1, "non-ASCII gap");
    for src in ["fn f() {}\n\\\n// x >= ForkName::Gloas\n", "fn f() {}\n/* x >= ForkName::Gloas\n"]
    {
        assert!(lex_file(src).uncertain, "{src:?}");
        assert_eq!(ge_count(src), 1, "a comment hit in an uncertain file stays: {src:?}");
    }
    let bom = "\u{feff}fn f() {}\n// x >= ForkName::Gloas\n";
    assert!(!lex_file(bom).uncertain, "the BOM shifts both masks");
    assert_eq!(ge_count(bom), 0);
}

#[test]
fn resolver_reads_the_lexer_mask() {
    let src = fork_prog("pub fn f(slot_fork: ForkName) {\n    let _ = stringify!(0'\"');\n    if slot_fork >= ForkName::Gloas {}\n    let _ = stringify!(\"'\" );\n}\n");
    assert_rustc_lib_accepts("lexer-mask", &src);
    assert!(SourceItems::parse(&src).is_err(), "the hand mask breaks on this file");
    let hit = assert_one_ge("lexer-mask", &src);
    assert_eq!(hit.item, "f");
    assert_eq!(hit.resolve_error.as_deref(), Some("lexer mask disagreed"));
}

#[test]
fn index_zero_reads_tokens_not_bytes() {
    let prog = |stmt: &str| {
        format!("pub struct C {{ pub index: u64 }}\npub struct S {{ pub index: &'static str }}\npub fn f(mut c: C, mut s: S) -> bool {{\n    {stmt}\n    c.index == 1 && s.index.is_empty()\n}}\n")
    };
    for (stmt, n) in [
        ("c.index = 0;", 1),
        ("c. index = 0;", 1),
        ("c.index = 0u64;", 1),
        ("c.index = 0x0;", 1),
        ("c.index = 0_u64;", 1),
        ("c.index = 00;", 1),
        ("c.index = 0_0;", 1),
        ("c.index = 00u64;", 1),
        ("c.index = 0o0;", 1),
        ("c.index /* c */ = 0;", 1),
        ("c.index = // c\n 0;", 1),
        ("s.index = \"0\";", 1),
        ("s.index = r\"0\";", 1),
        ("c.index = 1;", 0),
        ("c.index = 10;", 0),
        ("let _ = c.index == 0;", 0),
        ("s.index = \"00\";", 0),
    ] {
        assert_hits(stmt, &prog(stmt), Class::IndexZero, n);
    }
    let hits = assert_hits("index-ls", &prog("c.index\u{2028}= 0;"), Class::IndexZero, 1);
    assert!(hits[0].resolve_error.as_deref().unwrap_or("").contains("non-ascii"), "{hits:?}");
}

#[test]
fn entries_call_forms_are_class_five() {
    let prog = |expr: &str| {
        format!("pub struct Q;\nimpl Q {{\n    pub fn entries(&self) -> u8 {{ 0 }}\n}}\npub fn f(q: Q) -> u8 {{\n    {expr}\n}}\n")
    };
    for (expr, n) in [
        ("q.entries()", 1),
        ("Q::entries(&q)", 1),
        ("<Q>::entries(&q)", 1),
        ("q.entries /* c */ ()", 1),
        ("q . entries()", 1),
        ("{ let e = Q::entries; e(&q) }", 0),
    ] {
        assert_hits(expr, &prog(expr), Class::Entries, n);
    }
}

#[test]
fn walk_reads_every_tracked_rust_file_and_each_loaded_file() {
    let hit =
        |name: &str| format!("pub fn {name}(f: ForkName) -> bool {{ f >= ForkName::Gloas }}\n");
    let owned = [
        (
            "crates/a/src/lib.rs",
            format!(
                "{}include!(\"gen.inc\");\n#[path = \"../../../extra/b.txt\"]\nmod b;\n#[cfg_attr(all(), cfg_attr(unix, path = \"../../../extra/c.txt\"))]\nmod c;\nfn log(p: u8) {{ m!(x, path = p); }}\n",
                hit("lib_hit")
            ),
        ),
        ("crates/a/src/gen.inc", hit("inc_hit")),
        ("extra/b.txt", hit("path_hit")),
        ("extra/c.txt", hit("cfg_path_hit")),
        ("target/t.rs", hit("target_hit")),
        (".hidden/h.rs", hit("dot_hit")),
        ("scripts/s.rs", hit("script_hit")),
        ("build.rs", hit("root_hit")),
        ("foo/architecture-tests/tests/fork_hazard_inventory.rs", hit("suffix_hit")),
        (SCANNER_REL, hit("scanner_hit")),
        ("docs/note.md", hit("doc_hit")),
    ];
    let files: Vec<(&str, &str)> = owned.iter().map(|(p, s)| (*p, s.as_str())).collect();
    let repo = rvc_architecture_tests::FixtureRepo::new(&files);
    repo.write("crates/a/src/untracked.rs", &hit("untracked_hit"));
    let scan = scan_tree(repo.root()).unwrap_or_else(|e| panic!("{e}"));
    let mut items: Vec<&str> = scan.hits.iter().map(|h| h.item.as_str()).collect();
    items.sort_unstable();
    let want = [
        "cfg_path_hit",
        "dot_hit",
        "inc_hit",
        "lib_hit",
        "path_hit",
        "root_hit",
        "script_hit",
        "suffix_hit",
        "target_hit",
    ];
    assert_eq!(items, want);
    assert_eq!(scan.files, want.len());

    std::fs::remove_file(repo.root().join("scripts/s.rs")).unwrap();
    let err = scan_tree(repo.root()).err().expect("a file that does not read fails the walk");
    assert!(err.contains("scripts/s.rs"), "{err}");

    let bad = rvc_architecture_tests::FixtureRepo::new(&[(
        "crates/a/src/lib.rs",
        "include!(\"missing.rs\");\ninclude!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n",
    )]);
    let err = scan_tree(bad.root()).err().expect("an unknown load fails the walk");
    assert!(err.contains("loads Some(\"missing.rs\")"), "{err}");
    assert!(err.contains("loads None"), "{err}");

    let macro_path = rvc_architecture_tests::FixtureRepo::new(&[
        (
            "crates/a/src/lib.rs",
            "macro_rules! load { ($p:literal) => { #[path = $p] mod hidden; }; }\nload!(\"hidden.inc\");\n",
        ),
        ("crates/a/src/hidden.inc", &hit("hidden_hit")),
    ]);
    let err = scan_tree(macro_path.root()).err().expect("a non-literal path fails the walk");
    assert!(err.contains("crates/a/src/lib.rs: loads None"), "{err}");
}

#[test]
fn doc_parser_reads_every_data_row_and_checks_the_kind() {
    let table = |rows: &str| {
        format!("<!-- BEGIN INVENTORY -->\n| Site | Class | Kind | Verdict | Rationale | Issue |\n|---|---|---|---|---|---|\n{rows}<!-- END INVENTORY -->\n")
    };
    let site = "| `crates/t.rs` `Site::f` `let x = a --- b;` | 1 | — | test-only | r | — |\n";
    let rows = parse_inventory_table(&table(&site.repeat(2))).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rows.len(), 2, "a row with `Site` or `---` is a data row");
    for (kind, class, ok) in [
        ("—", 3, false),
        ("exhaustve", 3, false),
        ("_", 1, false),
        ("-", 1, false),
        ("exhaustive", 3, true),
        ("_", 4, true),
        ("—", 5, true),
    ] {
        let row = format!("| `crates/t.rs` `f` `x` | {class} | {kind} | test-only | r | — |\n");
        let got = parse_inventory_table(&table(&row));
        assert_eq!(got.is_ok(), ok, "Kind {kind} class {class}: {got:?}");
    }
    let headless = "<!-- BEGIN INVENTORY -->\n| `crates/t.rs` `f` `x` | 1 | — | test-only | r | — |\n<!-- END INVENTORY -->\n";
    assert!(parse_inventory_table(headless).is_err());
    let colons = "<!-- BEGIN INVENTORY -->\n| Site | Class | Kind | Verdict | Rationale | Issue |\n| : | : | : | : | : | : |\n<!-- END INVENTORY -->\n";
    assert!(parse_inventory_table(colons).is_err(), "a rule cell needs a `-`");
    let aligned = "<!-- BEGIN INVENTORY -->\n| Site | Class | Kind | Verdict | Rationale | Issue |\n|:--|--:|:-:|---|---|---|\n<!-- END INVENTORY -->\n";
    assert!(parse_inventory_table(aligned).is_ok());
}
