//! Integration tests for the typed `sign_aggregate_and_proof` v2 RPC.
//!
//! # SS-2/SS-3 fix (Issue 2.10a)
//!
//! The previous handler erroneously called `stage_attestation` for the aggregate
//! path, effectively treating `DOMAIN_AGGREGATE_AND_PROOF` signing roots as
//! attestation slashing watermarks.  This constituted:
//!
//! - SS-2: double-staging the inner attestation (the VC had already committed it
//!   via `sign_attestation`).
//! - SS-3: re-interpreting an `AggregateAndProof` signing root as an attestation
//!   epoch watermark, mis-attributing `DOMAIN_AGGREGATE_AND_PROOF` roots to the
//!   attestation slot column.
//!
//! The fix (D-3, Issue 2.10a) routes this handler through
//! `SigningGate::sign_aggregate_and_proof`, which is explicitly non-slashable:
//! no `stage_attestation` call is made.
//!
//! Test 1 (`test_aggregate_typed_rpc_happy_path`) now asserts that:
//! - A valid signature is returned.
//! - **NO attestation row is committed** (the SS-2/SS-3 invariant).
//!
//! Test 2 (`test_aggregate_signer_failure_does_not_persist_row`) remains
//! unchanged: signer failure still leaves no row (no regression on M-1).

use tonic::Request;

mod helpers;
use helpers::{
    make_service_with_db, make_service_with_db_unknown_key, sample_fork_info, KNOWN_PUBKEY_BYTES,
};

use eth_types::{encode_attestation_ssz, Attestation, AttestationData, Checkpoint};
use signer_server::proto::signer_v2 as sv2;
use signer_server::proto::signer_v2::signer_service_server::SignerService;

// ── helpers ───────────────────────────────────────────────────────────────────

/// Build a minimal SSZ-encoded `Attestation` for the given source/target epochs.
fn sample_aggregate_ssz(source_epoch: u64, target_epoch: u64) -> Vec<u8> {
    let att = Attestation {
        aggregation_bits: vec![0xff, 0x01],
        data: AttestationData {
            slot: target_epoch * 32,
            index: 0, // EIP-7549 zeroed
            beacon_block_root: [0x33u8; 32],
            source: Checkpoint { epoch: source_epoch, root: [0x44u8; 32] },
            target: Checkpoint { epoch: target_epoch, root: [0x55u8; 32] },
        },
        signature: vec![0xaa; 96],
    };
    encode_attestation_ssz(&att, 4)
}

fn make_aggregate_req(source_epoch: u64, target_epoch: u64) -> sv2::SignAggregateAndProofRequest {
    sv2::SignAggregateAndProofRequest {
        pubkey: KNOWN_PUBKEY_BYTES.to_vec(),
        fork_info: Some(sample_fork_info()),
        aggregator_index: 42,
        aggregate_ssz: sample_aggregate_ssz(source_epoch, target_epoch),
        selection_proof: vec![0xbb; 96],
        fork_id: 4,
    }
}

// --------------------------------------------------------------------------
// Test 1: happy path — signature returned, NO attestation row committed (SS-2/SS-3)
// --------------------------------------------------------------------------

/// SS-2/SS-3 invariant: `sign_aggregate_and_proof` must NOT commit any
/// attestation row to the slashing DB.  The `AggregateAndProof` is signed over
/// `DOMAIN_AGGREGATE_AND_PROOF` — it is NOT slashable; its inner attestation's
/// watermark was already committed by `sign_attestation`.
///
/// The previous implementation (pre-2.10a) erroneously called `stage_attestation`
/// here.  After routing through `SigningGate::sign_aggregate_and_proof` (which is
/// explicitly non-slashable), no attestation row may be committed.
#[tokio::test]
async fn test_aggregate_typed_rpc_happy_path() {
    let (svc, db_path) = make_service_with_db();

    let req = Request::new(make_aggregate_req(9, 10));

    let resp = svc.sign_aggregate_and_proof(req).await.expect("sign_aggregate_and_proof succeeded");
    assert_eq!(resp.into_inner().signature.len(), 96, "signature must be 96 bytes");

    // SS-2/SS-3 fix: NO attestation row must be committed by the aggregate path.
    // (Previously the test asserted rows.len() == 1 — that assertion was the
    //  evidence of the bug.  Flip it to assert rows.is_empty().)
    let db = slashing::SlashingDb::open(&db_path).expect("re-open db");
    let pubkey_hex = format!("0x{}", hex::encode(*KNOWN_PUBKEY_BYTES));
    let attestations = db.get_attestations(&pubkey_hex).expect("get_attestations");
    assert!(
        attestations.is_empty(),
        "sign_aggregate_and_proof must NOT commit any attestation row (SS-2/SS-3); \
         found {} row(s): {:?}",
        attestations.len(),
        attestations,
    );
}

// --------------------------------------------------------------------------
// Test 2: signer failure does NOT persist a row (A15 stage→sign→commit)
// --------------------------------------------------------------------------

// --------------------------------------------------------------------------
// Test: Electra-shaped aggregate SSZ is a client error (RF3-09), not a bad sig
// --------------------------------------------------------------------------

/// RF3-09: an Electra four-field `aggregate_ssz` must surface as
/// `invalid_argument` via `ssz_err`, never as a successful misparse or panic.
#[tokio::test]
async fn test_service_aggregate_path_returns_invalid_argument_for_electra_buffer() {
    let (svc, _db_path) = make_service_with_db();

    let req = Request::new(sv2::SignAggregateAndProofRequest {
        pubkey: KNOWN_PUBKEY_BYTES.to_vec(),
        fork_info: Some(sample_fork_info()),
        aggregator_index: 42,
        aggregate_ssz: eth_types::encode_electra_attestation_ssz(
            &crypto::test_utils::kat_electra_aggregate_and_proof().aggregate,
        )
        .unwrap(),
        selection_proof: vec![0xbb; 96],
        // fork_id 4 passes the fork checks, so only the decoder can refuse the buffer.
        fork_id: 4,
    });

    let err = svc
        .sign_aggregate_and_proof(req)
        .await
        .expect_err("Electra-shaped aggregate must be rejected");
    assert_eq!(
        err.code(),
        tonic::Code::InvalidArgument,
        "expected invalid_argument from ssz_err, got {:?} ({})",
        err.code(),
        err.message()
    );
    assert!(
        err.message().contains("SSZ decode"),
        "the decoder must refuse the buffer, got: {}",
        err.message()
    );
}

#[tokio::test]
async fn test_aggregate_signer_failure_does_not_persist_row() {
    let (svc, db_path) = make_service_with_db_unknown_key();

    let req = Request::new(make_aggregate_req(9, 10));

    let err =
        svc.sign_aggregate_and_proof(req).await.expect_err("sign should fail for unknown key");
    assert_eq!(err.code(), tonic::Code::NotFound, "unknown key must return NotFound");

    // No row regardless (gate is non-slashable for aggregate).
    let db = slashing::SlashingDb::open(&db_path).expect("re-open db");
    let pubkey_hex = format!("0x{}", hex::encode(*KNOWN_PUBKEY_BYTES));
    let attestations = db.get_attestations(&pubkey_hex).expect("get_attestations");
    assert!(
        attestations.is_empty(),
        "sign_aggregate_and_proof failure must not commit any attestation row"
    );
}

#[tokio::test]
async fn selection_proof_signs_the_known_answer_and_stages_no_row() {
    let (svc, db_path) = make_service_with_db();
    let response = svc
        .sign_selection_proof(Request::new(sv2::SignSelectionProofRequest {
            pubkey: KNOWN_PUBKEY_BYTES.to_vec(),
            fork_info: Some(sv2::ForkInfo {
                previous_version: vec![0; 4],
                current_version: vec![0; 4],
                epoch: 0,
                genesis_validators_root: vec![0xaa; 32],
            }),
            slot: 100,
        }))
        .await
        .expect("sign_selection_proof");

    let signature = crypto::Signature::from_bytes(&response.into_inner().signature).unwrap();
    let pubkey = crypto::PublicKey::from_bytes(&*KNOWN_PUBKEY_BYTES).unwrap();
    signature
        .verify(&pubkey, &crypto::test_utils::KAT_SELECTION_PROOF_SIGNING_ROOT_PHASE0)
        .expect("DOMAIN_SELECTION_PROOF over the slot");

    let db = slashing::SlashingDb::open(&db_path).expect("re-open db");
    let pubkey_hex = format!("0x{}", hex::encode(*KNOWN_PUBKEY_BYTES));
    assert!(db.get_attestations(&pubkey_hex).expect("get_attestations").is_empty());
}

// --------------------------------------------------------------------------
// SignElectraAggregateAndProof (#1288)
// --------------------------------------------------------------------------

fn kat_fork_info(version: u8) -> sv2::ForkInfo {
    sv2::ForkInfo {
        previous_version: vec![version - 1, 0, 0, 0],
        current_version: vec![version, 0, 0, 0],
        epoch: 0,
        genesis_validators_root: vec![0xaa; 32],
    }
}

fn electra_aggregate_req(fork_id: u32) -> sv2::SignElectraAggregateAndProofRequest {
    let agg = crypto::test_utils::kat_electra_aggregate_and_proof();
    sv2::SignElectraAggregateAndProofRequest {
        pubkey: KNOWN_PUBKEY_BYTES.to_vec(),
        fork_info: Some(kat_fork_info(fork_id as u8)),
        aggregator_index: agg.aggregator_index,
        aggregate_ssz: eth_types::encode_electra_attestation_ssz(&agg.aggregate).unwrap(),
        selection_proof: agg.selection_proof,
        fork_id,
    }
}

fn assert_no_attestation_row(db_path: &std::path::Path) {
    let db = slashing::SlashingDb::open(db_path).expect("re-open db");
    let pubkey_hex = format!("0x{}", hex::encode(*KNOWN_PUBKEY_BYTES));
    assert!(db.get_attestations(&pubkey_hex).expect("get_attestations").is_empty());
}

#[tokio::test]
async fn electra_aggregate_signs_the_known_answer_and_stages_no_row() {
    let pubkey = crypto::PublicKey::from_bytes(&*KNOWN_PUBKEY_BYTES).unwrap();
    for (fork_id, kat) in [
        (5, crypto::test_utils::KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT),
        (6, crypto::test_utils::KAT_ELECTRA_AGGREGATE_AND_PROOF_SIGNING_ROOT_FULU),
    ] {
        let (svc, db_path) = make_service_with_db();
        let response = svc
            .sign_electra_aggregate_and_proof(Request::new(electra_aggregate_req(fork_id)))
            .await
            .unwrap_or_else(|e| panic!("fork_id {fork_id}: {e}"));
        let signature = crypto::Signature::from_bytes(&response.into_inner().signature).unwrap();
        signature
            .verify(&pubkey, &kat)
            .unwrap_or_else(|e| panic!("fork_id {fork_id}: not the Electra aggregate root: {e}"));
        assert_no_attestation_row(&db_path);
    }
}

#[tokio::test]
async fn electra_aggregate_rpc_refuses_other_forks() {
    let (svc, _db_path) = make_service_with_db();
    for fork_id in [0, 4, 7, 99] {
        let mut req = electra_aggregate_req(5);
        req.fork_id = fork_id;
        let err = svc
            .sign_electra_aggregate_and_proof(Request::new(req))
            .await
            .expect_err("only Electra and Fulu use this RPC");
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "fork_id {fork_id}: {err}");
        assert!(err.message().contains("fork_id"), "fork_id {fork_id}: {}", err.message());
    }
}

#[tokio::test]
async fn electra_aggregate_rpc_refuses_invalid_fields() {
    let (svc, db_path) = make_service_with_db();
    let mut legacy_layout = electra_aggregate_req(5);
    legacy_layout.aggregate_ssz = sample_aggregate_ssz(49, 50);
    let mut short_proof = electra_aggregate_req(5);
    short_proof.selection_proof = vec![0xbb; 95];
    let mut no_fork_info = electra_aggregate_req(5);
    no_fork_info.fork_info = None;
    let mut short_pubkey = electra_aggregate_req(5);
    short_pubkey.pubkey = vec![0x01; 47];
    for (case, req) in [
        ("legacy attestation layout", legacy_layout),
        ("95-byte selection proof", short_proof),
        ("no fork_info", no_fork_info),
        ("47-byte pubkey", short_pubkey),
    ] {
        let err = svc
            .sign_electra_aggregate_and_proof(Request::new(req))
            .await
            .expect_err("an invalid request is refused");
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{case}: {err}");
    }
    assert_no_attestation_row(&db_path);
}

/// The legacy RPC signs the pre-Electra root. At Electra and later it must
/// refuse, also for a buffer that it can decode.
#[tokio::test]
async fn legacy_aggregate_rpc_refuses_electra_and_later() {
    let (svc, db_path) = make_service_with_db();
    for fork_id in [5, 6] {
        let mut req = make_aggregate_req(49, 50);
        req.fork_id = fork_id;
        let err = svc
            .sign_aggregate_and_proof(Request::new(req))
            .await
            .expect_err("legacy root at Electra or later");
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "fork_id {fork_id}: {err}");
        assert!(
            err.message().contains("SignElectraAggregateAndProof"),
            "fork_id {fork_id}: {}",
            err.message()
        );
    }
    assert_no_attestation_row(&db_path);

    let mut deneb = make_aggregate_req(49, 50);
    deneb.fork_id = 4;
    svc.sign_aggregate_and_proof(Request::new(deneb)).await.expect("Deneb still signs");
}

fn mainnet_fork_info(version: u8) -> sv2::ForkInfo {
    sv2::ForkInfo {
        previous_version: vec![version - 1, 0, 0, 0],
        current_version: vec![version, 0, 0, 0],
        epoch: 0,
        genesis_validators_root: eth_types::NetworkPreset::mainnet()
            .genesis_validators_root
            .to_vec(),
    }
}

#[tokio::test]
async fn electra_aggregate_rpc_refuses_a_fork_id_that_contradicts_the_mainnet_version() {
    let (svc, db_path) = make_service_with_db();
    let mut deneb_version = electra_aggregate_req(5);
    deneb_version.fork_info = Some(mainnet_fork_info(4));
    let err = svc
        .sign_electra_aggregate_and_proof(Request::new(deneb_version))
        .await
        .expect_err("fork_id 5 with the mainnet Deneb version must be refused");
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());
    assert!(err.message().contains("does not agree with current_version"), "{}", err.message());
    assert_no_attestation_row(&db_path);

    let mut electra_version = electra_aggregate_req(5);
    electra_version.fork_info = Some(mainnet_fork_info(5));
    svc.sign_electra_aggregate_and_proof(Request::new(electra_version))
        .await
        .expect("fork_id 5 with the mainnet Electra version signs");
}

#[tokio::test]
async fn legacy_aggregate_rpc_refuses_a_fork_id_that_contradicts_the_mainnet_version() {
    let (svc, _db_path) = make_service_with_db();
    let mut electra_version = make_aggregate_req(9, 10);
    electra_version.fork_info = Some(mainnet_fork_info(5));
    let err = svc
        .sign_aggregate_and_proof(Request::new(electra_version))
        .await
        .expect_err("fork_id 4 with the mainnet Electra version must be refused");
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{}", err.message());
    assert!(err.message().contains("does not agree with current_version"), "{}", err.message());

    let mut deneb_version = make_aggregate_req(9, 10);
    deneb_version.fork_info = Some(mainnet_fork_info(4));
    svc.sign_aggregate_and_proof(Request::new(deneb_version))
        .await
        .expect("fork_id 4 with the mainnet Deneb version signs");
}
