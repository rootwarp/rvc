//! Import-conflict observability and watermark floors (RR-4.2), and
//! drop-and-synthesise export (RR-4.3).

mod support;

use std::sync::Mutex;
use std::time::Duration;

use proptest::prelude::*;
use rvc_slashing::metrics::{
    RVC_SLASHING_EXPORT_SYNTHETIC_RECORDS_TOTAL, RVC_SLASHING_IMPORT_CONFLICTS_TOTAL,
    RVC_SLASHING_IMPORT_CONN_HOLD_MS, RVC_SLASHING_IMPORT_DURATION_MS,
};
use rvc_slashing::{
    raise_watermark, AttestationSlashingViolation, BlockSlashingViolation, InterchangeAttestation,
    InterchangeBlock, InterchangeFormat, InterchangeMetadata, SlashingDb, SlashingError,
    StagedAttestation, ValidatorRecord, WatermarkKind,
};
use support::{refuses, same_slot_is_double_proposal, slashable_attestation_pair, Candidate};

/// The import conflict counter, both import histograms and the synthetic
/// export counter are process-global. `cargo test` runs the tests of this file
/// as threads of one process. Thus each test that imports or exports holds
/// this lock for its full body, and a delta assertion sees only its own calls.
/// One lock for all of them: an import in a conflict test also moves the
/// histograms. `tests/metric_lock_gate.rs` enforces the rule.
static METRICS: Mutex<()> = Mutex::new(());

/// A failed test poisons the lock. The next test still gets it, so one
/// failure does not fail every other metric test.
fn metrics_lock() -> std::sync::MutexGuard<'static, ()> {
    METRICS.lock().unwrap_or_else(|poison| poison.into_inner())
}

const OTHER_PUBKEY: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// Row and watermark domain of the setter export proptest, its candidate grid,
/// and the low band of the wide export proptest.
const EXPORT_DOMAIN: u64 = 8;
const EXPORT_PROPTEST_CASES: u32 = 128;

const CHAIN_GVR_HEX: &str = "0x04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";
/// 48-byte key so [`observability::logging::TruncatedPubkey`] actually truncates.
const PUBKEY: &str = "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a";
const PUBKEY_TRUNCATED: &str = "0x93247f2209...611df74a";

fn chain_gvr() -> [u8; 32] {
    let bytes = hex::decode(CHAIN_GVR_HEX.strip_prefix("0x").expect("prefix")).expect("hex");
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes);
    root
}

fn att(source: &str, target: &str, signing_root: Option<String>) -> InterchangeAttestation {
    InterchangeAttestation {
        source_epoch: source.to_string(),
        target_epoch: target.to_string(),
        signing_root,
    }
}

fn interchange(
    signed_attestations: Vec<InterchangeAttestation>,
    signed_blocks: Vec<InterchangeBlock>,
) -> InterchangeFormat {
    InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![ValidatorRecord {
            pubkey: PUBKEY.to_string(),
            signed_blocks,
            signed_attestations,
        }],
    }
}

fn conflicts() -> u64 {
    RVC_SLASHING_IMPORT_CONFLICTS_TOTAL.get()
}

fn hold_samples() -> u64 {
    RVC_SLASHING_IMPORT_CONN_HOLD_MS.get_sample_count()
}

fn duration_samples() -> u64 {
    RVC_SLASHING_IMPORT_DURATION_MS.get_sample_count()
}

fn hold_sum_ms() -> f64 {
    RVC_SLASHING_IMPORT_CONN_HOLD_MS.get_sample_sum()
}

fn duration_sum_ms() -> f64 {
    RVC_SLASHING_IMPORT_DURATION_MS.get_sample_sum()
}

#[tracing_test::traced_test]
#[test]
fn a_dropped_conflicting_attestation_is_logged_and_counted() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    let before = conflicts();

    db.import(&interchange(vec![att("1", "10", Some(canonical("e1")))], vec![]), &gvr)
        .expect("first import lands");
    assert_eq!(conflicts(), before, "a landed attestation is not a conflict");

    db.import(&interchange(vec![att("5", "10", Some(canonical("e2")))], vec![]), &gvr)
        .expect("conflicting import");
    assert_eq!(conflicts(), before + 1, "one dropped attestation increments once");

    let rows = db.get_attestations(PUBKEY).expect("rows");
    assert_eq!(rows.len(), 1, "the conflicting row must not land");
    assert_eq!(rows[0].source_epoch, 1);
    assert_eq!(rows[0].target_epoch, 10);

    assert!(
        logs_contain("dropped conflicting interchange attestation (source, target)=(5, 10)"),
        "log must name the dropped (source, target)"
    );
    assert!(logs_contain(PUBKEY_TRUNCATED), "log must name the truncated pubkey");
    assert!(!logs_contain(PUBKEY), "raw pubkey must not appear in the import conflict log");
}

#[tracing_test::traced_test]
#[test]
fn a_dropped_conflicting_block_is_logged_and_counted() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    let before = conflicts();

    db.import(
        &interchange(
            vec![],
            vec![InterchangeBlock { slot: "100".to_string(), signing_root: Some(canonical("b1")) }],
        ),
        &gvr,
    )
    .expect("first block import lands");
    assert_eq!(conflicts(), before, "a landed block is not a conflict");

    db.import(
        &interchange(
            vec![],
            vec![InterchangeBlock { slot: "100".to_string(), signing_root: Some(canonical("b2")) }],
        ),
        &gvr,
    )
    .expect("conflicting block import");
    assert_eq!(conflicts(), before + 1, "one dropped block increments once");

    let blocks = db.get_blocks(PUBKEY).expect("blocks");
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].slot, 100);
    assert_eq!(blocks[0].signing_root.as_ref().map(|r| r.as_hex()), Some(canonical("b1").as_str()));

    assert!(
        logs_contain("dropped conflicting interchange block slot=100"),
        "log must name the dropped slot"
    );
    assert!(logs_contain(PUBKEY_TRUNCATED), "log must name the truncated pubkey");
    assert!(!logs_contain(PUBKEY), "raw pubkey must not appear in the import conflict log");
}

/// R01/R02: import raises the source watermark above rows already in the DB.
#[test]
fn import_raises_the_source_watermark_above_existing_rows() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    db.seed_attestation(PUBKEY, 1, 2, Some("0xstart".into()), &gvr).expect("seed (1, 2)");
    assert!(db.get_attestation_watermark(PUBKEY).expect("wm").is_none());

    db.import(&interchange(vec![att("5", "10", None)], vec![]), &gvr).expect("import (5, 10)");
    assert_eq!(db.get_attestation_watermark(PUBKEY).expect("wm"), Some((5, 10)));

    let err = db
        .stage_attestation(PUBKEY, 2, 4, Some("0xrequest".into()), &gvr)
        .expect_err("request (2, 4) must be below the imported source watermark");
    match err {
        SlashingError::BelowAttestationSourceWatermark {
            source_epoch, watermark_source, ..
        } => {
            assert_eq!(source_epoch, 2);
            assert_eq!(watermark_source, 5);
        }
        other => panic!("expected BelowAttestationSourceWatermark, got {other:?}"),
    }
}

/// R02 / PB-A1 path 2: a row `WHERE NOT EXISTS` drops still raises the watermark.
#[test]
fn a_dropped_conflicting_row_still_raises_the_watermark() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    db.seed_attestation(PUBKEY, 1, 10, Some("0xrow".into()), &gvr).expect("seed (1, 10)");

    db.import(&interchange(vec![att("5", "10", Some(canonical("c1")))], vec![]), &gvr)
        .expect("conflicting import");

    let rows = db.get_attestations(PUBKEY).expect("rows");
    assert_eq!(rows.len(), 1, "conflicting row must not land");
    assert_eq!(rows[0].source_epoch, 1);
    assert_eq!(rows[0].target_epoch, 10);
    assert_eq!(
        db.get_attestation_watermark(PUBKEY).expect("wm"),
        Some((5, 10)),
        "dropped (5, 10) still raises the watermark"
    );

    // (2, 11) is not a double vote or surround against the stored (1, 10).
    // Only the source watermark raised by the dropped row refuses it.
    let err = db
        .stage_attestation(PUBKEY, 2, 11, Some("0xabove".into()), &gvr)
        .expect_err("source watermark from the dropped row must refuse (2, 11)");
    match err {
        SlashingError::BelowAttestationSourceWatermark {
            source_epoch, watermark_source, ..
        } => {
            assert_eq!(source_epoch, 2);
            assert_eq!(watermark_source, 5);
        }
        other => panic!("expected BelowAttestationSourceWatermark, got {other:?}"),
    }
}

/// Q2: a re-imported null signing-root synthetic does not mask a double vote.
///
/// Same scenario as the 2026-09-27 probe: import `{5, 10, signing_root: null}`,
/// then a different source at target 10 is refused by the target watermark
/// before `(None, None) if !strict => is_duplicate`.
#[test]
fn a_reimported_null_signing_root_synthetic_does_not_mask_a_double_vote() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let json = format!(
        r#"{{
  "metadata": {{
    "interchange_format_version": "5",
    "genesis_validators_root": "{CHAIN_GVR_HEX}"
  }},
  "data": [{{
    "pubkey": "{PUBKEY}",
    "signed_blocks": [],
    "signed_attestations": [{{
      "source_epoch": "5",
      "target_epoch": "10",
      "signing_root": null
    }}]
  }}]
}}"#
    );
    let interchange: InterchangeFormat = serde_json::from_str(&json).expect("parse synthetic");
    assert!(interchange.data[0].signed_attestations[0].signing_root.is_none());

    let db = SlashingDb::open_in_memory().expect("scratch db");
    db.import(&interchange, &gvr).expect("import synthetic");
    assert_eq!(db.get_attestation_watermark(PUBKEY).expect("wm"), Some((5, 10)));
    let rows = db.get_attestations(PUBKEY).expect("rows");
    assert_eq!(rows.len(), 1);
    assert!(rows[0].signing_root.is_none());

    // Source 7 is not below the source watermark, so the target check is the one
    // that returns before the duplicate arm.
    let real = db
        .stage_attestation(PUBKEY, 7, 10, Some("0xreal_double_vote".into()), &gvr)
        .expect_err("real double vote must be refused");
    match real {
        SlashingError::BelowAttestationWatermark { target_epoch, watermark_target, .. } => {
            assert_eq!(target_epoch, 10);
            assert_eq!(watermark_target, 10);
        }
        other => panic!("expected target watermark refusal, got {other:?}"),
    }

    let null_vote = db
        .stage_attestation(PUBKEY, 7, 10, None, &gvr)
        .expect_err("(None, None) candidate must not be accepted as a duplicate");
    match null_vote {
        SlashingError::BelowAttestationWatermark { target_epoch, watermark_target, .. } => {
            assert_eq!(target_epoch, 10);
            assert_eq!(watermark_target, 10);
        }
        other => panic!("(None, None) candidate passed the watermark check: {other:?}"),
    }
    assert_eq!(db.get_attestations(PUBKEY).expect("rows").len(), 1);

    // The arm would allow this candidate if import had not raised the watermark.
    let bare = SlashingDb::open_in_memory().expect("control db");
    bare.seed_attestation(PUBKEY, 5, 10, None, &gvr).expect("seed");
    assert!(bare.get_attestation_watermark(PUBKEY).expect("wm").is_none());
    let masked = bare
        .stage_attestation(PUBKEY, 7, 10, None, &gvr)
        .expect("without a watermark the (None, None) arm allows the different-source vote");
    drop(masked);
}

fn synthetic_count() -> u64 {
    RVC_SLASHING_EXPORT_SYNTHETIC_RECORDS_TOTAL.get()
}

fn only_validator<'a>(file: &'a InterchangeFormat, pubkey: &str) -> &'a ValidatorRecord {
    let matches: Vec<_> = file.data.iter().filter(|record| record.pubkey == pubkey).collect();
    assert_eq!(matches.len(), 1, "validator {pubkey} missing or duplicated in export");
    matches[0]
}

fn attestation_triples(record: &ValidatorRecord) -> Vec<(u64, u64, Option<String>)> {
    record
        .signed_attestations
        .iter()
        .map(|att| {
            (
                att.source_epoch.parse().expect("source"),
                att.target_epoch.parse().expect("target"),
                att.signing_root.clone(),
            )
        })
        .collect()
}

/// Independent fixed point before the clamp. Not the production function.
///
/// Returns `(S*, pre_clamp_target)`.
fn reference_fixed_point(rows: &[(u64, u64)], source_wm: u64, target_wm: u64) -> (u64, u64) {
    let mut target_bound = target_wm;
    let mut source_bound;
    loop {
        source_bound = source_wm;
        for &(source, target) in rows {
            if target <= target_bound {
                source_bound = source_bound.max(source);
            }
        }
        let mut raised: Option<u64> = None;
        for &(source, target) in rows {
            if target > target_bound && source < source_bound {
                raised = Some(raised.map_or(target, |current| current.max(target)));
            }
        }
        match raised {
            Some(next) => target_bound = next,
            None => break,
        }
    }
    (source_bound, target_bound)
}

/// Independent clamped floor `(S*, max(T*, S*))`. Not the production function.
fn reference_floor(rows: &[(u64, u64)], source_wm: u64, target_wm: u64) -> (u64, u64) {
    let (source_bound, pre_clamp_target) = reference_fixed_point(rows, source_wm, target_wm);
    (source_bound, pre_clamp_target.max(source_bound))
}

/// Watermark floors plus double-vote/surround. Min-target and min-slot are
/// not part of the antecedent: `stage_*` reports those gap rules separately
/// from the watermark checks.
fn db_refuses_attestation(
    db: &SlashingDb,
    pubkey: &str,
    source: u64,
    target: u64,
    gvr: &[u8; 32],
) -> bool {
    let root = Some(format!("0xfresh-a-{source}-{target}"));
    attestation_stage_refuses(db.stage_attestation(pubkey, source, target, root, gvr))
}

fn attestation_stage_refuses(staged: Result<StagedAttestation<'_>, SlashingError>) -> bool {
    match staged {
        Ok(staged) => {
            staged.discard();
            false
        }
        Err(SlashingError::BelowAttestationWatermark { .. })
        | Err(SlashingError::BelowAttestationSourceWatermark { .. })
        | Err(SlashingError::SlashableAttestation(
            AttestationSlashingViolation::DoubleVote { .. }
            | AttestationSlashingViolation::SurroundingVote { .. }
            | AttestationSlashingViolation::SurroundedVote { .. },
        )) => true,
        Err(SlashingError::SlashableAttestation(
            AttestationSlashingViolation::TargetEpochBelowMinimum { .. },
        )) => false,
        Err(other) => panic!("unexpected stage_attestation error: {other:?}"),
    }
}

/// [`db_refuses_attestation`] for stored cells of `2^63` and above.
///
/// The surround queries compare the stored `i64` cells. A wrapped cell is
/// negative there, so the database can name a surround witness that does not
/// surround the candidate in the `u64` domain of the chain. That refusal is
/// stricter than EIP-3076. The witness must have a wrapped field, and the
/// candidate then counts as refused only if a stored row surrounds it, or is
/// surrounded by it, in the `u64` domain. Each other result is classified as
/// in [`db_refuses_attestation`].
fn db_refuses_attestation_in_u64(
    db: &SlashingDb,
    pubkey: &str,
    source: u64,
    target: u64,
    gvr: &[u8; 32],
) -> bool {
    let root = Some(format!("0xfresh-a-{source}-{target}"));
    let (existing_source, existing_target, surround_in_u64) = match db
        .stage_attestation(pubkey, source, target, root, gvr)
    {
        Err(SlashingError::SlashableAttestation(
            AttestationSlashingViolation::SurroundingVote {
                existing_source, existing_target, ..
            },
        )) => {
            (existing_source, existing_target, source < existing_source && existing_target < target)
        }
        Err(SlashingError::SlashableAttestation(
            AttestationSlashingViolation::SurroundedVote {
                existing_source, existing_target, ..
            },
        )) => {
            (existing_source, existing_target, existing_source < source && target < existing_target)
        }
        other => return attestation_stage_refuses(other),
    };
    if surround_in_u64 {
        return true;
    }
    assert!(
        existing_source >= WRAPPED_EPOCH || existing_target >= WRAPPED_EPOCH,
        "witness ({existing_source}, {existing_target}) does not surround ({source}, {target}) \
         and has no wrapped field"
    );
    db.get_attestations(pubkey).expect("rows").iter().any(|row| {
        (row.source_epoch < source && target < row.target_epoch)
            || (source < row.source_epoch && row.target_epoch < target)
    })
}

fn db_refuses_block(db: &SlashingDb, pubkey: &str, slot: u64, gvr: &[u8; 32]) -> bool {
    let root = Some(format!("0xfresh-b-{slot}"));
    match db.stage_block(pubkey, slot, root, gvr) {
        Ok(staged) => {
            staged.discard();
            false
        }
        Err(SlashingError::BelowBlockWatermark { .. })
        | Err(SlashingError::SlashableBlock(BlockSlashingViolation::DoubleBlockProposal {
            ..
        })) => true,
        Err(SlashingError::SlashableBlock(BlockSlashingViolation::SlotBelowMinimum { .. })) => {
            false
        }
        Err(other) => panic!("unexpected stage_block error: {other:?}"),
    }
}

fn assert_no_synthetic_slashable_pair(file: &InterchangeFormat) {
    for record in &file.data {
        for (i, left) in record.signed_attestations.iter().enumerate() {
            if left.signing_root.is_some() {
                continue;
            }
            for (j, right) in record.signed_attestations.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert!(
                    !slashable_attestation_pair(left, right),
                    "synthetic attestation forms a slashable pair: {left:?} vs {right:?}"
                );
            }
        }
    }
    assert_no_synthetic_block_double_proposal(file);
}

fn assert_no_synthetic_block_double_proposal(file: &InterchangeFormat) {
    for record in &file.data {
        for (i, left) in record.signed_blocks.iter().enumerate() {
            if left.signing_root.is_some() {
                continue;
            }
            for (j, right) in record.signed_blocks.iter().enumerate() {
                if i != j {
                    assert!(
                        !same_slot_is_double_proposal(left, right),
                        "synthetic block shares slot {} with another record",
                        left.slot
                    );
                }
            }
        }
    }
}

/// Synthetic floor equals [`reference_floor`] of the stored watermarks.
///
/// Every row with `target` above the pre-clamp fixed point is still in the
/// file. A row above the clamped target must not form a slashable pair with
/// the synthetic. A row between the pre-clamp target and `S*` is emitted on
/// purpose and may surround, or share a target with, the clamped synthetic
/// `(S*, S*)`.
fn assert_export_floor_matches_reference(
    file: &InterchangeFormat,
    pubkey: &str,
    rows: &[(u64, u64)],
    source_wm: u64,
    target_wm: u64,
) {
    let (_, pre_target) = reference_fixed_point(rows, source_wm, target_wm);
    let (s_star, t_star) = reference_floor(rows, source_wm, target_wm);

    let record = only_validator(file, pubkey);
    let synthetic = record
        .signed_attestations
        .iter()
        .find(|att| att.signing_root.is_none())
        .expect("two-sided watermark exports a synthetic floor");
    let got_source: u64 = synthetic.source_epoch.parse().expect("source");
    let got_target: u64 = synthetic.target_epoch.parse().expect("target");
    assert_eq!(got_source, s_star, "synthetic source is below the reference floor");
    assert_eq!(got_target, t_star, "synthetic target is below the reference floor");

    let emitted: Vec<(u64, u64)> = record
        .signed_attestations
        .iter()
        .filter(|att| att.signing_root.is_some())
        .map(|att| {
            (att.source_epoch.parse().expect("source"), att.target_epoch.parse().expect("target"))
        })
        .collect();
    for &(source, target) in rows {
        if target > pre_target {
            assert!(
                emitted.contains(&(source, target)),
                "row ({source}, {target}) above pre-clamp target {pre_target} was dropped"
            );
        }
    }
    let floor = InterchangeAttestation {
        source_epoch: s_star.to_string(),
        target_epoch: t_star.to_string(),
        signing_root: None,
    };
    for &(source, target) in &emitted {
        if target > t_star {
            let row = InterchangeAttestation {
                source_epoch: source.to_string(),
                target_epoch: target.to_string(),
                signing_root: Some("0xkept".into()),
            };
            assert!(
                !slashable_attestation_pair(&floor, &row),
                "row ({source}, {target}) above the clamped floor is slashable with {floor:?}"
            );
        }
    }
}

fn assert_refuses_what_the_db_refuses(
    db: &SlashingDb,
    file: &InterchangeFormat,
    pubkeys: &[&str],
    gvr: &[u8; 32],
    domain: u64,
) {
    let values: Vec<u64> = (0..domain).collect();
    assert_refuses_what_the_db_refuses_on(db, file, pubkeys, gvr, &values, db_refuses_attestation);
}

type DbRefusesAttestation = fn(&SlashingDb, &str, u64, u64, &[u8; 32]) -> bool;

/// Each block slot and each `source <= target` attestation pair of `values`.
/// `values` is ascending.
fn assert_refuses_what_the_db_refuses_on(
    db: &SlashingDb,
    file: &InterchangeFormat,
    pubkeys: &[&str],
    gvr: &[u8; 32],
    values: &[u64],
    db_refuses_attestation: DbRefusesAttestation,
) {
    assert!(values.is_sorted(), "candidate values must be ascending");
    for pubkey in pubkeys {
        for (index, &source) in values.iter().enumerate() {
            for &target in &values[index..] {
                if !db_refuses_attestation(db, pubkey, source, target, gvr) {
                    continue;
                }
                let candidate = Candidate::Attestation {
                    source_epoch: source,
                    target_epoch: target,
                    signing_root: Some(format!("0xfresh-a-{source}-{target}")),
                };
                assert!(
                    refuses(file, pubkey, &candidate),
                    "export weakened attestation ({source}, {target}) for {pubkey}"
                );
            }
        }
        for &slot in values {
            if !db_refuses_block(db, pubkey, slot, gvr) {
                continue;
            }
            let candidate =
                Candidate::Block { slot, signing_root: Some(format!("0xfresh-b-{slot}")) };
            assert!(
                refuses(file, pubkey, &candidate),
                "export weakened block slot {slot} for {pubkey}"
            );
        }
    }
}

fn assert_non_weakening(
    db: &SlashingDb,
    file: &InterchangeFormat,
    pubkeys: &[&str],
    gvr: &[u8; 32],
    domain: u64,
) {
    assert_no_synthetic_slashable_pair(file);
    assert_refuses_what_the_db_refuses(db, file, pubkeys, gvr, domain);
}

fn model_refuses_grid(
    first: &InterchangeFormat,
    second: &InterchangeFormat,
    pubkey: &str,
    domain: u64,
) {
    for source in 0..domain {
        for target in source..domain {
            let candidate = Candidate::Attestation {
                source_epoch: source,
                target_epoch: target,
                signing_root: Some(format!("0xfresh-a-{source}-{target}")),
            };
            if refuses(first, pubkey, &candidate) {
                assert!(
                    refuses(second, pubkey, &candidate),
                    "second file allowed attestation ({source}, {target}) the first refuses"
                );
            }
        }
    }
    for slot in 0..domain {
        let candidate = Candidate::Block { slot, signing_root: Some(format!("0xfresh-b-{slot}")) };
        if refuses(first, pubkey, &candidate) {
            assert!(
                refuses(second, pubkey, &candidate),
                "second file allowed block slot {slot} the first refuses"
            );
        }
    }
}

fn floors_bounded_by_surviving_maxima(
    first: &InterchangeFormat,
    second: &InterchangeFormat,
    pubkey: &str,
) {
    let first_atts = &only_validator(first, pubkey).signed_attestations;
    let second_atts = &only_validator(second, pubkey).signed_attestations;
    if !first_atts.is_empty() && !second_atts.is_empty() {
        let max_source =
            first_atts.iter().map(|att| att.source_epoch.parse::<u64>().unwrap()).max().unwrap();
        let max_target =
            first_atts.iter().map(|att| att.target_epoch.parse::<u64>().unwrap()).max().unwrap();
        let min_source =
            second_atts.iter().map(|att| att.source_epoch.parse::<u64>().unwrap()).min().unwrap();
        let min_target =
            second_atts.iter().map(|att| att.target_epoch.parse::<u64>().unwrap()).min().unwrap();
        assert!(
            min_source <= max_source,
            "second source floor {min_source} exceeds surviving max {max_source}"
        );
        assert!(
            min_target <= max_target,
            "second target floor {min_target} exceeds surviving max {max_target}"
        );
    }
    let first_blocks = &only_validator(first, pubkey).signed_blocks;
    let second_blocks = &only_validator(second, pubkey).signed_blocks;
    if !first_blocks.is_empty() && !second_blocks.is_empty() {
        let max_slot =
            first_blocks.iter().map(|block| block.slot.parse::<u64>().unwrap()).max().unwrap();
        let min_slot =
            second_blocks.iter().map(|block| block.slot.parse::<u64>().unwrap()).min().unwrap();
        assert!(
            min_slot <= max_slot,
            "second slot floor {min_slot} exceeds surviving max {max_slot}"
        );
    }
}

#[derive(Debug, Clone)]
struct ValSpec {
    atts: Vec<(u64, u64)>,
    blocks: Vec<u64>,
    att_wm: Option<(u64, u64)>,
    block_wm: Option<u64>,
}

fn val_strategy() -> impl Strategy<Value = ValSpec> {
    (
        prop::collection::vec((0u64..EXPORT_DOMAIN, 0u64..EXPORT_DOMAIN), 0..5),
        prop::collection::vec(0u64..EXPORT_DOMAIN, 0..4),
        prop::option::of((0u64..EXPORT_DOMAIN, 0u64..EXPORT_DOMAIN)),
        prop::option::of(0u64..EXPORT_DOMAIN),
    )
        .prop_map(|(atts, blocks, att_wm, block_wm)| {
            let mut seen_targets = std::collections::HashSet::new();
            let atts =
                atts.into_iter().filter(|(_, target)| seen_targets.insert(*target)).collect();
            let mut seen_slots = std::collections::HashSet::new();
            let blocks = blocks.into_iter().filter(|slot| seen_slots.insert(*slot)).collect();
            ValSpec { atts, blocks, att_wm, block_wm }
        })
}

fn load_spec(db: &SlashingDb, pubkey: &str, spec: &ValSpec, gvr: &[u8; 32]) {
    for &(source, target) in &spec.atts {
        db.seed_attestation(pubkey, source, target, Some(format!("0xrow-{target}")), gvr)
            .expect("seed attestation");
    }
    for &slot in &spec.blocks {
        db.seed_block(pubkey, slot, Some(format!("0xblk-{slot}")), gvr).expect("seed block");
    }
    if let Some((source, target)) = spec.att_wm {
        db.set_attestation_watermark(pubkey, source, target).expect("set attestation watermark");
    }
    if let Some(slot) = spec.block_wm {
        db.set_block_watermark(pubkey, slot).expect("set block watermark");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(EXPORT_PROPTEST_CASES))]

    #[test]
    fn export_is_non_weakening_against_the_eip3076_model(
        left in val_strategy(),
        right in val_strategy(),
    ) {
        let _guard = metrics_lock();
        let gvr = chain_gvr();
        let db = SlashingDb::open_in_memory().expect("open");
        let specs = [left, right];
        let pubkeys = [PUBKEY, OTHER_PUBKEY];
        for (pubkey, spec) in pubkeys.iter().zip(specs.iter()) {
            load_spec(&db, pubkey, spec, &gvr);
        }

        let file = db.export(&gvr).unwrap_or_else(|err| {
            panic!("every two-sided export must succeed, got {err:?}")
        });
        for (pubkey, spec) in pubkeys.iter().zip(specs.iter()) {
            if spec.att_wm.is_some() {
                let (source_wm, target_wm) = db
                    .get_attestation_watermark(pubkey)
                    .expect("watermark read")
                    .expect("setter stored both sides");
                assert_export_floor_matches_reference(
                    &file,
                    pubkey,
                    &spec.atts,
                    source_wm,
                    target_wm,
                );
            }
        }
        assert_no_synthetic_block_double_proposal(&file);
        assert_refuses_what_the_db_refuses(&db, &file, &pubkeys, &gvr, EXPORT_DOMAIN);
    }
}

/// Top of the signed range. A candidate above it is `OutOfRange` before any
/// rule check, so the candidate grid stops here.
const HIGH_BAND: std::ops::RangeInclusive<u64> = (i64::MAX as u64 - 7)..=(i64::MAX as u64);

/// A slot or epoch for the wide export proptest: the low band, the top of
/// the signed range, and two bands that only a legacy `as i64` bind stored
/// (negative cells, read back as `2^63` and above).
fn wide_value() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..EXPORT_DOMAIN,
        HIGH_BAND,
        WRAPPED_EPOCH..WRAPPED_EPOCH + 8,
        (u64::MAX - 7)..=u64::MAX,
    ]
}

/// The candidate grid of the wide proptest: both signed bands, ascending.
fn wide_candidates() -> Vec<u64> {
    (0..EXPORT_DOMAIN).chain(HIGH_BAND).collect()
}

/// Stored attestation watermarks. The second connection writes them without
/// the setter, so the source can be above the target, and one side can be
/// absent.
#[derive(Debug, Clone, Copy)]
enum RawAttWm {
    Absent,
    Both(u64, u64),
    SourceOnly(u64),
    TargetOnly(u64),
}

#[derive(Debug, Clone)]
struct RawSpec {
    atts: Vec<(u64, u64)>,
    blocks: Vec<u64>,
    att_wm: RawAttWm,
    block_wm: Option<u64>,
}

fn raw_strategy() -> impl Strategy<Value = RawSpec> {
    let att_wm = prop_oneof![
        2 => Just(RawAttWm::Absent),
        6 => (wide_value(), wide_value()).prop_map(|(source, target)| RawAttWm::Both(source, target)),
        1 => wide_value().prop_map(RawAttWm::SourceOnly),
        1 => wide_value().prop_map(RawAttWm::TargetOnly),
    ];
    (
        prop::collection::vec((wide_value(), wide_value()), 0..5),
        prop::collection::vec(wide_value(), 0..4),
        att_wm,
        prop::option::of(wide_value()),
    )
        .prop_map(|(atts, blocks, att_wm, block_wm)| {
            let mut seen_targets = std::collections::HashSet::new();
            let atts =
                atts.into_iter().filter(|(_, target)| seen_targets.insert(*target)).collect();
            let mut seen_slots = std::collections::HashSet::new();
            let blocks = blocks.into_iter().filter(|slot| seen_slots.insert(*slot)).collect();
            RawSpec { atts, blocks, att_wm, block_wm }
        })
}

/// The cell that the old `as i64` bind wrote for `value`.
fn legacy_cell(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

fn load_raw_spec(conn: &rusqlite::Connection, pubkey: &str, spec: &RawSpec) {
    for &(source, target) in &spec.atts {
        insert_legacy_attestation(conn, pubkey, legacy_cell(source), legacy_cell(target));
    }
    for &slot in &spec.blocks {
        insert_legacy_block(conn, pubkey, legacy_cell(slot));
    }
    let (source_wm, target_wm) = match spec.att_wm {
        RawAttWm::Absent => (None, None),
        RawAttWm::Both(source, target) => (Some(source), Some(target)),
        RawAttWm::SourceOnly(source) => (Some(source), None),
        RawAttWm::TargetOnly(target) => (None, Some(target)),
    };
    let watermarks = [
        (WatermarkKind::AttestationSource, source_wm),
        (WatermarkKind::AttestationTarget, target_wm),
        (WatermarkKind::Block, spec.block_wm),
    ];
    for (kind, value) in watermarks {
        if let Some(value) = value {
            insert_legacy_watermark(conn, pubkey, kind, legacy_cell(value));
        }
    }
}

/// `UnrepresentableFloor` values that a one-sided `att_wm` must give.
fn one_sided_floor(spec: &RawSpec) -> Option<(u64, u64)> {
    match spec.att_wm {
        RawAttWm::SourceOnly(source) => Some((source, 0)),
        RawAttWm::TargetOnly(target) => Some((0, target)),
        RawAttWm::Absent | RawAttWm::Both(..) => None,
    }
}

/// Each value of `2^63` and above is in the file unchanged, not only the
/// part of the file that the signed candidate grid can test.
///
/// Blocks: a block watermark is the one synthetic block, at its exact slot,
/// and the rows above it follow. With no block watermark every row is in the
/// file. Attestations of a key with no attestation watermark: every row is in
/// the file. A key with both attestation watermarks is checked by
/// [`assert_export_floor_matches_reference`].
fn assert_wide_values_exported_exactly(file: &InterchangeFormat, pubkey: &str, spec: &RawSpec) {
    let no_history = spec.atts.is_empty()
        && spec.blocks.is_empty()
        && matches!(spec.att_wm, RawAttWm::Absent)
        && spec.block_wm.is_none();
    if no_history {
        assert!(
            file.data.iter().all(|record| record.pubkey != pubkey),
            "{pubkey} has no rows and no watermarks, so it has no record"
        );
        return;
    }
    let record = only_validator(file, pubkey);
    let mut blocks: Vec<(u64, bool)> = record
        .signed_blocks
        .iter()
        .map(|block| (block.slot.parse().expect("slot"), block.signing_root.is_none()))
        .collect();
    let mut expected_blocks: Vec<(u64, bool)> = match spec.block_wm {
        None => spec.blocks.iter().map(|&slot| (slot, false)).collect(),
        Some(slot_wm) => std::iter::once((slot_wm, true))
            .chain(spec.blocks.iter().filter(|&&slot| slot > slot_wm).map(|&slot| (slot, false)))
            .collect(),
    };
    blocks.sort_unstable();
    expected_blocks.sort_unstable();
    assert_eq!(blocks, expected_blocks, "blocks of {pubkey}: (slot, synthetic)");

    if let RawAttWm::Absent = spec.att_wm {
        let mut atts: Vec<(u64, u64, bool)> = attestation_triples(record)
            .into_iter()
            .map(|(source, target, root)| (source, target, root.is_none()))
            .collect();
        let mut expected_atts: Vec<(u64, u64, bool)> =
            spec.atts.iter().map(|&(source, target)| (source, target, false)).collect();
        atts.sort_unstable();
        expected_atts.sort_unstable();
        assert_eq!(atts, expected_atts, "attestations of {pubkey}: (source, target, synthetic)");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(EXPORT_PROPTEST_CASES))]

    /// The export property of the proptest above, on stored values that the
    /// setter cannot make: wrapped rows and watermarks (`2^63` and above), the
    /// top of the signed range, inverted and one-sided watermarks, and rows
    /// with a source above the target.
    #[test]
    fn export_of_wrapped_and_unclamped_rows_is_non_weakening(
        left in raw_strategy(),
        right in raw_strategy(),
    ) {
        let _guard = metrics_lock();
        let gvr = chain_gvr();
        let other = pubkey_of(0xaa);
        let pubkeys = [PUBKEY, other.as_str()];
        let specs = [left, right];
        let (_dir, db) = open_after_second_connection(|conn| {
            for (pubkey, spec) in pubkeys.iter().zip(specs.iter()) {
                load_raw_spec(conn, pubkey, spec);
            }
        });
        for (pubkey, spec) in pubkeys.iter().zip(specs.iter()) {
            if let RawAttWm::Both(source, target) = spec.att_wm {
                assert_eq!(
                    db.get_attestation_watermark(pubkey).expect("watermark read"),
                    Some((source, target)),
                    "the stored cells read back in the u64 domain"
                );
            }
        }

        let one_sided: Vec<(&str, (u64, u64))> = pubkeys
            .iter()
            .zip(specs.iter())
            .filter_map(|(pubkey, spec)| one_sided_floor(spec).map(|floor| (*pubkey, floor)))
            .collect();
        let floors = specs
            .iter()
            .map(|spec| {
                u64::from(matches!(spec.att_wm, RawAttWm::Both(..)))
                    + u64::from(spec.block_wm.is_some())
            })
            .sum::<u64>();
        let before = synthetic_count();
        match db.export(&gvr) {
            Err(SlashingError::UnrepresentableFloor { pubkey, source_bound, target_bound }) => {
                assert!(
                    one_sided.contains(&(pubkey.as_str(), (source_bound, target_bound))),
                    "UnrepresentableFloor {pubkey} ({source_bound}, {target_bound}) \
                     is not a one-sided key of {one_sided:?}"
                );
                assert_eq!(synthetic_count(), before, "a refused export counts no synthetic");
            }
            Err(other) => panic!("unexpected export error: {other:?}"),
            Ok(file) => {
                assert!(one_sided.is_empty(), "a one-sided key must fail the export: {one_sided:?}");
                assert_eq!(synthetic_count(), before + floors, "one count per synthetic floor");
                for (pubkey, spec) in pubkeys.iter().zip(specs.iter()) {
                    assert_wide_values_exported_exactly(&file, pubkey, spec);
                    if let RawAttWm::Both(source_wm, target_wm) = spec.att_wm {
                        assert_export_floor_matches_reference(
                            &file,
                            pubkey,
                            &spec.atts,
                            source_wm,
                            target_wm,
                        );
                    }
                }
                assert_no_synthetic_block_double_proposal(&file);
                assert_refuses_what_the_db_refuses_on(
                    &db,
                    &file,
                    &pubkeys,
                    &gvr,
                    &wide_candidates(),
                    db_refuses_attestation_in_u64,
                );
            }
        }
    }
}

#[test]
fn export_fixture_rows_5_10_wm_1_11_is_exactly_synthetic_5_11() {
    let _guard = metrics_lock();
    let before = synthetic_count();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 5, 10, Some("0xrow".into()), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 1, 11).expect("watermark");

    let file = db.export(&gvr).expect("export");
    assert_eq!(synthetic_count(), before + 1, "one synthetic attestation");
    let record = only_validator(&file, PUBKEY);
    // min(source) = 5, not S_wm = 1. That is the fixed point, not a miss.
    assert_eq!(attestation_triples(record), vec![(5, 11, None)]);
    assert!(record.signed_blocks.is_empty());
    assert_non_weakening(&db, &file, &[PUBKEY], &gvr, 16);
}

#[test]
fn export_fixture_rows_2_30_wm_7_20_is_exactly_synthetic_7_30() {
    let _guard = metrics_lock();
    let before = synthetic_count();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 2, 30, Some("0xrow".into()), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 7, 20).expect("watermark");

    let file = db.export(&gvr).expect("export");
    assert_eq!(synthetic_count(), before + 1);
    let triples = attestation_triples(only_validator(&file, PUBKEY));
    let surrounded = vec![(2, 30, Some("0xrow".into())), (7, 20, None)];
    assert_ne!(triples, surrounded, "keeping (2, 30) beside (7, 20) is a surround pair");
    assert_eq!(triples, vec![(7, 30, None)]);
    assert_non_weakening(&db, &file, &[PUBKEY], &gvr, 36);
}

#[test]
fn a_watermark_only_validator_exports_a_floor_not_an_empty_record() {
    let _guard = metrics_lock();
    let before = synthetic_count();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 5, 10, Some("0xrow".into()), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 1, 11).expect("watermark");
    db.prune_below_watermarks().expect("prune");

    assert!(db.get_attestations(PUBKEY).expect("rows").is_empty(), "prune deletes the row");
    assert_eq!(
        db.get_attestation_watermark(PUBKEY).expect("wm"),
        Some((5, 11)),
        "prune raises S_wm to the deleted row's source"
    );
    let file = db.export(&gvr).expect("export");
    assert_eq!(synthetic_count(), before + 1);
    let record = only_validator(&file, PUBKEY);
    assert_eq!(attestation_triples(record), vec![(5, 11, None)]);
    assert!(record.signed_blocks.is_empty());
}

#[test]
fn a_pruned_key_delete_exports_a_floor_not_an_empty_record() {
    // The keymanager DELETE path keeps whatever `SlashingDb::export` emitted
    // for the pubkey and only invents an empty record for a pubkey the export
    // omitted. After prune the pubkey must already be present, with a floor.
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 5, 10, Some("0xrow".into()), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 1, 11).expect("watermark");
    db.prune_below_watermarks().expect("prune");

    let file = db.export(&gvr).expect("export");
    let record = only_validator(&file, PUBKEY);
    assert_eq!(attestation_triples(record), vec![(5, 11, None)]);
    assert!(
        !record.signed_attestations.is_empty(),
        "DELETE must not be handed an empty attestation list"
    );
}

#[test]
fn a_destination_refuses_2_12_after_importing_the_synthetic() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 5, 10, Some("0xrow".into()), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 1, 11).expect("watermark");
    let file = db.export(&gvr).expect("export");
    assert_eq!(attestation_triples(only_validator(&file, PUBKEY)), vec![(5, 11, None)]);

    let destination = SlashingDb::open_in_memory().expect("destination");
    destination.import(&file, &gvr).expect("import synthetic");
    let err = destination
        .stage_attestation(PUBKEY, 2, 12, Some("0xfresh-2-12".into()), &gvr)
        .expect_err("destination must refuse (2, 12)");
    match err {
        SlashingError::BelowAttestationSourceWatermark {
            source_epoch, watermark_source, ..
        } => {
            assert_eq!(source_epoch, 2);
            assert_eq!(watermark_source, 5);
        }
        other => panic!("expected source-watermark refusal, got {other:?}"),
    }
}

/// Schema, then `write` on a second connection that is dropped before the
/// returned handle's first transaction.
fn open_after_second_connection(
    write: impl FnOnce(&rusqlite::Connection),
) -> (tempfile::TempDir, SlashingDb) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("slashing.db");
    drop(SlashingDb::open(&path).expect("schema"));
    {
        let conn = rusqlite::Connection::open(&path).expect("second connection");
        write(&conn);
    }
    let db = SlashingDb::open(&path).expect("reopen");
    (dir, db)
}

#[test]
fn export_fails_closed_when_the_floor_cannot_be_represented() {
    let _guard = metrics_lock();
    let before = synthetic_count();
    let gvr = chain_gvr();
    let (_dir, db) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 20)
            .expect("one-sided source watermark");
    });
    db.seed_attestation(PUBKEY, 5, 10, Some("0xrow".into()), &gvr).expect("seed");
    db.seed_attestation(OTHER_PUBKEY, 1, 2, Some("0xok".into()), &gvr).expect("other seed");
    db.set_attestation_watermark(OTHER_PUBKEY, 1, 3).expect("other watermark");

    let err = db.export(&gvr).expect_err("whole export fails");
    assert_eq!(synthetic_count(), before, "no synthetic is counted when no file is produced");
    match err {
        SlashingError::UnrepresentableFloor { pubkey, source_bound, target_bound } => {
            assert_eq!(pubkey, PUBKEY);
            assert_eq!(source_bound, 20);
            assert_eq!(target_bound, 0);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }
    assert_eq!(db.get_attestations(PUBKEY).expect("rows").len(), 1);
    assert_eq!(db.get_attestations(OTHER_PUBKEY).expect("rows").len(), 1);
    assert!(db.get_attestation_watermark(PUBKEY).expect("wm").is_none(), "only att_source is set");
    assert_eq!(db.get_attestation_watermark(OTHER_PUBKEY).expect("wm"), Some((1, 3)));
}

#[test]
fn a_source_greater_than_target_import_still_exports() {
    let _guard = metrics_lock();
    let path = format!(
        "{}/tests/conformance/single_validator_source_greater_than_target.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("conformance file"))
            .expect("json");
    let interchange: InterchangeFormat =
        serde_json::from_value(raw["steps"][0]["interchange"].clone()).expect("interchange");
    let pubkey = interchange.data[0].pubkey.clone();
    let gvr = [0u8; 32];

    let db = SlashingDb::open_in_memory().expect("open");
    db.import(&interchange, &gvr).expect("import");

    let (source, target) = db.get_attestation_watermark(&pubkey).expect("wm").expect("pair");
    assert_eq!(source, 8);
    assert_eq!(target, 8);

    let file = db.export(&gvr).expect("export");
    let record = only_validator(&file, &pubkey);
    assert_eq!(attestation_triples(record), vec![(8, 8, None)]);
    let synthetic = &record.signed_attestations[0];
    assert_eq!(synthetic.source_epoch, "8");
    assert_eq!(synthetic.target_epoch, "8");
}

#[test]
fn import_raises_the_stored_source_above_both_incoming_maxima() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let (_dir, db) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 8).expect("source");
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, 7).expect("target");
    });
    let (source, target) = db.get_attestation_watermark(PUBKEY).unwrap().unwrap();
    assert_eq!(source, 8);
    assert_eq!(target, 7);

    db.import(&interchange(vec![att("1", "2", None)], vec![]), &gvr).expect("import");
    let (source, target) = db.get_attestation_watermark(PUBKEY).unwrap().unwrap();
    assert_eq!(source, 8, "stored source stays");
    assert_eq!(target, 8, "target is raised to the stored source");
}

#[test]
fn import_raises_the_target_when_the_incoming_target_is_below_the_stored_source() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let (_dir, db) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 20).expect("source");
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, 12).expect("target");
    });

    db.import(&interchange(vec![att("9", "15", None)], vec![]), &gvr).expect("import");
    let (source, target) = db.get_attestation_watermark(PUBKEY).unwrap().unwrap();
    assert_eq!(source, 20);
    assert_eq!(target, 20, "incoming target 15 is still below the stored source");
}

/// A wrapped source watermark (`2^63`) stays, and the import of any file fails
/// closed. A signed `MAX` would write `S* = 4` and let the import commit.
#[test]
fn import_keeps_a_wrapped_source_watermark_and_inserts_nothing() {
    let _guard = metrics_lock();
    let (_dir, db) = open_after_second_connection(|conn| {
        insert_legacy_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, i64::MIN);
        insert_legacy_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, 12);
    });

    let block = InterchangeBlock { slot: "7".to_string(), signing_root: None };
    let err = db
        .import(&interchange(vec![att("4", "13", None)], vec![block]), &chain_gvr())
        .expect_err("the target cannot follow the source");
    assert!(
        matches!(
            err,
            SlashingError::OutOfRange { field: "target_epoch", value } if value == WRAPPED_EPOCH
        ),
        "got {err:?}"
    );
    assert_eq!(db.get_attestation_watermark(PUBKEY).expect("wm"), Some((WRAPPED_EPOCH, 12)));
    assert_eq!(db.get_block_watermark(PUBKEY).expect("block wm"), None);
    assert!(db.get_attestations(PUBKEY).expect("atts").is_empty(), "no attestation row");
    assert!(db.get_blocks(PUBKEY).expect("blocks").is_empty(), "no block row");
}

#[test]
fn inverted_watermarks_export_with_the_target_clamped() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let (_dir, db) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 8).expect("source");
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, 7).expect("target");
    });
    // Target 8 is above the pre-clamp target 7 and equal to the clamped target,
    // so filtering on the clamped target would drop the row. Source 9 does not
    // raise the fixed point (`9 < 8` is false).
    db.seed_attestation(PUBKEY, 9, 8, Some("0xrow".into()), &gvr).expect("row above target");

    let file = db.export(&gvr).expect("export");
    let triples = attestation_triples(only_validator(&file, PUBKEY));
    let floor = triples.iter().find(|row| row.2.is_none()).expect("synthetic floor");
    assert_eq!(floor.0, 8);
    assert_eq!(floor.1, 8);
    assert!(
        triples.iter().any(|row| row.0 == 9 && row.1 == 8 && row.2.as_deref() == Some("0xrow")),
        "row above the pre-clamp target must still be emitted, got {triples:?}"
    );
}

#[test]
fn one_sided_watermark_at_i64_max_still_refuses() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let limit = i64::MAX as u64;
    let before = synthetic_count();

    let (_dir, source_only) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, limit)
            .expect("source at i64::MAX");
    });
    match source_only.export(&gvr).expect_err("source-only") {
        SlashingError::UnrepresentableFloor { source_bound, target_bound, .. } => {
            assert_eq!(source_bound, limit);
            assert_eq!(target_bound, 0);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }

    let (_dir, target_only) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, limit)
            .expect("target at i64::MAX");
    });
    match target_only.export(&gvr).expect_err("target-only") {
        SlashingError::UnrepresentableFloor { source_bound, target_bound, .. } => {
            assert_eq!(source_bound, 0);
            assert_eq!(target_bound, limit);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }
    assert_eq!(synthetic_count(), before, "a refused export counts no synthetic");
}

/// RSA NIT 5 on #900. A row stored as `(i64::MIN, 101)` reads back as source
/// `2^63`. Ordered watermarks include it in the fixed point, so export clamps
/// to `(2^63, 2^63)` and does not lower that source. Re-import is `OutOfRange`.
/// Signing `(99, 102)` is refused, because it surrounds the row.
#[test]
fn legacy_source_wrapped_row_clamps_the_export_floor_and_refuses_a_surround() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let wrapped = 1_u64 << 63;
    let (_dir, db) = open_after_second_connection(|conn| {
        conn.execute(
            "INSERT INTO attestations \
             (client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root) \
             VALUES ('local-vc', ?1, ?2, ?3, '0xleg', ?4)",
            (PUBKEY, i64::MIN, 101_i64, CHAIN_GVR_HEX),
        )
        .expect("legacy source-wrapped row");
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 1).expect("source");
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationTarget, 101).expect("target");
    });

    let rows = db.get_attestations(PUBKEY).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source_epoch, wrapped);
    assert_eq!(rows[0].target_epoch, 101);

    let file = db.export(&gvr).expect("export clamps instead of UnrepresentableFloor");
    assert_eq!(attestation_triples(only_validator(&file, PUBKEY)), vec![(wrapped, wrapped, None)]);
    let (source, target) = db.get_attestation_watermark(PUBKEY).expect("wm").expect("pair");
    assert_eq!(source, 1);
    assert_eq!(target, 101);

    let err = db
        .reserve_attestation(PUBKEY, 99, 102, Some("0xnext".into()), &gvr)
        .expect_err("(99, 102) surrounds the wrapped row");
    assert!(
        matches!(
            err,
            SlashingError::SlashableAttestation(
                AttestationSlashingViolation::SurroundingVote { .. }
            )
        ),
        "got {err:?}"
    );

    let destination = SlashingDb::open_in_memory().expect("destination");
    let err = destination.import(&file, &gvr).expect_err("2^63 floor is not a signed epoch");
    match err {
        SlashingError::InvalidInterchangeFormat(msg) => {
            assert!(
                msg.ends_with("signed_attestations[0]: source_epoch is above i64::MAX"),
                "{msg}"
            );
        }
        other => panic!("expected InvalidInterchangeFormat, got {other:?}"),
    }
}

fn pubkey_of(byte: u8) -> String {
    format!("0x{}", hex::encode([byte; 48]))
}

fn insert_legacy_block(conn: &rusqlite::Connection, pubkey: &str, slot: i64) {
    conn.execute(
        "INSERT INTO blocks \
         (client_cn, pubkey, slot, signing_root, genesis_validators_root) \
         VALUES ('local-vc', ?1, ?2, '0xleg', ?3)",
        (pubkey, slot, CHAIN_GVR_HEX),
    )
    .expect("legacy block");
}

/// Admission input for a DELETE export: attestation and block rows of the
/// requested keys only. A watermark is not a row. A legacy `i64::MIN` cell
/// (the stored form of `2^63`) is still a row.
#[test]
fn history_row_count_counts_only_the_requested_keys() {
    let gvr = chain_gvr();
    let with_rows = pubkey_of(0x11);
    let also_rows = pubkey_of(0x22);
    let watermark_only = pubkey_of(0x33);
    let unrequested = pubkey_of(0x44);
    let wrapped = pubkey_of(0x55);
    let (_dir, db) = open_after_second_connection(|conn| {
        insert_legacy_attestation(conn, &wrapped, i64::MIN, 4);
        insert_legacy_block(conn, &wrapped, i64::MIN);
    });
    db.seed_attestation(&with_rows, 1, 2, None, &gvr).expect("first attestation");
    db.seed_attestation(&with_rows, 1, 3, None, &gvr).expect("second attestation");
    db.seed_block(&with_rows, 9, None, &gvr).expect("block");
    db.seed_attestation(&also_rows, 4, 5, None, &gvr).expect("other attestation");
    db.set_attestation_watermark(&watermark_only, 1, 2).expect("watermark only");
    db.seed_attestation(&unrequested, 8, 8, None, &gvr).expect("unrequested attestation");
    db.seed_block(&unrequested, 8, None, &gvr).expect("unrequested block");

    let requested = [with_rows.clone(), also_rows.clone(), watermark_only.clone(), wrapped.clone()];
    assert_eq!(
        db.history_row_count(&requested).expect("count"),
        6,
        "two attestations, one block, one other attestation, and the wrapped attestation plus wrapped block"
    );
    assert_eq!(db.history_row_count(std::slice::from_ref(&with_rows)).expect("one key"), 3);
    assert_eq!(db.history_row_count(std::slice::from_ref(&watermark_only)).expect("wm"), 0);
    assert_eq!(db.history_row_count(&[]).expect("empty"), 0);
    assert_eq!(
        db.history_row_count(&[with_rows.clone(), with_rows.to_uppercase()]).expect("dedup"),
        3,
        "case variants are one key and are not counted twice"
    );
    assert_eq!(db.history_row_count(std::slice::from_ref(&also_rows)).expect("subset"), 1);
    assert_eq!(db.history_row_count(std::slice::from_ref(&wrapped)).expect("wrapped"), 2);
}

/// More distinct keys than the bundled SQLite variable limit (32,766).
const KEYS_PAST_THE_VARIABLE_LIMIT: usize = 40_000;

fn distinct_pubkey(index: usize) -> String {
    format!("0x{index:096x}")
}

/// A request with more keys than one statement can bind is still counted.
/// The keys with rows are the first and the last, so a count that reads only
/// one part of the request is short.
#[test]
fn history_row_count_counts_a_request_past_the_sqlite_variable_limit() {
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("db");
    let requested: Vec<String> = (0..KEYS_PAST_THE_VARIABLE_LIMIT).map(distinct_pubkey).collect();
    let first = requested.first().expect("first key").clone();
    let last = requested.last().expect("last key").clone();
    db.seed_attestation(&first, 1, 2, None, &gvr).expect("first attestation");
    db.seed_block(&first, 3, None, &gvr).expect("first block");
    db.seed_attestation(&last, 4, 5, None, &gvr).expect("last attestation");

    let count = db.history_row_count(&requested);
    assert_eq!(count.ok(), Some(3), "two rows of the first key and one row of the last key");
}

/// A key that the request names many times is counted once, also when its
/// copies are more than one statement can bind.
#[test]
fn history_row_count_counts_a_repeated_key_once() {
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("db");
    let key = pubkey_of(0x66);
    db.seed_attestation(&key, 1, 2, None, &gvr).expect("attestation");
    db.seed_block(&key, 3, None, &gvr).expect("block");
    let requested: Vec<String> = (0..KEYS_PAST_THE_VARIABLE_LIMIT)
        .map(|index| if index % 2 == 0 { key.clone() } else { key.to_uppercase() })
        .collect();

    let count = db.history_row_count(&requested);
    assert_eq!(count.ok(), Some(2), "one key with one attestation and one block");
}

/// A query failure is not an empty history. Treating it as `0` would admit a
/// DELETE as if the key had no rows.
#[test]
fn history_row_count_query_error_is_not_zero() {
    // Drop after `open`: reopening would run the schema migration and recreate
    // the table, and an empty table is a real zero, not a query failure.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("slashing.db");
    let db = SlashingDb::open(&path).expect("open");
    {
        let conn = rusqlite::Connection::open(&path).expect("second connection");
        conn.execute_batch("DROP TABLE attestations;").expect("drop attestations");
    }
    let err = db
        .history_row_count(std::slice::from_ref(&PUBKEY.to_string()))
        .expect_err("a missing table must fail the count");
    assert!(matches!(err, SlashingError::DatabaseError(_)), "{err:?}");
}

/// `i64::MIN` stored by the old `as i64` bind. Readers cast it back to `2^63`.
const WRAPPED_EPOCH: u64 = 1 << 63;

fn insert_legacy_attestation(conn: &rusqlite::Connection, pubkey: &str, source: i64, target: i64) {
    conn.execute(
        "INSERT INTO attestations \
         (client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root) \
         VALUES ('local-vc', ?1, ?2, ?3, '0xleg', ?4)",
        (pubkey, source, target, CHAIN_GVR_HEX),
    )
    .expect("legacy attestation");
}

fn insert_legacy_watermark(
    conn: &rusqlite::Connection,
    pubkey: &str,
    kind: WatermarkKind,
    value: i64,
) {
    conn.execute(
        "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
        (pubkey, kind.as_sql_str(), value),
    )
    .expect("legacy watermark");
}

/// The range scan without a lock gives the error that `import` gives.
#[test]
fn validate_interchange_ranges_refuses_what_import_refuses() {
    let _guard = metrics_lock();
    let big = (1_u64 << 63).to_string();
    let block = |slot: &str| InterchangeBlock { slot: slot.to_string(), signing_root: None };
    let mut second_record = interchange(vec![att("1", "2", None)], vec![]);
    second_record.data.push(interchange(vec![], vec![block(&big)]).data.remove(0));
    for file in [
        interchange(vec![att("x", &big, None)], vec![]),
        interchange(vec![att(&big, "x", None)], vec![]),
        interchange(vec![att("1", &big, None)], vec![block("x")]),
        interchange(vec![att("1", "2", None)], vec![block(&big)]),
        second_record,
        interchange(vec![att("1", "2", Some("0xabcd".into()))], vec![]),
        interchange(
            vec![],
            vec![InterchangeBlock { slot: "3".into(), signing_root: Some("0x".into()) }],
        ),
    ] {
        let scanned = SlashingDb::validate_interchange_ranges(&file).expect_err("refused");
        let db = SlashingDb::open_in_memory().expect("open");
        let imported = db.import(&file, &chain_gvr()).expect_err("refused");
        assert_eq!(scanned.to_string(), imported.to_string());
    }
    let good = interchange(vec![att("1", "2", None)], vec![block(&i64::MAX.to_string())]);
    SlashingDb::validate_interchange_ranges(&good).expect("in range");
}

#[test]
fn export_pubkeys_returns_only_the_requested_key() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    let other = pubkey_of(0x22);
    db.seed_attestation(PUBKEY, 1, 2, Some("0xa".into()), &gvr).expect("requested row");
    db.seed_block(PUBKEY, 7, Some("0xb".into()), &gvr).expect("requested block");
    db.seed_attestation(&other, 9, 9, Some("0xc".into()), &gvr).expect("other row");
    db.set_attestation_watermark(&other, 4, 9).expect("other watermark");

    let (file, history) =
        db.export_pubkeys(&gvr, &[PUBKEY.to_string()]).expect("export the requested key");
    assert_eq!(file.data.len(), 1);
    assert_eq!(file.data[0].pubkey, PUBKEY);
    assert_eq!(history, vec![PUBKEY.to_string()]);
    assert!(file.data[0].signed_attestations.iter().any(|att| att.source_epoch == "1"));
    assert!(file.data[0].signed_blocks.iter().any(|block| block.slot == "7"));
    assert!(file.data.iter().all(|record| record.pubkey != other));

    let (duplicated, duplicated_history) = db
        .export_pubkeys(&gvr, &[PUBKEY.to_string(), PUBKEY.to_string()])
        .expect("duplicate request");
    assert_eq!(duplicated.data.len(), 1);
    assert_eq!(duplicated.data[0].pubkey, PUBKEY);
    assert_eq!(duplicated_history, vec![PUBKEY.to_string()]);

    let upper = PUBKEY.to_uppercase();
    let bare = PUBKEY.trim_start_matches("0x").to_string();
    let (cased, cased_history) =
        db.export_pubkeys(&gvr, &[upper, bare]).expect("case and bare hex are the same key");
    assert_eq!(cased.data.len(), 1);
    assert_eq!(cased.data[0].pubkey, PUBKEY);
    assert_eq!(cased_history, vec![PUBKEY.to_string()]);
    assert!(cased.data[0].signed_attestations.iter().any(|att| att.target_epoch == "2"));
}

#[test]
fn export_pubkeys_skips_an_unrequested_unrepresentable_key() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let healthy = pubkey_of(0x11);
    let (_dir, db) = open_after_second_connection(|conn| {
        raise_watermark(conn, PUBKEY, WatermarkKind::AttestationSource, 20)
            .expect("one-sided source watermark");
    });
    db.seed_attestation(PUBKEY, 5, 10, Some("0xbad".into()), &gvr).expect("bad row");
    db.seed_attestation(&healthy, 1, 2, Some("0xok".into()), &gvr).expect("healthy row");
    db.set_attestation_watermark(&healthy, 1, 3).expect("healthy watermark");

    let (file, history) = db
        .export_pubkeys(&gvr, std::slice::from_ref(&healthy))
        .expect("the unrequested key must not fail this");
    assert_eq!(file.data.len(), 1);
    assert_eq!(file.data[0].pubkey, healthy);
    assert_eq!(history, vec![healthy.clone()]);
    assert!(file.data.iter().all(|record| record.pubkey != PUBKEY));

    match db.export_pubkeys(&gvr, &[PUBKEY.to_string()]).expect_err("requested one-sided key") {
        SlashingError::UnrepresentableFloor { pubkey, source_bound, target_bound } => {
            assert_eq!(pubkey, PUBKEY);
            assert_eq!(source_bound, 20);
            assert_eq!(target_bound, 0);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }
    match db
        .export_pubkeys(&gvr, &[healthy.clone(), PUBKEY.to_string()])
        .expect_err("a requested unrepresentable key fails the whole call")
    {
        SlashingError::UnrepresentableFloor { pubkey, .. } => assert_eq!(pubkey, PUBKEY),
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }
    assert_eq!(db.get_attestations(PUBKEY).expect("bad rows").len(), 1);
    assert_eq!(db.get_attestations(&healthy).expect("healthy rows").len(), 1);
    assert_eq!(db.get_attestation_watermark(&healthy).expect("wm"), Some((1, 3)));
}

#[test]
fn export_pubkeys_gives_an_empty_record_for_an_unknown_key_and_counts_a_watermark_only_key_as_history(
) {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    let pruned = pubkey_of(0x31);
    let unknown = pubkey_of(0x32);
    db.seed_attestation(&pruned, 5, 10, Some("0xrow".into()), &gvr).expect("row");
    db.set_attestation_watermark(&pruned, 1, 11).expect("watermark");
    db.prune_below_watermarks().expect("prune");
    assert!(db.get_attestations(&pruned).expect("pruned rows").is_empty());
    assert_eq!(db.get_attestation_watermark(&pruned).expect("wm"), Some((5, 11)));

    let (file, history) =
        db.export_pubkeys(&gvr, &[unknown.clone(), pruned.clone()]).expect("unknown and pruned");
    assert_eq!(file.data.len(), 2);
    assert_eq!(file.data[0].pubkey, unknown);
    assert!(file.data[0].signed_attestations.is_empty());
    assert!(file.data[0].signed_blocks.is_empty());
    assert_eq!(file.data[1].pubkey, pruned);
    assert_eq!(attestation_triples(&file.data[1]), vec![(5, 11, None)]);
    assert_eq!(history, vec![pruned.clone()]);

    let upper_unknown = unknown.to_uppercase();
    let (once, once_history) =
        db.export_pubkeys(&gvr, &[unknown.clone(), upper_unknown]).expect("duplicate unknown");
    assert_eq!(once.data.len(), 1);
    assert_eq!(once.data[0].pubkey, unknown);
    assert!(once_history.is_empty());

    let block_only = pubkey_of(0x33);
    db.set_block_watermark(&block_only, 8).expect("block-only watermark");
    let (block_file, block_history) = db
        .export_pubkeys(&gvr, std::slice::from_ref(&block_only))
        .expect("block-only watermark is history");
    assert_eq!(block_file.data.len(), 1);
    assert!(block_file.data[0].signed_attestations.is_empty());
    assert_eq!(block_file.data[0].signed_blocks.len(), 1);
    assert_eq!(block_file.data[0].signed_blocks[0].slot, "8");
    assert_eq!(block_history, vec![block_only]);

    let (empty, empty_history) = db.export_pubkeys(&gvr, &[]).expect("empty request");
    assert!(empty.data.is_empty());
    assert!(empty_history.is_empty());
    assert_eq!(db.get_attestation_watermark(&pruned).expect("wm unchanged"), Some((5, 11)));
}

#[test]
fn export_pubkeys_reads_wrapped_legacy_rows_in_the_u64_domain() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let source_row = pubkey_of(0x41);
    let target_row = pubkey_of(0x42);
    let both_row = pubkey_of(0x43);
    let source_wm = pubkey_of(0x51);
    let target_wm = pubkey_of(0x52);
    let both_wm = pubkey_of(0x53);
    let source_only = pubkey_of(0x61);
    let target_only = pubkey_of(0x62);
    let healthy = pubkey_of(0x71);

    let (dir, db) = open_after_second_connection(|conn| {
        insert_legacy_attestation(conn, &source_row, i64::MIN, 101);
        insert_legacy_attestation(conn, &target_row, 10, i64::MIN);
        insert_legacy_attestation(conn, &both_row, i64::MIN, i64::MIN);
        insert_legacy_watermark(conn, &source_wm, WatermarkKind::AttestationSource, i64::MIN);
        insert_legacy_watermark(conn, &source_wm, WatermarkKind::AttestationTarget, 5);
        insert_legacy_watermark(conn, &target_wm, WatermarkKind::AttestationSource, 5);
        insert_legacy_watermark(conn, &target_wm, WatermarkKind::AttestationTarget, i64::MIN);
        insert_legacy_watermark(conn, &both_wm, WatermarkKind::AttestationSource, i64::MIN);
        insert_legacy_watermark(conn, &both_wm, WatermarkKind::AttestationTarget, i64::MIN);
        insert_legacy_watermark(conn, &source_only, WatermarkKind::AttestationSource, i64::MIN);
        insert_legacy_watermark(conn, &target_only, WatermarkKind::AttestationTarget, i64::MIN);
    });

    db.set_attestation_watermark(&source_row, 1, 101).expect("source-row watermarks");
    db.set_attestation_watermark(&target_row, 1, 20).expect("target-row watermarks");
    db.set_attestation_watermark(&both_row, 1, 20).expect("both-row watermarks");
    db.seed_attestation(&healthy, 1, 2, Some("0xok".into()), &gvr).expect("healthy");
    db.set_attestation_watermark(&healthy, 1, 3).expect("healthy watermark");

    let (healthy_file, healthy_history) = db
        .export_pubkeys(&gvr, std::slice::from_ref(&healthy))
        .expect("one-sided neighbours do not block");
    assert_eq!(healthy_file.data.len(), 1);
    assert_eq!(healthy_file.data[0].pubkey, healthy);
    assert_eq!(healthy_history, vec![healthy]);

    let (source_file, _) =
        db.export_pubkeys(&gvr, std::slice::from_ref(&source_row)).expect("source-wrapped row");
    assert_eq!(
        attestation_triples(only_validator(&source_file, &source_row)),
        vec![(WRAPPED_EPOCH, WRAPPED_EPOCH, None)]
    );

    let (target_file, _) =
        db.export_pubkeys(&gvr, std::slice::from_ref(&target_row)).expect("target-wrapped row");
    assert_eq!(
        attestation_triples(only_validator(&target_file, &target_row)),
        vec![(1, 20, None), (10, WRAPPED_EPOCH, Some("0xleg".into()))]
    );

    let (both_file, _) =
        db.export_pubkeys(&gvr, std::slice::from_ref(&both_row)).expect("both columns wrapped");
    assert_eq!(
        attestation_triples(only_validator(&both_file, &both_row)),
        vec![(1, 20, None), (WRAPPED_EPOCH, WRAPPED_EPOCH, Some("0xleg".into()))]
    );

    let (source_wm_file, _) = db
        .export_pubkeys(&gvr, std::slice::from_ref(&source_wm))
        .expect("wrapped source watermark");
    assert_eq!(
        attestation_triples(only_validator(&source_wm_file, &source_wm)),
        vec![(WRAPPED_EPOCH, WRAPPED_EPOCH, None)]
    );
    let (target_wm_file, _) = db
        .export_pubkeys(&gvr, std::slice::from_ref(&target_wm))
        .expect("wrapped target watermark");
    assert_eq!(
        attestation_triples(only_validator(&target_wm_file, &target_wm)),
        vec![(5, WRAPPED_EPOCH, None)]
    );
    let (both_wm_file, both_wm_history) =
        db.export_pubkeys(&gvr, std::slice::from_ref(&both_wm)).expect("both watermarks wrapped");
    assert_eq!(
        attestation_triples(only_validator(&both_wm_file, &both_wm)),
        vec![(WRAPPED_EPOCH, WRAPPED_EPOCH, None)]
    );
    assert_eq!(both_wm_history, vec![both_wm.clone()]);

    match db
        .export_pubkeys(&gvr, std::slice::from_ref(&source_only))
        .expect_err("source-only wrapped watermark")
    {
        SlashingError::UnrepresentableFloor { source_bound, target_bound, .. } => {
            assert_eq!(source_bound, WRAPPED_EPOCH);
            assert_eq!(target_bound, 0);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }
    match db
        .export_pubkeys(&gvr, std::slice::from_ref(&target_only))
        .expect_err("target-only wrapped watermark")
    {
        SlashingError::UnrepresentableFloor { source_bound, target_bound, .. } => {
            assert_eq!(source_bound, 0);
            assert_eq!(target_bound, WRAPPED_EPOCH);
        }
        other => panic!("expected UnrepresentableFloor, got {other:?}"),
    }

    let path = dir.path().join("slashing.db");
    let conn = rusqlite::Connection::open(&path).expect("read back");
    let stored_source: i64 = conn
        .query_row(
            "SELECT value FROM watermarks WHERE pubkey = ?1 AND watermark_type = 'att_source'",
            [&source_only],
            |row| row.get(0),
        )
        .expect("source-only watermark");
    assert_eq!(stored_source, i64::MIN, "export must not rewrite a wrapped watermark");
    let stored_target: i64 = conn
        .query_row(
            "SELECT value FROM watermarks WHERE pubkey = ?1 AND watermark_type = 'att_target'",
            [&target_only],
            |row| row.get(0),
        )
        .expect("target-only watermark");
    assert_eq!(stored_target, i64::MIN, "export must not rewrite a wrapped watermark");
    let stored_row_source: i64 = conn
        .query_row("SELECT source_epoch FROM attestations WHERE pubkey = ?1", [&both_row], |row| {
            row.get(0)
        })
        .expect("wrapped row");
    assert_eq!(stored_row_source, i64::MIN, "export must not rewrite a wrapped row");
}

#[test]
fn export_pubkeys_reads_wrapped_legacy_blocks_in_the_u64_domain() {
    let _guard = metrics_lock();
    let (_dir, db) = open_after_second_connection(|conn| {
        insert_legacy_block(conn, PUBKEY, -2);
        insert_legacy_block(conn, PUBKEY, i64::MIN);
    });
    db.set_block_watermark(PUBKEY, 7).expect("watermark");

    let (file, _) = db.export_pubkeys(&chain_gvr(), &[PUBKEY.to_string()]).expect("export");
    let slots: Vec<&str> = file.data[0].signed_blocks.iter().map(|b| b.slot.as_str()).collect();
    assert_eq!(slots, ["7", "9223372036854775808", "18446744073709551614"]);
}

#[test]
fn a_request_for_text_that_is_not_a_pubkey_is_refused() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    for text in ["0xzz", "", "0x12", &PUBKEY[..96], &format!("{PUBKEY}00")] {
        let requested = [PUBKEY.to_string(), text.to_string()];
        let export = db.export_pubkeys(&chain_gvr(), &requested);
        assert!(matches!(export, Err(SlashingError::InvalidPubkey(_))), "{text:?}: {export:?}");
        let rows = db.history_row_count(&requested);
        assert!(matches!(rows, Err(SlashingError::InvalidPubkey(_))), "{text:?}: {rows:?}");
    }
}

#[test]
fn exports_get_smaller() {
    let _guard = metrics_lock();
    let before_metric = synthetic_count();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 1, 2, Some("0xa".into()), &gvr).expect("seed");
    db.seed_attestation(PUBKEY, 3, 4, Some("0xb".into()), &gvr).expect("seed");
    db.seed_attestation(PUBKEY, 5, 6, Some("0xc".into()), &gvr).expect("seed");
    let before_rows = db.get_attestations(PUBKEY).expect("rows").len();
    assert_eq!(before_rows, 3);
    db.set_attestation_watermark(PUBKEY, 1, 10).expect("watermark");
    db.prune_below_watermarks().expect("prune");

    let file = db.export(&gvr).expect("export");
    let triples = attestation_triples(only_validator(&file, PUBKEY));
    assert!(triples.len() < before_rows, "pruned export must be smaller than the pre-prune rows");
    assert_eq!(triples, vec![(5, 10, None)]);
    assert_eq!(synthetic_count(), before_metric + 1);
}

#[test]
fn export_import_export_is_non_weakening_and_bounded_by_the_surviving_maxima() {
    let _guard = metrics_lock();
    let before = synthetic_count();
    let gvr = chain_gvr();
    let db = SlashingDb::open_in_memory().expect("open");
    db.seed_attestation(PUBKEY, 5, 10, Some("0xlow".into()), &gvr).expect("seed");
    db.seed_attestation(PUBKEY, 8, 20, Some(canonical("44")), &gvr).expect("seed");
    db.set_attestation_watermark(PUBKEY, 1, 11).expect("att watermark");
    db.seed_block(PUBKEY, 3, Some("0xoldblk".into()), &gvr).expect("block");
    db.seed_block(PUBKEY, 9, Some(canonical("99")), &gvr).expect("block");
    db.set_block_watermark(PUBKEY, 4).expect("block watermark");

    let first = db.export(&gvr).expect("first export");
    let record = only_validator(&first, PUBKEY);
    assert_eq!(attestation_triples(record), vec![(5, 11, None), (8, 20, Some(canonical("44")))]);
    assert_eq!(record.signed_blocks.len(), 2);
    assert_eq!(record.signed_blocks[0].slot, "4");
    assert!(record.signed_blocks[0].signing_root.is_none());
    assert_eq!(record.signed_blocks[1].slot, "9");
    assert_eq!(record.signed_blocks[1].signing_root.as_deref(), Some(canonical("99").as_str()));

    let destination = SlashingDb::open_in_memory().expect("destination");
    destination.import(&first, &gvr).expect("import");
    let second = destination.export(&gvr).expect("second export");
    // Each export writes one attestation floor and one block floor.
    assert_eq!(synthetic_count(), before + 4, "one increment per synthesised record");

    model_refuses_grid(&first, &second, PUBKEY, 24);
    floors_bounded_by_surviving_maxima(&first, &second, PUBKEY);

    // Not equivalence. Import ratchets to the file maxima, so the second file
    // refuses candidates the first still allows.
    let attestation = Candidate::Attestation {
        source_epoch: 6,
        target_epoch: 12,
        signing_root: Some("0xfresh-witness".into()),
    };
    assert!(!refuses(&first, PUBKEY, &attestation), "first file allows (6, 12)");
    assert!(refuses(&second, PUBKEY, &attestation), "second file refuses (6, 12)");
    let block = Candidate::Block { slot: 5, signing_root: Some("0xfresh-slot".into()) };
    assert!(!refuses(&first, PUBKEY, &block), "first file allows slot 5");
    assert!(refuses(&second, PUBKEY, &block), "second file refuses slot 5");
}

/// RR2-12: one small valid import records exactly one hold sample and one
/// duration sample.
#[test]
fn import_records_one_conn_hold_sample() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    let hold_before = hold_samples();
    let duration_before = duration_samples();

    db.import(&interchange(vec![att("1", "2", None)], vec![]), &gvr).expect("small import");

    assert_eq!(hold_samples(), hold_before + 1, "one import records one conn-hold sample");
    assert_eq!(duration_samples(), duration_before + 1, "one import records one duration sample");
}

/// RR2-12: `conn_hold_ms` is `conn.lock()` → `COMMIT` only.
///
/// A format-version rejection and a genesis-validators-root rejection happen
/// before the lock, so they record a duration sample and no hold sample.
/// A successful import whose pre-lock work is paused records a hold sample
/// much smaller than the whole call: the pause stands in for a payload that
/// parses slowly and then commits quickly. Numeric field parsing runs before
/// the lock (RR2-13).
#[test]
fn import_conn_hold_covers_lock_to_commit_not_pre_lock_parse() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();

    let hold_before = hold_samples();
    let duration_before = duration_samples();
    let bad_version = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "4".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![],
    };
    let err = db.import(&bad_version, &gvr).expect_err("unsupported version");
    assert!(matches!(err, SlashingError::InvalidInterchangeFormat(_)));
    assert_eq!(hold_samples(), hold_before, "format-version check must not take conn");
    assert_eq!(duration_samples(), duration_before + 1, "the whole call is still timed");

    let hold_before = hold_samples();
    let duration_before = duration_samples();
    let bad_gvr = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: "0xnot-a-root".to_string(),
        },
        data: vec![],
    };
    let err = db.import(&bad_gvr, &gvr).expect_err("gvr mismatch");
    assert!(matches!(err, SlashingError::GenesisValidatorsRootMismatch { .. }));
    assert_eq!(hold_samples(), hold_before, "GVR check must not take conn");
    assert_eq!(duration_samples(), duration_before + 1);

    let pause = Duration::from_millis(80);
    SlashingDb::set_import_pre_lock_pause_for_test(Some(pause));
    struct ClearPause;
    impl Drop for ClearPause {
        fn drop(&mut self) {
            SlashingDb::set_import_pre_lock_pause_for_test(None);
        }
    }
    let _clear = ClearPause;

    let hold_before = hold_samples();
    let duration_before = duration_samples();
    let hold_sum_before = hold_sum_ms();
    let duration_sum_before = duration_sum_ms();
    db.import(&interchange(vec![att("3", "4", None)], vec![]), &gvr)
        .expect("slow parse, quick commit");
    assert_eq!(hold_samples(), hold_before + 1);
    assert_eq!(duration_samples(), duration_before + 1);
    let hold_ms = hold_sum_ms() - hold_sum_before;
    let duration_ms = duration_sum_ms() - duration_sum_before;
    let pause_ms = pause.as_secs_f64() * 1000.0;
    assert!(
        duration_ms + 5.0 >= pause_ms,
        "duration {duration_ms} ms must include the {pause_ms} ms pre-lock pause"
    );
    assert!(
        hold_ms < duration_ms - pause_ms / 2.0,
        "conn_hold {hold_ms} ms is lock→COMMIT; duration {duration_ms} ms includes the pre-lock pause"
    );
}

/// RR2-13: the #525 fixture (a valid row, then a malformed epoch) no longer
/// takes `conn`. `parse_interchange` rejects the file first, so there is no
/// hold sample and the valid prefix does not land (SC-02).
#[test]
fn malformed_epoch_after_a_valid_row_does_not_take_conn() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    let hold_before = hold_samples();
    let duration_before = duration_samples();

    let file = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![
            ValidatorRecord {
                pubkey: PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("1", "2", None)],
            },
            ValidatorRecord {
                pubkey: OTHER_PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("not_a_number", "3", None)],
            },
        ],
    };
    let err = db.import(&file, &gvr).expect_err("malformed epoch is rejected before the lock");
    assert!(matches!(err, SlashingError::InvalidInterchangeFormat(_)));
    assert_eq!(hold_samples(), hold_before, "a malformed numeric field must not take conn");
    assert_eq!(duration_samples(), duration_before + 1, "the whole call is still timed");
    assert!(
        db.get_attestations(PUBKEY).expect("rows").is_empty(),
        "a malformed numeric field must not keep the valid prefix"
    );
    assert!(db.get_attestations(OTHER_PUBKEY).expect("rows").is_empty());
}

/// RR2-13: a malformed numeric field returns `Err` without taking `conn`.
///
/// Invalid JSON, a bad format version, and a genesis-validators-root mismatch
/// are already rejected outside the mutex. This targets numeric fields only
/// (`source_epoch`, `target_epoch`, `slot`). A valid prefix in the same file
/// must not land.
#[test]
fn malformed_numeric_field_errors_without_taking_the_conn_mutex() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();

    let cases = [
        ("source_epoch", interchange(vec![att("not_a_number", "2", None)], vec![])),
        ("target_epoch", interchange(vec![att("1", "not_a_number", None)], vec![])),
        (
            "slot",
            interchange(
                vec![],
                vec![InterchangeBlock { slot: "not_a_number".to_string(), signing_root: None }],
            ),
        ),
    ];

    for (field, file) in cases {
        let hold_before = hold_samples();
        let duration_before = duration_samples();
        let err = db.import(&file, &gvr).unwrap_err();
        assert!(
            matches!(err, SlashingError::InvalidInterchangeFormat(ref msg) if msg.contains(field)),
            "{field} must be InvalidInterchangeFormat naming the field, got {err:?}"
        );
        assert_eq!(
            hold_samples(),
            hold_before,
            "{field} must not take the conn mutex (conn_hold_ms sample count unchanged)"
        );
        assert_eq!(duration_samples(), duration_before + 1, "{field} still times the whole call");
        assert!(db.get_attestations(PUBKEY).expect("rows").is_empty());
        assert!(db.get_blocks(PUBKEY).expect("blocks").is_empty());
    }

    let hold_before = hold_samples();
    let prefixed = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![
            ValidatorRecord {
                pubkey: PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("1", "2", None)],
            },
            ValidatorRecord {
                pubkey: OTHER_PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("3", "not_a_number", None)],
            },
        ],
    };
    let err = db.import(&prefixed, &gvr).expect_err("malformed target_epoch");
    assert!(matches!(err, SlashingError::InvalidInterchangeFormat(_)));
    assert_eq!(hold_samples(), hold_before, "prefixed malformed numeric field must not take conn");
    assert!(
        db.get_attestations(PUBKEY).expect("rows").is_empty(),
        "a malformed numeric field must not keep the valid prefix"
    );
    assert!(db.get_attestations(OTHER_PUBKEY).expect("rows").is_empty());
}

/// RR2-13 median `conn_hold_ms` for the 10 MB interchange on host `cursor`,
/// rustc 1.99.0 (`cargo nextest run --release`, wall clock).
///
/// Source: `plan/review-2026-10-03/measurements/rv15-conn-hold-10mb.md`.
const CONN_HOLD_10MB_BUDGET_MS: f64 = 658.322;

const TEN_MB_JSON_BYTES: usize = 10_026_526;
const TEN_MB_VALIDATORS: u64 = 26_737;
const TEN_MB_HISTORY_ROWS: u64 = 53_474;

struct TenMbInterchange {
    file: InterchangeFormat,
    json_bytes: usize,
    validators: u64,
}

/// Same shape as the RR2-13 measurement: compact JSON at least 10_000_000
/// bytes, one attestation and one block per validator, each with a 32-byte
/// signing root. The first size that clears the floor is 10,026,526 bytes
/// and 26,737 validators.
fn ten_mb_interchange() -> TenMbInterchange {
    const TARGET_BYTES: usize = 10_000_000;
    const SIGNING_ROOT: &str = "0x4ff6f743a43f3b4f95350831aeaf0a122a1a392922c45d804280284a69eb850b";

    let sample = ten_mb_validator(0, SIGNING_ROOT);
    let sample_len = serde_json::to_vec(&sample).expect("sample json").len();
    let empty = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![],
    };
    let empty_len = serde_json::to_vec(&empty).expect("empty json").len();
    let estimated = TARGET_BYTES.saturating_sub(empty_len.saturating_sub(2)) / sample_len.max(1);
    let mut n = u32::try_from(estimated).unwrap_or(u32::MAX).max(1);
    loop {
        let data: Vec<ValidatorRecord> =
            (0..n).map(|index| ten_mb_validator(index, SIGNING_ROOT)).collect();
        let file = InterchangeFormat {
            metadata: InterchangeMetadata {
                interchange_format_version: "5".to_string(),
                genesis_validators_root: CHAIN_GVR_HEX.to_string(),
            },
            data,
        };
        let bytes = serde_json::to_vec(&file).expect("interchange json");
        if bytes.len() >= TARGET_BYTES {
            return TenMbInterchange { file, json_bytes: bytes.len(), validators: u64::from(n) };
        }
        n = n.checked_add(1).expect("10 MB interchange validator count fits in u32");
    }
}

fn ten_mb_validator(index: u32, signing_root: &str) -> ValidatorRecord {
    let mut raw = [0x11u8; 48];
    raw[44..48].copy_from_slice(&index.to_be_bytes());
    ValidatorRecord {
        pubkey: format!("0x{}", hex::encode(raw)),
        signed_blocks: vec![InterchangeBlock {
            slot: "1".to_string(),
            signing_root: Some(signing_root.to_string()),
        }],
        signed_attestations: vec![att("1", "2", Some(signing_root.to_string()))],
    }
}

/// RR2-14: a real 10 MB import's `conn_hold_ms` stays within the recorded budget.
///
/// `#[ignore]`d so `cargo nextest run --workspace` does not run it. The check
/// opens an on-disk database (`SlashingDb::open`: WAL, `synchronous=EXTRA`,
/// mode `0o600`) and imports the RR2-13 payload. It fails when that hold
/// exceeds [`CONN_HOLD_10MB_BUDGET_MS`].
///
/// ```text
/// cargo nextest run --release -p rvc-slashing --test interchange \
///   --run-ignored ignored-only --no-capture \
///   -E 'test(conn_hold_for_10mb_import_stays_within_budget)'
/// ```
#[test]
#[ignore]
fn conn_hold_for_10mb_import_stays_within_budget() {
    let _guard = metrics_lock();
    rvc_slashing::metrics::init();

    let payload = ten_mb_interchange();
    let history_rows = payload.validators * 2;
    assert_eq!(
        payload.json_bytes, TEN_MB_JSON_BYTES,
        "10 MB payload byte size drifted from the RR2-13 measurement"
    );
    assert_eq!(payload.validators, TEN_MB_VALIDATORS, "validator count drifted");
    assert_eq!(history_rows, TEN_MB_HISTORY_ROWS, "history-row count drifted");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("slashing.db");
    let db = SlashingDb::open(&path).expect("open on-disk db");
    let gvr = chain_gvr();

    let hold_before = hold_sum_ms();
    let hold_n_before = hold_samples();
    db.import(&payload.file, &gvr).expect("10 MB import");
    let hold_ms = hold_sum_ms() - hold_before;
    eprintln!(
        "RV15_BUDGET json_bytes={} validators={} history_rows={history_rows} hold_ms={hold_ms:.3} budget_ms={CONN_HOLD_10MB_BUDGET_MS:.3}",
        payload.json_bytes, payload.validators,
    );
    assert_eq!(hold_samples(), hold_n_before + 1, "one 10 MB import records one conn-hold sample");
    assert!(
        hold_ms <= CONN_HOLD_10MB_BUDGET_MS,
        "10 MB import conn_hold {hold_ms:.3} ms exceeds the recorded budget {CONN_HOLD_10MB_BUDGET_MS} ms \
         (host cursor, rustc 1.99.0; payload {TEN_MB_JSON_BYTES} bytes / {TEN_MB_VALIDATORS} validators / \
         {TEN_MB_HISTORY_ROWS} history rows)"
    );
}

/// An interchange value above `i64::MAX` is refused before BEGIN.
/// Rows and watermarks already in the database stay as they were, including
/// when a valid record precedes the bad one in the same file.
#[test]
fn import_rejects_an_epoch_above_i64_max_before_begin() {
    let _guard = metrics_lock();
    let above = (1_u64 << 63).to_string();
    let cases = [
        ("target_epoch", interchange(vec![att("1", &above, None)], vec![])),
        ("source_epoch", interchange(vec![att(&above, "2", None)], vec![])),
        (
            "slot",
            interchange(vec![], vec![InterchangeBlock { slot: above.clone(), signing_root: None }]),
        ),
    ];

    for (field, file) in cases {
        let db = seeded_import_db();
        let hold_before = hold_samples();
        let err = db.import(&file, &chain_gvr()).expect_err(field);
        match err {
            SlashingError::InvalidInterchangeFormat(msg) => {
                assert!(msg.ends_with(&format!("{field} is above i64::MAX")), "{msg}");
                assert_no_echo(&msg, &above);
            }
            other => panic!("{field}: expected InvalidInterchangeFormat, got {other:?}"),
        }
        assert_eq!(
            hold_samples(),
            hold_before,
            "{field} must return before conn.lock() (conn_hold_ms sample count unchanged)"
        );
        assert_seed_unchanged(&db);
    }

    let db = seeded_import_db();
    let hold_before = hold_samples();
    let prefixed = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX.to_string(),
        },
        data: vec![
            ValidatorRecord {
                pubkey: PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("1", "2", None)],
            },
            ValidatorRecord {
                pubkey: OTHER_PUBKEY.to_string(),
                signed_blocks: vec![],
                signed_attestations: vec![att("4", &above, None)],
            },
        ],
    };
    let err = db.import(&prefixed, &chain_gvr()).expect_err("bad record after a valid one");
    match err {
        SlashingError::InvalidInterchangeFormat(msg) => {
            assert!(msg.starts_with("data[1] "), "{msg}");
            assert!(
                msg.ends_with("signed_attestations[0]: target_epoch is above i64::MAX"),
                "{msg}"
            );
        }
        other => panic!("expected InvalidInterchangeFormat, got {other:?}"),
    }
    assert_eq!(hold_samples(), hold_before, "a later bad record must return before conn.lock()");
    assert_seed_unchanged(&db);
    assert!(
        db.get_attestations(OTHER_PUBKEY).expect("other").is_empty(),
        "a later bad record must not keep the valid prefix"
    );
}

fn seeded_import_db() -> SlashingDb {
    let db = SlashingDb::open_in_memory().expect("open");
    let gvr = chain_gvr();
    db.reserve_block(PUBKEY, 9, Some("0xpre".into()), &gvr).expect("seed block");
    db.set_block_watermark(PUBKEY, 4).expect("block watermark");
    db.set_attestation_watermark(PUBKEY, 3, 8).expect("attestation watermark");
    db
}

fn assert_seed_unchanged(db: &SlashingDb) {
    let blocks = db.get_blocks(PUBKEY).expect("blocks");
    assert_eq!(blocks.len(), 1, "pre-existing block row must stay");
    assert_eq!(blocks[0].slot, 9);
    assert!(db.get_attestations(PUBKEY).expect("atts").is_empty(), "import must not add a row");
    assert_eq!(db.get_block_watermark(PUBKEY).expect("block wm"), Some(4));
    assert_eq!(db.get_attestation_watermark(PUBKEY).expect("att wm"), Some((3, 8)));
}

// ── #1256: the import stores each signing root in the v4 canonical form ────

fn blk(slot: &str, signing_root: Option<String>) -> InterchangeBlock {
    InterchangeBlock { slot: slot.to_string(), signing_root }
}

fn canonical(byte: &str) -> String {
    format!("0x{}", byte.repeat(32))
}

#[test]
fn import_stores_uppercase_and_bare_hex_signing_roots_in_the_canonical_form() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let file = interchange(
        vec![
            att("1", "2", Some(format!("0X{}", "AB".repeat(32)))),
            att("2", "3", Some("Cd".repeat(32))),
            att("3", "4", None),
        ],
        vec![blk("5", Some("ef".repeat(32))), blk("6", Some(format!("0x{}", "A1".repeat(32))))],
    );

    db.import(&file, &chain_gvr()).expect("a 32-byte root in any case and prefix form imports");

    let attestation_roots: Vec<Option<String>> = db
        .get_attestations(PUBKEY)
        .expect("attestations")
        .into_iter()
        .map(|a| a.signing_root.map(String::from))
        .collect();
    assert_eq!(attestation_roots, [Some(canonical("ab")), Some(canonical("cd")), None]);
    let block_roots: Vec<Option<String>> = db
        .get_blocks(PUBKEY)
        .expect("blocks")
        .into_iter()
        .map(|b| b.signing_root.map(String::from))
        .collect();
    assert_eq!(block_roots, [Some(canonical("ef")), Some(canonical("a1"))]);
}

/// Each text that is not 32 bytes of hex, after at most one `0x` or `0X`.
fn malformed_roots() -> Vec<String> {
    vec![
        "0xabcd".to_string(),
        String::new(),
        "0x".to_string(),
        canonical("ab")[..64].to_string(),
        format!("{}ab", canonical("ab")),
        format!("0x{}", "zz".repeat(32)),
        format!("0x0x{}", "ab".repeat(31)),
        format!("0x {}", &"ab".repeat(32)[1..]),
    ]
}

/// The error holds no part of `value` after its prefix: no run of 3 or more characters.
fn assert_no_echo(msg: &str, value: &str) {
    let body = value.strip_prefix("0x").unwrap_or(value).replace(' ', "");
    let chars: Vec<char> = body.chars().collect();
    for run in chars.windows(3) {
        let run: String = run.iter().collect();
        assert!(!msg.contains(&run), "{run:?} of {value:?} is in the error: {msg}");
    }
}

fn assert_nothing_imported(db: &SlashingDb, pubkey: &str) {
    assert!(db.get_attestations(pubkey).expect("attestations").is_empty(), "no attestation row");
    assert!(db.get_blocks(pubkey).expect("blocks").is_empty(), "no block row");
    assert_eq!(db.get_attestation_watermark(pubkey).expect("att wm"), None);
    assert_eq!(db.get_block_watermark(pubkey).expect("block wm"), None);
}

/// The message of a refused import. `hold_before` is [`hold_samples`] before the import.
fn refusal_message(imported: Result<(), SlashingError>, root: &str, hold_before: u64) -> String {
    match imported {
        Err(SlashingError::InvalidInterchangeFormat(msg)) => {
            assert_eq!(hold_samples(), hold_before, "root {root:?} is refused before conn.lock()");
            msg
        }
        other => panic!("root {root:?}: expected InvalidInterchangeFormat, got {other:?}"),
    }
}

#[test]
fn import_refuses_an_attestation_signing_root_that_is_not_32_bytes_and_names_the_record() {
    let _guard = metrics_lock();
    for root in malformed_roots() {
        let db = SlashingDb::open_in_memory().expect("open");
        let file = interchange(
            vec![att("1", "2", Some(canonical("ab"))), att("2", "3", Some(root.clone()))],
            vec![blk("5", Some(canonical("cd")))],
        );

        let hold_before = hold_samples();
        let msg = refusal_message(db.import(&file, &chain_gvr()), &root, hold_before);

        for part in [
            "data[0]",
            PUBKEY_TRUNCATED,
            "signed_attestations[1]",
            "source_epoch 2",
            "target_epoch 3",
            "signing_root is not 32 bytes of hex",
            &format!("({} characters)", root.chars().count()),
        ] {
            assert!(msg.contains(part), "root {root:?}: {part:?} missing from {msg:?}");
        }
        assert_no_echo(&msg, &root);
        assert_nothing_imported(&db, PUBKEY);
    }
}

#[test]
fn import_refuses_a_block_signing_root_that_is_not_32_bytes_and_names_the_record() {
    let _guard = metrics_lock();
    for root in malformed_roots() {
        let db = SlashingDb::open_in_memory().expect("open");
        let file = interchange(
            vec![att("1", "2", Some(canonical("ab")))],
            vec![blk("5", Some(canonical("cd"))), blk("6", Some(root.clone()))],
        );

        let hold_before = hold_samples();
        let msg = refusal_message(db.import(&file, &chain_gvr()), &root, hold_before);

        for part in [
            "data[0]",
            PUBKEY_TRUNCATED,
            "signed_blocks[1]",
            "slot 6",
            "signing_root is not 32 bytes of hex",
            &format!("({} characters)", root.chars().count()),
        ] {
            assert!(msg.contains(part), "root {root:?}: {part:?} missing from {msg:?}");
        }
        assert_no_echo(&msg, &root);
        assert_nothing_imported(&db, PUBKEY);
    }
}

#[test]
fn a_malformed_root_of_a_later_validator_refuses_the_whole_file() {
    let _guard = metrics_lock();
    let db = SlashingDb::open_in_memory().expect("open");
    let mut file = interchange(vec![att("1", "2", Some(canonical("ab")))], vec![]);
    let other = pubkey_of(0x5c);
    file.data.push(ValidatorRecord {
        pubkey: other.clone(),
        signed_blocks: vec![blk("7", Some("0xABCD".to_string()))],
        signed_attestations: vec![],
    });

    let hold_before = hold_samples();
    let msg = refusal_message(db.import(&file, &chain_gvr()), "0xABCD", hold_before);

    assert!(msg.contains("data[1]") && msg.contains("signed_blocks[0]"), "{msg}");
    assert!(
        !msg.to_lowercase().contains("abcd"),
        "the error shows no character of the root: {msg}"
    );
    assert_nothing_imported(&db, PUBKEY);
    assert_nothing_imported(&db, &other);
}

#[test]
fn the_error_gives_the_length_of_a_malformed_root_and_none_of_its_characters() {
    let _guard = metrics_lock();
    let near_root = format!("0x{}zz", "5e".repeat(31));
    for (root, length) in [(near_root, "66 characters"), ("f".repeat(4096), "4096 characters")] {
        let db = SlashingDb::open_in_memory().expect("open");
        let file = interchange(vec![att("1", "2", Some(root.clone()))], vec![]);

        let hold_before = hold_samples();
        let msg = refusal_message(db.import(&file, &chain_gvr()), "secret-like root", hold_before);

        assert!(msg.contains(length), "{msg}");
        for run in ["5e5e", "zz", "ffff"] {
            assert!(!msg.contains(run), "{run:?} of the root is in the error: {msg}");
        }
    }
}

#[test]
fn an_imported_file_with_legacy_root_forms_round_trips_through_export() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let legacy = interchange(
        vec![att("1", "2", Some(format!("0X{}", "AB".repeat(32)))), att("4", "9", None)],
        vec![blk("5", Some("CD".repeat(32))), blk("11", Some(canonical("ef")))],
    );
    let canonical_twin = interchange(
        vec![att("1", "2", Some(canonical("ab"))), att("4", "9", None)],
        vec![blk("5", Some(canonical("cd"))), blk("11", Some(canonical("ef")))],
    );

    let first = SlashingDb::open_in_memory().expect("open");
    first.import(&legacy, &gvr).expect("import the legacy forms");
    let twin = SlashingDb::open_in_memory().expect("open");
    twin.import(&canonical_twin, &gvr).expect("import the canonical twin");
    assert_eq!(
        first.get_attestations(PUBKEY).expect("rows"),
        twin.get_attestations(PUBKEY).expect("rows")
    );
    assert_eq!(first.get_blocks(PUBKEY).expect("rows"), twin.get_blocks(PUBKEY).expect("rows"));

    let exported = first.export(&gvr).expect("export");
    assert_eq!(exported, twin.export(&gvr).expect("export"), "same export as the canonical twin");
    let second = SlashingDb::open_in_memory().expect("open");
    second.import(&exported, &gvr).expect("the export imports");
    assert_eq!(second.export(&gvr).expect("export"), exported, "export -> import -> export");
}

/// Each text that is not 48 bytes of hex, after at most one `0x` or `0X`.
fn malformed_pubkeys() -> Vec<String> {
    let body = &PUBKEY[2..];
    vec![
        "0xaaaa".to_string(),
        String::new(),
        "0x".to_string(),
        format!("0x0x{body}"),
        format!(" {PUBKEY} "),
        format!("0x{}", &body[..94]),
        format!("{PUBKEY}ab"),
        format!("0x{}zz", &body[..94]),
    ]
}

#[test]
fn import_refuses_a_pubkey_that_is_not_48_bytes_and_names_the_record() {
    let _guard = metrics_lock();
    for pubkey in malformed_pubkeys() {
        let db = SlashingDb::open_in_memory().expect("open");
        let mut file = interchange(vec![att("1", "2", Some(canonical("ab")))], vec![]);
        file.data.push(ValidatorRecord {
            pubkey: pubkey.clone(),
            signed_blocks: vec![blk("5", Some(canonical("cd")))],
            signed_attestations: vec![att("1", "2", None)],
        });

        let hold_before = hold_samples();
        let msg = refusal_message(db.import(&file, &chain_gvr()), &pubkey, hold_before);

        for part in [
            "data[1]",
            "pubkey is not 48 bytes of hex",
            &format!("({} characters)", pubkey.chars().count()),
        ] {
            assert!(msg.contains(part), "pubkey {pubkey:?}: {part:?} missing from {msg:?}");
        }
        assert_no_echo(&msg, &pubkey);
        assert_nothing_imported(&db, PUBKEY);
        assert_eq!(
            SlashingDb::validate_interchange_ranges(&file).expect_err("pre-check").to_string(),
            SlashingError::InvalidInterchangeFormat(msg).to_string(),
            "the pre-check refuses the pubkey with the same error"
        );
    }
}

/// An import of legacy forms writes only canonical pubkeys, roots and GVRs.
#[test]
fn an_import_of_legacy_pubkey_gvr_and_root_forms_stores_only_canonical_forms() {
    let _guard = metrics_lock();
    let gvr = chain_gvr();
    let upper_key = format!("0X{}", PUBKEY[2..].to_uppercase());
    let bare_key = pubkey_of(0x6d)[2..].to_uppercase();
    let canonical_bare_key = pubkey_of(0x6d);
    let file = InterchangeFormat {
        metadata: InterchangeMetadata {
            interchange_format_version: "5".to_string(),
            genesis_validators_root: CHAIN_GVR_HEX[2..].to_uppercase(),
        },
        data: vec![
            ValidatorRecord {
                pubkey: upper_key,
                signed_blocks: vec![blk("5", Some("CD".repeat(32)))],
                signed_attestations: vec![
                    att("1", "2", Some(format!("0X{}", "AB".repeat(32)))),
                    att("2", "3", None),
                ],
            },
            ValidatorRecord {
                pubkey: bare_key,
                signed_blocks: vec![],
                signed_attestations: vec![att("4", "7", Some("Ef".repeat(32)))],
            },
        ],
    };
    let (dir, db) = open_after_second_connection(|_| {});
    let path = dir.path().join("slashing.db");

    db.import(&file, &gvr).expect("legacy forms import");

    let conn = rusqlite::Connection::open(&path).expect("read connection");
    let column = |sql: &str| -> Vec<Option<String>> {
        let mut statement = conn.prepare(sql).expect("prepare");
        let rows = statement.query_map([], |row| row.get(0)).expect("query");
        rows.map(|row| row.expect("row")).collect()
    };
    let pubkeys = column(
        "SELECT pubkey FROM attestations UNION ALL SELECT pubkey FROM blocks \
         UNION ALL SELECT pubkey FROM watermarks ORDER BY 1",
    );
    assert!(!pubkeys.is_empty());
    for pubkey in pubkeys.iter().flatten() {
        assert!(pubkey == PUBKEY || *pubkey == canonical_bare_key, "stored pubkey {pubkey}");
    }
    let gvrs = column(
        "SELECT genesis_validators_root FROM attestations \
         UNION ALL SELECT genesis_validators_root FROM blocks",
    );
    assert_eq!(gvrs.len(), 4);
    assert!(gvrs.iter().all(|stored| stored.as_deref() == Some(CHAIN_GVR_HEX)), "{gvrs:?}");
    let roots = column(
        "SELECT signing_root FROM attestations WHERE signing_root IS NOT NULL \
         UNION ALL SELECT signing_root FROM blocks ORDER BY 1",
    );
    assert_eq!(roots, [Some(canonical("ab")), Some(canonical("cd")), Some(canonical("ef"))]);

    assert_eq!(db.get_attestations(PUBKEY).expect("rows").len(), 2);
    assert_eq!(db.get_attestation_watermark(PUBKEY).expect("wm"), Some((2, 3)));
    assert_eq!(db.get_block_watermark(PUBKEY).expect("wm"), Some(5));
    assert_eq!(db.get_attestation_watermark(&canonical_bare_key).expect("wm"), Some((4, 7)));
    let keys = [PUBKEY.to_string(), canonical_bare_key.clone()];
    assert_eq!(db.history_row_count(&keys).expect("count"), 4);

    let double_vote = db.check_and_record_attestation(PUBKEY, 2, 3, Some(canonical("99")), &gvr);
    assert!(double_vote.is_err(), "the live rule sees the imported (2, 3): {double_vote:?}");
    let double_block = db.check_and_record_block(PUBKEY, 5, Some(canonical("98")), &gvr);
    assert!(double_block.is_err(), "the live rule sees the imported slot 5: {double_block:?}");
    let surround = db.check_and_record_attestation(&canonical_bare_key, 5, 6, None, &gvr);
    assert!(surround.is_err(), "the live rule sees the imported (4, 7): {surround:?}");
    db.check_and_record_attestation(PUBKEY, 3, 4, Some(canonical("97")), &gvr)
        .expect("above the imported watermarks");
}

/// A slot or epoch that is not a number, or is above `i64::MAX`, names the
/// record, the field and the reason, and holds no character of the text.
#[test]
fn a_malformed_number_names_the_record_and_holds_no_character_of_it() {
    let _guard = metrics_lock();
    let above = (1_u64 << 63).to_string();
    let token = "s3cr3t-T0KEN-value".to_string();
    let long = "7x".repeat(100_000);
    let cases = [
        (
            interchange(vec![att(&token, "2", None)], vec![]),
            "signed_attestations[0]: source_epoch is not a number",
            token.clone(),
        ),
        (
            interchange(vec![att("1", "2", None), att("1", &long, None)], vec![]),
            "signed_attestations[1]: target_epoch is not a number",
            long.clone(),
        ),
        (
            interchange(vec![], vec![blk("-1", None)]),
            "signed_blocks[0]: slot is not a number",
            "-1".to_string(),
        ),
        (
            interchange(vec![], vec![blk("5", None), blk(&above, None)]),
            "signed_blocks[1]: slot is above i64::MAX",
            above.clone(),
        ),
    ];
    for (file, reason, raw) in cases {
        let db = SlashingDb::open_in_memory().expect("open");
        let hold_before = hold_samples();
        let msg = refusal_message(db.import(&file, &chain_gvr()), reason, hold_before);

        assert!(msg.starts_with(&format!("data[0] {PUBKEY_TRUNCATED} ")), "{msg}");
        assert!(msg.ends_with(reason), "{reason:?}: {msg}");
        assert!(msg.len() < 120, "the error does not grow with the text: {msg}");
        if raw.len() > 2 {
            assert_no_echo(&msg, &raw);
        }
        assert_nothing_imported(&db, PUBKEY);
        assert_eq!(
            SlashingDb::validate_interchange_ranges(&file).expect_err("pre-check").to_string(),
            SlashingError::InvalidInterchangeFormat(msg).to_string(),
        );
    }
}
