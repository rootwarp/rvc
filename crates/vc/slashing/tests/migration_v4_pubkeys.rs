//! Schema v4: one canonical pubkey form in every slashing table (#1174).
//!
//! Up to v0.2.0 the signer stored a pubkey as bare hex, and an import stored
//! the interchange text as given. Since v0.4.0 each lookup uses `0x` +
//! lowercase hex only. The fixture is a DB that the v0.2.0 crate wrote
//! (`fixtures/v0_2_0_mixed_pubkeys.sql`).
//!
//! The canonical twin is the same DB merged by hand: each pubkey, signing root
//! and GVR in the canonical form, the duplicate attestation of key c3 removed,
//! and each watermark of key c3 at the maximum of its two forms.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use tempfile::tempdir;

use rvc_slashing::{
    AttestationSlashingViolation, BlockSlashingViolation, InterchangeFormat, SlashingDb,
    SlashingError,
};

const V020_DB: &str = include_str!("fixtures/v0_2_0_mixed_pubkeys.sql");

const GVR_HEX: &str = "04700007fabc8282644aed6d1c7c9e21d38a03a0c4ba193f3afe428824b3a673";

/// Signer key of v0.2.0: rows under bare hex.
const PK_A: &str = "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
/// Imported key: rows under uppercase `0x` hex.
const PK_B: &str = "0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
/// Key with rows and watermarks under both legacy forms.
const PK_C: &str = "0xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";

/// The fixture merged by hand into the canonical form.
const CANONICAL_TWIN: &str = "
    DELETE FROM attestations WHERE id = 5;
    DELETE FROM watermarks WHERE pubkey NOT LIKE '0x%';
    UPDATE watermarks SET value = 4 WHERE watermark_type = 'att_source';
    UPDATE attestations SET pubkey = '0x' || lower(substr(pubkey, 3)) WHERE pubkey LIKE '0x%';
    UPDATE attestations SET pubkey = '0x' || lower(pubkey) WHERE pubkey NOT LIKE '0x%';
    UPDATE blocks SET pubkey = '0x' || lower(substr(pubkey, 3)) WHERE pubkey LIKE '0x%';
    UPDATE blocks SET pubkey = '0x' || lower(pubkey) WHERE pubkey NOT LIKE '0x%';
    UPDATE watermarks SET pubkey = '0x' || lower(substr(pubkey, 3));
    UPDATE attestations SET signing_root = '0x' || lower(substr(signing_root, 3))
        WHERE signing_root LIKE '0x%';
    UPDATE attestations SET signing_root = '0x' || signing_root WHERE signing_root NOT LIKE '0x%';
    UPDATE blocks SET signing_root = '0x' || lower(substr(signing_root, 3))
        WHERE signing_root LIKE '0x%';
    UPDATE blocks SET signing_root = '0x' || signing_root WHERE signing_root NOT LIKE '0x%';
    UPDATE metadata SET value = '0x' || value WHERE key = 'genesis_validators_root';
";

fn gvr() -> [u8; 32] {
    let bytes = hex::decode(GVR_HEX).expect("gvr hex");
    bytes.try_into().expect("32 bytes")
}

fn root(byte: u8) -> Option<String> {
    Some(format!("0x{}", hex::encode([byte; 32])))
}

fn write_db(path: &Path, extra_sql: &str) {
    let conn = Connection::open(path).expect("open raw");
    conn.execute_batch(V020_DB).expect("load v0.2.0 dump");
    conn.execute_batch(extra_sql).expect("extra sql");
}

/// Open as the VC does at startup: open, then pin the chain.
fn open_vc(path: &Path) -> SlashingDb {
    let opened = SlashingDb::open(path);
    assert!(opened.is_ok(), "the open must migrate, not refuse: {:?}", opened.err());
    let db = opened.unwrap();
    db.set_genesis_validators_root(&gvr()).expect("pin gvr");
    db
}

fn legacy_db(dir: &Path) -> PathBuf {
    let path = dir.join("legacy.db");
    write_db(&path, "");
    path
}

fn twin_db(dir: &Path) -> PathBuf {
    let path = dir.join("twin.db");
    write_db(&path, CANONICAL_TWIN);
    path
}

fn schema_version(path: &Path) -> Option<String> {
    let conn = Connection::open(path).expect("open raw");
    conn.query_row("SELECT value FROM metadata WHERE key = 'schema_version'", [], |r| r.get(0)).ok()
}

fn pubkeys_of(path: &Path, table: &str) -> Vec<String> {
    let conn = Connection::open(path).expect("open raw");
    let mut stmt = conn
        .prepare(&format!("SELECT DISTINCT pubkey FROM {table} ORDER BY pubkey"))
        .expect("prepare");
    stmt.query_map([], |r| r.get(0)).expect("query").map(|r| r.expect("row")).collect()
}

fn files_with_prefix(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(prefix)))
        .collect()
}

/// `0x` + 64 lowercase hex digits.
fn is_canonical_root(text: &str) -> bool {
    text.len() == 66
        && text.starts_with("0x")
        && text[2..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Every signing root and row GVR of the two history tables.
fn stored_roots(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut roots = Vec::new();
    for sql in [
        "SELECT signing_root FROM attestations UNION ALL SELECT genesis_validators_root FROM attestations",
        "SELECT signing_root FROM blocks UNION ALL SELECT genesis_validators_root FROM blocks",
    ] {
        let mut stmt = conn.prepare(sql).unwrap();
        let found = stmt.query_map([], |r| r.get::<_, Option<String>>(0)).unwrap();
        roots.extend(found.filter_map(Result::unwrap));
    }
    roots
}

fn sorted_export(db: &SlashingDb) -> InterchangeFormat {
    let mut export = db.export(&gvr()).expect("export");
    export.data.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
    export
}

// ── The signer check sees the legacy rows ────────────────────────────────────

#[test]
fn test_v020_bare_hex_attestation_blocks_a_double_vote() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let err = db
        .check_and_record_attestation(PK_A, 10, 11, root(0x99), &gvr())
        .expect_err("a v0.2.0 row at target 11 must block another root");
    assert!(
        matches!(
            err,
            SlashingError::SlashableAttestation(AttestationSlashingViolation::DoubleVote {
                target_epoch: 11
            })
        ),
        "got {err:?}"
    );
}

#[test]
fn test_v020_bare_hex_attestation_blocks_a_surround_vote() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let err = db
        .check_and_record_attestation(PK_A, 9, 13, root(0x99), &gvr())
        .expect_err("(9, 13) surrounds the v0.2.0 row (10, 11)");
    assert!(
        matches!(
            err,
            SlashingError::SlashableAttestation(
                AttestationSlashingViolation::SurroundingVote { .. }
            )
        ),
        "got {err:?}"
    );
}

#[test]
fn test_v020_bare_hex_block_blocks_a_double_proposal() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let err = db
        .check_and_record_block(PK_A, 100, root(0x99), &gvr())
        .expect_err("a v0.2.0 block at slot 100 must block another root");
    assert!(
        matches!(
            err,
            SlashingError::SlashableBlock(BlockSlashingViolation::DoubleBlockProposal {
                slot: 100
            })
        ),
        "got {err:?}"
    );
}

#[test]
fn test_v020_uppercase_import_rows_block_a_double_vote_and_proposal() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let att = db.check_and_record_attestation(PK_B, 20, 21, root(0x99), &gvr());
    assert!(
        matches!(
            att,
            Err(SlashingError::SlashableAttestation(AttestationSlashingViolation::DoubleVote {
                target_epoch: 21
            }))
        ),
        "got {att:?}"
    );
    let blk = db.check_and_record_block(PK_B, 200, root(0x99), &gvr());
    assert!(
        matches!(
            blk,
            Err(SlashingError::SlashableBlock(BlockSlashingViolation::DoubleBlockProposal {
                slot: 200
            }))
        ),
        "got {blk:?}"
    );
}

// ── The merge of two legacy forms of one key ─────────────────────────────────

#[test]
fn test_v020_watermarks_of_two_forms_merge_to_the_maximum() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    // Bare form: block 50, (4, 5). Uppercase form: block 70, (3, 6).
    assert_eq!(db.get_block_watermark(PK_C).unwrap(), Some(70));
    assert_eq!(db.get_attestation_watermark(PK_C).unwrap(), Some((4, 6)));
    let blk = db.check_and_record_block(PK_C, 60, root(0x99), &gvr());
    assert!(
        matches!(blk, Err(SlashingError::BelowBlockWatermark { slot: 60, watermark_slot: 70, .. })),
        "got {blk:?}"
    );
}

#[test]
fn test_v020_identical_rows_of_two_forms_merge_to_one_row() {
    let dir = tempdir().unwrap();
    let path = legacy_db(dir.path());
    let db = open_vc(&path);

    // Row 4 (0xC3.., root 0x0606..) and row 5 (c3.., root 0606..) are one vote.
    let atts = db.get_attestations(PK_C).unwrap();
    let at_6: Vec<_> = atts.iter().filter(|a| a.target_epoch == 6).collect();
    assert_eq!(at_6.len(), 1, "one row at target 6: {atts:?}");
    assert_eq!(at_6[0].source_epoch, 5);
    assert_eq!(at_6[0].signing_root.as_ref().map(|r| r.as_hex().to_owned()), root(0x06));
    assert_eq!(atts.len(), 2, "rows at targets 6 and 7: {atts:?}");
}

#[test]
fn test_v020_every_table_holds_only_canonical_pubkeys() {
    let dir = tempdir().unwrap();
    let path = legacy_db(dir.path());
    drop(open_vc(&path));

    assert_eq!(pubkeys_of(&path, "attestations"), [PK_A, PK_B, PK_C]);
    assert_eq!(pubkeys_of(&path, "blocks"), [PK_A, PK_B]);
    assert_eq!(pubkeys_of(&path, "watermarks"), [PK_C]);
    assert_eq!(schema_version(&path).as_deref(), Some("4"));
}

#[test]
fn test_v020_resign_of_the_same_message_is_accepted_after_migration() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    // v0.2.0 stored these roots as bare hex; the signer gives `0x` + lowercase.
    let att = db.check_and_record_attestation(PK_A, 10, 11, root(0x11), &gvr());
    assert!(att.is_ok(), "re-sign of the attestation at target 11: {att:?}");
    let blk = db.check_and_record_block(PK_A, 100, root(0xb1), &gvr());
    assert!(blk.is_ok(), "re-sign of the block at slot 100: {blk:?}");
    // The imported key had uppercase `0x` roots.
    let att = db.check_and_record_attestation(PK_B, 20, 21, root(0x21), &gvr());
    assert!(att.is_ok(), "re-sign of the imported attestation at target 21: {att:?}");
    let blk = db.check_and_record_block(PK_B, 200, root(0xb2), &gvr());
    assert!(blk.is_ok(), "re-sign of the imported block at slot 200: {blk:?}");
}

#[test]
fn test_v020_every_stored_root_is_canonical_after_migration() {
    let dir = tempdir().unwrap();
    let path = legacy_db(dir.path());
    let v1_roots: Vec<String> = Connection::open(&path)
        .unwrap()
        .prepare("SELECT signing_root FROM attestations UNION ALL SELECT signing_root FROM blocks")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(v1_roots.iter().any(|r| !is_canonical_root(r)), "fixture has legacy roots");
    drop(open_vc(&path));

    let roots = stored_roots(&path);
    assert_eq!(roots.len(), 14, "5 attestations and 2 blocks, a root and a GVR each: {roots:?}");
    for root in &roots {
        assert!(is_canonical_root(root), "legacy root left: {root}");
    }
}

#[test]
fn test_v4_merges_a_legacy_root_twin() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    // The imported block of key b (uppercase pubkey and root, bare row GVR),
    // written again under the canonical key, still with an uppercase root.
    Connection::open(&path)
        .unwrap()
        .execute(
            &format!(
                "INSERT INTO blocks (pubkey, slot, signing_root, genesis_validators_root)
                 VALUES ('{PK_B}', 200, '0x{}', '0x{GVR_HEX}')",
                "B2".repeat(32)
            ),
            [],
        )
        .unwrap();
    drop(open_vc(&path));

    let conn = Connection::open(&path).unwrap();
    let at_200: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT pubkey, signing_root, genesis_validators_root FROM blocks WHERE slot = 200",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        at_200,
        [(PK_B.to_owned(), root(0xb2).unwrap(), format!("0x{GVR_HEX}"))],
        "one row at slot 200, in the canonical forms"
    );
}

// ── Export ────────────────────────────────────────────────────────────────────

#[test]
fn test_v020_delete_export_returns_the_legacy_history() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let requested = [PK_A.to_owned(), PK_B.to_uppercase().replacen("0X", "0x", 1)];
    let (interchange, with_history) = db.export_pubkeys(&gvr(), &requested).unwrap();
    assert_eq!(with_history, [PK_A, PK_B]);
    let a = &interchange.data[0];
    assert_eq!(a.pubkey, PK_A);
    assert_eq!(a.signed_attestations.len(), 2);
    assert_eq!(a.signed_blocks.len(), 1);
    assert_eq!(db.history_row_count(&requested).unwrap(), 5);
}

#[test]
fn test_v020_export_equals_the_canonical_twin() {
    let dir = tempdir().unwrap();
    let legacy = open_vc(&legacy_db(dir.path()));
    let twin = open_vc(&twin_db(dir.path()));

    let exported = sorted_export(&legacy);
    let pubkeys: Vec<&str> = exported.data.iter().map(|r| r.pubkey.as_str()).collect();
    assert_eq!(pubkeys, [PK_A, PK_B, PK_C], "each key once, in canonical form");
    assert_eq!(exported, sorted_export(&twin));
}

#[test]
fn test_v020_export_writes_canonical_roots() {
    let dir = tempdir().unwrap();
    let db = open_vc(&legacy_db(dir.path()));

    let exported = db.export(&gvr()).unwrap();
    let roots: Vec<&str> = exported
        .data
        .iter()
        .flat_map(|record| {
            let atts = record.signed_attestations.iter().filter_map(|a| a.signing_root.as_deref());
            let blocks = record.signed_blocks.iter().filter_map(|b| b.signing_root.as_deref());
            atts.chain(blocks)
        })
        .collect();
    // Key c has watermarks, so its rows at or below the floor are a synthetic record.
    assert_eq!(roots.len(), 6, "{roots:?}");
    for root in roots {
        assert!(is_canonical_root(root), "export root {root}");
    }
}

#[test]
fn test_v020_export_imports_into_a_fresh_db_that_protects_each_key() {
    let dir = tempdir().unwrap();
    let legacy = open_vc(&legacy_db(dir.path()));
    let exported = sorted_export(&legacy);

    let fresh = open_vc(&dir.path().join("fresh.db"));
    fresh.import(&exported, &gvr()).expect("the next client imports the export");

    // Import turns the maxima into watermarks, so a second export shows floors.
    let reexported = sorted_export(&fresh);
    let keys = |e: &InterchangeFormat| e.data.iter().map(|r| r.pubkey.clone()).collect::<Vec<_>>();
    assert_eq!(keys(&exported), [PK_A, PK_B, PK_C], "each key once, in canonical form");
    assert_eq!(keys(&reexported), [PK_A, PK_B, PK_C]);
    let refused = [
        format!("{:?}", fresh.check_and_record_attestation(PK_A, 10, 11, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_attestation(PK_A, 9, 13, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_block(PK_A, 100, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_attestation(PK_B, 20, 21, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_block(PK_B, 200, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_attestation(PK_C, 6, 7, root(0x99), &gvr())),
        format!("{:?}", fresh.check_and_record_block(PK_C, 70, root(0x99), &gvr())),
    ];
    for outcome in &refused {
        assert!(outcome.starts_with("Err("), "the imported history refuses: {refused:#?}");
    }
}

#[test]
fn test_v020_signer_decisions_equal_the_canonical_twin() {
    let dir = tempdir().unwrap();
    let legacy = open_vc(&legacy_db(dir.path()));
    let twin = open_vc(&twin_db(dir.path()));

    type Probe = Box<dyn Fn(&SlashingDb) -> Result<(), SlashingError>>;
    let probes: Vec<Probe> = vec![
        Box::new(|db| db.check_and_record_attestation(PK_A, 10, 11, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_A, 9, 13, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_A, 12, 13, root(0x13), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_B, 19, 22, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_C, 5, 6, root(0x06), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_C, 5, 8, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_attestation(PK_C, 7, 8, root(0x08), &gvr())),
        Box::new(|db| db.check_and_record_block(PK_A, 100, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_block(PK_A, 101, root(0x65), &gvr())),
        Box::new(|db| db.check_and_record_block(PK_B, 200, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_block(PK_C, 70, root(0x99), &gvr())),
        Box::new(|db| db.check_and_record_block(PK_C, 71, root(0x71), &gvr())),
    ];
    let outcomes = |db: &SlashingDb| -> Vec<String> {
        probes.iter().map(|probe| format!("{:?}", probe(db))).collect()
    };
    let legacy_outcomes = outcomes(&legacy);
    assert_eq!(legacy_outcomes, outcomes(&twin));
    assert_eq!(
        legacy_outcomes.iter().filter(|o| o.starts_with("Ok")).count(),
        4,
        "only probes 3, 7, 9 and 12 sign: {legacy_outcomes:#?}"
    );
}

// ── Collisions that cannot merge ─────────────────────────────────────────────

/// The v0.2.0 DB plus `extra_sql`, at `<dir>/legacy.db`.
fn legacy_with(dir: &Path, extra_sql: &str) -> PathBuf {
    let path = dir.join("legacy.db");
    write_db(&path, extra_sql);
    path
}

/// The v0.2.0 DB after a real v2 and v3 migration, with its legacy forms.
///
/// A conflicting row stops the first open at v4; then the test deletes it.
fn real_v3_db(dir: &Path) -> PathBuf {
    let path = legacy_with(
        dir,
        &format!(
            "INSERT INTO attestations (pubkey, source_epoch, target_epoch, signing_root)
             VALUES ('{PK_B}', 20, 21, '0x{}')",
            "99".repeat(32)
        ),
    );
    assert!(SlashingDb::open(&path).is_err(), "the conflict stops the open at v4");
    let conn = Connection::open(&path).unwrap();
    conn.execute(&format!("DELETE FROM attestations WHERE pubkey = '{PK_B}'"), []).unwrap();
    assert_eq!(schema_version(&path).as_deref(), Some("3"));
    path
}

/// Open `path` twice, as a restart loop does. Each open must refuse, name
/// each text of `expected`, change no row and write no v4 backup.
fn assert_refused_and_unchanged(path: &Path, expected: &[&str]) {
    let before = dump(path);
    let dir = path.parent().unwrap();
    let backup_prefix = format!("{}.bak-v4.", path.file_name().unwrap().to_str().unwrap());

    for open in 1..=2 {
        let err = SlashingDb::open(path).err().expect("a conflict must refuse the open");
        assert!(matches!(err, SlashingError::MigrationFailed(_)), "got {err:?}");
        let message = err.to_string();
        let path_text = path.display().to_string();
        for text in expected.iter().copied().chain([
            "no v4 backup",
            "unchanged at schema v3",
            path_text.as_str(),
            "docs/running-guide.md",
        ]) {
            assert!(message.contains(text), "open {open}: message lacks {text:?}: {message}");
        }

        // v2 and v3 commit before v4 starts. The dump leaves out their columns.
        assert_eq!(dump(path), before, "open {open}: a refused v4 migration changed a row");
        assert_eq!(schema_version(path).as_deref(), Some("3"));
        assert!(
            files_with_prefix(dir, &backup_prefix).is_empty(),
            "open {open}: a refused v4 migration wrote a backup"
        );
    }
}

/// Every row of the three tables with a pubkey, as text.
fn dump(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut rows = Vec::new();
    for sql in [
        "SELECT 'a', pubkey, source_epoch, target_epoch, signing_root FROM attestations ORDER BY id",
        "SELECT 'b', pubkey, slot, NULL, signing_root FROM blocks ORDER BY id",
        "SELECT 'w', pubkey, watermark_type, value, NULL FROM watermarks ORDER BY rowid",
    ] {
        let mut stmt = conn.prepare(sql).unwrap();
        let mapped = stmt
            .query_map([], |r| {
                Ok(format!(
                    "{:?}",
                    (
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, rusqlite::types::Value>(2)?,
                        r.get::<_, rusqlite::types::Value>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    )
                ))
            })
            .unwrap();
        rows.extend(mapped.map(Result::unwrap));
    }
    rows
}

#[test]
fn test_v4_refuses_two_roots_at_one_target() {
    // Canonical row of key a at target 11 with another root than the bare row.
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO attestations (pubkey, source_epoch, target_epoch, signing_root)
             VALUES ('{PK_A}', 10, 11, '{}')",
            "99".repeat(32)
        ),
    );
    assert_refused_and_unchanged(
        &path,
        &["attestations rows", PK_A, "target_epoch 11", "(signing_root differ)"],
    );
}

#[test]
fn test_v4_refuses_two_sources_at_one_target() {
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO attestations (pubkey, source_epoch, target_epoch, signing_root)
             VALUES ('{PK_A}', 9, 11, '{}')",
            "11".repeat(32)
        ),
    );
    assert_refused_and_unchanged(&path, &["target_epoch 11", "(source_epoch differ)"]);
}

#[test]
fn test_v4_refuses_a_null_and_a_set_root_at_one_target() {
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO attestations (pubkey, source_epoch, target_epoch, signing_root)
             VALUES ('{PK_A}', 10, 11, NULL)"
        ),
    );
    assert_refused_and_unchanged(&path, &["target_epoch 11", "(signing_root differ)"]);
}

#[test]
fn test_v4_refuses_another_gvr_at_one_target() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    // The same vote of key a, but recorded for another chain.
    Connection::open(&path)
        .unwrap()
        .execute(
            &format!(
                "INSERT INTO attestations
                     (pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root)
                 VALUES ('{PK_A}', 10, 11, '{}', '0x{}')",
                "11".repeat(32),
                "ee".repeat(32)
            ),
            [],
        )
        .unwrap();
    assert_refused_and_unchanged(&path, &["target_epoch 11", "(genesis_validators_root differ)"]);
}

#[test]
fn test_v4_refuses_a_signing_root_that_is_not_32_bytes() {
    let dir = tempdir().unwrap();
    let path = legacy_with(dir.path(), "UPDATE blocks SET signing_root = '0xb1b1' WHERE id = 1");
    assert_refused_and_unchanged(
        &path,
        &["blocks row 1", PK_A, "signing_root that is not 32 bytes of hex"],
    );
}

#[test]
fn test_v4_refuses_a_gvr_that_is_not_32_bytes() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE attestations SET genesis_validators_root = 'zz' WHERE id = 2", [])
        .unwrap();
    assert_refused_and_unchanged(
        &path,
        &["attestations row 2", PK_A, "genesis_validators_root that is not 32 bytes of hex"],
    );
}

#[test]
fn test_v4_failure_after_the_backup_names_the_backup() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    // The dry run passes; then the real transaction fails at its version write.
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_v4 BEFORE INSERT ON metadata
             WHEN NEW.key = 'schema_version' AND NEW.value = '4'
             BEGIN SELECT RAISE(ABORT, 'test: the v4 version write fails'); END;",
        )
        .unwrap();
    let before = dump(&path);

    let err = SlashingDb::open(&path).err().expect("the failed write must refuse the open");
    let message = err.to_string();
    let backups = files_with_prefix(dir.path(), "legacy.db.bak-v4.");
    assert_eq!(backups.len(), 1, "the dry run passed, so the backup exists");
    for text in [
        "the v4 version write fails",
        "unchanged at schema v3",
        backups[0].display().to_string().as_str(),
        "docs/running-guide.md",
    ] {
        assert!(message.contains(text), "message lacks {text:?}: {message}");
    }
    assert!(!message.contains("no v4 backup"), "a backup exists: {message}");
    assert_eq!(dump(&path), before, "the failed transaction changed a row");
    assert_eq!(schema_version(&path).as_deref(), Some("3"));
}

#[test]
fn test_v4_refuses_two_roots_at_one_slot() {
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO blocks (pubkey, slot, signing_root) VALUES ('{PK_A}', 100, '{}')",
            "99".repeat(32)
        ),
    );
    assert_refused_and_unchanged(
        &path,
        &["blocks rows", PK_A, "slot 100", "(signing_root differ)"],
    );
}

/// A connection without a path has no dry run: the migration transaction
/// itself must roll back.
#[test]
fn test_v4_refusal_without_a_dry_run_rolls_back_the_transaction() {
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO blocks (pubkey, slot, signing_root) VALUES ('{PK_A}', 100, '{}')",
            "99".repeat(32)
        ),
    );
    let before = dump(&path);

    let conn = Connection::open(&path).unwrap();
    let err = SlashingDb::open_with_conn_for_testing(conn).err().expect("the conflict refuses");
    assert!(err.to_string().contains("blocks rows"), "{err}");
    // The attestation rows move before the block conflict; the rollback undoes them.
    assert_eq!(dump(&path), before, "a refused v4 transaction changed a row");
    assert_eq!(schema_version(&path).as_deref(), Some("3"));
}

#[test]
fn test_v4_merges_a_canonical_twin_row_of_the_same_vote() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    // v0.4+ did not see the bare row (bare root, bare row GVR from the v3
    // backfill) and wrote the same vote again in the canonical forms.
    Connection::open(&path)
        .unwrap()
        .execute(
            &format!(
                "INSERT INTO attestations
                     (pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root)
                 VALUES ('{PK_A}', 10, 11, '0x{}', '0x{GVR_HEX}')",
                "11".repeat(32)
            ),
            [],
        )
        .unwrap();
    drop(open_vc(&path));

    // Every pubkey form: the bare copy is gone, the canonical row is kept.
    let conn = Connection::open(&path).unwrap();
    let at_11: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT pubkey, signing_root, genesis_validators_root
             FROM attestations WHERE target_epoch = 11",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        at_11,
        [(PK_A.to_owned(), root(0x11).unwrap(), format!("0x{GVR_HEX}"))],
        "one row at target 11, in the canonical forms"
    );
}

#[test]
fn test_v4_keeps_the_larger_watermark_in_the_u64_domain() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    // A legacy value of 2^63 reads back as i64::MIN. It is above 5.
    write_db(
        &path,
        &format!(
            "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('{a}', 'block', 5);
             INSERT INTO watermarks (pubkey, watermark_type, value)
             VALUES ('{bare}', 'block', -9223372036854775808);",
            a = PK_A,
            bare = &PK_A[2..]
        ),
    );
    drop(SlashingDb::open(&path).unwrap());

    let conn = Connection::open(&path).unwrap();
    let values: Vec<(String, i64)> = conn
        .prepare("SELECT pubkey, value FROM watermarks WHERE pubkey LIKE '%a1a1'")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(values, [(PK_A.to_owned(), i64::MIN)]);
}

// ── Once, idempotent, backup ─────────────────────────────────────────────────

#[test]
fn test_v4_runs_once_with_one_backup() {
    let dir = tempdir().unwrap();
    let path = legacy_db(dir.path());
    drop(open_vc(&path));
    let first = dump(&path);
    let backups = files_with_prefix(dir.path(), "legacy.db.bak-v4.");
    assert_eq!(backups.len(), 1, "one v4 backup: {backups:?}");

    // The v4 backup is the v3 database: it still has the legacy forms.
    let conn = Connection::open(&backups[0]).unwrap();
    let legacy_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM attestations WHERE pubkey NOT LIKE '0x%'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(legacy_rows, 4);
    drop(conn);

    drop(open_vc(&path));
    assert_eq!(dump(&path), first, "a second open changes no row");
    assert_eq!(files_with_prefix(dir.path(), "legacy.db.bak-v4.").len(), 1, "no second backup");
    assert_eq!(schema_version(&path).as_deref(), Some("4"));
}

#[test]
fn test_v4_keeps_the_v2_backup_of_the_original_rows() {
    let dir = tempdir().unwrap();
    let path = legacy_db(dir.path());
    let original = dump(&path);
    drop(open_vc(&path));

    let v2_backups = files_with_prefix(dir.path(), "legacy.db.bak.");
    assert_eq!(v2_backups.len(), 1, "{v2_backups:?}");
    assert_eq!(dump(&v2_backups[0]), original);
    assert_eq!(schema_version(&v2_backups[0]), None, "the v2 backup is the v1 file");

    let v4_backups = files_with_prefix(dir.path(), "legacy.db.bak-v4.");
    assert_eq!(v4_backups.len(), 1, "a second backup with its own name: {v4_backups:?}");
    assert_eq!(schema_version(&v4_backups[0]).as_deref(), Some("3"));
    assert_eq!(schema_version(&path).as_deref(), Some("4"));
}

#[test]
fn test_v4_backup_failure_stops_the_open_before_a_change() {
    let dir = tempdir().unwrap();
    let path = real_v3_db(dir.path());
    let before = dump(&path);
    // A directory at each temp name of the next minute makes the copy fail.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    for ts in now..now + 60 {
        std::fs::create_dir(dir.path().join(format!("legacy.db.bak-v4.{ts}.tmp"))).unwrap();
    }

    let err = SlashingDb::open(&path).err().expect("a failed backup must refuse the open");
    let message = err.to_string();
    assert!(message.contains("v4 backup failed"), "{message}");
    assert_eq!(dump(&path), before, "no row changes without a backup");
    assert_eq!(schema_version(&path).as_deref(), Some("3"));
    let backups: Vec<_> = files_with_prefix(dir.path(), "legacy.db.bak-v4.")
        .into_iter()
        .filter(|p| p.extension().is_none_or(|e| e != "tmp"))
        .collect();
    assert!(backups.is_empty(), "{backups:?}");
}

#[test]
fn test_v4_canonical_db_takes_no_backup() {
    let dir = tempdir().unwrap();
    let path = twin_db(dir.path());
    drop(open_vc(&path));

    assert!(files_with_prefix(dir.path(), "twin.db.bak-v4.").is_empty());
    assert_eq!(schema_version(&path).as_deref(), Some("4"));
}

#[test]
fn test_v4_legacy_roots_alone_take_a_backup_and_migrate() {
    let dir = tempdir().unwrap();
    let path = twin_db(dir.path());
    // Canonical pubkeys, but the blocks keep their v0.2.0 bare and uppercase roots.
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "UPDATE blocks SET signing_root = '{}' WHERE id = 1;
             UPDATE blocks SET signing_root = '0x{}' WHERE id = 2;",
            "b1".repeat(32),
            "B2".repeat(32)
        ))
        .unwrap();
    drop(open_vc(&path));

    assert_eq!(files_with_prefix(dir.path(), "twin.db.bak-v4.").len(), 1);
    for root in stored_roots(&path) {
        assert!(is_canonical_root(&root), "legacy root left: {root}");
    }
}

#[test]
fn test_v4_legacy_pubkey_alone_migrates() {
    let dir = tempdir().unwrap();
    let path = twin_db(dir.path());
    // Canonical roots and GVRs; one block keeps an uppercase pubkey.
    Connection::open(&path)
        .unwrap()
        .execute(&format!("UPDATE blocks SET pubkey = '0x{}' WHERE id = 1", "A1".repeat(48)), [])
        .unwrap();
    drop(open_vc(&path));

    assert_eq!(pubkeys_of(&path, "blocks"), [PK_A, PK_B]);
}

#[test]
fn test_v4_fresh_and_in_memory_dbs_are_at_v4() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fresh.db");
    drop(SlashingDb::open(&path).unwrap());
    assert_eq!(schema_version(&path).as_deref(), Some("4"));
    assert!(files_with_prefix(dir.path(), "fresh.db.bak").is_empty());

    let db = SlashingDb::open_in_memory().unwrap();
    db.check_and_record_block(PK_A, 1, root(0x01), &gvr()).unwrap();
}

// ── The steps of "Schema v4 refusal" in docs/running-guide.md ────────────────

const RUNNING_GUIDE: &str = include_str!("../../../../docs/running-guide.md");

/// The `sql` blocks of the "Schema v4 refusal" section, in order: the
/// attestation step, the block step and the root step.
fn guide_sql() -> Vec<String> {
    let start = RUNNING_GUIDE.find("### Schema v4 refusal").expect("guide section");
    let section = &RUNNING_GUIDE[start..];
    let section = &section[..section[4..].find("\n### ").map_or(section.len(), |end| end + 4)];
    let blocks: Vec<String> = section
        .split("```sql\n")
        .skip(1)
        .map(|block| block[..block.find("```").expect("closed block")].to_owned())
        .collect();
    assert_eq!(blocks.len(), 3, "attestation, block and root steps");
    blocks
}

/// The ids of `rows <a> and <b> of pubkey` in a refusal message.
fn refused_row_ids(message: &str) -> (i64, i64) {
    let ids = &message[message.find(" rows ").expect("row ids") + 6..];
    let ids = &ids[..ids.find(" of pubkey").expect("row ids end")];
    let (first, second) = ids.split_once(" and ").expect("two ids");
    (first.parse().unwrap(), second.parse().unwrap())
}

fn refusal(path: &Path) -> String {
    SlashingDb::open(path).err().expect("the open must refuse").to_string()
}

fn watermark(path: &Path, pubkey: &str, kind: &str) -> Option<i64> {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT value FROM watermarks WHERE pubkey = ?1 AND watermark_type = ?2",
            [pubkey, kind],
            |r| r.get(0),
        )
        .ok()
}

#[test]
fn test_guide_attestation_step_keeps_both_votes_refused() {
    let dir = tempdir().unwrap();
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO attestations (pubkey, source_epoch, target_epoch, signing_root)
             VALUES ('{PK_A}', 10, 11, '0x{}');
             INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('{PK_A}', 'att_source', 3);",
            "99".repeat(32)
        ),
    );
    let (_, second) = refused_row_ids(&refusal(&path));
    let sql = guide_sql()[0]
        .replace("<pk>", PK_A)
        .replace("<S>", "10")
        .replace("<T>", "11")
        .replace("<id>", &second.to_string());
    Connection::open(&path).unwrap().execute_batch(&sql).unwrap();

    let db = open_vc(&path);
    assert_eq!(watermark(&path, PK_A, "att_source"), Some(10), "raised from 3");
    assert_eq!(watermark(&path, PK_A, "att_target"), Some(11));
    for signing_root in [root(0x11), root(0x99), root(0x42)] {
        assert!(
            db.check_and_record_attestation(PK_A, 10, 11, signing_root, &gvr()).is_err(),
            "a vote at target 11 after the guide step"
        );
    }
    assert!(db.check_and_record_attestation(PK_A, 12, 13, root(0x13), &gvr()).is_ok());
}

#[test]
fn test_guide_block_step_keeps_a_wrapped_watermark() {
    let dir = tempdir().unwrap();
    // A stored -7 is the u64 2^64 - 7: a floor above each slot.
    let path = legacy_with(
        dir.path(),
        &format!(
            "INSERT INTO blocks (pubkey, slot, signing_root) VALUES ('{PK_A}', 100, '0x{}');
             INSERT INTO watermarks (pubkey, watermark_type, value) VALUES ('{PK_A}', 'block', -7);",
            "99".repeat(32)
        ),
    );
    let (_, second) = refused_row_ids(&refusal(&path));
    let sql = guide_sql()[1]
        .replace("<pk>", PK_A)
        .replace("<N>", "100")
        .replace("<id>", &second.to_string());
    Connection::open(&path).unwrap().execute_batch(&sql).unwrap();

    let db = open_vc(&path);
    assert_eq!(watermark(&path, PK_A, "block"), Some(-7), "the step must not lower the floor");
    for slot in [100, 101, 1_000_000] {
        assert!(db.check_and_record_block(PK_A, slot, root(0x42), &gvr()).is_err(), "slot {slot}");
    }
}

#[test]
fn test_guide_root_step_lets_the_migration_continue() {
    let dir = tempdir().unwrap();
    let path = legacy_with(dir.path(), "UPDATE blocks SET signing_root = '0xb1b1' WHERE id = 1");
    assert!(refusal(&path).contains("blocks row 1"));
    // v3 has the row GVR column now.
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE blocks SET genesis_validators_root = 'zz' WHERE id = 1", [])
        .unwrap();
    let sql = guide_sql()[2]
        .replace("<table>", "blocks")
        .replace("<id>", "1")
        .replace("<64 hex digits>", GVR_HEX);
    Connection::open(&path).unwrap().execute_batch(&sql).unwrap();

    let db = open_vc(&path);
    // The NULL root is unknown: each block at slot 100 stays refused.
    assert!(db.check_and_record_block(PK_A, 100, root(0xb1), &gvr()).is_err());
    assert!(db.check_and_record_block(PK_A, 101, root(0x42), &gvr()).is_ok());
}
