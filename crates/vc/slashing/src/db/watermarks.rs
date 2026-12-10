//! Watermark helpers and [`SlashingDb`] watermark/prune API.
//!
//! Pure code motion (E2 part 2): absorbs RF4-17's [`WatermarkKind`] / read-raise
//! helpers next to the `watermarks` table and the DB-facing set/get/prune methods.
//!
//! The table is addressed by type string (`block`, `att_source`, `att_target`).
//! Magic string literals at call sites are a fail-open hazard (a typo silently
//! disables a check). [`WatermarkKind`] makes those strings unrepresentable
//! outside this module; [`read_watermark`] / [`raise_watermark`] own the SELECT
//! and the monotonic-raise UPSERT.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::{normalize_pubkey, to_sql_i64, SlashingDb};
use crate::error::SlashingError;
use crate::metrics;
use crate::types::PruneStats;
use eth_types::{Epoch, Slot};

/// Discriminant for a row in the `watermarks` table.
///
/// The SQL type column values live only in [`Self::as_sql_str`] so a typo in a
/// call site cannot silently disable a watermark check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatermarkKind {
    /// Block-proposal floor (`watermark_type = 'block'`).
    Block,
    /// Attestation source-epoch floor (`watermark_type = 'att_source'`).
    AttestationSource,
    /// Attestation target-epoch floor (`watermark_type = 'att_target'`).
    AttestationTarget,
}

impl WatermarkKind {
    /// SQL `watermark_type` column value. Sole definition of the three literals.
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            // These three string literals are the only watermark type values in
            // the crate; every SQL site binds them via a parameter.
            Self::Block => "block",
            Self::AttestationSource => "att_source",
            Self::AttestationTarget => "att_target",
        }
    }

    /// All kinds, in a stable order for round-trip / exhaustiveness tests.
    pub const fn all() -> [Self; 3] {
        [Self::Block, Self::AttestationSource, Self::AttestationTarget]
    }

    /// Column name used by [`crate::db::to_sql_i64`] for this watermark.
    const fn range_field(self) -> &'static str {
        match self {
            Self::Block => "slot",
            Self::AttestationSource => "source_epoch",
            Self::AttestationTarget => "target_epoch",
        }
    }
}

/// Read the watermark value for `(pubkey, kind)`, if present.
///
/// Returns the raw integer stored in the table (slot or epoch, depending on kind).
pub fn read_watermark(
    conn: &Connection,
    pubkey: &str,
    kind: WatermarkKind,
) -> Result<Option<u64>, SlashingError> {
    let result: Option<i64> = conn
        .query_row(
            "SELECT value FROM watermarks WHERE pubkey = ?1 AND watermark_type = ?2",
            (pubkey, kind.as_sql_str()),
            |row| row.get(0),
        )
        .optional()?;
    Ok(result.map(|v| v as u64))
}

/// Raise a watermark monotonically.
///
/// - Missing row → INSERT.
/// - `value >= current` → UPDATE (same value is idempotent).
/// - `value < current` → [`SlashingError::WatermarkLowered`].
///
/// A watermark must never move backwards.
///
/// This writes one kind only, so it can leave `T* < S*`. Production code uses
/// the [`SlashingDb`] setters. Other crates use this function only in tests.
pub fn raise_watermark(
    conn: &Connection,
    pubkey: &str,
    kind: WatermarkKind,
    value: u64,
) -> Result<(), SlashingError> {
    let existing = read_watermark(conn, pubkey, kind)?;

    if let Some(current) = existing {
        if value < current {
            return Err(SlashingError::WatermarkLowered {
                pubkey: pubkey.to_string(),
                watermark_type: kind.as_sql_str().to_string(),
                current,
                attempted: value,
            });
        }
        let value = to_sql_i64(value, kind.range_field())?;
        conn.execute(
            "UPDATE watermarks SET value = ?1 WHERE pubkey = ?2 AND watermark_type = ?3",
            (value, pubkey, kind.as_sql_str()),
        )?;
    } else {
        let value = to_sql_i64(value, kind.range_field())?;
        conn.execute(
            "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
            (pubkey, kind.as_sql_str(), value),
        )?;
    }
    Ok(())
}

/// Raise-only watermark upsert.
///
/// Interchange import prepares this once per transaction. [`raise_watermark_max`]
/// uses the same text so the two paths cannot drift.
///
/// A legacy wrapped watermark is stored as a negative `i64` and reads back as
/// `>= 2^63`. Signed `MAX` would replace that with a smaller positive candidate
/// and lower the floor the signer uses, so a negative stored value is kept.
pub(crate) const RAISE_WATERMARK_MAX_SQL: &str =
    "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)
     ON CONFLICT(pubkey, watermark_type) DO UPDATE
     SET value = CASE
         WHEN watermarks.value < 0 THEN watermarks.value
         ELSE MAX(watermarks.value, excluded.value)
     END";

/// Raise a watermark with `MAX(existing, new)` semantics (silent no-op when lower).
///
/// A negative stored value is left unchanged (see [`RAISE_WATERMARK_MAX_SQL`]).
/// Prune uses this so a lower candidate never fails and never lowers the floor.
/// Interchange import prepares [`RAISE_WATERMARK_MAX_SQL`] once per transaction
/// instead of calling this per row. Prefer [`raise_watermark`] for explicit set
/// APIs that must surface [`SlashingError::WatermarkLowered`].
pub(crate) fn raise_watermark_max(
    conn: &Connection,
    pubkey: &str,
    kind: WatermarkKind,
    value: u64,
) -> Result<(), SlashingError> {
    let value = to_sql_i64(value, kind.range_field())?;
    conn.execute(RAISE_WATERMARK_MAX_SQL, (pubkey, kind.as_sql_str(), value))?;
    Ok(())
}

// ── SlashingDb watermark / prune API ───────────────────────────────────────

impl SlashingDb {
    /// Set a block watermark for a validator. Blocks below this slot will be rejected and can be pruned.
    ///
    /// Watermarks can only be raised, never lowered. Setting the same value is idempotent.
    pub fn set_block_watermark(&self, pubkey: &str, slot: Slot) -> Result<(), SlashingError> {
        let pubkey = normalize_pubkey(pubkey)?;
        to_sql_i64(slot, "slot")?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        raise_watermark(&tx, pubkey.as_ref(), WatermarkKind::Block, slot)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete all watermark rows.
    ///
    /// Test-only (`#[cfg(test)]` + `pub(crate)`): production release builds do not
    /// compile this API, so nothing outside the crate's unit tests can wipe the
    /// RF2-12 import floor. The complete-strategy integration harness loads history
    /// via `record_*` instead of calling this.
    #[cfg(test)]
    pub(crate) fn clear_watermarks(&self) -> Result<(), SlashingError> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM watermarks", [])?;
        Ok(())
    }

    /// Get the block watermark for a validator.
    pub fn get_block_watermark(&self, pubkey: &str) -> Result<Option<Slot>, SlashingError> {
        let pubkey = normalize_pubkey(pubkey)?;
        let conn = self.conn.lock();
        Ok(read_watermark(&conn, pubkey.as_ref(), WatermarkKind::Block)?.map(|v| v as Slot))
    }

    /// Set an attestation watermark for a validator.
    ///
    /// Both source and target epoch watermarks can only be raised, never lowered.
    /// A lowered target still returns [`SlashingError::WatermarkLowered`] and
    /// rolls the transaction back. When both raises succeed, the target is
    /// raised to at least the source (`T* = max(T*, S*)`) in the same transaction.
    pub fn set_attestation_watermark(
        &self,
        pubkey: &str,
        source_epoch: Epoch,
        target_epoch: Epoch,
    ) -> Result<(), SlashingError> {
        let pubkey = normalize_pubkey(pubkey)?;
        to_sql_i64(source_epoch, "source_epoch")?;
        to_sql_i64(target_epoch, "target_epoch")?;
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        raise_watermark(&tx, pubkey.as_ref(), WatermarkKind::AttestationSource, source_epoch)?;
        raise_watermark(&tx, pubkey.as_ref(), WatermarkKind::AttestationTarget, target_epoch)?;
        // After the raise-only writes, so a lowered target still errors.
        raise_watermark_max(&tx, pubkey.as_ref(), WatermarkKind::AttestationTarget, source_epoch)?;
        tx.commit()?;
        Ok(())
    }

    /// Get the attestation watermark for a validator.
    ///
    /// Returns `Some((source_epoch, target_epoch))` if both watermarks are set, `None` otherwise.
    pub fn get_attestation_watermark(
        &self,
        pubkey: &str,
    ) -> Result<Option<(Epoch, Epoch)>, SlashingError> {
        let pubkey = normalize_pubkey(pubkey)?;
        let conn = self.conn.lock();

        let source = read_watermark(&conn, pubkey.as_ref(), WatermarkKind::AttestationSource)?;
        let target = read_watermark(&conn, pubkey.as_ref(), WatermarkKind::AttestationTarget)?;

        match (source, target) {
            (Some(s), Some(t)) => Ok(Some((s as Epoch, t as Epoch))),
            _ => Ok(None),
        }
    }

    /// Delete slashing protection records below all set watermarks.
    ///
    /// Returns an error if no watermarks are set (safety: prevents accidental deletion of all records).
    ///
    /// Prune is a second production writer of watermarks; interchange import is the
    /// other. Before deleting attestation rows it raises each pubkey's
    /// attestation-source watermark to the maximum source among the rows that
    /// delete will remove. After those deletes, and before commit, it raises each
    /// pubkey's attestation-target watermark to `max(T*, S*)`. Both writes go
    /// through `raise_watermark_max`, so prune only ever raises a non-negative
    /// watermark and never lowers one. A legacy negative watermark is kept.
    /// The deletes still see the pre-raise target.
    ///
    /// A row with a negative value (a wrapped slot or epoch) is never deleted,
    /// because it still refuses later signatures.
    ///
    /// One wrapped source watermark (a negative stored value) fails the prune of
    /// the whole database with `OutOfRange`, and nothing is deleted. Signing
    /// continues for the other keys.
    ///
    /// The redundancy lemma (a non-slashable history always still contains the
    /// floor row `(S_wm, T_wm)`, so a target-only delete cannot enable a surround)
    /// assumed watermarks have a single production writer. That premise no longer
    /// holds — do not re-derive prune safety from it. The source bound raised here
    /// is what refuses a later attestation that would surround a deleted row.
    #[tracing::instrument(name = "slashing.db.prune", skip_all)]
    pub fn prune_below_watermarks(&self) -> Result<PruneStats, SlashingError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let watermark_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM watermarks", [], |row| row.get(0))?;

        if watermark_count == 0 {
            return Err(SlashingError::NoWatermarksSet);
        }

        // Those rows are the only surround witnesses for their (source, target).
        // Raise the source floor before the DELETE removes them.
        let mut source_bounds_raised: u64 = 0;
        let target_floors: Vec<(String, i64)> = {
            let mut stmt =
                tx.prepare("SELECT pubkey, value FROM watermarks WHERE watermark_type = ?1")?;
            let rows = stmt.query_map([WatermarkKind::AttestationTarget.as_sql_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (pubkey, target_wm) in target_floors {
            let max_source: Option<i64> = tx.query_row(
                "SELECT MAX(source_epoch) FROM attestations \
                 WHERE pubkey = ?1 AND target_epoch < ?2 \
                   AND target_epoch >= 0 AND source_epoch >= 0",
                (pubkey.as_str(), target_wm),
                |row| row.get(0),
            )?;
            let Some(max_source) = max_source else {
                continue;
            };
            let max_source = max_source as u64;
            let before = read_watermark(&tx, pubkey.as_str(), WatermarkKind::AttestationSource)?;
            raise_watermark_max(
                &tx,
                pubkey.as_str(),
                WatermarkKind::AttestationSource,
                max_source,
            )?;
            let raised = match before {
                Some(current) => max_source > current,
                None => true,
            };
            if raised {
                source_bounds_raised += 1;
            }
        }

        // Delete blocks below each validator's block watermark
        let blocks_deleted = tx.execute(
            "DELETE FROM blocks WHERE EXISTS (
                SELECT 1 FROM watermarks w
                WHERE w.pubkey = blocks.pubkey
                  AND w.watermark_type = ?1
                  AND blocks.slot < w.value
                  AND blocks.slot >= 0
            )",
            [WatermarkKind::Block.as_sql_str()],
        )?;

        // Delete attestations below each validator's target epoch watermark.
        // This still sees the pre-raise target. The T* raise is the next step.
        let attestations_deleted = tx.execute(
            "DELETE FROM attestations WHERE EXISTS (
                SELECT 1 FROM watermarks w
                WHERE w.pubkey = attestations.pubkey
                  AND w.watermark_type = ?1
                  AND attestations.target_epoch < w.value
                  AND attestations.target_epoch >= 0
                  AND attestations.source_epoch >= 0
            )",
            [WatermarkKind::AttestationTarget.as_sql_str()],
        )?;

        // One pass over att_source. `raise_watermark_max` inserts T* when it
        // is absent, keeps a negative stored target, and a legacy negative
        // source fails `to_sql_i64` here so the deletes above roll back.
        let source_watermarks: Vec<(String, i64)> = {
            let mut stmt =
                tx.prepare("SELECT pubkey, value FROM watermarks WHERE watermark_type = ?1")?;
            let rows = stmt.query_map([WatermarkKind::AttestationSource.as_sql_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (pubkey, source_wm) in source_watermarks {
            raise_watermark_max(
                &tx,
                pubkey.as_str(),
                WatermarkKind::AttestationTarget,
                source_wm as u64,
            )?;
        }

        tx.commit()?;

        if source_bounds_raised > 0 {
            metrics::RVC_SLASHING_PRUNE_SOURCE_BOUND_RAISED_TOTAL.inc_by(source_bounds_raised);
        }

        // Increment prune metrics
        metrics::RVC_SLASHING_DB_PRUNE_TOTAL
            .with_label_values(&[metrics::prune_type::BLOCK])
            .inc_by(blocks_deleted as u64);
        metrics::RVC_SLASHING_DB_PRUNE_TOTAL
            .with_label_values(&[metrics::prune_type::ATTESTATION])
            .inc_by(attestations_deleted as u64);

        let pruned_count = blocks_deleted + attestations_deleted;
        tracing::info!(
            pruned_count,
            blocks_deleted,
            attestations_deleted,
            "slashing DB prune completed"
        );

        Ok(PruneStats {
            attestations_deleted: attestations_deleted as u64,
            blocks_deleted: blocks_deleted as u64,
        })
    }

    /// Count rows that [`Self::prune_below_watermarks`] would delete, without deleting.
    ///
    /// Used by `rvc slashing prune --dry-run`. Same safety gate as prune: errors with
    /// [`SlashingError::NoWatermarksSet`] when no watermarks are present.
    pub fn count_below_watermarks(&self) -> Result<PruneStats, SlashingError> {
        let conn = self.conn.lock();

        let watermark_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM watermarks", [], |row| row.get(0))?;

        if watermark_count == 0 {
            return Err(SlashingError::NoWatermarksSet);
        }

        let blocks_deleted: i64 = conn.query_row(
            "SELECT COUNT(*) FROM blocks WHERE EXISTS (
                SELECT 1 FROM watermarks w
                WHERE w.pubkey = blocks.pubkey
                  AND w.watermark_type = ?1
                  AND blocks.slot < w.value
                  AND blocks.slot >= 0
            )",
            [WatermarkKind::Block.as_sql_str()],
            |row| row.get(0),
        )?;

        let attestations_deleted: i64 = conn.query_row(
            "SELECT COUNT(*) FROM attestations WHERE EXISTS (
                SELECT 1 FROM watermarks w
                WHERE w.pubkey = attestations.pubkey
                  AND w.watermark_type = ?1
                  AND attestations.target_epoch < w.value
                  AND attestations.target_epoch >= 0
                  AND attestations.source_epoch >= 0
            )",
            [WatermarkKind::AttestationTarget.as_sql_str()],
            |row| row.get(0),
        )?;

        Ok(PruneStats {
            attestations_deleted: attestations_deleted as u64,
            blocks_deleted: blocks_deleted as u64,
        })
    }
}

/// `RVC_SLASHING_PRUNE_SOURCE_BOUND_RAISED_TOTAL` is process-global, and
/// `cargo test` runs these unit tests as threads of one process. Each test
/// that prunes holds this lock, so the delta assertions of
/// `prune_source_bound_counter_increments_only_when_raised` see only their own
/// prunes. `tests/metric_lock_gate.rs` enforces the rule.
#[cfg(test)]
pub(crate) static PRUNE_SOURCE_METRIC_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SlashingDb;

    fn open() -> SlashingDb {
        SlashingDb::open_in_memory().expect("open_in_memory")
    }

    /// RED → GREEN: raise_watermark must reject a backwards move.
    #[test]
    fn test_raise_watermark_rejects_backwards_move() {
        let db = open();
        let conn = db.conn.lock();
        let pk = "0xabc";

        raise_watermark(&conn, pk, WatermarkKind::Block, 1000).expect("initial raise");
        let err = raise_watermark(&conn, pk, WatermarkKind::Block, 500)
            .expect_err("backwards move must fail");
        match err {
            SlashingError::WatermarkLowered {
                ref pubkey,
                ref watermark_type,
                current,
                attempted,
            } => {
                assert_eq!(pubkey, pk);
                assert_eq!(watermark_type, "block");
                assert_eq!(current, 1000);
                assert_eq!(attempted, 500);
            }
            other => panic!("expected WatermarkLowered, got {other:?}"),
        }
        assert_eq!(read_watermark(&conn, pk, WatermarkKind::Block).unwrap(), Some(1000));
    }

    #[test]
    fn test_raise_watermark_same_value_is_idempotent() {
        let db = open();
        let conn = db.conn.lock();
        let pk = "0xabc";
        raise_watermark(&conn, pk, WatermarkKind::Block, 42).unwrap();
        raise_watermark(&conn, pk, WatermarkKind::Block, 42).unwrap();
        assert_eq!(read_watermark(&conn, pk, WatermarkKind::Block).unwrap(), Some(42));
    }

    #[test]
    fn test_raise_watermark_can_raise() {
        let db = open();
        let conn = db.conn.lock();
        let pk = "0xabc";
        raise_watermark(&conn, pk, WatermarkKind::AttestationSource, 10).unwrap();
        raise_watermark(&conn, pk, WatermarkKind::AttestationSource, 20).unwrap();
        assert_eq!(read_watermark(&conn, pk, WatermarkKind::AttestationSource).unwrap(), Some(20));
    }

    #[test]
    fn test_watermark_kind_round_trips_all_three_kinds() {
        let db = open();
        let conn = db.conn.lock();
        let pk = "0xdead";

        for (i, kind) in WatermarkKind::all().into_iter().enumerate() {
            let value = (i as u64 + 1) * 100;
            raise_watermark(&conn, pk, kind, value).unwrap();
            assert_eq!(read_watermark(&conn, pk, kind).unwrap(), Some(value));
            assert!(!kind.as_sql_str().is_empty());
        }

        assert_eq!(read_watermark(&conn, "0xother", WatermarkKind::Block).unwrap(), None);
    }

    #[test]
    fn test_raise_watermark_max_is_silent_on_lower() {
        let db = open();
        let conn = db.conn.lock();
        let pk = "0xabc";
        raise_watermark_max(&conn, pk, WatermarkKind::Block, 9000).unwrap();
        raise_watermark_max(&conn, pk, WatermarkKind::Block, 100).unwrap();
        assert_eq!(read_watermark(&conn, pk, WatermarkKind::Block).unwrap(), Some(9000));
    }

    /// Grep-style guard: no raw SQL type literals of the form
    /// `watermark_type = '<value>'` remain outside doc comments.
    #[test]
    fn test_no_raw_watermark_type_literals_remain() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let src_dir = std::path::Path::new(manifest_dir).join("src");
        // Build the needle without embedding the full forbidden pattern as a
        // contiguous string in this file (so this test does not flag itself).
        let needle = format!("watermark_type = {}", "'");
        let mut offenders = Vec::new();

        for path in walkdir_rs(&src_dir) {
            let text = std::fs::read_to_string(&path).expect("read source");
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                // Doc/comment lines may mention the SQL form for documentation.
                if trimmed.starts_with("//")
                    || trimmed.starts_with("///")
                    || trimmed.starts_with("//!")
                {
                    continue;
                }
                if line.contains(&needle) {
                    offenders.push(format!("{}:{}: {line}", path.display(), idx + 1));
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "raw watermark type SQL literals must not remain in code; found:\n{}",
            offenders.join("\n")
        );
    }

    /// `set_attestation_watermark(20, 11)` stores `(20, 20)`, not `(20, 11)`.
    #[test]
    fn set_attestation_watermark_keeps_the_target_at_or_above_the_source() {
        let db = open();
        db.set_attestation_watermark("0x1234", 20, 11).expect("set");
        let (source, target) = db.get_attestation_watermark("0x1234").unwrap().unwrap();
        assert_eq!(source, 20);
        assert_eq!(target, 20);
    }

    /// A lowered target still errors, and neither watermark moves.
    ///
    /// The source raise is in the same transaction as the failing target raise.
    /// A setter that committed the source before returning `WatermarkLowered`
    /// would leave source at 300.
    #[test]
    fn set_attestation_watermark_lowered_target_leaves_both_unchanged() {
        let db = open();
        db.set_attestation_watermark("0x1234", 200, 201).expect("set");
        let err = db.set_attestation_watermark("0x1234", 300, 100).expect_err("lowered target");
        assert!(
            matches!(err, SlashingError::WatermarkLowered { .. }),
            "expected WatermarkLowered, got {err:?}"
        );
        let (source, target) = db.get_attestation_watermark("0x1234").unwrap().unwrap();
        assert_eq!(source, 200);
        assert_eq!(target, 201);
    }

    /// Row `(20, 9)` with watermarks `(5, 12)` becomes `(20, 20)`.
    ///
    /// The row at target 15 sits between the pre-raise target (12) and the
    /// post-raise target (20). It survives, and the deleted count matches
    /// [`SlashingDb::count_below_watermarks`] taken before the raise. Raising
    /// `T*` before the DELETE would remove that row.
    #[test]
    fn prune_keeps_the_source_watermark_at_or_below_the_target() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = open();
        let pk = "0x1234";
        let gvr = [0u8; 32];
        db.seed_attestation(pk, 20, 9, None, &gvr).expect("seed deleted row");
        db.seed_attestation(pk, 18, 15, None, &gvr).expect("seed surviving row");
        db.set_attestation_watermark(pk, 5, 12).expect("watermark");

        let counted = db.count_below_watermarks().expect("pre-raise count");
        assert_eq!(counted.attestations_deleted, 1);
        assert_eq!(counted.blocks_deleted, 0);

        let stats = db.prune_below_watermarks().expect("prune");
        assert_eq!(stats.attestations_deleted, counted.attestations_deleted);
        assert_eq!(stats.blocks_deleted, counted.blocks_deleted);

        let (source, target) = db.get_attestation_watermark(pk).unwrap().unwrap();
        assert_eq!(source, 20);
        assert_eq!(target, 20);

        let rows = db.get_attestations(pk).unwrap();
        assert_eq!(rows.len(), 1, "the row above the pre-raise target stays");
        assert_eq!(rows[0].source_epoch, 18);
        assert_eq!(rows[0].target_epoch, 15);
    }

    /// A source watermark with no target is closed by the post-delete pass.
    ///
    /// The attestation DELETE still sees no target row, so the history row stays.
    #[test]
    fn prune_raises_a_missing_target_watermark_to_the_source() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = open();
        let pk = "0x1234";
        let gvr = [0u8; 32];
        db.seed_attestation(pk, 4, 9, None, &gvr).expect("seed");
        {
            let conn = db.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            raise_watermark(&conn, stored.as_ref(), WatermarkKind::AttestationSource, 20)
                .expect("source only");
        }
        assert!(db.get_attestation_watermark(pk).unwrap().is_none());

        let stats = db.prune_below_watermarks().expect("prune");
        assert_eq!(stats.attestations_deleted, 0, "no target watermark at DELETE time");
        assert_eq!(db.get_attestations(pk).unwrap().len(), 1);

        let (source, target) = db.get_attestation_watermark(pk).unwrap().unwrap();
        assert_eq!(source, 20);
        assert_eq!(target, 20);
    }

    /// A legacy negative source watermark fails the target raise inside the
    /// prune transaction, so the block DELETE rolls back.
    #[test]
    fn prune_rolls_back_deletes_when_the_target_raise_is_out_of_range() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = open();
        let pk = "0xabc";
        let gvr = [0u8; 32];
        db.seed_block(pk, 10, None, &gvr).expect("seed block");
        {
            let conn = db.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            let key = stored.as_ref();
            raise_watermark(&conn, key, WatermarkKind::Block, 100).expect("block watermark");
            conn.execute(
                "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
                (key, WatermarkKind::AttestationSource.as_sql_str(), i64::MIN),
            )
            .expect("legacy source watermark");
            raise_watermark(&conn, key, WatermarkKind::AttestationTarget, 12).expect("target");
        }

        let err = db.prune_below_watermarks().expect_err("wrapped source cannot raise T*");
        match err {
            SlashingError::OutOfRange { field, value } => {
                assert_eq!(field, "target_epoch");
                assert_eq!(value, 1_u64 << 63);
            }
            other => panic!("expected OutOfRange from the target raise, got {other:?}"),
        }
        assert_eq!(db.get_blocks(pk).unwrap().len(), 1, "block delete rolled back");
        assert_eq!(db.get_block_watermark(pk).unwrap(), Some(100));
        let (source, target) = db.get_attestation_watermark(pk).unwrap().unwrap();
        assert_eq!(source, 1_u64 << 63);
        assert_eq!(target, 12);
    }

    /// The test holds the connection lock, so a call that needs it cannot answer.
    /// Each call has one value above the limit, and the answer names its field.
    #[test]
    fn values_above_the_limit_are_refused_before_the_lock() {
        let db = std::sync::Arc::new(open());
        let pk = "0x1234";
        db.set_attestation_watermark(pk, 3, 4).expect("watermark");
        let (sender, answers) = std::sync::mpsc::channel();
        let guard = db.conn.lock();
        let worker = std::sync::Arc::clone(&db);
        std::thread::spawn(move || {
            let (big, gvr) = (1_u64 << 63, [0u8; 32]);
            let answer = |result: Result<(), SlashingError>| {
                let field = match result {
                    Err(SlashingError::OutOfRange { field, .. }) => Some(field),
                    _ => None,
                };
                let _ = sender.send(field);
            };
            answer(worker.set_block_watermark(pk, big));
            answer(worker.set_attestation_watermark(pk, big, 6));
            answer(worker.set_attestation_watermark(pk, 6, big));
            answer(worker.seed_block(pk, big, None, &gvr));
            answer(worker.seed_attestation(pk, big, 6, None, &gvr));
            answer(worker.seed_attestation(pk, 1, big, None, &gvr));
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let answers: Vec<_> = (0..6)
            .map(|_| {
                answers.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            })
            .collect();
        drop(guard);
        let refused =
            ["slot", "source_epoch", "target_epoch", "slot", "source_epoch", "target_epoch"];
        assert_eq!(answers, refused.map(|field| Ok(Some(field))));
        assert_eq!(db.get_attestation_watermark(pk).expect("read"), Some((3, 4)));
    }

    /// A wrapped source watermark stays, also when a row below `T*` makes prune
    /// raise `S*`. A signed `MAX` would write `S* = 5` and let the prune commit.
    #[test]
    fn prune_keeps_a_wrapped_source_over_a_pruneable_row() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = open();
        let pk = "0x1234";
        let gvr = [0u8; 32];
        db.seed_attestation(pk, 5, 9, None, &gvr).expect("row below the target watermark");
        {
            let conn = db.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            let key = stored.as_ref();
            conn.execute(
                "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
                (key, WatermarkKind::AttestationSource.as_sql_str(), i64::MIN),
            )
            .expect("wrapped source watermark");
            raise_watermark(&conn, key, WatermarkKind::AttestationTarget, 12).expect("target");
        }

        let err = db.prune_below_watermarks().expect_err("the target cannot follow the source");
        assert!(
            matches!(
                err,
                SlashingError::OutOfRange { field: "target_epoch", value } if value == 1 << 63
            ),
            "got {err:?}"
        );
        assert_eq!(db.get_attestation_watermark(pk).unwrap(), Some((1_u64 << 63, 12)));
        assert_eq!(db.get_attestations(pk).unwrap().len(), 1, "the row is kept");
    }

    /// Prune keeps wrapped rows, so a surround of one is still refused after it.
    /// Wrapped rows do not change the source watermark that prune writes.
    #[test]
    fn prune_keeps_wrapped_rows() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = open();
        let pk = "0x1234";
        let only_wrapped = "0x5678";
        let gvr = [0u8; 32];
        db.seed_attestation(pk, 5, 9, None, &gvr).expect("ordinary row");
        db.set_attestation_watermark(pk, 1, 200).expect("attestation watermark");
        db.set_attestation_watermark(only_wrapped, 1, 200).expect("attestation watermark");
        db.set_block_watermark(pk, 50).expect("block watermark");
        {
            let conn = db.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            let key = stored.as_ref();
            let other = normalize_pubkey(only_wrapped).expect("pubkey");
            let gvr_hex = SlashingDb::root_to_hex(&gvr);
            for (key, source, target) in
                [(key, i64::MIN, 101), (key, 10, i64::MIN), (other.as_ref(), i64::MIN, 101)]
            {
                conn.execute(
                    "INSERT INTO attestations \
                     (client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root) \
                     VALUES ('local-vc', ?1, ?2, ?3, '0xleg', ?4)",
                    (key, source, target, gvr_hex.as_str()),
                )
                .expect("wrapped attestation");
            }
            conn.execute(
                "INSERT INTO blocks \
                 (client_cn, pubkey, slot, signing_root, genesis_validators_root) \
                 VALUES ('local-vc', ?1, ?2, '0xleg', ?3)",
                (key, i64::MIN, gvr_hex.as_str()),
            )
            .expect("wrapped block");
        }

        let counted = db.count_below_watermarks().expect("count");
        let stats = db.prune_below_watermarks().expect("prune");
        assert_eq!(counted, stats);
        assert_eq!((stats.attestations_deleted, stats.blocks_deleted), (1, 0));
        assert_eq!(db.get_attestation_watermark(pk).unwrap(), Some((5, 200)));
        assert_eq!(db.get_attestation_watermark(only_wrapped).unwrap(), Some((1, 200)));
        assert_eq!(db.get_attestations(pk).unwrap().len(), 2);
        assert_eq!(db.get_attestations(only_wrapped).unwrap().len(), 1);
        assert_eq!(db.get_blocks(pk).unwrap().len(), 1);
        let err = db
            .reserve_attestation(pk, 99, 201, Some("0xnext".into()), &gvr)
            .expect_err("(99, 201) surrounds (2^63, 101)");
        assert!(
            matches!(
                err,
                SlashingError::SlashableAttestation(
                    crate::error::AttestationSlashingViolation::SurroundingVote {
                        existing_source,
                        existing_target: 101,
                        ..
                    }
                ) if existing_source == 1 << 63
            ),
            "got {err:?}"
        );
    }

    /// A wrapped target (stored `i64::MIN`, read as `2^63`) stays put across
    /// two prunes, the legacy row stays, and `(11, 20)` is still below that
    /// target. Signed `MAX` would write `T* = 10`, the second prune would
    /// delete the row, and the reserve would be accepted.
    #[test]
    fn prune_keeps_a_wrapped_target_and_still_refuses_a_surround() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let wrapped = 1_u64 << 63;
        let gvr = [0u8; 32];
        let gvr_hex = SlashingDb::root_to_hex(&gvr);
        let pk = "0x1234";

        let db = open();
        {
            let conn = db.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            let key = stored.as_ref();
            raise_watermark(&conn, key, WatermarkKind::AttestationSource, 10).expect("source");
            conn.execute(
                "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
                (key, WatermarkKind::AttestationTarget.as_sql_str(), i64::MIN),
            )
            .expect("wrapped target");
            conn.execute(
                "INSERT INTO attestations \
                 (client_cn, pubkey, source_epoch, target_epoch, signing_root, genesis_validators_root) \
                 VALUES ('local-vc', ?1, 10, ?2, '0xleg', ?3)",
                (key, i64::MIN, gvr_hex.as_str()),
            )
            .expect("wrapped target row");
        }

        for pass in 1..=2 {
            db.prune_below_watermarks().unwrap_or_else(|err| panic!("prune {pass}: {err}"));
            let (source, target) = db.get_attestation_watermark(pk).unwrap().unwrap();
            assert_eq!(source, 10, "prune {pass} changed the source");
            assert_eq!(target, wrapped, "prune {pass} lowered the wrapped target");
        }
        let rows = db.get_attestations(pk).unwrap();
        assert_eq!(rows.len(), 1, "the legacy row survives both prunes");
        assert_eq!(rows[0].source_epoch, 10);
        assert_eq!(rows[0].target_epoch, wrapped);

        match db
            .reserve_attestation(pk, 11, 20, Some("0xnext".into()), &gvr)
            .expect_err("wrapped target must refuse (11, 20)")
        {
            SlashingError::BelowAttestationWatermark { target_epoch, watermark_target, .. } => {
                assert_eq!(target_epoch, 20);
                assert_eq!(watermark_target, wrapped);
            }
            other => panic!("expected BelowAttestationWatermark, got {other:?}"),
        }

        let bare = open();
        {
            let conn = bare.conn.lock();
            let stored = normalize_pubkey(pk).expect("pubkey");
            let key = stored.as_ref();
            raise_watermark(&conn, key, WatermarkKind::AttestationSource, 10).expect("source");
            conn.execute(
                "INSERT INTO watermarks (pubkey, watermark_type, value) VALUES (?1, ?2, ?3)",
                (key, WatermarkKind::AttestationTarget.as_sql_str(), i64::MIN),
            )
            .expect("wrapped target");
        }
        bare.prune_below_watermarks().expect("prune with no row");
        let (source, target) = bare.get_attestation_watermark(pk).unwrap().unwrap();
        assert_eq!(source, 10);
        assert_eq!(target, wrapped, "a wrapped target with no row is not lowered");
        match bare
            .reserve_attestation(pk, 11, 20, Some("0xnext".into()), &gvr)
            .expect_err("wrapped target with no row must refuse (11, 20)")
        {
            SlashingError::BelowAttestationWatermark { target_epoch, watermark_target, .. } => {
                assert_eq!(target_epoch, 20);
                assert_eq!(watermark_target, wrapped);
            }
            other => panic!("expected BelowAttestationWatermark, got {other:?}"),
        }
    }

    fn walkdir_rs(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("read_dir") {
                let entry = entry.expect("entry");
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                    out.push(p);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod db_api_tests {
    use std::collections::HashSet;

    use super::*;
    use crate::db::SlashingDb;
    use eth_types::Root;
    use proptest::prelude::*;
    use tempfile::tempdir;

    const TEST_GVR: Root = [0u8; 32];

    /// Below `history.rs` (10_000 / 2_000). Each case opens a DB and stages candidates.
    const PRUNE_PROPTEST_CASES: u32 = 256;

    const PROP_PKS: [&str; 3] = ["0x1111", "0x2222", "0x3333"];

    #[test]
    fn test_prune_set_and_get_block_watermark() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        assert!(db.get_block_watermark("0x1234").unwrap().is_none());

        db.set_block_watermark("0x1234", 1000).expect("set should succeed");
        assert_eq!(db.get_block_watermark("0x1234").unwrap(), Some(1000));
    }

    #[test]
    fn test_prune_block_watermark_raise_succeeds() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_block_watermark("0x1234", 1000).expect("set should succeed");
        db.set_block_watermark("0x1234", 2000).expect("raise should succeed");
        assert_eq!(db.get_block_watermark("0x1234").unwrap(), Some(2000));
    }

    #[test]
    fn test_prune_block_watermark_lower_fails() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_block_watermark("0x1234", 2000).expect("set should succeed");
        let result = db.set_block_watermark("0x1234", 1000);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::WatermarkLowered { .. } => {}
            other => panic!("expected WatermarkLowered, got: {other:?}"),
        }
        assert_eq!(db.get_block_watermark("0x1234").unwrap(), Some(2000));
    }

    #[test]
    fn test_prune_block_watermark_same_value_succeeds() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_block_watermark("0x1234", 1000).expect("set should succeed");
        db.set_block_watermark("0x1234", 1000).expect("same value should succeed");
        assert_eq!(db.get_block_watermark("0x1234").unwrap(), Some(1000));
    }

    #[test]
    fn test_prune_set_and_get_attestation_watermark() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        assert!(db.get_attestation_watermark("0x1234").unwrap().is_none());

        db.set_attestation_watermark("0x1234", 100, 101).expect("set should succeed");
        assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((100, 101)));
    }

    #[test]
    fn test_prune_attestation_watermark_raise_succeeds() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 100, 101).expect("set should succeed");
        db.set_attestation_watermark("0x1234", 200, 201).expect("raise should succeed");
        assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((200, 201)));
    }

    #[test]
    fn test_prune_attestation_watermark_lower_source_fails() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 200, 201).expect("set should succeed");
        let result = db.set_attestation_watermark("0x1234", 100, 300);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::WatermarkLowered { .. } => {}
            other => panic!("expected WatermarkLowered, got: {other:?}"),
        }
    }

    #[test]
    fn test_prune_attestation_watermark_lower_target_fails() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 200, 201).expect("set should succeed");
        let result = db.set_attestation_watermark("0x1234", 300, 100);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::WatermarkLowered { .. } => {}
            other => panic!("expected WatermarkLowered, got: {other:?}"),
        }
    }

    #[test]
    fn test_prune_attestation_watermark_same_value_succeeds() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 100, 101).expect("set should succeed");
        db.set_attestation_watermark("0x1234", 100, 101).expect("same should succeed");
        assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((100, 101)));
    }

    #[test]
    fn test_prune_watermarks_persist_across_connections() {
        let dir = tempdir().expect("failed to create temp dir");
        let path = dir.path().join("watermarks.db");

        {
            let db = SlashingDb::open(&path).expect("failed to open db");
            db.set_block_watermark("0x1234", 1000).expect("set should succeed");
            db.set_attestation_watermark("0x1234", 100, 101).expect("set should succeed");
        }

        {
            let db = SlashingDb::open(&path).expect("failed to reopen db");
            assert_eq!(db.get_block_watermark("0x1234").unwrap(), Some(1000));
            assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((100, 101)));
        }
    }

    #[test]
    fn test_prune_watermarks_per_validator_isolated() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_block_watermark("0x1111", 1000).expect("set should succeed");
        db.set_block_watermark("0x2222", 2000).expect("set should succeed");

        assert_eq!(db.get_block_watermark("0x1111").unwrap(), Some(1000));
        assert_eq!(db.get_block_watermark("0x2222").unwrap(), Some(2000));
        assert!(db.get_block_watermark("0x3333").unwrap().is_none());
    }

    #[test]
    fn test_prune_check_and_record_block_rejects_below_watermark() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_block_watermark("0x1234", 1000).expect("set should succeed");

        let result = db.check_and_record_block("0x1234", 999, None, &[0u8; 32]);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::BelowBlockWatermark { .. } => {}
            other => panic!("expected BelowBlockWatermark, got: {other:?}"),
        }

        // Should not have recorded anything
        assert!(db.get_blocks("0x1234").unwrap().is_empty());
    }

    #[test]
    fn test_prune_check_and_record_attestation_rejects_below_target_watermark() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 100, 101).expect("set should succeed");

        // source=100 is at source watermark, but target=100 < target watermark=101
        let result = db.check_and_record_attestation("0x1234", 100, 100, None, &[0u8; 32]);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::BelowAttestationWatermark { .. } => {}
            other => panic!("expected BelowAttestationWatermark, got: {other:?}"),
        }

        assert!(db.get_attestations("0x1234").unwrap().is_empty());
    }

    #[test]
    fn test_prune_check_and_record_attestation_rejects_below_source_watermark() {
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.set_attestation_watermark("0x1234", 20, 20).expect("set should succeed");

        // source=1 is below source watermark=20
        let result = db.check_and_record_attestation("0x1234", 1, 31, None, &[0u8; 32]);
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::BelowAttestationSourceWatermark { .. } => {}
            other => panic!("expected BelowAttestationSourceWatermark, got: {other:?}"),
        }

        // Should not have recorded anything
        assert!(db.get_attestations("0x1234").unwrap().is_empty());
    }

    /// Rows `(5, 10)` with a hand-set floor `(1, 11)` must not become surroundable
    /// once prune deletes them. `(2, 12)` surrounds `(5, 10)` and clears a target
    /// floor of 11, so only a raised source floor refuses it.
    #[test]
    fn prune_raises_the_source_bound_over_deleted_rows() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        let pk = "0x1234";
        db.seed_attestation(pk, 5, 10, None, &TEST_GVR).expect("seed");
        db.set_attestation_watermark(pk, 1, 11).expect("set watermark");

        db.prune_below_watermarks().expect("prune");

        let err = db
            .check_and_record_attestation(pk, 2, 12, None, &TEST_GVR)
            .expect_err("request (2, 12) must be refused after prune");
        assert!(
            matches!(err, SlashingError::BelowAttestationSourceWatermark { source_epoch: 2, .. }),
            "expected source-watermark refusal of (2, 12), got {err:?}"
        );
        assert_eq!(db.get_attestation_watermark(pk).unwrap(), Some((5, 11)));
    }

    /// NFR-2: a second prune must not move any watermark backwards.
    #[test]
    fn prune_twice_never_lowers_watermarks() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        db.seed_attestation("0x1111", 5, 10, None, &TEST_GVR).expect("seed");
        db.set_attestation_watermark("0x1111", 1, 11).expect("set");
        db.set_block_watermark("0x1111", 50).expect("set block");

        // Deleted max source (3) is below the stored source floor (9).
        db.seed_attestation("0x2222", 3, 8, None, &TEST_GVR).expect("seed");
        db.set_attestation_watermark("0x2222", 9, 12).expect("set");

        let a0 = db.get_attestation_watermark("0x1111").unwrap().unwrap();
        let b0 = db.get_attestation_watermark("0x2222").unwrap().unwrap();
        let block0 = db.get_block_watermark("0x1111").unwrap().unwrap();

        db.prune_below_watermarks().expect("first prune");
        let a1 = db.get_attestation_watermark("0x1111").unwrap().unwrap();
        let b1 = db.get_attestation_watermark("0x2222").unwrap().unwrap();
        let block1 = db.get_block_watermark("0x1111").unwrap().unwrap();
        assert!(a1.0 >= a0.0 && a1.1 >= a0.1, "source/target lowered: {a0:?} -> {a1:?}");
        assert!(b1.0 >= b0.0 && b1.1 >= b0.1, "source/target lowered: {b0:?} -> {b1:?}");
        assert!(block1 >= block0, "block watermark lowered: {block0} -> {block1}");
        assert_eq!(a1, (5, 11));
        assert_eq!(b1, (9, 12));

        db.prune_below_watermarks().expect("second prune");
        let a2 = db.get_attestation_watermark("0x1111").unwrap().unwrap();
        let b2 = db.get_attestation_watermark("0x2222").unwrap().unwrap();
        let block2 = db.get_block_watermark("0x1111").unwrap().unwrap();
        assert!(a2.0 >= a1.0 && a2.1 >= a1.1, "second prune lowered {a1:?} -> {a2:?}");
        assert!(b2.0 >= b1.0 && b2.1 >= b1.1, "second prune lowered {b1:?} -> {b2:?}");
        assert!(block2 >= block1, "second prune lowered block {block1} -> {block2}");
        assert_eq!((a2, b2, block2), (a1, b1, block1));
    }

    #[test]
    fn prune_source_bound_counter_increments_only_when_raised() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let counter = || metrics::RVC_SLASHING_PRUNE_SOURCE_BOUND_RAISED_TOTAL.get();

        // Equal to the deleted max: not a raise.
        {
            let db = SlashingDb::open_in_memory().expect("open");
            db.seed_attestation("0x1234", 5, 10, None, &TEST_GVR).unwrap();
            db.set_attestation_watermark("0x1234", 5, 11).unwrap();
            let before = counter();
            db.prune_below_watermarks().unwrap();
            assert_eq!(counter(), before, "equal bound must not increment");
            assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((5, 11)));
        }

        // Stored floor already above the deleted max: not a raise.
        {
            let db = SlashingDb::open_in_memory().expect("open");
            db.seed_attestation("0x1234", 4, 10, None, &TEST_GVR).unwrap();
            db.set_attestation_watermark("0x1234", 8, 11).unwrap();
            let before = counter();
            db.prune_below_watermarks().unwrap();
            assert_eq!(counter(), before, "lower deleted max must not increment");
            assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((8, 11)));
        }

        // Nothing deleted: not a raise.
        {
            let db = SlashingDb::open_in_memory().expect("open");
            db.seed_attestation("0x1234", 12, 20, None, &TEST_GVR).unwrap();
            db.set_attestation_watermark("0x1234", 1, 11).unwrap();
            let before = counter();
            db.prune_below_watermarks().unwrap();
            assert_eq!(counter(), before, "no deleted row must not increment");
            assert_eq!(db.get_attestation_watermark("0x1234").unwrap(), Some((1, 11)));
        }

        // Absent source floor: inserting one is a raise. Per pubkey, not a global max.
        {
            let db = SlashingDb::open_in_memory().expect("open");
            db.seed_attestation("0x1111", 5, 10, None, &TEST_GVR).unwrap();
            db.seed_attestation("0x2222", 7, 9, None, &TEST_GVR).unwrap();
            {
                let conn = db.conn.lock();
                raise_watermark(&conn, "0x1111", WatermarkKind::AttestationTarget, 11).unwrap();
                raise_watermark(&conn, "0x2222", WatermarkKind::AttestationTarget, 11).unwrap();
            }
            let before = counter();
            db.prune_below_watermarks().unwrap();
            assert_eq!(counter(), before + 2, "one increment per pubkey whose bound rose");
            assert_eq!(db.get_attestation_watermark("0x1111").unwrap(), Some((5, 11)));
            assert_eq!(db.get_attestation_watermark("0x2222").unwrap(), Some((7, 11)));

            let mid = counter();
            db.prune_below_watermarks().unwrap();
            assert_eq!(counter(), mid, "second prune must not increment");
        }
    }

    // No attestation the post-prune DB accepts may surround a row prune deleted.
    // Not the lemma "every row with target <= T_wm has source <= S_wm": a local
    // (10, 12) next to an imported floor (5, 20) makes that false.
    //
    // Explicit witnesses use target >= T_wm + 1. A deleted row has target < T_wm,
    // so target = dt + 1 is still rejected by the target floor and never tests
    // the source bound (an off-by-one source floor would stay green).
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(PRUNE_PROPTEST_CASES))]

        #[test]
        fn proptest_prune_never_enables_a_surround(
            raw_rows in prop::collection::vec((0usize..3, 0u64..28, 0u64..28), 0..8),
            wm0 in (0u64..36, 0u64..36),
            wm1 in prop::option::of((0u64..36, 0u64..36)),
            wm2 in prop::option::of((0u64..36, 0u64..36)),
            raw_cands in prop::collection::vec((0usize..3, 0u64..40, 0u64..48), 0..6),
        ) {
            let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
            let db = SlashingDb::open_in_memory().unwrap();
            let wms = [Some(wm0), wm1, wm2];

            let mut seen_targets = HashSet::new();
            let mut stored: Vec<(String, u64, u64)> = Vec::new();
            for (pk_i, source, target) in raw_rows {
                let pk = PROP_PKS[pk_i].to_string();
                if !seen_targets.insert((pk.clone(), target)) {
                    continue;
                }
                db.seed_attestation(&pk, source, target, None, &TEST_GVR).unwrap();
                stored.push((pk, source, target));
            }
            for (pk_i, wm) in wms.iter().enumerate() {
                if let Some((source_wm, target_wm)) = wm {
                    db.set_attestation_watermark(PROP_PKS[pk_i], *source_wm, *target_wm).unwrap();
                }
            }

            db.prune_below_watermarks().unwrap();

            let mut remaining = HashSet::new();
            for pk in PROP_PKS {
                for att in db.get_attestations(pk).unwrap() {
                    remaining.insert((pk.to_string(), att.source_epoch, att.target_epoch));
                }
            }
            let deleted: Vec<_> =
                stored.into_iter().filter(|row| !remaining.contains(row)).collect::<Vec<_>>();

            let mut cands = Vec::new();
            for (pk_i, source, target) in raw_cands {
                cands.push((PROP_PKS[pk_i].to_string(), source, target));
            }
            for (pk, ds, dt) in &deleted {
                if *ds == 0 {
                    continue;
                }
                // Prune can raise the target floor, so read it after the prune.
                let Some((_, t_wm)) = db.get_attestation_watermark(pk).unwrap() else {
                    panic!("deleted ({ds}, {dt}) on {pk} without attestation watermarks")
                };
                // Clears the target floor (`target <= T_wm` is refused) so only the
                // source bound can reject a surround of this deleted row.
                let Some(clear_target) = t_wm.checked_add(1) else {
                    continue;
                };
                prop_assert!(*dt < t_wm && clear_target > *dt);
                cands.push((pk.clone(), ds - 1, clear_target));
                cands.push((pk.clone(), 0, clear_target));
            }

            let mut seen_cands = HashSet::new();
            let mut seq = 0u64;
            for (pk, source, target) in cands {
                if !seen_cands.insert((pk.clone(), source, target)) {
                    continue;
                }
                seq += 1;
                let root = format!("0x{seq:064x}");
                // Discard: judge acceptance against the post-prune DB, not one
                // mutated by an earlier accepted candidate.
                if let Ok(staged) =
                    db.stage_attestation(&pk, source, target, Some(root), &TEST_GVR)
                {
                    drop(staged);
                    let surrounds = deleted.iter().any(|(dpk, ds, dt)| {
                        dpk == &pk && source < *ds && target > *dt
                    });
                    prop_assert!(
                        !surrounds,
                        "accepted ({source}, {target}) on {pk} surrounds a deleted row {deleted:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_prune_below_watermarks_deletes_correct_records() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        // Insert blocks: 100, 200, 300, 400, 500
        for slot in [100, 200, 300, 400, 500] {
            db.seed_block("0x1234", slot, None, &TEST_GVR).expect("record should succeed");
        }

        // Insert attestations: target epochs 10, 20, 30, 40, 50
        for (src, tgt) in [(5, 10), (10, 20), (20, 30), (30, 40), (40, 50)] {
            db.seed_attestation("0x1234", src, tgt, None, &TEST_GVR)
                .expect("record should succeed");
        }

        // Set watermarks: block at 300, attestation at (20, 30)
        db.set_block_watermark("0x1234", 300).expect("set should succeed");
        db.set_attestation_watermark("0x1234", 20, 30).expect("set should succeed");

        let stats = db.prune_below_watermarks().expect("prune should succeed");

        // Blocks below 300: slots 100, 200 → 2 deleted
        assert_eq!(stats.blocks_deleted, 2);
        // Attestations below target 30: target epochs 10, 20 → 2 deleted
        assert_eq!(stats.attestations_deleted, 2);

        // Verify remaining records
        let blocks = db.get_blocks("0x1234").unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].slot, 300);

        let attestations = db.get_attestations("0x1234").unwrap();
        assert_eq!(attestations.len(), 3);
        assert_eq!(attestations[0].target_epoch, 30);
    }

    #[test]
    fn test_prune_without_watermarks_fails() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        // Insert some records but no watermarks
        db.seed_block("0x1234", 100, None, &TEST_GVR).expect("record should succeed");
        db.seed_attestation("0x1234", 5, 10, None, &TEST_GVR).expect("record should succeed");

        let result = db.prune_below_watermarks();
        assert!(result.is_err());
        match result.unwrap_err() {
            SlashingError::NoWatermarksSet => {}
            other => panic!("expected NoWatermarksSet, got: {other:?}"),
        }

        // Records should still be intact
        assert_eq!(db.get_blocks("0x1234").unwrap().len(), 1);
        assert_eq!(db.get_attestations("0x1234").unwrap().len(), 1);
    }

    #[test]
    fn test_prune_multiple_validators() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        // Validator 1: blocks at 100, 200; watermark at 200
        db.seed_block("0x1111", 100, None, &TEST_GVR).expect("record");
        db.seed_block("0x1111", 200, None, &TEST_GVR).expect("record");
        db.set_block_watermark("0x1111", 200).expect("set");

        // Validator 2: blocks at 300, 400; watermark at 350
        db.seed_block("0x2222", 300, None, &TEST_GVR).expect("record");
        db.seed_block("0x2222", 400, None, &TEST_GVR).expect("record");
        db.set_block_watermark("0x2222", 350).expect("set");

        let stats = db.prune_below_watermarks().expect("prune should succeed");

        // V1: slot 100 < 200 → deleted; V2: slot 300 < 350 → deleted
        assert_eq!(stats.blocks_deleted, 2);

        assert_eq!(db.get_blocks("0x1111").unwrap().len(), 1);
        assert_eq!(db.get_blocks("0x2222").unwrap().len(), 1);
    }

    #[test]
    fn test_prune_nothing_to_prune() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        // All records are at or above watermark
        db.seed_block("0x1234", 200, None, &TEST_GVR).expect("record");
        db.seed_block("0x1234", 300, None, &TEST_GVR).expect("record");
        db.set_block_watermark("0x1234", 100).expect("set");

        let stats = db.prune_below_watermarks().expect("prune should succeed");
        assert_eq!(stats.blocks_deleted, 0);
        assert_eq!(stats.attestations_deleted, 0);

        assert_eq!(db.get_blocks("0x1234").unwrap().len(), 2);
    }

    #[test]
    fn test_count_below_watermarks_matches_prune_without_deleting() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");

        for slot in [100u64, 200, 300, 400, 500] {
            db.seed_block("0x1234", slot, None, &TEST_GVR).expect("record");
        }
        for (src, tgt) in [(5u64, 10), (10, 20), (20, 30), (30, 40), (40, 50)] {
            db.seed_attestation("0x1234", src, tgt, None, &TEST_GVR).expect("record");
        }
        db.set_block_watermark("0x1234", 300).expect("set");
        db.set_attestation_watermark("0x1234", 20, 30).expect("set");

        let counted = db.count_below_watermarks().expect("count");
        assert_eq!(counted.blocks_deleted, 2);
        assert_eq!(counted.attestations_deleted, 2);
        assert_eq!(db.get_blocks("0x1234").unwrap().len(), 5);
        assert_eq!(db.get_attestations("0x1234").unwrap().len(), 5);

        let pruned = db.prune_below_watermarks().expect("prune");
        assert_eq!(pruned, counted);
    }

    #[test]
    fn test_prune_below_watermarks_increments_metric() {
        let _metric = PRUNE_SOURCE_METRIC_LOCK.lock();
        let db = SlashingDb::open_in_memory().expect("failed to open db");
        db.seed_block("0x1234", 100, None, &TEST_GVR).expect("record");
        db.seed_block("0x1234", 200, None, &TEST_GVR).expect("record");
        db.set_block_watermark("0x1234", 150).expect("set");

        let before = metrics::RVC_SLASHING_DB_PRUNE_TOTAL
            .with_label_values(&[metrics::prune_type::BLOCK])
            .get();
        let stats = db.prune_below_watermarks().expect("prune");
        assert_eq!(stats.blocks_deleted, 1);
        let after = metrics::RVC_SLASHING_DB_PRUNE_TOTAL
            .with_label_values(&[metrics::prune_type::BLOCK])
            .get();
        assert!(
            after > before,
            "rvc_slashing_db_prune_total{{type=block}} must increase: before={before} after={after}"
        );
    }
}
