//! One fork-choice snapshot per epoch boundary, in a transaction of its own after the import that
//! opens the next epoch.
//!
//! The bytes come from [`fork_choice::persist`]. This module writes them.
//! [`super::fc_restore`] decodes the newest good row back into a store.
//! The core gives them as [`Encoded`], which has the right header and hash. [`write()`] takes any
//! bytes: [`fork_choice::persist::read_header`] refuses a bad schema version or a bad body hash
//! before any row changes.
//!
//! The row is 13 bytes for each validator, so tens of megabytes on a large network. So no import
//! transaction has it (#2148): the core stores it in a later turn (`core/actor/fc_turn.rs`). A process
//! that stops between the two leaves the rows of before, and the next start replays from the newest of
//! them. The disk keeps what a start on the newest row reads, until the next row is stored.
//!
//! The tag is the epoch that just ended (`block_epoch - 1`), written after the first import of
//! the next epoch. A gap writes one row, for the epoch immediately before the new block.
//! Retention keeps that finalized epoch (or the newest stored epoch at or before it) and the
//! last [`KEPT_EPOCHS`] epochs above finality. Finalized rows are not charged. A budget
//! IGNORE skips the new row. The next boundary writes its own tag; the missed epoch has no row.
//! A tag is never below the newest stored one, so the newest row is the newest store.
//!
//! Payload roots in the body are 32 bytes. The store records block roots in `payloads` and
//! has no envelope root.

use std::collections::HashSet;

use libmdbx::{ObjectLength, WriteFlags};
use store_schema::keys::{decode_epoch_key, epoch_key};
use store_schema::tables::FC_SNAPSHOT;
use store_schema::txn::RwTxn;

use crate::persist::budget::{stored, Branch, Budget, Kind};
use fork_choice::persist::{self, Encoded, PersistError};

/// How many epochs above finality a prune keeps, besides the finalized epoch.
///
/// Equal to [`crate::persist::budget::DiskBudget::fc_snapshots_kept`]. The item cap counts
/// charged rows only. The finalized row is stored and not charged.
pub const KEPT_EPOCHS: u64 = 2;

/// Why a snapshot was not stored. A budget refusal is [`Outcome::Ignored`], not an error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The env rejected a read or a write.
    #[error(transparent)]
    Store(#[from] store_schema::Error),
    /// The header is truncated, the schema version is not the store schema, or the body hash
    /// does not match.
    #[error(transparent)]
    Snapshot(#[from] PersistError),
    /// The header epoch is not the epoch of the key.
    #[error("fork-choice snapshot header epoch {header} does not match key {key}")]
    Epoch {
        /// The epoch in the header.
        header: u64,
        /// The epoch of the row key.
        key: u64,
    },
}

/// What [`write()`] did. The block import goes on in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The row is in this transaction.
    Stored {
        /// Length of the stored bytes.
        bytes: u64,
        /// `false` for a finalized epoch.
        charged: bool,
    },
    /// The budget refused it, or the epoch is outside retention. No new row was written.
    Ignored,
}

/// The epoch that just ended when `block_epoch` is past `parent_epoch`, otherwise none.
///
/// A block that stays in its parent's epoch writes nothing. An empty epoch is not its own
/// row: the next block tags `block_epoch - 1`, which is the last empty epoch when several
/// were skipped.
#[must_use]
pub fn boundary_epoch(parent_epoch: u64, block_epoch: u64) -> Option<u64> {
    if block_epoch > parent_epoch {
        block_epoch.checked_sub(1)
    } else {
        None
    }
}

/// How many epochs above finality `budget` keeps. A cap with no item limit uses [`KEPT_EPOCHS`].
#[must_use]
pub fn keep_newest(budget: &Budget) -> u64 {
    budget.caps().items[Kind::FcSnapshots as usize].unwrap_or(KEPT_EPOCHS)
}

/// The bytes of one snapshot whose header and body hash are right: [`check`] looked at them, or they are
/// [`Encoded`]. The hash of the body takes about 40 ms on Hoodi, so an import does it one time (#2109).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Checked<'a> {
    epoch: u64,
    bytes: &'a [u8],
}

impl<'a> From<&'a Encoded> for Checked<'a> {
    fn from(encoded: &'a Encoded) -> Self {
        Self {
            epoch: encoded.epoch(),
            bytes: encoded.bytes(),
        }
    }
}

/// Checks `bytes` for the row of `epoch`.
///
/// # Errors
///
/// A bad header, or a header epoch that is not `epoch`.
fn check(epoch: u64, bytes: &[u8]) -> Result<Checked<'_>, Error> {
    let header = persist::read_header(bytes)?;
    if header.epoch != epoch {
        return Err(Error::Epoch {
            header: header.epoch,
            key: epoch,
        });
    }
    Ok(Checked { epoch, bytes })
}

/// Stores `bytes` at `epoch` in this transaction, or refuses them at the budget.
///
/// `epoch` must be the header epoch. A finalized epoch (`epoch <= finalized_epoch`) is stored
/// and not charged. Before admission, the counter drops the rows this write will displace, so
/// the item cap can accept the new row. Those keys stay until [`prune`]. A refusal writes no
/// row; [`prune`] then puts the counter back.
///
/// # Errors
///
/// A bad header, a header epoch that is not `epoch`, or an env failure. A refusal is [`Ok`].
pub fn write(
    txn: &RwTxn<'_>,
    epoch: u64,
    bytes: &[u8],
    branch: Branch,
    budget: &Budget,
    finalized_epoch: u64,
) -> Result<Outcome, Error> {
    put(txn, check(epoch, bytes)?, branch, budget, finalized_epoch)
}

/// [`write()`] of bytes that are checked.
pub(crate) fn put(
    txn: &RwTxn<'_>,
    Checked { epoch, bytes }: Checked<'_>,
    branch: Branch,
    budget: &Budget,
    finalized_epoch: u64,
) -> Result<Outcome, Error> {
    let existing = rows(txn)?;
    let mut epochs: Vec<u64> = existing.iter().map(|row| row.epoch).collect();
    epochs.push(epoch);
    let retain = retained(&epochs, finalized_epoch, keep_newest(budget));
    if !retain.contains(&epoch) {
        return Ok(Outcome::Ignored);
    }
    let branch = if epoch <= finalized_epoch {
        Branch::Finalized
    } else {
        branch
    };
    let charged = branch != Branch::Finalized;
    let new_len = len_u64(bytes.len());
    let mut stay_bytes = 0u64;
    let mut stay_items = 0u64;
    for row in &existing {
        if row.epoch == epoch {
            continue;
        }
        if retain.contains(&row.epoch) && row.epoch > finalized_epoch {
            stay_bytes = stay_bytes.saturating_add(row.len);
            stay_items = stay_items.saturating_add(1);
        }
    }
    settle(budget, txn, stay_bytes, stay_items)?;
    if charged {
        let decision = budget.admit(txn, Kind::FcSnapshots, branch, new_len, 1)?;
        if !decision.admitted() {
            tracing::warn!(
                epoch,
                branch = branch.name(),
                bytes = new_len,
                "fork-choice snapshot ignored: disk budget"
            );
            return Ok(Outcome::Ignored);
        }
    }
    let table = txn.open_table(Some(FC_SNAPSHOT)).map_err(db)?;
    txn.put(&table, epoch_key(epoch), bytes, WriteFlags::UPSERT)
        .map_err(db)?;
    Ok(Outcome::Stored {
        bytes: new_len,
        charged,
    })
}

/// Deletes `fc_snapshot` rows outside retention, then sets the counter to the bytes and the
/// count of the kept rows that are still charged.
///
/// A charged row is one strictly above `finalized_epoch`. The finalized row, or the newest
/// row at or before it when that epoch is missing, stays stored and leaves the counter.
///
/// # Errors
///
/// A key is not an [`epoch_key`], or the env failed.
pub fn prune(txn: &RwTxn<'_>, budget: &Budget, finalized_epoch: u64) -> Result<(), Error> {
    let existing = rows(txn)?;
    let epochs: Vec<u64> = existing.iter().map(|row| row.epoch).collect();
    let retain = retained(&epochs, finalized_epoch, keep_newest(budget));
    let table = txn.open_table(Some(FC_SNAPSHOT)).map_err(db)?;
    for row in &existing {
        if retain.contains(&row.epoch) {
            continue;
        }
        if !txn.del(&table, epoch_key(row.epoch), None).map_err(db)? {
            return Err(corrupt());
        }
    }
    let mut bytes = 0u64;
    let mut items = 0u64;
    for row in &existing {
        if retain.contains(&row.epoch) && row.epoch > finalized_epoch {
            bytes = bytes.saturating_add(row.len);
            items = items.saturating_add(1);
        }
    }
    settle(budget, txn, bytes, items)
}

/// Deletes each row and sets the counter to zero. For a store that no longer keeps what its newest
/// row needs, and has no new row: a start then replays from the restart base.
///
/// # Errors
///
/// A key is not an [`epoch_key`], or the env failed.
pub(crate) fn clear(txn: &RwTxn<'_>, budget: &Budget) -> Result<(), Error> {
    let table = txn.open_table(Some(FC_SNAPSHOT)).map_err(db)?;
    for row in rows(txn)? {
        if !txn.del(&table, epoch_key(row.epoch), None).map_err(db)? {
            return Err(corrupt());
        }
    }
    settle(budget, txn, 0, 0)
}

struct Row {
    epoch: u64,
    len: u64,
}

/// The epoch and the length of each row. It copies no value.
fn rows(txn: &RwTxn<'_>) -> Result<Vec<Row>, Error> {
    let table = txn.open_table(Some(FC_SNAPSHOT)).map_err(db)?;
    let mut found = Vec::new();
    for row in txn
        .cursor(&table)
        .map_err(db)?
        .iter::<Vec<u8>, ObjectLength>()
    {
        let (key, len) = row.map_err(db)?;
        let epoch = decode_epoch_key(&key).ok_or_else(corrupt)?;
        found.push(Row {
            epoch,
            len: len_u64(*len),
        });
    }
    Ok(found)
}

fn retained(epochs: &[u64], finalized: u64, keep_newest: u64) -> HashSet<u64> {
    let mut epochs = epochs.to_vec();
    epochs.sort_unstable();
    epochs.dedup();
    let mut kept = HashSet::new();
    if epochs.contains(&finalized) {
        kept.insert(finalized);
    } else if let Some(floor) = epochs
        .iter()
        .copied()
        .filter(|epoch| *epoch <= finalized)
        .max()
    {
        kept.insert(floor);
    }
    let keep = usize::try_from(keep_newest).unwrap_or(usize::MAX);
    for epoch in epochs
        .into_iter()
        .rev()
        .filter(|epoch| *epoch > finalized)
        .take(keep)
    {
        kept.insert(epoch);
    }
    kept
}

fn settle(budget: &Budget, txn: &RwTxn<'_>, bytes: u64, items: u64) -> Result<(), Error> {
    let current = stored(txn, Kind::FcSnapshots)?.unwrap_or_default();
    move_count(budget, txn, current.bytes, bytes, true)?;
    let current = stored(txn, Kind::FcSnapshots)?.unwrap_or_default();
    move_count(budget, txn, current.items, items, false)
}

fn move_count(
    budget: &Budget,
    txn: &RwTxn<'_>,
    have: u64,
    want: u64,
    bytes: bool,
) -> Result<(), Error> {
    if have == want {
        return Ok(());
    }
    let delta = have.abs_diff(want);
    let (byte_delta, item_delta) = if bytes { (delta, 0) } else { (0, delta) };
    if have > want {
        budget.release(txn, Kind::FcSnapshots, byte_delta, item_delta)?;
    } else {
        budget.charge(txn, Kind::FcSnapshots, byte_delta, item_delta)?;
    }
    Ok(())
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).expect("a stored length fits in u64")
}

fn db(err: libmdbx::Error) -> Error {
    Error::Store(err.into())
}

fn corrupt() -> Error {
    Error::Store(store_schema::Error::Corrupt { table: FC_SNAPSHOT })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::decode_epoch_key;
    use store_schema::stamp::Stamp;
    use store_schema::tables::FC_SNAPSHOT;
    use store_schema::txn::{self, Update};
    use store_schema::{blocks, version};

    use super::*;
    use crate::core::ChainCore;
    use crate::import::store::ImportStore;
    use crate::persist::budget::{Budget, Caps, DiskBudget, Kind, Usage};
    use crate::persist::durable::FileSet;
    use crate::testing::{self, Spec};
    use consensus_types::primitives::Root;
    use network_config::{ChainConfig, Network};
    use state_transition::state_root;
    use state_transition::testing::genesis_state;
    use tree_hash::TreeHash;

    #[test]
    fn kept_epochs_match_the_disk_budget() {
        assert_eq!(KEPT_EPOCHS, DiskBudget::default().fc_snapshots_kept);
        assert_eq!(keep_newest(&Budget::new(Caps::unlimited())), KEPT_EPOCHS);
        assert_eq!(
            keep_newest(&Budget::new(DiskBudget::default().caps())),
            KEPT_EPOCHS
        );
    }

    /// Store schema 4 changed the `states` rows only. The rows of a store of schema 3 must still restore.
    #[test]
    fn the_layout_is_the_one_of_store_schema_3() {
        assert_eq!(persist::SCHEMA_VERSION, 3);
        assert_eq!(version::SCHEMA_VERSION, 4);
    }

    #[test]
    fn boundary_epoch_tags_the_epoch_that_ended() {
        assert_eq!(boundary_epoch(0, 1), Some(0));
        assert_eq!(boundary_epoch(1, 1), None);
        assert_eq!(boundary_epoch(4, 7), Some(6));
        assert_eq!(boundary_epoch(0, 0), None);
    }

    /// The transaction of the import that opens an epoch has no snapshot and no charge of one. The
    /// row comes at the end of the turn, in a transaction of its own.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_import_writes_no_snapshot_and_the_end_of_its_turn_does() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let mut core = core_on(&env, dir.path(), Arc::clone(&budget));
        core.hold_fork_choice_snapshots();
        let (block, root) = block_at(16);
        let charged = Arc::new(AtomicBool::new(false));
        let (saw, account) = (Arc::clone(&charged), Arc::clone(&budget));
        core.fail_before_commit(move || {
            saw.store(
                account.used(Kind::FcSnapshots) != Usage::default(),
                Ordering::SeqCst,
            );
            false
        });
        core.keep_for_test(&block, root, &mut anchor_state(), 0)
            .unwrap();
        assert!(
            !charged.load(Ordering::SeqCst),
            "the import transaction charged a fork-choice snapshot"
        );
        let txn = env.begin_ro_txn().unwrap();
        assert!(blocks::stored(&txn, &root.0).unwrap().is_some());
        assert!(fc_rows(&txn).is_empty(), "the import stored a snapshot");
        drop(txn);

        core.release_fork_choice_for_test();
        core.end_turn_for_test();
        let txn = env.begin_ro_txn().unwrap();
        let rows = fc_rows(&txn);
        assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), vec![1]);
        assert_eq!(persist::read_header(&rows[0].1).unwrap().epoch, 1);
        let used = budget.used(Kind::FcSnapshots);
        assert_eq!((used.items, used.bytes), (1, len_u64(rows[0].1.len())));
    }

    /// A write that fails is counted, and is tried again at two thirds of each later slot, one time. After
    /// it, the budget is as the tables are. Two epochs after the first failure, the core halts.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_write_is_tried_again_and_then_halts_the_core() {
        use crate::persist::verdict_frame::{clock_at, clock_of};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let millis = Arc::new(AtomicU64::new(0));
        let slot_ms = clock_at(&millis, 16).slot_duration_ms();
        let late = slot_ms * 2 / 3;
        let clock = clock_of(Arc::clone(&millis));
        let mut core = core_on(&env, dir.path(), Arc::clone(&budget)).with_clock(clock);
        let fails = Arc::new(AtomicBool::new(false));
        let stops = Arc::clone(&fails);
        core.fail_before_commit(move || stops.load(SeqCst));
        // The import of `slot` is on the disk and its snapshot is due. From then on, each write fails.
        let due_at = |core: &mut ChainCore<Spec>, slot, parent| {
            fails.store(false, SeqCst);
            core.hold_fork_choice_snapshots();
            let (block, root) = block_at(slot);
            let kept = core.keep_for_test(&block, root, &mut anchor_state(), parent);
            kept.unwrap();
            core.release_fork_choice_for_test();
            fails.store(true, SeqCst);
        };
        due_at(&mut core, 16, 0);
        // The time after the start of slot 16, and the failures after a turn that ends then.
        let turns = [(0, 0), (late, 1), (slot_ms - 1, 1), (slot_ms, 1)];
        for (after, failures) in turns.into_iter().chain([(slot_ms + late, 2)]) {
            clock_at(&millis, 16);
            millis.fetch_add(after, SeqCst);
            core.turn_for_test(false);
            let found = core.fork_choice_for_test();
            assert_eq!(found, (Some(1), None, failures, false), "{after} ms");
        }
        assert!(fc_rows(&env.begin_ro_txn().unwrap()).is_empty());
        assert_eq!(budget.used(Kind::FcSnapshots), Usage::default());
        fails.store(false, SeqCst);
        millis.fetch_add(slot_ms, SeqCst);
        core.turn_for_test(false);
        assert_eq!(core.fork_choice_for_test(), (None, Some(1), 2, false));
        assert_eq!(budget.used(Kind::FcSnapshots).items, 1);

        // The first failure is in epoch 3. The core halts at the first one in epoch 5.
        due_at(&mut core, 24, 16);
        for (slot, due, failures, lost) in [(25, Some(2), 3, false), (39, Some(2), 4, false)]
            .into_iter()
            .chain([(41, None, 5, true)])
        {
            clock_at(&millis, slot);
            millis.fetch_add(late, SeqCst);
            core.turn_for_test(false);
            let found = core.fork_choice_for_test();
            assert_eq!(found, (due, Some(1), failures, lost), "slot {slot}");
        }
    }

    /// Below the free-space floor the core writes no snapshot and counts no failure. It looks one time in
    /// each slot, also after two epochs, and stores the snapshot when there is room.
    #[test]
    fn a_snapshot_waits_below_the_free_space_floor() {
        use crate::persist::budget::{Floor, FloorWatcher, FsSpace, FsStats};
        use crate::persist::verdict_frame::{clock_at, clock_of};
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

        #[derive(Debug)]
        struct Volume(Arc<AtomicU64>, Arc<AtomicU64>);
        impl FsStats for Volume {
            fn space(&self, _: &std::path::Path) -> std::io::Result<FsSpace> {
                self.1.fetch_add(1, SeqCst);
                let (free, total) = (self.0.load(SeqCst), 100);
                Ok(FsSpace { free, total })
            }
        }
        let (free, looks) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let floor = Floor {
            min_bytes: 10,
            percent: 0,
            hysteresis_bytes: 0,
            sync_over_bytes: 0,
        };
        let volume = Box::new(Volume(Arc::clone(&free), Arc::clone(&looks)));
        let floor = Arc::new(FloorWatcher::new("/", volume, floor));
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let millis = Arc::new(AtomicU64::new(0));
        let late = clock_at(&millis, 16).slot_duration_ms() * 2 / 3;
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let mut core = core_on(&env, dir.path(), budget).with_clock(clock_of(Arc::clone(&millis)));
        core.hold_fork_choice_snapshots();
        let (block, root) = block_at(16);
        let kept = core.keep_for_test(&block, root, &mut anchor_state(), 0);
        kept.unwrap();
        core.release_fork_choice_for_test();
        let mut core = core.with_floor(floor);
        for (slot, seen) in [(16, 1), (16, 1), (17, 2), (40, 3)] {
            clock_at(&millis, slot);
            millis.fetch_add(late, SeqCst);
            core.turn_for_test(false);
            assert_eq!(core.fork_choice_for_test(), (Some(1), None, 0, false));
            assert_eq!(looks.load(SeqCst), seen, "slot {slot}");
        }
        free.store(50, SeqCst);
        clock_at(&millis, 41);
        millis.fetch_add(late, SeqCst);
        core.turn_for_test(false);
        assert_eq!(core.fork_choice_for_test(), (None, Some(1), 0, false));
    }

    #[test]
    fn one_per_epoch_and_retention() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(DiskBudget::default().caps()));
        let mut core = core_on(&env, dir.path(), Arc::clone(&budget));
        let mut post = anchor_state();
        // Tags 0..=4, finalized epoch 0, keep 2. Each new tag is present after its import.
        // Slot 9 stays in epoch 1 and writes no row. Slot 56 skips epoch 5.
        let steps = [
            (8, 0, Some(0u64), vec![0]),
            (9, 8, None, vec![0]),
            (16, 8, Some(1), vec![0, 1]),
            (24, 16, Some(2), vec![0, 1, 2]),
            (32, 24, Some(3), vec![0, 2, 3]),
            (40, 32, Some(4), vec![0, 3, 4]),
            (56, 32, Some(6), vec![0, 4, 6]),
        ];
        for (slot, parent, tag, expect) in steps {
            let (block, root) = block_at(slot);
            core.keep_for_test(&block, root, &mut post, parent).unwrap();
            let txn = env.begin_ro_txn().unwrap();
            let rows = fc_rows(&txn);
            assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), expect);
            if let Some(tag) = tag {
                let value = &rows.iter().find(|row| row.0 == tag).unwrap().1;
                let header = persist::read_header(value).unwrap();
                assert_eq!(header.epoch, tag);
            }
            if expect.as_slice() == [0, 3, 4] {
                budget.load(&txn).unwrap();
                assert_eq!(budget.used(Kind::FcSnapshots).items, 2);
            }
        }
        let txn = env.begin_ro_txn().unwrap();
        budget.load(&txn).unwrap();
        let rows = fc_rows(&txn);
        assert_eq!(
            rows.iter().map(|row| row.0).collect::<Vec<_>>(),
            vec![0, 4, 6]
        );
        assert!(rows.iter().all(|row| row.0 != 5));
        // Step 6 (tag 4) is covered above. After the gap, charged rows are 4 and 6.
        assert_eq!(budget.used(Kind::FcSnapshots).items, 2);
        let charged: u64 = rows
            .iter()
            .filter(|row| row.0 > 0)
            .map(|row| len_u64(row.1.len()))
            .sum();
        assert_eq!(budget.used(Kind::FcSnapshots).bytes, charged);
    }

    #[test]
    fn budget_ignore_keeps_the_block() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let mut caps = Caps::unlimited();
        caps.bytes[Kind::FcSnapshots as usize] = Some(1);
        caps.items[Kind::FcSnapshots as usize] = Some(KEPT_EPOCHS);
        let budget = Arc::new(Budget::new(caps));
        let mut core = core_on(&env, dir.path(), Arc::clone(&budget));
        let mut post = anchor_state();
        let (first, first_root) = block_at(8);
        core.keep_for_test(&first, first_root, &mut post, 0)
            .unwrap();
        let (second, second_root) = block_at(16);
        core.keep_for_test(&second, second_root, &mut post, 8)
            .unwrap();
        let txn = env.begin_ro_txn().unwrap();
        assert!(blocks::stored(&txn, &second_root.0).unwrap().is_some());
        assert_eq!(
            fc_rows(&txn).iter().map(|row| row.0).collect::<Vec<_>>(),
            vec![0]
        );
        assert_eq!(budget.used(Kind::FcSnapshots), Usage::default());
        // The snapshot that the budget refused is not a stored one, and not a failure.
        assert_eq!(core.fork_choice_for_test(), (None, Some(0), 0, false));
    }

    /// The store is ahead of the stored row, and the budget refuses the next one. A refused row of a side
    /// block says nothing of a canonical one, so the stored row stays. A refused canonical row deletes
    /// it: the disk no longer keeps what it needs.
    #[test]
    fn a_refused_canonical_snapshot_deletes_the_rows_and_a_side_one_keeps_them() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let mut caps = Caps::unlimited();
        caps.items[Kind::FcSnapshots as usize] = Some(0);
        let budget = Arc::new(Budget::new(caps));
        let mut core = core_on(&env, dir.path(), Arc::clone(&budget));
        let (first, root) = block_at(8);
        let kept = core.keep_for_test(&first, root, &mut anchor_state(), 0);
        kept.unwrap();
        core.set_finalized_for_test(consensus_types::gloas::Checkpoint { epoch: 1, root });
        for (side, rows, stored) in [(true, vec![0], Some(0)), (false, vec![], None)] {
            core.fork_choice_due_for_test(2, side, root);
            core.end_turn_for_test();
            let found = fc_rows(&env.begin_ro_txn().unwrap());
            assert_eq!(found.iter().map(|row| row.0).collect::<Vec<_>>(), rows);
            assert_eq!(core.fork_choice_for_test(), (None, stored, 0, false));
        }
        assert_eq!(budget.used(Kind::FcSnapshots), Usage::default());
    }

    /// The rows that finality passed go in a transaction of their own, before the one of the new row:
    /// they are gone also when that one fails.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_write_still_deletes_the_rows_that_finality_passed() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let mut core = core_on(&env, dir.path(), budget);
        let epochs = || {
            let rows = fc_rows(&env.begin_ro_txn().unwrap());
            rows.iter().map(|row| row.0).collect::<Vec<_>>()
        };
        for slot in [8, 16, 24] {
            let (block, root) = block_at(slot);
            let kept = core.keep_for_test(&block, root, &mut anchor_state(), slot - 8);
            kept.unwrap();
        }
        assert_eq!(epochs(), vec![0, 1, 2]);
        let root = Root::ZERO;
        core.set_finalized_for_test(consensus_types::gloas::Checkpoint { epoch: 2, root });
        core.fail_before_commit(|| true);
        core.fork_choice_due_for_test(3, false, root);
        core.end_turn_for_test();
        assert_eq!(epochs(), vec![2]);
        assert_eq!(core.fork_choice_for_test(), (Some(3), Some(2), 1, false));
    }

    /// Hoodi-sized vote array: 1,664,885 latest messages, one shared root.
    ///
    /// `cargo nextest run -p cl-chain --all-features --run-ignored --no-capture write_bench`
    #[ignore = "measures a 1,664,885-entry snapshot write; run it by name"]
    #[test]
    fn write_bench() {
        use std::time::Instant;

        use fork_choice::testing::fill_latest_messages;
        use fork_choice::{get_forkchoice_store, LatestMessage};
        use libmdbx::WriteFlags;

        const HOODI_VALIDATORS: u64 = 1_664_885;
        let mut state = anchor_state();
        let mut block = testing::gloas_block(0, &[]).0;
        block.message.state_root = state_root(&mut state).unwrap();
        let mut store = get_forkchoice_store(
            state,
            block.message,
            std::num::NonZeroU64::new(12_000).unwrap(),
        )
        .unwrap();
        let message = LatestMessage {
            slot: 1,
            root: Root::repeat_byte(0x11),
            payload_present: false,
        };
        for index in 0..HOODI_VALIDATORS {
            fill_latest_messages(&mut store, index, message);
        }
        let started = Instant::now();
        let bytes = persist::encode_snapshot(&store);
        let encode_us = started.elapsed().as_micros();
        drop(store);
        assert!(bytes.len() > 21_000_000, "{}", bytes.len());
        assert!(bytes.len() < 30_000_000, "{}", bytes.len());
        let (_dir, env) = open_stamped(WriterOptions::default().max_size);
        let txn = txn::begin(&env).unwrap();
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        let started = Instant::now();
        txn.put(&table, epoch_key(1), &bytes, WriteFlags::UPSERT)
            .unwrap();
        let put_us = started.elapsed().as_micros();
        let started = Instant::now();
        txn::commit(txn, Update::Carry).unwrap();
        let commit_us = started.elapsed().as_micros();
        println!(
            "write_bench bytes={} encode_us={encode_us} put_us={put_us} commit_us={commit_us}",
            bytes.len()
        );
    }

    fn anchor_state() -> consensus_types::gloas::BeaconState<Spec> {
        let mut state = genesis_state::<Spec>(&[32_000_000_000; 64]);
        state.genesis_time = 1_700_000_000;
        state
    }

    fn block_at(slot: u64) -> (consensus_types::gloas::SignedBeaconBlock<Spec>, Root) {
        let block = testing::gloas_block(slot, &[]).0;
        let root = block.message.tree_hash_root();
        (block, root)
    }

    fn core_on(
        env: &Arc<WriterEnv>,
        dir: &std::path::Path,
        budget: Arc<Budget>,
    ) -> ChainCore<Spec> {
        let mut state = anchor_state();
        let mut anchor = testing::gloas_block(0, &[]).0;
        anchor.message.state_root = state_root(&mut state).unwrap();
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let files = FileSet::open(dir).unwrap().0;
        let imports = ImportStore::new(Arc::clone(env), files, testing::schedule()).unwrap();
        ChainCore::from_anchor(state, anchor, config)
            .unwrap()
            .with_import_store(imports)
            .with_disk_budget(budget)
    }

    fn open_stamped(max_size: usize) -> (tempfile::TempDir, Arc<WriterEnv>) {
        let dir = tempfile::tempdir().unwrap();
        let env =
            Arc::new(open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap());
        let (_, ssz, _) = testing::gloas_block(8, &[]);
        let txn = txn::begin(&env).unwrap();
        let (slot, root) = blocks::put::<Spec>(&txn, &testing::schedule(), &ssz).unwrap();
        txn::commit(
            txn,
            Update::New(Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
        (dir, env)
    }

    fn fc_rows(txn: &store_schema::env::RoTxn<'_>) -> Vec<(u64, Vec<u8>)> {
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        let mut rows = Vec::new();
        for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
            let (key, value) = row.unwrap();
            rows.push((decode_epoch_key(&key).unwrap(), value));
        }
        rows
    }
}
