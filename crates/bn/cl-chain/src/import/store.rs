//! The disk writes of one block import: the `blocks` commit, then its `import.log` record
//! ([`super`] has the order of an import, and what a crash leaves).

use super::base::BaseWriter;
use crate::persist::budget::{charge_block, fill_rows, recount, stored, Branch, Budget, Kind};
use crate::persist::confirmed_root;
use crate::persist::deposit_verdicts;
use crate::persist::durable::{ElStatus, FileSet, ImportRecord, PayloadStatus};
use crate::persist::envelopes;
use crate::persist::fc_snapshot;
use crate::persist::state_snapshot::{self, Retain, KEPT_EPOCHS};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{EthSpec, ForkSchedule};
use ssz::Encode;
use state_transition::SignatureSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use store_schema::backfill::{self, HashedBlock};
use store_schema::blocks;
use store_schema::env::WriterEnv;
use store_schema::stamp::{self, Stamp};
use store_schema::states;
use store_schema::tables::{BLOCKS, ENVELOPES};
use store_schema::txn::{self, Update};

/// The time from the start of a write of the restart base that fails to the next one \[est\]: 8 slots.
/// One write is a whole state.
pub(crate) const BASE_RETRY_MS: u64 = 96_000;

/// Why an import is not on disk.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The env has no stamp: its anchor is not stored, and no commit can carry one.
    #[error("the env has no stamp: store the anchor first")]
    NoStamp,
    /// The `blocks` commit failed.
    #[error("the blocks commit: {0}")]
    Blocks(#[from] store_schema::Error),
    /// The stored bytes have another root than the imported block.
    #[error("the block was stored as {stored}, not {imported}")]
    OtherRoot {
        /// The root of the stored bytes.
        stored: Root,
        /// The root of the imported block.
        imported: Root,
    },
    /// The block is in `blocks`, but `import.log` does not record it.
    #[error("the import record: {0}")]
    Record(#[from] crate::persist::durable::Error),
    /// The finalized block is not the restart base.
    #[error("the restart base: {0}")]
    Base(#[source] crate::persist::durable::Error),
    /// The epoch snapshot could not be encoded or stored. Nothing of this import is committed.
    #[error("the state snapshot: {0}")]
    Snapshot(#[from] crate::persist::state_snapshot::Error),
    /// The fork-choice snapshot could not be checked or stored: its transaction committed nothing.
    /// A budget IGNORE is not this error.
    #[error("the fork-choice snapshot: {0}")]
    ForkChoice(#[from] crate::persist::fc_snapshot::Error),
    /// The confirmed root is not stored.
    #[error("the confirmed root: {0}")]
    ConfirmedRoot(#[source] store_schema::Error),
    /// Startup could not restore fork choice. A snapshot that fails its checks is not
    /// this error: startup replays onto the anchor store. No durable anchor is this error.
    #[error("fork choice was not restored: {0}")]
    Restore(String),
    /// A block that must be stored is not.
    #[error("block {0} is not stored")]
    NoBlock(Root),
    /// A test stopped the import before its `blocks` commit.
    #[cfg(feature = "test-hooks")]
    #[error("a test stopped the import before the blocks commit")]
    Stopped,
}

/// A hook before the `blocks` commit; `true` stops the import there.
#[cfg(feature = "test-hooks")]
type BeforeCommit = Box<dyn Fn() -> bool + Send>;

/// The post-state of one import, when the core has a disk budget.
///
/// `None` on [`ImportStore::write_block_with`] writes the block only.
pub(crate) struct EpochSnap<'a, E: EthSpec> {
    /// The block's post-state. The snapshot flushes its pending milhouse updates.
    pub state: &'a mut BeaconState<E>,
    /// Slot of the parent block. `None` opens the block's epoch (an anchor has no parent).
    pub parent_slot: Option<u64>,
    /// Slots in one epoch of this preset.
    pub slots_per_epoch: u64,
    /// Canonical or side, as the caller knows it. Finalized is never charged.
    pub branch: Branch,
    /// Charged the compressed size of a new snapshot, and the block.
    pub budget: &'a Budget,
    /// The finalized epoch that the disk follows: the one of the fork-choice store, or the last
    /// pruned one while the newest fork-choice snapshot is of an older epoch. A move past the last
    /// prune runs retention.
    pub finalized_epoch: u64,
    /// Epoch of the block that epoch's checkpoint root names.
    ///
    /// Below `finalized_epoch` when that epoch's boundary slot, or the whole epoch, is empty.
    /// Prune keeps the newest stored snapshot at or before this epoch.
    pub checkpoint_epoch: u64,
    /// Fork-choice anchor `(epoch, state_root)` that state prune must keep.
    ///
    /// Finality can move the kept epochs past that anchor. `None` keeps no extra key.
    pub trusted: Option<(u64, [u8; 32])>,
    /// Snapshots on each fork-choice leaf, as `(epoch, state_root)`.
    ///
    /// The prune keeps the newest 3 of each kept leaf. An empty list keeps only the
    /// finalized, checkpoint-floor and trusted rows.
    pub leaves: Vec<Vec<(u64, [u8; 32])>>,
    /// Which payload envelopes a prune keeps. `None` prunes none: the store does not know the
    /// finalized block.
    pub envelopes: Option<envelopes::Retain<'a>>,
}

/// Where the chain core keeps its imports.
pub struct ImportStore {
    /// `None` only in a test ([`Self::memory_only`]).
    disk: Option<Disk>,
}

struct Disk {
    env: Arc<WriterEnv>,
    files: FileSet,
    schedule: ForkSchedule,
    /// Finalized epoch of the last prune that committed. The next higher one prunes again.
    pruned_through: u64,
    /// The last stamp of [`ImportStore::put_stamp`].
    stamped: Option<Stamp>,
    /// The restart base, once this store wrote it or found it.
    base: Option<[u8; 32]>,
    /// The SSZ in one part of a state snapshot.
    state_part_len: usize,
    /// The next one, while its write runs.
    base_writer: Option<BaseWriter>,
    /// The time before which no write of a base starts, in Unix milliseconds.
    base_not_before: u64,
    #[cfg(feature = "test-hooks")]
    before_commit: Option<BeforeCommit>,
    metrics: envelopes::EnvelopeMetrics,
    /// The rows that this store wrote, for the prune of the envelopes.
    known: envelopes::Known,
    /// The snapshots whose rows a committed prune deleted, and whose parts are still stored
    /// ([`ImportStore::drop_pruned_parts`]).
    pruned: state_snapshot::PrunedParts,
    /// A test makes the delete of those parts fail before its commit.
    #[cfg(test)]
    part_drops_fail: bool,
}

impl Disk {
    /// Gives `budget` the rows that it counts, in a read transaction: the write transaction that comes
    /// next then reads no row for its length ([`fill_rows`]). Only the first call for a budget reads the
    /// tables. Those rows are committed ones, so the budget keeps them.
    fn fill(&self, budget: &Budget) -> Result<(), store_schema::Error> {
        if !(budget.has_rows(Kind::Blocks) && budget.has_rows(Kind::Envelopes)) {
            let seen = self.env.begin_ro_txn()?;
            fill_rows(&seen, budget, Kind::Blocks, BLOCKS)?;
            fill_rows(&seen, budget, Kind::Envelopes, ENVELOPES)?;
            budget.keep_rows();
        }
        Ok(())
    }

    /// The guard of the changes that the next write transaction makes in memory, to `budget` and to
    /// the rows that this store knows. Make it before the transaction begins, so that the transaction
    /// ends first.
    fn charges<'a>(&'a self, budget: Option<&'a Budget>) -> Charges<'a> {
        Charges {
            disk: self,
            budget,
            open: true,
        }
    }

    /// Sets the counters of `budget` to what is on disk, after a transaction that did not commit:
    /// `admit` mirrors a charge before the commit. Its rows go back to what they were at the last
    /// commit. The columns are in an env of their own, so their counter stays.
    fn reload(&self, budget: &Budget) {
        budget.undo_rows();
        let Ok(seen) = self.env.begin_ro_txn() else {
            return;
        };
        for kind in Kind::ALL.into_iter().filter(|kind| *kind != Kind::Columns) {
            if let Ok(usage) = stored(&seen, kind) {
                budget.set(kind, usage.unwrap_or_default());
            }
        }
    }

    /// Deletes the state parts of an import that failed, and gives the time of that, from the read of
    /// their keys to the return of the commit. If it fails too, the next start does it.
    fn drop_state_parts(&self) -> Option<Duration> {
        let start = Instant::now();
        let dropped = states::drop_orphans(&self.env);
        let took = start.elapsed();
        dropped
            .inspect_err(|error| {
                tracing::warn!(%error, "the state parts of a failed import stay until the next start");
            })
            .ok()
            .map(|_| took)
    }

    /// The failure `error` of an import that did not commit, after `commits` part commits. It deletes
    /// those parts. An import without a part commit stored nothing, so no delete runs for it.
    fn failed(&self, error: StoreError, commits: usize) -> FailedWrite {
        let parts = (commits > 0).then(|| WastedParts {
            commits,
            delete: self.drop_state_parts(),
        });
        FailedWrite { error, parts }
    }
}

/// What one write transaction changes in memory: the counters and the rows of the budget, and the
/// rows that the store knows ([`envelopes::Known`]).
///
/// A drop takes the changes back ([`Disk::reload`], [`envelopes::Known::undo`]), unless
/// [`Self::keep`] came first, after the commit. So an error, a return without a commit and a panic all
/// leave the memory as the tables are.
struct Charges<'a> {
    disk: &'a Disk,
    /// `None` for a write with no budget.
    budget: Option<&'a Budget>,
    /// `false` after the commit.
    open: bool,
}

impl Charges<'_> {
    /// The memory keeps its changes. Call it when the commit of the transaction has succeeded, and
    /// only then.
    fn keep(mut self) {
        self.open = false;
        self.disk.known.keep();
        if let Some(budget) = self.budget {
            budget.keep_rows();
        }
    }
}

impl Drop for Charges<'_> {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.disk.known.undo();
        if let Some(budget) = self.budget {
            self.disk.reload(budget);
        }
    }
}

impl fmt::Debug for ImportStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportStore")
            .field("on_disk", &self.disk.is_some())
            .finish_non_exhaustive()
    }
}

impl ImportStore {
    /// Keeps the blocks in `env`, decoded with `schedule`, and their records in `files`. The env
    /// is shared for its readers in this process, which cannot open it again.
    ///
    /// It deletes the parts of a state snapshot whose import did not commit before the restart.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoStamp`] if the anchor is not stored in `env`.
    pub fn new(
        env: Arc<WriterEnv>,
        files: FileSet,
        schedule: ForkSchedule,
    ) -> Result<Self, StoreError> {
        stamp::read(&env.begin_ro_txn()?)?.ok_or(StoreError::NoStamp)?;
        let known = envelopes::Known::above(&env.begin_ro_txn()?)?;
        let parts = states::drop_orphans(&env)?;
        if parts > 0 {
            tracing::info!(
                parts,
                "deleted the state parts of an import that did not commit"
            );
        }
        Ok(Self {
            disk: Some(Disk {
                env,
                files,
                schedule,
                pruned_through: 0,
                stamped: None,
                base: None,
                state_part_len: state_snapshot::PART_LEN,
                base_writer: None,
                base_not_before: 0,
                #[cfg(feature = "test-hooks")]
                before_commit: None,
                metrics: envelopes::EnvelopeMetrics::default(),
                known,
                pruned: state_snapshot::PrunedParts::default(),
                #[cfg(test)]
                part_drops_fail: false,
            }),
        })
    }

    /// The same store with state parts of at most `len` bytes of SSZ.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_state_part_len(mut self, len: usize) -> Self {
        if let Some(disk) = &mut self.disk {
            disk.state_part_len = len;
        }
        self
    }

    /// Finalized epoch of the last committed finality prune. `0` when this store has no disk.
    pub(crate) fn pruned_through(&self) -> u64 {
        self.disk.as_ref().map_or(0, |disk| disk.pruned_through)
    }

    /// This store keeps the blocks on a disk. `false` only for [`Self::memory_only`].
    pub(crate) fn has_disk(&self) -> bool {
        self.disk.is_some()
    }

    /// The env, the durable files and the fork schedule, when this store has a disk.
    pub(crate) fn disk_mut(&mut self) -> Option<(&Arc<WriterEnv>, &mut FileSet, &ForkSchedule)> {
        let disk = self.disk.as_mut()?;
        Some((&disk.env, &mut disk.files, &disk.schedule))
    }

    /// The env, a reader of the durable files, and the fork schedule, for a rebuild off the core.
    pub(crate) fn disk_reads(
        &self,
    ) -> Option<(
        Arc<WriterEnv>,
        crate::persist::durable::FileReads,
        ForkSchedule,
    )> {
        let disk = self.disk.as_ref()?;
        Some((Arc::clone(&disk.env), disk.files.reads(), disk.schedule))
    }

    /// Counts the envelope writes in `metrics`.
    pub(crate) fn set_envelope_metrics(&mut self, metrics: envelopes::EnvelopeMetrics) {
        if let Some(disk) = &mut self.disk {
            disk.metrics = metrics;
        }
    }

    /// The head stamp on disk.
    pub(crate) fn stamp(&self) -> Result<Option<Stamp>, StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(None);
        };
        Ok(stamp::read(&disk.env.begin_ro_txn()?)?)
    }

    /// Commits `stamp`, whose blocks are stored, in a transaction of its own. The same stamp again
    /// writes nothing.
    pub(crate) fn put_stamp(&mut self, stamp: Stamp) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        if disk.stamped != Some(stamp) {
            txn::commit(txn::begin(&disk.env)?, Update::New(stamp))?;
            disk.stamped = Some(stamp);
        }
        Ok(())
    }

    /// Ends a write of the restart base that is done, and gives the finalized block of the last
    /// [`Self::put_stamp`] if its write must start now ([`Self::start_base`]): it is not the base, no
    /// write runs, and [`BASE_RETRY_MS`] went by since the start of one that failed. `now_ms` is Unix
    /// time. `Err` tells the failure of a write one time.
    pub(crate) fn poll_base(&mut self, now_ms: u64) -> Result<Option<Root>, StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(None);
        };
        if disk.base_writer.as_ref().is_some_and(|w| !w.is_done()) {
            return Ok(None);
        }
        if let Some(writer) = disk.base_writer.take() {
            let (root, slot) = writer.finish().map_err(StoreError::Base)?;
            disk.base = Some(root.0);
            disk.base_not_before = 0;
            // A replay on the base needs no other record.
            let above = |record: &ImportRecord| record.slot > slot || record.root == root.0;
            if let Err(error) = disk.files.compact_log(above) {
                tracing::warn!(%error, "import.log keeps the records below the restart base");
            }
        }
        let finalized = disk.stamped.map(|stamp| stamp.finalized_root);
        let Some(root) = finalized.filter(|root| disk.base != Some(*root)) else {
            return Ok(None);
        };
        if now_ms < disk.base_not_before {
            return Ok(None);
        }
        disk.base_not_before = now_ms.saturating_add(BASE_RETRY_MS);
        match disk.files.base_root().map_err(StoreError::Base)? {
            Some((base, _)) if base != root => Ok(Some(Root::from(root))),
            // Without an anchor there is no base to advance.
            base => {
                disk.base = base.map(|(root, _)| root);
                disk.base_not_before = 0;
                Ok(None)
            }
        }
    }

    /// Starts the write that makes `root` the restart base. Call it only for a block of
    /// [`Self::poll_base`]: it is stored at `slot`, and `state` is its post-state. `is_on` tells if a block
    /// is on the chain of `root`.
    ///
    /// First the log loses each import above `slot` on another branch. Such a branch can leave the chain
    /// below the base before `root`, and a start on `root` does not walk that far.
    pub(crate) fn start_base<E: EthSpec>(
        &mut self,
        root: Root,
        slot: Slot,
        state: BeaconState<E>,
        is_on: impl Fn(Root) -> bool,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        let keep = |record: &ImportRecord| record.slot <= slot || is_on(Root::from(record.root));
        disk.files.compact_log(keep).map_err(StoreError::Base)?;
        let write = disk.files.begin_finality(root.0);
        let writer = write.and_then(|write| {
            let env = Arc::clone(&disk.env);
            Ok(BaseWriter::start(write, env, (root, slot), state)?)
        });
        disk.base_writer = Some(writer.map_err(StoreError::Base)?);
        Ok(())
    }

    /// Waits for the write that runs. `false` without one.
    #[cfg(test)]
    pub(crate) fn wait_base_for_test(&self) -> bool {
        let writer = self
            .disk
            .as_ref()
            .and_then(|disk| disk.base_writer.as_ref());
        while writer.is_some_and(|writer| !writer.is_done()) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        writer.is_some()
    }

    /// A store that keeps nothing, for the tests of a core whose imports need no disk.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn memory_only() -> Self {
        Self { disk: None }
    }

    /// The same store that runs `hook` after the rows of an import are in its transaction and
    /// before the commit. If it returns `true`, the import stops there.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_before_commit(mut self, hook: impl Fn() -> bool + Send + 'static) -> Self {
        self.set_before_commit(hook);
        self
    }

    /// Arms `hook` on a store the caller already holds. See [`Self::with_before_commit`].
    #[cfg(feature = "test-hooks")]
    pub fn set_before_commit(&mut self, hook: impl Fn() -> bool + Send + 'static) {
        if let Some(disk) = &mut self.disk {
            disk.before_commit = Some(Box::new(hook));
        }
    }

    /// Writes `block`, whose root is `block_root`, and then its import record. Both are durable
    /// once it returns. No epoch snapshot: the core calls [`Self::write_block_with`] when it has
    /// a disk budget.
    pub(crate) fn write_block<E: EthSpec>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        deposits: &[(SignatureSet, bool)],
    ) -> Result<WriteTimes, StoreError> {
        self.write_block_with(block, block_root, deposits, None)
            .map_err(|failed| failed.error)
    }

    /// [`Self::write_block`], and the epoch snapshot when `snap` says this block opens its epoch.
    ///
    /// `deposits` are the deposit verdicts that the transition of the block can have read. A restart
    /// replays the block with them ([`deposit_verdicts`]).
    ///
    /// The verdicts, the snapshot and the block share one transaction. The hash and the compression of
    /// the state come before it, and so do the commits of the parts of a large state. Only the row in the
    /// shared transaction makes the parts a snapshot ([`state_snapshot`]). A budget IGNORE skips the
    /// snapshot and still commits the block, which is charged and never refused. Dropping the
    /// transaction, or the test hook stopping it, leaves neither. The stamp stays `Update::Carry`.
    /// The fork-choice snapshot is not in this transaction ([`Self::write_fc_snapshot`]).
    ///
    /// Finality is the fork-choice epoch in `snap`: the prune runs in this transaction when that
    /// epoch moves, and also when this import stores a snapshot, so a stall still drops old
    /// rows. `pruned_through` advances only after a finality prune commits. The prune keeps the
    /// snapshot at or before the block named by `snap.checkpoint_epoch`, which is earlier than the
    /// checkpoint epoch when that epoch is empty. The parts of a pruned snapshot stay until
    /// [`Self::drop_pruned_parts`]: this transaction deletes its row only.
    ///
    /// Returns the time of the transaction, from its begin to the return of the commit, and the ones of
    /// the parts. The import record is in neither.
    ///
    /// # Errors
    ///
    /// The import did not commit, or its record was not written. [`FailedWrite::parts`] has the part
    /// commits of an import that did not commit. Those parts are deleted again. If the delete fails too,
    /// they stay until the next start.
    pub(crate) fn write_block_with<E: EthSpec>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        deposits: &[(SignatureSet, bool)],
        mut snap: Option<EpochSnap<'_, E>>,
    ) -> Result<WriteTimes, FailedWrite> {
        let mut times = WriteTimes::default();
        let Some(disk) = &mut self.disk else {
            return Ok(times);
        };
        // The hash and the compression need no write lock, and they take most of the time.
        let mut prepared = None;
        if let Some(snap) = snap.as_mut() {
            let (parent, slot) = (snap.parent_slot, block.message.slot);
            if let Some(epoch) = state_snapshot::opens_epoch(parent, slot, snap.slots_per_epoch) {
                let ready = state_snapshot::prepare(
                    &disk.env,
                    epoch,
                    snap.state,
                    snap.branch,
                    snap.budget,
                    disk.state_part_len,
                    |took| times.state_parts.push(took),
                );
                match ready {
                    Ok(ready) => prepared = Some((epoch, ready)),
                    Err(error) => {
                        return Err(disk.failed(error.into(), times.state_parts.len()));
                    }
                }
            }
        }
        if let Some(snap) = snap.as_ref() {
            if let Err(error) = disk.fill(snap.budget) {
                return Err(disk.failed(error.into(), times.state_parts.len()));
            }
        }
        let start = Instant::now();
        let budget = snap.as_ref().map(|snap| snap.budget);
        let wrote = (|| -> Result<Wrote, StoreError> {
            let charges = disk.charges(budget);
            // Each row of the import goes into this one transaction.
            let txn = txn::begin(&disk.env)?;
            let ssz = block.as_ssz_bytes();
            if let Some(snap) = &snap {
                let (slot, len) = (block.message.slot, ssz.len() as u64);
                charge_block(&txn, snap.budget, slot, &block_root.0, len)?;
            }
            let (slot, root) = blocks::put::<E>(&txn, &disk.schedule, &ssz)?;
            if root != block_root.0 {
                return Err(StoreError::OtherRoot {
                    stored: Root::from(root),
                    imported: block_root,
                });
            }
            disk.known.block::<E>(&disk.schedule, slot, &root, &ssz);
            deposit_verdicts::put(&txn, deposits)?;
            let mut prune_at = None;
            let mut pruned = None;
            // The queue without the snapshot of this import, if its parts waited for their delete.
            let mut waiting = None;
            if let Some(snap) = snap.as_mut() {
                let mut stored_snapshot = false;
                if let Some((epoch, prepared)) = prepared {
                    // Stored and Ignored both keep the block. Only an env error aborts.
                    let outcome = prepared.put(&txn, snap.budget)?;
                    if let state_snapshot::Outcome::Stored { state_root, .. } = outcome {
                        stored_snapshot = true;
                        let key = (epoch, state_root);
                        waiting = disk.pruned.stored_again(&txn, snap.budget, key)?;
                    }
                }
                let finality_moved = snap.finalized_epoch > disk.pruned_through;
                // A stall does not move finality. A new snapshot still prunes, so each live
                // leaf keeps only its newest 3 rows. Tests that pass no leaves skip that prune.
                if finality_moved || (stored_snapshot && !snap.leaves.is_empty()) {
                    let retain = Retain {
                        finalized_epoch: snap.finalized_epoch,
                        checkpoint_epoch: snap.checkpoint_epoch,
                        keep_newest: KEPT_EPOCHS,
                        trusted: snap.trusted,
                        leaves: &snap.leaves,
                    };
                    let waiting = waiting.as_ref().unwrap_or(&disk.pruned);
                    let rows = state_snapshot::prune_rows(&txn, snap.budget, &retain, waiting)?;
                    pruned = Some((rows, snap.finalized_epoch));
                    if finality_moved {
                        prune_at = Some(snap.finalized_epoch);
                    }
                }
                if let Some(retain) = &snap.envelopes {
                    let (schedule, budget) = (&disk.schedule, snap.budget);
                    if finality_moved {
                        recount(&txn, budget, Kind::Blocks, BLOCKS, retain.finalized_slot)?;
                    }
                    let known = &disk.known;
                    envelopes::prune::<E>(&txn, schedule, budget, retain, finality_moved, known)?;
                }
            }
            #[cfg(feature = "test-hooks")]
            if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
                return Err(StoreError::Stopped);
            }
            txn::commit(txn, Update::Carry)?;
            charges.keep();
            Ok(Wrote {
                slot,
                root,
                prune_at,
                pruned,
                waiting,
            })
        })();
        let wrote = match wrote {
            Ok(wrote) => wrote,
            Err(error) => return Err(disk.failed(error, times.state_parts.len())),
        };
        times.import = start.elapsed();
        if let Some(epoch) = wrote.prune_at {
            disk.pruned_through = epoch;
        }
        if let Some(waiting) = wrote.waiting {
            disk.pruned = waiting;
        }
        if let Some((rows, finalized_epoch)) = wrote.pruned {
            disk.pruned.add(rows, finalized_epoch);
        }
        // The payload comes later, in its envelope. That verdict is a second frame
        // ([`Self::record_payload`]), after the row of the envelope ([`Self::write_envelope`]).
        let record = ImportRecord {
            root: wrote.root,
            slot: wrote.slot,
            payload_status: PayloadStatus::Pending,
            el_status: ElStatus::NotVerified,
        };
        // The transaction is committed, so its parts are a snapshot.
        let recorded = disk.files.record_import(&record);
        recorded.map_err(|error| FailedWrite {
            error: error.into(),
            parts: None,
        })?;
        Ok(times)
    }

    /// Stores the fork-choice snapshot `fc`, in transactions of its own ([`fc_snapshot`]). It is durable
    /// once this returns. No import transaction has this write: the row of a large network is tens of
    /// megabytes (#2148).
    ///
    /// The first transaction deletes the rows that `finalized_epoch` passed, so that a full map has
    /// their pages before the new row asks for its own. The newest row stays in it, and so does the
    /// row `follows`, which the core restored from or stored last: a newer row can be one that no
    /// start can use. The second one has the row, and deletes the rows that it displaces.
    ///
    /// Call it only after the commit of each block that `fc` has. A stop before this call, or in it,
    /// leaves the newest row of before, and the next start replays the imports after it.
    /// `finalized_epoch` is the one of the fork-choice store now.
    ///
    /// A refusal of `budget` is no error, and gives `None`. With `drops_stale`, the older rows go in
    /// that case: the caller no longer keeps what they need. After an error the budget is as the tables
    /// are.
    ///
    /// Returns the time of the two transactions, if the row is stored.
    pub(crate) fn write_fc_snapshot(
        &mut self,
        fc: fc_snapshot::Checked<'_>,
        branch: Branch,
        budget: &Budget,
        finalized_epoch: u64,
        drops_stale: bool,
        follows: Option<u64>,
    ) -> Result<Option<Duration>, StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(None);
        };
        let start = Instant::now();
        {
            let charges = disk.charges(Some(budget));
            let txn = txn::begin(&disk.env)?;
            let passed = follows.map_or(finalized_epoch, |row| row.min(finalized_epoch));
            fc_snapshot::prune(&txn, budget, passed)?;
            txn::commit(txn, Update::Carry)?;
            charges.keep();
        }
        let charges = disk.charges(Some(budget));
        let txn = txn::begin(&disk.env)?;
        let outcome = fc_snapshot::put(&txn, fc, branch, budget, finalized_epoch)?;
        let stored = matches!(outcome, fc_snapshot::Outcome::Stored { .. });
        if stored || !drops_stale {
            fc_snapshot::prune(&txn, budget, finalized_epoch)?;
        } else {
            fc_snapshot::clear(&txn, budget)?;
        }
        #[cfg(feature = "test-hooks")]
        if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
            return Err(StoreError::Stopped);
        }
        txn::commit(txn, Update::Carry)?;
        charges.keep();
        Ok(stored.then(|| start.elapsed()))
    }

    /// Stores the envelope `ssz`, whose payload the EL permits, in a transaction of its own. It is
    /// durable once this returns. Call it before [`Self::record_payload`]. A refusal of `budget` is
    /// no error, and neither is a full map: the payload counts, and its envelope is not stored
    /// ([`envelopes`]). What the store has stays: a refused write commits nothing.
    pub(crate) fn write_envelope(
        &mut self,
        ssz: &[u8],
        branch: Branch,
        budget: Option<&Budget>,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        if let Some(budget) = budget {
            disk.fill(budget)?;
        }
        let start = std::time::Instant::now();
        let wrote = (|| {
            let charges = disk.charges(budget);
            let txn = txn::begin(&disk.env)?;
            let wrote = envelopes::write(&txn, ssz, branch, budget, &disk.known)?;
            if wrote == envelopes::Outcome::Ignored {
                return Ok(());
            }
            #[cfg(feature = "test-hooks")]
            if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
                return Err(StoreError::Stopped);
            }
            txn::commit(txn, Update::Carry)?;
            charges.keep();
            Ok(())
        })();
        disk.metrics
            .write_seconds
            .observe(start.elapsed().as_secs_f64());
        if let Err(StoreError::Blocks(store_schema::Error::Mdbx(libmdbx::Error::MapFull))) = wrote {
            disk.metrics.map_full.inc();
            tracing::error!(
                bytes = ssz.len(),
                "the map of the store is full: the payload envelope is not stored, and soon no block \
                 can be. Raise [chain] store_map_gib, stop cl-store, and restart cl-chain"
            );
            return Ok(());
        }
        wrote
    }

    /// Stores `blocks`, newest first, below the lowest stored block, and the rows that say how far the
    /// blocks go down ([`backfill::extend`]), in one transaction. It is durable once this returns.
    pub(crate) fn write_backfill(
        &mut self,
        blocks: &[HashedBlock],
        envelopes: &[Vec<u8>],
        window_start: Slot,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let charges = disk.charges(None);
        let txn = txn::begin(&disk.env)?;
        let wrote_blocks = backfill::extend(&txn, blocks, window_start)?;
        let mut wrote_envelopes = false;
        for ssz in envelopes {
            let Some((_, root)) = store_schema::envelopes::slot_and_root(ssz) else {
                return Err(StoreError::Blocks(store_schema::Error::Envelope(
                    "not the SSZ of an envelope",
                )));
            };
            if store_schema::blocks::stored(&txn, &root)?.is_some() {
                let (slot, root) = store_schema::envelopes::put(&txn, ssz)?;
                disk.known.set(slot, &root, true);
                wrote_envelopes = true;
            }
        }
        if !wrote_blocks && !wrote_envelopes {
            return Ok(());
        }
        #[cfg(feature = "test-hooks")]
        if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
            return Err(StoreError::Stopped);
        }
        txn::commit(txn, Update::Carry)?;
        charges.keep();
        Ok(())
    }

    /// Sets the states counter of `budget` from the stored snapshots, in a transaction of its own, with
    /// the finalized epoch and the trusted key of the core ([`state_snapshot::recount`]). Call it at
    /// each start, after [`Self::new`] deleted the parts of no snapshot: a stop between the two changes
    /// nothing, as the next start does both again.
    pub(crate) fn recount_states(
        &mut self,
        budget: &Budget,
        retain: (u64, Option<(u64, [u8; 32])>),
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let charges = disk.charges(Some(budget));
        let txn = txn::begin(&disk.env)?;
        if state_snapshot::recount(&txn, budget, retain, &disk.pruned)? {
            txn::commit(txn, Update::Carry)?;
            charges.keep();
        }
        Ok(())
    }

    /// How many parts of pruned state snapshots wait for [`Self::drop_pruned_parts`].
    pub(crate) fn pruned_parts(&self) -> usize {
        self.disk.as_ref().map_or(0, |disk| disk.pruned.parts())
    }

    /// Deletes at most `max` parts of the state snapshots that the imports pruned, in a transaction of
    /// its own, and gives how many still wait. An import transaction deletes the row of such a snapshot
    /// and not its parts: MDBX reads the first page of each part to delete it. `budget` is the one of
    /// the imports: its states counter has the bytes of a charged snapshot until this deletes them.
    ///
    /// The delete needs no room in the budget, and the disk floor does not refuse it. After an error
    /// the same parts wait, and the budget is as the tables are: call it again. If the process stops
    /// first, the next start deletes the parts ([`Self::new`]).
    pub(crate) fn drop_pruned_parts(
        &mut self,
        budget: Option<&Budget>,
        max: usize,
    ) -> Result<usize, StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(0);
        };
        if disk.pruned.parts() == 0 {
            return Ok(0);
        }
        let left = {
            let charges = disk.charges(budget);
            let txn = txn::begin(&disk.env)?;
            let left = state_snapshot::drop_parts(&txn, budget, &disk.pruned, max)?;
            #[cfg(test)]
            if disk.part_drops_fail {
                return Err(StoreError::Stopped);
            }
            txn::commit(txn, Update::Carry)?;
            charges.keep();
            left
        };
        disk.pruned = left;
        Ok(disk.pruned.parts())
    }

    /// The next deletes of [`Self::drop_pruned_parts`] fail before their commit, or not.
    #[cfg(test)]
    pub(crate) fn fail_part_drops(&mut self, fail: bool) {
        if let Some(disk) = &mut self.disk {
            disk.part_drops_fail = fail;
        }
    }

    /// Deletes the envelopes above the slot `finalized` whose payload is not `verified` any more
    /// ([`envelopes::drop_unverified`]), in a transaction of its own.
    pub(crate) fn drop_envelopes(
        &mut self,
        finalized: u64,
        budget: Option<&Budget>,
        verified: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        if let Some(budget) = budget {
            disk.fill(budget)?;
        }
        let charges = disk.charges(budget);
        let txn = txn::begin(&disk.env)?;
        if envelopes::drop_unverified(&txn, finalized, budget, &disk.known, verified)? > 0 {
            txn::commit(txn, Update::Carry)?;
            charges.keep();
        }
        Ok(())
    }

    /// Appends the payload verdict of block `root`. Call it when the envelope's verdict is
    /// applied, after the block's own frame. A second frame does not import the block again.
    pub(crate) fn record_payload(
        &mut self,
        root: Root,
        slot: u64,
        el_status: ElStatus,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        disk.files.record_import(&ImportRecord {
            root: root.0,
            slot,
            payload_status: PayloadStatus::Full,
            el_status,
        })?;
        Ok(())
    }

    /// Stores `root`, the latest confirmed block of the fast confirmation rule
    /// ([`confirmed_root`]). It is durable once this returns. Store only what
    /// [`fork_choice::fcr::FastConfirmation::confirmed_root`] gives: while that is `None`, the row still
    /// has the root of before the restart.
    ///
    /// # Errors
    ///
    /// [`StoreError::ConfirmedRoot`] if the commit failed. The row then has the root of before.
    pub fn record_confirmed_root(&mut self, root: Root) -> Result<(), StoreError> {
        match &self.disk {
            Some(disk) => confirmed_root::write(&disk.env, root).map_err(StoreError::ConfirmedRoot),
            None => Ok(()),
        }
    }
}

/// How long the write transactions of one import took, each from its begin to the return of its commit.
#[derive(Debug, Default)]
pub(crate) struct WriteTimes {
    /// The one that has the block.
    pub import: Duration,
    /// The ones before it that each stored a part of the state.
    pub state_parts: Vec<Duration>,
}

/// An import whose write failed.
#[derive(Debug)]
pub(crate) struct FailedWrite {
    /// Why.
    pub error: StoreError,
    /// The part commits of the state that the import made before it failed, and the delete of those
    /// parts. `None` if the import made no part commit: it then stored nothing, and no delete ran.
    /// `None` also if only the import record failed: the import is committed, and its parts are a
    /// snapshot.
    pub parts: Option<WastedParts>,
}

/// The parts of a state that an import committed before it failed. They are no snapshot.
#[derive(Debug)]
pub(crate) struct WastedParts {
    /// How many commits stored them.
    pub commits: usize,
    /// How long their delete took, from the read of their keys to the return of the commit. `None` if
    /// it failed: the parts then stay until the next start.
    pub delete: Option<Duration>,
}

/// What one committed import wrote.
struct Wrote {
    slot: u64,
    root: [u8; 32],
    prune_at: Option<u64>,
    /// The snapshots that the prune of this import took, with its finalized epoch.
    pruned: Option<(Vec<state_snapshot::Pruned>, u64)>,
    /// The queue of the pruned snapshots, if this import stored one of them again.
    waiting: Option<state_snapshot::PrunedParts>,
}
