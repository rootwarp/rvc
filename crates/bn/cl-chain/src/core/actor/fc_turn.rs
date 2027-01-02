//! The fork-choice snapshot of an epoch that ended, stored after the import that opened the next one
//! (#2148).
//!
//! The row of a large network is tens of megabytes: 13 bytes for each validator, so 22.6 MB with the
//! 1.74 million of Hoodi. Its encoding, its hash and its write were in the import of the first block of
//! each epoch, and the write was in the transaction of that import. Now the import only says that the
//! snapshot is [`Due`], and the core stores it later, in transactions of its own
//! ([`ImportStore::write_fc_snapshot`](crate::import::store::ImportStore::write_fc_snapshot)).
//!
//! **When.** The encoding and the hash hold the core for some tenths of a second on a large network, and
//! the payload and the columns of that first block come right after it. So the core waits: it stores
//! the snapshot in a turn with no other work once the payload of that block has its verdict
//! ([`When::Idle`]), and at two thirds of the slot at the latest ([`When::TurnEnd`]). A block that comes
//! later than that has two thirds of the next slot. A core that stops stores it before it ends, and a
//! later block that makes a snapshot due takes the place of one that still waits.
//!
//! The core makes the state of the next epoch start in the last slot of an epoch
//! (`core/epoch_start.rs`, #2171). A snapshot that is still due then waits for it
//! ([`ChainCore::epoch_start_is_near`]): the task of that state starts at its time, and the core
//! takes the state in when the task ends, which gives the snapshot its turn.
//!
//! The log line of a slow turn (`slow_turn.rs`, #2172) names this work [`TURN`], in a turn of its own
//! and between two turns.
//!
//! The work is not on another thread: what takes the time is the walk of the latest messages, which are
//! a `BTreeMap` of the store. A copy of them is four times the row and no faster than that walk.
//!
//! **What the newest stored snapshot needs stays.** A start takes the newest row. That row needs the
//! state of its anchor, which is the finalized block of its time: from the restart base, or from a
//! `states` row. So while the store has a later finalized epoch than the newest stored row
//! ([`ChainCore::fork_choice_holds`]), no import deletes a state row or an envelope, and the restart base
//! does not move. When the next row is stored, the next import prunes and the base moves: one slot
//! later than before on a chain that follows the clock. In a sync the end of a turn stores at most one
//! snapshot in a slot of the wall clock, whatever the number of epochs that open in it: the prune waits
//! for that one, and a stop in that time replays the epochs since the one before.
//!
//! **A stop before the write.** The block and its record are on the disk, and the snapshot is not. The
//! next start takes the newest row of before and replays the imports after it
//! ([`crate::persist::fc_restore`]): the slots since the first block of the epoch before, in place of
//! those since the first block of this epoch. That start then stores the snapshot that is missing,
//! before its first event ([`ChainCore::fork_choice_due_at_start`]).
//!
//! **A write that fails** stops no import. The core tries again in each later slot, one time. When the
//! first failure is [`MAX_FAILED_EPOCHS`] epochs back, the core halts, as it does when the write of an
//! import fails ([`SNAPSHOT_LOST`]): a start then replays at most those epochs. Below the free-space
//! floor the core does not try, and looks again in each later slot: the gate stops the imports too, so
//! the replay does not grow. A refusal of the disk budget is no failure: that epoch has no row. If the
//! store has a later finalized epoch by then, the older rows go in the same transaction, and a start
//! replays from the restart base.
//!
//! The snapshot is encoded when it is stored, from the store of that moment. Each block of that store
//! is on the disk: the core stores nothing while an import is between fork choice and its commit, and a
//! core that halted stores no snapshot.

use super::slow_turn::TurnTime;
use super::{now_on, ChainCore, DiskBranch};
use crate::core::epoch_start::due_epoch;
use crate::persist::fc_restore::RestoreStats;
use consensus_types::primitives::{Root, Slot};
use fork_choice::is_payload_verified;
use state_transition::Preset;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::time::Instant;

/// Why the core halted: each write of a fork-choice snapshot failed for [`MAX_FAILED_EPOCHS`] epochs.
pub(super) const SNAPSHOT_LOST: &str = "no fork-choice snapshot could be stored for two epochs";

/// The name of this work in the log line of a slow turn.
pub(super) const TURN: &str = "fork_choice_snapshot";

/// The epochs from the first failed write of a snapshot to the halt of the core.
const MAX_FAILED_EPOCHS: u64 = 2;

/// The snapshot that an import made due.
#[derive(Clone, Copy, Debug)]
struct Due {
    /// The epoch that ended, which is the key of the row.
    epoch: u64,
    /// Canonical or side, as the import knew its block.
    branch: DiskBranch,
    /// The block of that import.
    root: Root,
    /// Unix milliseconds: from then on, the end of each turn stores it.
    at_ms: u128,
}

/// Who asks for the snapshot that is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum When {
    /// A turn with no other work: once the payload of the block has its verdict.
    Idle,
    /// The end of a turn: from two thirds of the slot on.
    TurnEnd,
    /// A start, a stop or a test: at once.
    Now,
}

/// What the core knows of its fork-choice snapshots.
#[derive(Default)]
pub(super) struct Snapshots {
    due: Option<Due>,
    /// The key of the newest stored row that a start takes, and the finalized epoch of its store.
    stored: Option<(u64, u64)>,
    /// The wall slot of the last try that stored no row: the next one is in a later slot.
    tried: Option<Slot>,
    /// The epoch of the first write that failed since a stored row.
    failing_since: Option<u64>,
    /// [`SNAPSHOT_LOST`].
    lost: bool,
    /// A test holds the snapshots back, as a process that stops before their write.
    #[cfg(any(test, feature = "test-hooks"))]
    held: bool,
    /// Told the key of each stored snapshot.
    #[cfg(feature = "test-hooks")]
    on_stored: Option<Box<dyn Fn(u64) + Send + Sync>>,
}

impl Snapshots {
    /// The start restored fork choice from the row of `stats`, if from one.
    pub(super) fn restored(&mut self, stats: &RestoreStats) {
        self.stored = stats.snapshot_epoch.zip(stats.snapshot_finalized_epoch);
    }

    pub(super) fn is_lost(&self) -> bool {
        self.lost
    }

    fn is_held(&self) -> bool {
        #[cfg(any(test, feature = "test-hooks"))]
        return self.held;
        #[cfg(not(any(test, feature = "test-hooks")))]
        false
    }
}

impl<E: Preset> ChainCore<E> {
    /// `true` while the store has a later finalized epoch than the newest stored snapshot. That row
    /// needs the states and the restart base of its own finalized epoch, so nothing of them goes.
    /// A core with no disk budget stores no snapshot, and holds nothing.
    pub(super) fn fork_choice_holds(&self) -> bool {
        let finalized = self.store.finalized_checkpoint().epoch;
        let older = |(_, stored): (u64, u64)| stored < finalized;
        self.disk_budget.is_some() && self.fc.stored.is_some_and(older)
    }

    /// The import of block `root` is on the disk, and it opened an epoch after `epoch`: the snapshot
    /// of `epoch` is due. One that still waits keeps its time and the later epoch of the two. A block
    /// of a side branch does not take the place of a canonical one: the snapshot is of the whole
    /// store, and the budget refuses a side row before a canonical one.
    pub(super) fn fork_choice_due(&mut self, epoch: u64, branch: DiskBranch, root: Root) {
        let at_ms = self.late_in_slot((self.clock)(), false);
        let mut due = Due {
            epoch,
            branch,
            root,
            at_ms,
        };
        if let Some(waits) = self.fc.due {
            due.epoch = epoch.max(waits.epoch);
            due.at_ms = at_ms.min(waits.at_ms);
            if waits.branch == DiskBranch::Canonical && branch == DiskBranch::Side {
                (due.branch, due.root) = (waits.branch, waits.root);
            }
        }
        self.fc.due = Some(due);
    }

    /// Two thirds into the slot of `now_ms`. Into the next one if that time passed, or with `next`.
    fn late_in_slot(&self, now_ms: u128, next: bool) -> u128 {
        let slot_ms = u128::from(self.config.slot_duration_ms()).max(1);
        let genesis_ms = u128::from(self.genesis_time) * 1000;
        let start = now_ms - now_ms.saturating_sub(genesis_ms) % slot_ms;
        let late = start + slot_ms * 2 / 3;
        if late > now_ms && !next {
            late
        } else {
            late + slot_ms
        }
    }

    /// When [`When::TurnEnd`] stores the snapshot that is due, on the clock of the timers of `runtime`:
    /// at once, if its time passed between two turns. `None` while no end of a turn stores it: after a
    /// try in this slot, the slot timer wakes the core in the next one.
    pub(super) fn fork_choice_wake(&mut self, runtime: &Handle) -> Option<Instant> {
        let stores = !self.fc.is_held()
            && self.halted().is_none()
            && !self.tried_in_this_slot()
            && !self.epoch_start_is_near();
        let left = self.fc.due.filter(|_| stores)?.at_ms;
        let left = u64::try_from(left.saturating_sub((self.clock)())).unwrap_or(u64::MAX);
        let left = left.min(self.config.slot_duration_ms());
        now_on(runtime).checked_add(Duration::from_millis(left))
    }

    /// [`Self::store_fork_choice`] between two turns, with its own name in the log of slow turns.
    pub(super) fn store_fork_choice_apart(&mut self, when: When) {
        let time = TurnTime::named(TURN);
        self.store_fork_choice(when);
        time.end(self.head.slot);
    }

    /// A try stored no row in this slot of the wall clock: the next one is in a later slot.
    fn tried_in_this_slot(&self) -> bool {
        let now = self.wall_slot();
        let tried = |tried: Slot| now.is_none_or(|now| now <= tried);
        self.fc.tried.is_some_and(tried)
    }

    /// `true` while the state of the next epoch start is due in this slot and not here, or while its
    /// task runs (`core/epoch_start.rs`). A snapshot does not hold the core then: the task starts at
    /// its time, and the core takes its state in when it ends.
    pub(super) fn epoch_start_is_near(&mut self) -> bool {
        if self.epoch_start.ended().is_some() {
            return true;
        }
        let (head, slot) = (self.head.block_root, self.head.slot);
        let due = |now| due_epoch(slot, now, true, false, E::slots_per_epoch());
        let wanted = |epoch| self.epoch_start.wants(head, epoch);
        self.wall_slot().and_then(due).is_some_and(wanted)
    }

    /// `true` if a turn with no other work stores a snapshot ([`When::Idle`]).
    pub(super) fn fork_choice_is_idle_work(&mut self) -> bool {
        let verified = |due: Due| is_payload_verified(&self.store, due.root);
        self.fc.due.is_some_and(verified)
            && !self.fc.is_held()
            && !self.tried_in_this_slot()
            && self.halted().is_none()
            && !self.epoch_start_is_near()
    }

    /// Stores the snapshot that is due, if it is its time for `when`. Never call it between the fork
    /// choice and the commit of an import.
    pub(super) fn store_fork_choice(&mut self, when: When) {
        let Some(due) = self.fc.due.filter(|_| !self.fc.is_held()) else {
            return;
        };
        let now_ms = (self.clock)();
        let waits = match when {
            When::Now => false,
            When::Idle => !self.fork_choice_is_idle_work(),
            When::TurnEnd => {
                now_ms < due.at_ms || self.tried_in_this_slot() || self.epoch_start_is_near()
            }
        };
        // The store of a core that halted can have a block that is not on the disk.
        if waits || self.halted().is_some() {
            return;
        }
        // The row of a large network is over the threshold of the floor, so each write looks first.
        // Below the floor the gate stops the imports too, so this is no failure.
        let room = self
            .floor
            .as_ref()
            .map(|floor| floor.before_write(u64::MAX));
        if let Some(Err(error)) = room {
            tracing::warn!(%error, "the fork-choice snapshot waits for free space");
            return self.fork_choice_waits(now_ms);
        }
        // The refusal of a side row says nothing of a canonical one, so the older rows stay then.
        let drops = self.fork_choice_holds() && due.branch == DiskBranch::Canonical;
        let finalized = self.store.finalized_checkpoint().epoch;
        // A row below the newest stored one would leave that one to the next start.
        let stored = self.fc.stored.map(|(epoch, _)| epoch);
        let epoch = due.epoch.max(stored.unwrap_or(0));
        let (Some(imports), Some(budget)) = (self.imports.as_mut(), self.disk_budget.as_deref())
        else {
            self.fc.due = None;
            return;
        };
        let start = std::time::Instant::now();
        let encoded = fork_choice::persist::Encoded::new(&self.store, epoch);
        let row = (&encoded).into();
        let wrote = imports.write_fc_snapshot(row, due.branch, budget, finalized, drops, stored);
        match wrote {
            Ok(write) => {
                (self.fc.due, self.fc.tried, self.fc.failing_since) = (None, None, None);
                let Some(write) = write else {
                    // The budget refused it. With `drops`, that transaction deleted the older rows.
                    self.fc.stored = self.fc.stored.filter(|_| !drops);
                    return;
                };
                self.fc.stored = Some((epoch, finalized));
                self.gossip_metrics
                    .fc_snapshot_stored(start.elapsed(), write);
                #[cfg(feature = "test-hooks")]
                if let Some(hook) = &self.fc.on_stored {
                    hook(epoch);
                }
            }
            Err(error) => self.fork_choice_not_stored(now_ms, &error.to_string()),
        }
    }

    /// The snapshot that is due waits for two thirds of the next slot.
    fn fork_choice_waits(&mut self, now_ms: u128) {
        self.fc.tried = Some(self.wall_slot().unwrap_or(0));
        let at_ms = self.late_in_slot(now_ms, true);
        self.fc.due = self.fc.due.map(|due| Due { at_ms, ..due });
    }

    /// The write of the snapshot that is due failed: it waits for the next slot, or the core halts.
    fn fork_choice_not_stored(&mut self, now_ms: u128, error: &str) {
        self.gossip_metrics.fc_snapshot_failed();
        let epoch = self.wall_slot().unwrap_or(0) / E::slots_per_epoch().max(1);
        let first = *self.fc.failing_since.get_or_insert(epoch);
        if epoch.saturating_sub(first) < MAX_FAILED_EPOCHS {
            tracing::warn!(
                %error,
                "the fork-choice snapshot is not stored: the next slot tries again, and a start \
                 replays from the one before"
            );
            return self.fork_choice_waits(now_ms);
        }
        tracing::error!(
            %error,
            first_failed_epoch = first,
            "{SNAPSHOT_LOST}. Check the disk of the data directory (free space, I/O errors, the size \
             of the map), then restart cl-chain: a restart is safe, it replays the imports since the \
             newest stored snapshot"
        );
        (self.fc.due, self.fc.lost) = (None, true);
        if let Some(sink) = self.sink.as_deref() {
            sink.halt();
        }
    }

    /// Makes the snapshot of the epoch before the head due, if the start restored from an older row or
    /// from none, and the store has the block that opened the epoch of the head with its parent. So a
    /// start after a stop before the write stores the snapshot that is missing, and so does a start
    /// whose newest row was not usable. A store that begins in the epoch of its head has no such
    /// block: its restart base is not older than one epoch.
    pub(super) fn fork_choice_due_at_start(&mut self) {
        let spe = E::slots_per_epoch().max(1);
        let head = self.head.block_root;
        let Some(mut block) = self.store.block(head) else {
            return;
        };
        let epoch = block.slot / spe;
        loop {
            let Some(parent) = self.store.block(block.parent_root) else {
                return;
            };
            if parent.slot >= block.slot {
                return;
            }
            if parent.slot / spe < epoch {
                break;
            }
            block = parent;
        }
        let ended = epoch.checked_sub(1);
        // `None` is less than each epoch. A newer row than `ended` is the one of a side branch.
        if let Some(ended) = ended.filter(|_| self.restore_stats.snapshot_epoch < ended) {
            self.fork_choice_due(ended, DiskBranch::Canonical, head);
        }
    }

    /// From now on no snapshot is stored, as in a process that stops before the write.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn hold_fork_choice_snapshots(&mut self) {
        self.fc.held = true;
    }

    /// `hook` gets the key of each snapshot that the core stores from now on.
    #[cfg(feature = "test-hooks")]
    pub fn on_fork_choice_snapshot(&mut self, hook: impl Fn(u64) + Send + Sync + 'static) {
        self.fc.on_stored = Some(Box::new(hook));
    }

    /// A test moved finality by hand, and the disk follows it at once, as before #2148. The newest
    /// snapshot of such a test has the operator anchor, whose state no prune deletes.
    #[cfg(test)]
    pub(super) fn follow_finality_for_test(&mut self) {
        let finalized = self.store.finalized_checkpoint().epoch;
        self.fc.stored = self.fc.stored.map(|(key, _)| (key, finalized));
    }

    /// What the loop of the core does at the latest for an import, for a test that calls one directly.
    #[cfg(test)]
    pub(crate) fn end_turn_for_test(&mut self) {
        self.store_fork_choice(When::Now);
    }

    /// A turn of the loop: one with no other work if `idle`, and else the end of one.
    #[cfg(test)]
    pub(crate) fn turn_for_test(&mut self, idle: bool) {
        self.store_fork_choice(if idle { When::Idle } else { When::TurnEnd });
    }

    /// Ends [`Self::hold_fork_choice_snapshots`].
    #[cfg(test)]
    pub(crate) fn release_fork_choice_for_test(&mut self) {
        self.fc.held = false;
    }

    /// What a start does before its first event: it stores the snapshot that is missing.
    #[cfg(test)]
    pub(crate) fn start_fork_choice_for_test(&mut self) {
        self.fork_choice_due_at_start();
        self.store_fork_choice(When::Now);
    }

    /// [`Self::fork_choice_due`], for a test of another module.
    #[cfg(test)]
    pub(crate) fn fork_choice_due_for_test(&mut self, epoch: u64, side: bool, root: Root) {
        let branch = [DiskBranch::Canonical, DiskBranch::Side][usize::from(side)];
        self.fork_choice_due(epoch, branch, root);
    }

    /// The key of the snapshot that waits, the key of the newest stored one, the writes that failed,
    /// and whether the core halted for them.
    #[cfg(test)]
    pub(crate) fn fork_choice_for_test(&self) -> (Option<u64>, Option<u64>, u64, bool) {
        let due = self.fc.due.map(|due| due.epoch);
        let stored = self.fc.stored.map(|(epoch, _)| epoch);
        let failures = self.gossip_metrics.fc_snapshot_failures();
        (due, stored, failures, self.halted() == Some(SNAPSHOT_LOST))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::verdict_frame::{chained, clock_at, drive_and};

    /// A block of a side branch does not take the place, the epoch or the time of a canonical one whose
    /// snapshot is due.
    #[test]
    fn a_side_block_does_not_replace_a_due_canonical_snapshot() {
        drive_and(chained(&[1], false, None), |core, _, _| {
            core.hold_fork_choice_snapshots();
            let (canonical, side) = (Root::repeat_byte(1), Root::repeat_byte(2));
            let due =
                |core: &ChainCore<_>| core.fc.due.map(|due| (due.epoch, due.branch, due.root));
            core.fork_choice_due(5, DiskBranch::Canonical, canonical);
            for epoch in [4, 6] {
                core.fork_choice_due(epoch, DiskBranch::Side, side);
                let epoch = epoch.max(5);
                assert_eq!(due(core), Some((epoch, DiskBranch::Canonical, canonical)));
            }
            core.fork_choice_due(5, DiskBranch::Canonical, side);
            assert_eq!(due(core), Some((6, DiskBranch::Canonical, side)));
        });
    }

    /// The core wakes for a snapshot at its time, and at once when that time passed between two turns.
    /// It does not wake for one that is held, or when it halted. That halt is a halt for the gossip.
    #[test]
    fn the_core_wakes_for_a_snapshot_whose_time_passed() {
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        drive_and(chained(&[1], false, None), |core, millis, _| {
            let handle = runtime.handle();
            let slot_ms = clock_at(millis, 2).slot_duration_ms();
            let before = now_on(handle);
            let left = |core: &mut ChainCore<_>| {
                let at = core.fork_choice_wake(handle);
                at.map(|at| at.duration_since(before).as_millis())
            };
            assert_eq!(left(core), None, "none is due");
            core.hold_fork_choice_snapshots();
            core.fork_choice_due(0, DiskBranch::Canonical, Root::ZERO);
            assert_eq!(left(core), None, "it is held");
            core.fc.held = false;
            let late = u128::from(slot_ms * 2 / 3);
            assert!(left(core).is_some_and(|left| left >= late), "{late} ms");
            clock_at(millis, 3);
            assert!(
                left(core).is_some_and(|left| left < late),
                "its time passed"
            );
            core.fc.lost = true;
            assert_eq!(left(core), None, "the core halted");
            assert_eq!(super::super::refusal_kind(SNAPSHOT_LOST), "core_halted");
        });
    }

    /// A try failed in this slot, and then another block makes a snapshot due in it. The core does not
    /// wake for that one in this slot, also past two thirds of it: no end of a turn stores it there. In
    /// the next slot the core wakes and stores it.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_core_does_not_wake_in_the_slot_of_a_failed_try() {
        use std::sync::atomic::Ordering;

        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        drive_and(chained(&[1], false, None), |core, millis, _| {
            let handle = runtime.handle();
            let slot_ms = clock_at(millis, 2).slot_duration_ms();
            core.fail_before_commit(|| true);
            core.fork_choice_due(0, DiskBranch::Canonical, Root::ZERO);
            core.store_fork_choice(When::Now);
            // The second one has two thirds of this slot as its time, which then passes.
            core.fork_choice_due(0, DiskBranch::Canonical, Root::ZERO);
            millis.fetch_add(slot_ms * 3 / 4, Ordering::Relaxed);
            assert!(
                core.fork_choice_wake(handle).is_none(),
                "a try was in this slot"
            );
            core.store_fork_choice(When::TurnEnd);
            assert_eq!(core.fork_choice_for_test(), (Some(0), None, 1, false));

            core.fail_before_commit(|| false);
            clock_at(millis, 3);
            assert!(core.fork_choice_wake(handle).is_some(), "the next slot");
            core.store_fork_choice(When::TurnEnd);
            assert_eq!(core.fork_choice_for_test(), (None, Some(0), 1, false));
        });
    }
}
