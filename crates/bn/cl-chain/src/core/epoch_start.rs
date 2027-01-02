//! The state of the head at the start of the next epoch, made before that epoch starts (#2171).
//!
//! The first block of an epoch needs `process_epoch` on the post-state of its parent. For the
//! registry of Hoodi that is more than one second, and the chain core did it inside the import of
//! that block: the block was late, and the gossip of that time waited for the core past its
//! deadline. So the core makes that state before the block comes ([`EpochStart`]):
//!
//! - **When.** In the last slot of the epoch of the head ([`due_epoch`]): once the block of that
//!   slot is the head and its payload is verified, else at [`EPOCH_START_DUE_BPS`] of the slot
//!   ([`due_ms`]), for the head of that time. Also in the first slot of the next epoch, if the head
//!   is still in the epoch before and has no such state: a block of the last slot that came late,
//!   or a start of the node. A head in an older epoch gets none, so a node that catches up makes
//!   none.
//! - **Where.** On a blocking thread of the runtime ([`Ends::run`]), on a copy of the post-state of
//!   the head, which shares its trees. The core thread only copies the state and starts the task.
//!   It reads the result when it starts an import and at the start of each turn, and the end of the
//!   task gives it a turn. One task runs at a time.
//! - **Deposits.** The task has a copy of the deposit verdicts of the core. It first asks cl-verify
//!   for the verdict of each pending deposit of a new key that the epoch start can take and that the
//!   copy does not have, with a deadline. If one has no verdict, there is no state, and the import
//!   works as before. The core keeps the verdicts of the task, so an import stores them as before,
//!   and the justified state finds them.
//! - **What it keeps.** One state, at the first slot of the epoch, with its state root computed,
//!   by the root of the head and the epoch. It shares the trees that the epoch start did not
//!   change with the post-state of the head: it adds the balances, the participation and the other
//!   lists that `process_epoch` writes, as the post-state of the first block of an epoch does. A
//!   task that runs holds one more such state. The caches of the transition live in the task and
//!   end with it.
//! - **Committees.** `process_epoch` reads the committees of the epoch after the next one, and no
//!   others. The core asks for their shuffle when it starts the task, also with no block in the last
//!   slot, and the task runs that shuffle first: the core has the result for its own imports and
//!   for the votes, and an import that does not take the state runs no shuffle on the core thread.
//!   If the shuffle runs already on another thread and is not done when the slot loop starts, the
//!   task runs a second one in that loop.
//! - **When it goes.** At the start of a turn, a state whose block is not the head any more goes,
//!   and so does one whose epoch is before the one of the wall clock. A reorg at the boundary makes
//!   another block the head: the state of the old head goes, and the new head gets a task of its
//!   own. A task for a head that is gone is told ([`EpochStart::keep_for`]): it checks that before
//!   its slot loop, and a result that comes after it is dropped in the task. The next task starts
//!   when that one ended. A state that goes is dropped on a blocking thread
//!   ([`EpochStart::take_old`]): the drop frees what the epoch start wrote.
//!
//! The import of a block takes the state only when the root of its parent and its epoch are the
//! ones of the state ([`EpochStart::state`]). The state is `process_slots` of the post-state of
//! that parent and nothing else, so the post-state of the block is the same with it and without
//! it, whatever the head is. A block with another parent, or one that comes while the task still
//! runs, imports as before, with its own `process_epoch` on the core thread. The core does not
//! wait for the task: its result then goes when the head moves. The first block of each epoch of
//! the wall clock gets one line in the log that says which of these it was
//! ([`EpochStart::first_block`]).
//!
//! [`Advanced`](super::advance::Advanced) does not hold this state. Its states are at the last
//! slot of an epoch, before `process_epoch`, because the walk gives them to `process_slots`
//! again. Its walks run on the core thread, and finality and the LRU of the pre-states drop its
//! states, not the head.

use super::actor::now_on;
use super::committees::Ahead;
use crate::import::block::process_empty_slots;
use crate::verify::client::BlsOutcome;
use crate::verify::deposits::DepositVerdicts;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Epoch, Root, Slot};
use consensus_types::signing::SignatureSet;
use ethswarm_proto::verify::BlsSet;
use network_config::ChainConfig;
use state_transition::caches::TransitionCaches;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::{state_root, Preset};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::Instant;

/// How far into the last slot of an epoch the core makes the state of the next epoch start for its
/// head, in basis points of the slot \[est\]: half of the slot. A block of that slot with its
/// payload starts it before. The rest of the slot is several times what `process_epoch` takes for
/// the registry of Hoodi.
pub const EPOCH_START_DUE_BPS: u64 = 5_000;

/// [`EPOCH_START_DUE_BPS`] of a slot of `slot_ms` milliseconds, in milliseconds from the slot start.
pub(super) fn due_ms(slot_ms: u64) -> u64 {
    slot_ms.saturating_mul(EPOCH_START_DUE_BPS) / 10_000
}

/// The epoch whose start state is due for a head at slot `head`, or `None`. `now` is the slot of
/// the wall clock, `is_time` says if [`due_ms`] of that slot are over, and `has_payload` if the
/// payload of the head is verified (see the module docs).
pub(super) fn due_epoch(
    head: Slot,
    now: Slot,
    is_time: bool,
    has_payload: bool,
    epoch_slots: u64,
) -> Option<Epoch> {
    let next = head.checked_div(epoch_slots)?.checked_add(1)?;
    // The last slot of the epoch of the head.
    let last = next.checked_mul(epoch_slots)?.checked_sub(1)?;
    let due = if now == last {
        (head == last && has_payload) || is_time
    } else {
        last.checked_add(1) == Some(now)
    };
    due.then_some(next)
}

/// The block of a state and the epoch that the state starts.
type Key = (Root, Epoch);

/// Why a task made no state: a deposit had no verdict of cl-verify.
const NO_VERDICT: &str = "no verdict";
/// Why a task made no state: another error of the transition, or a task that ended with no result.
const FAILED: &str = "failed";

/// What a task needs to make the state of an epoch start.
pub(super) struct Job<E: Preset> {
    /// The post-state of the block.
    pub(super) state: Box<BeaconState<E>>,
    /// The first slot of the epoch.
    pub(super) to: Slot,
    pub(super) config: ChainConfig,
    /// A copy of the deposit verdicts of the core, with its cl-verify.
    pub(super) deposits: DepositVerdicts,
    /// Of the call for the deposit verdicts that are missing.
    pub(super) deadline: Instant,
    /// The committees that `process_epoch` reads, those of the epoch after the next one: the place
    /// where the core keeps them, with their shuffle if this task has to run it.
    pub(super) ahead: Option<Ahead>,
}

/// When a task ended, and how long it ran, its wait for cl-verify included.
#[derive(Clone, Copy, Debug)]
struct Timing {
    took: Duration,
    at: Instant,
}

/// The result of a task.
pub(super) struct Made<E: Preset> {
    /// `Err` (why, for the log) if a deposit had no verdict, or `process_slots` failed.
    state: Result<Box<BeaconState<E>>, &'static str>,
    /// The deposit verdicts that the task has.
    verdicts: Vec<(SignatureSet, bool)>,
    timing: Timing,
}

/// No set of a block is in the empty slots: the transition asks for deposit verdicts only.
fn no_call(_: Vec<BlsSet>) -> BlsOutcome {
    BlsOutcome::NoVerdict("no VerifyBls call in the empty slots".into())
}

impl<E: Preset> Job<E> {
    /// Makes the state, on a blocking thread of `runtime`: it waits for cl-verify, and then runs
    /// `process_slots`. `None`, with no slot loop, if the core does not want the result on `made`
    /// any more: the head moved, or the core stopped.
    fn run(self, runtime: &Handle, made: &oneshot::Sender<Made<E>>) -> Option<Made<E>> {
        let Self {
            state: pre,
            to,
            config,
            mut deposits,
            deadline,
            ahead,
        } = self;
        let start = now_on(runtime);
        let (committees, shuffle) = ahead.unzip();
        // Before the check below: a shuffle that nobody runs is a failed one for the core.
        if let Some(shuffle) = shuffle.flatten() {
            shuffle();
        }
        let sets = pending_deposit_signature_sets(&pre, to, config.genesis_fork_version());
        deposits.fetch(sets.clone(), runtime, deadline);
        if made.is_closed() {
            return None;
        }
        // Of this task only: they end with it.
        let mut caches = TransitionCaches::default();
        if let Some(ready) = committees.as_ref().and_then(|committees| committees.get()) {
            caches.offer(Arc::clone(ready));
        }
        let mut state = pre.clone();
        let state = if sets.iter().all(|set| deposits.has(set)) {
            let keys = &pre;
            process_empty_slots(
                &mut state,
                to,
                keys,
                &config,
                &no_call,
                &deposits,
                &mut caches,
            )
            // The hashes of what the epoch start wrote: the import of the block does not make
            // them.
            .and_then(|()| state_root(&mut state).map_err(|e| e.to_string()))
            .map(|_| state)
            .map_err(|why| {
                tracing::warn!(%why, slot = to, "no state of the next epoch start");
                FAILED
            })
        } else {
            Err(NO_VERDICT)
        };
        let at = now_on(runtime);
        let timing = Timing {
            took: at.saturating_duration_since(start),
            at,
        };
        Some(Made {
            state,
            verdicts: deposits.known(sets),
            timing,
        })
    }
}

/// The ends of the channels of a task that the task holds.
pub(super) struct Ends<E: Preset> {
    /// For the result. Closed once the core does not want it.
    made: oneshot::Sender<Made<E>>,
    /// Nothing is sent: the task drops it when it ends, and that gives the core a turn.
    ended: oneshot::Sender<()>,
}

impl<E: Preset> Ends<E> {
    /// Runs `job` on a blocking thread of `runtime`, and sends its result. A result that the core
    /// does not want any more is dropped here, off the core thread.
    pub(super) fn run(self, job: Job<E>, runtime: &Handle) {
        let Self { made, ended } = self;
        if let Some(result) = job.run(runtime, &made) {
            let _ = made.send(result);
        }
        // After the result: the core reads it in the turn that this gives.
        drop(ended);
    }
}

/// The task that runs.
struct Task<E: Preset> {
    key: Key,
    result: oneshot::Receiver<Made<E>>,
    ended: oneshot::Receiver<()>,
    /// The core closed `result`: the head moved.
    is_stopped: bool,
}

/// What the import of the first block of an epoch found here, for one line of the log.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct FirstBlock {
    /// `None` if the import takes the state of the epoch start. Else why not: "not ready" (the
    /// task still runs), "other parent" (the state or the task is for another block), "no verdict"
    /// or "failed" (the task made no state), or "none started".
    pub(super) why_not: Option<&'static str>,
    /// How long the task for this block ran, if it ended.
    pub(super) task_ms: Option<u64>,
    /// How long before this import that task ended.
    pub(super) ready_before_ms: Option<u64>,
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// The state of the head at the start of the next epoch, and the task that makes it (see the
/// module docs). At most one state, and one task.
pub(super) struct EpochStart<E: Preset> {
    running: Option<Task<E>>,
    ready: Option<(Key, Box<BeaconState<E>>, Timing)>,
    /// The last key whose task ended without a state, with why. It gets no second task.
    failed: Option<(Key, &'static str, Option<Timing>)>,
    /// The states that went, until [`Self::take_old`].
    old: Vec<BeaconState<E>>,
    /// The epoch of the last line of [`Self::first_block`].
    told: Option<Epoch>,
}

impl<E: Preset> Default for EpochStart<E> {
    fn default() -> Self {
        Self {
            running: None,
            ready: None,
            failed: None,
            old: Vec::new(),
            told: None,
        }
    }
}

impl<E: Preset> EpochStart<E> {
    /// `true` if a task for the state of block `parent` at the start of `epoch` can start now: no
    /// task runs, the state is not here, and no task for it ended without one.
    pub(super) fn wants(&self, parent: Root, epoch: Epoch) -> bool {
        let key = (parent, epoch);
        let is_ready = self.ready.as_ref().is_some_and(|ready| ready.0 == key);
        let is_failed = self.failed.as_ref().is_some_and(|failed| failed.0 == key);
        self.running.is_none() && !is_ready && !is_failed
    }

    /// A task starts for the state of block `parent` at the start of `epoch`. It gets these ends.
    pub(super) fn start(&mut self, parent: Root, epoch: Epoch) -> Ends<E> {
        let (made, result) = oneshot::channel();
        let (ended, end) = oneshot::channel();
        self.running = Some(Task {
            key: (parent, epoch),
            result,
            ended: end,
            is_stopped: false,
        });
        Ends { made, ended }
    }

    /// The end of the task that runs, for the core to wait for: it is `Err` when the task ended.
    /// [`Self::land`] comes next, before a second wait.
    pub(super) fn ended(&mut self) -> Option<&mut oneshot::Receiver<()>> {
        self.running.as_mut().map(|task| &mut task.ended)
    }

    /// Takes in the result of the task, if it ended: the state, if it made one, takes the place of
    /// the one before. The deposit verdicts of the task, for the core.
    pub(super) fn land(&mut self) -> Vec<(SignatureSet, bool)> {
        let is_running = |task: &mut Task<E>| task.ended.try_recv() == Err(TryRecvError::Empty);
        if self.running.as_mut().is_none_or(is_running) {
            return Vec::new();
        }
        let Some(mut task) = self.running.take() else {
            return Vec::new();
        };
        let key = task.key;
        // The task sent its result before it ended.
        let Ok(made) = task.result.try_recv() else {
            // A task that the core stopped has none. Else a panic, or a runtime that stops.
            if !task.is_stopped {
                self.failed = Some((key, FAILED, None));
            }
            return Vec::new();
        };
        match made.state {
            // It was on its way when the core stopped the task.
            Ok(state) if task.is_stopped => self.old.push(*state),
            Ok(state) => {
                tracing::debug!(parent = %key.0, epoch = key.1, "the state of the epoch start");
                let before = self.ready.replace((key, state, made.timing));
                self.old.extend(before.map(|(_, state, _)| *state));
            }
            Err(why) => self.failed = Some((key, why, Some(made.timing))),
        }
        made.verdicts
    }

    /// For the head `head` and `now`, the epoch of the wall clock (`None` before genesis): a state
    /// goes if its block is not the head or if its epoch is over, and a task for such a state is
    /// told that the core does not want its result.
    pub(super) fn keep_for(&mut self, head: Root, now: Option<Epoch>) {
        let is_of_head =
            |(parent, epoch): &Key| *parent == head && now.is_none_or(|now| *epoch >= now);
        if self
            .ready
            .as_ref()
            .is_some_and(|ready| !is_of_head(&ready.0))
        {
            self.old
                .extend(self.ready.take().map(|(_, state, _)| *state));
        }
        if let Some(task) = &mut self.running {
            if !task.is_stopped && !is_of_head(&task.key) {
                task.result.close();
                task.is_stopped = true;
            }
        }
    }

    /// The states that went since the last call, for a drop off the core thread.
    pub(super) fn take_old(&mut self) -> Vec<BeaconState<E>> {
        std::mem::take(&mut self.old)
    }

    /// The post-state of block `parent` after `process_slots` to the first slot of the epoch of
    /// `slot`, for the import of a block at `slot` on `parent`, if it is here.
    pub(super) fn state(&self, parent: &Root, slot: Slot) -> Option<&BeaconState<E>> {
        let epoch = slot.checked_div(E::slots_per_epoch())?;
        let (key, state, _) = self.ready.as_ref()?;
        (*key == (*parent, epoch) && state.slot <= slot).then_some(&**state)
    }

    /// For the import, at `now`, of a block at `slot` on the block `parent` at `parent_slot`: what
    /// that import finds here, if the block is the first one of its epoch on its chain, that epoch
    /// is the one of `wall`, the slot of the wall clock, and no block of the epoch had this before.
    /// So the log has one line for an epoch, and none while the node catches up.
    pub(super) fn first_block(
        &mut self,
        (parent, parent_slot): (Root, Slot),
        slot: Slot,
        wall: Option<Slot>,
        now: Instant,
    ) -> Option<FirstBlock> {
        let epoch_of = |slot: Slot| slot.checked_div(E::slots_per_epoch());
        let epoch = epoch_of(slot)?;
        let is_first = epoch_of(parent_slot)? < epoch && wall.and_then(epoch_of) == Some(epoch);
        if !is_first || self.told.is_some_and(|told| told >= epoch) {
            return None;
        }
        self.told = Some(epoch);
        let key = (parent, epoch);
        let ready = self.ready.as_ref().map(|ready| ready.0);
        let failed = self.failed.as_ref().map(|failed| failed.0);
        let running = self.running.as_ref().map(|task| task.key);
        let (why_not, timing) = if ready == Some(key) {
            (None, self.ready.as_ref().map(|ready| ready.2))
        } else if failed == Some(key) {
            let failed = self.failed.as_ref();
            (failed.map(|failed| failed.1), failed.and_then(|it| it.2))
        } else if running == Some(key) {
            (Some("not ready"), None)
        } else {
            // A state or a task of this epoch, for another block.
            let mut others = [ready, failed, running].into_iter().flatten();
            let has_other = others.any(|other| other.1 == epoch);
            let why = if has_other {
                "other parent"
            } else {
                "none started"
            };
            (Some(why), None)
        };
        Some(FirstBlock {
            why_not,
            task_ms: timing.map(|timing| millis(timing.took)),
            ready_before_ms: timing.map(|timing| millis(now.saturating_duration_since(timing.at))),
        })
    }

    /// The number of states: 0 or 1.
    pub(super) fn len(&self) -> usize {
        usize::from(self.ready.is_some())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::testing::Spec as Minimal;
    use network_config::Network;
    use state_transition::testing::genesis_state;

    const SLOTS: u64 = 8;

    /// The state of an epoch start is due in the last slot of the epoch of the head: with the block
    /// of that slot and its payload, else at the fixed time. In the first slot of the next epoch it
    /// is due at once. A head in an older epoch has none.
    #[test]
    fn the_state_is_due_at_the_end_of_the_epoch_of_the_head() {
        // The head at slot 15, the last slot of epoch 1, in that slot.
        assert_eq!(due_epoch(15, 15, false, true, SLOTS), Some(2));
        assert_eq!(due_epoch(15, 15, false, false, SLOTS), None);
        assert_eq!(due_epoch(15, 15, true, false, SLOTS), Some(2));
        // No block in slot 15: the head of the time, with or without its payload.
        for has_payload in [false, true] {
            assert_eq!(due_epoch(13, 15, false, has_payload, SLOTS), None);
            assert_eq!(due_epoch(13, 15, true, has_payload, SLOTS), Some(2));
        }
        // Not before the last slot.
        assert_eq!(due_epoch(13, 14, true, true, SLOTS), None);
        // The first slot of epoch 2, and the head is still in epoch 1.
        assert_eq!(due_epoch(15, 16, false, false, SLOTS), Some(2));
        assert_eq!(due_epoch(9, 16, false, false, SLOTS), Some(2));
        assert_eq!(due_epoch(15, 17, true, true, SLOTS), None);
        // A head in an older epoch, and a head after the wall clock.
        assert_eq!(due_epoch(7, 16, true, true, SLOTS), None);
        assert_eq!(due_epoch(7, 23, true, true, SLOTS), None);
        assert_eq!(due_epoch(16, 15, true, true, SLOTS), None);
        assert_eq!(due_epoch(0, 7, true, false, SLOTS), Some(1));
        assert_eq!(due_epoch(5, 7, false, true, 0), None);
        assert_eq!(due_epoch(Slot::MAX, Slot::MAX, true, true, SLOTS), None);
        // The fixed time is half of the slot.
        assert_eq!(due_ms(12_000), 6_000);
        assert_eq!(due_ms(u64::MAX), u64::MAX / 10_000);
    }

    fn root(n: u8) -> Root {
        Root::repeat_byte(n)
    }

    /// A state at the first slot of `epoch`.
    fn state_at(epoch: Epoch) -> BeaconState<Minimal> {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 8]);
        state.slot = epoch * SLOTS;
        state
    }

    /// The result of a task that ended at `at` after `took_ms`: a state, or why it has none.
    fn made_at(state: Result<Epoch, &'static str>, took_ms: u64, at: Instant) -> Made<Minimal> {
        Made {
            state: state.map(|epoch| Box::new(state_at(epoch))),
            verdicts: Vec::new(),
            timing: Timing {
                took: Duration::from_millis(took_ms),
                at,
            },
        }
    }

    fn made(state: Result<Epoch, &'static str>) -> Made<Minimal> {
        made_at(state, 0, Instant::now())
    }

    /// The task of `ends` sends `result` and ends, and the holder takes the result in.
    fn end(early: &mut EpochStart<Minimal>, ends: Ends<Minimal>, result: Made<Minimal>) {
        let _ = ends.made.send(result);
        drop(ends.ended);
        early.land();
    }

    /// The holder with the state of block `parent` at the start of `epoch`.
    fn with_state(parent: Root, epoch: Epoch) -> EpochStart<Minimal> {
        let mut early = EpochStart::default();
        let ends = early.start(parent, epoch);
        end(&mut early, ends, made(Ok(epoch)));
        early
    }

    /// One task at a time, and one for each key: a key whose state is here, or whose task ended
    /// without a state, starts no other one. A result is taken in only when the task ended.
    #[test]
    fn a_key_has_one_task_and_one_task_runs() {
        let mut early = EpochStart::<Minimal>::default();
        assert!(early.wants(root(1), 2));
        let ends = early.start(root(1), 2);
        assert!(
            !early.wants(root(1), 2) && !early.wants(root(2), 2),
            "one runs"
        );
        assert!(early.land().is_empty() && early.len() == 0, "no result yet");
        assert!(ends.made.send(made(Ok(2))).is_ok());
        early.land();
        assert!(early.len() == 0 && early.ended().is_some(), "it still runs");
        drop(ends.ended);
        early.land();
        assert!(early.len() == 1 && early.ended().is_none());
        assert!(!early.wants(root(1), 2), "the state is here");
        assert!(early.wants(root(2), 2) && early.wants(root(1), 3));

        // A task without a state: a missing deposit verdict. The state before it stays.
        let ends = early.start(root(2), 2);
        end(&mut early, ends, made(Err(NO_VERDICT)));
        assert!(!early.wants(root(2), 2), "no second task");
        assert_eq!(early.state(&root(1), 16).map(|state| state.slot), Some(16));
        // A task that ended with no result.
        drop(early.start(root(3), 2));
        early.land();
        assert!(!early.wants(root(3), 2) && early.wants(root(2), 2));
        assert!(early.take_old().is_empty(), "no state went");
    }

    /// An import gets the state only for a block on its parent in its epoch.
    #[test]
    fn the_state_is_for_a_block_on_its_parent_in_its_epoch() {
        let early = with_state(root(1), 2);
        for slot in [16, 17, 23] {
            let state = early.state(&root(1), slot).expect("a block of epoch 2");
            assert_eq!(state.slot, 16, "slot {slot}");
        }
        assert!(early.state(&root(1), 15).is_none(), "a block of epoch 1");
        assert!(early.state(&root(1), 24).is_none(), "a block of epoch 3");
        assert!(early.state(&root(2), 16).is_none(), "another parent");
    }

    /// The state goes when its block is not the head any more, and when its epoch is over. A new
    /// state takes the place of the one before: the holder has one. Each state that goes is kept
    /// for a drop off the core thread.
    #[test]
    fn the_state_goes_with_its_head_and_with_its_epoch() {
        let mut early = with_state(root(1), 2);
        early.keep_for(root(1), Some(1));
        early.keep_for(root(1), Some(2));
        early.keep_for(root(1), None);
        assert_eq!(early.len(), 1, "of the head, in the epoch before and in it");
        assert!(early.take_old().is_empty());
        early.keep_for(root(1), Some(3));
        assert_eq!(early.len(), 0, "its epoch is over");
        assert_eq!(early.take_old().len(), 1);
        assert!(early.take_old().is_empty(), "taken one time");

        let mut early = with_state(root(1), 2);
        early.keep_for(root(2), Some(1));
        assert_eq!(early.len(), 0, "a reorg: another head");
        assert_eq!(early.take_old().len(), 1);
        assert!(early.wants(root(2), 2), "the new head gets a task");
        assert!(
            early.wants(root(1), 2),
            "and the old one, if it is the head again"
        );

        let mut early = with_state(root(1), 2);
        let ends = early.start(root(2), 2);
        end(&mut early, ends, made(Ok(2)));
        assert_eq!(early.len(), 1);
        assert!(early.state(&root(1), 16).is_none() && early.state(&root(2), 16).is_some());
        assert_eq!(early.take_old().len(), 1, "the state before it");
    }

    /// A task for a head that is gone is told, and no other task starts before it ended. It has no
    /// result then, and its key can have a new task. A result that was on its way goes.
    #[test]
    fn a_task_for_a_head_that_is_gone_is_told_and_the_next_waits_for_its_end() {
        let mut early = EpochStart::<Minimal>::default();
        let ends = early.start(root(1), 2);
        early.keep_for(root(1), Some(1));
        assert!(!ends.made.is_closed(), "of the head");
        early.keep_for(root(2), Some(1));
        assert!(ends.made.is_closed(), "another head");
        assert!(!early.wants(root(2), 2), "the old task still runs");
        assert!(ends.made.send(made(Ok(2))).is_err(), "no result");
        drop(ends.ended);
        early.land();
        assert!(early.wants(root(2), 2) && early.wants(root(1), 2));
        assert!(early.len() == 0 && early.take_old().is_empty());

        // The result came before the core stopped the task.
        let ends = early.start(root(1), 2);
        assert!(ends.made.send(made(Ok(2))).is_ok());
        early.keep_for(root(2), Some(1));
        drop(ends.ended);
        early.land();
        assert_eq!(early.len(), 0);
        assert_eq!(early.take_old().len(), 1);
        assert!(early.wants(root(1), 2));
    }

    /// The task makes the state with its deposit wait first. It runs no slot loop for a result
    /// that the core does not want any more.
    #[test]
    fn a_task_whose_result_nobody_wants_runs_no_slot_loop() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let job = || Job::<Minimal> {
            state: Box::new(genesis_state(&[32_000_000_000; 8])),
            to: SLOTS,
            config: ChainConfig::load(Network::Sepolia).unwrap(),
            deposits: DepositVerdicts::new(1),
            deadline: Instant::now(),
            ahead: None,
        };
        let (made, mut result) = oneshot::channel();
        let wanted = job().run(runtime.handle(), &made).expect("a result");
        assert_eq!(wanted.state.map(|state| state.slot), Ok(SLOTS));
        result.close();
        assert!(job().run(runtime.handle(), &made).is_none());

        // The shuffle that the core gave to the task runs also then: the core waits for its result.
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shuffled = Arc::clone(&ran);
        let shuffle = move || shuffled.store(true, std::sync::atomic::Ordering::Relaxed);
        let with_shuffle = Job {
            ahead: Some((Arc::default(), Some(Box::new(shuffle)))),
            ..job()
        };
        assert!(with_shuffle.run(runtime.handle(), &made).is_none());
        assert!(ran.load(std::sync::atomic::Ordering::Relaxed));

        // The task of the core: the result, and then its end.
        let mut early = EpochStart::<Minimal>::default();
        early.start(root(1), 1).run(job(), runtime.handle());
        assert_eq!(
            early.ended().map(|end| end.try_recv()),
            Some(Err(TryRecvError::Closed))
        );
        early.land();
        assert_eq!(
            early.state(&root(1), SLOTS).map(|state| state.slot),
            Some(SLOTS)
        );
    }

    /// The line of the first block of an epoch: one for an epoch of the wall clock, with what the
    /// import found.
    #[test]
    fn the_first_block_of_an_epoch_says_what_the_import_found() {
        let now = Instant::now();
        let ended = now - Duration::from_millis(700);
        let found = |early: &mut EpochStart<Minimal>, parent| {
            let first = early.first_block((parent, 15), 16, Some(16), now);
            first.expect("the first block of epoch 2")
        };
        let not = |why| FirstBlock {
            why_not: Some(why),
            task_ms: None,
            ready_before_ms: None,
        };

        let mut early = EpochStart::<Minimal>::default();
        assert_eq!(found(&mut early, root(1)), not("none started"));
        let told = early.first_block((root(1), 15), 17, Some(17), now);
        assert_eq!(told, None, "one line for an epoch");

        let mut early = EpochStart::<Minimal>::default();
        let ends = early.start(root(1), 2);
        // Not the first block of its epoch, a block of another epoch than the wall clock.
        assert_eq!(early.first_block((root(1), 16), 17, Some(17), now), None);
        assert_eq!(early.first_block((root(1), 15), 16, Some(24), now), None);
        assert_eq!(early.first_block((root(1), 15), 16, None, now), None);
        assert_eq!(found(&mut early, root(1)), not("not ready"));
        early.told = None;
        assert_eq!(found(&mut early, root(2)), not("other parent"));

        end(&mut early, ends, made_at(Ok(2), 1_300, ended));
        early.told = None;
        let used = FirstBlock {
            why_not: None,
            task_ms: Some(1_300),
            ready_before_ms: Some(700),
        };
        assert_eq!(found(&mut early, root(1)), used);
        early.told = None;
        assert_eq!(found(&mut early, root(2)), not("other parent"));

        let ends = early.start(root(3), 2);
        end(&mut early, ends, made_at(Err(NO_VERDICT), 4_000, ended));
        early.told = None;
        let no_verdict = FirstBlock {
            why_not: Some("no verdict"),
            task_ms: Some(4_000),
            ready_before_ms: Some(700),
        };
        assert_eq!(found(&mut early, root(3)), no_verdict);
        drop(early.start(root(4), 2));
        early.land();
        early.told = None;
        assert_eq!(found(&mut early, root(4)), not("failed"));
        // The next epoch has its own line.
        let next = early.first_block((root(4), 16), 24, Some(24), now);
        assert_eq!(next, Some(not("none started")));
    }
}
