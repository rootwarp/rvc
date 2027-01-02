//! The state of the next epoch start that the core makes before the epoch starts (see
//! [The next epoch start](super#the-next-epoch-start), #2171).
//!
//! The preset has 8 slots in an epoch: slot 15 is the last one of epoch 1, and slot 16 the first one
//! of epoch 2. Each block has the state root of a transition from the post-state of its parent, which
//! ran its own `process_epoch`. So a block that commits has that post-state, with the early state and
//! without it. The tests count the epoch transitions of the core thread.
//!
//! No test waits for a time: each waits for the end of a task, or for a signal of the fake cl-verify.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::checkpoint_tests::{deposit, forget_verdicts, restarted, Deposits, Running, Step, WAIT};
use super::*;
use crate::core::queue;
use crate::persist::verdict_frame::{
    chained, clock_at, drive_with_deposits, produce, root_at, Driven, VALIDATORS,
};
use crate::testing::Spec;
use consensus_types::common::PendingDeposit;
use network_config::Network;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use store_schema::tables::DEPOSIT_VERDICTS;
use store_schema::txn;
use tree_hash::TreeHash;

/// The last slot of epoch 1, and the first slot of epoch 2.
const LAST: u64 = 15;
const FIRST: u64 = 16;

/// The chain on disk with a block at each of `slots`, each with its payload, from an anchor whose
/// queue holds `deposits`.
fn chain(slots: &[u64], deposits: Vec<PendingDeposit>) -> Driven {
    drive_with_deposits(deposits, chained(slots, false, None), |_, _, _| ())
}

/// A block at `slot` on the block at `parent` of `chain`, and on its payload.
fn block_on(chain: &Driven, parent: u64, slot: u64) -> SignedBeaconBlock<Spec> {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let root = root_at(&chain.live, parent);
    let state = chain.live.block_state(root).unwrap();
    let hash = state.latest_execution_payload_bid.block_hash;
    produce(state, slot, &config, hash, false).0
}

/// A core that runs on `chain`.
struct Started {
    running: Running,
    millis: Arc<AtomicU64>,
    /// Told when a task for the state of an epoch start ends.
    made: Receiver<()>,
    /// The epoch transitions of the core thread before the core ran.
    epochs: usize,
}

/// Starts a core on `chain`, at the start of the slot `wall` of the wall clock.
fn start(chain: &Driven, wall: u64, deposits: &Arc<Deposits>) -> Started {
    let (mut core, millis) = restarted(chain, wall, deposits);
    let made = core.watch_epoch_start_for_test();
    let epochs = core.caches.epochs();
    Started {
        running: Running::start(core),
        millis,
        made,
        epochs,
    }
}

/// The post-state that `core` keeps for `block`. It has the state root of the block.
fn post_state(core: &ChainCore<Spec>, block: &SignedBeaconBlock<Spec>) -> BeaconState<Spec> {
    let root = block.message.tree_hash_root();
    let mut state = core.store.block_state(root).expect("a post-state").clone();
    let hash = state_root(&mut state).unwrap();
    assert_eq!(hash, block.message.state_root);
    state
}

/// Imports `block` with a core that starts on a chain of `slots` at the slot `wall` of the wall
/// clock, where its head gets no state of an epoch start. The epoch transitions of that import.
fn epochs_as_before(slots: &[u64], block: &SignedBeaconBlock<Spec>, wall: u64) -> usize {
    let chain = chain(slots, Vec::new());
    let (deposits, _signals) = Deposits::new(&[]);
    let started = start(&chain, wall, &deposits);
    started.running.import(block);
    let (core, _runtime) = started.running.stop();
    post_state(&core, block);
    assert!(started.made.try_recv().is_err(), "no task");
    core.caches.epochs() - started.epochs
}

/// The head is the block of the last slot of the epoch, with its payload: the core makes its state at
/// the start of the next epoch at once. The first block of that epoch imports from it, with no epoch
/// transition on the core thread, and its post-state is the one of a core that had no such state.
/// Then that block is the head, and the state goes.
#[test]
fn the_first_block_of_an_epoch_imports_with_no_epoch_transition() {
    let chain = chain(&[9, LAST], Vec::new());
    let block = block_on(&chain, LAST, FIRST);
    let (deposits, _signals) = Deposits::new(&[]);
    let started = start(&chain, LAST, &deposits);
    started.made.recv_timeout(WAIT).expect("the task ends");
    clock_at(&started.millis, FIRST);
    started.running.import(&block);
    let (core, _runtime) = started.running.stop();
    assert_eq!(core.caches.epochs(), started.epochs, "no `process_epoch`");
    assert_eq!(post_state(&core, &block).slot, FIRST);
    assert_eq!(core.head().slot, FIRST);
    assert_eq!(core.epoch_start.len(), 0, "the state of the old head");
    assert_eq!(deposits.calls(), 0);

    // The wall clock is in the second slot of the epoch: the head gets no state.
    assert_eq!(epochs_as_before(&[9, LAST], &block, FIRST + 1), 1);
}

/// A fork-choice snapshot that is still due in the last slot of an epoch (#2148) does not hold the core
/// while the state of the next epoch start is due, or while its task runs. The core stores it when it
/// has taken that state in.
#[test]
fn a_due_snapshot_waits_for_the_state_of_the_epoch_start() {
    let chain = chain(&[9, 13], Vec::new());
    let (deposits, _signals) = Deposits::new(&[]);
    let (mut core, millis) = restarted(&chain, LAST, &deposits);
    let made = core.watch_epoch_start_for_test();
    let head = core.head().block_root;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    core.fork_choice_due(1, DiskBranch::Canonical, head);
    let waits = (Some(1), Some(0), 0, false);
    // Two thirds of the slot are over, and the end of a turn comes before the task starts.
    millis.fetch_add(core.config.slot_duration_ms() * 2 / 3, Ordering::Relaxed);
    core.store_fork_choice(When::TurnEnd);
    assert_eq!(core.fork_choice_for_test(), waits, "the state is due");
    core.make_epoch_start(runtime.handle());
    assert!(!core.epoch_start.wants(head, 2), "the task runs");
    made.recv_timeout(WAIT).expect("the task ends");
    [When::Idle, When::TurnEnd]
        .into_iter()
        .for_each(|when| core.store_fork_choice(when));
    assert_eq!(core.fork_choice_for_test(), waits, "the state did not land");
    core.land_epoch_start(runtime.handle());
    assert_eq!(core.epoch_start.len(), 1);
    core.store_fork_choice(When::TurnEnd);
    assert_eq!(core.fork_choice_for_test(), (None, Some(1), 0, false));
}

/// No block comes in the last slot of the epoch. The head of slot 13 gets its state at the fixed time
/// of slot 15, and not before: the core wakes for it. The task runs the shuffle of the committees
/// that the epoch start reads, so the core has them before the epoch starts. The block at slot 17,
/// after an empty first slot, imports from that state with no epoch transition on the core thread.
#[test]
fn a_head_before_the_last_slot_gets_the_state_at_the_fixed_time() {
    let chain = chain(&[9, 13], Vec::new());
    let block = block_on(&chain, 13, FIRST + 1);
    let (deposits, _signals) = Deposits::new(&[]);
    let (mut core, millis) = restarted(&chain, LAST, &deposits);
    let made = core.watch_epoch_start_for_test();
    let head = core.head().block_root;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let due_ms = due_ms(core.config.slot_duration_ms());

    millis.fetch_add(due_ms - 1, Ordering::Relaxed);
    core.make_epoch_start(runtime.handle());
    assert!(core.epoch_start.wants(head, 2), "no task before the time");
    let state = core.store.block_state(head).unwrap();
    assert!(!core.committees.has_ahead(state, head), "nobody asked");
    assert!(core.epoch_start_wake(runtime.handle()).is_some());
    millis.fetch_add(1, Ordering::Relaxed);
    core.make_epoch_start(runtime.handle());
    assert!(!core.epoch_start.wants(head, 2), "the task runs");
    assert!(core.epoch_start_wake(runtime.handle()).is_none());
    made.recv_timeout(WAIT).expect("the task ends");
    let state = core.store.block_state(head).unwrap();
    assert!(core.committees.has_ahead(state, head), "of the task");

    let epochs = core.caches.epochs();
    let running = Running::start(core);
    clock_at(&millis, FIRST + 1);
    running.import(&block);
    let (core, _runtime) = running.stop();
    assert_eq!(core.caches.epochs(), epochs, "no `process_epoch`");
    assert_eq!(post_state(&core, &block).slot, FIRST + 1);

    assert_eq!(epochs_as_before(&[9, 13], &block, FIRST + 2), 1);
}

/// A reorg at the boundary. The head at slot 15 has its state, and the first block of the epoch builds
/// on the block at slot 14. It imports from the post-state of its own parent, with its own epoch
/// transition, as with a core that had no state. It is the head then, and the state of the old head
/// goes: the block at slot 17 on the old head has its own epoch transition too.
#[test]
fn a_first_block_on_another_parent_does_not_take_the_state_of_the_head() {
    let slots = [9, 14, LAST];
    let chain = chain(&slots, Vec::new());
    let other = block_on(&chain, 14, FIRST);
    let late = block_on(&chain, LAST, FIRST + 1);
    let (deposits, _signals) = Deposits::new(&[]);
    let started = start(&chain, LAST, &deposits);
    started.made.recv_timeout(WAIT).expect("the task ends");
    clock_at(&started.millis, FIRST);
    started.running.import(&other);
    clock_at(&started.millis, FIRST + 1);
    started.running.import(&late);
    let (core, _runtime) = started.running.stop();
    post_state(&core, &other);
    post_state(&core, &late);
    assert_eq!(core.head().block_root, late.message.tree_hash_root());
    assert_eq!(core.epoch_start.len(), 0, "the state of the old head");
    let epochs = core.caches.epochs() - started.epochs;
    assert_eq!(epochs, 2, "each block has its own `process_epoch`");

    assert_eq!(epochs_as_before(&slots, &other, FIRST + 1), 1);
}

/// The number of deposit verdicts on the disk of `chain`.
fn stored_verdicts(chain: &Driven) -> usize {
    let txn = txn::begin(&chain.env).unwrap();
    let table = txn.open_table(Some(DEPOSIT_VERDICTS)).unwrap();
    let mut cursor = txn.cursor(&table).unwrap();
    let rows = cursor.iter::<Vec<u8>, Vec<u8>>().count();
    rows
}

/// The start of epoch 2 takes a deposit of a new key, and the core has no verdict for it. The task
/// asks cl-verify before its transition, and the core keeps the verdict: the import of the first
/// block asks for nothing, runs no epoch transition, and stores the verdict as an import that asked.
#[test]
fn the_task_asks_for_the_deposit_verdicts_and_the_import_stores_them() {
    let chain = chain(&[9, LAST], vec![deposit()]);
    forget_verdicts(&chain);
    let block = block_on(&chain, LAST, FIRST);
    let (deposits, _signals) = Deposits::new(&[Step::Valid]);
    assert_eq!(stored_verdicts(&chain), 0);
    let started = start(&chain, LAST, &deposits);
    started.made.recv_timeout(WAIT).expect("the task ends");
    clock_at(&started.millis, FIRST);
    started.running.import(&block);
    let (core, _runtime) = started.running.stop();
    assert_eq!(deposits.calls(), 1, "the call of the task");
    assert_eq!(core.caches.epochs(), started.epochs, "no `process_epoch`");
    let state = post_state(&core, &block);
    assert_eq!(state.validators.len(), VALIDATORS + 1, "epoch 2 takes it");
    assert_eq!(stored_verdicts(&chain), 1, "with the block");
}

/// cl-verify gives the task no verdict: there is no state, and no second task. The import of the
/// first block asks for the verdict itself and runs its own epoch transition, as before.
#[test]
fn without_a_deposit_verdict_there_is_no_state_and_the_import_works_as_before() {
    let chain = chain(&[9, LAST], vec![deposit()]);
    forget_verdicts(&chain);
    let block = block_on(&chain, LAST, FIRST);
    let (deposits, _signals) = Deposits::new(&[Step::NoVerdict, Step::Valid]);
    let started = start(&chain, LAST, &deposits);
    started.made.recv_timeout(WAIT).expect("the task ends");
    clock_at(&started.millis, FIRST);
    started.running.import(&block);
    let (core, _runtime) = started.running.stop();
    assert_eq!(deposits.calls(), 2, "the task, then the import");
    assert_eq!(core.caches.epochs(), started.epochs + 1);
    let state = post_state(&core, &block);
    assert_eq!(state.validators.len(), VALIDATORS + 1);
    assert!(started.made.try_recv().is_err(), "one task");
}

/// The first block comes while the task still waits for cl-verify. The core does not wait for the
/// task: the import asks for the verdict itself and runs its own epoch transition. The state of the
/// task comes after it, for a block that is not the head any more, and goes.
#[test]
fn a_block_that_comes_before_the_state_is_ready_imports_as_before() {
    let chain = chain(&[9, LAST], vec![deposit()]);
    forget_verdicts(&chain);
    let block = block_on(&chain, LAST, FIRST);
    let (deposits, signals) = Deposits::new(&[Step::Held, Step::Valid]);
    let started = start(&chain, LAST, &deposits);
    signals
        .started
        .recv_timeout(WAIT)
        .expect("the call of the task");
    clock_at(&started.millis, FIRST);
    started.running.import(&block);
    assert!(started.made.try_recv().is_err(), "the task still waits");

    deposits.open.send_replace(true);
    started.made.recv_timeout(WAIT).expect("the task ends");
    // A block that the core has gives it a turn, which takes the result in.
    started.running.serve(&block);
    started.running.serve(&block);
    let (core, _runtime) = started.running.stop();
    assert_eq!(deposits.calls(), 2, "the task, then the import");
    assert_eq!(core.caches.epochs(), started.epochs + 1);
    post_state(&core, &block);
    assert_eq!(core.epoch_start.len(), 0, "the state of the old head");
    assert!(core.epoch_start.wants(root_at(&core.store, LAST), 2));
}

/// A block of the last slot comes late, after the task for the head before it started. That task is
/// told: it ends with no slot loop and no result. Its end gives the core a turn with no item, and
/// the task for the new head starts in it. The first block of the epoch imports from that state.
#[test]
fn a_late_block_of_the_last_slot_gets_its_task_when_the_first_one_ended() {
    let chain = chain(&[9, 14], vec![deposit()]);
    forget_verdicts(&chain);
    let late = block_on(&chain, 14, LAST);
    let (deposits, signals) = Deposits::new(&[Step::Held, Step::Valid]);
    let (mut core, millis) = restarted(&chain, LAST, &deposits);
    let made = core.watch_epoch_start_for_test();
    let epochs = core.caches.epochs();
    // The fixed time of slot 15 is over: the head at slot 14 gets a task.
    millis.fetch_add(due_ms(core.config.slot_duration_ms()), Ordering::Relaxed);
    let running = Running::start(core);
    signals
        .started
        .recv_timeout(WAIT)
        .expect("the call of the task");
    running.import(&late);
    // A block that the core has gives it a turn, which tells the task.
    running.serve(&late);
    deposits.open.send_replace(true);
    made.recv_timeout(WAIT).expect("the first task ends");
    made.recv_timeout(WAIT).expect("the task of the new head");

    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let (core, _tasks) = running.stop();
    assert_eq!(deposits.calls(), 2, "one call of each task");
    let state = core
        .store
        .block_state(late.message.tree_hash_root())
        .unwrap();
    let hash = state.latest_block_hash;
    let first = produce(state, FIRST, &config, hash, false).0;
    let running = Running::start(core);
    clock_at(&millis, FIRST);
    running.import(&first);
    let (core, _runtime) = running.stop();
    assert_eq!(core.caches.epochs(), epochs, "no `process_epoch`");
    assert_eq!(post_state(&core, &first).validators.len(), VALIDATORS + 1);
}

/// The end of the task is an event of the core, so the core gets a turn for the next task with no
/// item and no slot start. A task that runs is no event.
#[tokio::test]
async fn the_end_of_the_task_gives_the_core_a_turn() {
    let (_sender, mut items) = queue::<Spec>(1);
    let (_landed, mut landing) = mpsc::channel(1);
    let (_rebuilt, mut rebuilds) = mpsc::channel(1);
    let far = Instant::now() + Duration::from_secs(3600);
    let (task, mut end) = oneshot::channel::<()>();
    let mut task = Some(task);
    for ended in [false, true] {
        if ended {
            drop(task.take());
        }
        let (mut retry, mut freed, mut statuses) = (VecDeque::new(), VecDeque::new(), None);
        let mut waits = Waits {
            paused: None,
            retry: &mut retry,
            freed: &mut freed,
            kept: None,
            item_first: false,
            confirm: false,
            statuses: &mut statuses,
            parts: PartsTurn::No,
            judged: None,
            epoch_start: Some(&mut end),
        };
        let next = next_event(
            &mut landing,
            &mut rebuilds,
            &mut waits,
            &mut items,
            true,
            far,
            false,
        );
        let event = tokio::select! {
            biased;
            event = next => event,
            () = ready(()) => None,
        };
        assert_eq!(matches!(event, Some(Event::EpochStart)), ended);
    }
}
