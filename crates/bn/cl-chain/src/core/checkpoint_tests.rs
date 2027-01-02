//! The state of a justified checkpoint that needs a deposit verdict which no import of this process
//! asked for (see [Checkpoint states](super#checkpoint-states)).
//!
//! The chain: slot 16, the first slot of epoch 2, is empty, and the anchor has a pending deposit of a
//! new key that the start of epoch 2 takes. So the state of the checkpoint of epoch 2 is the post-state
//! of the block at slot 15 after that epoch start, which reads the verdict of the deposit. The block
//! at slot 17 asked for it, and its import stored it. Then the core starts again. The blocks after
//! the restart are inside epoch 2 and cross no epoch start, so none of them asks. The block at slot 22
//! has the votes of six of the eight slots of the epoch, and justifies it.
//!
//! No test waits for a time: each waits for a signal of the fake cl-verify or of the core.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::core::queue;
use crate::import::block::PermitAll;
use crate::persist::durable::FileSet;
use crate::persist::verdict_frame::{
    advanced, arm_with, chained, clock_at, drive_with_deposits, import_voting, produce, root_at,
    Driven, VALIDATORS,
};
use crate::testing::Spec;
use crate::verify::deposits::DepositVerdictsFuture;
use consensus_types::common::PendingDeposit;
use network_config::Network;
use state_transition::SignatureSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use store_schema::tables::DEPOSIT_VERDICTS;
use store_schema::txn::{self, Update};

/// The justified epoch, and the slot of the block of its checkpoint: the last one of epoch 1.
const EPOCH: u64 = 2;
const CHECKPOINT: u64 = 15;
/// The slot of the block that justifies the epoch.
const JUSTIFIES: u64 = 22;
/// A slot of the wall clock in a later epoch: a block of epoch 2 justifies with its own votes then.
const LATER: u64 = 60;
/// The most time that a signal takes. A test that passes does not wait that long.
pub(super) const WAIT: Duration = Duration::from_secs(30);
/// The deadline of a call of cl-verify: no call of a test ends by it.
const DEADLINE: Duration = Duration::from_secs(3600);
/// More than the churn of one epoch (128 ETH), so the start of epoch 1 leaves the deposit in the
/// queue and the start of epoch 2 takes it.
const DEPOSIT: u64 = 192_000_000_000;

struct AlwaysValid;

impl BlsVerifier for AlwaysValid {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        BlsOutcome::Valid
    }
}

/// What the fake cl-verify does with one call for deposits.
#[derive(Clone, Copy)]
pub(super) enum Step {
    NoVerdict,
    Panic,
    /// Waits until the test opens it, and is VALID then.
    Held,
    Valid,
}

/// A cl-verify that takes one [`Step`] for each call for deposits. It has no more calls than steps.
pub(super) struct Deposits {
    steps: Vec<Step>,
    calls: AtomicUsize,
    pub(super) open: watch::Sender<bool>,
    started: Sender<()>,
    dropped: Sender<()>,
}

/// Told of the start of each call, and of each call that ends before its answer.
pub(super) struct Signals {
    pub(super) started: Receiver<()>,
    pub(super) dropped: Receiver<()>,
}

/// Tells of a call whose future is dropped before it answers.
struct Unanswered(Option<Sender<()>>);

impl Unanswered {
    fn answered(mut self) {
        self.0 = None;
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(dropped) = self.0.take() {
            let _ = dropped.send(());
        }
    }
}

impl Deposits {
    pub(super) fn new(steps: &[Step]) -> (Arc<Self>, Signals) {
        let ((started, starts), (dropped, drops)) = (channel(), channel());
        let deposits = Self {
            steps: steps.to_vec(),
            calls: AtomicUsize::new(0),
            open: watch::Sender::new(false),
            started,
            dropped,
        };
        let signals = Signals {
            started: starts,
            dropped: drops,
        };
        (Arc::new(deposits), signals)
    }

    pub(super) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DepositVerifier for Deposits {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let step = *self.steps.get(call).expect("a call for deposits too many");
        let mut open = self.open.subscribe();
        let unanswered = Unanswered(Some(self.dropped.clone()));
        let _ = self.started.send(());
        Box::pin(async move {
            let answer = match step {
                Step::NoVerdict => BlsOutcome::NoVerdict("cl-verify is away".into()),
                Step::Panic => panic!("the call for deposits fails"),
                Step::Held => {
                    let _ = open.wait_for(|open| *open).await;
                    BlsOutcome::Valid
                }
                Step::Valid => BlsOutcome::Valid,
            };
            unanswered.answered();
            vec![answer; sets.len()]
        })
    }
}

/// A deposit of the G1 generator: a key that passes `KeyValidate` and that no validator has. Its
/// signature decodes, so only cl-verify can judge it.
pub(super) fn deposit() -> PendingDeposit {
    let key = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
               6c55e83ff97a1aeffb3af00adb22c6bb";
    PendingDeposit {
        pubkey: hex::decode(key).unwrap().try_into().unwrap(),
        withdrawal_credentials: Root::ZERO,
        amount: DEPOSIT,
        signature: crypto_bls::G2_POINT_AT_INFINITY,
        slot: 0,
    }
}

/// The chain on disk with blocks at the slots 9, 15, 17 and 18, and the blocks of the slots 19 to 23
/// with the votes of the slot before each. The first of them builds on the payload of the block at
/// slot 18, which is verified. The others build on a parent without a payload, so the chain has one
/// branch and its head needs no vote.
fn chain() -> (Driven, Vec<SignedBeaconBlock<Spec>>) {
    let spec = chained(&[9, CHECKPOINT], false, None);
    let chain = drive_with_deposits(vec![deposit()], spec, |core, millis, _| {
        import_voting(core, millis, 17);
        import_voting(core, millis, 18);
    });
    let validators = |slot| {
        let state = chain.live.block_state(root_at(&chain.live, slot));
        state.unwrap().validators.len()
    };
    assert_eq!(validators(CHECKPOINT), VALIDATORS, "the deposit waits");
    assert_eq!(validators(17), VALIDATORS + 1, "epoch 2 takes it");
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let tip = root_at(&chain.live, 18);
    let mut state = chain.live.block_state(tip).unwrap().clone();
    let mut parent_hash = state.latest_execution_payload_bid.block_hash;
    let blocks = (19..=JUSTIFIES + 1).map(|slot| {
        let (block, post) = produce(&state, slot, &config, parent_hash, true);
        state = post;
        parent_hash = state.latest_block_hash;
        block
    });
    (chain, blocks.collect())
}

/// Takes the stored deposit verdicts off the disk of `chain`: a store whose imports stored none for
/// that epoch start, as one whose anchor is the block before it.
pub(super) fn forget_verdicts(chain: &Driven) {
    let txn = txn::begin(&chain.env).unwrap();
    let table = txn.open_table(Some(DEPOSIT_VERDICTS)).unwrap();
    let mut cursor = txn.cursor(&table).unwrap();
    let rows = cursor.iter::<Vec<u8>, Vec<u8>>();
    let keys: Vec<Vec<u8>> = rows.map(|row| row.unwrap().0).collect();
    drop(cursor);
    assert!(!keys.is_empty(), "the import at slot 17 stored the verdict");
    for key in keys {
        txn.del(&table, &key, None).unwrap();
    }
    txn::commit(txn, Update::Carry).unwrap();
}

/// The core of a new process on `chain`, at the start of the slot `wall` of the wall clock, with
/// `deposits` as its cl-verify for deposits.
pub(super) fn restarted(
    chain: &Driven,
    wall: u64,
    deposits: &Arc<Deposits>,
) -> (ChainCore<Spec>, Arc<AtomicU64>) {
    let millis = Arc::new(AtomicU64::new(0));
    clock_at(&millis, wall);
    let files = FileSet::open(chain.dir.path()).unwrap();
    let core = arm_with(chain, files, Arc::clone(&millis), Arc::new(|| ())).unwrap();
    assert_eq!(core.store.justified_checkpoint().epoch, 0);
    let verifier = Arc::clone(deposits) as Arc<dyn DepositVerifier>;
    let core = core
        .with_payload_gate(PermitAll)
        .with_verify_timeout(DEADLINE)
        .with_deposit_verifier(verifier);
    (core, millis)
}

/// The running core, and how a test gives it blocks.
pub(super) struct Running {
    runtime: tokio::runtime::Runtime,
    sender: CoreSender<Spec>,
    writer: JoinHandle<ChainCore<Spec>>,
}

impl Running {
    pub(super) fn start(core: ChainCore<Spec>) -> Self {
        let (sender, items) = queue::<Spec>(8);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let writer = core
            .spawn(items, Arc::new(AlwaysValid), runtime.handle().clone())
            .unwrap();
        Self {
            runtime,
            sender,
            writer,
        }
    }

    /// The answer of the core to `block`. The turn of a block is over, with the call that it starts
    /// at its end, when the answer to a later block is here.
    pub(super) fn serve(&self, block: &SignedBeaconBlock<Spec>) -> Served {
        let answer = self.sender.import(block.clone()).unwrap();
        self.runtime.block_on(answer).unwrap()
    }

    /// Imports `block`, which must commit.
    pub(super) fn import(&self, block: &SignedBeaconBlock<Spec>) {
        let slot = block.message.slot;
        let served = self.serve(block);
        let is_committed = matches!(served.outcome, Outcome::Committed { .. });
        assert!(is_committed, "slot {slot}: {:?}", served.outcome);
    }

    /// The core, once it stopped, and the runtime of its calls, which still runs.
    pub(super) fn stop(self) -> (ChainCore<Spec>, tokio::runtime::Runtime) {
        drop(self.sender);
        let (stopped, stops) = channel();
        let writer = self.writer;
        let joined = std::thread::spawn(move || {
            let core = writer.join();
            let _ = stopped.send(());
            core
        });
        stops.recv_timeout(WAIT).expect("the core stops");
        let core = joined.join().unwrap().unwrap();
        (core, self.runtime)
    }
}

/// The justified checkpoint is the one of epoch 2 with the block at slot 15, its state is the one of
/// the spec, and the head is the block at `head`.
fn assert_justified(chain: &Driven, core: &ChainCore<Spec>, head: u64) {
    let store = &core.store;
    let root = root_at(store, CHECKPOINT);
    let epoch = EPOCH;
    assert_eq!(*store.justified_checkpoint(), Checkpoint { epoch, root });
    let state = store.checkpoint_state(store.justified_checkpoint());
    let mut state = state.expect("the justified state").clone();
    let mut want = advanced(chain.live.block_state(root).unwrap(), EPOCH * 8);
    assert_eq!(want.validators.len(), VALIDATORS + 1);
    assert_eq!(
        state_transition::state_root(&mut state).unwrap(),
        state_transition::state_root(&mut want).unwrap()
    );
    assert_eq!(core.head().slot, head);
}

/// #2164. The wall clock is in a later epoch, so the block at slot 22 justifies its own epoch at its
/// import. No import of this process asked for the verdict of the deposit, and the disk has it from
/// the import of the block at slot 17: the core takes it from there, with no call of cl-verify, and
/// the next block commits.
#[test]
fn a_restart_inside_an_epoch_with_an_empty_first_slot_imports_past_its_justification() {
    let (chain, blocks) = chain();
    let (deposits, _signals) = Deposits::new(&[]);
    let (core, _) = restarted(&chain, LATER, &deposits);
    let running = Running::start(core);
    for block in &blocks {
        running.import(block);
    }
    let (core, _runtime) = running.stop();
    assert_justified(&chain, &core, JUSTIFIES + 1);
    assert_eq!(deposits.calls(), 0, "the disk has the verdict");
}

/// The wall clock is in epoch 2, so the block at slot 22 only pulls the justification up. The tick
/// of the start of epoch 3 makes the checkpoint the justified one, with no block, and the core makes
/// its state from the stored verdict.
#[test]
fn a_tick_that_justifies_an_epoch_with_an_empty_first_slot_keeps_its_state() {
    let (chain, blocks) = chain();
    let (deposits, _signals) = Deposits::new(&[]);
    let (core, millis) = restarted(&chain, JUSTIFIES + 1, &deposits);
    let running = Running::start(core);
    for block in blocks.iter().take_while(|b| b.message.slot <= JUSTIFIES) {
        running.import(block);
    }
    let (mut core, _runtime) = running.stop();
    assert_eq!(core.store.justified_checkpoint().epoch, 0);
    assert_eq!(core.store.unrealized_justified_checkpoint().epoch, EPOCH);
    clock_at(&millis, (EPOCH + 1) * 8);
    core.refresh();
    assert_justified(&chain, &core, JUSTIFIES);
    assert_eq!(deposits.calls(), 0, "the disk has the verdict");
}

/// The disk has no verdict, and cl-verify answers late. The core asks with no new block. The next
/// block does not wait for that call and sends no second one: it is IGNORE, and its answer asks for a
/// new try. With the verdict the head moves, and the block commits.
#[test]
fn without_a_stored_verdict_cl_verify_gives_it_and_no_import_waits_for_it() {
    let (chain, blocks) = chain();
    forget_verdicts(&chain);
    let (deposits, signals) = Deposits::new(&[Step::Held]);
    let (mut core, _) = restarted(&chain, LATER, &deposits);
    let landed = core.watch_landed_for_test();
    let running = Running::start(core);
    let (to_justified, next) = blocks.split_at(blocks.len() - 1);
    for block in to_justified {
        running.import(block);
    }
    signals.started.recv_timeout(WAIT).expect("the call");
    let served = running.serve(&next[0]);
    let is_ignored = matches!(served.outcome, Outcome::Ignored(_));
    assert!(is_ignored, "{:?}", served.outcome);
    assert!(served.try_again);

    deposits.open.send_replace(true);
    landed.recv_timeout(WAIT).expect("the answer");
    running.import(&next[0]);
    let (core, _runtime) = running.stop();
    assert_justified(&chain, &core, JUSTIFIES + 1);
    assert_eq!(deposits.calls(), 1);
}

/// cl-verify gives no verdict, then its call fails. The core asks one time in a slot of the wall
/// clock, and again in the next one, with no new block: a block that the core has gives it a turn.
#[test]
fn a_call_without_a_verdict_comes_again_in_the_next_slot_with_no_new_block() {
    let (chain, blocks) = chain();
    forget_verdicts(&chain);
    let (deposits, _signals) = Deposits::new(&[Step::NoVerdict, Step::Panic, Step::Valid]);
    let (mut core, millis) = restarted(&chain, LATER, &deposits);
    let landed = core.watch_landed_for_test();
    let running = Running::start(core);
    for block in blocks.iter().take_while(|b| b.message.slot <= JUSTIFIES) {
        running.import(block);
    }
    let slot_ms = ChainConfig::load(Network::Sepolia)
        .unwrap()
        .slot_duration_ms();
    let known = &blocks[0];
    for calls in 1..=2 {
        landed.recv_timeout(WAIT).expect("the end of a call");
        // The second answer is after the end of the first of these turns.
        running.serve(known);
        running.serve(known);
        assert_eq!(deposits.calls(), calls, "one call in a slot");
        millis.fetch_add(slot_ms, Ordering::Relaxed);
        running.serve(known);
    }
    landed.recv_timeout(WAIT).expect("the verdict");
    let (core, _runtime) = running.stop();
    assert_justified(&chain, &core, JUSTIFIES);
    assert_eq!(deposits.calls(), 3);
}

/// cl-verify does not answer. A core that stops does not wait for the call, and ends it.
#[test]
fn a_core_that_stops_ends_the_call_for_the_justified_state() {
    let (chain, blocks) = chain();
    forget_verdicts(&chain);
    let (deposits, signals) = Deposits::new(&[Step::Held]);
    let (core, _) = restarted(&chain, LATER, &deposits);
    let running = Running::start(core);
    for block in blocks.iter().take_while(|b| b.message.slot <= JUSTIFIES) {
        running.import(block);
    }
    signals.started.recv_timeout(WAIT).expect("the call");
    let (core, _runtime) = running.stop();
    signals.dropped.recv_timeout(WAIT).expect("the call ends");
    let justified = core.store.justified_checkpoint();
    assert_eq!(justified.epoch, EPOCH);
    assert!(core.store.checkpoint_state(justified).is_none());
}

/// The state of the justified checkpoint fails for another reason: its block has no state, and the
/// rebuild failed. A refresh in the same slot of the wall clock does not try again, also when it could
/// make the state now. A refresh in a later slot does.
#[test]
fn a_state_that_failed_for_another_reason_is_tried_again_in_a_later_slot() {
    let (chain, _) = chain();
    let (deposits, _signals) = Deposits::new(&[]);
    let (mut core, millis) = restarted(&chain, LATER, &deposits);
    let justified = core.store.justified_checkpoint().clone();
    fork_choice::testing::remove_checkpoint_state(&mut core.store, &justified);
    assert!(fork_choice::persist::evict_block_state(
        &mut core.store,
        justified.root
    ));
    core.rebuild_failed.insert(justified.root);
    core.refresh();
    assert!(core.store.checkpoint_state(&justified).is_none());

    core.rebuild_failed.clear();
    core.refresh();
    let state = core.store.checkpoint_state(&justified);
    assert!(state.is_none(), "no second try in the slot");
    clock_at(&millis, LATER + 1);
    core.refresh();
    assert!(core.store.checkpoint_state(&justified).is_some());
    assert_eq!(deposits.calls(), 0);
}
