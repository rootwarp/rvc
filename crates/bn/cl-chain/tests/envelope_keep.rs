//! An envelope that gossip accepted stays with the chain core until there is a verdict on it. A
//! gossip copy that comes later is IGNORE, so the core must not lose the one that it has.
//!
//! The EL is a scripted newPayload call that the test answers by hand. The Tokio clock holds still
//! (`freeze`), the test moves it, and the core has a clock that moves with it (`tokio_clock`).
//! Slots are 6 s long, and a newPayload call can be sent until 1.5 s before the next slot start.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{
    queue, BadEnvelope, ChainCore, CoreSender, Outcome, Served, MAX_BLOCK_CHECKS_PER_PEER,
    MAX_EARLY_AGE_SLOTS, MAX_IMPORT_TRIES, MAX_NEW_PAYLOAD_CALLS, MAX_PARKED_AGE_SLOTS,
};
use cl_chain::da::fetch::{is_near_head, until_payload_due, ColumnFetch, Fetcher, Inputs};
use cl_chain::da::sampling::DaStatus;
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::{ElVerdict, ExecutionStatus, Reason};
use cl_chain::fetch::envelopes::{
    import_envelope, lost_envelopes, Answer as FetchAnswer, AnswerEnd, EnvelopeFetch,
    EnvelopeQuery, GotEnvelope, SLOW_AFTER,
};
use cl_chain::fetch::{wanted_parents, BlocksQuery, ChainView, HeldBlock, ParentFetch};
use cl_chain::gossip::{Dispatch, LATE_WINDOW, VALIDATE_TIMEOUT};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier, UnixClock};
use cl_chain_columns::ColumnWriter;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::{
    DataColumnSidecar, ExecutionPayloadBid, ExecutionPayloadEnvelope, Transaction,
};
use consensus_types::primitives::{ColumnIndex, Hash32, Root};
use consensus_types::Minimal;
use el::{
    child_of, commit_all, empty_child, freeze, full_child, full_child_at, hash, payload_block,
    root, sealed, within_wall, Block, Envelope, Frozen, State, WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{PayloadType, Verdict as Wire};
use ethswarm_proto::engine::EngineErrorKind;
use ethswarm_proto::verify::KzgCellProof;
use fork_choice::{DataAvailability, DataAvailabilityCheck};
use network_config::ChainConfig;
use prometheus_client::registry::Registry;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{
    envelope_of, export_block, fixture, fixture_on, slot_start, tokio_clock, Answer, FakeVerify,
    Fixture, HoldCore, QUEUE,
};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

/// The time of a slot.
const SLOT: Duration = Duration::from_secs(6);

/// 1 s into a slot: a newPayload call has the time.
const EARLY: Duration = Duration::from_secs(1);

/// 4.6 s into a slot: cl-engine cannot send a newPayload call before the next slot start.
const LATE: Duration = Duration::from_millis(4_600);

/// A newPayload call that reached the EL: its payload hash, and where its verdict goes.
struct Call {
    hash: Hash32,
    verdict: oneshot::Sender<ElVerdict>,
    /// Set once the task of the call has the verdict. In that poll it also goes to the core.
    taken: Arc<AtomicBool>,
}

impl Call {
    /// Answers the call. The core gets `verdict` before each item that the test sends later.
    async fn answer(self, verdict: ElVerdict) {
        self.verdict.send(verdict).expect("the call must be out");
        let wall = std::time::Instant::now();
        while !self.taken.load(Ordering::SeqCst) {
            assert!(wall.elapsed() < WALL_LIMIT, "the call takes its answer");
            tokio::task::yield_now().await;
        }
    }
}

/// An EL that the test answers by hand.
struct Scripted(mpsc::UnboundedSender<Call>);

impl NewPayload<Minimal> for Scripted {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        let (verdict, answer) = oneshot::channel();
        let taken = Arc::new(AtomicBool::new(false));
        let _ = self.0.send(Call {
            hash: envelope.payload.block_hash,
            verdict,
            taken: Arc::clone(&taken),
        });
        Box::pin(async move {
            match answer.await {
                Ok(verdict) => {
                    taken.store(true, Ordering::SeqCst);
                    verdict
                }
                Err(_) => std::future::pending().await,
            }
        })
    }
}

/// The roots whose data is available.
#[derive(Clone, Default)]
struct Open(Arc<Mutex<HashSet<Root>>>);

impl Open {
    fn open(&self, block: &Block) {
        self.0.lock().unwrap().insert(root(block));
    }

    fn close(&self, block: &Block) {
        self.0.lock().unwrap().remove(&root(block));
    }
}

impl DataAvailabilityCheck for Open {
    fn is_data_available(&self, root: Root) -> DataAvailability {
        if self.0.lock().unwrap().contains(&root) {
            DataAvailability::Available
        } else {
            DataAvailability::Unavailable
        }
    }
}

/// A running core, its gossip, and the calls of its EL.
struct Live {
    sender: CoreSender<Minimal>,
    dispatch: Dispatch<Minimal, FakeVerify>,
    calls: mpsc::UnboundedReceiver<Call>,
    data: Open,
    verify: Arc<FakeVerify>,
    config: ChainConfig,
    writer: std::thread::JoinHandle<ChainCore<Minimal>>,
    _frozen: Frozen,
}

impl Live {
    /// A core `into` slot 1 with `blocks` committed and their data available.
    async fn start(f: Fixture, blocks: &[&Block], into: Duration) -> Self {
        Self::start_with(f, blocks, into, |core| core).await
    }

    async fn start_with(
        f: Fixture,
        blocks: &[&Block],
        into: Duration,
        edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
    ) -> Self {
        Self::start_verified(f, blocks, into, vec![Answer::Valid], edit).await
    }

    /// [`Self::start_with`], with the answers of cl-verify once the blocks are committed.
    async fn start_verified(
        f: Fixture,
        blocks: &[&Block],
        into: Duration,
        answers: Vec<Answer>,
        edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
    ) -> Self {
        let (genesis, slot_1) = (slot_start(&f, 0), slot_start(&f, 1));
        let Fixture { core, config, .. } = f;
        let verify = FakeVerify::new(Answer::Valid);
        let core = core.with_clock(tokio_clock(slot_1 + into.as_millis()));
        let core = commit_all(core, blocks, &verify).await;
        let verify = FakeVerify::answers(answers);
        let frozen = freeze();
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let data = Open::default();
        for block in blocks {
            data.open(block);
        }
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
        let wall = tokio_clock(slot_1 + into.as_millis());
        let genesis = u64::try_from(genesis).unwrap();
        let dispatch = dispatch.with_late_checks(genesis, config.slot_duration_ms(), wall);
        let core = edit(
            core.with_data_availability(data.clone())
                .with_engine(Scripted(calls_tx)),
        );
        let writer = core
            .spawn(queue, Arc::clone(&verify), Handle::current())
            .unwrap();
        Self {
            sender,
            dispatch,
            calls,
            data,
            verify,
            config,
            writer,
            _frozen: frozen,
        }
    }

    /// The gossip verdict on `envelope`, from a peer of its own.
    async fn judge(&self, envelope: &Envelope) -> (Wire, String) {
        let peer = envelope.message.beacon_block_root.to_string();
        self.judge_from(envelope, &peer).await
    }

    /// The gossip verdict on `envelope`, which `peer` sent.
    async fn judge_from(&self, envelope: &Envelope, peer: &str) -> (Wire, String) {
        let message = pb::GossipMessage {
            topic: pb::Topic::ExecutionPayload as i32,
            payload: Some(ethswarm_proto::common::Envelope {
                slot: envelope.message.payload.slot_number,
                payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
                ssz: envelope.as_ssz_bytes(),
                ..Default::default()
            }),
            propagation_source: Some(ethswarm_proto::common::PeerId {
                id: peer.to_owned(),
            }),
            ..Default::default()
        };
        within_wall(self.dispatch.verdict(message), WALL_LIMIT)
            .await
            .expect("gossip must answer")
    }

    /// The gossip message of `block`, which `peer` sent.
    fn block_message(block: &Block, peer: &str) -> pb::GossipMessage {
        pb::GossipMessage {
            topic: pb::Topic::BeaconBlock as i32,
            payload: Some(ethswarm_proto::common::Envelope {
                slot: block.message.slot,
                payload_type: PayloadType::SignedBeaconBlock as i32,
                ssz: block.as_ssz_bytes(),
                ..Default::default()
            }),
            propagation_source: Some(ethswarm_proto::common::PeerId {
                id: peer.to_owned(),
            }),
            ..Default::default()
        }
    }

    /// The gossip verdict on `block`.
    async fn judge_block(&self, block: &Block) -> (Wire, String) {
        let message = Self::block_message(block, "");
        within_wall(self.dispatch.verdict(message), WALL_LIMIT)
            .await
            .expect("gossip must answer")
    }

    /// The gossip verdict on `block` from `peer`, on a task of its own.
    fn spawn_block(&self, block: &Block, peer: &str) -> tokio::task::JoinHandle<(Wire, String)> {
        let (dispatch, message) = (self.dispatch.clone(), Self::block_message(block, peer));
        tokio::spawn(async move { dispatch.verdict(message).await })
    }

    /// Gossip accepts the envelope of `block`.
    async fn accept(&self, (block, post): &(Block, State)) {
        let (wire, why) = self.judge(&envelope_of(block, post, &self.config)).await;
        assert_eq!(wire, Wire::Accept, "{why}");
    }

    /// The core serves each thing that is due now: a verdict, a slot start and an accepted envelope
    /// come before this item.
    async fn settle(&self) {
        for _ in 0..3 {
            let turn = self.sender.gossip().unwrap();
            within_wall(turn, WALL_LIMIT)
                .await
                .expect("the core must serve its queue")
                .unwrap();
        }
    }

    /// The next newPayload call.
    async fn call(&mut self) -> Call {
        within_wall(self.calls.recv(), WALL_LIMIT)
            .await
            .flatten()
            .expect("a newPayload call must reach the EL")
    }

    /// No newPayload call is due.
    async fn no_call(&mut self, why: &str) {
        self.settle().await;
        assert!(self.calls.try_recv().is_err(), "{why}");
    }

    /// Moves the clock by `time`.
    async fn advance(&self, time: Duration) {
        tokio::time::advance(time).await;
    }

    async fn stop(self) -> ChainCore<Minimal> {
        self.stop_with(Vec::new()).await
    }

    /// Stops the core, then ends `calls` without a verdict.
    async fn stop_with(self, calls: Vec<Call>) -> ChainCore<Minimal> {
        self.settle().await;
        let Self {
            sender,
            dispatch,
            writer,
            ..
        } = self;
        drop((sender, dispatch));
        for call in calls {
            call.answer(NO_VERDICT).await;
        }
        let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
        within_wall(join, WALL_LIMIT)
            .await
            .expect("the core must stop")
            .unwrap()
    }
}

/// `envelope` with one transaction that brings it to `bytes` of SSZ.
fn sized(mut envelope: Envelope, bytes: usize) -> Envelope {
    let with = |len: usize| {
        ProgressiveVariableList::new(vec![Transaction::new(vec![7; len]).unwrap()]).unwrap()
    };
    envelope.message.payload.transactions = with(0);
    let rest = bytes - envelope.ssz_bytes_len();
    envelope.message.payload.transactions = with(rest);
    assert_eq!(envelope.ssz_bytes_len(), bytes);
    envelope
}

/// The envelopes that the core told its lost hook.
#[derive(Clone, Default)]
struct Lost(Arc<Mutex<Vec<(Root, u64)>>>);

impl Lost {
    fn hook(&self) -> impl Fn(Root, u64) + Send + 'static {
        let lost = Arc::clone(&self.0);
        move |root, slot| lost.lock().unwrap().push((root, slot))
    }

    fn told(&self) -> Vec<(Root, u64)> {
        self.0.lock().unwrap().clone()
    }
}

const NO_VERDICT: ElVerdict = ElVerdict::NotVerified(Reason::Timeout);

/// An envelope that comes too late in the slot for its newPayload call is ACCEPT, and its call
/// starts at the next slot start.
#[tokio::test(start_paused = true)]
async fn an_envelope_accepted_too_late_for_its_call_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let p = payload_block(&f, 0x51, 1);
    let mut live = Live::start(f, &[&p.0], LATE).await;
    live.accept(&p).await;
    live.no_call("the EL cannot get the call before the next slot start")
        .await;
    live.advance(SLOT - LATE - Duration::from_millis(1)).await;
    live.no_call("1 ms before the slot start").await;
    live.advance(Duration::from_millis(1)).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x51));
    call.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// An answer of the EL that is no verdict loses no accepted envelope: the core tries it again at the
/// next slot start, and not before.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_with_no_verdict_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let p = payload_block(&f, 0x52, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    live.call().await.answer(NO_VERDICT).await;
    live.no_call("no second call in the same slot").await;
    live.sender.notify_data();
    live.no_call("a data wake is no slot start").await;
    live.advance(SLOT).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// INVALID and INVALID_BLOCK_HASH are verdicts on the envelope: the core does not try it again.
#[tokio::test(start_paused = true)]
async fn an_envelope_that_the_el_refused_is_not_tried_again() {
    let f = fixture();
    let blocks = [
        payload_block(&f, 0x53, 1),
        payload_block(&f, 0x54, 2),
        payload_block(&f, 0x55, 3),
    ];
    let verdicts = [
        ElVerdict::Invalid {
            latest_valid_hash: Some(blocks[0].1.latest_block_hash),
        },
        ElVerdict::Invalid {
            latest_valid_hash: None,
        },
        ElVerdict::NotVerified(Reason::InvalidBlockHash),
    ];
    let mut live = Live::start(f, &blocks.each_ref().map(|(block, _)| block), EARLY).await;
    for (p, verdict) in blocks.iter().zip(verdicts) {
        live.accept(p).await;
        live.call().await.answer(verdict).await;
        live.settle().await;
    }
    live.advance(SLOT).await;
    live.no_call("the EL gave its verdict").await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert!(!core.execution_statuses().el_contradiction());
}

/// The data of a block can go back to not available while its newPayload call is out. The accepted
/// envelope then waits for the data again.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_whose_data_closes_during_its_call_waits_for_the_data() {
    let f = fixture();
    let p = payload_block(&f, 0x56, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    let call = live.call().await;
    live.data.close(&p.0);
    call.answer(ElVerdict::Valid).await;
    live.advance(SLOT).await;
    live.no_call("the data is not available").await;
    live.data.open(&p.0);
    live.sender.notify_data();
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
}

/// Two blocks can name one payload. The envelope of the second one comes while the newPayload call
/// of the first one is out: it waits for the end of that call, and then it has a call of its own.
#[tokio::test(start_paused = true)]
async fn an_envelope_waits_for_the_call_of_a_sibling_with_the_same_payload() {
    let f = fixture();
    let a = payload_block(&f, 0x61, 1);
    let b = payload_block(&f, 0x61, 2);
    assert_ne!(root(&a.0), root(&b.0));
    let mut live = Live::start(f, &[&a.0, &b.0], EARLY).await;
    live.accept(&a).await;
    let call = live.call().await;
    live.accept(&b).await;
    live.no_call("one call at a time for one payload").await;
    call.answer(ElVerdict::Valid).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&a.0)));
    assert!(core.payload_verified(&root(&b.0)));
    assert_eq!(core.parked_envelopes(), 0);
}

/// The caller of a direct import sends its envelope again, so the core does not keep it. A gossip
/// copy of the same envelope is ACCEPT while that call is out, and the core keeps that copy.
#[tokio::test(start_paused = true)]
async fn a_gossip_copy_outlives_the_failed_call_of_a_direct_import() {
    let f = fixture();
    let p = payload_block(&f, 0x62, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    let direct = live
        .sender
        .envelope(envelope_of(&p.0, &p.1, &live.config))
        .unwrap();
    let call = live.call().await;
    live.accept(&p).await;
    live.no_call("a call for the block is out").await;
    call.answer(NO_VERDICT).await;
    let served: Served = within_wall(direct, WALL_LIMIT).await.unwrap().unwrap();
    assert!(
        matches!(served.outcome, Outcome::Ignored(_)),
        "{:?}",
        served.outcome
    );
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
}

/// The permit of the decode of a direct import goes with its envelope: it is back after the verdict,
/// and not when the caller stops waiting.
#[tokio::test(start_paused = true)]
async fn the_decode_permit_stays_with_the_envelope_in_the_core() {
    let f = fixture();
    let p = payload_block(&f, 0x72, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    let decoding = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&decoding).try_acquire_owned().unwrap();
    let signed = envelope_of(&p.0, &p.1, &live.config);
    drop(live.sender.envelope_with(signed, Some(permit)).unwrap());
    let call = live.call().await;
    assert_eq!(decoding.available_permits(), 0);
    call.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(decoding.available_permits(), 1);
}

/// With each newPayload call out, an accepted envelope waits for the next slot start.
#[tokio::test(start_paused = true)]
async fn an_accepted_envelope_past_the_cap_on_calls_is_tried_at_the_next_slot_start() {
    let f = fixture();
    let cap = u8::try_from(MAX_NEW_PAYLOAD_CALLS).unwrap();
    let blocks: Vec<_> = (0..=cap)
        .map(|i| payload_block(&f, 0x70 + i, i + 1))
        .collect();
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let mut live = Live::start(f, &refs, EARLY).await;
    let (over, out) = blocks.split_last().unwrap();
    let mut calls = Vec::new();
    // Gossip takes 16 envelopes of one slot.
    for (block, post) in out {
        let signed = envelope_of(block, post, &live.config);
        drop(live.sender.envelope(signed).unwrap());
        calls.push(live.call().await);
    }
    live.accept(over).await;
    live.no_call("each call is out").await;
    for call in calls {
        call.answer(ElVerdict::Valid).await;
    }
    live.no_call("not before the next slot start").await;
    live.advance(SLOT).await;
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&over.0)));
}

/// The largest envelope that gossip can carry waits for its data, as a small one does.
#[tokio::test(start_paused = true)]
async fn an_envelope_of_max_payload_size_waits_for_its_data() {
    let f = fixture();
    let p = payload_block(&f, 0x71, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.data.close(&p.0);
    let largest = sized(envelope_of(&p.0, &p.1, &live.config), MAX_PAYLOAD_SIZE);
    let (wire, why) = live.judge(&largest).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    live.no_call("the data is not available").await;
    live.data.open(&p.0);
    live.sender.notify_data();
    live.call().await.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
    assert_eq!(
        core.execution_statuses().status(&hash(0x71)),
        Some(ExecutionStatus::Valid)
    );
    assert_eq!(core.envelope_park_dropped(), 0);
}

/// A core whose senders are gone does not stay up to try an envelope again.
#[tokio::test(start_paused = true)]
async fn a_core_that_stops_does_not_try_an_envelope_again() {
    let f = fixture();
    let p = payload_block(&f, 0x57, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    live.accept(&p).await;
    let call = live.call().await;
    live.settle().await;
    let Live {
        sender,
        dispatch,
        mut calls,
        writer,
        _frozen,
        ..
    } = live;
    drop((sender, dispatch));
    call.answer(NO_VERDICT).await;
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = within_wall(join, WALL_LIMIT)
        .await
        .expect("the core must stop")
        .unwrap();
    assert!(calls.try_recv().is_err(), "no second call");
    assert_eq!(core.parked_envelopes(), 1);
}

/// The same while an import waits for cl-verify: the slot start that ends it starts no call.
#[tokio::test(start_paused = true)]
async fn a_core_that_stops_in_a_pause_does_not_try_an_envelope_again() {
    let f = fixture();
    let p = payload_block(&f, 0x58, 1);
    let block = payload_block(&f, 0x59, 2).0;
    let answers = vec![Answer::Valid, Answer::Held];
    let mut live = Live::start_verified(f, &[&p.0], EARLY, answers, |core| core).await;
    live.accept(&p).await;
    live.call().await.answer(NO_VERDICT).await;
    live.settle().await;
    let import = live.sender.import(block).unwrap();
    let paused = within_wall(live.verify.has_calls(2), WALL_LIMIT).await;
    paused.expect("the import must ask cl-verify");
    let Live {
        sender,
        dispatch,
        mut calls,
        writer,
        _frozen,
        ..
    } = live;
    drop((sender, dispatch));
    tokio::time::advance(SLOT).await;
    let join = tokio::task::spawn_blocking(move || writer.join().unwrap());
    let core = within_wall(join, WALL_LIMIT).await;
    let core = core.expect("the core must stop").unwrap();
    assert!(calls.try_recv().is_err(), "no second call");
    assert_eq!(core.parked_envelopes(), 1);
    let outcome = import.await.unwrap().outcome;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
}

/// After [`MAX_IMPORT_TRIES`] tries without a verdict the envelope is lost, and the hook gets its
/// block.
#[tokio::test(start_paused = true)]
async fn an_envelope_without_a_verdict_is_lost_after_the_last_try() {
    let f = fixture();
    let p = payload_block(&f, 0x58, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
    live.accept(&p).await;
    for _ in 1..MAX_IMPORT_TRIES {
        live.call().await.answer(NO_VERDICT).await;
        live.settle().await;
        live.advance(SLOT).await;
    }
    let last = live.call().await;
    assert_eq!(lost.told(), vec![]);
    last.answer(NO_VERDICT).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
    live.advance(SLOT).await;
    live.no_call("no try is left").await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert_eq!(lost.told().len(), 1, "told once");
}

/// A try that finds no time for its call counts too. With this wait, the send-by of each call is
/// past the next slot start, so no call starts.
#[tokio::test(start_paused = true)]
async fn a_try_that_starts_no_call_counts() {
    let f = fixture();
    let p = payload_block(&f, 0x5e, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0], EARLY, |core| {
        core.with_engine_timeout(SLOT * 3).with_lost_envelopes(hook)
    })
    .await;
    live.accept(&p).await;
    for _ in 1..MAX_IMPORT_TRIES {
        live.settle().await;
        assert_eq!(lost.told(), vec![]);
        live.advance(SLOT).await;
    }
    live.no_call("no call has the time").await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
}

/// A parked envelope whose payload a direct import verified has no use: the hook does not get it.
#[tokio::test(start_paused = true)]
async fn the_hook_does_not_get_an_envelope_with_a_verified_payload() {
    let f = fixture();
    let p = payload_block(&f, 0x5f, 1);
    let q = payload_block(&f, 0x60, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&p.0, &q.0], EARLY, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&p.0);
    live.data.close(&q.0);
    live.accept(&p).await;
    live.data.open(&p.0);
    let direct = envelope_of(&p.0, &p.1, &live.config);
    let direct = live.sender.envelope(direct).unwrap();
    live.call().await.answer(ElVerdict::Valid).await;
    let served: Served = within_wall(direct, WALL_LIMIT).await.unwrap().unwrap();
    assert!(matches!(served.outcome, Outcome::PayloadVerified { .. }));
    live.accept(&q).await;
    let core = live.stop().await;
    assert!(core.envelope_is_parked(&root(&q.0)));
    assert!(!core.envelope_is_parked(&root(&p.0)));
    assert_eq!(lost.told(), vec![]);
}

/// Two blocks with one parent: the block that is not the head, then the head.
async fn side_and_head(
    f: Fixture,
    [a, b]: [(Block, State); 2],
    edit: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
) -> (Live, [(Block, State); 2]) {
    let mut head = Root::ZERO;
    let live = Live::start_with(f, &[&a.0, &b.0], EARLY, |core| {
        head = core.head().block_root;
        edit(core)
    })
    .await;
    let blocks = if root(&a.0) == head { [b, a] } else { [a, b] };
    assert_eq!(root(&blocks[1].0), head);
    (live, blocks)
}

/// The hook gets an accepted envelope that the global cap of the park pushed out.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_the_park_pushed_out() {
    let f = fixture();
    let blocks = [payload_block(&f, 0x59, 1), payload_block(&f, 0x5a, 2)];
    let lost = Lost::default();
    let hook = lost.hook();
    let (live, [old, new]) = side_and_head(f, blocks, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&old.0);
    live.data.close(&new.0);
    live.accept(&old).await;
    live.accept(&new).await;
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&old.0), 1)]);
    assert!(core.envelope_is_parked(&root(&new.0)));
}

/// The envelope that the park pushed out comes back by root: the hook tells the fetch, and the fetch
/// gives the envelope to the core as a direct import.
#[tokio::test(start_paused = true)]
async fn a_lost_envelope_comes_back_from_a_peer() {
    let f = fixture();
    let blocks = [payload_block(&f, 0x5d, 1), payload_block(&f, 0x5e, 2)];
    let (roots, lost) = lost_envelopes();
    let (mut live, [old, new]) = side_and_head(f, blocks, |core| {
        core.with_park_cap(1).with_lost_envelopes(roots.hook())
    })
    .await;
    live.data.close(&old.0);
    live.data.close(&new.0);
    live.accept(&old).await;
    live.accept(&new).await;

    let wanted = root(&old.0);
    let ssz = envelope_of(&old.0, &old.1, &live.config).as_ssz_bytes();
    live.data.open(&old.0);
    let ask = move |query: EnvelopeQuery| {
        assert_eq!(query.roots, [wanted]);
        let chunk = GotEnvelope {
            digest: [1; 4],
            beacon_block_root: wanted,
            ssz: ssz.clone(),
        };
        async move {
            FetchAnswer::Chunks {
                peer: Some("p".into()),
                chunks: vec![chunk],
                end: AnswerEnd::Short,
            }
        }
    };
    let core = live.sender.clone();
    let import = move |envelope| {
        let core = core.clone();
        async move { import_envelope(&core, envelope).await }
    };
    let (_finality, finalized) = watch::channel(0);
    let available = HashMap::from([(wanted, DaStatus::Available)]);
    let (_statuses, data) = watch::channel(available);
    let fetch = EnvelopeFetch::new(Arc::new(|_| [1; 4]), data, &mut Registry::default());
    let driver = tokio::spawn(fetch.run(ask, import, lost, finalized));
    let call = live.call().await;
    assert_eq!(call.hash, old.1.latest_execution_payload_bid.block_hash);
    call.answer(ElVerdict::Valid).await;
    live.settle().await;
    driver.abort();
    let _ = driver.await;
    let core = live.stop().await;
    assert!(core.payload_verified(&wanted));
}

/// An envelope past the share of its proposer is IGNORE, and the hook gets it: gossipsub does not
/// bring a second copy soon. So it is for one that loses its place between its check and its
/// signature verdict.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_the_park_refuses() {
    for at_once in [false, true] {
        let f = fixture();
        let first = payload_block(&f, 0x5b, 1);
        let second = payload_block(&f, 0x5c, 2);
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_with(f, &[&first.0, &second.0], EARLY, |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        live.data.close(&first.0);
        live.data.close(&second.0);
        let [a, b] = [&first, &second].map(|(block, post)| {
            sized(
                envelope_of(block, post, &live.config),
                MAX_PAYLOAD_SIZE / 2 + 1,
            )
        });
        let (a, b) = if at_once {
            tokio::join!(live.judge(&a), live.judge(&b))
        } else {
            (live.judge(&a).await, live.judge(&b).await)
        };
        assert_eq!(a.0, Wire::Accept, "{}", a.1);
        assert_eq!(b.0, Wire::Ignore, "{}", b.1);
        assert!(b.1.contains("the envelope park is full"), "{}", b.1);
        let core = live.stop().await;
        assert_eq!(lost.told(), vec![(root(&second.0), 1)], "{at_once}");
        let builder = second.1.latest_execution_payload_bid.builder_index;
        assert!(!core
            .seen()
            .has_execution_payload_envelope(root(&second.0), builder));
    }
}

/// The hook gets an envelope that waited for its data past [`MAX_PARKED_AGE_SLOTS`].
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_envelope_that_is_past_its_age() {
    let f = fixture();
    let p = payload_block(&f, 0x5d, 1);
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
    live.data.close(&p.0);
    live.accept(&p).await;
    let slots = u32::try_from(MAX_PARKED_AGE_SLOTS).unwrap();
    live.advance(SLOT * slots).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![]);
    live.advance(SLOT).await;
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&p.0), 1)]);
    assert_eq!(core.parked_envelopes(), 0);
}

/// A data availability check that holds the core thread while the gate is closed (`true`).
struct Gated(Open, Arc<AtomicBool>);

impl DataAvailabilityCheck for Gated {
    fn is_data_available(&self, root: Root) -> DataAvailability {
        while self.1.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        self.0.is_data_available(root)
    }
}

/// Kept envelopes that are due at once take a turn each, and a turn of the queues comes after each
/// of them. So an item waits for one envelope, and an item that is always there stops no envelope.
#[tokio::test(start_paused = true)]
async fn kept_envelopes_and_queued_items_take_turns() {
    let f = fixture();
    let blocks = [1, 2, 3, 4].map(|n| payload_block(&f, 0x70 + n, n));
    let gate = Arc::new(AtomicBool::new(false));
    let (open, held) = (Open::default(), Arc::clone(&gate));
    for (block, _) in &blocks {
        open.open(block);
    }
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start_with(f, &refs, LATE, |core| {
        core.with_data_availability(Gated(open, held))
    })
    .await;
    for block in &blocks {
        live.accept(block).await;
    }
    live.no_call("too late in the slot").await;
    gate.store(true, Ordering::SeqCst);
    live.advance(SLOT - LATE).await;
    // The core is at the first envelope, or before it.
    let items = [(); 3].map(|()| live.sender.gossip().unwrap());
    gate.store(false, Ordering::SeqCst);
    let mut turns = Vec::new();
    for item in items {
        let served: Served = within_wall(item, WALL_LIMIT).await.unwrap().unwrap();
        turns.push(served.turn);
    }
    assert_eq!(
        [turns[1] - turns[0], turns[2] - turns[1]],
        [2, 2],
        "one envelope between two items: {turns:?}"
    );
    for _ in &blocks {
        live.call().await.answer(ElVerdict::Valid).await;
    }
    let core = live.stop().await;
    for (block, _) in &blocks {
        assert!(core.payload_verified(&root(block)));
    }
}

/// An error that the same envelope gets each time ends its tries. The hook gets the block: another
/// envelope of it can be valid.
#[tokio::test(start_paused = true)]
async fn an_error_that_cannot_change_ends_the_tries() {
    for (n, kind) in [
        (0x81, EngineErrorKind::InvalidParams),
        (0x82, EngineErrorKind::TooLargeRequest),
    ] {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let lost = Lost::default();
        let hook = lost.hook();
        let mut live =
            Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
        live.accept(&p).await;
        let error = ElVerdict::NotVerified(Reason::Engine(kind as i32));
        live.call().await.answer(error).await;
        live.settle().await;
        assert_eq!(lost.told(), vec![(root(&p.0), 1)], "{kind:?}");
        live.advance(SLOT).await;
        live.no_call("the same envelope gets the same error").await;
        assert_eq!(live.stop().await.parked_envelopes(), 0);
    }
}

/// A verdict on the envelope and not on the payload is told: another envelope of the block can have
/// the payload of the bid. A verdict on the payload is not told.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_an_envelope_that_is_not_the_payload_of_its_bid() {
    let f = fixture();
    let blocks = [0x83, 0x84, 0x85].map(|n| payload_block(&f, n, n));
    let valid = blocks[0].1.latest_block_hash;
    let verdicts = [
        ElVerdict::Invalid {
            latest_valid_hash: Some(valid),
        },
        ElVerdict::Invalid {
            latest_valid_hash: None,
        },
        ElVerdict::NotVerified(Reason::InvalidBlockHash),
    ];
    let lost = Lost::default();
    let hook = lost.hook();
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start_with(f, &refs, EARLY, |core| core.with_lost_envelopes(hook)).await;
    for (p, verdict) in blocks.iter().zip(verdicts) {
        live.accept(p).await;
        live.call().await.answer(verdict).await;
        live.settle().await;
    }
    let told = [(root(&blocks[1].0), 1), (root(&blocks[2].0), 1)];
    assert_eq!(lost.told(), told);
}

/// Gossip does not compare each field of the payload with the state, so it can accept an envelope that
/// the core refuses before the EL gets it. The hook gets the block, and a direct import brings the
/// envelope with the payload of the bid.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_an_envelope_that_the_core_refuses() {
    type Edit = fn(&mut Envelope);
    let edits: [(u8, Edit); 3] = [
        (0xa1, |envelope| envelope.message.payload.gas_limit += 1),
        (0xa2, |envelope| envelope.message.payload.timestamp += 1),
        (0xa3, |envelope| {
            envelope.message.payload.prev_randao = [0x77; 32].into();
        }),
    ];
    for (n, edit) in edits {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let lost = Lost::default();
        let hook = lost.hook();
        let mut live =
            Live::start_with(f, &[&p.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
        let good = envelope_of(&p.0, &p.1, &live.config);
        let mut other = good.clone();
        edit(&mut other);
        let (wire, why) = live.judge(&other).await;
        assert_eq!(wire, Wire::Accept, "{why}");
        live.settle().await;
        live.no_call("the payload is not the one of the bid").await;
        assert_eq!(lost.told(), vec![(root(&p.0), 1)], "{n:#x}");
        let reply = live.sender.envelope(good).unwrap();
        live.call().await.answer(ElVerdict::Valid).await;
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let block_root = root(&p.0);
        assert_eq!(served.outcome, Outcome::PayloadVerified { block_root });
    }
}

/// A caller can tell an envelope that the EL never takes from one that can come again later.
#[tokio::test(start_paused = true)]
async fn a_direct_import_gets_an_outcome_of_its_own_for_a_permanent_error() {
    let invalid_params = Reason::Engine(EngineErrorKind::InvalidParams as i32);
    for (n, reason, permanent) in [
        (0xa4, invalid_params, true),
        (0xa5, Reason::TooLarge, true),
        (0xa6, Reason::InvalidBlockHash, true),
        (0xa7, Reason::Timeout, false),
    ] {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let mut live = Live::start(f, &[&p.0], EARLY).await;
        let envelope = envelope_of(&p.0, &p.1, &live.config);
        let reply = live.sender.envelope(envelope).unwrap();
        let verdict = ElVerdict::NotVerified(reason);
        live.call().await.answer(verdict).await;
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let own = matches!(served.outcome, Outcome::EnvelopeNotTaken(_));
        assert_eq!(own, permanent, "{reason:?}: {:?}", served.outcome);
    }
}

/// A block builds on the payload of a block whose envelope never came. The hook gets that parent
/// once. It does not get one whose envelope the core keeps.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_parent_whose_payload_a_block_needs() {
    for kept in [false, true] {
        let f = fixture();
        let parent = payload_block(&f, 0xb1, 1);
        let children = [0xb2, 0xb3].map(|n| full_child(&f, &parent.0, &parent.1, n).0);
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_with(f, &[&parent.0], EARLY, |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        if kept {
            live.data.close(&parent.0);
            live.accept(&parent).await;
        }
        live.advance(SLOT).await;
        for child in &children {
            let reply = live.sender.import(child.clone()).unwrap();
            let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
            let parent_root = root(&parent.0);
            assert_eq!(
                served.outcome,
                Outcome::ParentPayloadUnverified {
                    parent_root,
                    parent_slot: 1
                }
            );
        }
        live.settle().await;
        let want = if kept {
            vec![]
        } else {
            vec![(root(&parent.0), 1)]
        };
        assert_eq!(lost.told(), want, "kept: {kept}");
        live.stop().await;
    }
}

/// So does a block of gossip, which is IGNORE and is not imported. A block whose signature is not valid
/// tells the hook nothing.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_the_parent_whose_payload_a_gossip_block_needs() {
    let cases = [
        (0xb4, Answer::Valid, Wire::Ignore),
        (0xb6, Answer::Invalid, Wire::Reject),
    ];
    for (n, signature, want) in cases {
        let f = fixture();
        let parent = payload_block(&f, n, 1);
        let child = full_child(&f, &parent.0, &parent.1, n + 1).0;
        let lost = Lost::default();
        let hook = lost.hook();
        let live = Live::start_verified(f, &[&parent.0], EARLY, vec![signature], |core| {
            core.with_lost_envelopes(hook)
        })
        .await;
        live.advance(SLOT).await;
        for _ in 0..2 {
            let (wire, why) = live.judge_block(&child).await;
            assert_eq!(wire, want, "{why}");
            live.settle().await;
        }
        let told = match want {
            Wire::Ignore => vec![(root(&parent.0), 1)],
            _ => vec![],
        };
        assert_eq!(lost.told(), told, "{want:?}");
        live.stop().await;
    }
}

/// The answer to a direct import says what is wrong: the signature, the contents of this envelope, or
/// the payload of the bid.
#[tokio::test(start_paused = true)]
async fn a_direct_import_says_what_is_wrong_with_the_envelope() {
    type Want = fn(&BadEnvelope) -> bool;
    let cases: [(u8, Answer, Option<bool>, Want); 3] = [
        (0xab, Answer::Invalid, None, |bad| {
            matches!(bad, BadEnvelope::Signature(_))
        }),
        (0xac, Answer::Valid, Some(false), |bad| {
            matches!(bad, BadEnvelope::Contents(_))
        }),
        (0xad, Answer::Valid, Some(true), |bad| {
            matches!(bad, BadEnvelope::Payload(_))
        }),
    ];
    for (n, signature, known_parent, want) in cases {
        let f = fixture();
        let p = payload_block(&f, n, 1);
        let mut live = Live::start_verified(f, &[&p.0], EARLY, vec![signature], |core| core).await;
        let envelope = envelope_of(&p.0, &p.1, &live.config);
        let reply = live.sender.envelope(envelope).unwrap();
        if let Some(known) = known_parent {
            let latest_valid_hash = known.then_some(p.1.latest_block_hash);
            let invalid = ElVerdict::Invalid { latest_valid_hash };
            live.call().await.answer(invalid).await;
        }
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        let Outcome::InvalidEnvelope(bad) = served.outcome else {
            panic!("{n:#x}: {:?}", served.outcome);
        };
        assert!(want(&bad), "{n:#x}: {bad:?}");
    }
}

/// Two envelopes of one builder that do not have room together.
fn two_large(live: &Live, [a, b]: [&(Block, State); 2]) -> [Envelope; 2] {
    [a, b].map(|(block, post)| {
        sized(
            envelope_of(block, post, &live.config),
            MAX_PAYLOAD_SIZE / 2 + 1,
        )
    })
}

/// The hook gets a block only for an envelope with a valid signature, and once. After that a copy
/// that has no room costs no signature check.
#[tokio::test(start_paused = true)]
async fn the_hook_gets_a_block_once_and_only_after_a_valid_signature() {
    let f = fixture();
    let first = payload_block(&f, 0x86, 1);
    let second = payload_block(&f, 0x87, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let answers = vec![
        Answer::Valid,
        Answer::Invalid,
        Answer::Invalid,
        Answer::Valid,
    ];
    let live = Live::start_verified(f, &[&first.0, &second.0], EARLY, answers, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&first.0);
    live.data.close(&second.0);
    let [a, b] = two_large(&live, [&first, &second]);
    let (wire, why) = live.judge(&a).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    for _ in 0..2 {
        let (wire, why) = live.judge(&b).await;
        assert_eq!(wire, Wire::Reject, "{why}");
        live.settle().await;
        assert_eq!(lost.told(), vec![], "the signature is not valid");
    }
    for _ in 0..3 {
        let (wire, why) = live.judge(&b).await;
        assert_eq!(wire, Wire::Ignore, "{why}");
        assert!(why.contains("the envelope park is full"), "{why}");
        live.settle().await;
        assert_eq!(lost.told(), vec![(root(&second.0), 1)]);
    }
    assert_eq!(live.verify.calls().len(), 4, "none after the block is told");
}

/// An envelope whose newPayload call is out keeps its place. A second envelope that does not fit
/// beside it is refused, and the first one has its next try.
#[tokio::test(start_paused = true)]
async fn an_envelope_keeps_its_place_during_its_call() {
    let f = fixture();
    let first = payload_block(&f, 0x88, 1);
    let second = payload_block(&f, 0x89, 2);
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&first.0, &second.0], EARLY, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&second.0);
    let [a, b] = two_large(&live, [&first, &second]);
    let (wire, why) = live.judge(&a).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    let call = live.call().await;
    let (wire, why) = live.judge(&b).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    call.answer(NO_VERDICT).await;
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(&second.0), 1)]);
    live.advance(SLOT).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x88));
    call.answer(ElVerdict::Valid).await;
    assert!(live.stop().await.payload_verified(&root(&first.0)));
}

/// The envelopes of the calls that are out have a limit in bytes too, whoever sent them. Past it a
/// direct import is IGNORE, and an accepted envelope waits for the end of a call.
#[tokio::test(start_paused = true)]
async fn the_calls_that_are_out_have_a_limit_in_bytes() {
    let f = fixture();
    let blocks = [1, 2, 3, 4].map(|n| payload_block(&f, 0x90 + n, n));
    let refs = blocks.each_ref().map(|(block, _)| block);
    let mut live = Live::start(f, &refs, EARLY).await;
    let largest = |(block, post): &(Block, State)| {
        sized(envelope_of(block, post, &live.config), MAX_PAYLOAD_SIZE)
    };
    let [a, b, over, gossip] = blocks.each_ref().map(largest);
    let mut calls = Vec::new();
    let mut replies = Vec::new();
    for envelope in [a, b] {
        replies.push(live.sender.envelope(envelope).unwrap());
        calls.push(live.call().await);
    }
    let over = live.sender.envelope(over).unwrap();
    let served: Served = within_wall(over, WALL_LIMIT).await.unwrap().unwrap();
    assert!(
        matches!(&served.outcome, Outcome::Ignored(why) if why.contains("bytes")),
        "{:?}",
        served.outcome
    );
    let (wire, why) = live.judge(&gossip).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    live.no_call("no call past the limit").await;
    calls.remove(0).answer(ElVerdict::Valid).await;
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x94));
    call.answer(ElVerdict::Valid).await;
    let core = live.stop_with(calls).await;
    assert!(core.payload_verified(&root(&blocks[3].0)));
}

/// At the cap of the park, an envelope that is not on the chain of the head goes first, also if it
/// came later. One that is not on that chain pushes out none that is.
#[tokio::test(start_paused = true)]
async fn the_park_keeps_the_envelope_of_the_head() {
    let f = fixture();
    let mut blocks = vec![
        payload_block(&f, 0x8a, 1),
        payload_block(&f, 0x8b, 2),
        payload_block(&f, 0x8c, 3),
    ];
    let lost = Lost::default();
    let hook = lost.hook();
    let mut head = Root::ZERO;
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let live = Live::start_with(f, &refs, EARLY, |core| {
        head = core.head().block_root;
        core.with_park_cap(2).with_lost_envelopes(hook)
    })
    .await;
    blocks.sort_by_key(|(block, _)| root(block) != head);
    assert_eq!(root(&blocks[0].0), head);
    for p in &blocks {
        live.data.close(&p.0);
        live.accept(p).await;
    }
    let core = live.stop().await;
    assert_eq!(lost.told(), vec![(root(&blocks[1].0), 1)]);
    assert!(core.envelope_is_parked(&head));
    assert!(core.envelope_is_parked(&root(&blocks[2].0)));
}

/// The chain of the head skipped the payload of a block, so the envelope of that block makes room for
/// the one of a later block.
#[tokio::test(start_paused = true)]
async fn the_envelope_of_a_skipped_payload_makes_room() {
    let f = fixture();
    let skipped = payload_block(&f, 0xa8, 1);
    let child = |n| empty_child(&f.config, &skipped.0, &skipped.1, 2, n);
    let (head, other) = (child(0xa9), child(0xaa));
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&skipped.0], EARLY, |core| {
        core.with_park_cap(1).with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&skipped.0);
    live.accept(&skipped).await;
    live.advance(SLOT).await;
    for (block, _) in [&head, &other] {
        let reply = live.sender.import(block.clone()).unwrap();
        let served = within_wall(reply, WALL_LIMIT).await.unwrap().unwrap();
        assert!(matches!(served.outcome, Outcome::Committed { .. }));
    }
    live.accept(&other).await;
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&head.0));
    assert_eq!(lost.told(), vec![(root(&skipped.0), 1)]);
    assert!(core.envelope_is_parked(&root(&other.0)));
}

/// A payload that the EL called INVALID is not asked again for another block, and the hook does not
/// get that block: there is a verdict.
#[tokio::test(start_paused = true)]
async fn an_envelope_of_an_invalid_payload_has_no_call_and_is_not_lost() {
    let f = fixture();
    let [a, b, c] = [1, 2, 3].map(|n| payload_block(&f, 0x8d, n));
    let invalid = ElVerdict::Invalid {
        latest_valid_hash: Some(a.1.latest_block_hash),
    };
    let lost = Lost::default();
    let hook = lost.hook();
    let mut live = Live::start_with(f, &[&a.0, &b.0, &c.0], EARLY, |core| {
        core.with_lost_envelopes(hook)
    })
    .await;
    live.data.close(&c.0);
    live.accept(&a).await;
    let call = live.call().await;
    live.accept(&b).await;
    live.accept(&c).await;
    call.answer(invalid).await;
    live.no_call("the EL gave its verdict on this payload")
        .await;
    let slots = u32::try_from(MAX_PARKED_AGE_SLOTS).unwrap() + 1;
    live.advance(SLOT * slots).await;
    let core = live.stop().await;
    assert_eq!(core.parked_envelopes(), 0);
    assert_eq!(lost.told(), vec![]);
    assert!(!core.execution_statuses().el_contradiction());
}

// ---------------------------------------------------------------------------------------------
// An envelope that comes before its block is committed (#2158).

/// The first slot of the second epoch of the fixture chain.
const EPOCH_START: u64 = 8;

/// A slot 1 block, and `after + 1` blocks from [`EPOCH_START`] on: the first one on the EMPTY node of
/// the slot 1 block, with one blob if `blob`, and each next one on the FULL node of the block before
/// it.
fn epoch_chain(f: &Fixture, n: u8, after: u8, blob: bool) -> ((Block, State), Vec<(Block, State)>) {
    let first = payload_block(f, n, 1);
    let (parent, pre) = (&first.0, &first.1);
    // The payload that the slot 1 block builds on, not its own.
    let on = pre.latest_block_hash;
    let mut start = child_of(
        &f.config,
        export_block(2),
        parent,
        pre,
        EPOCH_START,
        n + 1,
        on,
    );
    if blob {
        let bid = &mut start.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![[0xc0; 48]].try_into().unwrap();
    }
    let mut chain = vec![sealed(pre, start, &f.config)];
    for i in 1..=after {
        let (parent, post) = chain.last().unwrap();
        let slot = EPOCH_START + u64::from(i);
        chain.push(full_child_at(&f.config, parent, post, slot, n + 1 + i));
    }
    (first, chain)
}

/// `envelope` for a block that nobody has.
fn made_up(envelope: &Envelope, n: u8) -> Envelope {
    let mut envelope = envelope.clone();
    envelope.message.beacon_block_root = Root::repeat_byte(n);
    envelope
}

/// The outcome of the import of `block`.
async fn import(live: &Live, block: &Block) -> Outcome {
    let reply = live.sender.import(block.clone()).unwrap();
    let served = within_wall(reply, WALL_LIMIT).await;
    served.expect("the core must answer").unwrap().outcome
}

/// The time of a slot on Hoodi and on mainnet.
const LONG_SLOT: Duration = Duration::from_secs(12);

/// cl-verify for the columns: each proof is valid.
struct ValidKzg;

impl KzgVerifier for ValidKzg {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        KzgOutcome::Valid
    }
}

/// Peers that have each column of the block at [`EPOCH_START`], and the requests that they got. The
/// first requests, as many as the number says, get no answer.
#[derive(Default)]
struct ColumnPeer(Mutex<Vec<BTreeSet<ColumnIndex>>>, usize);

impl ColumnSource for ColumnPeer {
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        let nth = {
            let mut asked = self.0.lock().unwrap();
            asked.push(columns.clone());
            asked.len()
        };
        if nth <= self.1 {
            std::future::pending::<()>().await;
        }
        let sidecars = columns.into_iter().map(|index| column(root, index));
        Fetched {
            peer: Some("c".into()),
            columns: sidecars.map(|sidecar| sidecar.as_ssz_bytes()).collect(),
            none_left: false,
        }
    }
}

/// Column `index` of the block `root` at [`EPOCH_START`], which has one blob.
fn column(root: Root, index: ColumnIndex) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar {
        index,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_proofs: vec![[1; 48]].try_into().unwrap(),
        slot: EPOCH_START,
        beacon_block_root: root,
    }
}

/// The column fetch of a node that samples the columns 1 to 4, on `peer`. A job waits for gossip
/// until the payload attestation time of its slot on `clock`, as in the node.
fn column_fetch(
    genesis_ms: u128,
    clock: UnixClock,
    dir: &Path,
    peer: &Arc<ColumnPeer>,
) -> ColumnFetch {
    let store = Arc::new(ColumnWriter::open_seeded(dir).unwrap());
    let inputs = Inputs {
        sampling: watch::channel(BTreeSet::from([1, 2, 3, 4])).1,
        head: watch::channel(None).1,
        finalized: watch::channel(0).1,
    };
    let ms = |ms: u128| u64::try_from(ms).unwrap();
    let slot_ms = ms(LONG_SLOT.as_millis());
    let now = Arc::clone(&clock);
    let wait = move |slot| until_payload_due(ms(genesis_ms), slot_ms, slot, ms(now()));
    let near = move |slot| is_near_head(ms(genesis_ms), slot_ms, slot, ms(clock()));
    let kzg = Arc::new(ValidKzg);
    Fetcher::<Minimal, _, _>::new(Arc::clone(peer), kzg, store, inputs, Arc::new(wait))
        .with_near(Arc::new(near))
        .spawn()
}

/// The gossip verdict of `dispatch` on column `index` of the block `root`.
async fn judge_column(
    dispatch: &Dispatch<Minimal, FakeVerify>,
    root: Root,
    index: ColumnIndex,
) -> Wire {
    let message = pb::GossipMessage {
        propagation_source: Some(ethswarm_proto::common::PeerId { id: "c".into() }),
        topic: pb::Topic::DataColumnSidecar as i32,
        subnet_id: u32::try_from(index).unwrap(),
        payload: Some(ethswarm_proto::common::Envelope {
            slot: EPOCH_START,
            ssz: column(root, index).as_ssz_bytes(),
            payload_type: PayloadType::DataColumnSidecar as i32,
            ..Default::default()
        }),
        ..Default::default()
    };
    let judged = within_wall(dispatch.verdict(message), WALL_LIMIT).await;
    judged.expect("gossip must answer").0
}

/// The config of the pin with slots of `slot_ms`.
fn config_with_slots(slot_ms: u64) -> ChainConfig {
    use sha2::Digest as _;
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testing/replay/config.yaml"
    );
    let yaml = std::fs::read_to_string(path).expect("the config of the pin");
    assert!(
        yaml.contains("SLOT_DURATION_MS: 6000"),
        "the pinned slot time"
    );
    let yaml = yaml.replace(
        "SLOT_DURATION_MS: 6000",
        &format!("SLOT_DURATION_MS: {slot_ms}"),
    );
    let digest: [u8; 32] = sha2::Sha256::digest(yaml.as_bytes()).into();
    ChainConfig::from_yaml(yaml.as_bytes(), &digest).expect("the config parses")
}

/// The import of the first block of an epoch takes 3 s of a slot of 12 s: the core is busy with it,
/// or it waits for cl-verify. In that time gossip brings the envelope of the block and three of its
/// four columns, one of them after its deadline. Each one is IGNORE, and gossip does not bring it
/// again. The fourth column does not come. The node has the real fetch of the envelopes and of the
/// columns. At the commit the envelope comes by root, and the column that is missing is asked for at
/// once and not at the payload attestation time. So the payload has its verdict 3 s into the slot,
/// and each of the four blocks after it is imported at its slot start.
///
/// Without the request at the commit, the envelope came only when the next block needed the payload:
/// that block was imported late, after its own envelope came, and so each slot made the next one late.
#[tokio::test(start_paused = true)]
async fn a_slow_import_at_an_epoch_start_does_not_make_the_next_blocks_late() {
    for busy_core in [true, false] {
        let f = fixture_on(config_with_slots(12_000));
        let (first, chain) = epoch_chain(&f, 0xc0, 4, true);
        let (slow, slow_post) = &chain[0];
        let slow_root = root(slow);
        let (genesis_ms, start_ms) = (slot_start(&f, 0), slot_start(&f, 1) + EARLY.as_millis());
        let (hold, peer) = (HoldCore::default(), Arc::new(ColumnPeer::default()));
        let dir = tempfile::tempdir().unwrap();
        let (roots, lost) = lost_envelopes();
        let mut columns = None;
        let answers = match busy_core {
            true => vec![Answer::Valid],
            false => vec![Answer::Held, Answer::Valid],
        };
        let mut live = Live::start_verified(f, &[&first.0], EARLY, answers, |core| {
            let clock = tokio_clock(start_ms);
            let fetch = column_fetch(genesis_ms, Arc::clone(&clock), dir.path(), &peer);
            columns = Some(fetch.clone());
            core.with_clock(hold.clock(clock))
                .with_column_fetch(fetch)
                .with_lost_envelopes(roots.hook())
                .with_suspected_envelopes(roots.once_hook())
        })
        .await;
        let columns = columns.unwrap();

        // The fetch by root: a peer that has the envelope of each block.
        let envelopes: HashMap<Root, Vec<u8>> = chain
            .iter()
            .map(|(block, post)| (root(block), envelope_of(block, post, &live.config)))
            .map(|(root, envelope)| (root, envelope.as_ssz_bytes()))
            .collect();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        let ask = move |query: EnvelopeQuery| {
            log.lock().unwrap().extend(query.roots.clone());
            let chunk = |root: &Root| GotEnvelope {
                digest: [1; 4],
                beacon_block_root: *root,
                ssz: envelopes[root].clone(),
            };
            let chunks = query.roots.iter().map(chunk).collect();
            async move {
                FetchAnswer::Chunks {
                    peer: Some("p".into()),
                    chunks,
                    end: AnswerEnd::Short,
                }
            }
        };
        let core = live.sender.clone();
        let import_of = move |envelope| {
            let core = core.clone();
            async move { import_envelope(&core, envelope).await }
        };
        let (_finality, finalized) = watch::channel(0);
        let fetch = EnvelopeFetch::new(
            Arc::new(|_| [1; 4]),
            columns.statuses(),
            &mut Registry::default(),
        );
        let driver = tokio::spawn(fetch.run(ask, import_of, lost, finalized));

        live.advance(LONG_SLOT * 7 - EARLY).await;
        live.settle().await;
        let slot_start = tokio::time::Instant::now();
        if busy_core {
            hold.hold(&live.sender).await;
        }
        let importing = live.sender.import(slow.clone()).unwrap();
        if !busy_core {
            let paused = within_wall(live.verify.has_calls(1), WALL_LIMIT).await;
            paused.expect("the import must ask cl-verify");
        }
        let gossip = live.dispatch.clone();
        let gossip = gossip.with_columns(Arc::new(ValidKzg), columns.clone());
        let envelope = envelope_of(slow, slow_post, &live.config);
        let judged = tokio::join!(
            async { live.judge(&envelope).await.0 },
            judge_column(&gossip, slow_root, 1),
            judge_column(&gossip, slow_root, 2),
            async {
                if !busy_core {
                    live.settle().await;
                }
                live.advance(VALIDATE_TIMEOUT).await;
                Wire::Ignore
            }
        );
        assert_eq!(<[Wire; 4]>::from(judged), [Wire::Ignore; 4]);
        let late = gossip.clone().with_timeout(Duration::ZERO);
        assert_eq!(judge_column(&late, slow_root, 3).await, Wire::Ignore);
        live.advance(Duration::from_secs(3) - VALIDATE_TIMEOUT)
            .await;
        match busy_core {
            true => hold.release(),
            false => live.verify.go.notify_one(),
        }
        let served = within_wall(importing, WALL_LIMIT).await.unwrap().unwrap();
        let committed = matches!(served.outcome, Outcome::Committed { .. });
        assert!(committed, "{:?}", served.outcome);

        // The test does not move the clock: the verdict comes 3 s into the slot.
        live.call().await.answer(ElVerdict::Valid).await;
        live.settle().await;
        let due = LONG_SLOT * 3 / 4;
        assert!(
            slot_start.elapsed() < due,
            "before the payload attestation time"
        );
        let by_root = peer.0.lock().unwrap().clone();
        assert_eq!(
            by_root,
            [BTreeSet::from([4])],
            "the column that gossip lost"
        );

        live.advance(LONG_SLOT - Duration::from_secs(3)).await;
        for (block, post) in &chain[1..] {
            let slot = block.message.slot;
            let outcome = import(&live, block).await;
            let on_time = matches!(outcome, Outcome::Committed { .. });
            assert!(on_time, "slot {slot}, busy core: {busy_core}: {outcome:?}");
            let (wire, why) = live.judge(&envelope_of(block, post, &live.config)).await;
            assert_eq!(wire, Wire::Accept, "{why}");
            live.call().await.answer(ElVerdict::Valid).await;
            live.settle().await;
            live.advance(LONG_SLOT).await;
        }
        assert_eq!(*asked.lock().unwrap(), [slow_root], "one envelope by root");
        driver.abort();
        let _ = driver.await;
        drop((gossip, late));
        let core = live.stop().await;
        for (block, _) in &chain {
            assert!(core.payload_verified(&root(block)));
        }
    }
}

/// An envelope of a block that the core does not know is IGNORE. At the commit of the block the hook
/// gets it, one time. Another peer does not push its root out with made-up ones, and the hook gets
/// nothing for those.
#[tokio::test(start_paused = true)]
async fn the_envelope_of_an_unknown_block_comes_by_root_at_the_commit() {
    let f = fixture();
    let (first, chain) = epoch_chain(&f, 0xc8, 0, false);
    let lost = Lost::default();
    let hook = lost.hook();
    let live = Live::start_with(f, &[&first.0], EARLY, |core| core.with_lost_envelopes(hook)).await;
    live.advance(SLOT * 7).await;
    let (block, post) = &chain[0];
    let envelope = envelope_of(block, post, &live.config);
    let (wire, why) = live.judge(&envelope).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("UnknownBlock"), "{why}");
    for n in 0..200 {
        let (wire, why) = live.judge_from(&made_up(&envelope, n), "one peer").await;
        assert_eq!(wire, Wire::Ignore, "{why}");
    }
    live.settle().await;
    assert_eq!(lost.told(), vec![], "no block is committed");
    let outcome = import(&live, block).await;
    assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(block), EPOCH_START)]);
    live.advance(SLOT).await;
    live.stop().await;
    assert_eq!(lost.told().len(), 1, "told once");
}

/// An envelope of a block whose import waits for cl-verify names an old slot, and its wait ends
/// without a verdict. The slot that a peer wrote does not count for the block: the hook gets the
/// block at its commit, with its own slot.
#[tokio::test(start_paused = true)]
async fn the_slot_of_a_forged_envelope_does_not_count_for_a_paused_block() {
    let f = fixture();
    let (first, chain) = epoch_chain(&f, 0xd8, 0, false);
    let (block, post) = &chain[0];
    let lost = Lost::default();
    let hook = lost.hook();
    let answers = vec![Answer::Held, Answer::Valid];
    let edit = |core: ChainCore<Minimal>| core.with_lost_envelopes(hook);
    let live = Live::start_verified(f, &[&first.0], EARLY, answers, edit).await;
    live.advance(SLOT * 7).await;
    let importing = live.sender.import(block.clone()).unwrap();
    let paused = within_wall(live.verify.has_calls(1), WALL_LIMIT).await;
    paused.expect("the import must ask cl-verify");
    let mut forged = envelope_of(block, post, &live.config);
    forged.message.payload.slot_number = EPOCH_START - MAX_EARLY_AGE_SLOTS - 1;
    let (judged, ()) = tokio::join!(live.judge_from(&forged, "forger"), async {
        live.settle().await;
        live.advance(VALIDATE_TIMEOUT).await;
    });
    assert_eq!(judged.0, Wire::Ignore, "{}", judged.1);
    // The next message ends the wait of the forged one.
    let (wire, why) = live.judge_from(&made_up(&forged, 0x77), "other").await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    live.verify.go.notify_one();
    let served = within_wall(importing, WALL_LIMIT).await.unwrap().unwrap();
    let committed = matches!(served.outcome, Outcome::Committed { .. });
    assert!(committed, "{:?}", served.outcome);
    live.settle().await;
    assert_eq!(lost.told(), vec![(root(block), EPOCH_START)]);
    live.stop().await;
}

/// Gossip brought no envelope of a block by half of its slot: the payload is only suspected. The
/// hook for one round of requests gets the block then, and the other hook does not. Before that time
/// gossip can still bring the envelope, and a block whose envelope the core keeps is not asked for.
/// When a block on the FULL payload comes later, the payload is needed, and the other hook gets it.
#[tokio::test(start_paused = true)]
async fn a_block_without_an_envelope_is_asked_for_once_after_half_of_its_slot() {
    for has_envelope in [false, true] {
        let f = fixture();
        let (first, mut chain) = epoch_chain(&f, 0xd0, 1, false);
        let (child, new) = (chain.remove(1), chain.remove(0));
        let (lost, suspected) = (Lost::default(), Lost::default());
        let (hook, once) = (lost.hook(), suspected.hook());
        let mut live = Live::start_with(f, &[&first.0], EARLY, |core| {
            core.with_lost_envelopes(hook)
                .with_suspected_envelopes(once)
        })
        .await;
        live.data.open(&new.0);
        live.advance(SLOT * 7).await;
        let outcome = import(&live, &new.0).await;
        assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
        let mut calls = Vec::new();
        if has_envelope {
            live.accept(&new).await;
            calls.push(live.call().await);
        }
        live.advance(SLOT / 2 - EARLY - Duration::from_millis(1))
            .await;
        live.settle().await;
        assert_eq!(suspected.told(), vec![], "gossip has half of the slot");
        live.advance(Duration::from_millis(1)).await;
        // No item comes: the timer of the core ends the wait.
        let wall = std::time::Instant::now();
        while !has_envelope && suspected.told().is_empty() {
            let waited = wall.elapsed();
            assert!(waited < WALL_LIMIT, "the core asks at half of the slot");
            tokio::task::yield_now().await;
        }
        live.settle().await;
        let block = (root(&new.0), EPOCH_START);
        let want = if has_envelope { vec![] } else { vec![block] };
        assert_eq!(suspected.told(), want, "has an envelope: {has_envelope}");
        assert_eq!(lost.told(), vec![], "the payload is only suspected");
        if !has_envelope {
            live.advance(SLOT / 2).await;
            let outcome = import(&live, &child.0).await;
            let needs = matches!(outcome, Outcome::ParentPayloadUnverified { .. });
            assert!(needs, "{outcome:?}");
            live.settle().await;
            assert_eq!(lost.told(), vec![block], "a block needs the payload now");
        }
        live.stop_with(calls).await;
    }
}

/// Each IGNORE counts with its topic and with the kind of its reason, which names no root.
#[tokio::test(start_paused = true)]
async fn an_ignore_counts_by_the_kind_of_its_reason() {
    let f = fixture();
    let p = payload_block(&f, 0xd8, 1);
    let mut live = Live::start(f, &[&p.0], EARLY).await;
    let mut registry = Registry::default();
    live.sender.metrics().register_in(&mut registry);
    let envelope = envelope_of(&p.0, &p.1, &live.config);
    for n in 0..2 {
        let (wire, why) = live.judge(&made_up(&envelope, n)).await;
        assert_eq!(wire, Wire::Ignore, "{why}");
    }
    live.accept(&p).await;
    let call = live.call().await;
    let (wire, why) = live.judge(&envelope).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
    for (reason, count) in [("unknown_block", 2), ("envelope_already_seen", 1)] {
        let labels = format!("topic=\"execution_payload\",reason=\"{reason}\"");
        let line = format!("chain_gossip_ignored_total{{{labels}}} {count}\n");
        assert!(text.contains(&line), "{line} is not in:\n{text}");
    }
    live.stop_with(vec![call]).await;
}

/// A node at the start of slot [`EPOCH_START`], on slots of 12 s, with the real fetch of the
/// columns and of the envelopes. The block of that slot has one blob, and the core does not have
/// it yet.
struct AtHead {
    live: Live,
    gossip: Dispatch<Minimal, FakeVerify>,
    block: (Block, State),
    /// The requests for columns.
    columns: Arc<ColumnPeer>,
    /// The roots of each request for envelopes.
    envelopes: Arc<Mutex<Vec<Vec<Root>>>>,
    driver: tokio::task::JoinHandle<()>,
    _finality: watch::Sender<u64>,
    _dir: tempfile::TempDir,
}

impl AtHead {
    /// The first `silent_columns` requests for columns get no answer, and the first
    /// `silent_envelopes` requests for envelopes. Each later one has a peer that answers at once.
    async fn start(n: u8, silent_columns: usize, silent_envelopes: usize) -> Self {
        let f = fixture_on(config_with_slots(12_000));
        let (first, mut chain) = epoch_chain(&f, n, 0, true);
        let block = chain.remove(0);
        let (genesis_ms, start_ms) = (slot_start(&f, 0), slot_start(&f, 1) + EARLY.as_millis());
        let peer = Arc::new(ColumnPeer(Mutex::default(), silent_columns));
        let dir = tempfile::tempdir().unwrap();
        let (roots, lost) = lost_envelopes();
        let mut columns = None;
        let live = Live::start_with(f, &[&first.0], EARLY, |core| {
            let clock = tokio_clock(start_ms);
            let fetch = column_fetch(genesis_ms, Arc::clone(&clock), dir.path(), &peer);
            columns = Some(fetch.clone());
            core.with_clock(clock)
                .with_column_fetch(fetch)
                .with_lost_envelopes(roots.hook())
                .with_suspected_envelopes(roots.once_hook())
        })
        .await;
        let columns = columns.unwrap();
        let ssz = envelope_of(&block.0, &block.1, &live.config).as_ssz_bytes();
        let envelopes = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&envelopes);
        let ask = move |query: EnvelopeQuery| {
            let nth = {
                let mut asked = log.lock().unwrap();
                asked.push(query.roots.clone());
                asked.len()
            };
            let chunk = |root: &Root| GotEnvelope {
                digest: [1; 4],
                beacon_block_root: *root,
                ssz: ssz.clone(),
            };
            let chunks = query.roots.iter().map(chunk).collect();
            async move {
                if nth <= silent_envelopes {
                    std::future::pending::<()>().await;
                }
                FetchAnswer::Chunks {
                    peer: Some("p".into()),
                    chunks,
                    end: AnswerEnd::Short,
                }
            }
        };
        let core = live.sender.clone();
        let import_of = move |envelope| {
            let core = core.clone();
            async move { import_envelope(&core, envelope).await }
        };
        let (finality, finalized) = watch::channel(0);
        let fetch = EnvelopeFetch::new(
            Arc::new(|_| [1; 4]),
            columns.statuses(),
            &mut Registry::default(),
        );
        let driver = tokio::spawn(fetch.run(ask, import_of, lost, finalized));
        let gossip = live.dispatch.clone();
        let gossip = gossip.with_columns(Arc::new(ValidKzg), columns);
        live.advance(LONG_SLOT * 7 - EARLY).await;
        live.settle().await;
        Self {
            live,
            gossip,
            block,
            columns: peer,
            envelopes,
            driver,
            _finality: finality,
            _dir: dir,
        }
    }

    /// Gossip brings the envelope of the block, with the verdict `wire`.
    async fn envelope(&self, wire: Wire) {
        let envelope = envelope_of(&self.block.0, &self.block.1, &self.live.config);
        let (judged, why) = self.live.judge(&envelope).await;
        assert_eq!(judged, wire, "{why}");
    }

    /// The core commits the block.
    async fn commit(&self) {
        let outcome = import(&self.live, &self.block.0).await;
        let committed = matches!(outcome, Outcome::Committed { .. });
        assert!(committed, "{outcome:?}");
    }

    /// Waits until `count` requests for columns went out. The clock does not move.
    async fn column_requests(&self, count: usize, what: &str) {
        let wall = std::time::Instant::now();
        while self.columns.0.lock().unwrap().len() < count {
            assert!(wall.elapsed() < WALL_LIMIT, "{what}");
            tokio::task::yield_now().await;
        }
    }

    /// Waits until `count` requests for envelopes went out. The clock does not move.
    async fn envelope_requests(&self, count: usize, what: &str) {
        let wall = std::time::Instant::now();
        while self.envelopes.lock().unwrap().len() < count {
            assert!(wall.elapsed() < WALL_LIMIT, "{what}");
            tokio::task::yield_now().await;
        }
    }

    /// The payload of the block has its newPayload call and its verdict. The clock does not move.
    async fn verified(mut self) {
        self.live.call().await.answer(ElVerdict::Valid).await;
        self.live.settle().await;
        self.driver.abort();
        let _ = self.driver.await;
        drop(self.gossip);
        let core = self.live.stop().await;
        assert!(core.payload_verified(&root(&self.block.0)));
    }
}

/// The time of the column fetch before it asks a second peer.
const HEDGE_AFTER: Duration = Duration::from_secs(1);

/// #2167: gossip brought the envelope of a block before the block, and no block builds on it yet.
/// At the commit the columns are asked for by root, and the peer does not answer. A second peer is
/// asked after 1 s, so the payload has its call 1 s after the commit and not after the 10 s of a
/// request.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_does_not_hold_up_the_columns_of_an_early_envelope() {
    let node = AtHead::start(0xe0, 1, 0).await;
    node.envelope(Wire::Ignore).await;
    node.live.advance(Duration::from_secs(3)).await;
    node.commit().await;
    let commit = tokio::time::Instant::now();
    node.column_requests(1, "the columns are asked for at the commit")
        .await;
    node.live.advance(HEDGE_AFTER).await;
    node.column_requests(2, "a second peer is asked for the columns")
        .await;
    node.verified().await;
    assert_eq!(commit.elapsed(), HEDGE_AFTER);
}

/// #2167: the same for the envelope. Its first peer does not answer, and a second one is asked
/// after [`SLOW_AFTER`].
#[tokio::test(start_paused = true)]
async fn a_silent_peer_does_not_hold_up_an_early_envelope() {
    let node = AtHead::start(0xe4, 0, 1).await;
    node.envelope(Wire::Ignore).await;
    node.live.advance(Duration::from_secs(3)).await;
    node.commit().await;
    let commit = tokio::time::Instant::now();
    node.envelope_requests(1, "the envelope is asked for at the commit")
        .await;
    node.live.advance(SLOW_AFTER).await;
    node.envelope_requests(2, "a second peer is asked for the envelope")
        .await;
    node.verified().await;
    assert_eq!(commit.elapsed(), SLOW_AFTER);
}

/// #2167: gossip brought the envelope of a block near the head after its commit, and no column:
/// the columns came before the block. The job of the block asks for them when the payload is due,
/// and the peer does not answer. No block builds on the payload yet. A second peer is asked after
/// 1 s. For a block that comes when the payload is due, that is 1 s after the commit.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_does_not_hold_up_the_columns_of_a_block_near_the_head() {
    let due = LONG_SLOT * 3 / 4;
    for (seed, commit_at) in [(0xe8, Duration::from_secs(3)), (0xf0, due)] {
        let node = AtHead::start(seed, 1, 0).await;
        node.live.advance(commit_at).await;
        node.commit().await;
        node.envelope(Wire::Accept).await;
        node.live.advance(due - commit_at).await;
        let asked = tokio::time::Instant::now();
        node.column_requests(1, "the columns are asked for when the payload is due")
            .await;
        node.live.advance(HEDGE_AFTER).await;
        node.column_requests(2, "a second peer is asked for the columns")
            .await;
        node.verified().await;
        assert_eq!(asked.elapsed(), HEDGE_AFTER, "commit at {commit_at:?}");
    }
}

/// #2167: gossip brought no envelope of a block near the head by half of its slot, and for a late
/// block in 1 s, so the envelope is asked for in one round. Its first peer does not answer. A
/// second one is asked after [`SLOW_AFTER`], in that round: for the late block that is 3 s after
/// its commit.
#[tokio::test(start_paused = true)]
async fn a_silent_peer_does_not_hold_up_a_suspected_envelope() {
    let late = Duration::from_secs(7);
    for (seed, commit_at) in [(0xec, Duration::from_secs(3)), (0xf4, late)] {
        let node = AtHead::start(seed, 0, 1).await;
        node.live.advance(commit_at).await;
        node.commit().await;
        let commit = tokio::time::Instant::now();
        let block = root(&node.block.0);
        for index in 1..=4 {
            let wire = judge_column(&node.gossip, block, index).await;
            assert_eq!(wire, Wire::Accept, "column {index}");
        }
        let wait = (LONG_SLOT / 2).max(commit_at + Duration::from_secs(1)) - commit_at;
        node.live.advance(wait).await;
        node.envelope_requests(1, "the envelope is asked for after its time on gossip")
            .await;
        node.live.advance(SLOW_AFTER).await;
        node.envelope_requests(2, "a second peer is asked for the envelope")
            .await;
        node.verified().await;
        assert_eq!(
            commit.elapsed(),
            wait + SLOW_AFTER,
            "commit at {commit_at:?}"
        );
    }
}

/// A core that is busy ([`HoldCore`]), in slot 1 of its clock and of the clock of gossip.
async fn busy_core(f: Fixture, committed: &[&Block], answers: Vec<Answer>) -> (Live, HoldCore) {
    let (hold, start_ms) = (HoldCore::default(), slot_start(&f, 1) + EARLY.as_millis());
    let live = Live::start_verified(f, committed, EARLY, answers, |core| {
        core.with_clock(hold.clock(tokio_clock(start_ms)))
    })
    .await;
    hold.hold(&live.sender).await;
    (live, hold)
}

/// A core that is busy from before a message comes until after its gossip deadline. Returns the core
/// and the verdict that the network gets.
async fn late_for_a_busy_core(
    f: Fixture,
    committed: &[&Block],
    answers: Vec<Answer>,
    message: impl std::ops::AsyncFnOnce(&Live) -> (Wire, String),
) -> (Live, (Wire, String)) {
    let (live, hold) = busy_core(f, committed, answers).await;
    let (verdict, ()) = tokio::join!(message(&live), live.advance(VALIDATE_TIMEOUT));
    hold.release();
    (live, verdict)
}

/// The parent fetch of `live`, which tells each root that it asks a peer for.
fn by_root(
    live: &mut Live,
) -> (
    mpsc::UnboundedReceiver<Vec<Root>>,
    tokio::task::JoinHandle<()>,
) {
    let (parents, wanted) = wanted_parents();
    live.dispatch = live.dispatch.clone().with_parent_fetch(parents);
    let view = ChainView {
        digest_at: Arc::new(|_| [0; 4]),
        known: Arc::new(|_| false),
        finalized: Arc::new(|| 0),
        head: Arc::new(|| 0),
    };
    let schedule = *live.config.fork_schedule();
    let fetch = ParentFetch::<Minimal>::new(schedule, view, &mut Registry::default());
    let (tell, asked) = mpsc::unbounded_channel();
    let ask = move |query: BlocksQuery| {
        tell.send(query.roots).unwrap();
        std::future::pending()
    };
    let import = |block: HeldBlock| std::future::ready((block, Ok(())));
    (asked, tokio::spawn(fetch.run(ask, import, wanted)))
}

/// Lets the tasks of gossip run, with the clock as it is.
async fn let_run() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// #2172: the core is busy for longer than the gossip deadline when a block comes. The network gets
/// IGNORE, as for each timeout. The node keeps the block and checks it again when the core is free,
/// with the signature of its proposer, and imports it. So the block is the head in its own slot: no
/// child and no request by root brings it.
#[tokio::test(start_paused = true)]
async fn a_block_that_the_busy_core_was_late_for_is_the_head_in_its_slot() {
    let f = fixture();
    let block = f.block.clone();
    let judge = async |live: &Live| live.judge_block(&block).await;
    let (live, (wire, why)) = late_for_a_busy_core(f, &[], vec![Answer::Valid], judge).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    let core = live.stop().await;
    let head = core.head();
    // The clock of the core did not leave slot 1.
    assert_eq!((head.block_root, head.slot), (root(&block), 1));
    assert!(core
        .seen()
        .has_beacon_block(1, block.message.proposer_index));
}

/// #2172: the same for an envelope whose block is committed. Gossip brings no second copy, so the
/// node checks the one that it has again, with the signature of its builder, and the payload goes to
/// the EL in the same slot.
#[tokio::test(start_paused = true)]
async fn an_envelope_that_the_busy_core_was_late_for_goes_to_the_el() {
    let f = fixture();
    let p = payload_block(&f, 0x5e, 1);
    let envelope = envelope_of(&p.0, &p.1, &f.config);
    let judge = async |live: &Live| live.judge(&envelope).await;
    let (mut live, (wire, why)) =
        late_for_a_busy_core(f, &[&p.0], vec![Answer::Valid], judge).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    let call = live.call().await;
    assert_eq!(call.hash, hash(0x5e));
    call.answer(ElVerdict::Valid).await;
    let core = live.stop().await;
    assert!(core.payload_verified(&root(&p.0)));
}

/// #2172: a block that was late for the core and fails its check later is not accepted: no import,
/// and `Seen` does not have it, so a valid copy can still come. Its signature is proven wrong, so
/// nobody asks for it by root.
#[tokio::test(start_paused = true)]
async fn a_late_block_with_a_bad_signature_changes_nothing() {
    let f = fixture();
    let (block, anchor) = (f.block.clone(), f.anchor.block_root);
    let (mut live, hold) = busy_core(f, &[], vec![Answer::Invalid]).await;
    let (mut asked, run) = by_root(&mut live);
    let (verdict, ()) = tokio::join!(live.judge_block(&block), live.advance(VALIDATE_TIMEOUT));
    assert_eq!(verdict.0, Wire::Ignore);
    hold.release();
    let verify = Arc::clone(&live.verify);
    within_wall(verify.has_calls(1), WALL_LIMIT).await.unwrap();
    let_run().await;
    run.abort();
    let core = live.stop().await;
    assert_eq!(verify.calls().len(), 1, "the later check has the signature");
    assert!(asked.try_recv().is_err(), "a REJECT asks for nothing");
    assert_eq!(core.head().block_root, anchor);
    assert_eq!(core.seen(), &gossip_validation::Seen::default());
}

/// #2172: the core stays busy for the whole time that a kept block has ([`LATE_WINDOW`]). The place of
/// the first check is not back, so no later check starts. The block is then asked for by root, and
/// not before.
#[tokio::test(start_paused = true)]
async fn a_block_that_the_core_stays_late_for_is_requested_from_a_peer() {
    let f = fixture();
    let block = f.block.clone();
    let (mut live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let (mut asked, run) = by_root(&mut live);
    let ((wire, why), ()) = tokio::join!(live.judge_block(&block), live.advance(VALIDATE_TIMEOUT));
    assert_eq!(wire, Wire::Ignore, "{why}");
    live.advance(LATE_WINDOW - Duration::from_millis(1)).await;
    let_run().await;
    assert!(asked.try_recv().is_err(), "the later check has its time");
    live.advance(Duration::from_millis(1)).await;
    let roots = within_wall(asked.recv(), WALL_LIMIT).await.flatten();
    assert_eq!(roots, Some(vec![root(&block)]));
    run.abort();
    hold.release();
    let core = live.stop().await;
    assert_eq!(core.seen(), &gossip_validation::Seen::default());
}

/// #2172, review: the checks have each place of the block queue while the core is busy (2 places
/// with the queue of these tests). A second place for the first block is refused until the core lets
/// go of the first one. So the later check waits for that place, and then the block is imported.
///
/// Before, the later check asked for its place at once. It ended with `core_queue_full`, and the
/// block was lost with no request by root.
#[tokio::test(start_paused = true)]
async fn the_later_check_waits_until_the_place_of_the_first_check_is_back() {
    let f = fixture();
    let block = f.block.clone();
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let mut verdicts = vec![live.spawn_block(&block, "a")];
    // The block of the tests is the first one that is late, so it has the place of its proposer.
    let_run().await;
    live.advance(Duration::from_millis(1)).await;
    for graffiti in 1..MAX_BLOCK_CHECKS_PER_PEER {
        let mut other = block.clone();
        other.message.body.graffiti.0[0] ^= u8::try_from(graffiti).unwrap();
        verdicts.push(live.spawn_block(&other, "a"));
    }
    let_run().await;
    live.advance(VALIDATE_TIMEOUT).await;
    for verdict in verdicts {
        let (wire, why) = within_wall(verdict, WALL_LIMIT).await.unwrap().unwrap();
        assert_eq!(wire, Wire::Ignore, "{why}");
        assert!(why.contains("chain core"), "{why}");
    }
    let_run().await;
    assert!(live.verify.calls().is_empty(), "no later check yet");
    hold.release();
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&block));
}

/// #2172, review: the later check starts when the core is free, and not before. So the core gets
/// no item for it that ends as late again: it drops the item of the first check, and no other.
///
/// Before, the later check queued its item at once. After 500 ms in the queue the core dropped that
/// one too, and a third item did the work.
#[tokio::test(start_paused = true)]
async fn the_later_check_queues_no_item_while_the_core_is_busy() {
    let f = fixture();
    let block = f.block.clone();
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let ((wire, why), ()) = tokio::join!(live.judge_block(&block), live.advance(VALIDATE_TIMEOUT));
    assert_eq!(wire, Wire::Ignore, "{why}");
    let_run().await;
    live.advance(Duration::from_secs(1)).await;
    let_run().await;
    hold.release();
    let metrics = live.sender.metrics();
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&block));
    let mut registry = Registry::default();
    metrics.register_in(&mut registry);
    assert_eq!(dropped_blocks_of(&registry), 1);
}

/// `chain_gossip_deadline_drops_total` of the blocks in `registry`.
fn dropped_blocks_of(registry: &Registry) -> u64 {
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, registry).unwrap();
    let line = "chain_gossip_deadline_drops_total{topic=\"beacon_block\"} ";
    let count = text.lines().find_map(|found| found.strip_prefix(line));
    count.map_or(0, |count| count.parse().unwrap())
}

/// #2172, review: a later check has the time of a gossip message, also for cl-verify. A block with no
/// signature verdict in that time is IGNORE again. That end is no import, so the block is asked for
/// by root then, [`VALIDATE_TIMEOUT`] after the later check started.
///
/// Before, the later check waited for cl-verify until the end of [`LATE_WINDOW`] with its place, and
/// then asked for nothing.
#[tokio::test(start_paused = true)]
async fn a_later_check_with_no_signature_verdict_ends_in_a_request_to_a_peer() {
    let f = fixture();
    let block = f.block.clone();
    let (mut live, hold) = busy_core(f, &[], vec![Answer::Never]).await;
    let (mut asked, run) = by_root(&mut live);
    let ((wire, why), ()) = tokio::join!(live.judge_block(&block), live.advance(VALIDATE_TIMEOUT));
    assert_eq!(wire, Wire::Ignore, "{why}");
    hold.release();
    let verify = Arc::clone(&live.verify);
    within_wall(verify.has_calls(1), WALL_LIMIT).await.unwrap();
    let_run().await;
    assert!(
        asked.try_recv().is_err(),
        "cl-verify has the time of a gossip message"
    );
    live.advance(VALIDATE_TIMEOUT).await;
    let roots = within_wall(asked.recv(), WALL_LIMIT).await.flatten();
    assert_eq!(roots, Some(vec![root(&block)]));
    run.abort();
    let core = live.stop().await;
    assert_eq!(core.seen(), &gossip_validation::Seen::default());
}

/// #2172, review: a block waited in the stream behind another message until its deadline passed,
/// so its validation did not start. It is IGNORE, and it has a later check as a block that the core
/// was late for. The core is still busy for the first try, and the second one starts when the core
/// let go of the item of the first: the block is imported.
#[tokio::test(start_paused = true)]
async fn a_block_that_waited_in_the_stream_past_its_deadline_is_checked_later() {
    let f = fixture();
    let block = f.block.clone();
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let message = Live::block_message(&block, "a");
    let now = tokio::time::Instant::now();
    let (wire, why) = live.dispatch.verdict_by(message, now).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("deadline passed before"), "{why}");
    let_run().await;
    live.advance(VALIDATE_TIMEOUT).await;
    let_run().await;
    live.advance(Duration::from_secs(1)).await;
    let_run().await;
    assert!(live.verify.calls().is_empty(), "the core is busy");
    hold.release();
    let metrics = live.sender.metrics();
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&block));
    let mut registry = Registry::default();
    metrics.register_in(&mut registry);
    assert_eq!(dropped_blocks_of(&registry), 1, "the item of the first try");
}

/// #2172, review: only a block of the slot of the wall clock or of the slot before is kept. The
/// clock is two slots after the block, so the block has no later check.
#[tokio::test(start_paused = true)]
async fn an_old_block_that_the_core_was_late_for_is_not_kept() {
    let f = fixture();
    let (block, anchor) = (f.block.clone(), f.anchor.block_root);
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    live.advance(2 * SLOT).await;
    let ((wire, why), ()) = tokio::join!(live.judge_block(&block), live.advance(VALIDATE_TIMEOUT));
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    hold.release();
    let verify = Arc::clone(&live.verify);
    let core = live.stop().await;
    assert!(verify.calls().is_empty(), "no later check");
    assert_eq!(core.head().block_root, anchor);
}

/// A block of slot 1 on a parent that no core has, with the proposer of the block of the tests. Its
/// check ends with no signature check.
fn forged(block: &Block, n: u8) -> Block {
    let mut forged = block.clone();
    forged.message.parent_root = Root::repeat_byte(0xee);
    forged.message.body.graffiti.0[0] ^= n;
    forged
}

/// #2172, second review: a forged block of the slot and of the proposer comes first, and the core is
/// late for it. The block of the proposer waited behind it in the stream until its deadline passed.
/// Nothing of a block is verified when it is kept, so the forged one does not take the place of the
/// other: the block is imported in its slot.
#[tokio::test(start_paused = true)]
async fn a_forged_block_of_the_proposer_does_not_take_the_place_of_the_block() {
    let f = fixture();
    let block = f.block.clone();
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let first = live.spawn_block(&forged(&block, 1), "x");
    let_run().await;
    live.advance(VALIDATE_TIMEOUT).await;
    let (wire, why) = within_wall(first, WALL_LIMIT).await.unwrap().unwrap();
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    let_run().await;
    let (message, now) = (
        Live::block_message(&block, "a"),
        tokio::time::Instant::now(),
    );
    let (wire, why) = live.dispatch.verdict_by(message, now).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("deadline passed before"), "{why}");
    let_run().await;
    live.advance(VALIDATE_TIMEOUT).await;
    let_run().await;
    hold.release();
    let core = live.stop().await;
    let head = core.head();
    assert_eq!((head.block_root, head.slot), (root(&block), 1));
}

/// #2172, second review: a block that waited in the stream past its deadline has no place, because
/// its peer has one kept block already. Its validation did not decode it. It is decoded for its root
/// and asked for by root at once.
#[tokio::test(start_paused = true)]
async fn a_block_with_no_place_and_no_decode_is_requested_from_a_peer() {
    let f = fixture();
    let block = f.block.clone();
    let (mut live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    let (mut asked, run) = by_root(&mut live);
    let first = live.spawn_block(&forged(&block, 1), "a");
    let_run().await;
    live.advance(VALIDATE_TIMEOUT).await;
    let (wire, why) = within_wall(first, WALL_LIMIT).await.unwrap().unwrap();
    assert_eq!(wire, Wire::Ignore, "{why}");
    let_run().await;
    assert!(
        asked.try_recv().is_err(),
        "the first block of the peer is kept"
    );
    let (message, now) = (
        Live::block_message(&block, "a"),
        tokio::time::Instant::now(),
    );
    let (wire, why) = live.dispatch.verdict_by(message, now).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    assert!(why.contains("deadline passed before"), "{why}");
    let roots = within_wall(asked.recv(), WALL_LIMIT).await.flatten();
    assert_eq!(roots, Some(vec![root(&block)]));
    run.abort();
    hold.release();
    live.stop().await;
}

/// #2172, second review: a block waited in the stream past its deadline, and its first try finds no
/// place in the block queue of the core, which is busy. That does not end the later check: the
/// second try comes after a pause of the time of a message, and the block is imported.
#[tokio::test(start_paused = true)]
async fn a_later_check_that_finds_no_place_has_a_second_try() {
    let f = fixture();
    let block = f.block.clone();
    let (live, hold) = busy_core(f, &[], vec![Answer::Valid]).await;
    // The places of the checks (2 with the queue of these tests).
    let others = [
        live.spawn_block(&forged(&block, 1), "b"),
        live.spawn_block(&forged(&block, 2), "c"),
    ];
    let_run().await;
    let (message, now) = (
        Live::block_message(&block, "a"),
        tokio::time::Instant::now(),
    );
    let (wire, why) = live.dispatch.verdict_by(message, now).await;
    assert_eq!(wire, Wire::Ignore, "{why}");
    let_run().await;
    hold.release();
    for other in others {
        let (wire, why) = within_wall(other, WALL_LIMIT).await.unwrap().unwrap();
        assert_eq!(wire, Wire::Ignore, "{why}");
        assert!(why.contains("UnknownParent"), "{why}");
    }
    assert!(live.verify.calls().is_empty(), "the first try had no place");
    live.advance(VALIDATE_TIMEOUT).await;
    let core = live.stop().await;
    assert_eq!(core.head().block_root, root(&block));
}
