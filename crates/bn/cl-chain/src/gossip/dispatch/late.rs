//! The blocks and the envelopes that the chain core was late for (#2172).
//!
//! A gossip message has [`VALIDATE_TIMEOUT`](super::VALIDATE_TIMEOUT) for its verdict. While the core
//! is busy for longer than that, the verdict is IGNORE, and gossip brings no second copy of a block or
//! of an envelope. Without this module the node got such a block only when a child named it as its
//! parent, one slot later or more.
//!
//! - **Which messages.** A block or an envelope whose IGNORE has a reason of [`is_late`]: the core
//!   gave no answer by the deadline, the item was past its time when the core took it, or the message
//!   had no time left when its validation started, because it waited in the stream behind a message
//!   that waited for the core. A message that waited for cl-verify is not one.
//! - **The network.** The verdict stays IGNORE, and it goes out at the deadline as before: a timeout
//!   is never ACCEPT (`proto/README.md`). Nothing here changes a verdict.
//! - **What is kept.** Only a message of the slot of the wall clock or of the slot before, or of
//!   the slot that starts within the clock disparity of gossip (500 ms)
//!   ([`Dispatch::with_late_checks`]: a dispatch without that clock keeps nothing). Blocks and
//!   envelopes have a share each, so one kind cannot take the places of the other: [`MAX_LATE_OF_KIND`]
//!   messages with [`MAX_LATE_BYTES_OF_KIND`] of SSZ together. In its share a peer has one message,
//!   and a message has one copy. No field of a message is a key: nothing in it is verified yet, so a
//!   forged block must not take the place of the block of a proposer.
//! - **The later check.** It starts when the place of the first validation is back (`core/shares.rs`):
//!   the core let go of that item, so it is free, and the peer has its share again. Then the dispatch
//!   validates the message again from its first step, with the time of a gossip message: the place of
//!   its peer, the decode, the checks of the core, the signature at cl-verify, and the commit. So a
//!   block is imported and an envelope is parked or imported as after an ACCEPT, and one that fails a
//!   check changes nothing: no `Seen` key, no import. If the core is late for that try too, one more
//!   try starts when the place of the first one is back. A try that got no place in the queue of the
//!   core has one more after a pause of the time of a message. There are [`MAX_LATE_TRIES`] tries,
//!   and the waits end [`LATE_WINDOW`] after the verdict.
//! - **The request by root.** A block whose later check ends with an IGNORE goes to the parent fetch,
//!   which asks for it by root. Not one that `Seen` has already: its import runs. A block that has no
//!   place here goes there too. If its validation did not decode it, it is decoded for its root: one
//!   block of a peer and [`MAX_ROOT_DECODES_OF_SLOT`] blocks in a slot, and no copy. For an envelope
//!   the core itself tells the envelope fetch (`ChainCore::with_lost_envelopes`), at the first late
//!   answer.

use super::{ignore, peer, Dispatch, Refusal};
use crate::core::{PeerKey, Place};
use crate::gossip::imports::before_stop;
use crate::verify::client::{BlsVerifier, UnixClock};
use consensus_types::caps::{ObjectKind, MAX_PAYLOAD_SIZE};
use consensus_types::gloas;
use consensus_types::primitives::{Root, Slot};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::Envelope;
use gossip_validation::MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS;
use state_transition::Preset;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use tree_hash::TreeHash;

/// The most blocks that wait for a later check, and the most envelopes \[est\]: the slot of the wall
/// clock and the one before have one block each, and a fork has one more.
pub const MAX_LATE_OF_KIND: usize = 4;

/// The most bytes of SSZ of the blocks that wait, and of the envelopes: one message of the largest
/// size.
pub const MAX_LATE_BYTES_OF_KIND: usize = MAX_PAYLOAD_SIZE;

/// The time after its verdict in which a kept message waits for the core \[est\]: the longest hold
/// of the core that a live run showed is the import of the first block of an epoch, 1.4 s.
pub const LATE_WINDOW: Duration = Duration::from_secs(4);

/// The most tries of one message. Each one starts when the core is free, with the time of a gossip
/// message.
pub const MAX_LATE_TRIES: usize = 2;

/// The most blocks of one slot that have no place and are decoded only for their root \[est\]: more
/// than the peers of the block topic.
const MAX_ROOT_DECODES_OF_SLOT: usize = 16;

/// Whether an IGNORE with the reason kind `kind` says that the core was late: no answer by the
/// deadline of the dispatch, an item that the core took past its deadline or after 500 ms in its
/// queue, or a message that waited in the stream past its deadline.
pub(super) fn is_late(kind: &str) -> bool {
    matches!(
        kind,
        "core_deadline" | "core_busy" | "queue_wait" | "deadline_before_validation"
    )
}

/// What a validation leaves for a later check.
pub(super) struct Tried<E: Preset> {
    /// Closes when the place of the validation is back. `None` if it took none.
    pub(super) back: Option<watch::Receiver<()>>,
    /// The block, if the validation decoded one.
    pub(super) block: Option<Arc<gloas::SignedBeaconBlock<E>>>,
}

impl<E: Preset> Default for Tried<E> {
    fn default() -> Self {
        Self {
            back: None,
            block: None,
        }
    }
}

impl<E: Preset> Tried<E> {
    /// Notes `place`, which the validation took.
    pub(super) fn took(&mut self, place: Option<&Arc<Place>>) {
        self.back = place.map(|place| place.back());
    }

    /// The root of the block, if the validation decoded one.
    fn root(&self) -> Option<Root> {
        let block = self.block.as_ref()?;
        Some(block.message.tree_hash_root())
    }
}

/// The reason kind of a block whose slot and proposer `Seen` has already.
const ALREADY_SEEN: &str = "beacon_block_already_seen";

/// Whether an IGNORE with the reason kind `kind` says that the queue of the core had no place.
fn is_no_place(kind: &str) -> bool {
    matches!(kind, "peer_share" | "core_queue_full")
}

/// Why a message has no place.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotKept {
    /// The same bytes wait already.
    Copy,
    /// A bound of the module docs.
    Bound(&'static str),
}

/// The messages of one kind that wait.
#[derive(Debug, Default)]
struct Share {
    bytes: usize,
    /// The slot of each message, and the digest of its bytes.
    keys: HashSet<(Slot, u64)>,
    peers: HashSet<PeerKey>,
}

/// The slot of the wall clock after this many milliseconds, `None` before genesis.
type WallSlot = Arc<dyn Fn(u64) -> Option<Slot> + Send + Sync>;

/// The [`WallSlot`] of `clock`, in Unix milliseconds, on a chain whose genesis is at `genesis_ms`
/// with slots of `slot_ms`.
fn wall_slot(genesis_ms: u64, slot_ms: u64, clock: UnixClock) -> WallSlot {
    let (genesis_ms, slot_ms) = (u128::from(genesis_ms), u128::from(slot_ms.max(1)));
    Arc::new(move |ahead_ms| {
        let at = clock().saturating_add(u128::from(ahead_ms));
        Slot::try_from(at.checked_sub(genesis_ms)? / slot_ms).ok()
    })
}

/// The blocks of a slot that were decoded for their root: their digests, and their peers.
type RootDecodes = HashMap<Slot, (HashSet<u64>, HashSet<PeerKey>)>;

/// The messages that wait for a later check (see the module docs).
#[derive(Clone)]
pub(super) struct Late {
    /// The share of the blocks, then the one of the envelopes.
    kept: Arc<Mutex<[Share; 2]>>,
    /// Keyed for this process, so a peer cannot make two messages with one digest.
    hasher: RandomState,
    /// `None` until [`Dispatch::with_late_checks`]: nothing is kept.
    wall_slot: Option<WallSlot>,
    decodes: Arc<Mutex<RootDecodes>>,
    /// `None` without a service to stop.
    pub(super) stop: Option<watch::Receiver<bool>>,
}

/// The place of one kept message. It is free again when this is dropped.
#[derive(Debug)]
pub(super) struct LatePlace {
    kept: Arc<Mutex<[Share; 2]>>,
    share: usize,
    key: (Slot, u64),
    peer: PeerKey,
    bytes: usize,
}

impl Drop for LatePlace {
    fn drop(&mut self) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let share = &mut kept[self.share];
        share.bytes = share.bytes.saturating_sub(self.bytes);
        share.keys.remove(&self.key);
        share.peers.remove(&self.peer);
    }
}

impl Late {
    pub(super) fn new() -> Self {
        Self {
            kept: Arc::default(),
            hasher: RandomState::new(),
            wall_slot: None,
            decodes: Arc::default(),
            stop: None,
        }
    }

    /// Whether a message of `slot` can be kept now: its slot is the one of the wall clock or the one
    /// before, or it starts within the clock disparity of gossip, in which a block is not early.
    /// Never without that clock.
    fn is_near(&self, slot: Slot) -> bool {
        let Some(wall_slot) = &self.wall_slot else {
            return false;
        };
        let is_now = |now| slot == now || slot.checked_add(1) == Some(now);
        wall_slot(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS) == Some(slot)
            || wall_slot(0).is_some_and(is_now)
    }

    /// Whether the block `ssz` of `slot` from `peer`, which has no place and is not decoded, is
    /// decoded for its root: one block of a peer and [`MAX_ROOT_DECODES_OF_SLOT`] blocks in a slot,
    /// and no copy.
    fn takes_decode(&self, peer: PeerKey, slot: Slot, ssz: &[u8]) -> bool {
        let digest = self.hasher.hash_one(ssz);
        let mut decodes = self.decodes.lock().unwrap_or_else(PoisonError::into_inner);
        decodes.retain(|of, _| *of == slot || self.is_near(*of));
        let (blocks, peers) = decodes.entry(slot).or_default();
        let is_new = blocks.len() < MAX_ROOT_DECODES_OF_SLOT
            && !peers.contains(&peer)
            && blocks.insert(digest);
        is_new && peers.insert(peer)
    }

    /// A place for the message `ssz` of `slot` that came from `peer`: a block, else an envelope.
    pub(super) fn keep(
        &self,
        is_block: bool,
        peer: PeerKey,
        slot: Slot,
        ssz: &[u8],
    ) -> Result<LatePlace, NotKept> {
        let share = usize::from(!is_block);
        let (key, bytes) = ((slot, self.hasher.hash_one(ssz)), ssz.len());
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let held = &mut kept[share];
        if held.keys.contains(&key) {
            return Err(NotKept::Copy);
        }
        if held.peers.contains(&peer) {
            return Err(NotKept::Bound("a message of its peer waits already"));
        }
        if held.keys.len() >= MAX_LATE_OF_KIND {
            return Err(NotKept::Bound("too many late messages wait"));
        }
        if held.bytes.saturating_add(bytes) > MAX_LATE_BYTES_OF_KIND {
            return Err(NotKept::Bound("the late messages have too many bytes"));
        }
        held.bytes += bytes;
        held.keys.insert(key);
        held.peers.insert(peer.clone());
        Ok(LatePlace {
            kept: Arc::clone(&self.kept),
            share,
            key,
            peer,
            bytes,
        })
    }
}

/// Waits until the place behind `back` is back. `false` if `end` comes first.
async fn is_back(mut back: watch::Receiver<()>, end: Instant) -> bool {
    let gone = async { while back.changed().await.is_ok() {} };
    tokio::time::timeout_at(end, gone).await.is_ok()
}

/// Waits for `time`. `false`, with no wait, if `end` comes first.
async fn pause(time: Duration, end: Instant) -> bool {
    let until = Instant::now() + time;
    if until > end {
        return false;
    }
    tokio::time::sleep_until(until).await;
    true
}

impl<E: Preset, V: BlsVerifier + 'static> Dispatch<E, V> {
    /// The same dispatch, which checks a block or an envelope again that the core was late for (see
    /// the module docs). `clock` gives the time in Unix milliseconds, on a chain whose genesis is at
    /// `genesis_ms` with slots of `slot_ms`.
    #[must_use]
    pub fn with_late_checks(mut self, genesis_ms: u64, slot_ms: u64, clock: UnixClock) -> Self {
        self.late.wall_slot = Some(wall_slot(genesis_ms, slot_ms, clock));
        self
    }

    /// Keeps `message`, a block or an envelope that the core was late for, and checks it again on a
    /// task of its own (see the module docs). `tried` is of its validation. Nothing for another
    /// `kind`. A block that has no place goes to the parent fetch.
    pub(super) fn keep_late(&self, kind: ObjectKind, message: &pb::GossipMessage, tried: Tried<E>) {
        let is_block = match kind {
            ObjectKind::SignedBeaconBlock => true,
            ObjectKind::SignedExecutionPayloadEnvelope => false,
            _ => return,
        };
        let Some(envelope) = &message.payload else {
            return;
        };
        let is_stopped = |stop: &watch::Receiver<bool>| *stop.borrow();
        let slot = envelope.slot;
        if !self.late.is_near(slot) || self.late.stop.as_ref().is_some_and(is_stopped) {
            return;
        }
        let root = tried.root();
        let place = match self.late.keep(is_block, peer(message), slot, &envelope.ssz) {
            Ok(place) => place,
            Err(why) => {
                tracing::debug!(
                    slot,
                    is_block,
                    ?why,
                    "the core was late for a message: not kept"
                );
                if is_block && why != NotKept::Copy {
                    // The validation did not decode it: a decode for its root, within bounds.
                    let decoded = || {
                        let peer = peer(message);
                        let takes = self.late.takes_decode(peer, slot, &envelope.ssz);
                        takes.then(|| self.root_of(envelope)).flatten()
                    };
                    if let Some(root) = root.or_else(decoded) {
                        self.ask_by_root(root, slot, message);
                    }
                }
                return;
            }
        };
        tracing::info!(
            slot,
            is_block,
            "the core was late for a message: a later check"
        );
        let (dispatch, message) = (self.clone(), message.clone());
        let mut stop = self.late.stop.clone();
        let end = Instant::now() + LATE_WINDOW;
        ipc::spawn_in_span(async move {
            let _place = place;
            let checked = dispatch.check_late(kind, &message, tried.back, root, end);
            match before_stop(&mut stop, checked).await {
                None => {}
                Some(Ok(())) => {
                    tracing::info!(slot, is_block, "the later check took the late message");
                }
                Some(Err(Refusal::Ignore(reason, why))) => {
                    tracing::info!(slot, is_block, %reason, why, "the later check: IGNORE");
                }
                Some(Err(Refusal::Reject(why))) => {
                    tracing::warn!(slot, is_block, why, "the later check: REJECT");
                }
            }
        });
    }

    /// The validation of `message` again (see the module docs). `back` is the place of the validation
    /// before, and `root` the root of the block if that validation decoded it. The waits for a place
    /// end at `end`. `Ok` as for an ACCEPT: the block is in `Seen` with its import, or the envelope is
    /// with the core. A block with an IGNORE goes to the parent fetch.
    async fn check_late(
        &self,
        kind: ObjectKind,
        message: &pb::GossipMessage,
        mut back: Option<watch::Receiver<()>>,
        mut root: Option<Root>,
        end: Instant,
    ) -> Result<(), Refusal> {
        let Some(envelope) = &message.payload else {
            return Err(ignore("no_payload", "no payload of the topic"));
        };
        let mut checked = Err(ignore(
            "core_deadline",
            "the chain core was not free in time",
        ));
        for tries in 0..MAX_LATE_TRIES {
            let is_free = match back.take() {
                Some(back) => is_back(back, end).await,
                // The try before got no place, so no place tells when the core is free.
                None if tries > 0 => pause(self.timeout, end).await,
                None => true,
            };
            if !is_free {
                break;
            }
            let mut tried = Tried::default();
            let deadline = Instant::now() + self.timeout;
            checked = self
                .object(kind, envelope, message, deadline, &mut tried)
                .await;
            root = root.or_else(|| tried.root());
            back = tried.back;
            let again = |reason: &str| is_late(reason) || is_no_place(reason);
            if !matches!(&checked, Err(Refusal::Ignore(reason, _)) if again(reason)) {
                break;
            }
        }
        // `Seen` has a block of that slot and proposer: its import runs, or it is another block.
        let asks = |reason: &str| reason != ALREADY_SEEN;
        let asks = matches!(&checked, Err(Refusal::Ignore(reason, _)) if asks(reason));
        if kind == ObjectKind::SignedBeaconBlock && asks {
            // No try decoded the block: one decode here, of a kept message.
            if let Some(root) = root.or_else(|| self.root_of(envelope)) {
                self.ask_by_root(root, envelope.slot, message);
            }
        }
        checked
    }

    /// The root of the block in `envelope`, if the bytes decode.
    fn root_of(&self, envelope: &Envelope) -> Option<Root> {
        let block = self.decode_block(envelope).ok()?;
        Some(block.message.tree_hash_root())
    }

    /// Tells the parent fetch of the block `root` at `slot`, which came in `message`.
    fn ask_by_root(&self, root: Root, slot: Slot, message: &pb::GossipMessage) {
        if let Some(parents) = &self.parents {
            parents.want_block(root, slot, peer(message));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOT: Slot = 9;
    const SLOT_MS: u64 = 6_000;

    fn peer_key(n: u64) -> PeerKey {
        PeerKey::new(&format!("peer-{n}"))
    }

    /// The `n`-th message of `bytes` bytes.
    fn ssz(n: u8, bytes: usize) -> Vec<u8> {
        vec![n; bytes]
    }

    /// The messages of a clock that is `before_ms` before the start of [`SLOT`].
    fn late_before(before_ms: u64) -> Late {
        let now = u128::from(SLOT * SLOT_MS - before_ms);
        let mut late = Late::new();
        late.wall_slot = Some(wall_slot(0, SLOT_MS, Arc::new(move || now)));
        late
    }

    #[test]
    fn only_the_slot_of_the_clock_and_the_one_before_are_kept() {
        // At the start of SLOT.
        let late = late_before(0);
        let near: Vec<_> = (SLOT - 2..=SLOT + 1)
            .map(|slot| late.is_near(slot))
            .collect();
        assert_eq!(near, [false, true, true, false]);
        assert!(!Late::new().is_near(SLOT), "no clock: nothing is kept");
    }

    /// Gossip takes a block up to 500 ms before its slot start, so such a block is near.
    #[test]
    fn a_block_within_the_clock_disparity_before_its_slot_is_near() {
        let early = late_before(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS);
        assert!(early.is_near(SLOT), "500 ms before the slot start");
        assert!(early.is_near(SLOT - 1) && early.is_near(SLOT - 2));
        let too_early = late_before(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS + 1);
        assert!(!too_early.is_near(SLOT), "501 ms before the slot start");
        // Before genesis the clock has no slot, and slot 0 starts within the disparity.
        let mut genesis = Late::new();
        genesis.wall_slot = Some(wall_slot(1_000, SLOT_MS, Arc::new(|| 600)));
        assert!(genesis.is_near(0) && !genesis.is_near(1));
    }

    /// The key of a block is its bytes, and no field of it: a forged block of the same slot and
    /// proposer does not take the place of the block of the proposer.
    #[test]
    fn a_message_has_one_copy_and_another_block_of_the_slot_has_a_place() {
        let late = late_before(0);
        let first = late.keep(true, peer_key(0), SLOT, &ssz(1, 200));
        let first = first.expect("the first block");
        let copy = late.keep(true, peer_key(1), SLOT, &ssz(1, 200));
        assert_eq!(copy.unwrap_err(), NotKept::Copy);
        let other = late.keep(true, peer_key(1), SLOT, &ssz(2, 200));
        assert!(other.is_ok(), "another block of the slot");
        drop(first);
        assert!(late.keep(true, peer_key(2), SLOT, &ssz(1, 200)).is_ok());
    }

    #[test]
    fn a_peer_has_one_block_and_one_envelope() {
        let late = late_before(0);
        let _block = late.keep(true, peer_key(0), SLOT, &ssz(1, 200));
        let second = late.keep(true, peer_key(0), SLOT, &ssz(2, 200));
        assert!(matches!(second.unwrap_err(), NotKept::Bound(_)));
        let envelope = late.keep(false, peer_key(0), SLOT, &ssz(1, 200));
        let envelope = envelope.expect("the envelope of the peer");
        let second = late.keep(false, peer_key(0), SLOT, &ssz(2, 200));
        assert!(matches!(second.unwrap_err(), NotKept::Bound(_)));
        drop(envelope);
        assert!(late.keep(false, peer_key(0), SLOT, &ssz(2, 200)).is_ok());
    }

    #[test]
    fn the_envelopes_do_not_take_the_places_of_the_blocks() {
        let late = late_before(0);
        let all = 0..u8::try_from(MAX_LATE_OF_KIND).unwrap();
        let keep = |is_block, n: u8| late.keep(is_block, peer_key(n.into()), SLOT, &ssz(n, 200));
        let envelopes: Vec<_> = all.clone().map(|n| keep(false, n)).collect();
        assert!(envelopes.iter().all(Result::is_ok));
        assert!(matches!(keep(false, 9).unwrap_err(), NotKept::Bound(_)));
        let blocks: Vec<_> = all.map(|n| keep(true, n)).collect();
        assert!(blocks.iter().all(Result::is_ok));
        assert!(matches!(keep(true, 9).unwrap_err(), NotKept::Bound(_)));
        drop((envelopes, blocks));
        let kept = late.kept.lock().unwrap();
        for share in kept.iter() {
            assert_eq!(
                (share.bytes, share.keys.len(), share.peers.len()),
                (0, 0, 0)
            );
        }
    }

    #[test]
    fn each_kind_has_its_own_bytes() {
        let late = late_before(0);
        let largest = ssz(1, MAX_LATE_BYTES_OF_KIND);
        let _large = late
            .keep(false, peer_key(0), SLOT, &largest)
            .expect("one envelope of the largest size");
        let next = late.keep(false, peer_key(1), SLOT, &ssz(2, 8));
        assert!(matches!(next.unwrap_err(), NotKept::Bound(_)));
        assert!(late.keep(true, peer_key(0), SLOT, &largest).is_ok());
    }

    /// The decodes for a root: one block of a peer in a slot, no copy, a bound for the slot, and the
    /// blocks of a slot that is not near any more are forgotten.
    #[test]
    fn the_decodes_for_a_root_are_bounded_for_a_peer_and_for_a_slot() {
        let late = late_before(0);
        assert!(late.takes_decode(peer_key(0), SLOT, &ssz(0, 200)));
        assert!(
            !late.takes_decode(peer_key(0), SLOT, &ssz(1, 200)),
            "its peer"
        );
        assert!(
            !late.takes_decode(peer_key(1), SLOT, &ssz(0, 200)),
            "a copy"
        );
        assert!(late.takes_decode(peer_key(0), SLOT - 1, &ssz(1, 200)));
        let most = u8::try_from(MAX_ROOT_DECODES_OF_SLOT).unwrap();
        for n in 1..most {
            assert!(late.takes_decode(peer_key(n.into()), SLOT, &ssz(n, 200)));
        }
        assert!(
            !late.takes_decode(peer_key(99), SLOT, &ssz(99, 200)),
            "the slot"
        );
        assert!(late.takes_decode(peer_key(99), SLOT + 7, &ssz(99, 200)));
        assert_eq!(
            late.decodes.lock().unwrap().len(),
            3,
            "the near slots, and this one"
        );
    }

    /// The reasons that the core and the dispatch give when the core was late, and no other.
    #[test]
    fn only_a_late_core_is_a_late_reason() {
        use crate::core::actor::refusal_kind;
        for why in [
            "the chain core was busy until the deadline",
            "the gossip item waited 500 ms in the queue",
        ] {
            assert!(is_late(refusal_kind(why)), "{why}");
        }
        assert!(is_late("core_deadline"));
        assert!(is_late("deadline_before_validation"));
        for kind in [
            refusal_kind("the caller stopped waiting for the answer"),
            refusal_kind("no state"),
            "no_bls_verdict",
            "core_queue_full",
            "peer_share",
            "core_stopped",
        ] {
            assert!(!is_late(kind), "{kind}");
        }
        assert!(is_no_place("peer_share") && is_no_place("core_queue_full"));
        let seen = gossip_validation::IgnoreReason::BeaconBlockAlreadySeen {
            slot: SLOT,
            proposer_index: 0,
        };
        assert_eq!(
            super::super::variant_kind(&format!("{seen:?}")),
            ALREADY_SEEN
        );
    }
}
