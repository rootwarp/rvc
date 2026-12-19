//! Which batch backfill asks for next, at which peer, and what an answer proves. No I/O and no time.
//!
//! The root of the next block down is always known: it is the `parent_root` of the lowest block. So an
//! answer links, or it does not, and one that links proves that each slot above its newest block is empty.
//!
//! | The answer | What follows |
//! |---|---|
//! | Its newest block has that root | the blocks link |
//! | Its newest block is in the slot just below, with another root | the peer is proven wrong |
//! | It has blocks that do not link, and there are slots above them | somebody left a block out |
//! | No block | it is held until a block below it links |
//!
//! A peer may leave out a block at the old end of its answer too. Those slots are held as an empty answer
//! of that peer. If somebody left a block out, all that is held is asked again, at peers that did not
//! answer for these slots. What each peer said stays as a claim until blocks that link prove or refute it.

use super::blocks::Lowest;
use crate::range::batch::{Batch, MAX_ATTEMPTS};
use crate::range::peers::{PeerId, PeerStatus, PeerView};
use crate::range::validate::Checked;
use consensus_types::primitives::{Epoch, Root, Slot};
use std::collections::{BTreeMap, VecDeque};

/// What a peer said about some slots, while nothing proves or refutes it.
#[derive(Debug)]
struct Claim {
    peer: PeerId,
    start: Slot,
    last: Slot,
    /// The newest block there. `None` if it said that there is no block.
    tip: Option<(Slot, Root)>,
}

impl Claim {
    fn of(batch: &Batch, tip: Option<(Slot, Root)>) -> Option<Self> {
        Some(Self {
            peer: batch.serving_peer()?.clone(),
            start: batch.start_slot(),
            last: batch.last_slot(),
            tip,
        })
    }

    /// If it is true, by the blocks that link now. `None` if it is about slots below them.
    fn is_true(&self, linked: &[Checked]) -> Option<bool> {
        let lowest = linked.first()?.slot;
        match self.tip {
            Some((slot, _)) if slot < lowest => None,
            Some(tip) => Some(linked.iter().any(|block| (block.slot, block.root) == tip)),
            None if linked
                .iter()
                .any(|block| (self.start..=self.last).contains(&block.slot)) =>
            {
                Some(false)
            }
            None => (lowest <= self.start).then_some(true),
        }
    }
}

/// What an answer proved.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// The blocks link. These peers said something else before.
    Linked { liars: Vec<PeerId> },
    /// It is held, or asked again. Nobody is proven wrong.
    Open,
    /// The peer that sent it is wrong.
    WrongParent,
}

/// The way down from the anchor. At most one batch is in flight, the first one of `queue`.
#[derive(Debug)]
pub(super) struct Walk {
    slots_per_epoch: u64,
    /// A peer that finalized this epoch has the anchor, and so each block below it.
    finalized: Epoch,
    lowest: Lowest,
    /// Empty answers below `lowest`, the newest first.
    held: Vec<Batch>,
    /// The batches that wait, below `held`, the newest first.
    queue: VecDeque<Batch>,
    claims: Vec<Claim>,
    /// The Status of each peer, and the number of its last request. The lowest number waits longest.
    peers: BTreeMap<PeerId, (PeerStatus, u64)>,
    last_number: u64,
}

impl Walk {
    pub(super) fn new(from: Lowest, slots_per_epoch: u64) -> Self {
        Self {
            slots_per_epoch,
            finalized: from.slot.div_ceil(slots_per_epoch.max(1)),
            lowest: from,
            held: Vec::new(),
            queue: VecDeque::new(),
            claims: Vec::new(),
            peers: BTreeMap::new(),
            last_number: 0,
        }
    }

    pub(super) fn lowest(&self) -> Lowest {
        self.lowest
    }

    /// Plans the next batch, if none waits, and leaves out the slots before `stop`. The batch to ask for,
    /// or `None` if there is none above `stop`. Not to be called while one is in flight.
    pub(super) fn plan(&mut self, stop: Slot) -> Option<&Batch> {
        self.queue.retain_mut(|batch| batch.raise(stop));
        if self.queue.is_empty() {
            let floor = self.held.last().map_or(self.lowest.slot, Batch::start_slot);
            self.queue
                .extend(Batch::before(floor, stop, self.slots_per_epoch));
        }
        self.queue.front()
    }

    /// Gives the first batch to a peer. `None` if no peer can have it: only a Status update helps then.
    pub(super) fn ask(&mut self) -> Option<(PeerId, Batch)> {
        let peer = self.peer_for(self.queue.front()?)?;
        self.last_number += 1;
        if let Some((_, turn)) = self.peers.get_mut(&peer) {
            *turn = self.last_number;
        }
        let batch = self.queue.front_mut()?;
        batch.ask(peer.clone(), self.last_number);
        Some((peer, batch.clone()))
    }

    /// The peer with the fewest failures and claims for these slots, then the one that waits longest.
    fn peer_for(&self, batch: &Batch) -> Option<PeerId> {
        let able = self
            .peers
            .iter()
            .filter(|(_, (status, _))| status.serves(batch, self.finalized));
        let (doubts, _, peer) = able
            .map(|(id, (_, turn))| (self.doubts(id, batch), turn, id))
            .min()?;
        // A batch with `MAX_ATTEMPTS` does not repeat: a Status update does not change that.
        (doubts == 0 || batch.may_repeat()).then(|| peer.clone())
    }

    fn doubts(&self, peer: &PeerId, batch: &Batch) -> usize {
        let claims = self.claims.iter().filter(|claim| {
            claim.peer == *peer
                && claim.start <= batch.last_slot()
                && batch.start_slot() <= claim.last
        });
        batch.failures_of(peer) + claims.count()
    }

    /// A Status update. `false` if the peer of the open request is gone: its batch waits again.
    pub(super) fn set_peers(&mut self, view: PeerView) -> bool {
        let mut before = std::mem::take(&mut self.peers);
        for (id, status) in view.into_peers() {
            let turn = before.remove(&id).map_or_else(
                || {
                    self.last_number += 1;
                    self.last_number
                },
                |(_, turn)| turn,
            );
            self.peers.insert(id, (status, turn));
        }
        let gone = self
            .queue
            .front()
            .and_then(Batch::asked)
            .is_some_and(|peer| !self.peers.contains_key(peer));
        if gone {
            self.give_back();
        }
        self.queue.iter_mut().for_each(Batch::status_update);
        !gone
    }

    /// The open request ended, and its peer did not fail.
    pub(super) fn give_back(&mut self) {
        if let Some(batch) = self.queue.front_mut() {
            batch.give_back();
        }
    }

    /// The open request failed. The batch waits again.
    pub(super) fn fail(&mut self) {
        if let Some(batch) = self.queue.front_mut() {
            batch.fail();
            alert(batch);
        }
    }

    /// The answer is too large for us. The newer half is next. A batch of one slot cannot be cut, and that
    /// is a failure.
    pub(super) fn cut(&mut self) {
        match self.queue.front_mut().and_then(Batch::cut) {
            Some(newer) => self.queue.push_front(newer),
            None => self.fail(),
        }
    }

    /// The open request has an answer, whose blocks are checked and link to each other.
    pub(super) fn answered(&mut self, checked: &[Checked]) -> Step {
        let Some(mut batch) = self.queue.pop_front() else {
            return Step::Open;
        };
        batch.downloaded();
        let (Some(first), Some(tip)) = (checked.first(), checked.last()) else {
            self.held.push(batch);
            return Step::Open;
        };
        if tip.root == self.lowest.parent_root {
            let liars = self.settle(checked);
            self.lowest = Lowest {
                slot: first.slot,
                parent_root: first.parent,
            };
            self.held.clear();
            self.held.extend(batch.until(first.slot));
            return Step::Linked { liars };
        }
        if tip.slot + 1 == self.lowest.slot {
            self.queue.push_front(batch);
            self.fail();
            return Step::WrongParent;
        }
        self.claims
            .extend(Claim::of(&batch, Some((tip.slot, tip.root))));
        self.ask_again(batch);
        while let Some(empty) = self.held.pop() {
            self.claims.extend(Claim::of(&empty, None));
            self.ask_again(empty);
        }
        Step::Open
    }

    fn ask_again(&mut self, mut batch: Batch) {
        if let Some(peer) = batch.serving_peer().cloned() {
            batch.dispute_peer(&peer);
            alert(&batch);
        }
        self.queue.push_front(batch);
    }

    /// Takes out each claim that `linked` proves or refutes. The peers of the false ones, each once.
    fn settle(&mut self, linked: &[Checked]) -> Vec<PeerId> {
        let mut liars = Vec::new();
        self.claims.retain(|claim| {
            let is_true = claim.is_true(linked);
            if is_true == Some(false) && !liars.contains(&claim.peer) {
                liars.push(claim.peer.clone());
            }
            is_true.is_none()
        });
        liars
    }
}

/// Says once that `batch` waits for a peer that did not fail it.
fn alert(batch: &Batch) {
    if batch.attempts() == MAX_ATTEMPTS {
        let slot = batch.start_slot();
        tracing::error!(
            slot,
            attempts = MAX_ATTEMPTS,
            "backfill: the batch is paused"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPE: u64 = 32;

    fn root(n: u8) -> Root {
        Root::repeat_byte(n)
    }

    /// The block `n` in `slot`, on block `parent`.
    fn block(slot: Slot, parent: u8, n: u8) -> Checked {
        Checked {
            slot,
            parent: root(parent),
            root: root(n),
        }
    }

    fn walk(slot: Slot, parent: u8, peers: &[&str]) -> Walk {
        let mut walk = Walk::new(
            Lowest {
                slot,
                parent_root: root(parent),
            },
            SPE,
        );
        walk.set_peers(view(peers));
        walk
    }

    fn view(peers: &[&str]) -> PeerView {
        let status = PeerStatus {
            finalized_epoch: 99,
            head_slot: 9_999,
            earliest_available_slot: 0,
        };
        peers.iter().map(|id| (PeerId::new(*id), status)).collect()
    }

    /// The next request: its peer, its first slot and its last slot.
    fn ask(walk: &mut Walk) -> Option<(String, Slot, Slot)> {
        walk.plan(1)?;
        let (peer, batch) = walk.ask()?;
        Some((peer.to_string(), batch.start_slot(), batch.last_slot()))
    }

    fn asked(peer: &str, start: Slot, last: Slot) -> Option<(String, Slot, Slot)> {
        Some((peer.into(), start, last))
    }

    /// The batches have no gap and no overlap, and end at the edges of range sync and at the stop slot.
    #[test]
    fn batches_cover_each_slot_once() {
        let mut walk = walk(300, 9, &["a"]);
        let mut batches = Vec::new();
        while let Some(batch) = walk.plan(70) {
            batches.push((batch.start_slot(), batch.last_slot()));
            walk.ask().unwrap();
            walk.answered(&[]);
        }
        assert_eq!(batches, [(256, 299), (128, 255), (70, 127)]);
    }

    /// The window moved past the batches that wait.
    #[test]
    fn a_batch_below_the_window_is_dropped() {
        let mut walk = walk(300, 9, &["a"]);
        assert_eq!(walk.plan(1).unwrap().start_slot(), 256);
        let batch = walk.plan(280).unwrap();
        assert_eq!((batch.start_slot(), batch.count()), (280, 20));
        assert!(walk.plan(299).is_some());
        assert!(walk.plan(300).is_none());
    }

    #[test]
    fn the_newer_half_of_a_cut_batch_is_next() {
        let mut walk = walk(129, 9, &["a"]);
        ask(&mut walk).unwrap();
        walk.answered(&[block(128, 8, 9)]);
        assert_eq!(ask(&mut walk), asked("a", 1, 127));
        walk.cut();
        assert_eq!(ask(&mut walk), asked("a", 64, 127));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("a", 1, 63));
    }

    /// One slot has no halves. The peer fails, so the batch does not go to it again at once.
    #[test]
    fn a_batch_of_one_slot_fails_instead() {
        let mut walk = walk(2, 9, &["a"]);
        assert_eq!(ask(&mut walk), asked("a", 1, 1));
        walk.cut();
        assert_eq!(ask(&mut walk), None);
    }

    /// Two empty answers are held, and then a block does not link. `c` gave the block, and it is right.
    /// Each batch goes to a peer that said nothing about it, also after a Status update.
    #[test]
    fn a_dispute_asks_each_peer_about_other_slots() {
        let mut walk = walk(384, 9, &["a", "b", "c"]);
        assert_eq!(ask(&mut walk), asked("a", 256, 383));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("b", 128, 255));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("c", 1, 127));
        let below = block(100, 7, 8);
        assert_eq!(walk.answered(&[below]), Step::Open);
        walk.set_peers(view(&["a", "b", "c"]));

        assert_eq!(ask(&mut walk), asked("b", 256, 383));
        walk.answered(&[]);
        assert_eq!(ask(&mut walk), asked("a", 128, 255));
        let linked = walk.answered(&[block(200, 8, 9)]);
        assert_eq!(
            linked,
            Step::Linked {
                liars: vec![PeerId::new("b")]
            }
        );
        assert_eq!(
            walk.lowest(),
            Lowest {
                slot: 200,
                parent_root: root(8)
            }
        );
        // The slots 128 to 199 are an empty answer of `a` now. `c` gave a block of the next batch.
        assert_eq!(ask(&mut walk), asked("b", 1, 127));
        assert_eq!(walk.answered(&[below]), Step::Linked { liars: vec![] });
        assert!(walk.claims.is_empty(), "{:?}", walk.claims);
    }

    /// A block that the chain does not have is a lie, if its slot is empty or has another block.
    #[test]
    fn a_claim_of_another_block_is_refuted() {
        for lie in [block(50, 1, 2), block(90, 1, 2), block(40, 1, 2)] {
            let mut walk = walk(128, 9, &["a", "b"]);
            assert_eq!(ask(&mut walk), asked("a", 1, 127));
            assert_eq!(walk.answered(&[lie]), Step::Open);
            assert_eq!(ask(&mut walk), asked("b", 1, 127));
            let linked = walk.answered(&[block(30, 6, 7), block(50, 7, 8), block(60, 8, 9)]);
            assert_eq!(
                linked,
                Step::Linked {
                    liars: vec![PeerId::new("a")]
                },
                "{lie:?}"
            );
        }
    }

    /// Five disputes pause the batch. Only a peer that said nothing about it gets it then.
    #[test]
    fn five_disputes_pause_the_batch() {
        let mut walk = walk(128, 9, &["a"]);
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(ask(&mut walk), asked("a", 1, 127));
            assert_eq!(walk.answered(&[block(50, 1, 2)]), Step::Open);
            assert_eq!(ask(&mut walk), None);
            walk.set_peers(view(&["a"]));
        }
        assert_eq!(ask(&mut walk), None);
        walk.set_peers(view(&["a", "b"]));
        assert_eq!(ask(&mut walk), asked("b", 1, 127));
    }
}
