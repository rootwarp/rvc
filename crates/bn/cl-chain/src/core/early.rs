//! The envelopes that gossip brought before the core could take them, and the blocks near the head
//! that still wait for an envelope (#2158).
//!
//! An envelope whose block is not committed yet is IGNORE, and so is one that waited for the core past
//! its deadline. Gossip does not bring either again. The core keeps no byte of such an envelope: its
//! signature cannot be checked without the block, so a peer could fill that memory. It remembers the
//! block root only ([`EarlyEnvelopes::note`]). When that block is committed, its envelope is asked for
//! by root at once ([`EarlyEnvelopes::take`]), and not when the next block needs the payload.
//!
//! A root is what a peer says, and nobody checked it. So each peer has places of its own: the set
//! keeps a root once for each peer that gave it.
//!
//! - the set has [`MAX_EARLY_ROOTS`] places, each a root with its slot and its peer: about 8 KiB;
//! - one peer has [`MAX_EARLY_ROOTS_PER_PEER`] of them, and its next root takes its own oldest place.
//!   So a peer does not own the root that another peer gave too, and cannot push it out;
//! - the slot in a place is what that peer said. A wrong one ends the place of that peer only;
//! - in a full set the new root takes the oldest place of the root that the most peers gave, and of
//!   those the one of the peer with the most places. So a root with one place stays while another
//!   root has two;
//! - a place ends [`MAX_EARLY_AGE_SLOTS`] slots after its slot, and a slot after the next one is not
//!   kept.
//!
//! A made-up root costs these bytes and nothing more, because no block with that root is committed.
//! As many peers as the set has places can push out a root, each with one made-up root. That takes
//! the early request only: the block then waits as one without a root here.
//!
//! The core is the peer with no name: it gives the root of a block whose import was paused while an
//! envelope of it waited, with the slot of the block.
//!
//! The payload of a block with a root here is not only suspected: the builder sent an envelope, so
//! the request by root goes on until the payload has a verdict, and the columns of the block do not
//! wait for gossip. A peer can make that sign up for a block whose payload is withheld. That costs
//! the rounds of one root until finality, as a block that names a withheld payload as its parent
//! does.
//!
//! A block near the head without such a root waits for its envelope on gossip
//! ([`EarlyEnvelopes::wait`]) until [`ENVELOPE_WAIT_BPS`] of its slot, and for
//! [`LATE_ENVELOPE_WAIT_MS`] if it is committed after that time. If the core has no envelope of it
//! then, the payload is only suspected, and the envelope is asked for by root in one round.
//! [`MAX_ENVELOPE_WAITS`] blocks wait at most, and the oldest one leaves for a new one.

use super::advance::PeerKey;
use consensus_types::primitives::{Root, Slot};
use std::collections::VecDeque;

/// The most places for block roots of envelopes that came before their block \[est\]: some slots of
/// envelopes, from half of the peers of a node.
pub const MAX_EARLY_ROOTS: usize = 64;

/// The most of those places for one peer \[est\]: a block of this slot, and one of the slot before.
pub const MAX_EARLY_ROOTS_PER_PEER: usize = 2;

/// How many slots after its slot a root is kept, and how far behind the wall clock a block is near
/// the head \[est\]. cl-sync brings the envelope of an older block with its batch. The column fetch
/// has the same rule for its second requests.
pub const MAX_EARLY_AGE_SLOTS: u64 = crate::da::fetch::NEAR_HEAD_SLOTS;

/// How far into its slot a block waits for its envelope on gossip, in basis points of the slot
/// \[est\]: half of the slot. The rest of the time until `PAYLOAD_ATTESTATION_DUE_BPS` is for the
/// request by root and for the EL.
pub const ENVELOPE_WAIT_BPS: u64 = 5_000;

/// The wait of a block that is committed after [`ENVELOPE_WAIT_BPS`] of its slot \[est\]: an
/// `ImportBatch` gives the envelope after its block, and gossip brings the envelope of a late block
/// after it.
pub const LATE_ENVELOPE_WAIT_MS: u64 = 1_000;

/// The most blocks that wait at once \[est\]: some blocks for each near slot.
pub const MAX_ENVELOPE_WAITS: usize = 8;

/// `true` if `slot` is at most [`MAX_EARLY_AGE_SLOTS`] before the slot `now` of the wall clock.
pub(super) fn is_near(slot: Slot, now: Slot) -> bool {
    slot.saturating_add(MAX_EARLY_AGE_SLOTS) >= now
}

/// The root of a block that an envelope named, with the slot of that payload, from `peer`.
struct Early {
    root: Root,
    slot: Slot,
    peer: PeerKey,
}

/// See the module docs.
#[derive(Default)]
pub(super) struct EarlyEnvelopes {
    /// The oldest first.
    seen: VecDeque<Early>,
    /// The end of each wait in Unix milliseconds, and its block. The oldest first.
    waits: VecDeque<(u128, Root)>,
}

impl EarlyEnvelopes {
    /// `peer` sent an envelope of block `root` with the payload slot `slot`, and the core could not
    /// take it. `now` is the slot of the wall clock.
    pub(super) fn note(&mut self, root: Root, slot: Slot, peer: PeerKey, now: Slot) {
        self.seen.retain(|early| is_near(early.slot, now));
        let has_place = |early: &Early| early.root == root && early.peer == peer;
        if self.seen.iter().any(has_place) || !is_near(slot, now) || slot > now.saturating_add(1) {
            return;
        }
        let of_peer = |of: &PeerKey| self.seen.iter().filter(|early| early.peer == *of).count();
        let of_root = |of: &Root| self.seen.iter().filter(|early| early.root == *of).count();
        let leaves = if of_peer(&peer) >= MAX_EARLY_ROOTS_PER_PEER {
            self.seen.iter().position(|early| early.peer == peer)
        } else if self.seen.len() >= MAX_EARLY_ROOTS {
            let weight = |early: &Early| (of_root(&early.root), of_peer(&early.peer));
            let most = self.seen.iter().map(weight).max();
            self.seen
                .iter()
                .position(|early| Some(weight(early)) == most)
        } else {
            None
        };
        if let Some(at) = leaves {
            self.seen.remove(at);
        }
        self.seen.push_back(Early { root, slot, peer });
    }

    /// `true` if an envelope of block `root` came before the core could take it. The root leaves.
    pub(super) fn take(&mut self, root: &Root) -> bool {
        let before = self.seen.len();
        self.seen.retain(|early| early.root != *root);
        self.seen.len() < before
    }

    /// Block `root` waits for its envelope on gossip until `until_ms` (Unix milliseconds).
    pub(super) fn wait(&mut self, root: Root, until_ms: u128) {
        if self.waits.len() >= MAX_ENVELOPE_WAITS {
            self.waits.pop_front();
        }
        self.waits.push_back((until_ms, root));
    }

    /// The end of the wait that ends first.
    pub(super) fn next_wait(&self) -> Option<u128> {
        self.waits.iter().map(|(until, _)| *until).min()
    }

    /// The blocks whose wait is over at `now_ms`. They leave.
    pub(super) fn take_waited(&mut self, now_ms: u128) -> Vec<Root> {
        let (over, waits) = std::mem::take(&mut self.waits)
            .into_iter()
            .partition(|(until, _)| *until <= now_ms);
        self.waits = waits;
        let over: VecDeque<(u128, Root)> = over;
        over.into_iter().map(|(_, root)| root).collect()
    }

    /// How many places the set has.
    #[cfg(test)]
    pub(super) fn roots(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Slot = 9;

    fn root(n: u64) -> Root {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        Root::from(bytes)
    }

    fn peer(n: usize) -> PeerKey {
        PeerKey::new(&format!("peer-{n}"))
    }

    /// The root of an early envelope is there one time, for the commit of its block.
    #[test]
    fn a_root_is_taken_once() {
        let mut early = EarlyEnvelopes::default();
        early.note(root(1), NOW, peer(1), NOW);
        early.note(root(1), NOW, peer(1), NOW);
        assert_eq!(early.roots(), 1);
        assert!(!early.take(&root(2)));
        assert!(early.take(&root(1)));
        assert!(!early.take(&root(1)));
    }

    /// A root leaves with its age, and a slot that no envelope can have yet is not kept.
    #[test]
    fn a_root_leaves_after_some_slots() {
        let mut early = EarlyEnvelopes::default();
        early.note(root(1), NOW, peer(1), NOW);
        early.note(root(2), NOW + 1, peer(2), NOW);
        early.note(root(3), NOW + 2, peer(3), NOW);
        early.note(root(4), NOW - MAX_EARLY_AGE_SLOTS - 1, peer(4), NOW);
        assert_eq!(early.roots(), 2);
        early.note(root(5), NOW + 3, peer(5), NOW + MAX_EARLY_AGE_SLOTS + 1);
        assert!(!early.take(&root(1)), "too old");
        assert!(early.take(&root(2)));
        assert!(early.take(&root(5)));
    }

    /// One peer fills its own share only: the root that another peer gave stays.
    #[test]
    fn one_peer_does_not_push_out_the_root_of_another() {
        let mut early = EarlyEnvelopes::default();
        early.note(root(0), NOW, peer(0), NOW);
        for n in 1..=1_000 {
            early.note(root(n), NOW, peer(1), NOW);
        }
        assert_eq!(early.roots(), 1 + MAX_EARLY_ROOTS_PER_PEER);
        assert!(early.take(&root(0)));
        assert!(early.take(&root(1_000)) && early.take(&root(999)));
        assert!(!early.take(&root(998)), "its own oldest root left");
    }

    /// A peer that gave a root first does not own it: the place of another peer for that root stays
    /// when the first peer fills its own places, and when it said a slot that is too old.
    #[test]
    fn a_peer_does_not_take_the_root_that_another_peer_gave_too() {
        for slot_of_first in [NOW, NOW - MAX_EARLY_AGE_SLOTS] {
            let mut early = EarlyEnvelopes::default();
            early.note(root(0), slot_of_first, peer(1), NOW);
            early.note(root(0), NOW, peer(2), NOW);
            for n in 1..=MAX_EARLY_ROOTS_PER_PEER as u64 {
                early.note(root(n), NOW + 1, peer(1), NOW + 1);
            }
            assert!(early.take(&root(0)), "the first said slot {slot_of_first}");
            assert!(!early.take(&root(0)), "each place of the root left");
        }
    }

    /// The set has its cap for any number of peers. A new root takes a place of a peer that has the
    /// most, so the only root of a peer stays while other peers have two.
    #[test]
    fn a_full_set_takes_the_place_of_the_peer_with_the_most() {
        let mut early = EarlyEnvelopes::default();
        early.note(root(0), NOW, peer(0), NOW);
        let mut n = 0;
        for of in 1..MAX_EARLY_ROOTS - 8 {
            for _ in 0..MAX_EARLY_ROOTS_PER_PEER {
                n += 1;
                early.note(root(n), NOW, peer(of), NOW);
            }
        }
        assert_eq!(early.roots(), MAX_EARLY_ROOTS);
        assert!(early.take(&root(0)), "the peer with one root keeps it");
        for of in 0..2 * MAX_EARLY_ROOTS {
            n += 1;
            early.note(root(n), NOW, peer(1_000 + of), NOW);
        }
        assert_eq!(
            early.roots(),
            MAX_EARLY_ROOTS,
            "the cap holds for many peers"
        );
    }

    /// A wait ends at its time, and the oldest one makes room.
    #[test]
    fn the_waits_are_bounded_and_end_at_their_time() {
        let mut early = EarlyEnvelopes::default();
        assert_eq!(early.next_wait(), None);
        for n in 0..=MAX_ENVELOPE_WAITS as u64 {
            early.wait(root(n), 1_000 - u128::from(n));
        }
        let first = 1_000 - MAX_ENVELOPE_WAITS as u128;
        assert_eq!(early.next_wait(), Some(first));
        assert_eq!(early.take_waited(first - 1), Vec::<Root>::new());
        let last = root(MAX_ENVELOPE_WAITS as u64);
        assert_eq!(early.take_waited(first), vec![last]);
        let rest = early.take_waited(1_000);
        assert_eq!(rest.len(), MAX_ENVELOPE_WAITS - 1, "block 0 made room");
        assert!(!rest.contains(&root(0)));
        assert_eq!(early.next_wait(), None);
    }
}
