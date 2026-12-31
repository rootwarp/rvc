//! The targets of the repeated lookups: the periodic ones and those of `FindPeers`.
//!
//! discv5 asks a node only for three log2 distances (`findnode_log2distance`): the one from it
//! to the target of the lookup, one more and one less. At 256 there is no distance above, so it
//! asks for 256, 255 and 254. From a random target that distance is 256 for half of the
//! targets, 255 for a quarter, and so on. A peer that is close to the only node that knows it
//! is thus asked for rarely: at distance 242, by one random target in about 9,000.
//!
//! [`LookupTargets`] gives every second lookup a *near* target instead: an ID at distance 255,
//! 252, … 234 from a boot node in turn ([`NEAR_BANDS`]). It has the bits of the boot node above
//! the bit of that distance, the other value in that bit, and random bits below it, so the
//! distance is exact and no two lookups share a target. The boot node is then asked for 254 to
//! 256, 251 to 253, … 233 to 235: each distance from 256 down to [`LOWEST_NEAR_DISTANCE`] once
//! in [`round`] lookups. The other lookups keep their random target, which gives the spread
//! over the ID space.
//!
//! **Two counts.** The periodic lookups and those of `FindPeers` count their lookups apart
//! ([`Lookup`]). With one count for both, two callers that take turns one to one would give all
//! the near targets to one of them, and a periodic lookup that returns one peer (`lookup_peers`)
//! can end before it asks the peer that the boot node named.
//!
//! **What picks a near target.** The count of the lookups, and the boot nodes of our own
//! config ([`LookupTargets::add_boot_node`]). The routing table only turns the near targets
//! off: a table of [`SMALL_TABLE`] records or more, or one without the boot node, gets a random
//! target. No record that a remote node gave us is the base of a target, so a remote node can
//! move no target towards an ID that it chose. It can add records until the table is no longer
//! small, and then every target is random, as before.

use crate::enr::NodeId;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How many distances discv5 asks one node for (its `DISTANCES_TO_REQUEST_PER_PEER`): the one
/// from that node to the target, one more and one less.
const DISTANCES_PER_REQUEST: u64 = 3;

/// The distance from the boot node to the first near target, which asks for 254, 255 and 256.
const TOP_NEAR_DISTANCE: u64 = 255;

/// How many near targets one boot node has. They are three distances apart, what discv5 asks
/// one node for.
pub const NEAR_BANDS: u64 = 8;

/// The least distance from a boot node that a near target asks for. A given pair of node IDs
/// is closer than this with a probability of 2^-24.
pub const LOWEST_NEAR_DISTANCE: u64 =
    TOP_NEAR_DISTANCE - DISTANCES_PER_REQUEST * (NEAR_BANDS - 1) - 1;

/// A routing table with this many records or more gets random targets only: one bucket of
/// discv5, which is also the most that one lookup returns. On a network of that size more than
/// one node knows a peer, and a random target finds it.
pub const SMALL_TABLE: usize = 16;

/// How many lookups in a row ask each of `boot_nodes` boot nodes for every distance from 256
/// down to [`LOWEST_NEAR_DISTANCE`], while the table is small: 16 for one boot node.
#[must_use]
pub const fn round(boot_nodes: u64) -> u64 {
    2 * NEAR_BANDS * boot_nodes
}

/// Whose lookup a target is for. Each has its own count, so each gets a near target for every
/// second one of its own lookups, whatever the order of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// A periodic lookup of the process.
    Periodic,
    /// A lookup of `FindPeers`.
    FindPeers,
}

/// The targets of the repeated lookups of one node, in the order of the lookups.
#[derive(Debug, Default)]
pub struct LookupTargets {
    /// The bases of the near targets, in the order of the config. Only
    /// [`Self::add_boot_node`] grows it.
    boot_nodes: Mutex<Vec<NodeId>>,
    /// How many targets [`Self::next`] gave the periodic lookups.
    periodic: AtomicU64,
    /// How many targets [`Self::next`] gave the lookups of `FindPeers`.
    find_peers: AtomicU64,
}

impl LookupTargets {
    /// Makes the node `id` of our own config a base of the near targets. Never call it for a
    /// record that came from the network or from the saved table.
    pub fn add_boot_node(&self, id: NodeId) {
        let mut boot_nodes = self.boot_nodes();
        if !boot_nodes.contains(&id) {
            boot_nodes.push(id);
        }
    }

    /// The target of the next lookup of `lookup`. `table` gives the node IDs of the routing
    /// table; only a lookup whose turn is a near one reads it.
    pub fn next(&self, lookup: Lookup, table: impl FnOnce() -> Vec<NodeId>) -> NodeId {
        self.next_with(lookup, table, NodeId::random())
    }

    /// [`Self::next`] with the random ID `random`: the target of a random turn, and the lower
    /// bits of a near target.
    fn next_with(
        &self,
        lookup: Lookup,
        table: impl FnOnce() -> Vec<NodeId>,
        random: NodeId,
    ) -> NodeId {
        let count = match lookup {
            Lookup::Periodic => &self.periodic,
            Lookup::FindPeers => &self.find_peers,
        };
        let turn = count.fetch_add(1, Ordering::Relaxed);
        // A random turn takes no lock, and the lock is free again before the table is read.
        let Some((boot, distance)) = self.near_base(turn) else {
            return random;
        };
        let table = table();
        if table.len() < SMALL_TABLE && table.contains(&boot) {
            at_distance(&boot, distance, &random)
        } else {
            random
        }
    }

    /// The boot node of the near target of lookup number `turn` (from 0) of one count, and the
    /// distance of that target from it. `None` when that lookup gets a random target: every
    /// lookup with an even number, and every one of a node without a boot node.
    fn near_base(&self, turn: u64) -> Option<(NodeId, u64)> {
        if turn.is_multiple_of(2) {
            return None;
        }
        let boot_nodes = self.boot_nodes();
        let bases = u64::try_from(boot_nodes.len()).ok().filter(|n| *n > 0)?;
        // Every boot node gets a band before the next band starts: the far distances, where
        // most peers are, come first for each of them.
        let near_turn = turn / 2;
        let boot = boot_nodes.get(usize::try_from(near_turn % bases).ok()?)?;
        let band = (near_turn / bases) % NEAR_BANDS;
        Some((*boot, TOP_NEAR_DISTANCE - DISTANCES_PER_REQUEST * band))
    }

    fn boot_nodes(&self) -> MutexGuard<'_, Vec<NodeId>> {
        self.boot_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The node ID at log2 distance `distance` (1 to 256) from `node`: the bits of `node` above the
/// bit of that distance, the other value in that bit, and the bits of `low` below it.
fn at_distance(node: &NodeId, distance: u64, low: &NodeId) -> NodeId {
    let (mut raw, low) = (node.raw(), low.raw());
    let bit = distance.clamp(1, 256) - 1;
    // Bit 0 is the lowest bit of the last byte.
    let byte = usize::try_from(bit / 8).map_or(0, |byte| 31 - byte);
    let changed = 1u8 << (bit % 8);
    let below = changed - 1;
    raw[byte] = ((raw[byte] ^ changed) & !below) | (low[byte] & below);
    raw[byte + 1..].copy_from_slice(&low[byte + 1..]);
    NodeId::new(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use discv5::Key;
    use std::collections::BTreeSet;

    /// A node ID whose bytes are all `byte`.
    fn id(byte: u8) -> NodeId {
        NodeId::new(&[byte; 32])
    }

    /// The random IDs that the tests give in place of a drawn one: no bit set, every bit set,
    /// and mixed ones. No test depends on what a draw gives.
    const RANDOMS: [u8; 5] = [0x00, 0xff, 0x55, 0xaa, 0xa5];

    /// The distance of the near target of each band from its boot node.
    const BANDS: [u64; 8] = [255, 252, 249, 246, 243, 240, 237, 234];

    /// The log2 distance from `a` to `b`, 0 for the same ID.
    fn distance(a: &NodeId, b: &NodeId) -> u64 {
        Key::from(*a).log2_distance(&Key::from(*b)).unwrap_or(0)
    }

    /// The distances that discv5 asks `node` for in a lookup towards `target`
    /// (`findnode_log2distance` for three distances): the distance, one more and one less, and
    /// at 256, where there is none above, the two below.
    fn asked(node: &NodeId, target: &NodeId) -> BTreeSet<u64> {
        let top = (distance(node, target) + 1).min(256);
        (top - 2..=top).collect()
    }

    /// Whether bit `bit` of `id` is set; bit 0 is the lowest bit of the last byte.
    fn bit(id: &NodeId, bit: u64) -> bool {
        let byte = 31 - usize::try_from(bit / 8).unwrap();
        id.raw()[byte] >> (bit % 8) & 1 == 1
    }

    /// The targets of a node with `boot_nodes`, all of them in its table.
    fn targets_of(boot_nodes: &[NodeId]) -> LookupTargets {
        let targets = LookupTargets::default();
        for boot in boot_nodes {
            targets.add_boot_node(*boot);
        }
        targets
    }

    /// The next target of `lookup` with `table` and `random`, and whether its turn is a near
    /// one: only such a turn reads the table.
    fn next(
        targets: &LookupTargets,
        lookup: Lookup,
        table: &[NodeId],
        random: NodeId,
    ) -> (NodeId, bool) {
        let mut near = false;
        let table = || {
            near = true;
            table.to_vec()
        };
        let target = targets.next_with(lookup, table, random);
        (target, near)
    }

    /// The distances that the near targets of `lookups` periodic lookups in a row ask `boot`
    /// for, after `first` earlier ones.
    fn asked_in(
        first: u64,
        lookups: u64,
        boot_nodes: &[NodeId],
        boot: &NodeId,
        random: NodeId,
    ) -> BTreeSet<u64> {
        let targets = targets_of(boot_nodes);
        targets.periodic.store(first, Ordering::Relaxed);
        (0..lookups)
            .map(|_| next(&targets, Lookup::Periodic, boot_nodes, random))
            .filter(|(target, near)| *near && distance(boot, target) < 256)
            .flat_map(|(target, _)| asked(boot, &target))
            .collect()
    }

    /// Any 16 lookups in a row ask the only boot node for every distance from 256 down to 233,
    /// and so for the distance 242 of #2103, whatever the lower bits of the targets.
    #[test]
    fn one_round_asks_the_boot_node_for_every_near_distance() {
        assert_eq!(round(1), 16);
        assert_eq!(LOWEST_NEAR_DISTANCE, 233);
        let boot = id(0x5a);
        let every: BTreeSet<u64> = (LOWEST_NEAR_DISTANCE..=256).collect();
        for random in RANDOMS.map(id) {
            for first in 0..40 {
                let asked = asked_in(first, round(1), &[boot], &boot, random);
                assert_eq!(asked, every, "the lookups from {first}");
                assert!(asked.contains(&242));
            }
        }
    }

    /// #2135: the lookups of `FindPeers` and the periodic ones take turns one to one. Each of
    /// the two gets a near target for every second lookup of its own, and its near targets ask
    /// the boot node for every near distance in one round. With one count for both, the first
    /// of the two would get random targets only.
    #[test]
    fn the_periodic_lookups_and_find_peers_each_get_every_near_distance() {
        let boot = id(0x5a);
        let every: BTreeSet<u64> = (LOWEST_NEAR_DISTANCE..=256).collect();
        for order in [
            [Lookup::FindPeers, Lookup::Periodic],
            [Lookup::Periodic, Lookup::FindPeers],
        ] {
            for random in RANDOMS.map(id) {
                let targets = targets_of(&[boot]);
                let mut asked_by = [BTreeSet::new(), BTreeSet::new()];
                let mut random_turns = [0, 0];
                for _ in 0..round(1) {
                    for (n, lookup) in order.into_iter().enumerate() {
                        match next(&targets, lookup, &[boot], random) {
                            (target, true) => asked_by[n].extend(asked(&boot, &target)),
                            (_, false) => random_turns[n] += 1,
                        }
                    }
                }
                assert_eq!(asked_by, [every.clone(), every.clone()], "{order:?}");
                assert_eq!(random_turns, [8, 8], "{order:?}");
            }
        }
    }

    /// With two boot nodes a round is twice as long, and it asks both for every near distance.
    /// The first byte of the two differs in its top bit, so a near target of one is at distance
    /// 256 from the other and counts for its own base only.
    #[test]
    fn the_boot_nodes_take_turns() {
        let boot_nodes = [id(0x11), id(0xee)];
        let every: BTreeSet<u64> = (LOWEST_NEAR_DISTANCE..=256).collect();
        for random in RANDOMS.map(id) {
            for first in 0..40 {
                for boot in &boot_nodes {
                    let asked = asked_in(first, round(2), &boot_nodes, boot, random);
                    assert_eq!(asked, every, "the lookups from {first}");
                }
            }
        }
        // A node that is twice in the config is one base.
        let targets = targets_of(&[boot_nodes[0], boot_nodes[0]]);
        assert_eq!(*targets.boot_nodes(), [boot_nodes[0]]);
    }

    /// A near target is at the exact distance of its band from the boot node, with the bits of
    /// the boot node above the bit of that distance and the bits of the random ID below it. So
    /// a boot node has no fixed set of targets.
    #[test]
    fn a_near_target_keeps_its_distance_whatever_its_lower_bits() {
        for node in [0x00, 0xff, 0x5a].map(id) {
            for random in RANDOMS.map(id) {
                for wanted in 1..=256 {
                    let target = at_distance(&node, wanted, &random);
                    assert_eq!(distance(&node, &target), wanted);
                    let changed = wanted - 1;
                    assert!((changed + 1..256).all(|b| bit(&target, b) == bit(&node, b)));
                    assert!((0..changed).all(|b| bit(&target, b) == bit(&random, b)));
                }
            }
        }
        let boot = id(0x5a);
        let targets = targets_of(&[boot]);
        // The targets of `next` have drawn lower bits, and the distances of the bands.
        let drawn: Vec<NodeId> = (0..round(1))
            .map(|_| targets.next(Lookup::FindPeers, || vec![boot]))
            .collect();
        let near_turns = drawn.iter().skip(1).step_by(2);
        let distances: Vec<u64> = near_turns.map(|target| distance(&boot, target)).collect();
        assert_eq!(distances, BANDS);
        assert_ne!(
            at_distance(&boot, 255, &id(0x00)),
            at_distance(&boot, 255, &id(0xff))
        );
    }

    /// Every second lookup keeps its random target, and so does every lookup of a node without
    /// a boot node. Such a lookup reads no table.
    #[test]
    fn the_other_lookups_get_a_random_target() {
        let boot = id(0x5a);
        let random = id(0xa5);
        let (with_boot, without) = (targets_of(&[boot]), targets_of(&[]));
        for turn in 0..64 {
            let (target, near) = next(&with_boot, Lookup::Periodic, &[boot], random);
            assert_eq!(near, turn % 2 == 1, "lookup {turn}");
            assert_eq!(target == random, turn % 2 == 0, "lookup {turn}");
            let no_table = || unreachable!("no boot node: no table is read");
            let target = without.next_with(Lookup::Periodic, no_table, random);
            assert_eq!(target, random, "no boot node");
        }
    }

    /// The table only turns the near targets off: at [`SMALL_TABLE`] records, or without the
    /// boot node whose turn it is. The random ID is at distance 256 from the boot node, so it
    /// is no near target.
    #[test]
    fn a_table_that_is_not_small_or_without_the_boot_node_gets_random_targets_only() {
        let boot = id(0x5a);
        let random = id(0xa5);
        let others = |n: u8| (1..=n).map(id).chain([boot]).collect::<Vec<_>>();
        assert_eq!(others(15).len(), SMALL_TABLE);
        let without_boot: Vec<NodeId> = (1..=3).map(id).collect();
        for (table, want) in [
            (others(14), true),
            (others(15), false),
            (without_boot, false),
            (Vec::new(), false),
        ] {
            let targets = targets_of(&[boot]);
            for turn in 0..64 {
                let (target, _) = next(&targets, Lookup::Periodic, &table, random);
                assert_eq!(target != random, want && turn % 2 == 1, "lookup {turn}");
            }
        }
    }

    /// No record of the table is the base of a target, and none moves one: a near target is the
    /// same whatever else the table holds.
    #[test]
    fn the_records_of_the_table_move_no_target() {
        let boot = id(0x5a);
        let crowded: Vec<NodeId> = (1..=14).map(id).chain([boot]).collect();
        for random in RANDOMS.map(id) {
            let (alone, among) = (targets_of(&[boot]), targets_of(&[boot]));
            for turn in 0..64 {
                let (target, near) = next(&alone, Lookup::Periodic, &[boot], random);
                let crowded = next(&among, Lookup::Periodic, &crowded, random);
                assert_eq!(crowded, (target, near), "lookup {turn}");
            }
        }
    }

    /// How long the random turn of the lock test may take. It takes no lock, so it ends at once.
    const NO_LOCK: std::time::Duration = std::time::Duration::from_secs(10);

    /// A random turn takes no lock on the boot nodes, and a near turn has given the lock back
    /// when it reads the table, which takes the lock of the routing table.
    ///
    /// The random turn runs on a thread of its own while this thread holds the lock. A turn
    /// that takes the lock waits for it there. This thread then gives the lock back after
    /// [`NO_LOCK`], and the test fails: on one thread it would wait for itself and never end.
    #[test]
    fn the_lock_of_the_boot_nodes_is_not_held_over_the_table() {
        let boot = id(0x5a);
        let random = id(0xa5);
        let targets = targets_of(&[boot]);
        let held = targets.boot_nodes();
        let (done, turn) = std::sync::mpsc::channel();
        let target = std::thread::scope(|scope| {
            let targets = &targets;
            scope.spawn(move || {
                let no_table = || unreachable!("a random turn reads no table");
                let _ = done.send(targets.next_with(Lookup::Periodic, no_table, random));
            });
            let target = turn.recv_timeout(NO_LOCK);
            // The scope ends with its thread, and a turn that waits for the lock ends with it.
            drop(held);
            target
        });
        assert_eq!(target, Ok(random), "a random turn took the lock");
        let table = || {
            assert!(targets.boot_nodes.try_lock().is_ok(), "the lock is free");
            vec![boot]
        };
        let near = targets.next_with(Lookup::Periodic, table, random);
        assert_eq!(distance(&boot, &near), 255);
    }
}
