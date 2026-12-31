//! The targets of the repeated lookups: the periodic ones and those of `FindPeers`.
//!
//! discv5 asks a node only for the three log2 distances next to the one from it to the target
//! of the lookup (`findnode_log2distance`: that distance, one more, one less). From a random
//! target that distance is 256 for half of the targets, 255 for a quarter, and so on. A peer
//! that is close to the only node that knows it is thus asked for rarely: at distance 242, by
//! one random target in about 9,000.
//!
//! [`LookupTargets`] gives every second lookup a *near* target instead: the ID of a boot node
//! with one bit changed, so that its distance from that boot node is 255, 252, … 234 in turn
//! ([`NEAR_BANDS`]). The boot node is then asked for 254 to 256, 251 to 253, … 233 to 235: each
//! distance from 256 down to [`LOWEST_NEAR_DISTANCE`] once in [`round`] lookups. The other
//! lookups keep their random target, which gives the spread over the ID space.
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

/// The targets of the repeated lookups of one node, in the order of the lookups.
#[derive(Debug, Default)]
pub struct LookupTargets {
    /// The bases of the near targets, in the order of the config. Only
    /// [`Self::add_boot_node`] grows it.
    boot_nodes: Mutex<Vec<NodeId>>,
    /// How many targets [`Self::next`] gave.
    turn: AtomicU64,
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

    /// The target of the next lookup. `table` gives the node IDs of the routing table; only a
    /// lookup whose turn is a near one reads it.
    pub fn next(&self, table: impl FnOnce() -> Vec<NodeId>) -> NodeId {
        let turn = self.turn.fetch_add(1, Ordering::Relaxed);
        let near = near_target(turn, &self.boot_nodes(), table);
        near.unwrap_or_else(NodeId::random)
    }

    fn boot_nodes(&self) -> MutexGuard<'_, Vec<NodeId>> {
        self.boot_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The near target of lookup number `turn` (from 0), or `None` when that lookup gets a random
/// one: every lookup with an even number, and every one while the table is not small or does
/// not hold the boot node whose turn it is.
fn near_target(
    turn: u64,
    boot_nodes: &[NodeId],
    table: impl FnOnce() -> Vec<NodeId>,
) -> Option<NodeId> {
    let bases = u64::try_from(boot_nodes.len()).ok()?;
    if turn.is_multiple_of(2) || bases == 0 {
        return None;
    }
    // Every boot node gets a band before the next band starts: the far distances, where most
    // peers are, come first for each of them.
    let near_turn = turn / 2;
    let boot = boot_nodes.get(usize::try_from(near_turn % bases).ok()?)?;
    let band = (near_turn / bases) % NEAR_BANDS;
    let table = table();
    (table.len() < SMALL_TABLE && table.contains(boot))
        .then(|| at_distance(boot, TOP_NEAR_DISTANCE - DISTANCES_PER_REQUEST * band))
}

/// The node ID that differs from `node` in one bit, at log2 distance `distance` (1 to 256).
fn at_distance(node: &NodeId, distance: u64) -> NodeId {
    let mut raw = node.raw();
    let bit = distance.clamp(1, 256) - 1;
    // Bit 0 is the lowest bit of the last byte.
    let byte = usize::try_from(bit / 8).map_or(0, |byte| 31 - byte);
    raw[byte] ^= 1 << (bit % 8);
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

    /// The distances that discv5 asks `node` for in a lookup towards `target`
    /// (`findnode_log2distance` for three distances).
    fn asked(node: &NodeId, target: &NodeId) -> BTreeSet<u64> {
        let distance = Key::from(*node).log2_distance(&Key::from(*target)).unwrap();
        (distance - 1..=distance + 1)
            .filter(|d| (1..=256).contains(d))
            .collect()
    }

    /// The distances that the near targets of the lookups `turns` ask `boot` for.
    fn asked_in(
        turns: std::ops::Range<u64>,
        boot_nodes: &[NodeId],
        boot: &NodeId,
    ) -> BTreeSet<u64> {
        turns
            .filter_map(|turn| near_target(turn, boot_nodes, || boot_nodes.to_vec()))
            .filter(|target| Key::from(*boot).log2_distance(&Key::from(*target)) < Some(256))
            .flat_map(|target| asked(boot, &target))
            .collect()
    }

    /// Any 16 lookups in a row ask the only boot node for every distance from 256 down to 233,
    /// and so for the distance 242 of #2103.
    #[test]
    fn one_round_asks_the_boot_node_for_every_near_distance() {
        assert_eq!(round(1), 16);
        assert_eq!(LOWEST_NEAR_DISTANCE, 233);
        let boot = id(0x5a);
        let every: BTreeSet<u64> = (LOWEST_NEAR_DISTANCE..=256).collect();
        for first in 0..40 {
            let asked = asked_in(first..first + round(1), &[boot], &boot);
            assert_eq!(asked, every, "the lookups from {first}");
            assert!(asked.contains(&242));
        }
    }

    /// With two boot nodes a round is twice as long, and it asks both for every near distance.
    /// The first byte of the two differs in its top bit, so a near target of one is at distance
    /// 256 from the other and counts for its own base only.
    #[test]
    fn the_boot_nodes_take_turns() {
        let boot_nodes = [id(0x11), id(0xee)];
        let every: BTreeSet<u64> = (LOWEST_NEAR_DISTANCE..=256).collect();
        for first in 0..40 {
            for boot in &boot_nodes {
                let asked = asked_in(first..first + round(2), &boot_nodes, boot);
                assert_eq!(asked, every, "the lookups from {first}");
            }
        }
        // A node that is twice in the config is one base.
        let targets = LookupTargets::default();
        targets.add_boot_node(boot_nodes[0]);
        targets.add_boot_node(boot_nodes[0]);
        assert_eq!(*targets.boot_nodes(), [boot_nodes[0]]);
    }

    /// Every second lookup keeps its random target, and so does every lookup of a node without
    /// a boot node.
    #[test]
    fn the_other_lookups_get_a_random_target() {
        let boot = id(0x5a);
        for turn in 0..64 {
            let near = near_target(turn, &[boot], || vec![boot]);
            assert_eq!(near.is_some(), turn % 2 == 1, "lookup {turn}");
            assert_eq!(near_target(turn, &[], || vec![boot]), None, "no boot node");
        }
        // `next` counts the lookups: the second one is the first near one, at distance 255.
        let targets = LookupTargets::default();
        targets.add_boot_node(boot);
        let _random = targets.next(|| unreachable!("a random target reads no table"));
        let near = targets.next(|| vec![boot]);
        assert_eq!(asked(&boot, &near), BTreeSet::from([254, 255, 256]));
    }

    /// The table only turns the near targets off: at [`SMALL_TABLE`] records, or without the
    /// boot node.
    #[test]
    fn a_table_that_is_not_small_gets_random_targets_only() {
        let boot = id(0x5a);
        let others = |n: u8| (1..=n).map(id).chain([boot]).collect::<Vec<_>>();
        for turn in (1..64).step_by(2) {
            assert!(near_target(turn, &[boot], || others(14)).is_some());
            assert_eq!(others(15).len(), SMALL_TABLE);
            assert_eq!(near_target(turn, &[boot], || others(15)), None);
            let without_boot = || (1..=3).map(id).collect();
            assert_eq!(near_target(turn, &[boot], without_boot), None);
        }
    }

    /// No record of the table is the base of a target, and none moves one: a near target is the
    /// same whatever else the table holds, and it differs from its boot node in one bit.
    #[test]
    fn the_records_of_the_table_move_no_target() {
        let boot = id(0x5a);
        let crowded = || (1..=14).map(id).chain([boot]).collect::<Vec<_>>();
        for turn in (1..64).step_by(2) {
            let alone = near_target(turn, &[boot], || vec![boot]).unwrap();
            assert_eq!(near_target(turn, &[boot], crowded), Some(alone));
            let changed: u32 = std::iter::zip(alone.raw(), boot.raw())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            assert_eq!(changed, 1, "lookup {turn}");
        }
    }
}
