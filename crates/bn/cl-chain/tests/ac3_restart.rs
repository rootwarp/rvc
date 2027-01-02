//! AC3 (#1577): a start after a kill -9 replays at most one epoch, 32 slots on the mainnet preset.
//!
//! The child process, its datadir and its start are those of `support/kill9.rs`. The chain has the real
//! state of Sepolia as its anchor (`support/sepolia.rs`) and goes on for more than four epochs with
//! blocks of its own. Some slots have no block, also the first slot of an epoch. The kills are on one
//! datadir, in the order of their slots.
//!
//! The span is `replayed_to_slot - snapshot_slot` of the restore stats of cl-chain, in slots and not in
//! blocks. A start with no snapshot replays from its base, so the slot of the base counts. The stats
//! also count the states that the restore rebuilds, and the transitions of those rebuilds.
//!
//! The core stores the snapshot of an epoch after the import of the first block of the next one, in a
//! later turn (#2148). So the longest span is at the last slot of an epoch, and the shortest one at the
//! block whose import made the snapshot due. A kill between the commit of that block and the write of
//! the snapshot is the exception: that start is on the snapshot before, and replays the slots since the
//! first block of the epoch before ([`MAX_SPAN_BETWEEN`] on this chain, whose epochs all have blocks).
//! It stores the snapshot that is missing, so the starts after it are inside AC3 again. Such a kill
//! comes in each epoch, also when finality moved with that block.
//!
//! [`a_held_snapshot_keeps_what_the_one_before_needs`] is a process that stores no snapshot after
//! finality moved, and goes on: the states and the restart base of the snapshot before stay, so the
//! start after it walks no block below that base.
//!
//! Each start prints one line `AC3 seed ..`, which `.config/nextest.toml` shows also when the test
//! passes. `CL_CHAIN_KILL9_SEED` sets another seed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[path = "support/kill9.rs"]
#[allow(dead_code)]
mod harness;
#[path = "support/sepolia.rs"]
#[allow(dead_code)]
mod sepolia;
#[allow(dead_code)]
mod support;

use consensus_types::gloas::BeaconState;
use consensus_types::signing::BUILDER_INDEX_SELF_BUILD;
use consensus_types::{EthSpec, Mainnet};
use harness::{run_killed, seed, Chain, Point, Resumed};
use network_config::{ChainConfig, Network};
use sepolia::ANCHOR_SLOT;
use ssz::Decode;
use std::time::Instant;
use support::Random;

const SEED: u64 = 0x1577;
/// AC3: the most slots that a start replays.
const MAX_SPAN: u64 = 32;
/// The most slots that a start replays after a kill between the commit of the first block of an epoch
/// and the write of the snapshot: from the first block of the epoch before.
const MAX_SPAN_BETWEEN: u64 = 2 * MAX_SPAN - 1;
/// The epochs whose end has kills. Finality moves the restart base in the last two.
const EPOCHS: u64 = 4;

// From here on, a slot is counted from the anchor, which is the first slot of an epoch.

/// The last slot of the chain.
const LAST: u64 = 136;
/// The slots with no block.
const EMPTY: [u64; 4] = [5, 40, 64, 101];
/// The last slot whose block has votes, in the chain without finality. They justify the second epoch,
/// which finalizes the anchor and no more. With no votes at all, the state of each block would justify the
/// epoch before the anchor. From the third epoch on, no block is then viable for the fork choice of the
/// spec, and the head is the anchor (`filter_block_tree`).
const LAST_VOTES: u64 = 63;

fn config() -> ChainConfig {
    ChainConfig::load(Network::Sepolia).unwrap()
}

/// Runs only in a child of [`run_killed`]. A normal run passes straight through.
#[test]
fn child_entry() {
    harness::child::<Mainnet>(config());
}

/// The chain, with votes in the blocks up to the slot `voted_to`.
fn chain(voted_to: u64) -> Chain<Mainnet> {
    let state = BeaconState::from_ssz_bytes(&sepolia::read(sepolia::STATE)).unwrap();
    let (mut blocks, _) = sepolia::segment();
    // Its bid asks for no builder and no payment.
    let is_self_build = |block: &sepolia::Block| {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        bid.builder_index == BUILDER_INDEX_SELF_BUILD
    };
    let template = blocks[1..].iter().find(|block| is_self_build(block));
    let template = template.unwrap().clone();
    let slots = (1..=LAST).filter(|slot| !EMPTY.contains(slot));
    let slots = slots.map(|slot| ANCHOR_SLOT + slot);
    Chain::on(
        config(),
        blocks.swap_remove(0),
        state,
        &template,
        slots,
        ANCHOR_SLOT + voted_to,
    )
}

/// Where a child is killed.
#[derive(Clone, Copy, Debug)]
enum At {
    /// After its last block and envelope.
    TheEnd,
    /// The same, once the finalized block is the restart base.
    TheEndWithBase,
    /// In the import of its last block, when the record is in `import.log`: after the commit of the
    /// block, and before the acknowledgement and the write of the snapshot. The kill before this one
    /// must be at the slot before. No advance of the base is under way: the first block of an epoch
    /// comes before the snapshot that lets the base move.
    Import,
    /// At a seeded step of its imports.
    Step,
}

struct Kill {
    /// The last slot that the child imports.
    last: u64,
    at: At,
}

impl Kill {
    /// The point of this kill, for a child that writes at least `steps` records.
    fn point(&self, random: &mut Random, steps: u64) -> Point {
        match self.at {
            At::TheEnd => Point::AT_THE_END,
            At::TheEndWithBase => Point {
                awaits_base: true,
                ..Point::AT_THE_END
            },
            At::Import => Point {
                steps: 1,
                parks: true,
                ..Point::AT_THE_END
            },
            At::Step => Point {
                steps: 1 + random.below(steps),
                parks: random.below(2) == 0,
                ..Point::AT_THE_END
            },
        }
    }
}

/// The first slot from `slot` on that has a block.
fn next_block(slot: u64) -> u64 {
    (slot..).find(|slot| !EMPTY.contains(slot)).unwrap()
}

/// For each epoch: `seeded` kills on the way to as many different seeded blocks, then one at the last
/// slot, one at the block that writes the snapshot, and one at the slot after that block.
fn kills(random: &mut Random, seeded: usize, finality: bool) -> Vec<Kill> {
    let mut kills = Vec::new();
    for epoch in 0..EPOCHS {
        let first = epoch * MAX_SPAN;
        let blocks = first + 3..first + MAX_SPAN - 1;
        let mut blocks: Vec<u64> = blocks.filter(|slot| !EMPTY.contains(slot)).collect();
        let mut slots = Vec::new();
        for _ in 0..seeded {
            let n = random.below(blocks.len() as u64);
            slots.push(blocks.swap_remove(usize::try_from(n).unwrap()));
        }
        slots.sort_unstable();
        kills.extend(slots.into_iter().map(|last| Kill { last, at: At::Step }));

        let writes = next_block(first + MAX_SPAN);
        kills.push(Kill {
            last: first + MAX_SPAN - 1,
            at: At::TheEnd,
        });
        // The first finalized block after the anchor comes at the end of the third epoch.
        kills.push(Kill {
            last: writes,
            at: At::Import,
        });
        kills.push(Kill {
            last: writes + 1,
            at: if epoch == 2 && finality {
                At::TheEndWithBase
            } else {
                At::TheEnd
            },
        });
    }
    kills
}

/// AC3, on what the restore stats say of a start whose head is at `head`: it replayed the slots after
/// `from` up to `to`, on the snapshot of epoch `snapshot`. Also, the replay ends at the head, and the
/// snapshot is the one of the first block of the epoch of the head.
///
/// `between`: the kill was between the commit of that first block and the write of its snapshot. Then
/// the head is that block, the snapshot is the one of the first block of the epoch before, and the span
/// is at most [`MAX_SPAN_BETWEEN`].
fn check(
    head: u64,
    from: u64,
    to: u64,
    snapshot: Option<u64>,
    between: bool,
) -> Result<(), String> {
    let span = to - from;
    let max = if between { MAX_SPAN_BETWEEN } else { MAX_SPAN };
    if span > max {
        return Err(format!("a span of {span} slots"));
    }
    let epoch = head / MAX_SPAN;
    let opens = next_block(epoch * MAX_SPAN);
    let want = if between {
        if head != opens || epoch == 0 {
            return Err(format!("+{head} does not open an epoch after the first"));
        }
        let before = epoch - 1;
        (next_block(before * MAX_SPAN), head, before.checked_sub(1))
    } else {
        (opens, head, epoch.checked_sub(1))
    };
    if (from, to, snapshot) != want {
        return Err(format!("{:?}, not {want:?}", (from, to, snapshot)));
    }
    Ok(())
}

/// What a cl-chain that misses a snapshot gives. So the runs below fail on one.
#[test]
fn a_start_on_an_older_snapshot_is_refused() {
    // The last slot of an epoch, and the first slot after a snapshot.
    assert_eq!(check(63, 32, 63, Some(0), false), Ok(()));
    assert_eq!(check(66, 65, 66, Some(1), false), Ok(()));
    // The last slot of an epoch on the snapshot of the epoch before, or on the base.
    for (head, from, snapshot) in [(127, 64, Some(1)), (63, 0, None)] {
        let refused = check(head, from, head, snapshot, false);
        assert_eq!(refused, Err("a span of 63 slots".into()));
    }
    // The first block of an epoch on the snapshot of the epoch before: 32 slots are not too many, but the
    // snapshot is the wrong one.
    for (head, from, snapshot) in [(128, 96, Some(2)), (32, 0, None)] {
        let refused = check(head, from, head, snapshot, false).unwrap_err();
        assert!(refused.contains(", not "), "{refused}");
    }
    // The stats name another epoch, or the replay ends before the head.
    assert!(check(66, 65, 66, Some(0), false).is_err());
    assert!(check(66, 65, 65, Some(1), false).is_err());
}

/// After a kill between the commit of the first block of an epoch and the write of its snapshot, only
/// that block can be the head, on the snapshot of the epoch before.
#[test]
fn a_kill_before_the_snapshot_is_one_epoch_more() {
    assert_eq!(check(32, 0, 32, None, true), Ok(()));
    assert_eq!(check(65, 32, 65, Some(0), true), Ok(()));
    assert_eq!(check(128, 96, 128, Some(2), true), Ok(()));
    // Such a start is not on the snapshot that is missing, and not two epochs back.
    assert!(check(65, 65, 65, Some(1), true).is_err());
    assert!(check(128, 65, 128, Some(1), true).is_err());
    // A later block is the head: the start before it stored the snapshot.
    assert!(check(66, 32, 66, Some(0), true).is_err());
    assert!(check(0, 0, 0, None, true).is_err());
}

/// Kills a child at each one of `kills`, all on one datadir, and checks the start after each kill.
/// Gives what each start found.
fn restarts(
    chain: &Chain<Mainnet>,
    seed: u64,
    random: &mut Random,
    kills: Vec<Kill>,
) -> Vec<Resumed> {
    assert_eq!(Mainnet::slots_per_epoch(), MAX_SPAN);
    assert_eq!(ANCHOR_SLOT % MAX_SPAN, 0);
    let items = tempfile::tempdir().unwrap();
    chain.write_items(items.path(), ANCHOR_SLOT + LAST);
    let slots = chain.slots();
    let data = chain.datadir();
    // The datadir has no envelope of the anchor, and the chain builds on its EMPTY node. Only a genesis
    // anchor has none by design, so the core asks for this one.
    let anchor_envelope = format!("ASKED {} {ANCHOR_SLOT}", chain.root_at(ANCHOR_SLOT));
    let (mut has, mut want) = (0, Some(0));
    // The kill before this start was between the commit of a block and the write of its snapshot.
    let mut between = false;
    let mut starts = Vec::new();
    // The last child is the start after the last kill.
    let after = Kill {
        last: LAST,
        at: At::TheEnd,
    };
    for (n, kill) in kills.into_iter().chain([after]).enumerate() {
        let wall_slot = ANCHOR_SLOT + kill.last;
        // Each item is one record. The start can have one item more than the acknowledged ones.
        let items_to_last = 2 * slots.partition_point(|slot| *slot <= wall_slot);
        let steps = (items_to_last - has - 1) as u64;
        let point = kill.point(random, steps);
        let run = run_killed(data.path(), items.path(), wall_slot, point);
        let found = run.resumed;
        let [head, from, to] = [found.slot, found.snapshot_slot, found.replayed_to_slot]
            .map(|slot| slot - ANCHOR_SLOT);
        let anchor_epoch = Mainnet::epoch_at_slot(ANCHOR_SLOT);
        let snapshot = found.snapshot_epoch.map(|epoch| epoch - anchor_epoch);
        let what = format!(
            "AC3 seed {seed} start {n}: head +{head}, snapshot epoch {:?} at +{from}, replayed to +{to}, \
             span {} slots, finalized base {}",
            found.snapshot_epoch,
            found.span(),
            found.finalized_base
        );
        println!(
            "{what}. Next kill: up to +{}, {:?}, {point:?}",
            kill.last, kill.at
        );
        assert_eq!(check(head, from, to, snapshot, between), Ok(()), "{what}");
        // No start walks the blocks below its restart base.
        assert!(found.rebuilt_transitions <= MAX_SPAN, "{found:?}: {what}");
        assert!(
            (has..=has + 1).contains(&found.next),
            "{has} items were there, now {}. {what}",
            found.next
        );
        assert_eq!(found.root, chain.root_at(found.slot), "{what}");
        assert!(
            run.asked.iter().all(|asked| *asked == anchor_envelope),
            "{:?}: {what}",
            run.asked
        );
        assert!(
            want.is_none_or(|want| want == head),
            "not +{want:?}: {what}"
        );
        // The kill was at its point, not at the end of the items in place of a step.
        let at_a_step = matches!(kill.at, At::Import | At::Step);
        assert_eq!(run.at_a_step, at_a_step, "{what}");
        has = run.has;
        want = (!matches!(kill.at, At::Step)).then_some(kill.last);
        between = matches!(kill.at, At::Import);
        starts.push(found);
    }
    let spans: Vec<u64> = starts.iter().map(Resumed::span).collect();
    println!(
        "AC3 seed {seed}: the spans are {spans:?}, of at most {MAX_SPAN} slots, or \
         {MAX_SPAN_BETWEEN} after a kill before the snapshot"
    );
    // The kills at the last slot of an epoch, at the block with the snapshot, and at the slot after it.
    for span in [MAX_SPAN - 1, 0, 1] {
        assert!(spans.contains(&span), "no span of {span}: {spans:?}");
    }
    // The kills before a snapshot: the first block of an epoch, from the first one of the epoch
    // before. The third epoch starts with an empty slot.
    for span in [MAX_SPAN, MAX_SPAN + 1] {
        assert!(spans.contains(&span), "no span of {span}: {spans:?}");
    }
    starts
}

/// 24 kills, 12 of them at seeded steps. Finality moves the restart base, and two of the kills before a
/// snapshot come after finality moved.
#[test]
fn ac3_with_finality() {
    let begun = Instant::now();
    let chain = chain(LAST);
    let built = begun.elapsed();
    let seed = seed(SEED);
    let mut random = Random(seed);
    let kills = kills(&mut random, 3, true);
    assert_eq!(kills.len(), 24);
    let starts = restarts(&chain, seed, &mut random, kills);
    // One child waited for that base, and a later start never goes back to an older one.
    assert!(starts.last().unwrap().finalized_base);
    println!("AC3: {:?}, {built:?} for the chain", begun.elapsed());
}

/// 16 kills, 4 of them at seeded steps, on a chain whose votes stop after two epochs. Nothing after
/// the anchor is finalized, and each epoch still writes its snapshot.
#[test]
fn ac3_without_finality() {
    let begun = Instant::now();
    let chain = chain(LAST_VOTES);
    let built = begun.elapsed();
    let seed = seed(SEED);
    let mut random = Random(seed);
    let kills = kills(&mut random, 1, false);
    assert_eq!(kills.len(), 16);
    let starts = restarts(&chain, seed, &mut random, kills);
    assert!(starts.iter().all(|found| !found.finalized_base));
    println!("AC3: {:?}, {built:?} for the chain", begun.elapsed());
}

/// A chain with a block and votes in each slot up to `last`, and its items.
fn full_chain(last: u64) -> (Chain<Mainnet>, tempfile::TempDir) {
    let state = BeaconState::from_ssz_bytes(&sepolia::read(sepolia::STATE)).unwrap();
    let (mut blocks, _) = sepolia::segment();
    // Its bid asks for no builder and no payment.
    let is_self_build = |block: &sepolia::Block| {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        bid.builder_index == BUILDER_INDEX_SELF_BUILD
    };
    let template = blocks[1..].iter().find(|block| is_self_build(block));
    let template = template.unwrap().clone();
    let slots = (1..=last).map(|slot| ANCHOR_SLOT + slot);
    let chain = Chain::on(
        config(),
        blocks.swap_remove(0),
        state,
        &template,
        slots,
        ANCHOR_SLOT + last,
    );
    let items = tempfile::tempdir().unwrap();
    chain.write_items(items.path(), ANCHOR_SLOT + last);
    (chain, items)
}

/// A process that stores no snapshot from the fifth epoch on, as one whose writes fail or that stops
/// before each of them, and that goes on over the first block of the next epoch. Finality moved to
/// the fourth epoch, and the newest stored snapshot is of the time when the third one was finalized.
/// That process deletes no state and moves no restart base, so the start after its kill is on that
/// snapshot, and rebuilds no state from a block below the base (#2148).
#[test]
fn a_held_snapshot_keeps_what_the_one_before_needs() {
    let (chain, items) = full_chain(5 * MAX_SPAN + 4);
    let data = chain.datadir();
    let run = |last: u64, point| run_killed(data.path(), items.path(), ANCHOR_SLOT + last, point);
    // It stores the snapshot of each epoch, and its restart base is the first block of the third one.
    // Its clock is not in the last slot of an epoch, where a snapshot waits for the state of the next
    // epoch start (#2171).
    let _ = run(5 * MAX_SPAN - 2, Point::AT_THE_END);
    let held = Point {
        awaits_swap: true,
        holds_snapshots: true,
        ..Point::AT_THE_END
    };
    // The child fails if its restart base moves.
    let before = run(5 * MAX_SPAN + 2, held).resumed;
    assert!(before.finalized_base, "{before:?}");
    // This start stores the snapshot that is missing, and its next import moves the base.
    let moves = Point {
        awaits_swap: true,
        ..Point::AT_THE_END
    };
    let found = run(5 * MAX_SPAN + 4, moves).resumed;
    println!("AC3 held snapshot: {found:?}");
    let epoch = Mainnet::epoch_at_slot(ANCHOR_SLOT);
    let slots = [found.slot, found.snapshot_slot, found.replayed_to_slot].map(|s| s - ANCHOR_SLOT);
    assert_eq!(slots, [5 * MAX_SPAN + 2, 4 * MAX_SPAN, 5 * MAX_SPAN + 2]);
    assert_eq!(found.snapshot_epoch, Some(epoch + 3), "{found:?}");
    assert!(found.span() <= MAX_SPAN_BETWEEN, "{found:?}");
    assert_eq!(found.rebuilt_transitions, 0, "{found:?}");
}

/// With normal finality and a block in each slot, a restart at the last slot of an epoch runs the
/// transition of at most 32 blocks, replayed and rebuilt ones.
#[test]
fn ac3_full_slots_restart_runs_at_most_32_transitions() {
    let (chain, items) = full_chain(64);
    let data = chain.datadir();
    let wall = ANCHOR_SLOT + 63;
    // The first two children write the chain: the clock of the one that stores the snapshot is not in
    // the last slot of the epoch, where that snapshot waits for the state of the next epoch start
    // (#2171). The third one is the restart under test.
    let _ = run_killed(data.path(), items.path(), wall - 1, Point::AT_THE_END);
    let _ = run_killed(data.path(), items.path(), wall, Point::AT_THE_END);
    let run = run_killed(data.path(), items.path(), wall, Point::AT_THE_END);
    let found = run.resumed;
    let replayed = found.span();
    let ran = replayed.saturating_add(found.rebuilt_transitions);
    println!(
        "AC3 full slots: head {}, snapshot {}, replayed {replayed}, rebuilt states {}, \
         rebuilt transitions {}, ran {ran}",
        found.slot, found.snapshot_slot, found.rebuilt_states, found.rebuilt_transitions
    );
    assert_eq!(found.slot, wall, "the head is the last slot of the epoch");
    assert!(
        ran <= MAX_SPAN,
        "the restart ran {ran} transitions, replayed {replayed} and rebuilt {}",
        found.rebuilt_transitions
    );
}
