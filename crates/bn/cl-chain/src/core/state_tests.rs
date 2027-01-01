//! The post-states that the core keeps in memory (see [States in memory](super#states-in-memory)).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::core::queue;
use crate::import::block::PermitAll;
use crate::persist::verdict_frame::{
    arm_at, chained, clock_at, clock_of, drive_and, drive_with_deposits, produce, restart, root_at,
    Drive, Driven,
};
use crate::testing::Spec;
use network_config::Network;
use std::sync::atomic::AtomicU64;

struct AlwaysValid;

impl BlsVerifier for AlwaysValid {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        BlsOutcome::Valid
    }
}

/// A chain whose blocks build on EMPTY parents. The last block has no verified payload: its FULL node
/// would win the tie against later blocks that build on its EMPTY one.
fn on_empty(slots: &[u64]) -> Driven {
    let spec = Drive {
        chain: false,
        ..chained(slots, true, None)
    };
    drive_with_deposits(Vec::new(), spec, |_, _, _| ())
}

/// The core after it imported a block at each slot of 2..=20 on the chain of `chain`, which ends at
/// slot 1.
fn import_to_20(core: ChainCore<Spec>, chain: &Driven) -> ChainCore<Spec> {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let tip = root_at(&chain.live, 1);
    let mut state = chain.live.block_state(tip).unwrap().clone();
    let (sender, items) = queue::<Spec>(8);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let core = core.with_payload_gate(PermitAll);
    let writer = core
        .spawn(items, Arc::new(AlwaysValid), runtime.handle().clone())
        .unwrap();
    for slot in 2..=20 {
        let (block, post) = produce(&state, slot, &config, Root::ZERO, false);
        state = post;
        let served = runtime.block_on(sender.import(block).unwrap()).unwrap();
        let is_committed = matches!(served.outcome, Outcome::Committed { .. });
        assert!(is_committed, "slot {slot}: {:?}", served.outcome);
    }
    drop(sender);
    writer.join().unwrap()
}

/// The slots of 0..=20 whose blocks have a post-state in the store, then those in the LRU.
fn held(core: &ChainCore<Spec>) -> [Vec<u64>; 2] {
    let with = |has: &dyn Fn(Root) -> bool| {
        let slots = 0..=20;
        slots
            .filter(|s| slot_root(core, *s).is_some_and(has))
            .collect()
    };
    [
        with(&|root| core.store.block_state(root).is_some()),
        with(&|root| core.snapshots.contains(&root)),
    ]
}

fn slot_root(core: &ChainCore<Spec>, slot: Slot) -> Option<Root> {
    let mut roots = core.store.block_roots();
    roots.find(|root| core.store.block(*root).is_some_and(|b| b.slot == slot))
}

/// The place in memory of the first leaf of the registry.
fn registry(state: &BeaconState<Spec>) -> *const consensus_types::common::Validator {
    std::ptr::from_ref(state.validators.get(0).unwrap())
}

/// With a disk, only the pinned states stay: the anchor, which is the finalized and the justified block,
/// the 8 newest ones, and the blocks at the start of the last two epochs of the chain, also if the wall
/// clock is far after it. An evicted state comes back from the disk.
#[test]
fn a_core_with_a_disk_keeps_the_pinned_states_and_rebuilds_the_others() {
    let chain = on_empty(&[1]);
    let late = import_to_20(arm_at(&chain, 60).unwrap(), &chain);
    let chain = on_empty(&[1]);
    let mut core = import_to_20(arm_at(&chain, 20).unwrap(), &chain);
    let pinned: Vec<u64> = [0, 8].into_iter().chain(13..=20).collect();
    for core in [&late, &core] {
        assert_eq!(held(core), [pinned.clone(), pinned.clone()]);
        assert_eq!(core.head().slot, 20);
        for slot in (1..=7).chain(9..=12) {
            let root = root_at(&core.store, slot);
            assert!(core.store.has_evicted_state(root) && core.is_committed(&root));
        }
    }
    let root = root_at(&core.store, 5);
    core.ensure_block_state_for_test(root).unwrap();
    let mut state = core.store.block_state(root).unwrap().clone();
    let want = core.store.block(root).unwrap().state_root;
    assert_eq!(state_transition::state_root(&mut state).unwrap(), want);
    let mut with_5 = pinned;
    with_5.insert(1, 5);
    assert_eq!(held(&core)[0], with_5, "the walk leaves one state");
    let newest = core.store.block_state(core.head.block_root).unwrap();
    assert_eq!(registry(&state), registry(newest), "a rebuilt state shares");
    core.refresh();
    assert_eq!(held(&core)[0], with_5, "it stays for the next messages");
}

/// Without a disk no state can be built again, so each one stays in the store. The LRU has its bound.
#[test]
fn a_core_without_a_disk_keeps_each_state() {
    let chain = on_empty(&[1]);
    let anchor = chain.live.anchor_root();
    let block = SignedBeaconBlock {
        message: chain.live.block(anchor).unwrap().clone(),
        signature: [0; 96],
    };
    let state = chain.live.block_state(anchor).unwrap().clone();
    let millis = Arc::new(AtomicU64::new(0));
    let config = clock_at(&millis, 20);
    let mut core = ChainCore::from_anchor(state, block, config)
        .unwrap()
        .with_clock(clock_of(millis))
        .with_import_store(ImportStore::memory_only());
    let tip = root_at(&chain.live, 1);
    let first = SignedBeaconBlock {
        message: chain.live.block(tip).unwrap().clone(),
        signature: [0; 96],
    };
    let post = chain.live.block_state(tip).unwrap();
    core.import_prepared_for_test(&first, post, 0, None)
        .unwrap();
    let core = import_to_20(core, &chain);
    let all: Vec<u64> = (0..=20).collect();
    let recent = [0].into_iter().chain(5..=20).collect();
    assert_eq!(held(&core), [all, recent]);
}

/// The epoch transition of the block at slot 8 writes a new participation list with equal values. The
/// store and the LRU both have the one of the older states instead. A restart decodes the anchor and the
/// first state of an epoch apart, and then shares them.
#[test]
fn the_states_in_memory_share_their_trees() {
    let chain = on_empty(&[1]);
    let core = import_to_20(arm_at(&chain, 20).unwrap(), &chain);
    let [anchor, first] = [0, 8].map(|slot| root_at(&core.store, slot));
    let flags = |state: &BeaconState<Spec>| {
        std::ptr::from_ref(state.current_epoch_participation.get(0).unwrap())
    };
    let old = flags(core.store.block_state(anchor).unwrap());
    assert_eq!(flags(core.snapshots.peek(&first).unwrap()), old, "LRU");
    assert_eq!(flags(core.store.block_state(first).unwrap()), old, "store");

    let core = restart(&on_empty(&[1, 8, 9]));
    let states = [0, 9].map(|slot| core.store.block_state(root_at(&core.store, slot)).unwrap());
    assert_eq!(registry(states[0]), registry(states[1]));
}

/// Finality moves the anchor of the LRU, and drops the pre-states before it with their walk states. The
/// next refresh takes the states of the dropped blocks out of memory, and the blocks stay.
#[test]
fn finality_moves_the_anchor_of_the_pre_states_and_drops_the_older_ones() {
    let slots: Vec<u64> = (1..=15).collect();
    drive_and(chained(&slots, false, None), |core, _, _| {
        let roots: Vec<Root> = (0..=15).map(|slot| root_at(&core.store, slot)).collect();
        assert_eq!(core.snapshots.anchor(), roots[0]);
        for slot in [0, 3, 8, 12] {
            let state = core.store.block_state(roots[slot]).unwrap().clone();
            core.advanced.insert(roots[slot], 1, state);
        }
        core.finalize_for_test(Checkpoint {
            epoch: 1,
            root: roots[8],
        })
        .unwrap();
        core.begin_turn_for_test();
        assert_eq!(core.snapshots.anchor(), roots[8]);
        for (slot, root) in roots.iter().enumerate() {
            assert_eq!(core.snapshots.contains(root), slot >= 8, "slot {slot}");
        }
        assert_eq!(core.advanced.len(), 2, "of the blocks at slots 8 and 12");
        let dropped =
            |core: &ChainCore<Spec>| core.store.block_state_or_dropped(roots[3]).is_some();
        assert!(dropped(core), "the prune keeps the state");
        core.refresh();
        assert!(!dropped(core));
        assert!(core.store.block_or_dropped(roots[3]).is_some());
    });
}

/// Gossip messages without a checked signature start at most one rebuild of an evicted state in a slot.
#[test]
fn gossip_rebuilds_one_evicted_state_in_a_slot() {
    let slots: Vec<u64> = (1..=15).collect();
    drive_and(chained(&slots, false, None), |core, millis, _| {
        core.refresh();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let done = core.watch_rebuilds_for_test();
        let [fourth, fifth] = [4, 5].map(|slot| root_at(&core.store, slot));
        for root in [fourth, fifth, fourth] {
            core.ask_rebuild(root, runtime.handle());
            assert_eq!(core.rebuilds_started_for_test(), 1);
            assert!(core.rebuild_pending.is_empty());
        }
        done.recv().unwrap();
        core.install_rebuilds_for_test(runtime.handle());
        let slots = held(core)[0].clone();
        assert_eq!(slots[..3], [0, 4, 8], "only the state of the message");
        clock_at(millis, 16);
        core.begin_turn_for_test();
        core.refresh();
        core.ask_rebuild(fifth, runtime.handle());
        assert_eq!(core.rebuilds_started_for_test(), 2);
        done.recv().unwrap();
    });
}

/// A rebuild off the core gets a state of the store, so each state of its walk shares the trees of the
/// store. That is the finalized state, so a walk down to the restart base does not read the file of its
/// state, which is damaged here.
#[test]
fn a_rebuild_off_the_core_shares_the_trees_of_the_store() {
    let slots: Vec<u64> = (1..=16).collect();
    let chain = drive_and(chained(&slots, false, None), |_, _, _| ());
    let mut core = restart(&chain);
    let anchor = core.store.anchor_root();
    let base = format!("durable/anchor-{}/state.ssz", hex::encode(anchor.0));
    std::fs::write(chain.dir.path().join(base), b"damaged").unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let done = core.watch_rebuilds_for_test();
    // From the row of slot 8, and from the base.
    for walk in [9..=11, 1..=6] {
        let roots: Vec<Root> = walk.map(|slot| root_at(&core.store, slot)).collect();
        assert!(roots.iter().all(|at| core.store.block_state(*at).is_none()));
        core.ask_rebuild(*roots.last().unwrap(), runtime.handle());
        done.recv().unwrap();
        core.install_rebuilds_for_test(runtime.handle());
        let held = registry(core.store.block_state(anchor).unwrap());
        for root in roots {
            let state = core.store.block_state(root).expect("a rebuilt state");
            assert_eq!(registry(state), held, "slot {}", state.slot);
        }
    }
}

/// A core whose chain has a block at each slot of 1..=26, after a refresh. The states of slots 8 and 17
/// are evicted, and the one of slot 16, the block of the checkpoint of epoch 2, is in memory.
fn at_26(and: impl FnOnce(&mut ChainCore<Spec>, &AtomicU64)) {
    let slots: Vec<u64> = (1..=26).collect();
    drive_and(chained(&slots, false, None), |core, millis, _| {
        core.refresh();
        let is_held = |slot| core.store.block_state(root_at(&core.store, slot)).is_some();
        assert_eq!([8, 16, 17].map(is_held), [false, true, false]);
        and(core, millis);
    });
}

/// A vote for a block with an evicted state gets no committees: the core rebuilds the state of its target
/// if that one is missing, and nothing while the committees are only not ready.
#[test]
fn a_vote_rebuilds_only_the_missing_state_of_its_target() {
    use fork_choice::persist::{evict_block_state, install_checkpoint_state};
    for (evicts_target, keeps_checkpoint) in [(false, false), (true, true), (true, false)] {
        at_26(|core, _| {
            let [target, voted] = [16, 17].map(|slot| root_at(&core.store, slot));
            if keeps_checkpoint {
                let state = core.store.block_state(target).unwrap().clone();
                install_checkpoint_state(&mut core.store, 2, target, state);
            }
            if evicts_target {
                assert!(evict_block_state(&mut core.store, target));
            }
            let attestation = consensus_types::common::SingleAttestation {
                committee_index: 0,
                attester_index: 0,
                data: consensus_types::common::AttestationData {
                    slot: 17,
                    index: 0,
                    beacon_block_root: voted,
                    source: Checkpoint::default(),
                    target: Checkpoint {
                        epoch: 2,
                        root: target,
                    },
                },
                signature: [0x33; 96],
            };
            let vote = Operation::Attestation {
                attestation: Box::new(attestation),
                subnet_id: 0,
            };
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let done = core.watch_rebuilds_for_test();
            let answer = core.serve_operation_for_test(vote, runtime.handle());
            let no_state = IgnoreReason::NoTargetState {
                epoch: 2,
                root: target,
            };
            assert_eq!(answer, Ok(Verdict::Ignore(no_state)));
            let is_missing = evicts_target && !keeps_checkpoint;
            assert_eq!(core.rebuilds_started_for_test(), u64::from(is_missing));
            if is_missing {
                done.recv().unwrap();
                core.install_rebuilds_for_test(runtime.handle());
                assert!(core.store.block_state(target).is_some());
            }
            assert!(core.store.block_state(voted).is_none());
        });
    }
}

/// The post-state of a block justifies a block whose state is evicted. The import builds that state again,
/// so the store has the state that `get_head` reads, and the head moves.
#[test]
fn a_block_that_justifies_an_evicted_block_moves_the_head() {
    at_26(|core, millis| {
        let config = clock_at(millis, 27);
        core.begin_turn_for_test();
        let [justified, tip] = [8, 26].map(|slot| root_at(&core.store, slot));
        let state = core.store.block_state(tip).unwrap();
        let hash = state.latest_execution_payload_bid.block_hash;
        let (block, mut post) = produce(state, 27, &config, hash, false);
        let checkpoint = Checkpoint {
            epoch: 1,
            root: justified,
        };
        post.current_justified_checkpoint = checkpoint.clone();
        core.store_block(&block, &post, &no_call).unwrap();
        assert_eq!(*core.store.justified_checkpoint(), checkpoint);
        assert!(core.store.checkpoint_state(&checkpoint).is_some());
        core.refresh();
        assert_eq!(core.head().slot, 27);
    });
}

/// The census drops each part one time, in the order of its docs: the states that only the LRU has, the
/// block states of the store from the newest slot, and the anchor pre-state field by field at the end.
#[test]
fn the_census_drops_the_states_from_the_newest_and_the_base_state_last() {
    let chain = on_empty(&[1]);
    let core = import_to_20(arm_at(&chain, 20).unwrap(), &chain);
    let [in_store, in_lru] = held(&core);
    // A heap that loses 10 bytes at each read. The census also reads it after a list of its own.
    let heap = Cell::new(10_000_usize);
    let live = || heap.replace(heap.get() - 10);
    let (rows, left) = core.census(&live);
    assert!(rows.iter().all(|row| row.bytes == 10), "{rows:?}");
    assert_eq!(left, heap.get() + 10);
    assert_eq!(left, 10_000 - 10 * (rows.len() + 2), "two lists");

    let of = |owner: &str| {
        let rows = rows.iter().filter(|row| row.owner == owner);
        rows.map(|row| row.part.as_str()).collect::<Vec<_>>()
    };
    let slots = |parts: &[&str], kind: &str| -> Vec<u64> {
        let parts = parts.iter().filter_map(|part| part.strip_prefix(kind));
        parts.map(|slot| slot.parse().unwrap()).collect()
    };
    let core_states = of("core states");
    assert_eq!(core_states[0], "0 walk states");
    let mut lru = slots(&core_states, "pre-state at slot ");
    lru.sort_unstable();
    assert_eq!(lru, in_lru[1..], "each pre-state but the anchor one");
    assert_eq!(core_states.last(), Some(&"the list of the pre-states"));
    let states = of("fork choice states");
    let blocks = states
        .iter()
        .position(|part| part.starts_with("block at slot "));
    let (before, of_blocks) = states.split_at(blocks.unwrap());
    assert!(
        before
            .iter()
            .all(|part| part.starts_with("checkpoint of epoch ")),
        "{before:?}"
    );
    let newest_first: Vec<u64> = in_store.iter().rev().copied().collect();
    assert_eq!(slots(of_blocks, "block at slot "), newest_first);

    let owners: Vec<&str> = rows.iter().map(|row| row.owner).collect();
    let after = owners
        .iter()
        .rposition(|owner| *owner == "fork choice states");
    let mut end = vec!["base state"; 6];
    end.push("core");
    assert_eq!(
        owners[after.unwrap() + 1..],
        end,
        "the trees that all states share"
    );
    assert_eq!(of("base state")[0], "validators: 64 at slot 0");
}

/// The write of a restart base has a state that shares the trees of the other states, and a thread that
/// takes and gives back heap. The census ends it with the import store, before the first row (#2125).
#[test]
fn the_census_ends_the_write_of_a_base_before_its_first_row() {
    let chain = on_empty(&[1]);
    let mut core = import_to_20(arm_at(&chain, 20).unwrap(), &chain);
    let head = core.head().block_root;
    let slot = core.store.block(head).unwrap().slot;
    let state = core.store.block_state(head).unwrap().clone();
    let imports = core.imports.as_mut().unwrap();
    imports.start_base(head, slot, state, |_| true).unwrap();

    // The store and the thread of the write each have the env.
    let holders = RefCell::new(Vec::new());
    let live = || {
        holders.borrow_mut().push(Arc::strong_count(&chain.env));
        0
    };
    let (rows, _) = core.census(&live);
    let holders = holders.into_inner();
    assert!(holders[1] < holders[0], "{holders:?}");
    assert_eq!(holders[1], 1, "only the test has the env: {holders:?}");
    let first = (rows[0].owner, rows[0].part.as_str());
    assert_eq!(first, ("import store", "with the write of a base"));
}

/// How many state parts of no snapshot the store has, and the epoch of each snapshot.
fn parts_and_snapshots(env: &store_schema::env::WriterEnv) -> (usize, Vec<u64>) {
    use store_schema::{keys::decode_state_part_key, states, tables::STATE_PARTS};
    let txn = env.begin_ro_txn().unwrap();
    let table = txn.open_table(Some(STATE_PARTS)).unwrap();
    let mut cursor = txn.cursor(&table).unwrap();
    let of_none = |key: &[u8]| {
        let (epoch, root, _) = decode_state_part_key(key).unwrap();
        states::len(&txn, epoch, &root).unwrap().is_none()
    };
    let keys = cursor.iter::<Vec<u8>, ()>().map(|row| row.unwrap().0);
    let orphans = keys.filter(|key| of_none(key)).count();
    let rows = states::rows(&txn).unwrap();
    (orphans, rows.iter().map(|row| row.0).collect())
}

/// The core deletes the parts of the snapshots that its imports pruned, in turns of its own after the
/// imports. No other code does it while the process runs. The states counter then has the bytes of
/// the snapshots that are left.
#[test]
fn the_core_deletes_the_parts_of_pruned_snapshots_in_turns_of_its_own() {
    let chain = on_empty(&[1]);
    let core = arm_at(&chain, 60).unwrap().with_payload_gate(PermitAll);
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let mut state = chain
        .live
        .block_state(root_at(&chain.live, 1))
        .unwrap()
        .clone();
    let (sender, items) = queue::<Spec>(8);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let writer = core
        .spawn(items, Arc::new(AlwaysValid), runtime.handle().clone())
        .unwrap();
    // The epochs 1 to 5, with no finality: the chain keeps the snapshots of its newest 3 epochs.
    for slot in 2..=41 {
        let (block, post) = produce(&state, slot, &config, Root::ZERO, false);
        state = post;
        let served = runtime.block_on(sender.import(block).unwrap()).unwrap();
        let is_committed = matches!(served.outcome, Outcome::Committed { .. });
        assert!(is_committed, "slot {slot}: {:?}", served.outcome);
    }
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while parts_and_snapshots(&chain.env).0 > 0 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(sender);
    let core = writer.join().unwrap();
    assert_eq!(
        parts_and_snapshots(&chain.env),
        (0, vec![3, 4, 5]),
        "the core left the parts of a pruned snapshot"
    );
    assert_eq!(core.droppable_parts(), 0);
    let txn = chain.env.begin_ro_txn().unwrap();
    let rows = store_schema::states::rows(&txn).unwrap();
    let bytes = rows.iter().map(|row| row.2).sum::<u64>();
    let used = core
        .disk_budget_for_test()
        .used(crate::persist::budget::Kind::States);
    assert_eq!((used.bytes, used.items), (bytes, 3));
}

/// A delete of state parts that fails stops no import. The delete waits for the next slot of the wall
/// clock, the same parts wait, and the next delete takes one part.
#[test]
fn a_failed_delete_of_state_parts_waits_and_comes_again() {
    let slots: Vec<u64> = (1..=33).collect();
    let spec = Drive {
        chain: false,
        ..chained(&slots, true, None)
    };
    drive_and(spec, |core, millis, _| {
        let waiting = core.droppable_parts();
        assert!(waiting > MAX_PARTS_PER_DROP + 1, "{waiting}");
        core.imports_for_test().fail_part_drops(true);
        core.drop_parts();
        assert!(core.parts_failed == Some(33) && core.halted().is_none());
        core.imports_for_test().fail_part_drops(false);
        assert_eq!(core.droppable_parts(), 0, "in the slot of the failure");
        assert_eq!(core.imports_for_test().pruned_parts(), waiting);

        clock_at(millis, 34);
        assert_eq!(core.droppable_parts(), waiting);
        core.drop_parts();
        assert_eq!(core.droppable_parts(), waiting - 1);
        core.drop_parts();
        assert_eq!(core.droppable_parts(), waiting - 1 - MAX_PARTS_PER_DROP);
    });
}
