//! The heap that a restore takes next to the anchor state that the core already holds (#2091).

// Counting GlobalAlloc. Test file only.
#![allow(unsafe_code, clippy::unwrap_used)]

use cl_chain::persist::budget::{Branch, Budget, Caps};
use cl_chain::persist::durable::{BaseFiles, Checkpoint, FileSet};
use cl_chain::persist::fc_restore::restore_latest;
use cl_chain::persist::{fc_snapshot, state_snapshot};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{ForkName, ForkSchedule, Minimal};
use fork_choice::persist::encode_snapshot;
use fork_choice::{get_forkchoice_store, on_block, on_tick, StateProvider};
use network_config::{ChainConfig, Network, ScheduledFork};
use ssz::Encode;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, Preset, StfError};
use std::alloc::{GlobalAlloc, Layout, System};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use store_schema::blocks;
use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tree_hash::TreeHash;

/// Counts the live bytes of the process, and their peak. A `realloc` counts both buffers.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn took(bytes: usize) {
    let live = LIVE.fetch_add(bytes, SeqCst) + bytes;
    PEAK.fetch_max(live, SeqCst);
}

fn gave(bytes: usize) {
    LIVE.fetch_sub(bytes, SeqCst);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        took(new_size);
        gave(layout.size());
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        gave(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The post-state of the block that is imported.
struct Post<'a, E: Preset>(&'a BeaconState<E>);

impl<E: Preset> StateProvider<E> for Post<'_, E> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        _: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.clone_from(self.0);
        Ok(())
    }

    fn process_slots(&self, _: &mut BeaconState<E>, _: Slot) -> Result<(), StfError> {
        unreachable!("no vote is replayed")
    }
}

/// What a restore takes, in bytes of heap.
#[derive(Debug)]
struct Cost {
    /// The SSZ of one state.
    ssz: usize,
    /// The anchor state that the caller holds.
    anchor: usize,
    /// The most above that state, during the restore.
    peak: usize,
    /// What stays above that state, after the restore.
    kept: usize,
}

/// `state` one epoch later: each validator has a reward and other flags, and one leaves.
fn next_epoch<E: Preset>(state: &mut BeaconState<E>, epoch: u64) {
    state.slot = E::start_slot_at_epoch(epoch) + 1;
    // No vote for a target, so nothing is justified.
    let flags = if epoch.is_multiple_of(2) {
        0b001
    } else {
        0b101
    };
    for index in 0..state.balances.len() {
        *state.balances.get_mut(index).unwrap() += 1 + index as u64 % 7;
        *state.current_epoch_participation.get_mut(index).unwrap() = flags;
    }
    let leaves = usize::try_from(epoch).unwrap();
    state.validators.get_mut(leaves).unwrap().exit_epoch = epoch + 5;
}

/// Restores a chain of one block at the start of each of `epochs` epochs after the anchor. Each block
/// has its `states` row.
fn restore<E: Preset>(validators: usize, epochs: u64) -> Cost {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let at_genesis = |fork| ScheduledFork {
        version: config.fork_schedule().fork_version(fork),
        epoch: 0,
    };
    let schedule =
        ForkSchedule::new(at_genesis(ForkName::Fulu), at_genesis(ForkName::Gloas)).unwrap();
    let slot_ms = NonZeroU64::new(config.slot_duration_ms()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let max_size = MIN_MAX_SIZE;
    let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
    let (mut files, _) = FileSet::open(dir.path()).unwrap();
    let budget = Budget::new(Caps::unlimited());

    let before = LIVE.load(SeqCst);
    let mut anchor_state = genesis_state::<E>(&vec![32_000_000_000; validators]);
    let mut anchor = signed_block::<E>(0, 0);
    anchor.message.state_root = state_root(&mut anchor_state).unwrap();
    let anchor_bytes = LIVE.load(SeqCst) - before;
    let root = anchor.message.tree_hash_root();
    let ssz = anchor_state.as_ssz_bytes().len();
    let base = BaseFiles {
        block: &anchor.as_ssz_bytes(),
        state: &anchor_state.as_ssz_bytes(),
        envelope: None,
    };
    let operator = Checkpoint {
        root: root.0,
        epoch: 0,
    };
    files.install_anchor(operator, &base).unwrap();

    let now = (E::start_slot_at_epoch(epochs) + 1) * slot_ms.get();
    let txn = txn::begin(&env).unwrap();
    blocks::put::<E>(&txn, &schedule, &anchor.as_ssz_bytes()).unwrap();
    {
        let message = anchor.message.clone();
        let mut store = get_forkchoice_store(anchor_state.clone(), message, slot_ms).unwrap();
        on_tick(&mut store, now).unwrap();
        let (mut state, mut parent) = (anchor_state.clone(), root);
        for epoch in 1..=epochs {
            next_epoch(&mut state, epoch);
            let mut block = signed_block::<E>(state.slot, 0);
            block.message.parent_root = parent;
            block.message.state_root = state_root(&mut state).unwrap();
            // A block on the EMPTY parent: no payload is verified here.
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.parent_block_hash = Root::repeat_byte(0xee);
            on_block(&mut store, &Post(&state), &block).unwrap();
            blocks::put::<E>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
            let branch = Branch::Canonical;
            let _ = state_snapshot::write(&txn, epoch, &mut state, branch, &budget).unwrap();
            parent = block.message.tree_hash_root();
        }
        let snapshot = encode_snapshot(&store);
        let _ = fc_snapshot::write(&txn, epochs, &snapshot, Branch::Canonical, &budget, 0).unwrap();
    }
    let stamp = Stamp {
        head_seq: 1,
        head_root: root.0,
        head_slot: 0,
        finalized_root: root.0,
        finalized_slot: 0,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();

    let held = LIVE.load(SeqCst);
    PEAK.store(held, SeqCst);
    let outcome = restore_latest::<E>(
        &env,
        &mut files,
        &schedule,
        &config,
        now,
        Some(&anchor_state),
        &|| (),
    )
    .unwrap();
    let (peak, after) = (PEAK.load(SeqCst), LIVE.load(SeqCst));
    assert_eq!(
        (outcome.stats.snapshot_epoch, outcome.stats.fallbacks),
        (Some(epochs), 0)
    );
    let store = outcome.store.unwrap();
    let states = store
        .block_roots()
        .filter(|at| store.block_state(*at).is_some());
    assert_eq!(states.count() as u64, epochs + 1);
    Cost {
        ssz,
        anchor: anchor_bytes,
        peak: peak - held,
        kept: after - held,
    }
}

/// Three states come back next to the held one. The restore never has a second whole state: at its peak it
/// has the SSZ of one, and what the three change. With the 1.74M validators of #2091 each whole state is
/// about 680 MB of heap, so three more of them were over the memory limit of the service.
#[test]
fn a_restore_holds_no_second_whole_state() {
    let cost = restore::<Minimal>(20_000, 3);
    // A tree is some times larger than its SSZ, so the bounds below tell one more from none.
    assert!(cost.anchor > 2 * cost.ssz, "{cost:?}");
    assert!(cost.kept < cost.anchor / 2, "{cost:?}");
    assert!(cost.peak - cost.kept < cost.ssz * 3 / 2, "{cost:?}");
}
