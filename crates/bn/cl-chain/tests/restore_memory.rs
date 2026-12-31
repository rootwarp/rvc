//! The heap that a restore takes next to the anchor state that the core already holds (#2091), and the heap
//! of a state snapshot and of its prune (#2097).

// Counting GlobalAlloc. Test file only.
#![allow(unsafe_code, clippy::unwrap_used)]

use cl_chain::persist::budget::{Branch, Budget, Caps, Kind, Usage};
use cl_chain::persist::durable::{BaseFiles, Checkpoint, FileSet};
use cl_chain::persist::fc_restore::restore_latest;
use cl_chain::persist::{fc_snapshot, state_snapshot};
use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{ForkName, ForkSchedule, Minimal};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use fork_choice::census::{census, Census};
use fork_choice::persist::encode_snapshot;
use fork_choice::{get_forkchoice_store, on_block, on_tick, StateProvider, Store};
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Network, ScheduledFork};
use ssz::Encode;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, Preset, StfError};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, PoisonError};
use store_schema::blocks;
use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tokio::sync::watch;
use tonic::transport::Endpoint;
use tree_hash::TreeHash;

/// Counts the live bytes of the process, and their peak. A `realloc` counts both buffers.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// `cargo test` runs the tests of this file in one process, and the counters are of the process.
static ALONE: Mutex<()> = Mutex::new(());

thread_local! {
    /// The bytes that this thread took and did not give back, and the most of them. No other thread
    /// changes them. The cell has no destructor and no lazy start, so the allocator can use it.
    static MINE: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}

fn took(bytes: usize) {
    let live = LIVE.fetch_add(bytes, SeqCst) + bytes;
    PEAK.fetch_max(live, SeqCst);
    let (mine, most) = MINE.get();
    let mine = mine.saturating_add_unsigned(bytes);
    MINE.set((mine, most.max(mine)));
}

fn gave(bytes: usize) {
    LIVE.fetch_sub(bytes, SeqCst);
    let (mine, most) = MINE.get();
    MINE.set((mine.saturating_sub_unsigned(bytes), most));
}

/// The bytes of the heap that this thread holds.
fn mine() -> usize {
    usize::try_from(MINE.get().0).unwrap_or(0)
}

/// What `run` keeps, and the most that it takes: the bytes of the heap of this thread above the start.
/// What another thread takes or gives back at the same time is not in them.
fn on_this_thread<R>(run: impl FnOnce() -> R) -> (R, usize, usize) {
    let (start, _) = MINE.get();
    MINE.set((start, start));
    let done = run();
    let (end, most) = MINE.get();
    let above = |bytes: isize| usize::try_from(bytes.saturating_sub(start)).unwrap_or(0);
    (done, above(end), above(most))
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

fn gloas_at_genesis(config: &ChainConfig) -> ForkSchedule {
    let at_genesis = |fork| ScheduledFork {
        version: config.fork_schedule().fork_version(fork),
        epoch: 0,
    };
    ForkSchedule::new(at_genesis(ForkName::Fulu), at_genesis(ForkName::Gloas)).unwrap()
}

/// The stamp of a chain whose head is its genesis block `root`.
fn first_stamp(root: Root) -> Update {
    Update::New(Stamp {
        head_seq: 1,
        head_root: root.0,
        head_slot: 0,
        finalized_root: root.0,
        finalized_slot: 0,
    })
}

/// The store of a chain of one block at the start of each of `epochs` epochs after `anchor`, at the time
/// of the last one. `stored` gets each block with its epoch and its post-state.
fn chain_of<E: Preset>(
    anchor: &SignedBeaconBlock<E>,
    anchor_state: &BeaconState<E>,
    slot_ms: NonZeroU64,
    epochs: u64,
    mut stored: impl FnMut(u64, &SignedBeaconBlock<E>, &mut BeaconState<E>),
) -> Store<E> {
    let message = anchor.message.clone();
    let mut parent = message.tree_hash_root();
    let mut store = get_forkchoice_store(anchor_state.clone(), message, slot_ms).unwrap();
    on_tick(
        &mut store,
        (E::start_slot_at_epoch(epochs) + 1) * slot_ms.get(),
    )
    .unwrap();
    let mut state = anchor_state.clone();
    for epoch in 1..=epochs {
        next_epoch(&mut state, epoch);
        let mut block = signed_block::<E>(state.slot, 0);
        block.message.parent_root = parent;
        block.message.state_root = state_root(&mut state).unwrap();
        // A block on the EMPTY parent: no payload is verified here.
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Root::repeat_byte(0xee);
        on_block(&mut store, &Post(&state), &block).unwrap();
        stored(epoch, &block, &mut state);
        parent = block.message.tree_hash_root();
    }
    store
}

/// Restores a chain of one block at the start of each of `epochs` epochs after the anchor. Each block
/// has its `states` row.
fn restore<E: Preset>(validators: usize, epochs: u64) -> Cost {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let schedule = gloas_at_genesis(&config);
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
        let store = chain_of(
            &anchor,
            &anchor_state,
            slot_ms,
            epochs,
            |epoch, block, state| {
                blocks::put::<E>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
                let branch = Branch::Canonical;
                let _ = state_snapshot::write(&txn, epoch, state, branch, &budget).unwrap();
            },
        );
        let snapshot = encode_snapshot(&store);
        let _ = fc_snapshot::write(&txn, epochs, &snapshot, Branch::Canonical, &budget, 0).unwrap();
    }
    txn::commit(txn, first_stamp(root)).unwrap();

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
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let cost = restore::<Minimal>(20_000, 3);
    // A tree is some times larger than its SSZ, so the bounds below tell one more from none.
    assert!(cost.anchor > 2 * cost.ssz, "{cost:?}");
    assert!(cost.kept < cost.anchor / 2, "{cost:?}");
    assert!(cost.peak - cost.kept < cost.ssz * 3 / 2, "{cost:?}");
}

/// The most heap above the live bytes that `run` takes.
fn peak_of<R>(run: impl FnOnce() -> R) -> (R, usize) {
    let held = LIVE.load(SeqCst);
    PEAK.store(held, SeqCst);
    let done = run();
    (done, PEAK.load(SeqCst) - held)
}

/// A state whose keys and balances are noise, as those of a real network: its SSZ compresses to about a half.
fn noisy<E: Preset>(validators: usize, seed: u64) -> BeaconState<E> {
    let mut state = genesis_state::<E>(&vec![32_000_000_000; validators]);
    let mut x = seed;
    let mut noise = || {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        x.to_be_bytes()[0]
    };
    for index in 0..validators {
        let validator = state.validators.get_mut(index).unwrap();
        validator.pubkey = std::array::from_fn(|_| noise());
        *state.balances.get_mut(index).unwrap() += u64::from(noise()) << 8 | u64::from(noise());
    }
    state_root(&mut state).unwrap();
    state
}

/// A snapshot takes the memory of its compressed value, and not the one of the SSZ too. The prune of the
/// same transaction, and one of a later transaction, copy no value: they read the lengths, and the counter
/// of the budget is the sum of the ones that stay.
#[test]
fn a_snapshot_and_its_prune_hold_no_whole_state() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let max_size = MIN_MAX_SIZE;
    let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
    let budget = Budget::new(Caps::unlimited());
    let schedule = gloas_at_genesis(&ChainConfig::load(Network::Sepolia).unwrap());
    let block = signed_block::<Minimal>(0, 0);

    let txn = txn::begin(&env).unwrap();
    blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
    let mut rows = Vec::new();
    for epoch in 1..=4 {
        let mut state = noisy::<Minimal>(20_000, epoch);
        let ssz = state.ssz_bytes_len();
        let write = || state_snapshot::write(&txn, epoch, &mut state, Branch::Canonical, &budget);
        let (outcome, peak) = peak_of(write);
        let state_snapshot::Outcome::Stored {
            state_root, bytes, ..
        } = outcome.unwrap()
        else {
            panic!("epoch {epoch} was refused");
        };
        let row = usize::try_from(bytes).unwrap();
        assert!(ssz > 40 << 16 && row > ssz / 3, "{row} of {ssz} bytes");
        // The value grows in steps of ssz / 8, and a step counts the old and the new buffer. A whole SSZ
        // and a buffer for its worst compression are 13 / 6 of the SSZ.
        let most = 2 * row + ssz / 8 + (256 << 10);
        assert!(peak < most, "peak {peak}, {row} of {ssz} bytes");
        let again = || state_snapshot::write(&txn, epoch, &mut state, Branch::Canonical, &budget);
        let (_, peak) = peak_of(again);
        assert!(
            peak < row / 10,
            "peak {peak} for a stored row of {row} bytes"
        );
        rows.push((epoch, state_root, bytes));
    }

    let leaf: Vec<_> = rows
        .iter()
        .map(|(epoch, root, _)| (*epoch, *root))
        .collect();
    let leaves = [leaf];
    let retain = |finalized_epoch| state_snapshot::Retain {
        finalized_epoch,
        checkpoint_epoch: finalized_epoch,
        keep_newest: state_snapshot::KEPT_EPOCHS,
        trusted: None,
        leaves: &leaves,
    };
    let used = |kept: &[(u64, [u8; 32], u64)]| Usage {
        bytes: kept.iter().map(|row| row.2).sum(),
        items: kept.len() as u64,
    };
    let least = usize::try_from(rows[0].2).unwrap();
    // The rows are of this transaction. Epoch 1 is not one of the newest 3.
    let (pruned, peak) = peak_of(|| state_snapshot::prune(&txn, &budget, &retain(0)));
    pruned.unwrap();
    assert!(peak < least / 10, "peak {peak}, a row has {least} bytes");
    txn::commit(txn, first_stamp(block.message.tree_hash_root())).unwrap();
    assert_eq!(budget.used(Kind::States), used(&rows[1..]));

    let txn = txn::begin(&env).unwrap();
    let (pruned, peak) = peak_of(|| state_snapshot::prune(&txn, &budget, &retain(3)));
    pruned.unwrap();
    assert!(peak < least / 10, "peak {peak}, a row has {least} bytes");
    txn::commit(txn, Update::Carry).unwrap();
    assert_eq!(budget.used(Kind::States), used(&rows[3..]));
}

/// The two steps of an import: the first holds the compressed pieces once, and the second one row. The
/// pages of an open transaction are not in this heap: they are of one part, and not of the whole value.
#[test]
fn a_snapshot_in_parts_holds_its_pieces_once() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let max_size = MIN_MAX_SIZE;
    let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
    let budget = Budget::new(Caps::unlimited());
    let schedule = gloas_at_genesis(&ChainConfig::load(Network::Sepolia).unwrap());
    let block = signed_block::<Minimal>(0, 0);
    let txn = txn::begin(&env).unwrap();
    blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
    txn::commit(txn, first_stamp(block.message.tree_hash_root())).unwrap();

    let mut state = noisy::<Minimal>(20_000, 1);
    let ssz = state.ssz_bytes_len();
    let part = ssz / 8;
    let mut commits = 0;
    let mut prepare = || {
        let branch = Branch::Canonical;
        state_snapshot::prepare(&env, 1, &mut state, branch, &budget, part, |_| commits += 1)
    };
    let (ready, peak) = peak_of(&mut prepare);

    let txn = txn::begin(&env).unwrap();
    let (outcome, in_import) = peak_of(|| ready.unwrap().put(&txn, &budget));
    let state_snapshot::Outcome::Stored { bytes, .. } = outcome.unwrap() else {
        panic!("the snapshot was refused");
    };
    txn::commit(txn, Update::Carry).unwrap();
    let row = usize::try_from(bytes).unwrap();
    assert!(peak > row, "peak {peak}, {row} of {ssz} bytes");
    // A piece grows in steps too, so each can have a step that it did not fill.
    let most = row + part + (256 << 10);
    assert!(peak < most, "peak {peak}, {row} of {ssz} bytes");
    assert!(
        in_import < 16 << 10,
        "{in_import} in the import transaction"
    );

    let (again, peak) = peak_of(prepare);
    let _stored = again.unwrap();
    assert!(peak < row / 10, "peak {peak} for a stored row");
    assert!((8..=9).contains(&commits), "{commits} parts");
}

/// The key feeds read the validator keys from the registry of the finalized state, whose tree the states
/// of the core share (#2114). They keep no copy of the keys, and a new finalized state makes none.
///
/// The runtime has no worker thread, so nothing runs the task of the lazy channel. The test counts
/// the heap of its own thread, so no other thread of the process can change what it reads.
#[test]
fn the_key_feeds_keep_no_copy_of_the_validator_keys() {
    const VALIDATORS: usize = 20_000;
    const KEYS: usize = VALIDATORS * 48;
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _on = runtime.enter();
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let (_stop, stopped) = watch::channel(false);
    let feeds = KeyFeeds::new(VerifyServiceClient::new(nowhere), v1_link(), stopped);
    let state = noisy::<Minimal>(VALIDATORS, 7);

    let ((), kept, peak) = on_this_thread(|| feeds.finalized(state.clone(), 1));
    assert!(
        kept < KEYS / 8,
        "the first registry keeps {kept} bytes for {KEYS} bytes of keys"
    );
    assert!(
        peak < KEYS / 8,
        "the first registry takes {peak} bytes for {KEYS} bytes of keys"
    );

    let ((), _, peak) = on_this_thread(|| feeds.finalized(state.clone(), 2));
    assert!(
        peak < KEYS / 8,
        "the next registry takes {peak} bytes for {KEYS} bytes of keys"
    );
    assert_eq!(feeds.status().borrow().validators, VALIDATORS as u64);
}

/// The census of fork choice drops the states in the order of their slots, from lists that it makes.
/// The buffer of a list is in no row (#2125): the row after the store has no byte.
#[test]
fn the_census_gives_no_row_the_lists_that_it_sorts() {
    const EPOCHS: u64 = 3;
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let slot_ms = NonZeroU64::new(config.slot_duration_ms()).unwrap();
    let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
    let mut anchor = signed_block::<Minimal>(0, 0);
    anchor.message.state_root = state_root(&mut state).unwrap();
    let store = chain_of(&anchor, &state, slot_ms, EPOCHS, |_, _, _| ());
    drop((anchor, state));

    let mut rows = Census::new(&mine);
    census(store, &mut rows);
    rows.dropped("test", "after the store");
    let (rows, _) = rows.end();
    let states = rows
        .iter()
        .filter(|row| row.part.starts_with("block at slot "));
    assert_eq!(states.count() as u64, EPOCHS + 1);
    let after = rows.last().unwrap();
    assert_eq!(after.bytes, 0, "a list of the census is in a row: {rows:?}");
}
