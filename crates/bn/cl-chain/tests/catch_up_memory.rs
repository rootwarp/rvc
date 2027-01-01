//! The heap of cl-chain while it catches up, on a state with many validators (#2114).
//!
//! The start, the datadir and the imports are those of node mode (`support/kill9.rs`). The anchor is
//! the state of Sepolia (`support/sepolia.rs`) with more validators. The chain goes on with one block in
//! each slot but the first one of each epoch, so each checkpoint has a state of its own. The first start
//! imports from the anchor. The second one only restores fork choice from the disk. The third one
//! restores it again and imports the rest.
//!
//! Each block has the votes of one committee in two of the slot before. That is less than two thirds,
//! so finality stays at the anchor, and no thread writes a restart base. The clock is two epochs after
//! the last block: each import is one of a node that is behind, and the core shuffles no committees for
//! its head. The limit is on the heap of the fork choice states, from the census of the stopped core
//! after the runtime ended: the shuffles for the votes run beside the core, and they change when a vote
//! gets its row, not which states the core keeps.
//!
//! The limits are in the ratio of the state size. `CATCH_UP_VALIDATORS`, `CATCH_UP_FIRST_SLOTS` and
//! `CATCH_UP_SLOTS` set the size: 1,738,186 validators are the ones of Hoodi, and that run needs
//! `--release`. `CATCH_UP_TABLE=1` prints the heap after each slot and the census of each stop.
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used)]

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

use cl_chain::core::Outcome;
use consensus_types::gloas::BeaconState;
use consensus_types::signing::BUILDER_INDEX_SELF_BUILD;
use consensus_types::Mainnet;
use fork_choice::census::STATES;
use harness::{start, Chain};
use milhouse::ProgressiveList;
use network_config::{ChainConfig, Network};
use sepolia::{Block, Payload, ANCHOR_SLOT};
use ssz::Decode;
use state_transition::state_root;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::runtime::Runtime;

/// Counts the live bytes of the process, and their peak. A `realloc` counts both buffers.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// The live bytes as chunks of glibc: 8 bytes of header, in steps of 16, and 32 at the least.
static CHUNKS: AtomicUsize = AtomicUsize::new(0);

fn chunk(bytes: usize) -> usize {
    ((bytes + 8 + 15) & !15).max(32)
}

fn took(bytes: usize) {
    let live = LIVE.fetch_add(bytes, SeqCst) + bytes;
    PEAK.fetch_max(live, SeqCst);
    CHUNKS.fetch_add(chunk(bytes), SeqCst);
}

fn gave(bytes: usize) {
    LIVE.fetch_sub(bytes, SeqCst);
    CHUNKS.fetch_sub(chunk(bytes), SeqCst);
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

fn live() -> usize {
    LIVE.load(SeqCst)
}

/// The peak since the last call, and the live bytes now.
fn peak() -> (usize, usize) {
    let now = live();
    (PEAK.swap(now, SeqCst), now)
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |n| n.parse().expect("a number"))
}

fn mb(bytes: usize) -> String {
    format!("{:.1}", bytes as f64 / 1e6)
}

/// The state of Sepolia with `validators` validators: each new one is a copy of an active one with a key
/// of its own. It voted in the epoch before, as the others.
fn grown(validators: usize) -> BeaconState<Mainnet> {
    let mut state = BeaconState::<Mainnet>::from_ssz_bytes(&sepolia::read(sepolia::STATE)).unwrap();
    let have = state.validators.len();
    let is_plain = |v: &&consensus_types::common::Validator| !v.slashed && v.exit_epoch == u64::MAX;
    let like = state.validators.iter().find(is_plain).unwrap().clone();
    let new = have..validators.max(have);
    let keyed = new.clone().map(|index| {
        let mut validator = like.clone();
        validator.pubkey[..8].copy_from_slice(&index.to_le_bytes());
        validator.pubkey[8] = 0xfe;
        validator
    });
    let all = state.validators.iter().cloned().chain(keyed);
    state.validators = ProgressiveList::try_from_iter(all).unwrap();
    let with = |old: &ProgressiveList<u64>, value: u64| {
        let all = old.iter().copied().chain(new.clone().map(|_| value));
        ProgressiveList::try_from_iter(all).unwrap()
    };
    state.balances = with(&state.balances, like.effective_balance);
    state.inactivity_scores = with(&state.inactivity_scores, 0);
    let flags = |old: &ProgressiveList<u8>, value: u8| {
        let all = old.iter().copied().chain(new.clone().map(|_| value));
        ProgressiveList::try_from_iter(all).unwrap()
    };
    state.previous_epoch_participation = flags(&state.previous_epoch_participation, 0b111);
    state.current_epoch_participation = flags(&state.current_epoch_participation, 0);
    state
}

/// The chain of `slots` slots on the grown anchor, with its datadir.
fn chain(validators: usize, slots: u64) -> (Chain<Mainnet>, tempfile::TempDir) {
    let mut state = grown(validators);
    let (mut blocks, _) = sepolia::segment();
    let is_self_build = |block: &Block| {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        bid.builder_index == BUILDER_INDEX_SELF_BUILD
    };
    let template = blocks[1..].iter().find(|block| is_self_build(block));
    let template = template.unwrap().clone();
    let mut anchor = blocks.swap_remove(0);
    anchor.message.state_root = state_root(&mut state).unwrap();
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    // Without the first slot of each epoch, the block of a checkpoint is the last one of the epoch before.
    let with_block = (1..=slots).filter(|slot| slot % 32 != 0);
    let last = ANCHOR_SLOT + slots;
    let slots = with_block.map(|slot| ANCHOR_SLOT + slot);
    let chain = Chain::on_voting(config, anchor, state, &template, slots, last, 2);
    let data = chain.datadir();
    (chain, data)
}

/// The heap of one start: the most in the start, the most in one import, and the fork choice states
/// of the stopped core.
#[derive(Debug)]
struct Run {
    start_peak: usize,
    import_peak: usize,
    states: usize,
}

/// Starts cl-chain on `data`, imports `items`, and stops it.
fn run(
    data: &std::path::Path,
    setup: harness::Setup,
    items: &[(Block, Payload)],
    table: bool,
) -> Run {
    let runtime = Runtime::new().unwrap();
    let _ = peak();
    let none = |_, _: &str| false;
    let (found, node) =
        start::<Mainnet>(data, &runtime, setup, none, |_, _| (), |_| (), |core| core).unwrap();
    let (start_peak, _) = peak();
    assert!(!found.finalized_base, "a restart base was written");
    if table {
        println!("start: peak {} {found:?}", mb(start_peak));
    }
    let mut import_peak = 0;
    for (block, envelope) in items {
        let slot = block.message.slot - ANCHOR_SLOT;
        let served = runtime
            .block_on(node.sender.import(block.clone()).unwrap())
            .unwrap();
        assert!(
            matches!(served.outcome, Outcome::Committed { .. }),
            "slot {slot}: {:?}",
            served.outcome
        );
        let served = runtime
            .block_on(node.sender.envelope(envelope.clone()).unwrap())
            .unwrap();
        let is_verified = matches!(served.outcome, Outcome::PayloadVerified { .. });
        assert!(is_verified, "slot {slot}: {:?}", served.outcome);
        let (most, now) = peak();
        import_peak = import_peak.max(most);
        if table {
            println!(
                "slot {slot}: live {} peak {} chunks {}",
                mb(now),
                mb(most),
                mb(CHUNKS.load(SeqCst))
            );
        }
    }
    let core = node.stop();
    // It waits for each shuffle that started: only this thread has the heap in the census.
    drop(runtime);
    Run {
        start_peak,
        import_peak,
        states: census(core, table),
    }
}

/// The heap of the fork choice states of `core`. With `table` it prints each row of 1 MB or more, and
/// the sum of each owner.
fn census(core: cl_chain::core::ChainCore<Mainnet>, table: bool) -> usize {
    let (rows, left) = core.census(&live);
    let mut owners: Vec<(&str, usize)> = Vec::new();
    for row in &rows {
        if table && row.bytes >= 1_000_000 {
            println!("census: {} | {} | {}", row.owner, row.part, mb(row.bytes));
        }
        match owners.iter_mut().find(|(owner, _)| *owner == row.owner) {
            Some((_, bytes)) => *bytes += row.bytes,
            None => owners.push((row.owner, row.bytes)),
        }
    }
    if table {
        for (owner, bytes) in &owners {
            println!("census sum: {owner} | {}", mb(*bytes));
        }
        println!("census: left after the core {}", mb(left));
    }
    let states = owners.iter().find(|(owner, _)| *owner == STATES);
    states.expect("the row of the states").1
}

#[test]
fn a_restart_and_a_catch_up_hold_no_more_states_than_the_node_that_stopped() {
    let validators = env("CATCH_UP_VALIDATORS", 32_000);
    let first = env("CATCH_UP_FIRST_SLOTS", 96) as u64;
    let slots = first + env("CATCH_UP_SLOTS", 40) as u64;
    let table = env("CATCH_UP_TABLE", 0) == 1;
    let (chain, data) = chain(validators, slots);
    let setup = || chain.setup(ANCHOR_SLOT + slots + 64).large(16 << 30);
    let setups = [setup(), setup(), setup()];
    let Chain { blocks, state, .. } = chain;
    let one = {
        // The trees of the anchor state, which the chain holds alone here.
        let with = live();
        drop(state);
        with - live()
    };
    let is_first = |(block, _): &(Block, Payload)| block.message.slot <= ANCHOR_SLOT + first;
    let (head, rest): (Vec<_>, Vec<_>) = blocks.into_iter().partition(is_first);
    // One baseline for each peak: the blocks stay to the end, and each import takes a copy.
    let base = live();
    let over = |bytes: usize| bytes.saturating_sub(base);

    let [first_setup, second_setup, third_setup] = setups;
    let stopped = run(data.path(), first_setup, &head, table);
    let restored = run(data.path(), second_setup, &[], table);
    let caught_up = run(data.path(), third_setup, &rest, table);

    let (before, after) = (over(stopped.import_peak), over(caught_up.import_peak));
    let start = over(restored.start_peak).max(over(caught_up.start_peak));
    println!(
        "a state {} MB. States: {} MB at the stop, {} MB restored, {} MB at the end. Import peak: {} MB, \
         then {} MB. Start peak: {} MB",
        mb(one),
        mb(stopped.states),
        mb(restored.states),
        mb(caught_up.states),
        mb(before),
        mb(after),
        mb(start)
    );
    assert!(
        restored.states <= stopped.states + one / 8,
        "the restore holds {} MB of states, and the node that stopped held {} MB, of a state of {} MB",
        mb(restored.states),
        mb(stopped.states),
        mb(one)
    );
    assert!(
        caught_up.states <= stopped.states + one / 4,
        "the catch-up holds {} MB of states, and the node that stopped held {} MB, of a state of {} MB",
        mb(caught_up.states),
        mb(stopped.states),
        mb(one)
    );
}
