//! The heap of the key feeds: they keep no copy of the validator keys (#2114).
//!
//! The test counts the heap of the whole process, so a copy that another thread makes is in the count
//! (#2125). This file has one test, and the binary of a test file is a process of its own, with
//! `cargo test` too. So no thread of another test is in that count. Do not add a second test here.

// Counting GlobalAlloc. Test file only.
#![allow(unsafe_code, clippy::unwrap_used)]

use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::Minimal;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::testkit::fixture::v1_link;
use state_transition::state_root;
use state_transition::testing::genesis_state;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::sync::watch;
use tonic::transport::Endpoint;

/// Counts the live bytes of the process, and their peak. A `realloc` counts both buffers.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn took(bytes: usize) {
    let live = LIVE.fetch_add(bytes, SeqCst) + bytes;
    PEAK.fetch_max(live, SeqCst);
}

// SAFETY: each call goes to `System` with the arguments of the caller. The counters do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        // SAFETY: the layout of the caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        took(new_size);
        LIVE.fetch_sub(layout.size(), SeqCst);
        // SAFETY: the block, the layout and the size of the caller.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), SeqCst);
        // SAFETY: the block and the layout of the caller.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// What `run` keeps, and the most that it takes: the bytes of the heap of the process above the start,
/// on each thread.
fn in_the_process<R>(run: impl FnOnce() -> R) -> (R, usize, usize) {
    let start = LIVE.load(SeqCst);
    PEAK.store(start, SeqCst);
    let done = run();
    let (end, most) = (LIVE.load(SeqCst), PEAK.load(SeqCst));
    (done, end.saturating_sub(start), most.saturating_sub(start))
}

/// The key feeds read the validator keys from the registry of the finalized state, whose tree the states
/// of the core share. They keep no copy of the keys, and a new finalized state makes none, on no thread.
///
/// The runtime has no worker thread, so nothing runs the task of the lazy channel. The thread of the
/// harness only waits for this test.
#[test]
fn the_key_feeds_keep_no_copy_of_the_validator_keys() {
    const VALIDATORS: usize = 20_000;
    const KEYS: usize = VALIDATORS * 48;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _on = runtime.enter();
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let (_stop, stopped) = watch::channel(false);
    let feeds = KeyFeeds::new(VerifyServiceClient::new(nowhere), v1_link(), stopped);
    // The root leaves no pending update: a clone of the state shares the tree of its validators.
    let mut state = genesis_state::<Minimal>(&vec![32_000_000_000; VALIDATORS]);
    state_root(&mut state).unwrap();

    let ((), kept, peak) = in_the_process(|| feeds.finalized(state.clone(), 1));
    assert!(
        kept < KEYS / 8,
        "the first registry keeps {kept} bytes for {KEYS} bytes of keys"
    );
    assert!(
        peak < KEYS / 8,
        "the first registry takes {peak} bytes for {KEYS} bytes of keys"
    );

    let ((), _, peak) = in_the_process(|| feeds.finalized(state.clone(), 2));
    assert!(
        peak < KEYS / 8,
        "the next registry takes {peak} bytes for {KEYS} bytes of keys"
    );
    assert_eq!(feeds.status().borrow().validators, VALIDATORS as u64);
}
