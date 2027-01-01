//! Test fixtures: cl-chain's side of the tests (a writer env and stamped imports, through
//! store-schema's `test-hooks` seam) and real Fulu blocks from store-schema's `tests/common`.

// store-schema formats this file with the workspace heuristics.
// This crate's rustfmt.toml keeps the default heuristics so the copied
// source stays unchanged. Skipping this module leaves that file alone.
#[rustfmt::skip]
#[path = "../../store-schema/tests/common/mod.rs"]
pub(crate) mod common;

use std::{
    borrow::Borrow,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use consensus_types::ForkSchedule;
use network_config::ScheduledFork;
use ssz::Encode;
use store_schema::{
    env::{self, Env, WriterEnv},
    keys::Root,
    stamp::Stamp,
    txn::{self, Update},
};

use tree_hash::TreeHash;

use crate::reader::{system_clock, Deadline, Reader};

/// The writer's env, shared with the readers of the same process: MDBX refuses a second open
/// of one env in one process, so an in-process reader reads through the writer's own env.
struct Shared(Arc<WriterEnv>);

impl Borrow<Env> for Shared {
    fn borrow(&self) -> &Env {
        self.0.raw_env()
    }
}

/// A store env in a temp dir and its writer: cl-chain, as the tests need it.
pub(crate) struct Store {
    writer: Arc<WriterEnv>,
    _dir: tempfile::TempDir,
}

impl Store {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(env::test_writer(dir.path()).unwrap());
        Self { writer, _dir: dir }
    }

    pub(crate) fn writer(&self) -> &WriterEnv {
        &self.writer
    }

    /// A reader of this env, reading through the writer's env.
    pub(crate) fn reader(&self) -> Reader {
        Reader::over(Shared(Arc::clone(&self.writer)))
    }

    /// [`import`] into this env.
    pub(crate) fn import(&self, blocks: &[&[u8]], stamp: Stamp) {
        import(&self.writer, blocks, stamp);
    }
}

/// cl-chain's import: `blocks` and `stamp` in one write txn, through store-schema's stamped
/// commit.
pub(crate) fn import(writer: &WriterEnv, blocks: &[&[u8]], stamp: Stamp) {
    let txn = txn::begin(writer).unwrap();
    for ssz in blocks {
        store_schema::blocks::put::<common::E>(&txn, &common::schedule(), ssz).unwrap();
    }
    assert_eq!(txn::commit(txn, Update::New(stamp)).unwrap(), Some(stamp));
}

/// This thread's log, as tracing's `fmt` subscriber writes it, with no colours.
#[derive(Clone, Default)]
pub(crate) struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    /// Captures the log of this thread until the guard is dropped.
    pub(crate) fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    /// The lines so far.
    pub(crate) fn lines(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let text = std::str::from_utf8(&bytes).expect("the log is UTF-8");
        text.lines().map(str::to_owned).collect()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The SSZ and root of a Fulu block at `slot` on `parent`; `salt` makes siblings differ.
pub(crate) fn block(slot: u64, parent: Root, salt: u64) -> (Vec<u8>, Root) {
    common::fulu_block_ssz(slot, parent, salt)
}

/// The `block_hash` of the payload of the block at `slot`.
pub(crate) fn payload_hash(slot: u64) -> Root {
    let mut hash = [0xbb; 32];
    hash[..8].copy_from_slice(&slot.to_le_bytes());
    hash
}

/// The SSZ and root of a Gloas block at `slot` on `parent`, with the payload [`payload_hash`]. Its
/// payload builds on the one with the hash `builds_on`.
pub(crate) fn gloas_block(slot: u64, parent: Root, builds_on: Root) -> (Vec<u8>, Root) {
    let mut block = p2p_wire::testkit::gloas_block::<common::E>(slot);
    block.message.parent_root = parent.into();
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    (bid.parent_block_hash, bid.block_hash) = (builds_on.into(), payload_hash(slot).into());
    (block.as_ssz_bytes(), block.message.tree_hash_root().0)
}

/// A chain from the slot `from`, which opens an epoch of Gloas, in one import: each `(offset, full)`
/// is a block, and `full` says that the next one builds on its payload. The last one is head and
/// finalized. Each block has an envelope in the store. Returns the `(slot, root)` of the blocks and
/// the envelopes.
pub(crate) fn gloas_chain(
    store: &Store,
    from: u64,
    blocks: &[(u64, bool)],
) -> (Vec<(u64, Root)>, Vec<Vec<u8>>) {
    let (mut parent, mut builds_on) = ([0; 32], [0x77; 32]);
    let (mut made, mut ssz, mut rows) = (Vec::new(), Vec::new(), Vec::new());
    for &(offset, full) in blocks {
        let slot = from + offset;
        let (bytes, root) = gloas_block(slot, parent, builds_on);
        rows.push(common::envelope::<common::E>(slot, root, 1).as_ssz_bytes());
        ssz.push(bytes);
        made.push((slot, root));
        parent = root;
        if full {
            builds_on = payload_hash(slot);
        }
    }
    let last = made[made.len() - 1];
    import_gloas(store, from, &ssz, &rows, stamp(1, last, last));
    (made, rows)
}

/// [`import`] with `envelopes`, where Gloas starts at the slot `from`.
pub(crate) fn import_gloas(
    store: &Store,
    from: u64,
    blocks: &[Vec<u8>],
    envelopes: &[Vec<u8>],
    stamp: Stamp,
) {
    let fork = |major, epoch| ScheduledFork {
        version: [major, 0, 0, 1],
        epoch,
    };
    let schedule = ForkSchedule::new(fork(6, 0), fork(7, from / 8)).unwrap();
    let txn = txn::begin(store.writer()).unwrap();
    for ssz in blocks {
        store_schema::blocks::put::<common::E>(&txn, &schedule, ssz).unwrap();
    }
    for ssz in envelopes {
        store_schema::envelopes::put(&txn, ssz).unwrap();
    }
    txn::commit(txn, Update::New(stamp)).unwrap();
}

/// A stamp: event `seq`, head and finalized `(slot, root)`.
pub(crate) fn stamp(seq: u64, head: (u64, Root), finalized: (u64, Root)) -> Stamp {
    Stamp {
        head_seq: seq,
        head_root: head.1,
        head_slot: head.0,
        finalized_root: finalized.1,
        finalized_slot: finalized.0,
    }
}

/// A deadline no test read comes near.
pub(crate) fn deadline() -> Deadline {
    Deadline::after(system_clock(), Duration::from_secs(600))
}

static SERIAL: Mutex<()> = Mutex::new(());

/// Held by the tests that spawn a child writer or reopen an env another open of this process
/// just closed: MDBX locks with open-file-description locks, and a child spawned by one test
/// must not inherit another test's lock fds between fork and exec (cl-chain-columns'
/// `tests/sole_writer.rs`).
pub(crate) fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The heap of one thread, for the tests that bound the memory of a read.
#[cfg(test)]
#[allow(unsafe_code)]
pub(crate) mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    /// Counts the bytes that each thread took and did not give back, and their peak.
    struct Counting;

    thread_local! {
        // No destructor and no lazy start, so the allocator can use them.
        static LIVE: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    fn took(bytes: usize) {
        let live = LIVE.get().saturating_add_unsigned(bytes);
        LIVE.set(live);
        PEAK.set(PEAK.get().max(live));
    }

    fn gave(bytes: usize) {
        LIVE.set(LIVE.get().saturating_sub_unsigned(bytes));
    }

    // SAFETY: each call goes to `System` with the arguments that it got. The counters are of the thread.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            took(layout.size());
            // SAFETY: the caller's contract is the one of `System.alloc`.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            took(layout.size());
            // SAFETY: the caller's contract is the one of `System.alloc_zeroed`.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // Both buffers can be live during the copy.
            took(new_size);
            gave(layout.size());
            // SAFETY: the caller's contract is the one of `System.realloc`.
            unsafe { System.realloc(ptr, layout, new_size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            gave(layout.size());
            // SAFETY: the caller's contract is the one of `System.dealloc`.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static HEAP: Counting = Counting;

    /// The value of `run`, and the most bytes that this thread held during it above what it held before.
    pub(crate) fn peak_of<T>(run: impl FnOnce() -> T) -> (T, usize) {
        let before = LIVE.get();
        PEAK.set(before);
        let value = run();
        (value, usize::try_from(PEAK.get() - before).unwrap_or(0))
    }
}
