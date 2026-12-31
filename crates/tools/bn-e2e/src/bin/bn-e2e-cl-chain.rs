//! `cl-chain-test` for the tests of this crate (feature `test-config`): cargo builds the programs of a
//! crate only for its own tests. It reads its config from `$CL_CHAIN_TEST_CONFIG`. Never deploy it.
//!
//! It counts its heap, so the chain core writes its census at the stop (`cl_chain::core::census`).

// The counting GlobalAlloc. A test binary only.
#![allow(unsafe_code)]

use cl_chain::core::census::{count_with, Meter};
use cl_chain::service::{main as cl_chain, Build};
use std::alloc::{GlobalAlloc, Layout, System};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// The slot sizes of the allocator of musl 1.2 (`mallocng`), in units of 16 bytes. A slot has 4 bytes
/// of its own, and a larger request has a mapping of its own.
const MUSL_CLASSES: [usize; 48] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 18, 20, 25, 31, 36, 42, 50, 63, 72, 84, 102, 127, 146,
    170, 204, 255, 292, 340, 409, 511, 584, 682, 818, 1023, 1169, 1364, 1637, 2047, 2340, 2730,
    3276, 4095, 4680, 5460, 6552, 8191,
];
const MUSL_UNIT: usize = 16;
const MUSL_OWN: usize = 4;
const PAGE: usize = 4096;

/// The bytes that the program asked for and has not given back.
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// The peak since the last line of [`report`].
static RECENT_PEAK: AtomicUsize = AtomicUsize::new(0);
/// The blocks in use of each slot size, and after them the mappings.
static BLOCKS: [AtomicUsize; 49] = [const { AtomicUsize::new(0) }; 49];
/// The most blocks of each slot size that were in use at one time.
static MOST_BLOCKS: [AtomicUsize; 49] = [const { AtomicUsize::new(0) }; 49];
/// The bytes of the mappings in use, in whole pages.
static MAPPED: AtomicUsize = AtomicUsize::new(0);

/// The place of `bytes` in [`BLOCKS`], and the pages of a mapping.
fn class_of(bytes: usize) -> (usize, usize) {
    let units = (bytes + MUSL_OWN).div_ceil(MUSL_UNIT);
    let class = MUSL_CLASSES.partition_point(|class| *class < units);
    let pages = (bytes + MUSL_UNIT).div_ceil(PAGE) * PAGE;
    (
        class,
        if class == MUSL_CLASSES.len() {
            pages
        } else {
            0
        },
    )
}

fn took(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(live, Relaxed);
    RECENT_PEAK.fetch_max(live, Relaxed);
    let (class, pages) = class_of(bytes);
    let blocks = BLOCKS[class].fetch_add(1, Relaxed) + 1;
    MOST_BLOCKS[class].fetch_max(blocks, Relaxed);
    MAPPED.fetch_add(pages, Relaxed);
}

fn gave(bytes: usize) {
    LIVE.fetch_sub(bytes, Relaxed);
    let (class, pages) = class_of(bytes);
    BLOCKS[class].fetch_sub(1, Relaxed);
    MAPPED.fetch_sub(pages, Relaxed);
}

struct Counting;

// SAFETY: each call goes to `System` with the arguments of the caller. The counters do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        // SAFETY: the layout of the caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        // SAFETY: the layout of the caller.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        took(new_size);
        gave(layout.size());
        // SAFETY: the block, the layout and the size of the caller.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        gave(layout.size());
        // SAFETY: the block and the layout of the caller.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static HEAP: Counting = Counting;

fn live() -> usize {
    LIVE.load(Relaxed)
}

/// The heap now: the bytes asked for, their peak, what musl would give for them, and the slot sizes
/// with 1 % of that or more. `musl_slots_most` is for an allocator that gives no slot back: each slot
/// size at the most blocks that it had.
fn describe() -> String {
    let slots = MUSL_CLASSES.iter().zip(&BLOCKS);
    let slots = slots.map(|(class, blocks)| (class * MUSL_UNIT, blocks.load(Relaxed)));
    let slots: Vec<(usize, usize)> = slots.collect();
    let in_slots: usize = slots.iter().map(|(size, blocks)| size * blocks).sum();
    let most = MUSL_CLASSES.iter().zip(&MOST_BLOCKS);
    let most: usize = most
        .map(|(class, blocks)| class * MUSL_UNIT * blocks.load(Relaxed))
        .sum();
    let (maps, mapped) = (BLOCKS[48].load(Relaxed), MAPPED.load(Relaxed));
    let musl = in_slots + mapped;
    let large = slots
        .iter()
        .filter(|(size, blocks)| size * blocks >= musl / 100);
    let large: Vec<String> = large
        .map(|(size, blocks)| format!("{blocks}x{size}"))
        .collect();
    let (asked, peak) = (live(), PEAK.load(Relaxed));
    format!(
        "asked {asked} peak {peak} musl_slots {in_slots} musl_slots_most {most} \
         musl_mapped {mapped} in {maps} [{}]",
        large.join(" ")
    )
}

/// Writes the heap to stderr each 10 seconds, with the peak of the bytes asked for since the last line.
fn report() {
    loop {
        std::thread::sleep(std::time::Duration::from_secs(10));
        let recent = RECENT_PEAK.swap(live(), Relaxed);
        eprintln!("heap: recent_peak {recent} {}", describe());
    }
}

fn main() -> ExitCode {
    count_with(Meter { live, describe });
    std::thread::spawn(report);
    ExitCode::from(cl_chain(Build::Test))
}
