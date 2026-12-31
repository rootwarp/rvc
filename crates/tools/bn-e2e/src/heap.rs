//! The heap counter of the test binary `bn-e2e-cl-chain`: an allocator that counts what the program
//! asked for and has not given back, with the sizes that musl would give for it.
//!
//! [`Counting`] counts a block after the system gave it. A request that failed is in no counter, and a
//! `realloc` that failed leaves its block as it was. [`line_period`] reads the variable that turns on
//! the heap lines of the binary.

// The counting GlobalAlloc. A test binary only.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::OsStr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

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

/// The variable that turns on the heap lines of the binary: the seconds between two lines.
pub const HEAP_LINE_SECS: &str = "CL_CHAIN_TEST_HEAP_LINE_SECS";

/// The time between two heap lines for `value` of [`HEAP_LINE_SECS`]. `None` is no line: the variable
/// is not set, or it is not a whole number above 0.
#[must_use]
pub fn line_period(value: Option<&OsStr>) -> Option<Duration> {
    let secs: u64 = value?.to_str()?.parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// The place of `bytes` among the slot sizes, and the pages of a mapping. The sums stop at
/// `usize::MAX`.
fn class_of(bytes: usize) -> (usize, usize) {
    let units = bytes.saturating_add(MUSL_OWN).div_ceil(MUSL_UNIT);
    let class = MUSL_CLASSES.partition_point(|class| *class < units);
    if class < MUSL_CLASSES.len() {
        return (class, 0);
    }
    let pages = bytes.saturating_add(MUSL_UNIT).div_ceil(PAGE);
    (class, pages.saturating_mul(PAGE))
}

/// An allocator that gives each call to [`System`] and counts the blocks that the program has.
pub struct Counting {
    /// The bytes that the program asked for and has not given back.
    live: AtomicUsize,
    peak: AtomicUsize,
    /// The peak since the last [`Self::recent_peak`].
    recent_peak: AtomicUsize,
    /// The blocks in use of each slot size, and after them the mappings.
    blocks: [AtomicUsize; 49],
    /// The most blocks of each slot size that were in use at one time.
    most_blocks: [AtomicUsize; 49],
    /// The bytes of the mappings in use, in whole pages.
    mapped: AtomicUsize,
}

impl Counting {
    /// A counter of an empty heap.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            recent_peak: AtomicUsize::new(0),
            blocks: [const { AtomicUsize::new(0) }; 49],
            most_blocks: [const { AtomicUsize::new(0) }; 49],
            mapped: AtomicUsize::new(0),
        }
    }

    fn took(&self, bytes: usize) {
        let live = self.live.fetch_add(bytes, Relaxed).saturating_add(bytes);
        self.peak.fetch_max(live, Relaxed);
        self.recent_peak.fetch_max(live, Relaxed);
        let (class, pages) = class_of(bytes);
        let blocks = self.blocks[class].fetch_add(1, Relaxed) + 1;
        self.most_blocks[class].fetch_max(blocks, Relaxed);
        self.mapped.fetch_add(pages, Relaxed);
    }

    fn gave(&self, bytes: usize) {
        self.live.fetch_sub(bytes, Relaxed);
        let (class, pages) = class_of(bytes);
        self.blocks[class].fetch_sub(1, Relaxed);
        self.mapped.fetch_sub(pages, Relaxed);
    }

    /// The bytes that the program asked for and has not given back.
    #[must_use]
    pub fn live(&self) -> usize {
        self.live.load(Relaxed)
    }

    /// The peak of [`Self::live`] since the last call.
    pub fn recent_peak(&self) -> usize {
        self.recent_peak.swap(self.live(), Relaxed)
    }

    /// The heap now: the bytes asked for, their peak, what musl would give for them, and the slot sizes
    /// with 1 % of that or more. `musl_slots_most` is for an allocator that gives no slot back: each
    /// slot size at the most blocks that it had.
    #[must_use]
    pub fn describe(&self) -> String {
        let slots = MUSL_CLASSES.iter().zip(&self.blocks);
        let slots = slots.map(|(class, blocks)| (class * MUSL_UNIT, blocks.load(Relaxed)));
        let slots: Vec<(usize, usize)> = slots.collect();
        let in_slots: usize = slots.iter().map(|(size, blocks)| size * blocks).sum();
        let most = MUSL_CLASSES.iter().zip(&self.most_blocks);
        let most: usize = most
            .map(|(class, blocks)| class * MUSL_UNIT * blocks.load(Relaxed))
            .sum();
        let (maps, mapped) = (self.blocks[48].load(Relaxed), self.mapped.load(Relaxed));
        let musl = in_slots + mapped;
        let large = slots
            .iter()
            .filter(|(size, blocks)| size * blocks >= musl / 100);
        let large: Vec<String> = large
            .map(|(size, blocks)| format!("{blocks}x{size}"))
            .collect();
        let (asked, peak) = (self.live(), self.peak.load(Relaxed));
        format!(
            "asked {asked} peak {peak} musl_slots {in_slots} musl_slots_most {most} \
             musl_mapped {mapped} in {maps} [{}]",
            large.join(" ")
        )
    }
}

impl Default for Counting {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: each call goes to `System` with the arguments of the caller. The counters do not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the layout of the caller.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            self.took(layout.size());
        }
        block
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the layout of the caller.
        let block = unsafe { System.alloc_zeroed(layout) };
        if !block.is_null() {
            self.took(layout.size());
        }
        block
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the block, the layout and the size of the caller.
        let block = unsafe { System.realloc(ptr, layout, new_size) };
        // Both buffers are in the peak, as they are in the heap for the copy.
        if !block.is_null() {
            self.took(new_size);
            self.gave(layout.size());
        }
        block
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.gave(layout.size());
        // SAFETY: the block and the layout of the caller.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicPtr;

    /// The start of [`Counting::describe`] for a heap that never had a block.
    const EMPTY: &str = "asked 0 peak 0 musl_slots 0 musl_slots_most 0 musl_mapped 0 in 0 [";

    /// The largest block that a layout can ask for. No system gives it.
    fn too_large() -> Layout {
        Layout::from_size_align(isize::MAX.unsigned_abs() - 15, 16).expect("a valid layout")
    }

    #[test]
    fn a_block_is_counted_while_the_program_has_it() {
        let heap = Counting::new();
        let small = Layout::from_size_align(100, 8).expect("a valid layout");
        // SAFETY: a layout with a size, and each block goes back with the layout that it has.
        unsafe {
            let block = heap.alloc(small);
            assert!(!block.is_null());
            let one = "asked 100 peak 100 musl_slots 112 musl_slots_most 112 musl_mapped 0 in 0";
            assert_eq!(heap.describe(), format!("{one} [1x112]"));

            let block = heap.realloc(block, small, 200_000);
            assert!(!block.is_null());
            let mapped = "asked 200000 peak 200100 musl_slots 0 musl_slots_most 112";
            assert_eq!(
                heap.describe(),
                format!("{mapped} musl_mapped 200704 in 1 []")
            );
            assert_eq!((heap.recent_peak(), heap.recent_peak()), (200_100, 200_000));

            let zeroed = heap.alloc_zeroed(small);
            assert!(!zeroed.is_null());
            assert_eq!(heap.live(), 200_100);
            heap.dealloc(zeroed, small);
            heap.dealloc(
                block,
                Layout::from_size_align(200_000, 8).expect("a valid layout"),
            );
        }
        assert_eq!(heap.live(), 0);
        let end = "asked 0 peak 200100 musl_slots 0 musl_slots_most 112 musl_mapped 0 in 0 [";
        assert!(heap.describe().starts_with(end), "{}", heap.describe());
    }

    /// #2125: the counters had a request before the system answered it.
    #[test]
    fn a_request_that_fails_is_in_no_counter() {
        let heap = Counting::new();
        // SAFETY: a layout with a size. No block comes back.
        unsafe {
            assert!(heap.alloc(too_large()).is_null());
            assert!(heap.alloc_zeroed(too_large()).is_null());
        }
        assert!(heap.describe().starts_with(EMPTY), "{}", heap.describe());
        assert_eq!(heap.recent_peak(), 0);
    }

    #[test]
    fn a_realloc_that_fails_keeps_its_block() {
        let heap = Counting::new();
        let small = Layout::from_size_align(64, 16).expect("a valid layout");
        // SAFETY: a layout with a size, and the block goes back with the layout that it has.
        unsafe {
            let block = heap.alloc(small);
            assert!(!block.is_null());
            assert!(heap.realloc(block, small, too_large().size()).is_null());
            assert_eq!(heap.live(), 64);
            assert_eq!(heap.recent_peak(), 64);
            heap.dealloc(block, small);
        }
        assert_eq!(heap.live(), 0);
    }

    /// #2125: the threads of the binary share the heap. A block that another thread gives back
    /// leaves each counter, also the one of its slot size and the one of the mappings.
    #[test]
    fn a_block_that_another_thread_gives_back_is_in_no_counter() {
        let heap = Counting::new();
        let small = Layout::from_size_align(100, 8).expect("a valid layout");
        let large = Layout::from_size_align(200_000, 8).expect("a valid layout");
        // SAFETY: layouts with a size.
        let blocks = unsafe { [small, large].map(|layout| AtomicPtr::new(heap.alloc(layout))) };
        let both = "asked 200100 peak 200100 musl_slots 112 musl_slots_most 112";
        assert_eq!(
            heap.describe(),
            format!("{both} musl_mapped 200704 in 1 []")
        );

        let heap = &heap;
        let other = std::thread::scope(|threads| {
            let gives_back = move || {
                let [first, second] = blocks.map(AtomicPtr::into_inner);
                assert!(!first.is_null() && !second.is_null());
                // SAFETY: each block goes back once, with the layout that it has.
                unsafe {
                    heap.dealloc(first, small);
                    heap.dealloc(second, large);
                }
                std::thread::current().id()
            };
            threads.spawn(gives_back).join().expect("the other thread")
        });
        assert_ne!(other, std::thread::current().id());
        assert_eq!(heap.live(), 0);
        let end = "asked 0 peak 200100 musl_slots 0 musl_slots_most 112 musl_mapped 0 in 0 [";
        assert!(heap.describe().starts_with(end), "{}", heap.describe());
    }

    /// #2125: the sums of a size near `usize::MAX` went over it.
    #[test]
    fn the_size_of_a_very_large_request_does_not_overflow() {
        assert_eq!(class_of(8191 * MUSL_UNIT - MUSL_OWN), (47, 0));
        assert_eq!(class_of(8191 * MUSL_UNIT), (48, 32 * PAGE));
        assert_eq!(class_of(too_large().size()), (48, 1 << 63));
        assert_eq!(class_of(usize::MAX), (48, usize::MAX));
    }

    #[test]
    fn the_heap_lines_are_off_without_the_variable() {
        let period = |value: &str| line_period(Some(OsStr::new(value)));
        assert_eq!(line_period(None), None);
        for off in ["", "0", "-1", "1.5", "on"] {
            assert_eq!(period(off), None, "{off:?}");
        }
        assert_eq!(period("10"), Some(Duration::from_secs(10)));
    }
}
