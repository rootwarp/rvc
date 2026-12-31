//! `cl-chain-test` for the tests of this crate (feature `test-config`): cargo builds the programs of a
//! crate only for its own tests. It reads its config from `$CL_CHAIN_TEST_CONFIG`. Never deploy it.
//!
//! It counts its heap ([`bn_e2e::heap`]), so the chain core writes its census at the stop
//! (`cl_chain::core::census`). With `$CL_CHAIN_TEST_HEAP_LINE_SECS`, a thread also writes the heap to the
//! log each so many seconds, until that census. Without the variable there is no such thread.

use bn_e2e::heap::{line_period, Counting, HEAP_LINE_SECS};
use cl_chain::core::census::{count_with, heap_line, Meter};
use cl_chain::service::{main as cl_chain, Build};
use std::process::ExitCode;
use std::time::Duration;

#[global_allocator]
static HEAP: Counting = Counting::new();

fn live() -> usize {
    HEAP.live()
}

fn describe() -> String {
    HEAP.describe()
}

/// Writes the heap to the log each `every`, with the peak of the bytes asked for since the last line.
fn lines(every: Duration) {
    loop {
        std::thread::sleep(every);
        if !heap_line(HEAP.recent_peak(), describe) {
            return;
        }
    }
}

fn main() -> ExitCode {
    count_with(Meter { live, describe });
    if let Some(every) = line_period(std::env::var_os(HEAP_LINE_SECS).as_deref()) {
        std::thread::spawn(move || lines(every));
    }
    ExitCode::from(cl_chain(Build::Test))
}
