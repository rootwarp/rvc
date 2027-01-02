//! What each part of the chain core holds in memory, for a process that counts its heap.
//!
//! [`fork_choice::census`] has the method: the core drops its parts in a fixed order, and each row has
//! the bytes that the heap lost. The order is the import store, the queues, the seen and verdict caches,
//! the held votes, the committees, the fast confirmation, the walk states, the state of the next epoch
//! start, the pre-states from the newest with their list, the fork choice store, and then the anchor
//! pre-state field by field. A state that the LRU shares with the store is in the rows of the store,
//! and the anchor pre-state has the trees that all states share.
//! The key feeds read the validators of the finalized state and live longer than the core. So the row
//! of the validators has only the nodes that the feeds do not share, and the rest is in `left`.
//!
//! The import store is first, because the write of a restart base can run in it. That write has a state
//! that shares the trees of the other states, and a thread that takes and gives back heap. The drop of
//! the store ends the write, so the rows after it have the trees and no byte of that thread.
//!
//! A program that counts the bytes of its heap gives its counter to [`count_with`]. The core of a node
//! then writes the rows to the log when it stops. No service binary does this: the census is for a
//! measurement with the test binary of `bn-e2e`. That binary can also write the heap to the log while
//! it runs ([`heap_line`]).

use super::ChainCore;
use consensus_types::gloas::BeaconState;
use fork_choice::census::{Census, Row};
use state_transition::Preset;
use std::sync::{Mutex, OnceLock, PoisonError};

/// The counter of a process: the bytes of its heap that are in use, and a line on that heap.
#[derive(Clone, Copy)]
pub struct Meter {
    pub live: fn() -> usize,
    pub describe: fn() -> String,
}

static METER: OnceLock<Meter> = OnceLock::new();

/// Makes each core of this process write its census when it stops. The first call counts.
pub fn count_with(meter: Meter) {
    let _ = METER.set(meter);
}

/// A census started. No heap line comes after that.
static ENDED: Mutex<bool> = Mutex::new(false);

/// Writes `heap`, a line on the heap of the process, to the log, with `recent_peak`: the peak of the
/// bytes in use since the last line. `false`, and no line, after the start of a census: the text of a
/// line is heap, and a row would have it. The caller is a thread of the program that counts.
pub fn heap_line(recent_peak: usize, heap: impl FnOnce() -> String) -> bool {
    let ended = ENDED.lock().unwrap_or_else(PoisonError::into_inner);
    if *ended {
        return false;
    }
    let heap = heap();
    tracing::info!(recent_peak, heap, "census: the heap now");
    true
}

/// Ends the heap lines, after the one that [`heap_line`] writes now.
fn end_lines() {
    *ENDED.lock().unwrap_or_else(PoisonError::into_inner) = true;
}

/// Drops `core`: with its census in the log if the process counts its heap.
pub(crate) fn at_the_end<E: Preset>(core: ChainCore<E>) {
    let Some(meter) = METER.get() else {
        return;
    };
    end_lines();
    tracing::info!(heap = (meter.describe)(), "census: the heap at the stop");
    let (rows, left) = core.census(&meter.live);
    for Row { owner, part, bytes } in &rows {
        tracing::info!(owner, part, bytes, "census");
    }
    let counted: usize = rows.iter().map(|row| row.bytes).sum();
    tracing::info!(counted, left, "census: the core is dropped");
}

const DISK: &str = "import store";
const QUEUES: &str = "queues";
const CACHES: &str = "seen and verdict caches";
const COMMITTEES: &str = "committees";
const STATES: &str = "core states";
const BASE: &str = "base state";

impl<E: Preset> ChainCore<E> {
    /// Drops the core part by part (see the module docs). `live` gives the bytes of the heap that are
    /// in use. The rows, and the bytes that are in use after the core.
    #[must_use]
    pub fn census(self, live: &dyn Fn() -> usize) -> (Vec<Row>, usize) {
        let mut census = Census::new(live);
        parts(self, &mut census);
        census.dropped("core", "the other parts");
        census.end()
    }
}

fn parts<E: Preset>(core: ChainCore<E>, census: &mut Census<'_>) {
    let ChainCore {
        imports,
        snapshots,
        advanced,
        epoch_start,
        committed,
        refused,
        seen,
        walks,
        committees,
        caches,
        votes,
        statuses,
        store,
        confirmation,
        slot_updates,
        anchor,
        deposits,
        park,
        told,
        calls,
        retry,
        paused,
        freed,
        rebuild_failed,
        rebuild_inflight,
        rebuild_pending,
        rebuilt,
        ..
    } = core;
    drop(imports);
    census.dropped(DISK, "with the write of a base");
    drop((park, calls, retry, paused, freed, anchor, rebuild_pending));
    census.dropped(QUEUES, "the envelopes, blocks and gossip that wait");
    drop((seen, refused, committed, told, statuses, deposits, walks));
    drop((rebuild_failed, rebuild_inflight, rebuilt));
    census.dropped(CACHES, "the seen keys, the refusals and the verdicts");
    drop(votes);
    census.dropped(QUEUES, "the votes that fork choice does not have yet");
    drop(committees);
    census.dropped(COMMITTEES, "of the gossip checks");
    drop(caches);
    census.dropped(COMMITTEES, "of the imports, with the balances");
    drop((confirmation, slot_updates));
    census.dropped("fast confirmation", "the store of the rule");
    let walked = advanced.len();
    drop(advanced);
    census.dropped(STATES, format!("{walked} walk states"));
    let early = epoch_start.len();
    drop(epoch_start);
    census.dropped(STATES, format!("{early} states of an epoch start"));
    let (anchor, mut recent) = snapshots.into_parts();
    while let Some((_, state)) = recent.pop() {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("pre-state at slot {slot}"));
    }
    drop(recent);
    census.dropped(STATES, "the list of the pre-states");
    fork_choice::census::census(store, census);
    fields(anchor, census);
    census.dropped(BASE, "the other fields");
}

/// The trees of the last state, from the largest.
fn fields<E: Preset>(state: BeaconState<E>, census: &mut Census<'_>) {
    let (slot, count) = (state.slot, state.validators.len());
    let BeaconState {
        validators,
        balances,
        inactivity_scores,
        previous_epoch_participation,
        current_epoch_participation,
        randao_mixes,
        block_roots,
        state_roots,
        ..
    } = state;
    drop(validators);
    census.dropped(BASE, format!("validators: {count} at slot {slot}"));
    drop(balances);
    census.dropped(BASE, "balances");
    drop(inactivity_scores);
    census.dropped(BASE, "inactivity_scores");
    drop((previous_epoch_participation, current_epoch_participation));
    census.dropped(BASE, "the participation of two epochs");
    drop((randao_mixes, block_roots, state_roots));
    census.dropped(BASE, "randao_mixes, block_roots and state_roots");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// The text of a heap line is heap. After the start of a census no line makes one (#2125).
    #[test]
    fn no_heap_line_comes_after_the_start_of_a_census() {
        let texts = Cell::new(0);
        let text = || {
            texts.set(texts.get() + 1);
            String::new()
        };
        assert!(heap_line(1, text));
        end_lines();
        assert!(!heap_line(1, text));
        assert_eq!(texts.get(), 1);
    }
}
