//! What each part of the chain core holds in memory, for a process that counts its heap.
//!
//! [`fork_choice::census`] has the method: the core drops its parts in a fixed order, and each row has
//! the bytes that the heap lost. The order is the queues, the seen and verdict caches, the held votes,
//! the committees, the fast confirmation, the walk states, the pre-states from the newest, the fork
//! choice store, and then the anchor pre-state field by field. A state that the LRU shares with the
//! store is in the rows of the store, and the anchor pre-state has the trees that all states share.
//! The key feeds read the validators of the finalized state and live longer than the core. So the row
//! of the validators has only the nodes that the feeds do not share, and the rest is in `left`.
//!
//! A program that counts the bytes of its heap gives its counter to [`count_with`]. The core of a node
//! then writes the rows to the log when it stops. No service binary does this: the census is for a
//! measurement with the test binary of `bn-e2e`.

use super::ChainCore;
use consensus_types::gloas::BeaconState;
use fork_choice::census::{Census, Row};
use state_transition::Preset;
use std::sync::OnceLock;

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

/// Drops `core`: with its census in the log if the process counts its heap.
pub(crate) fn at_the_end<E: Preset>(core: ChainCore<E>) {
    let Some(meter) = METER.get() else {
        return;
    };
    tracing::info!(heap = (meter.describe)(), "census: the heap at the stop");
    let (rows, left) = core.census(&meter.live);
    for Row { owner, part, bytes } in &rows {
        tracing::info!(owner, part, bytes, "census");
    }
    let counted: usize = rows.iter().map(|row| row.bytes).sum();
    tracing::info!(counted, left, "census: the core is dropped");
}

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
        snapshots,
        advanced,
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
    let (anchor, recent) = snapshots.into_parts();
    for state in recent.into_iter().rev() {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("pre-state at slot {slot}"));
    }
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
