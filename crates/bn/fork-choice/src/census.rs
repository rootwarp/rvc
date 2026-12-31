//! What each part of a [`Store`] holds in memory, for a process that counts its heap.
//!
//! The states of a store share their trees, so the size of one state says little. A census drops the
//! store part by part and reads the heap after each drop. A part gets the bytes that only it held: what
//! it shared with a later part is in the row of that part. The order is the votes, the maps of the
//! blocks, the blocks, the maps of the states, the checkpoint states, the states of the dropped blocks,
//! and the block states from the newest slot to the oldest. So the row of a state is what the store
//! would free without it, and the oldest state has the trees that all share.
//!
//! The census sorts the states in lists of its own. Their buffers are in no row ([`Census::aside`]).

use crate::store::Store;
use state_transition::Preset;

/// One part, and the bytes that the heap lost when it was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// What holds the part, for the sum of a table.
    pub owner: &'static str,
    /// Which part.
    pub part: String,
    pub bytes: usize,
}

/// The rows so far, and the heap after the last drop.
pub struct Census<'a> {
    live: &'a dyn Fn() -> usize,
    at: usize,
    rows: Vec<Row>,
}

impl<'a> Census<'a> {
    /// A census on `live`, the bytes of the heap that are in use now.
    pub fn new(live: &'a dyn Fn() -> usize) -> Self {
        let (at, rows) = (live(), Vec::new());
        Self { live, at, rows }
    }

    /// The caller dropped `part` of `owner` since the last row. Another thread that allocates
    /// at the same time is in the row too.
    pub fn dropped(&mut self, owner: &'static str, part: impl Into<String>) {
        let now = (self.live)();
        let (part, bytes) = (part.into(), self.at.saturating_sub(now));
        self.rows.push(Row { owner, part, bytes });
        self.at = now;
    }

    /// Runs `work` of the census itself, such as a list of the parts in the order of their rows. Call
    /// it right after a row: the bytes that `work` takes or gives back are then in no row.
    pub fn aside<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let done = work();
        self.at = (self.live)();
        done
    }

    /// The rows, and the bytes that are still in use.
    pub fn end(self) -> (Vec<Row>, usize) {
        (self.rows, self.at)
    }
}

/// The owner of the rows of the states.
pub const STATES: &str = "fork choice states";
/// The owner of the other rows.
pub const STORE: &str = "fork choice";

/// Drops `store` part by part, in the order of the module docs.
pub fn census<E: Preset>(store: Store<E>, census: &mut Census<'_>) {
    let Store {
        slot_duration_ms: _,
        anchor_root: _,
        time_ms: _,
        genesis_time_ms: _,
        justified_checkpoint: _,
        finalized_checkpoint: _,
        unrealized_justified_checkpoint: _,
        unrealized_finalized_checkpoint: _,
        proposer_boost_root: _,
        votes,
        blocks,
        mut block_states,
        block_timeliness,
        mut checkpoint_states,
        unrealized_justifications,
        payloads,
        payload_timeliness_vote,
        payload_data_availability_vote,
        children,
        ptc_timely_proposals,
        mut dropped,
        forgotten,
        evicted,
    } = store;
    let voters = votes.messages().len();
    drop(votes);
    census.dropped(STORE, format!("the votes of {voters} validators"));
    drop((block_timeliness, unrealized_justifications, payloads));
    drop((payload_timeliness_vote, payload_data_availability_vote));
    drop((children, ptc_timely_proposals, forgotten, evicted));
    census.dropped(STORE, "the maps of the blocks");
    let count = blocks.len() + dropped.len();
    // The lists of the states, each with its first row at the end. A map keeps its table.
    let (mut checkpoints, mut old, mut of_blocks) = census.aside(|| {
        let mut checkpoints: Vec<_> = checkpoint_states.drain().collect();
        checkpoints.sort_unstable_by_key(|((epoch, _), _)| *epoch);
        let old = dropped.values_mut().filter_map(|old| old.state.take());
        let mut old: Vec<_> = old.collect();
        old.sort_unstable_by_key(|state| state.slot);
        let mut of_blocks: Vec<_> = block_states.drain().map(|(_, state)| state).collect();
        of_blocks.sort_unstable_by_key(|state| state.slot);
        (checkpoints, old, of_blocks)
    });
    drop((blocks, dropped));
    census.dropped(STORE, format!("{count} blocks"));
    drop((checkpoint_states, block_states));
    census.dropped(STORE, "the maps of the states");

    while let Some(((epoch, _), state)) = checkpoints.pop() {
        let slot = state.slot;
        drop(state);
        census.dropped(
            STATES,
            format!("checkpoint of epoch {epoch} at slot {slot}"),
        );
    }
    while let Some(state) = old.pop() {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("dropped block at slot {slot}"));
    }
    while let Some(state) = of_blocks.pop() {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("block at slot {slot}"));
    }
    census.aside(|| drop((checkpoints, old, of_blocks)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A list that the census makes after a row, and gives back after a later row, is in no row.
    #[test]
    fn the_work_of_the_census_itself_is_in_no_row() {
        let heap = Cell::new(1_000_usize);
        let live = || heap.get();
        let mut census = Census::new(&live);
        heap.set(900);
        census.dropped("store", "a map");
        census.aside(|| heap.set(1_500));
        heap.set(1_450);
        census.dropped("store", "a state");
        census.aside(|| heap.set(850));
        heap.set(800);
        census.dropped("store", "the last part");
        let (rows, left) = census.end();
        let bytes: Vec<usize> = rows.iter().map(|row| row.bytes).collect();
        assert_eq!((bytes, left), (vec![100, 50, 50], 800));
    }
}
