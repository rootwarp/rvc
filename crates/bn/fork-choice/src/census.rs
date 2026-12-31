//! What each part of a [`Store`] holds in memory, for a process that counts its heap.
//!
//! The states of a store share their trees, so the size of one state says little. A census drops the
//! store part by part and reads the heap after each drop. A part gets the bytes that only it held: what
//! it shared with a later part is in the row of that part. The order is the votes, the maps of the
//! blocks, the blocks, the checkpoint states, the states of the dropped blocks, and the block states from
//! the newest slot to the oldest. So the row of a state is what the store would free without it, and
//! the oldest state has the trees that all share.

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
        block_states,
        block_timeliness,
        checkpoint_states,
        unrealized_justifications,
        payloads,
        payload_timeliness_vote,
        payload_data_availability_vote,
        children,
        ptc_timely_proposals,
        dropped,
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
    let (old_blocks, old_states): (Vec<_>, Vec<_>) = dropped
        .into_values()
        .map(|old| (old.block, old.state))
        .unzip();
    drop((blocks, old_blocks));
    census.dropped(STORE, format!("{count} blocks"));

    let mut states: Vec<_> = checkpoint_states.into_iter().collect();
    states.sort_unstable_by_key(|((epoch, _), _)| std::cmp::Reverse(*epoch));
    for ((epoch, _), state) in states {
        let slot = state.slot;
        drop(state);
        census.dropped(
            STATES,
            format!("checkpoint of epoch {epoch} at slot {slot}"),
        );
    }
    let mut states: Vec<_> = old_states.into_iter().flatten().collect();
    states.sort_unstable_by_key(|state| std::cmp::Reverse(state.slot));
    for state in states {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("dropped block at slot {slot}"));
    }
    let mut states: Vec<_> = block_states.into_values().collect();
    states.sort_unstable_by_key(|state| std::cmp::Reverse(state.slot));
    for state in states {
        let slot = state.slot;
        drop(state);
        census.dropped(STATES, format!("block at slot {slot}"));
    }
}
