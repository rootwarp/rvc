//! A log line for each turn of the chain core that is slow (#2172).
//!
//! The core serves one event in a turn, and each other event waits for the end of that turn. A gossip
//! check has 500 ms, so a turn of [`SLOW_TURN`] or more can make the core late for a block. The line
//! names the event of the turn and its time, so that a run says which work held the core.

use super::{Event, Item};
use state_transition::Preset;
use std::time::{Duration, Instant};

/// A turn of this time or more has a log line \[est\]: half of the time of a gossip check.
pub(super) const SLOW_TURN: Duration = Duration::from_millis(250);

/// The time of one turn, on the wall clock of the core thread. A turn that waits for cl-verify in an
/// envelope import counts that wait too: the core serves nothing meanwhile.
pub(super) struct TurnTime {
    event: &'static str,
    start: Instant,
}

impl TurnTime {
    /// Starts the time of the turn that serves `event`.
    pub(super) fn start<E: Preset>(event: &Event<E>) -> Self {
        Self::named(name(event))
    }

    /// Starts the time of the work `event`, which the core does between two turns.
    pub(super) fn named(event: &'static str) -> Self {
        Self {
            event,
            start: Instant::now(),
        }
    }

    /// Ends the turn, whose head is at `head_slot`. A slow turn has a log line.
    pub(super) fn end(self, head_slot: u64) {
        if let Some(ms) = slow_ms(self.start.elapsed()) {
            let event = self.event;
            tracing::warn!(event, ms, head_slot, "a turn of the chain core was slow");
        }
    }
}

/// The milliseconds of `time`, if a turn of that time is slow.
fn slow_ms(time: Duration) -> Option<u128> {
    (time >= SLOW_TURN).then_some(time.as_millis())
}

/// The name of `event` in the log line.
fn name<E: Preset>(event: &Event<E>) -> &'static str {
    match event {
        Event::Resume(_) => "import_resume",
        Event::Landed(_) => "new_payload_verdict",
        Event::SlotStart => "slot_start",
        Event::Kept(_) => "kept_envelope",
        Event::Confirm => "confirm",
        Event::DataReady => "data_ready",
        Event::Item(Item::Import(_)) => "import",
        Event::Item(Item::Envelope(_)) => "envelope",
        Event::Item(Item::Gossip(_)) => "gossip",
        Event::Backfill(_) => "backfill",
        Event::DropParts => "drop_parts",
        Event::Rebuilt(_) => "rebuilt_states",
        Event::Judged(_) => "deposit_verdicts",
        Event::EpochStart => "epoch_start_state",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Minimal;

    #[test]
    fn only_a_turn_of_the_limit_or_more_is_slow() {
        assert_eq!(slow_ms(SLOW_TURN - Duration::from_millis(1)), None);
        assert_eq!(slow_ms(SLOW_TURN), Some(250));
        assert_eq!(slow_ms(Duration::from_millis(1_400)), Some(1_400));
    }

    /// The events that can hold the core at a slot start have names of their own.
    #[test]
    fn the_line_names_the_event_of_the_turn() {
        let names = [
            name::<Minimal>(&Event::SlotStart),
            name::<Minimal>(&Event::Confirm),
            name::<Minimal>(&Event::DropParts),
            name::<Minimal>(&Event::DataReady),
        ];
        assert_eq!(names, ["slot_start", "confirm", "drop_parts", "data_ready"]);
    }
}
