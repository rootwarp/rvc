//! How much we ask of one peer by range: at most [`MAX_ASKED`] slots in [`ASK_WINDOW`].
//!
//! A peer limits what it serves by the `count` of our requests, not by the blocks that come. The
//! number is not in the spec. It is the default of the two clients that were read:
//!
//! - Lighthouse v8.3.0-rc.0, `beacon_node/lighthouse_network/src/rpc/config.rs`:
//!   `DEFAULT_BLOCKS_BY_RANGE_QUOTA` and `DEFAULT_PAYLOAD_ENVELOPES_BY_RANGE_QUOTA` are 128 in 10 s.
//!   It holds a chunk over the quota back.
//! - Lodestar v1.50.0, `packages/beacon-node/src/network/reqresp/rateLimit.ts`: `BeaconBlocksByRange`
//!   and `ExecutionPayloadEnvelopesByRange` are 128 in 10 s. It refuses a request over the quota, and
//!   takes score from the peer that sent it.
//!
//! Both have one bucket for each protocol, so there is one `AskBudget` for each. It is in
//! [`super::inbound::Control`], so all callers share it, and a restart of a caller or a new
//! connection to the peer does not reset it.
//!
//! A request at the head must not wait behind the backfill. A background request leaves
//! [`HEAD_RESERVE`] slots free, so it has at most [`MAX_BACKGROUND`] of them, and when both wait for the same slots it wakes [`BACKGROUND_LAG`] later.

use libp2p::PeerId;
use p2p_wire::rpc::protocols::{MAX_REQUEST_BLOCKS_DENEB, MAX_REQUEST_PAYLOADS};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use tokio::time::Instant;

/// Slots that we ask of one peer in one [`ASK_WINDOW`]. The module says where it comes from.
pub const MAX_ASKED: u64 = 128;

/// The 10 s of the quota of the peer, and 1 s \[est\]: the peer counts when a request arrives, and the
/// one before can be slower on its way.
pub const ASK_WINDOW: Duration = Duration::from_secs(QUOTA_SECS + 1);

/// The time in which a peer serves [`MAX_ASKED`] blocks.
const QUOTA_SECS: u64 = 10;

/// Slots that a background request leaves free \[est\]: one mainnet epoch, the lag up to which
/// cl-sync asks for no range at the head.
pub const HEAD_RESERVE: u64 = 32;

/// The most slots of a background request, and of all that a peer was asked for when one goes out.
pub const MAX_BACKGROUND: u64 = MAX_ASKED - HEAD_RESERVE;

/// How much longer a background request waits than another one \[est\].
pub const BACKGROUND_LAG: Duration = Duration::from_secs(1);

/// The longest wait of one call for its turn, over all its rounds \[est\]. Other calls to the same peer
/// can put it back again and again, and the caller must get the chance to ask another peer. A call that
/// is alone waits 12 s at most, so two such waits fit. With the 20 s of the largest answer it is
/// below the 60 s that cl-sync gives a call.
pub const MAX_ASK_WAIT: Duration = Duration::from_secs(30);

const _: () =
    assert!(MAX_ASK_WAIT.as_secs() >= 2 * (ASK_WINDOW.as_secs() + BACKGROUND_LAG.as_secs()));
const _: () = assert!(MAX_ASKED == MAX_REQUEST_BLOCKS_DENEB && MAX_ASKED == MAX_REQUEST_PAYLOADS);

/// The time for the whole answer to a range request of `count` slots: `base`, and the time that a peer
/// needs which spreads its quota evenly, 78 ms for each slot.
#[must_use]
pub fn answer_time(base: Duration, count: u64) -> Duration {
    base + Duration::from_millis(count.min(MAX_ASKED) * QUOTA_SECS * 1000 / MAX_ASKED)
}

/// What each peer was asked for on one protocol.
#[derive(Debug, Default)]
pub(crate) struct AskBudget {
    asked: HashMap<PeerId, VecDeque<(Instant, u64)>>,
}

impl AskBudget {
    /// When a request of `count` slots can go to `peer`, if that is not now. `count` is at most
    /// [`MAX_ASKED`], and [`MAX_BACKGROUND`] in the background.
    pub(crate) fn wait(&self, peer: &PeerId, count: u64, background: bool) -> Option<Instant> {
        let (limit, window) = if background {
            (MAX_BACKGROUND, ASK_WINDOW + BACKGROUND_LAG)
        } else {
            (MAX_ASKED, ASK_WINDOW)
        };
        let now = Instant::now();
        let open = self.asked.get(peer).into_iter().flatten();
        let open = open.filter(|(at, _)| *at + window > now);
        let asked: u64 = open.clone().map(|(_, count)| count).sum();
        let mut over = (asked + count).saturating_sub(limit);
        for (at, count) in open {
            if over == 0 {
                break;
            }
            over = over.saturating_sub(*count);
            if over == 0 {
                return Some(*at + window);
            }
        }
        None
    }

    /// A request of `count` slots went to `peer` now. Nothing gives it back: the peer counted it.
    pub(crate) fn charge(&mut self, peer: PeerId, count: u64) {
        let now = Instant::now();
        self.asked.retain(|_, asked| {
            asked.retain(|(at, _)| *at + ASK_WINDOW + BACKGROUND_LAG > now);
            !asked.is_empty()
        });
        self.asked.entry(peer).or_default().push_back((now, count));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn a_request_waits_for_the_slots_that_it_needs() {
        let peer = PeerId::random();
        let mut budget = AskBudget::default();
        let start = Instant::now();
        budget.charge(peer, 64);
        tokio::time::advance(SECOND).await;
        budget.charge(peer, 64);
        assert_eq!(budget.wait(&peer, 1, false), Some(start + ASK_WINDOW));
        let both = Some(start + SECOND + ASK_WINDOW);
        assert_eq!(budget.wait(&peer, 65, false), both);
        assert_eq!(budget.wait(&PeerId::random(), 128, false), None);

        tokio::time::advance(ASK_WINDOW - SECOND).await;
        assert_eq!(budget.wait(&peer, 64, false), None);
        assert_eq!(budget.wait(&peer, 65, false), both);
        tokio::time::advance(2 * SECOND).await;
        budget.charge(peer, 1);
        assert_eq!(budget.asked[&peer].len(), 1, "the old ones are gone");
        tokio::time::advance(2 * ASK_WINDOW).await;
        budget.charge(PeerId::random(), 1);
        assert_eq!(budget.asked.len(), 1, "and so is a peer with no others");
    }

    #[tokio::test(start_paused = true)]
    async fn the_background_leaves_slots_for_the_head() {
        let peer = PeerId::random();
        let mut budget = AskBudget::default();
        let start = Instant::now();
        budget.charge(peer, MAX_BACKGROUND);
        let later = Some(start + ASK_WINDOW + BACKGROUND_LAG);
        assert_eq!(budget.wait(&peer, 1, true), later);
        assert_eq!(budget.wait(&peer, HEAD_RESERVE, false), None);
        assert_eq!(
            budget.wait(&peer, HEAD_RESERVE + 1, false),
            Some(start + ASK_WINDOW)
        );
        assert_eq!(budget.wait(&PeerId::random(), MAX_BACKGROUND, true), None);
    }

    #[test]
    fn the_time_of_an_answer_grows_with_the_count() {
        let base = super::super::RESP_TIMEOUT;
        assert_eq!(answer_time(base, 0), base);
        assert_eq!(answer_time(base, 64), base + 5 * SECOND);
        assert_eq!(answer_time(base, 128), base + 10 * SECOND);
        assert_eq!(answer_time(base, u64::MAX), base + 10 * SECOND);
    }
}
