//! Per-peer, per-topic rate caps (AC7). A peer that sends more messages on one topic
//! in one slot than [`super::config::RateCaps`] allows is over the cap. The extra
//! messages are IGNORE. They do not go to chain.v1 Validate. The sender takes an
//! application-score penalty.
//!
//! [`ReceivedRates`] has the number that a cap must leave room for: the messages that one peer
//! delivered on one topic in one slot, before any check.

use super::config::RateCaps;
use libp2p::gossipsub::TopicHash;
use libp2p::PeerId;
use p2p_wire::gossip::{GossipKind, GossipTopic};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::{Family, MetricConstructor};
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// The most `(peer, topic)` buckets the limiter keeps. Peer churn cannot grow the map
/// past this bound. LRU eviction drops the bucket that was idle the longest.
pub const MAX_LIMITER_ENTRIES: usize = 8_192;

/// What the limiter does with one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The message is within the per-slot cap of its topic.
    Allow,
    /// The message is past the per-slot cap of its topic.
    OverCap,
}

/// One `(peer, topic)` token bucket. The bucket refills to the topic cap at each slot.
#[derive(Clone, Debug)]
struct Bucket {
    slot: u64,
    used: u32,
}

/// The most peers whose recent over-cap slots [`CapHits`] keeps. A remote peer
/// chooses the key, so the map cannot grow without a bound.
pub const MAX_CAP_OFFENSE_PEERS: usize = crate::peers::scoring::MAX_PENALISED_PEERS;

/// Mainnet slots in one epoch. [`CapHits::default`] uses this window.
const DEFAULT_OFFENSE_WINDOW_SLOTS: u64 = 32;

/// Peers that sent a message past a cap, until the owner applies the penalty.
/// The offense count covers only the last window of slots given to [`Self::new`].
#[derive(Clone, Debug)]
pub struct CapHits {
    inner: Arc<Mutex<CapHitState>>,
    window_slots: u64,
}

impl Default for CapHits {
    fn default() -> Self {
        Self::new(DEFAULT_OFFENSE_WINDOW_SLOTS)
    }
}

#[derive(Debug, Default)]
struct CapHitState {
    pending: Vec<PeerId>,
    offenses: HashMap<PeerId, PeerCapOffenses>,
}

/// Distinct over-cap slots of one peer inside the current window.
#[derive(Debug, Default)]
struct PeerCapOffenses {
    last_slot: Option<u64>,
    slots: u32,
}

impl CapHits {
    /// Hits whose repeat window is `window_slots` slots.
    #[must_use]
    pub fn new(window_slots: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CapHitState::default())),
            window_slots: window_slots.max(1),
        }
    }

    /// Records `peer` as over a cap in `slot`. A second distinct slot inside
    /// the window escalates the penalty so that repeated hits reach the graylist.
    /// A slot more than the window after the last offense starts a new count.
    pub fn record(&self, peer: PeerId, slot: u64) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.prune(slot, self.window_slots);
        if !state.offenses.contains_key(&peer) && state.offenses.len() >= MAX_CAP_OFFENSE_PEERS {
            state.evict_oldest();
        }
        let offense = state.offenses.entry(peer).or_default();
        let outside_window = offense
            .last_slot
            .is_some_and(|last| slot.saturating_sub(last) > self.window_slots);
        if offense.last_slot.is_none() || outside_window {
            offense.slots = 1;
            offense.last_slot = Some(slot);
        } else if offense.last_slot != Some(slot) {
            offense.slots = offense.slots.saturating_add(1);
            offense.last_slot = Some(slot);
        }
        state.pending.push(peer);
    }

    /// Takes every recorded peer.
    #[must_use]
    pub fn drain(&self) -> Vec<PeerId> {
        std::mem::take(
            &mut self
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending,
        )
    }

    /// The penalty points of `peer` after the recorded over-cap slots.
    /// The first over-cap slot in the window takes [`crate::peers::scoring::CAP_PENALTY_POINTS`].
    /// A later distinct slot in the same window takes [`crate::peers::scoring::CAP_REPEAT_PENALTY_POINTS`].
    #[must_use]
    pub fn penalty_points(&self, peer: PeerId) -> f64 {
        let slots = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .offenses
            .get(&peer)
            .map(|offense| offense.slots)
            .unwrap_or(0);
        if slots >= 2 {
            crate::peers::scoring::CAP_REPEAT_PENALTY_POINTS
        } else {
            crate::peers::scoring::CAP_PENALTY_POINTS
        }
    }

    /// How many peers the offense map holds.
    #[cfg(test)]
    fn offense_peers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .offenses
            .len()
    }
}

impl CapHitState {
    fn prune(&mut self, slot: u64, window_slots: u64) {
        self.offenses.retain(|_, offense| {
            offense
                .last_slot
                .is_some_and(|last| slot.saturating_sub(last) <= window_slots)
        });
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .offenses
            .iter()
            .min_by_key(|(_, offense)| offense.last_slot.unwrap_or(0))
            .map(|(peer, _)| *peer);
        if let Some(peer) = oldest {
            self.offenses.remove(&peer);
        }
    }
}

/// Per-peer, per-topic budgets for one slot. The map is bounded by [`MAX_LIMITER_ENTRIES`].
pub struct TopicLimiter {
    caps: RateCaps,
    slot_ms: u64,
    genesis_ms: u64,
    bound: usize,
    buckets: HashMap<(PeerId, TopicHash), Bucket>,
    /// Oldest first.
    order: VecDeque<(PeerId, TopicHash)>,
    exceeded: Family<TopicLabel, Counter>,
}

/// The `topic` label of `topic_cap_exceeded_total`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct TopicLabel {
    topic: String,
}

impl TopicLimiter {
    /// A limiter that reads `caps`, with slots of `slot_ms` from `genesis_ms`.
    #[must_use]
    pub fn new(caps: RateCaps, slot_ms: u64, genesis_ms: u64, registry: &mut Registry) -> Self {
        let exceeded = Family::default();
        registry.register(
            "topic_cap_exceeded",
            "Messages that a peer sent past the per-slot cap of the topic",
            exceeded.clone(),
        );
        Self {
            caps,
            slot_ms: slot_ms.max(1),
            genesis_ms,
            bound: MAX_LIMITER_ENTRIES,
            buckets: HashMap::new(),
            order: VecDeque::new(),
            exceeded,
        }
    }

    /// A limiter with a smaller bound, for the churn test.
    #[cfg(test)]
    fn with_bound(mut self, bound: usize) -> Self {
        self.bound = bound.max(1);
        self
    }

    /// How many buckets the map holds.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }

    /// The bound of the map.
    #[cfg(test)]
    fn bound(&self) -> usize {
        self.bound
    }

    /// Counts one message of `peer` on `topic` at `now`. Over the cap, the metric
    /// `topic_cap_exceeded_total{topic}` rises by one.
    pub fn admit(&mut self, peer: PeerId, topic: &TopicHash, now: SystemTime) -> Admit {
        let slot = self.slot_of(now);
        let cap = p2p_wire::gossip::GossipTopic::parse(topic.as_str())
            .ok()
            .map(|parsed| self.caps.cap(parsed.kind))
            .unwrap_or(1);
        let key = (peer, topic.clone());
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.bound {
            if let Some(old) = self.order.pop_front() {
                self.buckets.remove(&old);
            }
        }
        let over = {
            let bucket = self
                .buckets
                .entry(key.clone())
                .or_insert(Bucket { slot, used: 0 });
            if bucket.slot != slot {
                bucket.slot = slot;
                bucket.used = 0;
            }
            if bucket.used >= cap {
                true
            } else {
                bucket.used = bucket.used.saturating_add(1);
                false
            }
        };
        self.touch(key);
        if over {
            self.exceeded
                .get_or_create(&TopicLabel {
                    topic: topic.as_str().to_owned(),
                })
                .inc();
            Admit::OverCap
        } else {
            Admit::Allow
        }
    }

    /// The slot of `now` from genesis and the slot duration.
    #[must_use]
    pub fn slot_at(&self, now: SystemTime) -> u64 {
        self.slot_of(now)
    }

    fn slot_of(&self, now: SystemTime) -> u64 {
        wall_slot(now, self.genesis_ms, self.slot_ms)
    }

    fn touch(&mut self, key: (PeerId, TopicHash)) {
        self.order.retain(|k| k != &key);
        self.order.push_back(key);
    }
}

/// The slot of `now` on a network with slots of `slot_ms` from `genesis_ms`. 0 before genesis.
fn wall_slot(now: SystemTime, genesis_ms: u64, slot_ms: u64) -> u64 {
    let now_ms = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    now_ms.saturating_sub(genesis_ms) / slot_ms.max(1)
}

/// The `kind` label of `topic_peer_slot_received`.
#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct KindLabel {
    kind: &'static str,
}

/// One topic of each kind, with the name of the kind: the series of `topic_peer_slot_received`.
const KINDS: [(GossipKind, &str); 10] = [
    (GossipKind::BeaconBlock, "beacon_block"),
    (
        GossipKind::BeaconAggregateAndProof,
        "beacon_aggregate_and_proof",
    ),
    (
        GossipKind::BeaconAttestation { subnet_id: 0 },
        "beacon_attestation",
    ),
    (
        GossipKind::DataColumnSidecar { subnet_id: 0 },
        "data_column_sidecar",
    ),
    (GossipKind::ExecutionPayloadBid, "execution_payload_bid"),
    (GossipKind::ExecutionPayload, "execution_payload"),
    (
        GossipKind::PayloadAttestationMessage,
        "payload_attestation_message",
    ),
    (GossipKind::VoluntaryExit, "voluntary_exit"),
    (GossipKind::ProposerSlashing, "proposer_slashing"),
    (GossipKind::AttesterSlashing, "attester_slashing"),
];

/// The bounds of the buckets of `topic_peer_slot_received`: each cap of `caps`, and the powers of
/// two up to twice the highest one. So the part of the samples over a cap can be read.
fn received_bounds(caps: &RateCaps) -> Vec<f64> {
    let caps = KINDS.map(|(kind, _)| caps.cap(kind));
    let top = caps.iter().copied().max().unwrap_or(1).saturating_mul(2);
    let powers = std::iter::successors(Some(1u32), |n| n.checked_mul(2));
    let mut bounds: Vec<u32> = powers.take_while(|n| *n <= top).chain(caps).collect();
    bounds.sort_unstable();
    bounds.dedup();
    bounds.into_iter().map(f64::from).collect()
}

/// A histogram with the bounds of [`received_bounds`].
#[derive(Clone, Debug)]
struct ReceivedBuckets(Arc<[f64]>);

impl MetricConstructor<Histogram> for ReceivedBuckets {
    fn new_metric(&self) -> Histogram {
        Histogram::new(self.0.iter().copied())
    }
}

/// The messages that one peer delivered on one topic in one slot: the histogram
/// `topic_peer_slot_received{kind}`.
///
/// It counts what gossipsub delivers, before the prefilter and the limiter: the first copy of each
/// message of a subscribed topic, also one that ends in IGNORE or REJECT. A cap of [`RateCaps`]
/// must leave room for that count of an honest peer.
///
/// At the end of a slot, each pair of a peer and a topic with a message in that slot gives one
/// sample. So a peer that sends a burst is one sample, and it does not move the median. A slot
/// ends with the first message of a later slot. The subnets of a kind share one series, and each
/// subnet counts for itself, as it does for its cap. Each kind has its series from the start.
///
/// The table has the pairs of the current slot only, at most [`MAX_LIMITER_ENTRIES`]: less than
/// 2 MiB. A message of a pair past that bound is not counted, and
/// `topic_peer_slot_uncounted_total` counts it.
///
/// A wall clock that steps back by one slot number keeps the counts: the message counts for the
/// slot that the table has. A step back by two slot numbers or more ends that slot.
#[derive(Debug)]
pub struct ReceivedRates {
    slot_ms: u64,
    genesis_ms: u64,
    slot: u64,
    counts: HashMap<(PeerId, GossipTopic), u32>,
    /// In the order of [`KINDS`].
    samples: [Histogram; 10],
    uncounted: Counter,
}

impl ReceivedRates {
    /// The rates of a network with slots of `slot_ms` from `genesis_ms`, on `registry`. The caps
    /// of `caps` are bounds of the buckets.
    #[must_use]
    pub fn new(caps: &RateCaps, slot_ms: u64, genesis_ms: u64, registry: &mut Registry) -> Self {
        let buckets = ReceivedBuckets(received_bounds(caps).into());
        let family = Family::<KindLabel, Histogram, _>::new_with_constructor(buckets);
        registry.register(
            "topic_peer_slot_received",
            "The messages that one peer delivered on one topic of the kind in one slot",
            family.clone(),
        );
        let uncounted = Counter::default();
        registry.register(
            "topic_peer_slot_uncounted",
            "Messages that topic_peer_slot_received did not count, because its table was full",
            uncounted.clone(),
        );
        Self {
            slot_ms,
            genesis_ms,
            slot: 0,
            counts: HashMap::new(),
            samples: KINDS.map(|(_, kind)| family.get_or_create(&KindLabel { kind }).clone()),
            uncounted,
        }
    }

    /// Counts one message of `peer` on `topic` at `now`.
    pub fn observe(&mut self, peer: PeerId, topic: &str, now: SystemTime) {
        let Ok(topic) = GossipTopic::parse(topic) else {
            return;
        };
        let slot = wall_slot(now, self.genesis_ms, self.slot_ms);
        if slot > self.slot || slot.saturating_add(1) < self.slot {
            self.end_slot();
            self.slot = slot;
        }
        let full = self.counts.len() >= MAX_LIMITER_ENTRIES;
        match self.counts.entry((peer, topic)) {
            Entry::Occupied(mut held) => *held.get_mut() = held.get().saturating_add(1),
            Entry::Vacant(_) if full => {
                self.uncounted.inc();
            }
            Entry::Vacant(free) => {
                free.insert(1);
            }
        }
    }

    /// Gives the histograms one sample for each pair of the table, and empties the table.
    fn end_slot(&mut self) {
        for ((_, topic), count) in self.counts.drain() {
            series(&self.samples, topic.kind).observe(f64::from(count));
        }
    }
}

/// The series of `kind` in `samples`, by its row in [`KINDS`]. The `match` has no wildcard, so a
/// new kind does not compile before it has an arm here. Each index is a literal, so a build
/// refuses an arm past the last row of [`KINDS`] (the lint `unconditional_panic`, which
/// `cargo check` does not run).
fn series(samples: &[Histogram; 10], kind: GossipKind) -> &Histogram {
    match kind {
        GossipKind::BeaconBlock => &samples[0],
        GossipKind::BeaconAggregateAndProof => &samples[1],
        GossipKind::BeaconAttestation { .. } => &samples[2],
        GossipKind::DataColumnSidecar { .. } => &samples[3],
        GossipKind::ExecutionPayloadBid => &samples[4],
        GossipKind::ExecutionPayload => &samples[5],
        GossipKind::PayloadAttestationMessage => &samples[6],
        GossipKind::VoluntaryExit => &samples[7],
        GossipKind::ProposerSlashing => &samples[8],
        GossipKind::AttesterSlashing => &samples[9],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gossip::config::RateCaps;
    use p2p_wire::gossip::GossipKind;
    use std::time::Duration;

    const SLOT_MS: u64 = 12_000;
    const GENESIS_MS: u64 = 0;

    fn topic() -> TopicHash {
        TopicHash::from_raw("/eth2/00000000/beacon_block/ssz_snappy")
    }

    fn at_slot(slot: u64, offset_ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(GENESIS_MS + slot * SLOT_MS + offset_ms)
    }

    fn limiter(cap: u32) -> TopicLimiter {
        let mut registry = Registry::default();
        TopicLimiter::new(RateCaps::uniform(cap), SLOT_MS, GENESIS_MS, &mut registry)
    }

    /// Messages past the per-slot cap are over the cap. The next slot refills the bucket.
    #[test]
    fn over_cap_is_refused_until_the_next_slot() {
        let mut limiter = limiter(2);
        let peer = PeerId::random();
        let topic = topic();
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 0)), Admit::Allow);
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 10)), Admit::Allow);
        assert_eq!(
            limiter.admit(peer, &topic, at_slot(1, 20)),
            Admit::OverCap,
            "The third message in the slot must be over the cap of 2."
        );
        assert_eq!(
            limiter.admit(peer, &topic, at_slot(2, 0)),
            Admit::Allow,
            "The next slot must refill the bucket."
        );
    }

    /// 10,000 peer ids keep the map within its bound.
    #[test]
    fn bounded_under_churn() {
        let mut limiter = limiter(1).with_bound(64);
        let topic = topic();
        for _ in 0..10_000 {
            let _ = limiter.admit(PeerId::random(), &topic, at_slot(1, 0));
            assert!(
                limiter.len() <= limiter.bound(),
                "The map grew past its bound: {} > {}.",
                limiter.len(),
                limiter.bound()
            );
        }
        assert_eq!(limiter.len(), limiter.bound());
        assert!(
            limiter.len() <= MAX_LIMITER_ENTRIES,
            "The production bound must still hold after the churn test."
        );
    }

    /// Replaying recorded slot timing at the honest rate exceeds no cap.
    #[test]
    fn hoodi_replay_no_cap_hit() {
        use consensus_types::{EthSpec, Mainnet};
        use p2p_wire::gossip::GossipTopic;
        use typenum::Unsigned as _;

        let caps = RateCaps::spec_derived::<Mainnet>();
        let mut registry = Registry::default();
        let mut limiter = TopicLimiter::new(caps, SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        // The [3.29] Hoodi archive is not in this repository (#1550, #1494). This
        // replay uses 50 slots of spec honest rates, without the headroom of
        // [`RateCaps::spec_derived`]. Each message sits at a recorded offset inside
        // the slot. A replay at those rates must stay within the caps.
        const TARGET_AGGREGATORS_PER_COMMITTEE: u32 = 16;
        let aggregates = u32::try_from(<Mainnet as EthSpec>::MaxCommitteesPerSlot::to_u64())
            .unwrap_or(64)
            * TARGET_AGGREGATORS_PER_COMMITTEE;
        let ptc = u32::try_from(<Mainnet as EthSpec>::PtcSize::to_u64()).unwrap_or(512);
        let replay: [(GossipKind, u32, u64); 4] = [
            (GossipKind::BeaconBlock, 1, 100),
            (GossipKind::ExecutionPayload, 1, 200),
            (GossipKind::BeaconAggregateAndProof, aggregates, 300),
            (GossipKind::PayloadAttestationMessage, ptc, 400),
        ];
        for slot in 0..50 {
            for (kind, count, offset) in replay {
                let topic = TopicHash::from_raw(GossipTopic::new([0; 4], kind).to_string());
                for i in 0..count {
                    let admit = limiter.admit(peer, &topic, at_slot(slot, offset + u64::from(i)));
                    assert_eq!(
                        admit,
                        Admit::Allow,
                        "Slot {slot} topic {kind:?} message {i} exceeded the cap."
                    );
                }
            }
        }
    }

    /// One row of the rate table of the Hoodi steady-state capture: the messages of one slot
    /// that the reference node saw on `kind`, on `subnets` topics in sum.
    struct CaptureRate {
        kind: GossipKind,
        subnets: u32,
        /// p50, p90, p99 and the maximum of the messages in one slot.
        per_slot: [u32; 4],
    }

    /// The per-topic rates of the Hoodi capture report of 2026-12-30 (issue 1494): 2,971
    /// contiguous slots, 4695761 to 4698898, post-Gloas, 64 committees in a slot. The archive is
    /// not in this repository, so this table has the rates of the report and not the messages.
    ///
    /// The report counts the events of the reference node. An event names an object that the node
    /// accepted, once. The limiter counts each message of a peer before the validation, so a
    /// duplicate, or a message that the node ignores or rejects, is not in these rates: they are
    /// below the rates that the node received. Each row is on the gossip topic of that object: `attestation` is an aggregate, `single_attestation` is the
    /// two attestation subnets 37 and 38 of the node, and `data_column_sidecar` is its 8 column
    /// subnets. The report gives one sum for the subnets of a kind. One block has one sidecar on a
    /// column subnet and one committee on an attestation subnet, so the replay gives each subnet
    /// an equal part, rounded up.
    const HOODI_CAPTURE_RATES: [CaptureRate; 7] = [
        CaptureRate {
            kind: GossipKind::BeaconAggregateAndProof,
            subnets: 1,
            per_slot: [94, 120, 204, 422],
        },
        CaptureRate {
            kind: GossipKind::BeaconBlock,
            subnets: 1,
            per_slot: [1, 1, 1, 1],
        },
        CaptureRate {
            kind: GossipKind::DataColumnSidecar { subnet_id: 0 },
            subnets: 8,
            per_slot: [6, 8, 8, 8],
        },
        CaptureRate {
            kind: GossipKind::ExecutionPayloadBid,
            subnets: 1,
            per_slot: [4, 10, 15, 19],
        },
        CaptureRate {
            kind: GossipKind::ExecutionPayload,
            subnets: 1,
            per_slot: [1, 1, 1, 1],
        },
        CaptureRate {
            kind: GossipKind::PayloadAttestationMessage,
            subnets: 1,
            per_slot: [482, 488, 493, 498],
        },
        CaptureRate {
            kind: GossipKind::BeaconAttestation { subnet_id: 37 },
            subnets: 2,
            per_slot: [998, 1_010, 1_018, 1_028],
        },
    ];

    /// The topic of subnet `n` of `kind`. A kind without subnets has one topic.
    fn subnet_topic(kind: GossipKind, n: u32) -> TopicHash {
        use p2p_wire::gossip::GossipTopic;
        let n = u64::from(n);
        let kind = match kind {
            GossipKind::BeaconAttestation { subnet_id } => GossipKind::BeaconAttestation {
                subnet_id: subnet_id + n,
            },
            GossipKind::DataColumnSidecar { subnet_id } => GossipKind::DataColumnSidecar {
                subnet_id: subnet_id + n,
            },
            other => other,
        };
        TopicHash::from_raw(GossipTopic::new([0; 4], kind).to_string())
    }

    /// AC7: the accepted rates of the Hoodi capture stay within the caps that ship. One peer
    /// sends in one slot as many messages as the node accepted in that slot. The service gives
    /// the same caps to its limiter ([`RateCaps::ac7`] of the mainnet preset).
    ///
    /// This is not the rate that a node receives: a peer also forwards messages that the node
    /// does not accept. `bridge::tests::an_honest_bid_peer_takes_no_penalty_in_an_epoch` has that
    /// case for the bids (issue 2122), and [`ReceivedRates`] measures it on a network.
    #[test]
    fn hoodi_accepted_rates_stay_within_the_shipped_caps() {
        use consensus_types::Mainnet;

        let caps = RateCaps::ac7::<Mainnet>();
        let mut registry = Registry::default();
        let mut limiter = TopicLimiter::new(caps.clone(), SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        for rate in &HOODI_CAPTURE_RATES {
            for (slot, in_slot) in (1u64..).zip(rate.per_slot) {
                let per_subnet = in_slot.div_ceil(rate.subnets);
                for subnet in 0..rate.subnets {
                    let topic = subnet_topic(rate.kind, subnet);
                    for i in 0..per_subnet {
                        let admit = limiter.admit(peer, &topic, at_slot(slot, u64::from(i)));
                        assert_eq!(
                            admit,
                            Admit::Allow,
                            "{:?}: message {i} of {per_subnet} in a slot is over the cap of {}",
                            rate.kind,
                            caps.cap(rate.kind)
                        );
                    }
                }
            }
        }
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        let hits: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("topic_cap_exceeded_total{") && !l.ends_with(" 0"))
            .collect();
        assert!(hits.is_empty(), "the replay raised the metric: {hits:?}");
    }

    /// The rates of the caps that ship, and the registry with their metrics.
    fn received() -> (ReceivedRates, Registry) {
        let mut registry = Registry::default();
        let caps = RateCaps::ac7::<consensus_types::Mainnet>();
        let rates = ReceivedRates::new(&caps, SLOT_MS, GENESIS_MS, &mut registry);
        (rates, registry)
    }

    /// The value of the line of `registry` that starts with `name` and has each of `labels`.
    fn metric(registry: &Registry, name: &str, labels: &[String]) -> u64 {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, registry).unwrap();
        let ours = |l: &&str| l.starts_with(name) && labels.iter().all(|label| l.contains(label));
        let value = text.lines().find(ours).and_then(|l| l.rsplit(' ').next());
        let value = value.map(|v| v.trim_end_matches(".0"));
        value.and_then(|v| v.parse().ok()).expect(name)
    }

    /// The samples of `kind` in `registry` that are at most `le`.
    fn samples(registry: &Registry, kind: &str, le: &str) -> u64 {
        let labels = [format!("kind=\"{kind}\""), format!("le=\"{le}\"")];
        metric(registry, "topic_peer_slot_received_bucket{", &labels)
    }

    /// A slot gives one sample for each pair of a peer and a topic, when it ends. So the burst of
    /// one peer is one sample of ten, and the others stay where they are.
    #[test]
    fn a_burst_of_one_peer_is_one_sample() {
        let (mut rates, registry) = received();
        let subnet = |n| subnet_topic(GossipKind::BeaconAttestation { subnet_id: 37 }, n);
        let mut send = |peer, topic: &TopicHash, slot, count| {
            for i in 0..count {
                rates.observe(peer, topic.as_str(), at_slot(slot, i % SLOT_MS));
            }
        };
        let honest = [(); 8].map(|()| PeerId::random());
        for peer in honest {
            send(peer, &subnet(0), 1, 5);
        }
        send(honest[0], &subnet(1), 1, 7);
        send(PeerId::random(), &subnet(0), 1, 10_000);
        assert_eq!(samples(&registry, "beacon_attestation", "+Inf"), 0);

        send(honest[0], &topic(), 2, 1);
        assert_eq!(samples(&registry, "beacon_attestation", "4.0"), 0);
        assert_eq!(samples(&registry, "beacon_attestation", "8.0"), 9);
        assert_eq!(samples(&registry, "beacon_attestation", "8192.0"), 9);
        assert_eq!(samples(&registry, "beacon_attestation", "+Inf"), 10);
        assert_eq!(samples(&registry, "beacon_block", "+Inf"), 0);
        send(honest[0], &topic(), 3, 1);
        assert_eq!(samples(&registry, "beacon_block", "1.0"), 1);
        assert_eq!(samples(&registry, "beacon_attestation", "+Inf"), 10);
    }

    /// A wall clock that steps back by one slot number keeps the counts: the peer has one sample
    /// of all its messages. A step back by two slot numbers ends the slot, also when it is less
    /// than two slots of time.
    #[test]
    fn a_step_back_of_the_clock_keeps_the_counts() {
        let (mut rates, registry) = received();
        let (peer, block) = (PeerId::random(), topic());
        let mut send = |slot, offset, count| {
            for _ in 0..count {
                rates.observe(peer, block.as_str(), at_slot(slot, offset));
            }
        };
        send(5, 0, 10);
        send(4, SLOT_MS - 100, 1);
        send(5, 100, 12);
        send(6, 0, 1);
        assert_eq!(samples(&registry, "beacon_block", "+Inf"), 1);
        let block = ["kind=\"beacon_block\"".to_owned()];
        assert_eq!(
            metric(&registry, "topic_peer_slot_received_sum{", &block),
            23
        );

        send(4, SLOT_MS - 100, 1);
        assert_eq!(samples(&registry, "beacon_block", "+Inf"), 2);
    }

    /// The messages of each kind are a sample of the series with the name of that kind, on any
    /// subnet.
    #[test]
    fn each_kind_has_the_series_of_its_name() {
        let (mut rates, registry) = received();
        let peer = PeerId::random();
        for (messages, (kind, _)) in (1..).zip(KINDS) {
            let topic = subnet_topic(kind, 5);
            for _ in 0..messages {
                rates.observe(peer, topic.as_str(), at_slot(1, 0));
            }
        }
        rates.observe(peer, topic().as_str(), at_slot(2, 0));
        for (messages, (_, name)) in (1..).zip(KINDS) {
            let kind = [format!("kind=\"{name}\"")];
            let sum = metric(&registry, "topic_peer_slot_received_sum{", &kind);
            assert_eq!(sum, messages, "{name}");
            assert_eq!(samples(&registry, name, "+Inf"), 1, "{name}");
        }
    }

    /// The histogram has the same series from the start, whatever the subnets, the fork digests
    /// and the peers, and each cap that ships is the bound of a bucket.
    #[test]
    fn the_received_rates_have_a_fixed_number_of_series() {
        let (mut rates, registry) = received();
        let series = |registry: &Registry| {
            let mut text = String::new();
            prometheus_client::encoding::text::encode(&mut text, registry).unwrap();
            let ours = |l: &&str| l.starts_with("topic_peer_slot_received_");
            text.lines().filter(ours).count()
        };
        // 14 powers of two up to 8,192, the caps 3, 38 and 978, and +Inf, the sum and the count.
        let at_start = series(&registry);
        assert_eq!(at_start, 10 * (14 + 3 + 3));
        let caps = RateCaps::ac7::<consensus_types::Mainnet>();
        for (kind, name) in KINDS {
            let le = format!("{}.0", caps.cap(kind));
            assert_eq!(samples(&registry, name, &le), 0, "{name}");
        }

        let peer = PeerId::random();
        let subnets = (0..64)
            .map(|subnet_id| GossipKind::BeaconAttestation { subnet_id })
            .chain((0..128).map(|subnet_id| GossipKind::DataColumnSidecar { subnet_id }));
        let kinds = subnets.chain(KINDS.map(|(kind, _)| kind));
        for (kind, digest) in kinds.flat_map(|kind| [(kind, [0; 4]), (kind, [1; 4])]) {
            let topic = GossipTopic::new(digest, kind).to_string();
            rates.observe(peer, &topic, at_slot(1, 0));
        }
        rates.observe(peer, "not a topic", at_slot(2, 0));
        rates.observe(peer, topic().as_str(), at_slot(2, 0));
        assert_eq!(series(&registry), at_start);
        assert_eq!(samples(&registry, "beacon_attestation", "+Inf"), 2 * 64);
        assert_eq!(samples(&registry, "data_column_sidecar", "+Inf"), 2 * 128);
        assert_eq!(samples(&registry, "execution_payload_bid", "+Inf"), 2);
    }

    /// The table of a slot stays within [`MAX_LIMITER_ENTRIES`]. A message of a new pair past the
    /// bound is not counted and raises `topic_peer_slot_uncounted_total`. A pair of the table
    /// still counts.
    #[test]
    fn a_full_table_of_received_rates_is_visible() {
        let (mut rates, registry) = received();
        let (first, block) = (PeerId::random(), topic());
        rates.observe(first, block.as_str(), at_slot(1, 0));
        for _ in 0..MAX_LIMITER_ENTRIES + 4 {
            rates.observe(PeerId::random(), block.as_str(), at_slot(1, 0));
            assert!(rates.counts.len() <= MAX_LIMITER_ENTRIES);
        }
        assert_eq!(rates.counts.len(), MAX_LIMITER_ENTRIES);
        assert_eq!(metric(&registry, "topic_peer_slot_uncounted_total", &[]), 5);
        // A table of twice the bound, should the map keep that many places.
        let place = std::mem::size_of::<((PeerId, GossipTopic), u32)>() + 1;
        assert!(2 * MAX_LIMITER_ENTRIES * place < 2 << 20, "{place}");

        rates.observe(first, block.as_str(), at_slot(1, 0));
        rates.observe(first, block.as_str(), at_slot(2, 0));
        assert_eq!(metric(&registry, "topic_peer_slot_uncounted_total", &[]), 5);
        let all = samples(&registry, "beacon_block", "+Inf");
        assert_eq!(all, MAX_LIMITER_ENTRIES as u64);
        assert_eq!(samples(&registry, "beacon_block", "1.0"), all - 1);
    }

    /// The offense map stays within [`MAX_CAP_OFFENSE_PEERS`]. A later peer drops
    /// the oldest entry.
    #[test]
    fn offense_map_stays_within_the_bound() {
        let hits = CapHits::default();
        for _ in 0..=MAX_CAP_OFFENSE_PEERS {
            hits.record(PeerId::random(), 1);
            assert!(
                hits.offense_peers() <= MAX_CAP_OFFENSE_PEERS,
                "The offense map grew past its bound: {} > {}.",
                hits.offense_peers(),
                MAX_CAP_OFFENSE_PEERS
            );
        }
        assert_eq!(hits.offense_peers(), MAX_CAP_OFFENSE_PEERS);
    }

    /// An honest burst of exits or slashings stays within the cap. These topics have
    /// no per-slot inclusion limit on gossip, so a mesh peer can forward a batch.
    #[test]
    fn honest_exit_and_slashing_bursts_stay_within_the_cap() {
        use consensus_types::Mainnet;
        use p2p_wire::gossip::GossipTopic;

        let caps = RateCaps::spec_derived::<Mainnet>();
        let mut registry = Registry::default();
        let mut limiter = TopicLimiter::new(caps, SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        let bursts: [(GossipKind, u32); 3] = [
            (GossipKind::VoluntaryExit, 64),
            (GossipKind::ProposerSlashing, 64),
            (GossipKind::AttesterSlashing, 8),
        ];
        for (kind, count) in bursts {
            let topic = TopicHash::from_raw(GossipTopic::new([0; 4], kind).to_string());
            for i in 0..count {
                let admit = limiter.admit(peer, &topic, at_slot(1, u64::from(i)));
                assert_eq!(
                    admit,
                    Admit::Allow,
                    "An honest {kind:?} burst of {count} must stay within the cap. Message {i} was over the cap."
                );
            }
        }
    }

    /// Over-cap messages raise `topic_cap_exceeded_total`.
    #[test]
    fn over_cap_increments_the_metric() {
        let mut registry = Registry::default();
        let mut limiter =
            TopicLimiter::new(RateCaps::uniform(1), SLOT_MS, GENESIS_MS, &mut registry);
        let peer = PeerId::random();
        let topic = topic();
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 0)), Admit::Allow);
        assert_eq!(limiter.admit(peer, &topic, at_slot(1, 1)), Admit::OverCap);
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        assert!(
            text.contains("topic_cap_exceeded_total"),
            "The metric topic_cap_exceeded_total must be present. Scrape:\n{text}"
        );
        assert!(
            text.contains("beacon_block"),
            "The metric must name the topic. Scrape:\n{text}"
        );
    }

    /// Messages past the per-slot cap are IGNORE. They are not forwarded. Validate does
    /// not run. The sender takes an application-score penalty.
    #[tokio::test]
    async fn over_cap_ignored() {
        use crate::gossip::bridge::with_rate_limit;
        use crate::gossip::config::topic_hash;
        use crate::gossip::tests::{payload, topic as gossip_topic};
        use crate::gossip::{GossipConfig, Handled, IgnoreAll, IgnoreAllEvent};
        use crate::peers::scoring::{global_params, PeerPenalties, CAP_PENALTY_POINTS};
        use futures::StreamExt as _;
        use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageAuthenticity};
        use libp2p::identity::Keypair;
        use libp2p::swarm::SwarmEvent;
        use libp2p::SwarmBuilder;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let topic = gossip_topic();
        let mut registry = Registry::default();
        let caps = p2p_wire::gossip::TopicCaps::gloas::<consensus_types::Mainnet>(
            &consensus_types::caps::NetworkCaps::from_blob_schedule(21, &[]),
        );
        let mut cfg = GossipConfig::new(vec![topic], caps, Duration::from_secs(60));
        cfg.heartbeat_interval = Duration::from_millis(100);
        cfg.heartbeat_initial_delay = Duration::from_millis(100);
        cfg.rate_caps = RateCaps::uniform(2);

        let limiter = Arc::new(Mutex::new(TopicLimiter::new(
            cfg.rate_caps.clone(),
            SLOT_MS,
            GENESIS_MS,
            &mut registry,
        )));
        let hits = CapHits::default();
        let validate_calls = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&validate_calls);
        let handler = with_rate_limit(
            Arc::clone(&limiter),
            hits.clone(),
            Box::new(move |_| {
                seen.fetch_add(1, Ordering::SeqCst);
                Handled::Later
            }),
        );

        let node = IgnoreAll::new(&cfg, &mut registry)
            .unwrap()
            .with_handler(handler);
        let node_key = Keypair::generate_secp256k1();
        let mut node = SwarmBuilder::with_existing_identity(node_key)
            .with_tokio()
            .with_other_transport(crate::m2a_session::memory_transport)
            .unwrap()
            .with_behaviour(|_| node)
            .unwrap()
            .build();
        node.listen_on("/memory/0".parse().unwrap()).unwrap();
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };

        let peer_key = Keypair::generate_secp256k1();
        let peer_id = peer_key.public().to_peer_id();
        let transform = crate::gossip::WireTransform::shared(
            p2p_wire::gossip::SnappyTransform::new(cfg.caps.clone()),
            cfg.topic_set().unwrap(),
        );
        let config = gossipsub::ConfigBuilder::default()
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .message_id_fn(crate::gossip::config::message_id)
            .heartbeat_interval(Duration::from_millis(100))
            .heartbeat_initial_delay(Duration::from_millis(100))
            .build()
            .unwrap();
        let mut peer_behaviour: gossipsub::Behaviour<crate::gossip::WireTransform> =
            gossipsub::Behaviour::new_with_transform(
                MessageAuthenticity::Anonymous,
                config,
                transform,
            )
            .unwrap();
        peer_behaviour
            .subscribe(&IdentTopic::new(topic.to_string()))
            .unwrap();
        let mut peer = SwarmBuilder::with_existing_identity(peer_key)
            .with_tokio()
            .with_other_transport(crate::m2a_session::memory_transport)
            .unwrap()
            .with_behaviour(|_| peer_behaviour)
            .unwrap()
            .build();
        peer.dial(addr).unwrap();

        let hash = topic_hash(&topic);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let meshed = node.behaviour().mesh_len(&hash) > 0;
            let known = peer.behaviour().all_peers().any(|(p, topics)| {
                *p == *node.local_peer_id() && topics.iter().any(|t| **t == hash)
            });
            if meshed && known {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "no mesh");
            tokio::select! {
                _ = node.select_next_some() => {}
                _ = peer.select_next_some() => {}
            }
        }

        let mut ignored = 0u32;
        let mut handed = 0u32;
        for i in 0..3 {
            peer.behaviour_mut()
                .publish(IdentTopic::new(topic.to_string()), payload("cap", i, 64))
                .unwrap();
            let wait_until = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                assert!(
                    tokio::time::Instant::now() < wait_until,
                    "message {i} did not arrive"
                );
                tokio::select! {
                    event = node.select_next_some() => {
                        match event {
                            SwarmEvent::Behaviour(IgnoreAllEvent::Ignored { source, .. }) => {
                                assert_eq!(source, peer_id);
                                ignored += 1;
                                break;
                            }
                            SwarmEvent::Behaviour(IgnoreAllEvent::Handed { source, message_id, .. }) => {
                                assert_eq!(source, peer_id);
                                handed += 1;
                                assert!(node.behaviour_mut().report(
                                    &message_id,
                                    &source,
                                    MessageAcceptance::Accept,
                                ));
                                break;
                            }
                            _ => {}
                        }
                    }
                    _ = peer.select_next_some() => {}
                }
            }
        }

        assert_eq!(handed, 2, "The first two messages must go to Validate.");
        assert_eq!(ignored, 1, "The third message must be IGNORE.");
        assert_eq!(
            validate_calls.load(Ordering::SeqCst),
            2,
            "Validate must not run for the message past the cap."
        );
        let penalised = hits.drain();
        assert_eq!(
            penalised,
            vec![peer_id],
            "The sender of the over-cap message must be recorded."
        );

        let mut penalties = PeerPenalties::new(&global_params(SLOT_MS, 32));
        let score = penalties.penalize(node.behaviour_mut(), peer_id, CAP_PENALTY_POINTS);
        assert!(
            score < 0.0,
            "Exceeding a cap must lower the application score. Score: {score}."
        );
        assert_eq!(score, -CAP_PENALTY_POINTS);
    }
}
