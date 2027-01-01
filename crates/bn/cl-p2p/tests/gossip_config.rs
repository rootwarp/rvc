//! The gossip topics that cl-p2p subscribes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::da::custody::{Advertise, Custody, EnrCgc, EnrError};
use cl_chain::da::fetch::{until_payload_due, CommittedBlock, Fetcher, GossipColumn, Inputs};
use cl_chain::da::sampling::DaStatus;
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::gossip::dispatch::has_validation;
use cl_chain::gossip::subscriptions::subscribed_columns;
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use cl_p2p::custody::CustodySubscriptions;
use cl_p2p::gossip::TopicList;
use cl_p2p::service::digests::DigestTopics;
use consensus_types::das::{compute_subnet_for_data_column_sidecar, NUMBER_OF_COLUMNS};
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root, Slot, U256};
use consensus_types::Minimal;
use ethswarm_proto::chain::{Topic, WatchSubscriptionsResponseBody};
use ethswarm_proto::verify::KzgCellProof;
use p2p_wire::gossip::GossipKind;
use ssz::Encode as _;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// The list of the node, as shipped.
const SHIPPED: &str = include_str!("../gossip-topics.toml");

/// The kinds that cl-p2p subscribes with the topic list `list`, for two attestation subnets, a
/// custody of each column and three fork digests: at the start, and under each digest.
fn subscribed(list: &str) -> Vec<GossipKind> {
    let digests = [[1; 4], [2; 4], [3; 4]];
    let body = WatchSubscriptionsResponseBody {
        attnets: vec![5, 6],
        custody_columns: (0..128).collect(),
        fork_digests: digests.iter().map(|digest| digest.to_vec()).collect(),
        ..Default::default()
    };
    let body = CustodySubscriptions::from_chain(&body).unwrap();
    let list = TopicList::parse(list).unwrap();
    let mut topics = DigestTopics::new(list, Duration::ZERO, body);
    let mut all = topics.start_topics();
    for (index, digest) in digests.into_iter().enumerate() {
        all.extend(topics.topics_under(digest, index));
    }
    all.into_iter().map(|topic| topic.kind).collect()
}

/// With the shipped list the node subscribes each topic that cl-chain validates, and no other: a
/// missing one gets to nobody, and cl-chain says IGNORE to each message of an additional one.
#[test]
fn the_node_subscribes_the_topics_that_cl_chain_validates() {
    let subscribed: BTreeSet<String> = subscribed(SHIPPED)
        .into_iter()
        .map(|kind| match kind {
            GossipKind::BeaconAttestation { .. } => "beacon_attestation".to_owned(),
            GossipKind::DataColumnSidecar { .. } => "data_column_sidecar".to_owned(),
            other => other.to_string(),
        })
        .collect();
    let validated: BTreeSet<String> = (0..=64)
        .filter_map(|topic| Topic::try_from(topic).ok())
        .filter(|topic| has_validation(*topic))
        .map(|topic| {
            topic
                .as_str_name()
                .trim_start_matches("TOPIC_")
                .to_lowercase()
        })
        .collect();
    assert_eq!(subscribed, validated);
    assert_eq!(validated.len(), 9);
}

/// v1 does not subscribe `execution_payload_bid`: cl-p2p adds only the subnets of the node to its
/// topic list, so it has the bid topic only if the list names it.
#[test]
fn bid_topic_not_subscribed() {
    let kinds = subscribed("topics = [\"beacon_block\"]");
    assert_eq!(kinds.len(), 2 * 131 + 131 + 130);
    for kinds in [kinds, subscribed(SHIPPED)] {
        assert!(!kinds.contains(&GossipKind::ExecutionPayloadBid));
    }
}

/// The slot of the block of [`the_columns_of_a_block_come_by_gossip_and_no_peer_is_asked`].
const SLOT: Slot = 20;
/// A slot of mainnet and of Hoodi.
const SLOT_MS: u64 = 12_000;

fn sidecar(root: Root, index: ColumnIndex) -> Vec<u8> {
    DataColumnSidecar::<Minimal> {
        index,
        column: vec![vec![0u8; 2048].try_into().unwrap()]
            .try_into()
            .unwrap(),
        kzg_proofs: vec![[1; 48]].try_into().unwrap(),
        slot: SLOT,
        beacon_block_root: root,
    }
    .as_ssz_bytes()
}

/// The peers of cl-p2p: they have each column, and the columns of each request are recorded.
#[derive(Default)]
struct Peers(Mutex<Vec<Vec<ColumnIndex>>>);

impl ColumnSource for Peers {
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        let asked = columns.iter().copied().collect();
        self.0.lock().unwrap().push(asked);
        Fetched {
            peer: Some("peer".into()),
            columns: columns.into_iter().map(|i| sidecar(root, i)).collect(),
            none_left: false,
        }
    }
}

impl KzgVerifier for Peers {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        KzgOutcome::Valid
    }
}

/// #2150, the time of the payload verdict. cl-chain with the least custody (4 groups) samples 8
/// columns, and the verdict of a payload waits until each of them is stored. The builder sends the
/// columns 1.5 s into the slot, and gossip brings those of the subnets that cl-p2p joined for the
/// `WatchSubscriptions` body of cl-chain. The data of the block is available then, and no peer is
/// asked by root. With the subnets of the 4 custody columns alone, 4 columns are missing until the
/// payload attestation is due, 9 s into the slot, and a peer is asked for them.
#[tokio::test(start_paused = true)]
async fn the_columns_of_a_block_come_by_gossip_and_no_peer_is_asked() {
    struct NoEnr;
    impl EnrCgc for NoEnr {
        fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
            Ok(())
        }
    }
    let node = U256::MAX;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
    let custody = Custody::open(Arc::clone(&store), NoEnr, node, Advertise::Custody, 0).unwrap();
    assert_eq!(custody.cgc(), 4);
    let sampling: BTreeSet<ColumnIndex> = custody.sampling_columns().into_iter().collect();
    assert_eq!(sampling.len(), 8);

    // cl-p2p: the subnets that it joins for the body of cl-chain.
    let body = custody.subscriptions(&[[1; 4]]);
    let joined = CustodySubscriptions::from_chain(&body).unwrap().subnets();

    // cl-chain: the fetch, which waits for gossip until the payload attestation is due.
    let wait = until_payload_due(0, SLOT_MS, SLOT, SLOT * SLOT_MS);
    assert_eq!(wait, Duration::from_millis(9_000));
    let peers = Arc::new(Peers::default());
    let inputs = Inputs {
        sampling: watch::channel(sampling).1,
        head: watch::channel(None).1,
        finalized: watch::channel(0).1,
    };
    let subscribed = subscribed_columns(node, custody.cgc())
        .into_iter()
        .collect();
    let fetch = Fetcher::<Minimal, _, _>::new(
        Arc::clone(&peers),
        Arc::clone(&peers),
        store,
        inputs,
        Arc::new(move |_| wait),
    )
    .with_subscribed(watch::channel(subscribed).1)
    .spawn();

    let slot_start = tokio::time::Instant::now();
    let root = Root::repeat_byte(1);
    fetch.committed(CommittedBlock {
        root,
        parent: Root::ZERO,
        slot: SLOT,
        commitments: [[7; 48]].into(),
    });
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    for index in 0..NUMBER_OF_COLUMNS {
        if joined.contains(&compute_subnet_for_data_column_sidecar(index)) {
            fetch.gossip(GossipColumn {
                block_root: root,
                index,
                ssz: sidecar(root, index),
                source: None,
            });
        }
    }
    let mut statuses = fetch.statuses();
    let available = statuses.wait_for(|map| map.get(&root) == Some(&DaStatus::Available));
    let available = tokio::time::timeout(Duration::from_secs(120), available).await;
    available.expect("the data is never available").unwrap();
    let took = slot_start.elapsed();
    assert!(
        took < Duration::from_secs(2),
        "the data is available {took:?} into the slot"
    );
    tokio::time::sleep(Duration::from_secs(120)).await;
    let asked = peers.0.lock().unwrap().clone();
    assert!(asked.is_empty(), "a peer was asked by root for {asked:?}");
}
