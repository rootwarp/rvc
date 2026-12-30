//! `fill_columns` against scripted peers, whose cached Status can be older than the head of cl-chain.

use super::{progress_path, ColumnHold, End, Fill};
use crate::backfill::tests::{serve, Served, State, CHECKPOINT};
use crate::backfill::Progress;
use crate::range::p2p::P2p;
use crate::sync_loop::{SyncLoop, Waits};
use consensus_types::primitives::{Root, U256};
use consensus_types::{ForkName, Mainnet};
use ethswarm_proto::sync::GetSyncProgressResponse;
use ipc::envelope::DigestTable;
use ipc::testkit::fixture::{hello, sepolia_schedule, v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Transport};
use ipc::Link;
use network_config::{ChainConfig, ForkSchedule, Genesis, Network, ScheduledFork};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify};
use tree_hash::TreeHash;

const TIME: u64 = 2_000_000_000;
/// The head of cl-chain, and the head in a Status from before (#2053).
const HEAD: u64 = CHECKPOINT + 87;
const STALE: u64 = CHECKPOINT + 54;
const SHORT: &str = "the block answer does not cover the window";
const NO_PEER: &str = "no peer can serve the custody columns of the window";

fn clock() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(TIME)
}

/// The fixture link with Gloas from genesis on.
fn link_from_genesis() -> Link {
    let fork = |fork| ScheduledFork {
        version: sepolia_schedule().fork_version(fork),
        epoch: 0,
    };
    let schedule = ForkSchedule::new(fork(ForkName::Fulu), fork(ForkName::Gloas)).unwrap();
    let digests = DigestTable::new(vec![(0, ForkName::Gloas, [0xfd, 0x5e, 1, 0])]).unwrap();
    Link::new::<Mainnet>(hello(1, 1), 1, schedule, digests)
}

fn peer(id: &'static str, head: u64, last: u64) -> Served {
    Served {
        id,
        head,
        earliest: CHECKPOINT,
        last,
    }
}

/// A node whose block backfill is complete, and its peers.
struct Node {
    state: Arc<State>,
    sync: SyncLoop<Transport>,
    hold: ColumnHold,
    checkpoint: u64,
    _server: Connection,
    _dir: tempfile::TempDir,
}

impl Node {
    /// The chain has a block with `blobs` blobs in each slot of the window up to `head`.
    async fn new(link: Link, checkpoint: u64, head: u64, blobs: usize, peers: Vec<Served>) -> Self {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let epochs = config
            .required_uint("MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS")
            .unwrap();
        let now = match checkpoint {
            0 => head,
            _ => checkpoint + epochs * SLOTS_PER_EPOCH,
        };
        let state = Arc::new(State::new(link.clone(), HashSet::new()));
        *state.served.lock().unwrap() = peers;
        let mut parent = Root::ZERO;
        for slot in checkpoint.max(1)..=head {
            let mut block = p2p_wire::testkit::gloas_block::<Mainnet>(slot);
            block.message.parent_root = parent;
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.blob_kzg_commitments = vec![[0x11; 48]; blobs].try_into().unwrap();
            parent = block.message.tree_hash_root();
            state.chain.lock().unwrap().insert(slot, block);
        }
        let server = serve(Arc::clone(&state)).await;
        let dir = tempfile::tempdir().unwrap();
        let report = GetSyncProgressResponse {
            head_slot: head,
            ..Default::default()
        };
        let sync = SyncLoop {
            chain: server.transport.clone(),
            p2p: server.transport.clone(),
            link,
            genesis: Genesis {
                genesis_time: TIME - now * config.slot_duration_ms() / 1000,
                genesis_validators_root: [0; 32],
            },
            config,
            clock,
            checkpoint: None,
            anchor_dir: dir.path().join("anchor"),
            waits: Waits::default(),
            progress: watch::channel(Ok(report)).0,
            start_backfill: Arc::new(Notify::new()),
            node_id: Some(U256::from(7)),
            custody_group_count: 4,
        };
        Self {
            state,
            sync,
            hold: ColumnHold::default(),
            checkpoint,
            _server: server,
            _dir: dir,
        }
    }

    /// One round, and why it ended early.
    async fn round(&mut self) -> Result<(), String> {
        let p2p = P2p::new(self.sync.p2p.clone(), self.sync.link.clone());
        let fill = Fill {
            sync: &self.sync,
            p2p: &p2p,
            why: watch::channel(String::new()).0,
        };
        let end = fill.fill_columns::<Mainnet>(&mut self.hold).await;
        end.map_err(|end| match end {
            End::Later(why) => why,
            End::Fault(_, why) | End::Stop(why) => panic!("the round is the last one: {why}"),
        })
    }

    fn saved(&self) -> Option<Progress> {
        let path = progress_path(&self.sync.anchor_dir).unwrap();
        Progress::load(&path, self.checkpoint).unwrap()
    }

    fn asked(&self) -> Vec<String> {
        self.state.blocks_asked.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn a_peer_with_a_stale_status_head_fills_the_window() {
    let peers = vec![peer("a", STALE, HEAD)];
    let mut node = Node::new(v1_link(), CHECKPOINT, HEAD, 1, peers).await;
    assert_eq!(node.round().await, Ok(()));
    let saved = node.saved().expect("column-backfill.json is written");
    assert_eq!(saved.earliest_available_slot, CHECKPOINT);
    for slot in CHECKPOINT..=HEAD {
        assert!(
            saved.complete.contains(&slot),
            "slot {slot} is not complete"
        );
    }
}

#[tokio::test]
async fn a_peer_that_stops_before_the_head_does_not_complete_the_window() {
    let peers = vec![peer("a", STALE, STALE)];
    let mut node = Node::new(v1_link(), CHECKPOINT, HEAD, 1, peers).await;
    for _ in 0..2 {
        assert_eq!(node.round().await, Err(SHORT.into()));
        assert_eq!(node.hold.head, Some(STALE));
        let saved = node.saved().expect("the columns up to its head are kept");
        assert_eq!(saved.complete.last(), Some(&STALE));
    }
}

/// The highest Status head is first, equal ones are in the order of their ids, and each failed round
/// goes to the next peer.
#[tokio::test]
async fn the_highest_status_head_is_asked_first_and_a_failure_rotates() {
    let peers = vec![
        peer("a", STALE, HEAD),
        peer("b", STALE + 1, 0),
        peer("c", STALE + 2, 0),
        peer("d", STALE + 2, 0),
    ];
    let mut node = Node::new(v1_link(), CHECKPOINT, HEAD, 1, peers).await;
    for _ in 0..3 {
        assert_eq!(node.round().await, Err(SHORT.into()));
    }
    assert_eq!(node.round().await, Ok(()));
    assert_eq!(node.asked(), ["c", "d", "b", "a"]);
}

/// A round that imports no column moves on by one peer too. By two, two peers would never change.
#[tokio::test]
async fn a_round_without_an_import_goes_to_the_other_of_two_peers() {
    let peers = vec![peer("a", STALE, HEAD), peer("b", STALE + 1, STALE + 1)];
    let mut node = Node::new(v1_link(), CHECKPOINT, HEAD, 0, peers).await;
    assert_eq!(node.round().await, Err(SHORT.into()));
    assert_eq!(node.round().await, Ok(()));
    assert_eq!(node.asked(), ["b", "a"]);
}

/// Nobody serves slot 0. A Status from the time of the genesis has the head 0.
#[tokio::test]
async fn a_window_from_genesis_takes_a_peer_that_starts_at_slot_one() {
    for status_head in [87, 0] {
        let peers = vec![Served {
            id: "a",
            head: status_head,
            earliest: 1,
            last: 87,
        }];
        let mut node = Node::new(link_from_genesis(), 0, 87, 1, peers).await;
        assert_eq!(node.round().await, Ok(()), "Status head {status_head}");
        assert_eq!(node.saved().unwrap().earliest_available_slot, 0);
    }
}

#[tokio::test]
async fn a_peer_outside_the_window_is_not_asked() {
    let late = Served {
        earliest: CHECKPOINT + 1,
        ..peer("a", HEAD, HEAD)
    };
    let peers = vec![late, peer("b", CHECKPOINT - 1, HEAD)];
    let mut node = Node::new(v1_link(), CHECKPOINT, HEAD, 1, peers).await;
    assert_eq!(node.round().await, Err(NO_PEER.into()));
    assert!(node.asked().is_empty());
}
