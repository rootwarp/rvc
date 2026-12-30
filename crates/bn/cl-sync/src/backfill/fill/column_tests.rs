//! `fill_columns` against scripted peers, whose cached Status can be older than the head of cl-chain.

use super::{progress_path, ColumnHold, End, Fill};
use crate::backfill::tests::{serve, Served, State, CHECKPOINT};
use crate::backfill::Progress;
use crate::range::p2p::P2p;
use crate::sync_loop::{SyncLoop, Waits};
use consensus_types::das::NUMBER_OF_COLUMNS;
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
const NO_COLUMNS: &str = "the custody columns of the window are not complete";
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

/// The end of the chain of the peers.
#[derive(Default)]
struct Tip {
    root: Root,
    /// `block_hash` of the last block whose payload was revealed.
    full: Root,
}

impl Tip {
    /// Adds a block with `blobs` commitments in its bid. The next block builds on its payload unless
    /// it `is_empty`. Nobody has a column of an EMPTY block.
    fn add(&mut self, state: &State, slot: u64, blobs: usize, is_empty: bool) {
        let mut block = p2p_wire::testkit::gloas_block::<Mainnet>(slot);
        block.message.parent_root = self.root;
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![[0x11; 48]; blobs].try_into().unwrap();
        bid.parent_block_hash = self.full;
        bid.block_hash = Root::left_padding_from(&slot.to_be_bytes());
        if is_empty {
            withhold(state, slot);
        } else {
            self.full = bid.block_hash;
        }
        self.root = block.message.tree_hash_root();
        state.chain.lock().unwrap().insert(slot, block);
    }
}

/// No peer gives a column of `slot`.
fn withhold(state: &State, slot: u64) {
    let columns = (0..NUMBER_OF_COLUMNS).map(|index| (slot, index));
    state.omit.lock().unwrap().extend(columns);
}

/// A node whose block backfill is complete, and its peers.
struct Node {
    state: Arc<State>,
    tip: Tip,
    sync: SyncLoop<Transport>,
    hold: ColumnHold,
    checkpoint: u64,
    _server: Connection,
    _dir: tempfile::TempDir,
}

impl Node {
    /// The chain has a FULL block with `blobs` blobs in each slot of the window up to `head`.
    async fn new(link: Link, checkpoint: u64, head: u64, blobs: usize, peers: Vec<Served>) -> Self {
        Self::with_empty(link, checkpoint, head, blobs, peers, &[]).await
    }

    /// As [`Self::new`], but the blocks in the slots of `empty` are EMPTY.
    async fn with_empty(
        link: Link,
        checkpoint: u64,
        head: u64,
        blobs: usize,
        peers: Vec<Served>,
        empty: &[u64],
    ) -> Self {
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
        let mut tip = Tip::default();
        for slot in checkpoint.max(1)..=head {
            tip.add(&state, slot, blobs, empty.contains(&slot));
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
            tip,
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

    /// The chain gets a FULL block in `slot`. It is the new head, and each peer has it.
    fn grow(&mut self, slot: u64) {
        self.tip.add(&self.state, slot, 1, false);
        for peer in self.state.served.lock().unwrap().iter_mut() {
            peer.last = slot;
        }
        self.sync.progress.send_modify(|report| {
            report.as_mut().expect("the loop has a report").head_slot = slot;
        });
    }

    /// The columns of `slot` that cl-chain got.
    fn imported(&self, slot: u64) -> usize {
        let imported = self.state.imported.lock().unwrap();
        imported.iter().filter(|(at, _)| *at == slot).count()
    }

    fn asked_columns(&self, slot: u64) -> bool {
        let requests = self.state.requests.lock().unwrap();
        requests
            .iter()
            .any(|seen| (seen.start..seen.start + seen.count).contains(&slot))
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

/// #2074: the bid of an EMPTY block has commitments, but nobody has a column of it.
#[tokio::test]
async fn an_empty_block_needs_no_columns() {
    // The first slot of the window, and two in a row.
    let empty = [CHECKPOINT, CHECKPOINT + 3, CHECKPOINT + 4];
    let head = CHECKPOINT + 7;
    let peers = vec![peer("a", head, head)];
    let mut node = Node::with_empty(v1_link(), CHECKPOINT, head, 1, peers, &empty).await;
    assert_eq!(node.round().await, Ok(()));
    let saved = node.saved().unwrap();
    assert_eq!(saved.earliest_available_slot, CHECKPOINT);
    for slot in CHECKPOINT..=head {
        assert!(saved.complete.contains(&slot), "slot {slot}");
        let is_full = !empty.contains(&slot);
        assert_eq!(node.asked_columns(slot), is_full, "slot {slot}");
        assert_eq!(node.imported(slot) > 0, is_full, "slot {slot}");
    }
}

#[tokio::test]
async fn a_full_block_waits_for_its_columns() {
    let slot = CHECKPOINT + 3;
    let head = CHECKPOINT + 7;
    let peers = vec![peer("a", head, head)];
    let mut node = Node::new(v1_link(), CHECKPOINT, head, 1, peers).await;
    withhold(&node.state, slot);
    assert_eq!(node.round().await, Err(NO_COLUMNS.into()));
    let saved = node.saved().unwrap();
    assert_eq!(saved.earliest_available_slot, slot + 1);
    assert!(!saved.complete.contains(&slot));
    node.state.omit.lock().unwrap().clear();
    assert_eq!(node.round().await, Ok(()));
    assert_eq!(node.saved().unwrap().earliest_available_slot, CHECKPOINT);
    assert!(node.imported(slot) > 0);
}

/// Only a child shows that a block is EMPTY. The saved progress of the wait is taken up after a restart.
#[tokio::test]
async fn the_newest_block_waits_for_its_columns_or_an_empty_proof() {
    let tip = CHECKPOINT + 5;
    for proof in [false, true] {
        let peers = vec![peer("a", tip, tip)];
        let mut node = Node::with_empty(v1_link(), CHECKPOINT, tip, 1, peers, &[tip]).await;
        for _ in 0..2 {
            assert_eq!(node.round().await, Err(NO_COLUMNS.into()));
            let saved = node.saved().unwrap();
            assert_eq!(saved.earliest_available_slot, tip + 1);
            assert!(!saved.complete.contains(&tip));
        }
        assert!(node.asked_columns(tip));
        if proof {
            node.hold = ColumnHold::default();
            node.grow(tip + 1);
        } else {
            node.state.omit.lock().unwrap().clear();
        }
        assert_eq!(node.round().await, Ok(()), "proof {proof}");
        let saved = node.saved().unwrap();
        assert_eq!(saved.earliest_available_slot, CHECKPOINT);
        assert!(saved.complete.contains(&tip));
        assert_eq!(node.imported(tip) == 0, proof);
    }
}
