//! The fetch of the sampling columns of each imported block: gossip first, then
//! `DataColumnSidecarsByRoot` for what is missing.
//!
//! # A job
//!
//! [`ColumnFetch::committed`] tells the fetcher of each block that the chain core committed. A
//! block whose bid has blob commitments gets one `ColumnJob`. A root that no committed block has
//! never gets one, so made-up roots cost nothing.
//!
//! `AwaitGossip -> ByRoot{attempt} -> Complete | GaveUp`, and after `GaveUp` the next round.
//!
//! - **`AwaitGossip`** lasts until the payload of the slot is due ([`until_payload_due`]). The
//!   builder sends the columns with the payload, so before that time no peer has them and a request
//!   only uses up a peer. A bad gossip column in this wait disconnects its sender and does not
//!   start a request. A block of an earlier slot does not wait.
//! - The wait is for gossip, so it is only for the columns that gossip can bring: those whose
//!   subnet cl-p2p subscribes ([`Fetcher::with_subscribed`]). A missing column without a
//!   subscription is asked for at once, alone. The other columns keep the wait. cl-chain tells
//!   cl-p2p the subnets of each sampling column, so in node mode no column is asked for early.
//!   A request in the wait does not end the round: its peers had no column, or were asked for
//!   other columns, so the attempts and the peers of the round count from the end of the wait.
//! - The wait ends when the builder is known to have sent the payload (#2158): gossip brought the
//!   envelope before the core could take it ([`ColumnFetch::released`]), or a gossip column of the
//!   block was dropped here before its check and before the commit of the block
//!   ([`MAX_LOST_ROOTS`] roots are remembered). Gossip does not bring such a column again, so the
//!   missing columns are asked for at once. A column that gossip brought and that is on its way to
//!   the store is not asked for.
//! - **`ByRoot`** asks one peer after the other for the columns still missing. A timeout, a short
//!   answer and a bad column all go to the next peer. A round ends after
//!   [`FetchLimits::max_attempts`] (3) peers that brought no new column. A peer that brought one
//!   uses no attempt, so a round sends at most 3 requests and one for each missing column.
//! - If no peer was asked (cl-p2p is overloaded, away, or has no peer with the columns), the same
//!   attempt is tried again after [`FetchLimits::retry_every`]. The bytes that cl-p2p has for
//!   columns can be in use for up to 10 s.
//! - Each job has one absolute deadline ([`FetchLimits::job_time`] after the gossip wait), so no job
//!   lives for ever. It has room for 10 s of overload and then three silent peers.
//!
//! # Rounds
//!
//! A job is one round. `GaveUp` ends the round and not the fetch: a block that is not final can
//! still be the head, so it gets a new job until it is complete or final. Between rounds it has no
//! job, so it holds no place and no answer.
//!
//! - The wait after a round is [`ROUND_WAIT`] (1 s), and it doubles up to [`MAX_ROUND_WAIT`] (64 s).
//! - A block that becomes the head waits at most [`ROUND_WAIT`] after its last round. One whose
//!   payload another block needs ([`ColumnFetch::needed`]) waits at most [`NEEDED_WAIT`].
//! - Each round leaves out the peers of the rounds before it. Once cl-p2p has no other peer, the
//!   list starts again: a peer can have the columns later.
//! - The result stays `GaveUp`, and the status Unavailable, until the block is complete.
//!
//! # What counts
//!
//! The columns wanted are the sampling columns the caller publishes **now**
//! ([`Inputs::sampling`], [`crate::da::sampling::sampling_columns`]). Custody columns are a subset
//! of that set. If the set grows during a job, the job wants the new columns too: each step reads the set
//! again, so no job ends as complete with the set of before. A block whose
//! fetch already ended is opened again when the set grows and a new column is missing: until
//! those columns are stored the block is not available. A grown set is never left at Available.
//!
//! A column counts once it is stored. What cl-p2p gives is unverified, so each check is here that
//! `RequestDataColumnsByRootResponseBody` (`network.proto`) leaves to the caller in Gloas:
//!
//! - the core verified its block, and its slot is the slot of that block;
//! - it has as many cells and proofs as the bid has commitments: at least one, or there is no job,
//!   and within the blob limit, which the core checked for the bid;
//! - cl-verify says that its KZG proofs are valid for the commitments of the bid.
//!
//! The header and the inclusion proof are of Fulu, and no Fulu block is imported. A gossip column
//! with no [`GossipColumn::source`] passed all of it already ([`ColumnFetch::gossip`]). A column
//! that names its publisher is checked here, and a bad one disconnects that peer. The gossipsub
//! verdict of that column was IGNORE already. It counts during a request too: the next
//! request leaves it out, and the last one ends the job at once. A copy from the peer is checked too,
//! but not stored.
//!
//! # The result
//!
//! The block is imported before its job starts, and nothing of it waits for the job.
//! [`ColumnFetch::results`] holds [`FetchResult`] for each block whose first round ended.
//! [`ColumnFetch::statuses`] holds the [`DaStatus`] of each known root, which is what
//! [`ColumnFetch::is_data_available`] reads. A block without commitments is `Complete` and
//! [`DaStatus::Available`] at once, and no request is sent. A column that comes after `GaveUp`
//! is stored too, and can still make the result `Complete` and the status Available. The watch
//! fires on each change, so a reader does not poll.
//!
//! # A full table
//!
//! At most [`FetchLimits::max_jobs`] jobs run. Past it a block can take the place of the job with
//! the most rounds, and of those the oldest slot: the head always, another block only if that job
//! has more rounds than it. So the block with the fewest rounds always gets a whole round. A block
//! without a place has the result `GaveUp` and tries again after its wait, and so does one that
//! lost its place.
//!
//! The head keeps its place. The job of a block that another one needs loses its place only if no
//! other job can. This holds for one round. A round that lost its place does not count: the next
//! wait is not longer for it.
//!
//! The table of blocks has [`FetchLimits::max_blocks`] records. A new block takes the record of a
//! block without a job, in this order, and of each the oldest one:
//!
//! 1. a complete block whose payload is verified ([`ColumnFetch::verified`]), or a final one;
//! 2. any other block: one between rounds, and a complete one, whose status its envelope still needs;
//! 3. the head, and a block that another one needs.
//!
//! A block that lost its record is not lost. The core tells the fetcher the block itself when it is
//! the new head or when another block needs it, from its fork choice store, and the fetcher adds it
//! again. The columns that are stored count at once.
//!
//! # Ahead of a batch
//!
//! In a range import each payload waited for a request that started only after the import of its
//! block, so the blocks of a batch went one round trip at a time (#2145). `ImportBatch` now names
//! the next blocks of its batch before the core has them ([`ColumnFetch::expected`]). For such a
//! block, whose payload is due, the sampling columns that are not stored are asked for at once. No
//! block is named past [`MAX_AHEAD_BLOCKS`], none that the fetcher knows, and none before finality
//! or the window.
//!
//! The block is not verified, so nothing of an answer is trusted: it is held as the bytes that
//! came. It is not checked, stored, confirmed to cl-p2p or counted against its peer, and the block
//! gets no status. When the core commits the block, its job takes the answers and the request
//! that is out, and checks them as the answers to its own requests: against the slot and the
//! commitments of the committed block. A block that is not committed after
//! [`FetchLimits::job_time`] is dropped with its bytes, and so is one at finality.
//!
//! A request ahead takes the room of an honest answer in [`MAX_AHEAD_BYTES`] before it goes out:
//! the columns that it names, with one cell and one proof for each blob of the block. Without that
//! room there is no request, so an answer of that size is never dropped here, and an answer with
//! more bytes is not honest. cl-p2p counts a column that no caller took against nobody.
//!
//! # One count of requests
//!
//! Each request that is out is one answer that can come: the request of a job, its second
//! request, and a request ahead. [`FetchLimits::max_jobs`] of them are out at most. A new job
//! takes the place of the latest request ahead, and then of a second request. A request ahead
//! that loses its place is not sent again, and the answers of its block that are here stay for
//! the commit.
//!
//! # A slow peer
//!
//! A peer that does not answer held a request for [`FetchLimits::request_time`]. When the request
//! is out for [`FetchLimits::hedge_after`], a second request for the same columns goes out beside
//! it, in the place of a request ahead if it must. Two kinds of blocks get one:
//!
//! - a block whose payload another block waits for ([`ColumnFetch::needed`]);
//! - a block near the head ([`Fetcher::with_near`]: at most [`NEAR_HEAD_SLOTS`] slots behind the
//!   wall clock), for a request after the wait for gossip (#2167). The payload attestation and
//!   the head need its data in its own slot, and no block waits for it before the next slot. A
//!   request in the wait for gossip gets no second one: before the payload is due, no peer must
//!   have the columns.
//!
//! cl-p2p does not ask a peer for a column that it is already asked for, so the second request is
//! for another peer. Each answer is checked as it comes, and the first that completes the block
//! ends both. A job has at most one second request at a time.
//!
//! When the first request ends and the block is not complete, the second one is the request of
//! the job from then on. The job asks for nothing, and does not end, while that answer is on its
//! way: cl-p2p would name no other peer for the same columns.
//!
//! # The requests of one block
//!
//! A second request is one of the requests of its round, and not one more. Each request that is
//! over and brought no new column uses an attempt: a first request, a second one, and a second one
//! that lost its place. A second request goes out only while the round has an attempt for it and
//! for the first request that is out. So one round of a block sends at most
//! [`FetchLimits::max_attempts`] (3) requests that bring no new column, with peers that have no
//! column and with peers that do not answer, and one more for each column that a request brought.
//! That holds near the head too: a block whose payload is withheld costs the requests of its
//! rounds as before, and only in less time.
//! Before the commit, a block that a batch names gets at most 3 requests ahead, one peer after the
//! other, each time it is named. A call that cl-p2p sent to no peer is not a request: it is tried
//! again after [`FetchLimits::retry_every`].
//!
//! # Finality and restart
//!
//! A job at or before the finalized slot ends without a result, as does one whose root the store
//! refuses as pruned. Jobs are only in memory. The core holds only its anchor after a restart, so
//! cl-sync sends the blocks after it again, and each job starts from the columns in the store.
//!
//! # The window
//!
//! Peers must serve the columns of the last `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` epochs and no
//! older ones ([`Fetcher::with_window`]). So `is_data_available` does not bind a block before that window
//! (`gloas/fork-choice.md`): it has no job, its status is [`DaStatus::Available`], and its envelope and
//! the EL decide about its payload. The fetch of a block that leaves the window ends in the same way. A
//! block of the window needs each sampling column, also without finality. Such a block has no
//! [`FetchResult`], unless it was complete before.
//!
//! # Links
//!
//! The columns of a block are stored with a link to the block with columns before it
//! ([`BlockLink`]), found through the blocks told before. Past a block that is neither told nor
//! stored the link is a gap, so the node never advertises a slot that it cannot serve.
//!
//! # Faults
//!
//! The block root fixes the bid. So a column that names another slot, or that has another number of
//! cells or proofs than the bid has commitments, proves a fault of its peer as an invalid KZG proof
//! does: the peer is disconnected ([`ColumnSource::invalid_kzg`]), and the column goes to the hook of
//! [`Fetcher::on_bad_column`]. A missing column, a timeout, or no verdict from cl-verify is no fault
//! of the peer. A column with no verdict does not count, and the block stays Pending while the job
//! runs. A bid without commitments has no columns, so each column of its block is bad.
//!
//! cl-p2p has 1 s to take a disconnect. Meanwhile the column holds no gossip write and no bytes, and an
//! answer with several bad columns disconnects its peer once. The sender of a bad gossip column counts as
//! a peer that the block asked, so the next request does not go to it, also if that call has no answer.
//!
//! cl-p2p picks the next peer by what each one sent. It counts a column only once the fetcher says
//! that it is valid ([`ColumnSource::confirm`]). So an answer that came is checked to its end, also
//! when its job ended, and its valid columns are stored. Each column that was asked for is checked,
//! also one that gossip brought in the meantime, so a peer that sent it does not miss it. The fetcher
//! stores the columns while it tells cl-p2p of them: a cl-p2p that is slow does not hold the block back.
//!
//! # Memory
//!
//! cl-chain's cgroup is `MemoryMax` 4 GiB ([`CHAIN_MEMORY_MAX`]), and the queues have
//! [`CHAIN_QUEUE_MEMORY`] of it. The fetcher's share of that, [`fetcher_memory`], is three caps:
//!
//! | What | Bound |
//! |---|---|
//! | One by-root answer, and the check that follows it | [`MAX_ANSWER_BYTES`] (16 MiB), cl-p2p's `MAX_COLUMN_REQUEST_BYTES`. A longer answer is cut while it comes ([`crate::da::source`]). |
//! | Those answers at once | [`FetchLimits::max_jobs`] (12), so 192 MiB. One [`AbortHandle`] per job: eviction, finality and completion abort its request. The check of an answer goes on after its job, for at most 4 answers (64 MiB). |
//! | Gossip column SSZ retained (the channel, the early buffer, the writes in flight) | [`RETAINED_COLUMN_BYTES`] (32 MiB). Past it [`ColumnFetch::gossip`] drops the column. |
//! | The answers for blocks ahead of a batch | [`MAX_AHEAD_BLOCKS`] (8) blocks and [`MAX_AHEAD_BYTES`] (16 MiB) of those 32 MiB, taken before each request for the size of an honest answer. Each request is one of the [`FetchLimits::max_jobs`] answers at once, and so is a second request for a slow peer. |
//! | Gossip writes in flight | [`MAX_GOSSIP_WRITES`] (2), and one write per `(root, index)`. Further columns stay in the channel (256), which is what pushes back on the sender. |
//! | Disconnect calls without an answer | One for each bad gossip column, and one for each by-root answer with a bad column, for at most 1 s. Each holds one peer ID and no column. A cl-p2p that does not answer brings no new column, so the channel (256) and the early buffer (128) limit them. |
//! | The block table | [`FetchLimits::max_blocks`] (256) records, each the bid's commitments and at most 64 peer IDs (about 1.2 MiB for all, not in [`fetcher_memory`]). |
//!
//! Sampling asks for 8 groups, not the 4 custody groups, one column per group here. Eight columns
//! of a configured network fit in one answer; the 16 MiB cap is unchanged, and it is what bounds
//! a supernode's 128 columns. Gossip brings the 8 columns too, because cl-p2p subscribes their
//! subnets: at 21 blobs a block that is about 352 kB a slot, against the 32 MiB that gossip columns
//! can hold, and the caps of the table are sized for the 128 columns of a supernode. cl-p2p has
//! room for four of these requests at once. The module docs of
//! [`crate::node`] have the sum with the other caps of node mode.
//!
//! Columns whose block is not known yet sit in an early buffer, inside the same byte cap: at most
//! 128 of them. A peer has at most a quarter of the places and of the bytes for columns that are not
//! checked yet, and past it drops its own oldest one. In a full buffer a new column drops the oldest one
//! of the peer that has the most. A column older than the job time, and a column whose slot is already
//! final, is dropped. An unknown root cannot hold the cap.
//!
//! [`ColumnFetch::register_metrics`] has the retained bytes as `da_gossip_column_retained_bytes`, and the
//! gossip columns that the fetch loses as `da_gossip_columns_dropped_total{reason}`:
//!
//! | `reason` | What is dropped |
//! |---|---|
//! | `budget` | A column that does not fit in the byte cap. |
//! | `queue` | A column past the channel, or after the end of the fetcher. |
//! | `early` | A column of the early buffer that makes room, or one that finds no room there. |
//! | `expired` | A column of the early buffer whose time is over, or whose slot is final. |
//! | `no_verdict` | A column that the fetch checks itself, and for which cl-verify has no verdict. |
//! | `store` | A column that the store does not take, for example past the disk budget. |
//!
//! A column that is not wanted, that is there already, that is bad, or whose block is final or orphaned at
//! its write, is not counted. Each reason but `expired` also gives a warning, at most one in a minute for
//! all of them.
//!
//! Past its cap the disk budget refuses the columns of each block that is not the head. The fetch warns of
//! that one time until finality moves, and `chain_disk_budget_refusals_total` counts the refusals.
//!
//! # What calls it
//!
//! The core ([`ChainCore::with_column_fetch`](crate::core::ChainCore::with_column_fetch)) tells it of
//! each block that it imports, of each new head, of each block that another one needs, and of each
//! verified payload.
//! [`ImportServer::with_column_fetch`](crate::import::service::ImportServer::with_column_fetch) tells it
//! of the blocks of `ImportBatch` for a core without that fetch. A block told twice changes nothing.
//! Gossip of a data column calls [`ColumnFetch::gossip`] ([`crate::gossip::dispatch`]): for a column
//! that is valid, and with its publisher for one that had no verdict in time. That one is checked here.

use crate::da::reconstruct::{Reconstruct, ReconstructMetrics, ReconstructOutcome, HALF_COLUMNS};
use crate::da::sampling::DaStatus;
use crate::da::source::{ColumnSource, Fetched};
use crate::persist::budget::Branch;
use crate::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{BlockLink, Column, ColumnWriter, Error as StoreError};
use consensus_types::gloas::{BeaconBlock, DataColumnSidecar, SignedBeaconBlock};
use consensus_types::primitives::{ColumnIndex, KZGCommitment, Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::verify::KzgCellProof;
use fork_choice::PAYLOAD_ATTESTATION_DUE_BPS;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric as _};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::ConstGauge;
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use ssz::Decode;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

/// Committed blocks, and gossip columns, that wait for the fetcher \[est\].
const QUEUE: usize = 256;

/// Gossip columns kept for a block that the fetcher does not know yet \[est\]: the column can pass
/// the block on its way from the core. At most this many, and at most [`RETAINED_COLUMN_BYTES`]
/// of them. When a new column needs the room, [`early_victim`] is dropped. A column older than the job
/// time, or whose slot is already final, is dropped.
const MAX_EARLY_COLUMNS: usize = 128;

/// Those of them from one peer that are not checked yet \[est\]: the sampling columns of 4 blocks with the
/// least custody (8 columns each). Past it, or past [`MAX_EARLY_PEER_BYTES`], the oldest column of that
/// peer is dropped.
const MAX_EARLY_PER_PEER: usize = MAX_EARLY_COLUMNS / 4;

/// The bytes of [`MAX_EARLY_PER_PEER`] \[est\].
const MAX_EARLY_PEER_BYTES: usize = RETAINED_COLUMN_BYTES / 4;

/// Slot in the fixed part of a Gloas `DataColumnSidecar`: `index`, two list offsets, then `slot`.
const SIDECAR_SLOT_AT: usize = 16;
const SIDECAR_FIXED_BYTES: usize = 56;

/// The slot of a Gloas sidecar, when `ssz` is long enough to be one. Short gossip bytes have none.
fn sidecar_slot(ssz: &[u8]) -> Option<Slot> {
    if ssz.len() < SIDECAR_FIXED_BYTES {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&ssz[SIDECAR_SLOT_AT..SIDECAR_SLOT_AT + 8]);
    Some(u64::from_le_bytes(bytes))
}

/// The index of a Gloas sidecar, when `ssz` is long enough to be one.
fn sidecar_index(ssz: &[u8]) -> Option<ColumnIndex> {
    let bytes = ssz.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// The next blocks of an `ImportBatch` whose columns are asked for before the core has them
/// \[est\]: each one is a request at once, within [`FetchLimits::max_jobs`].
pub const MAX_AHEAD_BLOCKS: usize = 8;

/// The most SSZ of the answers for those blocks, of [`RETAINED_COLUMN_BYTES`]: the other half
/// stays for gossip.
pub const MAX_AHEAD_BYTES: usize = RETAINED_COLUMN_BYTES / 2;

/// The most blocks without commitments between a block and the one its columns link to \[est\].
const MAX_LINK_WALK: usize = 64;

/// How many slots past a block with a pending link the link is settled \[est\]: longer than a job
/// takes ([`FetchLimits`]), so the columns of the block before it came by then or never will.
const PENDING_LINK_SLOTS: u64 = 8;

/// How much longer than cl-p2p the fetcher waits for an answer \[est\]: the answer of cl-p2p at the
/// end of its time names the silent peer, which the next attempt must leave out.
const ANSWER_GRACE: Duration = Duration::from_secs(1);

/// The wait after the first round of a block \[est\]. It doubles with each round.
pub const ROUND_WAIT: Duration = Duration::from_secs(1);

/// The longest wait between two rounds \[est\].
pub const MAX_ROUND_WAIT: Duration = Duration::from_secs(64);

/// The longest wait after a round of a block whose payload another block needs \[est\].
pub const NEEDED_WAIT: Duration = Duration::from_secs(8);

/// How often the fetcher looks at the window at least \[est\]: once in a slot.
const WINDOW_EVERY: Duration = Duration::from_secs(12);

/// Peers that the next request for a block leaves out \[est\]. Past it the first one is asked again.
const MAX_TRIED: usize = 64;

/// The wait after round number `rounds`.
fn round_wait(rounds: u32) -> Duration {
    let doubled = 2u32.saturating_pow(rounds.saturating_sub(1));
    ROUND_WAIT.saturating_mul(doubled).min(MAX_ROUND_WAIT)
}

/// The least time between two warnings of dropped gossip columns \[est\].
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The time cl-verify has for one column \[est\].
const VERIFY_TIME: Duration = Duration::from_secs(2);

/// The time cl-p2p has to take the confirmation of an answer, or the disconnect of a peer \[est\].
const CONFIRM_TIME: Duration = Duration::from_secs(1);

/// Checks that go on after the end of their job \[est\]. One more aborts the oldest.
const MAX_LATE_CHECKS: usize = 4;

/// The part of [`CHAIN_MEMORY_MAX`] for the states, fork choice and what the allocator keeps: 2,560 MiB,
/// the `warn` level of the memory alert. On Hoodi, with 1.74 million validators, cl-chain had 1,714 MiB
/// at the head and 2,174 MiB after a catch-up (#2114).
pub const CHAIN_STATE_MEMORY: usize = 2560 << 20;

/// The part of [`CHAIN_MEMORY_MAX`] for the caps of the queues: 1,536 MiB.
pub const CHAIN_QUEUE_MEMORY: usize = CHAIN_MEMORY_MAX - CHAIN_STATE_MEMORY;

/// `MemoryMax` of the cl-chain cgroup (`cl-node` units): 4 GiB. The unit has no `MemoryHigh`.
pub const CHAIN_MEMORY_MAX: usize = 4 << 30;

/// The most bytes of one by-root answer the fetcher holds. cl-p2p's `MAX_COLUMN_REQUEST_BYTES`
/// is the same 16 MiB: a request reserves no more, and [`ColumnSource::by_root`] cuts a longer answer.
pub const MAX_ANSWER_BYTES: usize = 16 << 20;

/// Gossip column SSZ the fetcher retains at once \[est\]: queued, waiting for a block, and writing.
pub const RETAINED_COLUMN_BYTES: usize = 32 << 20;

/// Gossip column writes in flight. The rest wait in the channel (256), which is what
/// pushes back on [`ColumnFetch::gossip`].
pub const MAX_GOSSIP_WRITES: usize = 2;

/// The bytes of one [`KZGCommitment`], measured once for [`fetcher_memory`].
const COMMITMENT_BYTES: usize = std::mem::size_of::<KZGCommitment>();

/// One KZG proof in a sidecar.
const PROOF_BYTES: usize = 48;

/// What the fetcher retains, at `limits`, with up to `commitments_per_block` bid commitments.
///
/// The three caps in the module docs. Sampling wants [`crate::da::sampling::SAMPLES_PER_SLOT`]
/// columns (8), not the 4 custody columns; those 8 still fit under [`MAX_ANSWER_BYTES`] on a
/// configured network, and the cap is what a supernode's answer is held to.
#[must_use]
pub fn fetcher_memory(limits: &FetchLimits, commitments_per_block: usize) -> FetcherMemory {
    let answers = limits.max_jobs.saturating_add(MAX_LATE_CHECKS);
    let by_root_answers = answers.saturating_mul(MAX_ANSWER_BYTES);
    let per_block = 32 + 32 + 8 + commitments_per_block.saturating_mul(COMMITMENT_BYTES);
    let blocks = limits.max_blocks.saturating_mul(per_block);
    let total = by_root_answers
        .saturating_add(RETAINED_COLUMN_BYTES)
        .saturating_add(blocks);
    FetcherMemory {
        by_root_answers,
        retained_columns: RETAINED_COLUMN_BYTES,
        blocks,
        total,
    }
}

/// The three parts of [`fetcher_memory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetcherMemory {
    /// [`FetchLimits::max_jobs`] answers of [`MAX_ANSWER_BYTES`], and 4 whose job ended.
    pub by_root_answers: usize,
    /// [`RETAINED_COLUMN_BYTES`].
    pub retained_columns: usize,
    /// The block table: roots, the slot, and the bid commitments.
    pub blocks: usize,
    /// The sum.
    pub total: usize,
}

/// Reserves `n` bytes of [`RETAINED_COLUMN_BYTES`]. `false` when they do not fit.
fn try_retain(retained: &AtomicUsize, n: usize) -> bool {
    if n == 0 || n > RETAINED_COLUMN_BYTES {
        return false;
    }
    let mut cur = retained.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(n) else {
            return false;
        };
        if next > RETAINED_COLUMN_BYTES {
            return false;
        }
        match retained.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(seen) => cur = seen,
        }
    }
}

fn release_bytes(retained: &AtomicUsize, n: usize) {
    if n != 0 {
        retained.fetch_sub(n, Ordering::Release);
    }
}

/// Why a gossip column is dropped: the `reason` label of `da_gossip_columns_dropped_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropReason {
    Budget,
    Queue,
    Early,
    Expired,
    NoVerdict,
    Store,
}

impl DropReason {
    const ALL: [Self; 6] = [
        Self::Budget,
        Self::Queue,
        Self::Early,
        Self::Expired,
        Self::NoVerdict,
        Self::Store,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Budget => "budget",
            Self::Queue => "queue",
            Self::Early => "early",
            Self::Expired => "expired",
            Self::NoVerdict => "no_verdict",
            Self::Store => "store",
        }
    }

    fn label(self) -> [(&'static str, &'static str); 1] {
        [("reason", self.name())]
    }
}

/// The most block roots of dropped gossip columns that are remembered \[est\]: some slots of blocks.
/// A peer that fills it with made-up roots only brings back the gossip wait of a block.
pub const MAX_LOST_ROOTS: usize = 64;

/// Counts the gossip columns that are dropped, and warns of them.
#[derive(Debug, Clone, Default)]
struct Drops {
    counts: Family<[(&'static str, &'static str); 1], Counter>,
    warned: Arc<Mutex<Warned>>,
    /// The blocks of the last columns that were dropped before their check, the oldest first.
    lost: Arc<Mutex<VecDeque<Root>>>,
}

#[derive(Debug, Default)]
struct Warned {
    /// When the last warning was.
    at: Option<Instant>,
    /// The columns dropped after it.
    since: u64,
}

impl Drops {
    /// [`Self::count`] for a column of block `root` that was not checked: gossip does not bring it
    /// again, so the job of that block does not wait for gossip.
    fn lose(&self, reason: DropReason, root: Root) {
        let mut lost = self.lost.lock().unwrap_or_else(PoisonError::into_inner);
        if !lost.contains(&root) {
            if lost.len() >= MAX_LOST_ROOTS {
                lost.pop_front();
            }
            lost.push_back(root);
        }
        drop(lost);
        self.count(reason);
    }

    /// `true` if a column of block `root` was dropped before its check.
    fn was_lost(&self, root: &Root) -> bool {
        let lost = self.lost.lock().unwrap_or_else(PoisonError::into_inner);
        lost.contains(root)
    }

    /// Counts one column. Returns the number in the warning, if there is one: the columns dropped since
    /// the last warning. An expired column is usual (its block never came), so it gives none.
    fn count(&self, reason: DropReason) -> Option<u64> {
        self.counts.get_or_create(&reason.label()).inc();
        if reason == DropReason::Expired {
            return None;
        }
        let dropped = {
            let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
            warned.since += 1;
            let now = Instant::now();
            if warned.at.is_some_and(|at| now < at + WARN_EVERY) {
                return None;
            }
            warned.at = Some(now);
            std::mem::take(&mut warned.since)
        };
        let last = reason.name();
        tracing::warn!(last, dropped, "gossip columns are dropped");
        Some(dropped)
    }

    /// Counts one column with no warning of its own. The next warning has it in its number.
    fn count_only(&self, reason: DropReason) {
        self.counts.get_or_create(&reason.label()).inc();
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        warned.since += 1;
    }

    /// Registers the counter in `registry`, with each reason at 0.
    fn register(&self, registry: &mut Registry) {
        for reason in DropReason::ALL {
            drop(self.counts.get_or_create(&reason.label()));
        }
        registry.register(
            "da_gossip_columns_dropped",
            "Gossip columns that the column fetch lost, by reason",
            self.counts.clone(),
        );
    }
}

/// `da_gossip_column_retained_bytes`, read at each scrape.
#[derive(Debug)]
struct RetainedBytes(Arc<AtomicUsize>);

impl Collector for RetainedBytes {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        let bytes = self.0.load(Ordering::Acquire) as u64;
        ConstGauge::new(bytes).encode(encoder.encode_descriptor(
            "da_gossip_column_retained_bytes",
            "Bytes of the gossip columns that the column fetch holds",
            None,
            MetricType::Gauge,
        )?)
    }
}

/// Drops the in-flight mark of one gossip write.
struct WriteSlot {
    columns: Arc<Mutex<HashSet<(Root, ColumnIndex)>>>,
    key: (Root, ColumnIndex),
}

impl Drop for WriteSlot {
    fn drop(&mut self) {
        self.columns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Gives back the retained bytes of one gossip column, or of one answer that came ahead of its block.
#[derive(Debug)]
struct HeldBytes {
    retained: Arc<AtomicUsize>,
    n: usize,
}

impl Drop for HeldBytes {
    fn drop(&mut self) {
        release_bytes(&self.retained, self.n);
        self.n = 0;
    }
}

/// The bounds of the fetcher.
#[derive(Debug, Clone, Copy)]
pub struct FetchLimits {
    /// Jobs at once \[est\].
    pub max_jobs: usize,
    /// Blocks remembered, for their results and their links \[est\].
    pub max_blocks: usize,
    /// Peers without a new column in one round.
    pub max_attempts: usize,
    /// The time of one request: `RESP_TIMEOUT`.
    pub request_time: Duration,
    /// The time of a job after its gossip wait \[est\]: 12 s of retries, and 3 attempts of 11 s.
    pub job_time: Duration,
    /// The wait before an attempt that asked no peer is tried again \[est\].
    pub retry_every: Duration,
    /// Blocks whose columns are asked for before the core has them \[est\].
    pub max_ahead: usize,
    /// How long the request of a block that another one needs, or of a block near the head, is out
    /// before a second peer is asked \[est\].
    pub hedge_after: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_jobs: 12,
            max_blocks: 256,
            max_attempts: 3,
            request_time: Duration::from_secs(10),
            job_time: Duration::from_secs(45),
            retry_every: Duration::from_millis(500),
            max_ahead: MAX_AHEAD_BLOCKS,
            hedge_after: Duration::from_secs(1),
        }
    }
}

/// The time from `now_ms` until the payload of `slot` is due: `PAYLOAD_ATTESTATION_DUE_BPS` of the
/// slot, when the PTC votes on the payload and its data. Zero once it is past.
#[must_use]
pub fn until_payload_due(genesis_ms: u64, slot_ms: u64, slot: Slot, now_ms: u64) -> Duration {
    let due = slot_ms.saturating_mul(PAYLOAD_ATTESTATION_DUE_BPS) / 10_000;
    let start = genesis_ms.saturating_add(slot.saturating_mul(slot_ms));
    Duration::from_millis(start.saturating_add(due).saturating_sub(now_ms))
}

/// How many slots behind the slot of the wall clock a block is still near the head \[est\]. The
/// core has the same rule for an early envelope
/// ([`MAX_EARLY_AGE_SLOTS`](crate::core::MAX_EARLY_AGE_SLOTS) is this number).
pub const NEAR_HEAD_SLOTS: u64 = 2;

/// `true` if `slot` is at most [`NEAR_HEAD_SLOTS`] behind the slot of the wall clock at `now_ms`.
/// Before genesis each slot is.
#[must_use]
pub fn is_near_head(genesis_ms: u64, slot_ms: u64, slot: Slot, now_ms: u64) -> bool {
    let wall = now_ms.saturating_sub(genesis_ms) / slot_ms.max(1);
    slot.saturating_add(NEAR_HEAD_SLOTS) >= wall
}

/// The requests by root for the columns or for the envelope of a block near the head, for the one
/// log line of their end (#2167). It names no peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Requests {
    why: &'static str,
    first: Instant,
    count: u32,
    /// The id of the last second request.
    second: Option<u64>,
    /// The last answer that brought something was the one to `second`, and when it came.
    by_second: bool,
    answered: Option<Instant>,
    /// What the line said, once it is written.
    pub(crate) told: Option<Ended>,
}

/// What the log line of [`Requests::end`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    pub why: &'static str,
    pub found: bool,
    pub ms: u64,
    pub requests: u32,
    pub by_second: bool,
}

impl Requests {
    /// The first request went out at `now`, for `why`.
    pub(crate) fn first(why: &'static str, now: Instant) -> Self {
        let (second, by_second, answered, told) = (None, false, None, None);
        Self {
            why,
            first: now,
            count: 1,
            second,
            by_second,
            answered,
            told,
        }
    }

    /// One more request went out. `second` is the id of a second request.
    pub(crate) fn again(&mut self, second: Option<u64>) {
        self.count = self.count.saturating_add(1);
        self.second = second.or(self.second);
    }

    /// The answer to the request `id` brought something at `now`.
    pub(crate) fn brought(&mut self, id: u64, now: Instant) {
        (self.by_second, self.answered) = (self.second == Some(id), Some(now));
    }

    /// Writes the line of `what` (`columns` or `envelope`) of block `root`, once. `found` says that
    /// the columns are checked and stored, or that the core has a verdict on the payload of the
    /// envelope: not only that an answer came. The time is from the first request to the last
    /// answer that brought something, or to `now` without one. Then the number of requests, and if
    /// a second peer brought what was found.
    pub(crate) fn end(
        &mut self,
        (what, root, slot): (&'static str, Root, Slot),
        found: bool,
        now: Instant,
    ) -> Option<Ended> {
        if self.told.is_some() {
            return None;
        }
        let end = self.answered.filter(|_| found).unwrap_or(now);
        let ms = end.saturating_duration_since(self.first).as_millis();
        let ms = u64::try_from(ms).unwrap_or(u64::MAX);
        let (why, requests, by_second) = (self.why, self.count, found && self.by_second);
        tracing::info!(
            %root, slot, what, why, found, ms, requests, by_second,
            "a fetch by root for a block near the head ended"
        );
        self.told = Some(Ended {
            why,
            found,
            ms,
            requests,
            by_second,
        });
        self.told
    }
}

/// The gossip wait of a block of a slot, from now.
pub type GossipWait = Arc<dyn Fn(Slot) -> Duration + Send + Sync>;

/// The first slot whose columns peers must serve, by the clock of now.
pub type Window = Arc<dyn Fn() -> Slot + Send + Sync>;

/// `true` if a block of this slot is near the head, by the clock of now ([`is_near_head`]).
pub type Near = Arc<dyn Fn(Slot) -> bool + Send + Sync>;

/// What the fetcher follows of the node.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// The sampling columns cl-chain publishes ([`crate::da::sampling::sampling_columns`]).
    /// Custody columns are a subset. While it is empty no job ends as complete.
    pub sampling: watch::Receiver<BTreeSet<ColumnIndex>>,
    /// The root of the head.
    pub head: watch::Receiver<Option<Root>>,
    /// The finalized slot.
    pub finalized: watch::Receiver<Slot>,
}

/// How the fetch of a block ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchResult {
    /// Each sampling column of the block is stored.
    Complete,
    /// Some did not come yet. This says nothing about the block, and the next round can end as
    /// [`Self::Complete`].
    GaveUp,
}

/// The results, by block root.
pub type FetchResults = HashMap<Root, FetchResult>;

/// A column that the peer `peer` sent, and that is proven bad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadColumn {
    /// The libp2p peer ID, base58.
    pub peer: String,
    /// The block it was asked for.
    pub block_root: Root,
    /// The column index, when the sidecar decoded.
    pub index: ColumnIndex,
    /// Why, for the log.
    pub why: String,
}

/// A committed block, as far as the fetcher needs it.
#[derive(Debug, Clone)]
pub struct CommittedBlock {
    /// `hash_tree_root(block)`.
    pub root: Root,
    /// `block.parent_root`.
    pub parent: Root,
    /// `block.slot`.
    pub slot: Slot,
    /// `bid.blob_kzg_commitments`.
    pub commitments: Arc<[KZGCommitment]>,
}

impl CommittedBlock {
    /// The block `block`, whose root is `root`.
    #[must_use]
    pub fn new<E: EthSpec>(root: Root, block: &SignedBeaconBlock<E>) -> Self {
        Self::of(root, &block.message)
    }

    /// The block `block` of the fork choice store, whose root is `root`.
    #[must_use]
    pub fn of<E: EthSpec>(root: Root, block: &BeaconBlock<E>) -> Self {
        let bid = &block.body.signed_execution_payload_bid.message;
        Self {
            root,
            parent: block.parent_root,
            slot: block.slot,
            commitments: bid.blob_kzg_commitments.iter().copied().collect(),
        }
    }
}

/// A column from gossip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipColumn {
    /// `sidecar.beacon_block_root`.
    pub block_root: Root,
    /// `sidecar.index`.
    pub index: ColumnIndex,
    /// The SSZ of the sidecar.
    pub ssz: Vec<u8>,
    /// The peer that published it, when this column still has to be checked.
    /// `None` means the checks already passed.
    pub source: Option<String>,
}

/// The status of each block the fetcher knows, by root.
pub type DaStatuses = HashMap<Root, DaStatus>;

/// One gossip column kept until its block is known, or until a write slot is free.
#[derive(Debug)]
struct EarlyColumn {
    column: GossipColumn,
    /// When it was buffered. Compared with [`FetchLimits::job_time`].
    at: Instant,
    /// Slot from the sidecar, when the bytes are long enough to carry one.
    slot: Option<Slot>,
}

type EarlyColumns = Arc<Mutex<VecDeque<EarlyColumn>>>;

fn early_bytes(early: &VecDeque<EarlyColumn>) -> usize {
    early
        .iter()
        .fold(0, |sum, entry| sum.saturating_add(entry.column.ssz.len()))
}

/// The column of `early` that leaves for `new`: the oldest one of the peer that has the most, measured by
/// `size` with `new` in it. So a peer does not push out the columns of a peer that has fewer. If the peer of
/// `new` has as many as another one, the column of the other one leaves: many peers with one column each
/// cannot keep `new` out. `None` if `new` must not come in. A column that is checked already leaves only for
/// another one like it.
fn early_victim(
    early: &VecDeque<EarlyColumn>,
    new: &GossipColumn,
    size: fn(&GossipColumn) -> usize,
) -> Option<usize> {
    let mut held: HashMap<&str, usize> = HashMap::new();
    for column in early.iter().map(|entry| &entry.column).chain([new]) {
        if let Some(peer) = column.source.as_deref() {
            *held.entry(peer).or_default() += size(column);
        }
    }
    let Some(most) = held.values().copied().max() else {
        return (!early.is_empty()).then_some(0);
    };
    let own = new.source.as_deref();
    let oldest = |of_own: bool| {
        early.iter().position(|entry| {
            let peer = entry.column.source.as_deref();
            (peer == own) == of_own && peer.is_some_and(|peer| held.get(peer) == Some(&most))
        })
    };
    oldest(false).or_else(|| oldest(true))
}

/// What the core tells of a block, apart from its import.
#[derive(Debug)]
enum Told {
    /// Another block builds on its payload.
    Needed(CommittedBlock),
    /// The builder sent its payload: gossip brought the envelope before the core could take it.
    Released(CommittedBlock),
    /// Its payload is verified.
    Verified(Root),
    /// The core does not have it yet: it is one of the next blocks of an `ImportBatch`.
    Expected(CommittedBlock),
}

/// The fetcher, for the rest of cl-chain. The fetcher ends with the last clone.
#[derive(Debug, Clone)]
pub struct ColumnFetch {
    blocks: mpsc::Sender<CommittedBlock>,
    columns: mpsc::Sender<GossipColumn>,
    told: mpsc::Sender<Told>,
    results: watch::Receiver<FetchResults>,
    statuses: watch::Receiver<DaStatuses>,
    retained: Arc<AtomicUsize>,
    early: EarlyColumns,
    drops: Drops,
    /// `da_jobs_gave_up_total`: blocks whose result became `GaveUp`.
    gave_up: Counter,
    reconstruct_metrics: ReconstructMetrics,
    #[cfg(test)]
    writes: Arc<AtomicUsize>,
}

impl ColumnFetch {
    /// The core committed `block`. A block told before changes nothing. Never waits: past the
    /// queue the block gets no job.
    pub fn committed(&self, block: CommittedBlock) {
        let slot = block.slot;
        if let Err(e) = self.blocks.try_send(block) {
            tracing::warn!(slot, error = %e, "no column fetch for a block");
        }
    }

    /// Another block builds on the payload of `block`, so its columns do not wait for the whole time
    /// between rounds, and its next round keeps its place. A block that the fetcher does not know is
    /// added. Changes nothing for one that misses no column. Never waits: past the queue it is
    /// dropped.
    pub fn needed(&self, block: CommittedBlock) {
        let _ = self.told.try_send(Told::Needed(block));
    }

    /// The builder sent the payload of `block`: gossip brought its envelope before the core could take
    /// it. So the columns are out too, and gossip does not bring again what the node missed: the job
    /// of the block ends its wait for gossip, and asks for the missing columns now. A block that the
    /// fetcher does not know is added. Never waits: past the queue it is dropped, and the job keeps
    /// its wait.
    pub fn released(&self, block: CommittedBlock) {
        let _ = self.told.try_send(Told::Released(block));
    }

    /// `block` is one of the next blocks of an `ImportBatch`, and the core does not have it yet. Its
    /// columns are asked for now (see the module docs, "Ahead of a batch"). `block.root` must be the
    /// root of the block that `block.commitments` are of. Never waits: past the queue it is dropped,
    /// and the block gets its columns after its import.
    pub fn expected(&self, block: CommittedBlock) {
        let _ = self.told.try_send(Told::Expected(block));
    }

    /// The payload of block `root` is verified, so nothing waits for the status of the block. Never
    /// waits: past the queue it is dropped, and the block only keeps its record for longer.
    pub fn verified(&self, root: Root) {
        let _ = self.told.try_send(Told::Verified(root));
    }

    /// Gossip brought `column`. [`GossipColumn::source`] `None` means the checks already passed.
    /// A named source is checked before the column is stored: a bad column disconnects that peer,
    /// and the gossipsub verdict was IGNORE already. Never waits: past the queue, or past
    /// [`RETAINED_COLUMN_BYTES`], it is dropped. Early columns are dropped when this column needs their
    /// bytes, first those of the peer that has the most. A second copy of a column already being written is
    /// dropped once the fetcher reads it.
    pub fn gossip(&self, column: GossipColumn) {
        let (n, root) = (column.ssz.len(), column.block_root);
        self.evict_early_for(&column);
        if !try_retain(&self.retained, n) {
            self.drops.lose(DropReason::Budget, root);
            return;
        }
        if self.columns.try_send(column).is_err() {
            release_bytes(&self.retained, n);
            self.drops.lose(DropReason::Queue, root);
        }
    }

    /// Drops early columns ([`early_victim`]) until `column` fits in [`RETAINED_COLUMN_BYTES`].
    fn evict_early_for(&self, column: &GossipColumn) {
        let n = column.ssz.len();
        if n == 0 || n > RETAINED_COLUMN_BYTES {
            return;
        }
        let mut early = self.early.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let held = self.retained.load(Ordering::Acquire);
            if held.saturating_add(n) <= RETAINED_COLUMN_BYTES {
                return;
            }
            let victim = early_victim(&early, column, |column| column.ssz.len());
            let Some(old) = victim.and_then(|at| early.remove(at)) else {
                return;
            };
            release_bytes(&self.retained, old.column.ssz.len());
            self.drops.lose(DropReason::Early, old.column.block_root);
        }
    }

    /// The result of each block whose first round ended.
    #[must_use]
    pub fn results(&self) -> watch::Receiver<FetchResults> {
        self.results.clone()
    }

    /// The data-availability status of each known root. The watch fires on each change.
    #[must_use]
    pub fn statuses(&self) -> watch::Receiver<DaStatuses> {
        self.statuses.clone()
    }

    /// The status of `root`. A root the fetcher does not know is [`DaStatus::Pending`].
    #[must_use]
    pub fn is_data_available(&self, root: Root) -> DaStatus {
        self.statuses
            .borrow()
            .get(&root)
            .copied()
            .unwrap_or(DaStatus::Pending)
    }

    /// How many gossip writes have been started. Tests use it to see the cap.
    #[cfg(test)]
    fn gossip_writes_started(&self) -> usize {
        self.writes.load(Ordering::Relaxed)
    }

    /// Registers `da_jobs_gave_up_total`, `da_gossip_columns_dropped_total{reason}` and
    /// `da_gossip_column_retained_bytes` in `registry`.
    pub fn register_metrics(&self, registry: &mut Registry) {
        registry.register(
            "da_jobs_gave_up",
            "Blocks whose first column fetch round ended with a sampling column still missing",
            self.gave_up.clone(),
        );
        self.drops.register(registry);
        registry.register_collector(Box::new(RetainedBytes(Arc::clone(&self.retained))));
        registry.register(
            "da_reconstruct_queued",
            "Reconstruction jobs admitted and not yet running",
            self.reconstruct_metrics.queued_gauge(),
        );
        registry.register(
            "da_reconstruct_running",
            "Reconstruction jobs that run now",
            self.reconstruct_metrics.running_gauge(),
        );
        registry.register(
            "da_reconstruct_refused",
            "Reconstruction jobs refused because the pending cap or the memory cap was full",
            self.reconstruct_metrics.refused_counter(),
        );
        registry.register(
            "da_reconstruct_duration_seconds",
            "Seconds of one reconstruction job, from start to finish",
            self.reconstruct_metrics.duration_histogram(),
        );
    }

    /// How many blocks got the result `GaveUp`. A later round does not count again.
    #[must_use]
    pub fn gave_up_total(&self) -> u64 {
        self.gave_up.get()
    }
}

/// Fork choice's binary availability. Only [`DaStatus::Available`] is available.
/// Pending and Unavailable are not, including a root the fetcher does not know.
pub(crate) fn availability_of(status: DaStatus) -> fork_choice::DataAvailability {
    match status {
        DaStatus::Available => fork_choice::DataAvailability::Available,
        DaStatus::Pending | DaStatus::Unavailable => fork_choice::DataAvailability::Unavailable,
    }
}

impl fork_choice::DataAvailabilityCheck for ColumnFetch {
    fn is_data_available(&self, beacon_block_root: Root) -> fork_choice::DataAvailability {
        availability_of(ColumnFetch::is_data_available(self, beacon_block_root))
    }
}

/// Whether [`Fetcher::on_gossip`] starts a write for a column.
enum Admit {
    Write,
    Duplicate,
    Full,
}

/// Where a job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Gossip has until then.
    AwaitGossip(Instant),
    /// The request of an attempt, or the check of its answer, runs.
    ByRoot,
    /// No peer was asked: the attempt is tried again then.
    Retry(Instant),
}

/// One round of the fetch of a block.
#[derive(Debug)]
struct ColumnJob {
    /// Tells this job from an earlier one of the same block.
    id: u64,
    deadline: Instant,
    /// Requests of this round that brought no new column and are over: the first ones, and the
    /// second ones.
    attempts: usize,
    /// Peers of this round.
    asked: usize,
    phase: Phase,
    /// The request or the check in flight.
    task: Option<AbortHandle>,
    /// `task` is the check of an answer. It goes on when the job ends, and a request does not.
    checks: bool,
    /// The last request was sent in the gossip wait, for columns that gossip cannot bring.
    asked_early: bool,
    /// The peers of the requests in that wait. They are asked again after it.
    early: Vec<String>,
    /// When the last request went out.
    asked_at: Instant,
    /// That request has its second peer, or has no place for one.
    hedged: bool,
    /// The request to a second peer, or the check of its answer.
    spare: Option<Spare>,
}

/// A second request of a job, which is out together with the first one.
#[derive(Debug)]
struct Spare {
    /// Tells its answer from the one of the first request.
    id: u64,
    task: AbortHandle,
    /// `task` is the check of the answer.
    checks: bool,
    /// When the request went.
    at: Instant,
}

/// The fetch for a block that the core does not have yet (see the module docs, "Ahead of a batch").
#[derive(Debug)]
struct Ahead {
    slot: Slot,
    /// The id of its requests. The job of the block takes it with a request that is out.
    id: u64,
    /// The sampling columns that were not stored when the block was told.
    wanted: BTreeSet<ColumnIndex>,
    /// The blobs that the block of the batch names: the size of an honest answer.
    blobs: usize,
    /// The request that is out, when it went, and the room of its answer in the retained count.
    task: Option<(AbortHandle, Instant, HeldBytes)>,
    /// The answers as they came, each with the room that its request took. Nothing of them is
    /// checked.
    held: Vec<(Fetched, HeldBytes)>,
    /// The columns that those answers name.
    named: BTreeSet<ColumnIndex>,
    /// The peers that answered.
    tried: Vec<String>,
    /// No further request: no peer is left, an answer has no room, or a committed block took the
    /// place of its request.
    over: bool,
    /// Its end, if the core does not commit the block.
    until: Instant,
}

impl Drop for Ahead {
    fn drop(&mut self) {
        if let Some((task, ..)) = &self.task {
            task.abort();
        }
    }
}

/// The stored columns of a block. The check of an answer reads it too, to skip a column that gossip
/// brought meanwhile.
#[derive(Debug, Clone)]
struct Have(Arc<Mutex<BTreeSet<ColumnIndex>>>);

impl Have {
    fn with<T>(&self, read: impl FnOnce(&mut BTreeSet<ColumnIndex>) -> T) -> T {
        read(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn missing(&self, wanted: &BTreeSet<ColumnIndex>) -> BTreeSet<ColumnIndex> {
        self.with(|have| wanted.difference(have).copied().collect())
    }
}

/// A block that the fetcher was told of.
#[derive(Debug)]
struct Block {
    parent: Root,
    slot: Slot,
    commitments: Arc<[KZGCommitment]>,
    /// The columns stored.
    have: Have,
    job: Option<ColumnJob>,
    /// No job starts again: the block is complete, final, pruned or before the window.
    closed: bool,
    /// Its payload is verified.
    verified: bool,
    /// Another block needs its payload, until the end of the next whole round.
    needed: bool,
    /// When the payload is due, from which time peers have the columns.
    due: Instant,
    /// The builder sent the payload ([`ColumnFetch::released`]), or a gossip column of the block was
    /// dropped before its check: no wait for gossip.
    released: bool,
    /// Its requests by root, if the block was near the head at the first one.
    requests: Option<Requests>,
    /// Rounds that ended without each column.
    rounds: u32,
    /// The end of the last of them.
    ended: Option<Instant>,
    /// The start of the next round. `None` while a job runs, and for a closed block.
    again: Option<Instant>,
    /// The peers asked, in this round and before, and the senders of bad gossip columns, the oldest first.
    tried: VecDeque<String>,
}

impl Block {
    /// No later round.
    fn close(&mut self) {
        self.closed = true;
        self.needed = false;
        self.again = None;
        self.tried.clear();
    }

    /// The next requests leave out `peer`.
    fn leave_out(&mut self, peer: String) {
        if self.tried.contains(&peer) {
            return;
        }
        if self.tried.len() >= MAX_TRIED {
            self.tried.pop_front();
        }
        self.tried.push_back(peer);
    }

    /// `true` between rounds, and while the block waits for a place.
    fn is_idle(&self) -> bool {
        self.job.is_none() && !self.closed
    }

    /// When the request that is out gets a second peer, `after` it went: while another block needs
    /// the payload of this one, or while the block is near the head (`near`) and the request did
    /// not go out in the wait for gossip. Once for a request, and only while the round has an
    /// attempt for each of the two requests (`max_attempts`). So a second request is one of the
    /// requests of the round, and not one more.
    fn hedge_at(&self, after: Duration, max_attempts: usize, near: &Near) -> Option<Instant> {
        let job = self.job.as_ref()?;
        let waits = job.phase == Phase::ByRoot && !job.checks && job.task.is_some();
        let has_attempts = job.attempts.saturating_add(2) <= max_attempts;
        let is_open = waits && has_attempts && !job.hedged && job.spare.is_none();
        let hurries = is_open && (self.needed || (!job.asked_early && near(self.slot)));
        hurries.then(|| job.asked_at + after)
    }
}

/// What a task of the fetcher brings back for a block.
enum Done {
    /// The answer to the request of this job; `None` if cl-p2p itself was silent.
    Answer(Root, u64, BTreeSet<ColumnIndex>, Option<Fetched>),
    /// The columns stored, for the attempt of this job, or `None` for a gossip column.
    Stored(Root, Option<u64>, Vec<ColumnIndex>, Option<StoreError>),
    /// This peer sent a bad gossip column.
    BadGossip(Root, String),
    /// The disconnect of that peer ended. Ask another peer unless a ByRoot request is already in flight.
    Disconnected(Root),
    /// Reconstruction of `root` ended.
    Reconstructed(Root, ReconstructOutcome),
}

/// The columns of `missing` that gossip cannot bring: those without a subscription. None without
/// `subscribed`, because gossip can then bring each column.
fn beyond_gossip(
    subscribed: Option<&watch::Receiver<BTreeSet<ColumnIndex>>>,
    missing: BTreeSet<ColumnIndex>,
) -> BTreeSet<ColumnIndex> {
    let Some(subscribed) = subscribed else {
        return BTreeSet::new();
    };
    let subscribed = subscribed.borrow();
    missing
        .into_iter()
        .filter(|column| !subscribed.contains(column))
        .collect()
}

/// Ends when `subscribed` changes. It never ends without one, or once its sender is gone.
async fn subscriptions_changed(subscribed: &mut Option<watch::Receiver<BTreeSet<ColumnIndex>>>) {
    let changed = match subscribed {
        Some(subscribed) => subscribed.changed().await.is_ok(),
        None => false,
    };
    if !changed {
        std::future::pending::<()>().await;
    }
}

/// The task that owns every job and the clock.
pub struct Fetcher<E: EthSpec, S, V> {
    source: Arc<S>,
    verifier: Arc<V>,
    store: Arc<ColumnWriter>,
    inputs: Inputs,
    gossip_wait: GossipWait,
    /// The columns that gossip can bring. `None`: each one.
    subscribed: Option<watch::Receiver<BTreeSet<ColumnIndex>>>,
    window: Window,
    /// The slots of the blocks near the head. Without [`Self::with_near`]: none.
    near: Near,
    /// What `window` gave at the last look.
    window_from: Slot,
    limits: FetchLimits,
    on_bad_column: Arc<dyn Fn(BadColumn) + Send + Sync>,
    blocks: HashMap<Root, Block>,
    /// The blocks that the core does not have yet, at most [`FetchLimits::max_ahead`].
    ahead: HashMap<Root, Ahead>,
    early: EarlyColumns,
    tasks: JoinSet<Done>,
    /// The checks whose job ended, the oldest first.
    late: VecDeque<AbortHandle>,
    next_job: u64,
    results: watch::Sender<FetchResults>,
    statuses: watch::Sender<DaStatuses>,
    retained: Arc<AtomicUsize>,
    /// `(root, index)` of a gossip column whose write has not finished.
    writing: Arc<Mutex<HashSet<(Root, ColumnIndex)>>>,
    drops: Drops,
    /// The warning that the disk budget refuses columns is given, for this finality.
    warned_budget: bool,
    gave_up: Counter,
    reconstruct: Option<Arc<Reconstruct<E>>>,
    reconstruct_waiting: HashSet<Root>,
    reconstruct_metrics: ReconstructMetrics,
    publisher: Option<crate::gossip::publish::Publisher>,
    #[cfg(test)]
    hold_writes: Option<watch::Receiver<bool>>,
    #[cfg(test)]
    writes: Arc<AtomicUsize>,
    _spec: PhantomData<fn() -> E>,
}

impl<E, S, V> Fetcher<E, S, V>
where
    E: EthSpec,
    S: ColumnSource + 'static,
    V: KzgVerifier + 'static,
{
    /// A fetcher that asks `source`, checks with `verifier` and writes to `store`.
    #[must_use]
    pub fn new(
        source: Arc<S>,
        verifier: Arc<V>,
        store: Arc<ColumnWriter>,
        inputs: Inputs,
        gossip_wait: GossipWait,
    ) -> Self {
        Self {
            source,
            verifier,
            store,
            inputs,
            gossip_wait,
            subscribed: None,
            window: Arc::new(|| 0),
            near: Arc::new(|_| false),
            window_from: 0,
            limits: FetchLimits::default(),
            on_bad_column: Arc::new(|bad| tracing::warn!(?bad, "a peer sent a bad column")),
            blocks: HashMap::new(),
            ahead: HashMap::new(),
            early: Arc::new(Mutex::new(VecDeque::new())),
            tasks: JoinSet::new(),
            late: VecDeque::new(),
            next_job: 0,
            results: watch::channel(FetchResults::new()).0,
            statuses: watch::channel(DaStatuses::new()).0,
            retained: Arc::new(AtomicUsize::new(0)),
            writing: Arc::new(Mutex::new(HashSet::new())),
            drops: Drops::default(),
            warned_budget: false,
            gave_up: Counter::default(),
            reconstruct: None,
            reconstruct_waiting: HashSet::new(),
            reconstruct_metrics: ReconstructMetrics::default(),
            publisher: None,
            #[cfg(test)]
            hold_writes: None,
            #[cfg(test)]
            writes: Arc::new(AtomicUsize::new(0)),
            _spec: PhantomData,
        }
    }

    /// The same fetcher under `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: FetchLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The same fetcher, which knows the columns that gossip can bring: those whose subnet cl-p2p is
    /// told to subscribe. A missing sampling column that is not one of them does not wait for gossip
    /// (see the module docs). Without it gossip can bring each column.
    #[must_use]
    pub fn with_subscribed(mut self, subscribed: watch::Receiver<BTreeSet<ColumnIndex>>) -> Self {
        self.subscribed = Some(subscribed);
        self
    }

    /// The same fetcher, which asks for no column of a slot before the one that `window` gives (see the
    /// module docs). Without it each slot is in the window.
    #[must_use]
    pub fn with_window(mut self, window: Window) -> Self {
        self.window = window;
        self
    }

    /// The same fetcher, which knows the blocks near the head: `near` is `true` for their slots
    /// ([`is_near_head`]). The request of such a block gets a second peer with no block that waits
    /// for its payload (see the module docs, "A slow peer"). Without it no block is near the head.
    #[must_use]
    pub fn with_near(mut self, near: Near) -> Self {
        self.near = near;
        self
    }

    /// The same fetcher, with `hook` called for each column proven bad in place of a log line.
    #[must_use]
    pub fn on_bad_column(mut self, hook: impl Fn(BadColumn) + Send + Sync + 'static) -> Self {
        self.on_bad_column = Arc::new(hook);
        self
    }

    /// The same fetcher, with reconstruction of a block that holds at least [`HALF_COLUMNS`]
    /// verified columns.
    #[must_use]
    pub fn with_reconstruct(mut self, reconstruct: Arc<Reconstruct<E>>) -> Self {
        self.reconstruct_metrics = reconstruct.metrics();
        self.reconstruct = Some(reconstruct);
        self
    }

    /// The same fetcher, which offers each reconstructed column to `publisher`.
    #[must_use]
    pub fn with_publisher(mut self, publisher: crate::gossip::publish::Publisher) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// The same fetcher, holding each column write until `hold` is true. Tests use it to see
    /// that gossip writes stay at [`MAX_GOSSIP_WRITES`].
    #[cfg(test)]
    #[must_use]
    pub fn with_write_hold(mut self, hold: watch::Receiver<bool>) -> Self {
        self.hold_writes = Some(hold);
        self
    }

    /// Starts the task.
    #[must_use]
    pub fn spawn(self) -> ColumnFetch {
        let (blocks, blocks_rx) = mpsc::channel(QUEUE);
        let (columns, columns_rx) = mpsc::channel(QUEUE);
        let (told, told_rx) = mpsc::channel(QUEUE);
        let results = self.results.subscribe();
        let statuses = self.statuses.subscribe();
        let retained = Arc::clone(&self.retained);
        let early = Arc::clone(&self.early);
        let drops = self.drops.clone();
        let gave_up = self.gave_up.clone();
        let reconstruct_metrics = self.reconstruct_metrics.clone();
        #[cfg(test)]
        let writes = Arc::clone(&self.writes);
        ipc::spawn_in_span(self.run(blocks_rx, columns_rx, told_rx));
        ColumnFetch {
            blocks,
            columns,
            told,
            results,
            statuses,
            retained,
            early,
            drops,
            gave_up,
            reconstruct_metrics,
            #[cfg(test)]
            writes,
        }
    }

    async fn run(
        mut self,
        mut blocks: mpsc::Receiver<CommittedBlock>,
        mut columns: mpsc::Receiver<GossipColumn>,
        mut told: mpsc::Receiver<Told>,
    ) {
        loop {
            self.leave_window();
            let timer = tokio::time::sleep_until(self.next_due());
            tokio::select! {
                block = blocks.recv() => match block {
                    Some(block) => self.on_committed(block),
                    None => return,
                },
                Some(done) = self.tasks.join_next() => {
                    match done {
                        Ok(Done::Answer(root, job, asked, answer)) => {
                            self.on_answer(root, job, asked, answer);
                        }
                        Ok(Done::Stored(root, job, new, e)) => self.on_stored(root, job, &new, e),
                        Ok(Done::BadGossip(root, peer)) => {
                            if let Some(block) = self.blocks.get_mut(&root) {
                                block.leave_out(peer.clone());
                            }
                            // The task of the column is over, and with it its place and its bytes.
                            let cut = disconnect(Arc::clone(&self.source), peer);
                            self.tasks.spawn(async move {
                                cut.await;
                                Done::Disconnected(root)
                            });
                        }
                        Ok(Done::Disconnected(root)) => self.ask_after_bad_gossip(root),
                        Ok(Done::Reconstructed(root, outcome)) => {
                            self.on_reconstructed(root, outcome);
                        }
                        Err(e) if e.is_cancelled() => {}
                        Err(e) => tracing::error!(error = %e, "a column fetch task failed"),
                    }
                    // A finished write frees a gossip slot. Columns that waited in the early
                    // buffer take it; the channel stays the backpressure for the rest.
                    self.drain_early();
                }
                Ok(()) = self.inputs.sampling.changed() => self.on_sampling(),
                () = subscriptions_changed(&mut self.subscribed) => self.ask_beyond_gossip(),
                Some(column) = columns.recv(), if self.gossip_room() => self.on_gossip(column),
                Some(item) = told.recv() => match item {
                    Told::Needed(block) => self.on_needed(block),
                    Told::Released(block) => self.on_released(block),
                    Told::Verified(root) => {
                        if let Some(block) = self.blocks.get_mut(&root) {
                            block.verified = true;
                        }
                    }
                    Told::Expected(block) => {
                        // A commit that its caller sent before it makes its place in the table.
                        while let Ok(committed) = blocks.try_recv() {
                            self.on_committed(committed);
                        }
                        self.on_expected(block);
                    }
                },
                Ok(()) = self.inputs.head.changed() => self.on_head(),
                Ok(()) = self.inputs.finalized.changed() => self.on_finalized(),
                () = timer => self.on_timer(),
            }
        }
    }

    /// When the next job, the next round or the oldest early column is due, or the next look at the window.
    fn next_due(&self) -> Instant {
        let look = Instant::now() + WINDOW_EVERY;
        let ttl = self.limits.job_time;
        let blocks = self.blocks.values();
        let job_at = blocks
            .filter_map(|block| match &block.job {
                Some(job) => Some(match job.phase {
                    Phase::AwaitGossip(at) | Phase::Retry(at) => at.min(job.deadline),
                    Phase::ByRoot => {
                        let (after, most) = (self.limits.hedge_after, self.limits.max_attempts);
                        let hedge = block.hedge_at(after, most, &self.near);
                        hedge.map_or(job.deadline, |at| at.min(job.deadline))
                    }
                }),
                None => block.again,
            })
            .min();
        let ahead_at = self.ahead.values().map(|ahead| ahead.until).min();
        let early_at = self
            .early
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|entry| entry.at + ttl)
            .min();
        [job_at, ahead_at, early_at]
            .into_iter()
            .flatten()
            .fold(look, Instant::min)
    }

    /// Ends the fetch of each block that is now before the window.
    fn leave_window(&mut self) {
        let from = (self.window)();
        if from == self.window_from {
            return;
        }
        self.window_from = from;
        let open = self.blocks.iter().filter(|(_, block)| !block.closed);
        let left = open.filter(|(_, block)| block.slot < from);
        let left = left.map(|(root, _)| *root).collect::<Vec<_>>();
        for root in left {
            if let Some(block) = self.blocks.get_mut(&root) {
                tracing::info!(%root, slot = block.slot, from, "a block is before the column window");
                Self::end_job(block, &mut self.late);
                block.close();
            }
            self.cancel_reconstruct(root);
            self.publish(root, None);
            self.note(root, Some(DaStatus::Available));
        }
    }

    /// Records `status` for `root`, or forgets it. The watch fires only when the value changes.
    fn note(&self, root: Root, status: Option<DaStatus>) {
        self.statuses.send_if_modified(|map| {
            let before = match status {
                Some(status) => map.insert(root, status),
                None => map.remove(&root),
            };
            before != status
        });
    }

    /// Drops the job and aborts its request. The check of an answer goes on in `late`, where one more
    /// than [`MAX_LATE_CHECKS`] aborts the oldest. A gossip write is not this task.
    fn end_job(block: &mut Block, late: &mut VecDeque<AbortHandle>) {
        let Some(job) = block.job.take() else {
            return;
        };
        let spare = job.spare.map(|spare| (spare.task, spare.checks));
        let first = job.task.map(|task| (task, job.checks));
        for (task, checks) in first.into_iter().chain(spare) {
            Self::end_line(task, checks, late);
        }
    }

    /// Ends `task` of a job: a request stops, and the check of an answer goes on as one of `late`.
    fn end_line(task: AbortHandle, checks: bool, late: &mut VecDeque<AbortHandle>) {
        if !checks || task.is_finished() {
            return task.abort();
        }
        late.retain(|task| !task.is_finished());
        late.push_back(task);
        if late.len() > MAX_LATE_CHECKS {
            if let Some(oldest) = late.pop_front() {
                oldest.abort();
            }
        }
    }

    /// Remembers `task` as the job's in-flight work. If the job is already gone, `task` stops.
    fn arm(&mut self, root: Root, task: AbortHandle) {
        let Some(block) = self.blocks.get_mut(&root) else {
            task.abort();
            return;
        };
        let Some(job) = block.job.as_mut() else {
            task.abort();
            return;
        };
        job.task = Some(task);
    }

    /// Whether another gossip write may start. The lock is not held across an await.
    fn gossip_room(&self) -> bool {
        let writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        writing.len() < MAX_GOSSIP_WRITES
    }

    fn write_hold(&self) -> Option<watch::Receiver<bool>> {
        #[cfg(test)]
        {
            self.hold_writes.clone()
        }
        #[cfg(not(test))]
        {
            None
        }
    }

    fn release_column(&self, column: &GossipColumn) {
        release_bytes(&self.retained, column.ssz.len());
    }

    /// Keeps `column` until its block is known. Others are dropped, and their bytes with them: those of its
    /// peer past the share of one peer, and [`early_victim`] once [`MAX_EARLY_COLUMNS`] are waiting or the
    /// retained bytes would pass the cap.
    fn buffer_early(&mut self, column: GossipColumn) {
        let n = column.ssz.len();
        let slot = sidecar_slot(&column.ssz);
        let mut early = self.early.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let of_peer = || {
                let same = early.iter().filter(|e| e.column.source == column.source);
                same.fold((0, n), |(count, bytes), e| {
                    (count + 1, bytes + e.column.ssz.len())
                })
            };
            let is_past_share = column.source.is_some() && {
                let (count, bytes) = of_peer();
                count >= MAX_EARLY_PER_PEER || bytes > MAX_EARLY_PEER_BYTES
            };
            let victim = if is_past_share {
                early.iter().position(|e| e.column.source == column.source)
            } else if early.len() >= MAX_EARLY_COLUMNS {
                early_victim(&early, &column, |_| 1)
            } else if early_bytes(&early).saturating_add(n) > RETAINED_COLUMN_BYTES {
                early_victim(&early, &column, |column| column.ssz.len())
            } else {
                break;
            };
            let Some(old) = victim.and_then(|at| early.remove(at)) else {
                release_bytes(&self.retained, n);
                self.drops.lose(DropReason::Early, column.block_root);
                return;
            };
            release_bytes(&self.retained, old.column.ssz.len());
            self.drops.lose(DropReason::Early, old.column.block_root);
        }
        early.push_back(EarlyColumn {
            column,
            at: Instant::now(),
            slot,
        });
    }

    /// Writes early columns of a known block while a gossip slot is free. The rest stay
    /// buffered, with the time they were first kept.
    fn drain_early(&mut self) {
        let ready = {
            let mut early = self.early.lock().unwrap_or_else(PoisonError::into_inner);
            let mut keep = VecDeque::new();
            let mut ready = Vec::new();
            while let Some(entry) = early.pop_front() {
                if self.blocks.contains_key(&entry.column.block_root) && self.gossip_room() {
                    ready.push(entry.column);
                } else {
                    keep.push_back(entry);
                }
            }
            *early = keep;
            ready
        };
        for column in ready {
            self.on_gossip(column);
        }
    }

    /// Drops early columns that have outlived the job time, and columns of a final slot.
    fn expire_early(&mut self) {
        let now = Instant::now();
        let ttl = self.limits.job_time;
        let finalized = *self.inputs.finalized.borrow();
        let mut early = self.early.lock().unwrap_or_else(PoisonError::into_inner);
        let mut keep = VecDeque::new();
        while let Some(entry) = early.pop_front() {
            let aged = now
                .checked_duration_since(entry.at)
                .is_some_and(|age| age >= ttl);
            let final_slot = entry.slot.is_some_and(|slot| slot <= finalized);
            if aged || final_slot {
                release_bytes(&self.retained, entry.column.ssz.len());
                self.drops.count(DropReason::Expired);
            } else {
                keep.push_back(entry);
            }
        }
        *early = keep;
    }

    fn on_committed(&mut self, block: CommittedBlock) {
        let root = block.root;
        // Dropped at each end but the last one: its request stops, and its bytes are free.
        let ahead = self.ahead.remove(&root);
        if self.blocks.contains_key(&root) {
            return;
        }
        let have = match self.store.reader().columns_for_root(&root.0) {
            Ok(columns) => columns.into_iter().map(|(index, _)| index).collect(),
            Err(e) => {
                tracing::warn!(error = %e, "the stored columns of a block are not read");
                BTreeSet::new()
            }
        };
        let no_blobs = block.commitments.is_empty();
        let finalized = block.slot <= *self.inputs.finalized.borrow();
        let is_old = block.slot < (self.window)();
        let released = self.drops.was_lost(&root);
        let wait = (!released).then(|| (self.gossip_wait)(block.slot));
        let due = Instant::now() + wait.unwrap_or_default();
        self.make_room();
        self.blocks.insert(
            root,
            Block {
                parent: block.parent,
                slot: block.slot,
                commitments: block.commitments,
                have: Have(Arc::new(Mutex::new(have))),
                job: None,
                closed: no_blobs || finalized || is_old,
                verified: false,
                needed: false,
                due,
                released,
                requests: None,
                rounds: 0,
                ended: None,
                again: None,
                tried: VecDeque::new(),
            },
        );
        if finalized {
            self.drain_early();
            return;
        }
        if no_blobs || is_old {
            if no_blobs {
                self.publish(root, Some(FetchResult::Complete));
            }
            self.note(root, Some(DaStatus::Available));
            self.drain_early();
            return;
        }
        self.start(root);
        if let Some(ahead) = ahead {
            self.adopt(root, ahead);
        }
        self.drain_early();
    }

    /// `block` is one of the next blocks of a batch. Its missing columns are asked for now, if the
    /// block gets a job at its commit and gossip has no time left for it.
    fn on_expected(&mut self, block: CommittedBlock) {
        let root = block.root;
        let is_known = self.blocks.contains_key(&root) || self.ahead.contains_key(&root);
        let no_job = block.commitments.is_empty()
            || block.slot <= *self.inputs.finalized.borrow()
            || block.slot < (self.window)()
            || !(self.gossip_wait)(block.slot).is_zero();
        if is_known || no_job || self.ahead.len() >= self.limits.max_ahead {
            return;
        }
        let stored = self.store.reader().columns_for_root(&root.0);
        let mut wanted = self.inputs.sampling.borrow().clone();
        for (index, _) in stored.unwrap_or_default() {
            wanted.remove(&index);
        }
        let ahead = Ahead {
            slot: block.slot,
            id: self.next_job,
            wanted,
            blobs: block.commitments.len(),
            task: None,
            held: Vec::new(),
            named: BTreeSet::new(),
            tried: Vec::new(),
            over: false,
            until: Instant::now() + self.limits.job_time,
        };
        self.next_job += 1;
        self.ahead.insert(root, ahead);
        self.ask_ahead(root);
    }

    /// The requests and the second requests that are out: each one is an answer that can come.
    fn requests_out(&self) -> usize {
        let jobs = self.blocks.values().filter_map(|block| block.job.as_ref());
        let jobs = jobs.map(|job| 1 + usize::from(job.spare.is_some()));
        let ahead = self.ahead.values().filter(|ahead| ahead.task.is_some());
        jobs.sum::<usize>() + ahead.count()
    }

    /// The task of a request for `columns` of `root`, whose answer names `id`.
    fn request(
        &mut self,
        root: Root,
        id: u64,
        columns: BTreeSet<ColumnIndex>,
        exclude: Vec<String>,
        time: Duration,
    ) -> AbortHandle {
        let source = Arc::clone(&self.source);
        self.tasks.spawn(async move {
            let request = source.by_root(root, columns.clone(), exclude, time);
            let answer = tokio::time::timeout(time + ANSWER_GRACE, request).await;
            Done::Answer(root, id, columns, answer.ok())
        })
    }

    /// The next request for the block `root` that is ahead: for the columns that no held answer
    /// names, to a peer that did not answer yet. There is none after [`FetchLimits::max_attempts`]
    /// peers, while [`FetchLimits::max_jobs`] requests are out, or without room for an honest answer
    /// in [`MAX_AHEAD_BYTES`]: the room is taken before the request, so no answer of that size is
    /// dropped. A block with no request and no answer is not ahead any more.
    fn ask_ahead(&mut self, root: Root) {
        let has_place = self.requests_out() < self.limits.max_jobs;
        let taken = self.ahead_bytes();
        let Some(ahead) = self.ahead.get(&root) else {
            return;
        };
        let missing: BTreeSet<_> = ahead.wanted.difference(&ahead.named).copied().collect();
        let cell = consensus_types::common::Cell::<E>::default().len();
        let column = SIDECAR_FIXED_BYTES + ahead.blobs.saturating_mul(cell + PROOF_BYTES);
        let n = missing.len().saturating_mul(column);
        let asks = has_place
            && !ahead.over
            && !missing.is_empty()
            && ahead.tried.len() < self.limits.max_attempts
            && taken.saturating_add(n) <= MAX_AHEAD_BYTES
            && try_retain(&self.retained, n);
        if !asks {
            if ahead.held.is_empty() {
                self.ahead.remove(&root);
            }
            return;
        }
        let retained = Arc::clone(&self.retained);
        let room = HeldBytes { retained, n };
        let (id, exclude) = (ahead.id, ahead.tried.clone());
        let task = self.request(root, id, missing, exclude, self.limits.request_time);
        if let Some(ahead) = self.ahead.get_mut(&root) {
            ahead.task = Some((task, Instant::now(), room));
        }
    }

    /// The room that the blocks ahead hold in the retained count, for their answers and for the
    /// answers that are on their way.
    fn ahead_bytes(&self) -> usize {
        let of = |ahead: &Ahead| {
            let held = ahead.held.iter().map(|(_, room)| room.n);
            held.chain(ahead.task.iter().map(|(.., room)| room.n))
                .sum::<usize>()
        };
        self.ahead.values().map(of).sum()
    }

    /// The answer to a request for the block `root` that is ahead. It is held as it came, in the room
    /// that its request took: nothing of it is checked, stored or confirmed before the core commits
    /// the block. An answer with more bytes than an honest one is dropped.
    fn on_ahead_answer(
        &mut self,
        root: Root,
        asked: &BTreeSet<ColumnIndex>,
        answer: Option<Fetched>,
    ) {
        let taken = self.ahead_bytes();
        let Some(ahead) = self.ahead.get_mut(&root) else {
            return;
        };
        let room = ahead.task.take().map(|(.., room)| room);
        match answer {
            Some(fetched) if fetched.peer.is_some() => {
                ahead.tried.extend(fetched.peer.clone());
                let n: usize = fetched.columns.iter().map(Vec::len).sum();
                // The request lost its place while its answer came: the answer stays if it fits.
                let room = room.or_else(|| {
                    let fits = taken.saturating_add(n) <= MAX_AHEAD_BYTES;
                    let retained = Arc::clone(&self.retained);
                    (fits && try_retain(&self.retained, n)).then(|| HeldBytes { retained, n })
                });
                match room {
                    Some(room) if n > 0 && n <= room.n => {
                        let named = fetched.columns.iter().filter_map(|ssz| sidecar_index(ssz));
                        ahead
                            .named
                            .extend(named.filter(|index| asked.contains(index)));
                        ahead.held.push((fetched, room));
                    }
                    _ if n > 0 => ahead.over = true,
                    _ => {}
                }
            }
            // No peer was asked. The job of the block asks again.
            _ => ahead.over = true,
        }
        self.ask_ahead(root);
    }

    /// The job of `root`, which the core committed now, goes on from what came ahead. The held
    /// answers are checked as the answers to its own requests. A request that is out is its
    /// request, or its second one beside that check if [`FetchLimits::max_jobs`] has a place.
    fn adopt(&mut self, root: Root, mut ahead: Ahead) {
        let has_place = self.requests_out() < self.limits.max_jobs;
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        for peer in std::mem::take(&mut ahead.tried) {
            block.leave_out(peer);
        }
        let Some(job) = block.job.as_mut() else {
            return;
        };
        // A request of the job itself, for a column without a subscription, asks for the same.
        if let Some(own) = job.task.take() {
            own.abort();
        }
        let held: Vec<Fetched> = std::mem::take(&mut ahead.held)
            .into_iter()
            .map(|(fetched, _room)| fetched)
            .collect();
        (job.phase, job.checks, job.asked_early) = (Phase::ByRoot, false, false);
        job.asked += held.len();
        match ahead.task.take() {
            Some((task, at, _room)) if held.is_empty() => {
                (job.id, job.task, job.asked_at) = (ahead.id, Some(task), at);
            }
            Some((task, at, _room)) if has_place => {
                let (id, checks) = (ahead.id, false);
                job.spare = Some(Spare {
                    id,
                    task,
                    checks,
                    at,
                });
            }
            // The job asks for what the held answers do not bring.
            Some((task, ..)) => task.abort(),
            None if held.is_empty() => job.phase = Phase::AwaitGossip(Instant::now()),
            None => {}
        }
        if !held.is_empty() {
            let id = job.id;
            self.check_answers(root, id, std::mem::take(&mut ahead.wanted), held);
        }
    }

    /// Ends the request of the block that is ahead with the highest slot, if there is one: a
    /// committed block takes its place. Its answers that are here stay for its commit, and so does
    /// the answer of a request that is over and waits for its turn.
    fn stop_one_ahead(&mut self) -> bool {
        let is_out = |ahead: &Ahead| {
            let task = ahead.task.as_ref();
            task.is_some_and(|(task, ..)| !task.is_finished())
        };
        let out = self.ahead.iter_mut().filter(|(_, ahead)| is_out(ahead));
        let Some((root, last)) = out.max_by_key(|(_, ahead)| ahead.slot) else {
            return false;
        };
        if let Some((task, ..)) = last.task.take() {
            task.abort();
        }
        last.over = true;
        if last.held.is_empty() {
            let root = *root;
            self.ahead.remove(&root);
        }
        true
    }

    /// Ends the second request of one job, the one of the latest block, if there is one.
    fn stop_one_spare(&mut self) -> bool {
        let jobs = self.blocks.values_mut().filter_map(|block| {
            let slot = block.slot;
            let is_out = |spare: &Spare| spare.checks || !spare.task.is_finished();
            let job = block.job.as_mut()?;
            let has_one = job.spare.as_ref().is_some_and(is_out);
            has_one.then_some((slot, job))
        });
        let spare = jobs.max_by_key(|(slot, _)| *slot).and_then(|(_, job)| {
            let spare = job.spare.take()?;
            // A request that lost its place was a request of the round.
            job.attempts += usize::from(!spare.checks);
            Some(spare)
        });
        let stopped = spare.is_some();
        if let Some(spare) = spare {
            Self::end_line(spare.task, spare.checks, &mut self.late);
        }
        stopped
    }

    /// Another block needs the payload of `block`, which the table can have dropped.
    fn on_needed(&mut self, block: CommittedBlock) {
        let root = block.root;
        self.on_committed(block);
        if let Some(block) = self.blocks.get_mut(&root).filter(|block| !block.closed) {
            block.needed = true;
            self.hasten(root, NEEDED_WAIT);
        }
    }

    /// The builder sent the payload of `block`, which the table can have dropped: gossip has no more
    /// time for its columns.
    fn on_released(&mut self, block: CommittedBlock) {
        let root = block.root;
        self.on_committed(block);
        let (now, job_time) = (Instant::now(), self.limits.job_time);
        let Some(block) = self.blocks.get_mut(&root).filter(|block| !block.closed) else {
            return;
        };
        (block.released, block.due) = (true, block.due.min(now));
        let job = block.job.as_mut();
        let job = job.filter(|job| matches!(job.phase, Phase::AwaitGossip(_)));
        if let Some(job) = job {
            (job.phase, job.deadline) = (Phase::AwaitGossip(now), now + job_time);
            self.ask(root);
        }
    }

    /// Forgets a block without a job once [`FetchLimits::max_blocks`] are known (see the module docs,
    /// "A full table").
    fn make_room(&mut self) {
        if self.blocks.len() < self.limits.max_blocks {
            return;
        }
        let head = *self.inputs.head.borrow();
        let finalized = *self.inputs.finalized.borrow();
        let idle = self.blocks.iter().filter(|(_, block)| block.job.is_none());
        let oldest = idle.min_by_key(|(root, block)| {
            let keep = block.needed || head == Some(**root);
            let done = block.closed && (block.verified || block.slot <= finalized);
            (keep, !done, block.slot)
        });
        if let Some(oldest) = oldest.map(|(root, _)| *root) {
            self.cancel_reconstruct(oldest);
            self.blocks.remove(&oldest);
            self.publish(oldest, None);
            self.note(oldest, None);
        }
    }

    /// The block whose job makes place for one of `root`, if there is one (see the module docs, "A
    /// full table").
    fn victim(&self, root: Root) -> Option<Root> {
        let head = *self.inputs.head.borrow();
        let own = self.blocks.get(&root)?.rounds;
        let jobs = self.blocks.iter().filter(|(_, block)| block.job.is_some());
        let others = jobs.filter(|(other, _)| Some(**other) != head);
        let open = others.filter(|(_, block)| head == Some(root) || block.rounds > own);
        let victim =
            open.max_by_key(|(_, block)| (!block.needed, block.rounds, Reverse(block.slot)));
        victim.map(|(victim, _)| *victim)
    }

    /// Starts the next round of `root`, or the first one, if it has a place.
    fn start(&mut self, root: Root) {
        // The place of this job: a request for a block that is ahead makes it, and then a second
        // request. Without those, each request that is out is the first one of a job.
        while self.requests_out() >= self.limits.max_jobs
            && (self.stop_one_ahead() || self.stop_one_spare())
        {}
        let jobs = self.blocks.values().filter(|block| block.job.is_some());
        if jobs.count() >= self.limits.max_jobs {
            let Some(victim) = self.victim(root) else {
                tracing::debug!(%root, "the column fetch table is full: a block waits");
                if let Some(block) = self.blocks.get_mut(&root) {
                    block.again = Some(Instant::now() + round_wait(block.rounds));
                }
                self.gave_up(root);
                return;
            };
            self.cut(victim);
        }
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        Self::end_job(block, &mut self.late);
        let until = block.due.max(Instant::now());
        block.again = None;
        block.job = Some(ColumnJob {
            id: self.next_job,
            deadline: until + self.limits.job_time,
            attempts: 0,
            asked: 0,
            phase: Phase::AwaitGossip(until),
            task: None,
            checks: false,
            asked_early: false,
            early: Vec::new(),
            asked_at: until,
            hedged: false,
            spare: None,
        });
        self.next_job += 1;
        // Later rounds leave the result: the core tries an envelope again at each change.
        if block.rounds == 0 {
            self.publish(root, None);
            self.note(root, Some(DaStatus::Pending));
        }
        if !self.finish_if_complete(root) {
            self.ask_beyond_gossip_of(root);
        }
    }

    /// Asks for the missing columns of `root` that gossip cannot bring, if its job still waits for
    /// gossip and there is such a column.
    fn ask_beyond_gossip_of(&mut self, root: Root) {
        let Some(block) = self.blocks.get(&root) else {
            return;
        };
        let waits = block
            .job
            .as_ref()
            .is_some_and(|job| matches!(job.phase, Phase::AwaitGossip(_)));
        let missing = block.have.missing(&self.inputs.sampling.borrow());
        if waits && !beyond_gossip(self.subscribed.as_ref(), missing).is_empty() {
            self.ask(root);
        }
    }

    /// The sampling set or the subscriptions changed: each job that waits for gossip asks for the
    /// columns that gossip cannot bring now.
    fn ask_beyond_gossip(&mut self) {
        let waiting = self
            .blocks
            .iter()
            .filter(|(_, block)| block.job.is_some())
            .map(|(root, _)| *root)
            .collect::<Vec<_>>();
        for root in waiting {
            self.ask_beyond_gossip_of(root);
        }
    }

    /// Starts a round of `root` at most `wait` after its last one, or now if it had none.
    fn hasten(&mut self, root: Root, wait: Duration) {
        let Some(block) = self.blocks.get_mut(&root).filter(|block| block.is_idle()) else {
            return;
        };
        let now = Instant::now();
        let soon = block.ended.map_or(now, |ended| ended + wait);
        let again = block.again.map_or(soon, |again| again.min(soon));
        block.again = Some(again);
        if again <= now {
            self.start(root);
        }
    }

    /// Takes the place of the job of `root`. Its round does not count.
    fn cut(&mut self, root: Root) {
        if let Some(block) = self.blocks.get_mut(&root) {
            Self::end_job(block, &mut self.late);
            block.again = Some(Instant::now() + round_wait(block.rounds));
            self.gave_up(root);
        }
    }

    /// Ends the job of `root` with `result`. After [`FetchResult::GaveUp`] the block waits for its
    /// next round.
    fn finish(&mut self, root: Root, result: FetchResult) {
        let ended = self.blocks.get_mut(&root).map(|block| {
            tracing::debug!(%root, slot = block.slot, ?result, "a column fetch ended");
            if let Some(requests) = &mut block.requests {
                let found = result == FetchResult::Complete;
                requests.end(("columns", root, block.slot), found, Instant::now());
            }
            Self::end_job(block, &mut self.late);
            match result {
                FetchResult::Complete => {
                    block.close();
                    block.rounds = 0;
                    block.ended = None;
                }
                FetchResult::GaveUp => {
                    let now = Instant::now();
                    block.needed = false;
                    block.rounds = block.rounds.saturating_add(1);
                    block.ended = Some(now);
                    block.again = Some(now + round_wait(block.rounds));
                }
            }
        });
        match (ended, result) {
            (None, _) => {}
            (Some(()), FetchResult::GaveUp) => self.gave_up(root),
            (Some(()), FetchResult::Complete) => {
                self.publish(root, Some(result));
                self.note(root, Some(DaStatus::Available));
            }
        }
    }

    /// Says that `root` is not complete after a round, or without a place for one.
    fn gave_up(&self, root: Root) {
        if self.publish(root, Some(FetchResult::GaveUp)) {
            self.gave_up.inc();
        }
        self.note(root, Some(DaStatus::Unavailable));
    }

    /// Returns `true` if the result of `root` changed.
    fn publish(&self, root: Root, result: Option<FetchResult>) -> bool {
        self.results.send_if_modified(|results| {
            let before = match result {
                Some(result) => results.insert(root, result),
                None => results.remove(&root),
            };
            before != result
        })
    }

    /// Ends the fetch of `root` as complete if each column that the node samples now is stored.
    fn finish_if_complete(&mut self, root: Root) -> bool {
        let Some(block) = self.blocks.get(&root) else {
            return false;
        };
        let complete = {
            let sampling = self.inputs.sampling.borrow();
            !sampling.is_empty() && block.have.missing(&sampling).is_empty()
        };
        if complete {
            self.finish(root, FetchResult::Complete);
        }
        complete
    }

    fn on_gossip(&mut self, column: GossipColumn) {
        let root = column.block_root;
        let (block_slot, commitments) = {
            let Some(block) = self.blocks.get(&root) else {
                self.buffer_early(column);
                return;
            };
            let wanted = self.inputs.sampling.borrow().contains(&column.index);
            let have = block.have.with(|have| have.contains(&column.index));
            if !wanted || have {
                self.release_column(&column);
                return;
            }
            (block.slot, Arc::clone(&block.commitments))
        };
        let key = (root, column.index);
        let admit = {
            let mut writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            if writing.contains(&key) {
                Admit::Duplicate
            } else if writing.len() >= MAX_GOSSIP_WRITES {
                Admit::Full
            } else {
                writing.insert(key);
                Admit::Write
            }
        };
        match admit {
            Admit::Duplicate => {
                self.release_column(&column);
                return;
            }
            // The select already waits for a slot. A drain that raced the cap keeps the column.
            Admit::Full => {
                self.buffer_early(column);
                return;
            }
            Admit::Write => {}
        }
        let held = HeldBytes {
            retained: Arc::clone(&self.retained),
            n: column.ssz.len(),
        };
        let slot = WriteSlot {
            columns: Arc::clone(&self.writing),
            key,
        };
        let Some(peer) = column.source.clone() else {
            #[cfg(test)]
            self.writes.fetch_add(1, Ordering::Relaxed);
            let hold = self.write_hold();
            let place = self.place(root);
            let store = Arc::clone(&self.store);
            let columns = vec![(column.index, column.ssz)];
            self.tasks.spawn(async move {
                let _slot = slot;
                let _held = held;
                write(store, block_slot, root, None, place, columns, hold).await
            });
            return;
        };
        let index = column.index;
        let ssz = column.ssz;
        let verifier = Arc::clone(&self.verifier);
        let on_bad = Arc::clone(&self.on_bad_column);
        let hold = self.write_hold();
        let place = self.place(root);
        let store = Arc::clone(&self.store);
        let drops = self.drops.clone();
        #[cfg(test)]
        let writes = Arc::clone(&self.writes);
        self.tasks.spawn(async move {
            let _slot = slot;
            let _held = held;
            let open = BTreeSet::from([index]);
            let bad = |why| {
                on_bad(BadColumn {
                    peer: peer.clone(),
                    block_root: root,
                    index,
                    why,
                });
                Done::BadGossip(root, peer.clone())
            };
            match check::<E>(root, block_slot, &commitments, &open, &ssz) {
                Ok(None) => Done::Stored(root, None, Vec::new(), None),
                Err(why) => bad(why),
                Ok(Some((index, cells))) => match verifier.verify_cells(cells, VERIFY_TIME).await {
                    KzgOutcome::Valid => {
                        #[cfg(test)]
                        writes.fetch_add(1, Ordering::Relaxed);
                        write(
                            store,
                            block_slot,
                            root,
                            None,
                            place,
                            vec![(index, ssz)],
                            hold,
                        )
                        .await
                    }
                    KzgOutcome::Invalid => bad(format!("column {index}: invalid KZG")),
                    KzgOutcome::NoVerdict(why) => {
                        if drops.count(DropReason::NoVerdict).is_some() {
                            tracing::warn!(index, why, "no KZG verdict for a gossip column");
                        }
                        Done::Stored(root, None, Vec::new(), None)
                    }
                },
            }
        });
    }

    /// Asks again after a bad gossip column, unless the payload is not due yet or a
    /// ByRoot request is already in flight.
    fn ask_after_bad_gossip(&mut self, root: Root) {
        let waiting = self
            .blocks
            .get(&root)
            .and_then(|block| block.job.as_ref())
            .is_some_and(|job| matches!(job.phase, Phase::AwaitGossip(_)));
        if waiting {
            return;
        }
        let busy = self
            .blocks
            .get(&root)
            .and_then(|block| block.job.as_ref())
            .is_some_and(|job| matches!(job.phase, Phase::ByRoot) && job.task.is_some());
        if !busy {
            self.ask(root);
        }
    }

    /// The sampling set changed. Running jobs ask each peer again. Each other block that misses a
    /// column of the new set starts a round now, also one that was complete.
    fn on_sampling(&mut self) {
        let sampling = self.inputs.sampling.borrow_and_update().clone();
        let running = self
            .blocks
            .iter_mut()
            .filter(|(_, block)| block.job.is_some())
            .map(|(root, block)| {
                // Who had no old column can have a new one.
                block.tried.clear();
                *root
            })
            .collect::<Vec<_>>();
        for root in running {
            if !self.finish_if_complete(root) {
                self.ask_beyond_gossip_of(root);
            }
        }
        let finalized = *self.inputs.finalized.borrow();
        let from = (self.window)();
        let reopen = self
            .blocks
            .iter()
            .filter(|(_, block)| {
                !block.commitments.is_empty()
                    && block.slot > finalized
                    && block.slot >= from
                    && block.job.is_none()
                    && !block.have.missing(&sampling).is_empty()
            })
            .map(|(root, _)| *root)
            .collect::<Vec<_>>();
        for root in reopen {
            if let Some(block) = self.blocks.get_mut(&root) {
                block.closed = false;
                block.tried.clear();
            }
            self.start(root);
        }
    }

    /// The new head does not wait for its next round, or for a place.
    fn on_head(&mut self) {
        let Some(head) = *self.inputs.head.borrow_and_update() else {
            return;
        };
        self.hasten(head, ROUND_WAIT);
    }

    fn on_finalized(&mut self) {
        let finalized = *self.inputs.finalized.borrow_and_update();
        self.warned_budget = false;
        self.expire_early();
        self.ahead.retain(|_, ahead| ahead.slot > finalized);
        let roots = self
            .blocks
            .iter()
            .filter(|(_, block)| block.slot <= finalized)
            .map(|(root, _)| *root)
            .collect::<Vec<_>>();
        for root in roots {
            if let Some(block) = self.blocks.get_mut(&root) {
                Self::end_job(block, &mut self.late);
                block.close();
            }
            self.results
                .send_if_modified(|results| results.remove(&root).is_some());
            self.note(root, None);
        }
    }

    fn on_timer(&mut self) {
        self.expire_early();
        let now = Instant::now();
        self.ahead.retain(|_, ahead| ahead.until > now);
        let (mut late, mut due, mut rounds) = (Vec::new(), Vec::new(), Vec::new());
        let mut slow = Vec::new();
        for (root, block) in &self.blocks {
            let (after, most) = (self.limits.hedge_after, self.limits.max_attempts);
            let hedge = block.hedge_at(after, most, &self.near);
            match &block.job {
                Some(job) if job.deadline <= now => late.push(*root),
                Some(_) if hedge.is_some_and(|at| at <= now) => {
                    slow.push((!block.needed, block.slot, *root));
                }
                Some(ColumnJob {
                    phase: Phase::AwaitGossip(at) | Phase::Retry(at),
                    ..
                }) if *at <= now => due.push(*root),
                None if block.again.is_some_and(|at| at <= now) => {
                    rounds.push((block.rounds, Reverse(block.slot), *root));
                }
                _ => {}
            }
        }
        for root in late {
            self.finish(root, FetchResult::GaveUp);
        }
        // A block that another one waits for first: the places can end before the last one.
        slow.sort_unstable();
        for (.., root) in slow {
            self.hedge(root);
        }
        for root in due {
            self.ask(root);
        }
        // The fewest rounds first, and of those the newest block.
        rounds.sort_unstable();
        for (_, _, root) in rounds {
            self.start(root);
        }
    }

    /// The next attempt of the job of `root`, or its end. Nothing while its second request is out:
    /// that one goes on as its request ([`Self::promote`]).
    fn ask(&mut self, root: Root) {
        if self.promote(root) {
            return;
        }
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let Some(job) = &mut block.job else {
            return;
        };
        let waits = Instant::now() < block.due;
        if !waits && job.asked_early {
            // The round counts from here: those peers were asked before the payload was due.
            (job.attempts, job.asked, job.asked_early) = (0, 0, false);
            for peer in std::mem::take(&mut job.early) {
                block.tried.retain(|tried| *tried != peer);
            }
        }
        if job.attempts >= self.limits.max_attempts {
            if waits {
                job.phase = Phase::AwaitGossip(block.due);
                return;
            }
            return self.finish(root, FetchResult::GaveUp);
        }
        let mut missing = block.have.missing(&self.inputs.sampling.borrow());
        if waits {
            // Gossip still has time for the columns with a subscription.
            missing = beyond_gossip(self.subscribed.as_ref(), missing);
            if missing.is_empty() {
                job.phase = Phase::AwaitGossip(block.due);
                return;
            }
        } else {
            if block.released {
                // What gossip brought is on its way to the store.
                let writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
                missing.retain(|index| !writing.contains(&(root, *index)));
                let early = self.early.lock().unwrap_or_else(PoisonError::into_inner);
                let waits = |early: &EarlyColumn, index| {
                    (early.column.block_root, early.column.index) == (root, index)
                };
                missing.retain(|index| !early.iter().any(|early| waits(early, *index)));
            }
            if missing.is_empty() {
                // The sampling set is empty, or each missing column is on its way to the store.
                job.phase = Phase::Retry(Instant::now() + self.limits.retry_every);
                return;
            }
        }
        job.phase = Phase::ByRoot;
        job.asked_early = waits;
        let why = match (block.needed, waits, block.released) {
            (true, ..) => "needed",
            (_, true, _) => "no_subscription",
            (.., true) => "lost_gossip_column",
            _ => "after_gossip_wait",
        };
        match &mut block.requests {
            Some(requests) => requests.again(None),
            None if (self.near)(block.slot) => {
                block.requests = Some(Requests::first(why, Instant::now()));
            }
            None => {}
        }
        (job.checks, job.hedged, job.asked_at) = (false, false, Instant::now());
        let left = job.deadline.saturating_duration_since(Instant::now());
        let (id, exclude) = (job.id, block.tried.iter().cloned().collect());
        let task = self.request(
            root,
            id,
            missing,
            exclude,
            self.limits.request_time.min(left),
        );
        self.arm(root, task);
    }

    /// Asks a second peer for the missing columns of `root`, whose request is out for
    /// [`FetchLimits::hedge_after`] while another block needs its payload, or while the block is
    /// near the head. Both requests go on, and the columns of both answers count. cl-p2p does not
    /// give a second request for a block to the peer that has the first one. A request for a block
    /// that is ahead makes the place of its answer. Without such a place there is no second
    /// request.
    fn hedge(&mut self, root: Root) {
        let has_place = self.requests_out() < self.limits.max_jobs || self.stop_one_ahead();
        let (id, left) = (self.next_job, self.limits.request_time);
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let missing = block.have.missing(&self.inputs.sampling.borrow());
        let exclude = block.tried.iter().cloned().collect();
        let Some(job) = block.job.as_mut() else {
            return;
        };
        job.hedged = true;
        let left = left.min(job.deadline.saturating_duration_since(Instant::now()));
        if !has_place || missing.is_empty() {
            return;
        }
        self.next_job += 1;
        let task = self.request(root, id, missing, exclude, left);
        let block = self.blocks.get_mut(&root);
        if let Some(requests) = block.and_then(|block| block.requests.as_mut()) {
            requests.again(Some(id));
        }
        let job = self
            .blocks
            .get_mut(&root)
            .and_then(|block| block.job.as_mut());
        match job {
            Some(job) => {
                job.spare = Some(Spare {
                    id,
                    task,
                    checks: false,
                    at: Instant::now(),
                })
            }
            None => task.abort(),
        }
    }

    /// The first request of the job of `root` ended and did not complete the block. If its second
    /// request is out, that one is the first request from now on, and `true`: the job asks for
    /// nothing, and does not end, while an answer is on its way.
    fn promote(&mut self, root: Root) -> bool {
        let job = self.blocks.get_mut(&root);
        let Some(job) = job.and_then(|block| block.job.as_mut()) else {
            return false;
        };
        let Some(spare) = job.spare.take() else {
            return false;
        };
        (job.id, job.task, job.checks) = (spare.id, Some(spare.task), spare.checks);
        (job.phase, job.asked_at, job.hedged) = (Phase::ByRoot, spare.at, false);
        true
    }

    /// `answer` is the one to the request for the columns `asked`.
    fn on_answer(
        &mut self,
        root: Root,
        id: u64,
        asked: BTreeSet<ColumnIndex>,
        answer: Option<Fetched>,
    ) {
        if self.ahead.get(&root).is_some_and(|ahead| ahead.id == id) {
            return self.on_ahead_answer(root, &asked, answer);
        }
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let Some(job) = block.job.as_mut() else {
            return;
        };
        if job.spare.as_ref().is_some_and(|spare| spare.id == id) {
            // The first request goes on. This one used an attempt of the round, as a first request
            // does, unless no peer was asked. `on_stored` gives it back for a new column.
            job.spare = None;
            let was_asked = answer.as_ref().is_none_or(|fetched| fetched.peer.is_some());
            job.attempts += usize::from(was_asked);
            let answer = answer.filter(|fetched| fetched.peer.is_some());
            job.asked += usize::from(answer.is_some());
            return match answer {
                Some(fetched) if fetched.columns.is_empty() => {
                    fetched
                        .peer
                        .into_iter()
                        .for_each(|peer| block.leave_out(peer));
                }
                Some(fetched) => self.check_answers(root, id, asked, vec![fetched]),
                None => {}
            };
        }
        if job.id != id {
            return;
        }
        // cl-p2p itself is silent, so the peer, if any, is not known.
        let Some(Fetched {
            peer,
            columns,
            none_left,
        }) = answer
        else {
            job.attempts += 1;
            return self.ask(root);
        };
        let Some(peer) = peer else {
            if job.spare.is_some() {
                // cl-p2p does not ask the peer of the second request again. That request goes on.
                self.promote(root);
                return;
            }
            if none_left && !block.tried.is_empty() && job.asked_early {
                // Each peer had its turn before the payload was due. The round goes on then.
                job.phase = Phase::AwaitGossip(block.due);
                return;
            }
            if none_left && !block.tried.is_empty() {
                // Each peer had its turn. This round ends if it asked one of them.
                block.tried.clear();
                if job.asked > 0 {
                    return self.finish(root, FetchResult::GaveUp);
                }
                return self.ask(root);
            }
            job.phase = Phase::Retry(Instant::now() + self.limits.retry_every);
            return;
        };
        job.attempts += 1;
        job.asked += 1;
        if job.asked_early && !job.early.contains(&peer) {
            job.early.push(peer.clone());
        }
        let peer = Some(peer);
        self.check_answers(
            root,
            id,
            asked,
            vec![Fetched {
                peer,
                columns,
                none_left,
            }],
        );
    }

    /// Checks `answers` for the columns `open` of the committed block `root`, each one against its own
    /// peer, and stores the valid columns. The task is the work of the request `id` of the job: its
    /// first one, or its second one.
    fn check_answers(
        &mut self,
        root: Root,
        id: u64,
        mut open: BTreeSet<ColumnIndex>,
        answers: Vec<Fetched>,
    ) {
        let place = self.place(root);
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let Some(deadline) = block.job.as_ref().map(|job| job.deadline) else {
            return;
        };
        for peer in answers.iter().filter_map(|fetched| fetched.peer.clone()) {
            block.leave_out(peer);
        }
        let (slot, have) = (block.slot, block.have.clone());
        let commitments = Arc::clone(&block.commitments);
        let (verifier, store) = (Arc::clone(&self.verifier), Arc::clone(&self.store));
        let source = Arc::clone(&self.source);
        let on_bad = Arc::clone(&self.on_bad_column);
        let hold = self.write_hold();
        let task = self.tasks.spawn(async move {
            let mut valid = Vec::new();
            let of_peer = |fetched: Fetched| Some((fetched.peer?, fetched.columns));
            for (peer, columns) in answers.into_iter().filter_map(of_peer) {
                let mut is_cut = false;
                let mut bad = |index, why| {
                    on_bad(BadColumn {
                        peer: peer.clone(),
                        block_root: root,
                        index,
                        why,
                    });
                    if !std::mem::replace(&mut is_cut, true) {
                        // The other columns do not wait for cl-p2p.
                        tokio::spawn(disconnect(Arc::clone(&source), peer.clone()));
                    }
                };
                let mut sent = Vec::new();
                for ssz in columns {
                    let (index, cells) = match check::<E>(root, slot, &commitments, &open, &ssz) {
                        Ok(None) => continue,
                        Ok(Some(checked)) => checked,
                        Err(why) => {
                            bad(0, why);
                            continue;
                        }
                    };
                    match verifier.verify_cells(cells, VERIFY_TIME).await {
                        KzgOutcome::Valid => {
                            open.remove(&index);
                            sent.push(index);
                            valid.push((index, ssz));
                        }
                        KzgOutcome::Invalid => bad(index, format!("column {index}: invalid KZG")),
                        KzgOutcome::NoVerdict(why) => {
                            tracing::warn!(index, why, "no KZG verdict for a column");
                            if Instant::now() >= deadline {
                                break;
                            }
                        }
                    }
                }
                if !sent.is_empty() {
                    // The write does not wait for cl-p2p.
                    let source = Arc::clone(&source);
                    tokio::spawn(async move {
                        let confirm = source.confirm(peer, root, sent);
                        let _ = tokio::time::timeout(CONFIRM_TIME, confirm).await;
                    });
                }
            }
            let columns: BTreeSet<_> = valid.iter().map(|(index, _)| *index).collect();
            let new = have.missing(&columns);
            valid.retain(|(index, _)| new.contains(index));
            write(store, slot, root, Some(id), place, valid, hold).await
        });
        let job = self
            .blocks
            .get_mut(&root)
            .and_then(|block| block.job.as_mut());
        match job {
            Some(job) if job.id == id => (job.task, job.checks) = (Some(task), true),
            Some(job) => {
                job.spare = Some(Spare {
                    id,
                    task,
                    checks: true,
                    at: Instant::now(),
                })
            }
            None => task.abort(),
        }
    }

    fn on_stored(
        &mut self,
        root: Root,
        id: Option<u64>,
        stored: &[ColumnIndex],
        error: Option<StoreError>,
    ) {
        let pruned = matches!(
            &error,
            Some(StoreError::SlotFinalized { .. } | StoreError::RootOrphaned)
        );
        if let Some(e) = error.filter(|_| !pruned) {
            // Only a gossip column has no job.
            let by_root = id.is_some();
            let is_side = matches!(
                e,
                StoreError::OverBudget {
                    branch: Branch::Side
                }
            );
            let is_head = *self.inputs.head.borrow() == Some(root);
            if is_side && !by_root {
                // Usual for a column that comes before its block is the head: the job asks for it.
                self.drops.count_only(DropReason::Store);
            } else if is_side && !is_head {
                if !std::mem::replace(&mut self.warned_budget, true) {
                    tracing::warn!(
                        %root,
                        "the disk budget refuses the columns of a block that is not the head: its \
                         payload does not become available, and the node cannot change to a branch on \
                         it. Raise columns_mib in [chain.disk_budget], and restart cl-chain"
                    );
                }
            } else if by_root || self.drops.count(DropReason::Store).is_some() {
                tracing::warn!(%root, error = %e, "the columns of a block are not stored");
            }
        }
        {
            let Some(block) = self.blocks.get_mut(&root) else {
                return;
            };
            let new = block
                .have
                .with(|have| stored.iter().filter(|index| have.insert(**index)).count());
            // A peer that brought a new column uses no attempt: the first request, or the second.
            let is_of = |job: &ColumnJob| {
                let second = job.spare.as_ref().map(|spare| spare.id);
                id.is_some() && (Some(job.id) == id || second == id)
            };
            if let Some(job) = block.job.as_mut().filter(|job| new > 0 && is_of(job)) {
                job.attempts = job.attempts.saturating_sub(1);
            }
            if let (true, Some(id), Some(requests)) = (new > 0, id, block.requests.as_mut()) {
                requests.brought(id, Instant::now());
            }
            if let Some(job) = block.job.as_mut() {
                job.spare.take_if(|spare| Some(spare.id) == id);
            }
            if pruned {
                Self::end_job(block, &mut self.late);
                block.close();
            }
        }
        if pruned {
            self.cancel_reconstruct(root);
            self.publish(root, None);
            self.note(root, None);
            return;
        }
        if self
            .blocks
            .get(&root)
            .is_some_and(|block| block.slot <= *self.inputs.finalized.borrow())
        {
            self.cancel_reconstruct(root);
            return;
        }
        self.maybe_start_reconstruct(root);
        if self.finish_if_complete(root) {
            return;
        }
        let job = self.blocks.get(&root).and_then(|block| block.job.as_ref());
        if id.is_some() && job.map(|job| job.id) == id {
            self.ask(root);
        }
    }

    /// Starts reconstruction of `root` when the block holds at least [`HALF_COLUMNS`] verified
    /// columns and not yet every column.
    fn maybe_start_reconstruct(&mut self, root: Root) {
        let Some(reconstruct) = self.reconstruct.clone() else {
            return;
        };
        let Some(block) = self.blocks.get(&root) else {
            return;
        };
        let have = block.have.with(|have| have.len());
        if !(HALF_COLUMNS..128).contains(&have) {
            return;
        }
        let slot = block.slot;
        let blobs = block.commitments.len();
        let branch = self.branch(root);
        self.tasks.spawn(async move {
            let outcome = reconstruct
                .maybe_reconstruct(root, slot, blobs, branch)
                .await;
            Done::Reconstructed(root, outcome)
        });
    }

    /// Applies the result of reconstruction and starts a queued job if a place is free.
    fn on_reconstructed(&mut self, root: Root, outcome: ReconstructOutcome) {
        match outcome {
            ReconstructOutcome::Reconstructed(recovered) => {
                self.reconstruct_waiting.remove(&root);
                if let Ok(columns) = self.store.reader().columns_for_root(&root.0) {
                    if let Some(block) = self.blocks.get(&root) {
                        block.have.with(|have| {
                            for (index, _) in columns {
                                have.insert(index);
                            }
                        });
                    }
                }
                if let (Some(publisher), Some(block)) =
                    (self.publisher.as_ref(), self.blocks.get(&root))
                {
                    let slot = block.slot;
                    for (index, ssz) in recovered {
                        publisher.offer(slot, root, index, ssz);
                    }
                }
                let _ = self.finish_if_complete(root);
                self.pump_reconstruct();
            }
            ReconstructOutcome::Queued => {
                self.reconstruct_waiting.insert(root);
            }
            ReconstructOutcome::Skipped(admit) => {
                self.reconstruct_waiting.remove(&root);
                tracing::debug!(%root, ?admit, "reconstruction did not start");
            }
            ReconstructOutcome::Failed(why) => {
                self.reconstruct_waiting.remove(&root);
                tracing::warn!(%root, why, "reconstruction did not recover the columns");
                self.pump_reconstruct();
            }
        }
    }

    /// Starts reconstruction of roots that waited for a free place.
    fn pump_reconstruct(&mut self) {
        let waiting: Vec<Root> = self.reconstruct_waiting.iter().copied().collect();
        for root in waiting {
            self.reconstruct_waiting.remove(&root);
            self.maybe_start_reconstruct(root);
        }
    }

    /// Cancels reconstruction of `root`.
    fn cancel_reconstruct(&mut self, root: Root) {
        self.reconstruct_waiting.remove(&root);
        if let Some(reconstruct) = &self.reconstruct {
            reconstruct.cancel(root);
        }
    }

    /// The branch that the columns of `root` are charged on. Only the head is known to be canonical.
    fn branch(&self, root: Root) -> Branch {
        if *self.inputs.head.borrow() == Some(root) {
            Branch::Canonical
        } else {
            Branch::Side
        }
    }

    /// How the columns of `root` are written: the link to the block before it, which the writer
    /// resolves, and the branch they are charged on.
    fn place(&self, root: Root) -> (BlockLink, Branch) {
        let branch = self.branch(root);
        let mut parent = self.blocks.get(&root).map(|block| block.parent);
        for _ in 0..MAX_LINK_WALK {
            let Some(at) = parent else { break };
            match self.blocks.get(&at) {
                Some(block) if block.commitments.is_empty() => parent = Some(block.parent),
                Some(block) => return (BlockLink::Pending(at.0, block.slot), branch),
                None => {
                    let stored = self.store.reader().slot_of(&at.0).ok().flatten();
                    let link = stored.map_or(BlockLink::Gap, |slot| BlockLink::Pending(at.0, slot));
                    return (link, branch);
                }
            }
        }
        (BlockLink::Gap, branch)
    }
}

/// Disconnects `peer`, which sent a bad column. It waits for cl-p2p no longer than [`CONFIRM_TIME`].
async fn disconnect<S: ColumnSource>(source: Arc<S>, peer: String) {
    let call = source.invalid_kzg(peer.clone());
    if tokio::time::timeout(CONFIRM_TIME, call).await.is_err() {
        tracing::warn!(peer, "cl-p2p does not answer the disconnect of a peer");
    }
}

/// The column of `ssz` and its cells for cl-verify, if it is a column of the block that is in
/// `open`: the checks of `verify_data_column_sidecar` (`gloas/p2p-interface.md`) with the
/// commitments of the bid. `None` for a column that is not open any more. `Err` says what is wrong.
fn check<E: EthSpec>(
    root: Root,
    slot: Slot,
    commitments: &[KZGCommitment],
    open: &BTreeSet<ColumnIndex>,
    ssz: &[u8],
) -> Result<Option<(ColumnIndex, Vec<KzgCellProof>)>, String> {
    let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(ssz).map_err(|e| format!("{e:?}"))?;
    let index = sidecar.index;
    if sidecar.beacon_block_root != root || sidecar.slot != slot {
        return Err(format!("column {index} names another block or slot"));
    }
    if !open.contains(&index) {
        return Ok(None);
    }
    let (cells, proofs) = (&sidecar.column, &sidecar.kzg_proofs);
    let (n, have) = (commitments.len(), (cells.len(), proofs.len()));
    if n == 0 {
        return Err(format!("column {index}: its block has no blobs"));
    }
    if have != (n, n) {
        return Err(format!(
            "column {index}: {have:?} cells and proofs, not {n}"
        ));
    }
    Ok(Some((index, kzg_rows(commitments, &sidecar))))
}

/// The cells of `sidecar` for verify.v1, which has as many cells and proofs as `commitments`.
pub(crate) fn kzg_rows<E: EthSpec>(
    commitments: &[KZGCommitment],
    sidecar: &DataColumnSidecar<E>,
) -> Vec<KzgCellProof> {
    let contents = sidecar.column.iter().zip(sidecar.kzg_proofs.iter());
    let rows = commitments.iter().zip(contents);
    let rows = rows.map(|(commitment, (cell, proof))| KzgCellProof {
        commitment: commitment.to_vec(),
        cell_index: sidecar.index,
        cell: cell.to_vec(),
        proof: proof.to_vec(),
    });
    rows.collect()
}

/// Writes `columns` at the low priority, in transactions of at most 16, off the async threads.
async fn write(
    store: Arc<ColumnWriter>,
    slot: Slot,
    root: Root,
    job: Option<u64>,
    (link, branch): (BlockLink, Branch),
    columns: Vec<(ColumnIndex, Vec<u8>)>,
    mut hold: Option<watch::Receiver<bool>>,
) -> Done {
    if let Some(hold) = hold.as_mut() {
        let _ = hold.wait_for(|open| *open).await;
    }
    if columns.is_empty() {
        return Done::Stored(root, job, Vec::new(), None);
    }
    let written = tokio::task::spawn_blocking(move || {
        let rows: Vec<_> = columns
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        let written = store.write_block_columns_on(slot, &root.0, link, branch, &rows);
        if let Err(e) = store.settle_pending(slot.saturating_sub(PENDING_LINK_SLOTS)) {
            tracing::warn!(error = %e, "pending column links not settled");
        }
        let mut stored: Vec<_> = rows.iter().map(|column| column.index).collect();
        let error = written.err().map(|failed| {
            stored.truncate(failed.committed.columns);
            failed.error
        });
        (stored, error)
    });
    let (stored, error) = written.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "a column write failed");
        (Vec::new(), None)
    });
    Done::Stored(root, job, stored, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::da::reconstruct::{CellRecoverer, Reconstruct, ReconstructBounds};
    use crate::persist::verdict_frame::Errors;
    use crate::testing::{blobs, ClVerify};
    use crate::verify::client::RecoverOutcome;
    use consensus_types::das::custody_columns;
    use consensus_types::primitives::U256;
    use consensus_types::Minimal;
    use ethswarm_proto::verify::{RecoverCellsRow, RecoveredRow};
    use ssz::Encode;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn pending_and_unavailable_are_not_available() {
        assert_eq!(
            availability_of(DaStatus::Available),
            fork_choice::DataAvailability::Available
        );
        assert_eq!(
            availability_of(DaStatus::Pending),
            fork_choice::DataAvailability::Unavailable
        );
        assert_eq!(
            availability_of(DaStatus::Unavailable),
            fork_choice::DataAvailability::Unavailable
        );
    }

    const ROOT: Root = Root::repeat_byte(7);
    const SLOT: Slot = 9;

    /// A peer with each column of the fixture blobs.
    struct Peer;

    impl ColumnSource for Peer {
        async fn by_root(
            &self,
            root: Root,
            columns: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            let cell = |blob, i| blobs().cell(blob, i).to_vec().try_into().unwrap();
            let sidecar = |index| DataColumnSidecar::<Minimal> {
                index,
                column: vec![cell(0, index), cell(1, index)].try_into().unwrap(),
                kzg_proofs: vec![blobs().proof(0, index), blobs().proof(1, index)]
                    .try_into()
                    .unwrap(),
                slot: SLOT,
                beacon_block_root: root,
            };
            let columns = columns.into_iter().map(|i| sidecar(i).as_ssz_bytes());
            Fetched {
                peer: Some("peer".into()),
                columns: columns.collect(),
                none_left: false,
            }
        }
    }

    /// The columns of the 4 custody groups of a node come from a peer, and cl-verify (the real
    /// one, with the pinned trusted setup) checks their proofs. Against other commitments the same
    /// columns are bad, and none is stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_four_custody_groups_are_fetched_and_verified_by_cl_verify() {
        let custody = BTreeSet::from_iter(custody_columns(U256::MAX, 4).unwrap());
        assert_eq!(custody.len(), 4);
        let served = ClVerify::start();
        let verifier = Arc::new(served.kzg_client().await);
        let mut commitments = blobs().commitments.clone();
        for (want, bad) in [(FetchResult::Complete, 0), (FetchResult::GaveUp, 4)] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
            let inputs = Inputs {
                sampling: watch::channel(custody.clone()).1,
                head: watch::channel(None).1,
                finalized: watch::channel(0).1,
            };
            let (hook, mut found) = mpsc::unbounded_channel();
            let fetch = Fetcher::<Minimal, _, _>::new(
                Arc::new(Peer),
                Arc::clone(&verifier),
                Arc::clone(&store),
                inputs,
                Arc::new(|_| Duration::ZERO),
            )
            .with_limits(FetchLimits {
                max_attempts: 1,
                ..FetchLimits::default()
            })
            .on_bad_column(move |column| hook.send(column).unwrap())
            .spawn();
            fetch.committed(CommittedBlock {
                root: ROOT,
                parent: Root::ZERO,
                slot: SLOT,
                commitments: commitments.iter().copied().collect(),
            });

            let mut results = fetch.results();
            let result = results.wait_for(|results| results.contains_key(&ROOT));
            assert_eq!(result.await.unwrap()[&ROOT], want);
            let stored = store.reader().columns_for_root(&ROOT.0).unwrap();
            assert_eq!(stored.len(), custody.len() - bad);
            for _ in 0..bad {
                assert!(found.recv().await.unwrap().why.contains("invalid KZG"));
            }
            assert!(found.try_recv().is_err());
            commitments.reverse();
        }
    }

    fn sidecar_len(blobs: usize) -> usize {
        DataColumnSidecar::<Minimal> {
            index: 0,
            column: vec![Default::default(); blobs].try_into().unwrap(),
            kzg_proofs: vec![[0u8; 48]; blobs].try_into().unwrap(),
            slot: 1,
            beacon_block_root: Root::ZERO,
        }
        .as_ssz_bytes()
        .len()
    }

    /// The fetcher's caps, measured from a real sidecar, stay under cl-chain's cgroup.
    #[test]
    fn fetcher_memory_stays_under_the_cgroup() {
        use crate::da::sampling::sampling_columns;
        use consensus_types::caps::{compute_max_data_column_sidecar_size, NetworkCaps};

        let one = sidecar_len(1);
        let wide = sidecar_len(21);
        let one_cap = compute_max_data_column_sidecar_size::<Minimal>(
            &NetworkCaps::from_blob_schedule(1, &[]),
        );
        let wide_cap = compute_max_data_column_sidecar_size::<Minimal>(
            &NetworkCaps::from_blob_schedule(21, &[]),
        );
        assert_eq!(one as u64, one_cap);
        assert_eq!(wide as u64, wide_cap);
        assert!(8 * wide > 4 * wide);
        assert!(8 * one <= MAX_ANSWER_BYTES);
        assert!(
            8 * wide <= MAX_ANSWER_BYTES,
            "eight configured columns fit in one answer"
        );
        let preset =
            compute_max_data_column_sidecar_size::<Minimal>(&NetworkCaps::PRESET_BOUND) as usize;
        assert!(super::QUEUE.saturating_mul(preset) > CHAIN_QUEUE_MEMORY);

        let mem = fetcher_memory(&FetchLimits::default(), 21);
        assert_eq!(
            mem.by_root_answers,
            (FetchLimits::default().max_jobs + super::MAX_LATE_CHECKS) * MAX_ANSWER_BYTES
        );
        assert_eq!(mem.retained_columns, RETAINED_COLUMN_BYTES);
        assert_eq!(
            mem.total,
            mem.by_root_answers + mem.retained_columns + mem.blocks
        );
        assert!(mem.total < CHAIN_QUEUE_MEMORY);
        assert_eq!(sampling_columns(U256::MAX, 4).unwrap().len(), 8);
    }

    async fn until(mut ready: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !ready() {
            assert!(std::time::Instant::now() < deadline, "timed out");
            tokio::task::yield_now().await;
        }
    }

    struct Empty;

    impl ColumnSource for Empty {
        async fn by_root(
            &self,
            _: Root,
            _: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            Fetched::default()
        }
    }

    /// A request that never returns. `live` drops when the task is aborted.
    struct Hang {
        started: Arc<AtomicUsize>,
        live: Arc<AtomicUsize>,
    }

    impl ColumnSource for Hang {
        async fn by_root(
            &self,
            _: Root,
            _: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            self.started.fetch_add(1, Ordering::Relaxed);
            struct Guard(Arc<AtomicUsize>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            self.live.fetch_add(1, Ordering::Relaxed);
            let _guard = Guard(Arc::clone(&self.live));
            std::future::pending().await
        }
    }

    /// cl-p2p without an answer to `DisconnectPeer`. It counts the calls that wait for one.
    struct NoDisconnect(Arc<AtomicUsize>);

    impl ColumnSource for NoDisconnect {
        async fn by_root(
            &self,
            _: Root,
            _: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            Fetched::default()
        }

        async fn invalid_kzg(&self, _: String) {
            struct Guard<'a>(&'a AtomicUsize);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            self.0.fetch_add(1, Ordering::AcqRel);
            let _guard = Guard(&self.0);
            std::future::pending().await
        }
    }

    struct NoKzg;

    impl KzgVerifier for NoKzg {
        async fn verify_cells(
            &self,
            _: Vec<ethswarm_proto::verify::KzgCellProof>,
            _: Duration,
        ) -> crate::verify::client::KzgOutcome {
            crate::verify::client::KzgOutcome::NoVerdict("test".into())
        }
    }

    /// The last column of the old sampling set is stored after the set grew, and before the fetcher saw that:
    /// the block is not available. The peers that were asked for the old columns are asked for the new ones.
    #[tokio::test]
    async fn a_sampling_set_that_grew_counts_before_the_fetcher_saw_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let (sampling, sampling_rx) = watch::channel(BTreeSet::from([1, 2]));
        let inputs = Inputs {
            sampling: sampling_rx,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        };
        let wait: GossipWait = Arc::new(|_| Duration::ZERO);
        let mut fetcher =
            Fetcher::<Minimal, _, _>::new(Arc::new(Empty), Arc::new(NoKzg), store, inputs, wait);
        let statuses = fetcher.statuses.subscribe();
        let status = || statuses.borrow().get(&ROOT).copied();
        fetcher.on_committed(commit(ROOT, SLOT));
        fetcher.on_stored(ROOT, None, &[1], None);
        fetcher.blocks.get_mut(&ROOT).unwrap().leave_out("a".into());
        assert_eq!(status(), Some(DaStatus::Pending));

        sampling.send_replace(BTreeSet::from([1, 2, 3]));
        fetcher.on_stored(ROOT, None, &[2], None);
        assert_eq!(status(), Some(DaStatus::Pending));
        assert!(!fetcher.blocks[&ROOT].tried.is_empty());
        fetcher.on_sampling();
        assert_eq!(status(), Some(DaStatus::Pending));
        assert!(fetcher.blocks[&ROOT].tried.is_empty());
        fetcher.on_stored(ROOT, None, &[3], None);
        assert_eq!(status(), Some(DaStatus::Available));
    }

    /// The refusals of a block that is not the head give one warning until finality moves. Those of a gossip
    /// column and of the head do not take its place, and each other failure of a write gives its own.
    #[tokio::test]
    async fn the_refused_columns_of_a_side_branch_give_one_warning_until_finality_moves() {
        const HEAD: Root = Root::repeat_byte(0x4e);
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let (finalized, final_seen) = watch::channel(0);
        let inputs = Inputs {
            sampling: watch::channel(BTreeSet::new()).1,
            head: watch::channel(Some(HEAD)).1,
            finalized: final_seen,
        };
        let wait: GossipWait = Arc::new(|_| Duration::ZERO);
        let mut fetcher =
            Fetcher::<Minimal, _, _>::new(Arc::new(Empty), Arc::new(NoKzg), store, inputs, wait);
        let log = Errors::default();
        let _guard = tracing::subscriber::set_default(log.clone());
        let warnings = || std::mem::take(&mut *log.0.lock().unwrap());
        let refused = |branch| Some(StoreError::OverBudget { branch });

        for root in [HEAD, ROOT] {
            fetcher.on_stored(root, None, &[], refused(Branch::Side));
        }
        assert!(
            warnings().is_empty(),
            "a column before its block is the head"
        );
        fetcher.on_stored(HEAD, Some(1), &[], refused(Branch::Side));
        let logged = warnings();
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("are not stored"), "{logged:?}");
        // The refusals did not take the one warning of this minute.
        fetcher.on_stored(ROOT, None, &[], Some(StoreError::MapFull));
        let logged = warnings();
        assert!(
            logged.iter().any(|line| line.contains("map is full")),
            "{logged:?}"
        );

        for job in 2..4 {
            fetcher.on_stored(ROOT, Some(job), &[], refused(Branch::Side));
        }
        let logged = warnings();
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("columns_mib"), "{logged:?}");

        for job in 4..6 {
            fetcher.on_stored(ROOT, Some(job), &[], refused(Branch::Canonical));
        }
        let logged = warnings();
        assert_eq!(logged.len(), 2, "{logged:?}");
        assert!(logged[0].contains("are not stored"), "{logged:?}");

        finalized.send_replace(SLOT);
        fetcher.on_finalized();
        for job in 6..8 {
            fetcher.on_stored(ROOT, Some(job), &[], refused(Branch::Side));
        }
        assert_eq!(warnings().len(), 1);
    }

    fn open_fetch<S: ColumnSource + 'static>(
        source: S,
        sampling: BTreeSet<ColumnIndex>,
        limits: FetchLimits,
        hold: Option<watch::Receiver<bool>>,
        head: Option<watch::Sender<Option<Root>>>,
    ) -> (
        ColumnFetch,
        Arc<ColumnWriter>,
        tempfile::TempDir,
        watch::Sender<Option<Root>>,
        watch::Sender<Slot>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let (head_tx, head_rx) = match head {
            Some(tx) => {
                let rx = tx.subscribe();
                (tx, rx)
            }
            None => watch::channel(None),
        };
        let (finalized_tx, finalized_rx) = watch::channel(0);
        let inputs = Inputs {
            sampling: watch::channel(sampling).1,
            head: head_rx,
            finalized: finalized_rx,
        };
        let mut fetcher = Fetcher::<Minimal, _, _>::new(
            Arc::new(source),
            Arc::new(NoKzg),
            Arc::clone(&store),
            inputs,
            Arc::new(|_| Duration::ZERO),
        )
        .with_limits(limits);
        if let Some(hold) = hold {
            fetcher = fetcher.with_write_hold(hold);
        }
        (fetcher.spawn(), store, dir, head_tx, finalized_tx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gossip_writes_stay_at_the_cap() {
        let (hold_tx, hold_rx) = watch::channel(false);
        let sampling: BTreeSet<_> = (0..10).collect();
        let (fetch, store, _dir, _, _) =
            open_fetch(Empty, sampling, FetchLimits::default(), Some(hold_rx), None);
        fetch.committed(CommittedBlock {
            root: ROOT,
            parent: Root::ZERO,
            slot: SLOT,
            commitments: [[7; 48]].into(),
        });
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        for index in 0..10 {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index,
                ssz: vec![index as u8; 32],
                source: None,
            });
        }
        until(|| fetch.gossip_writes_started() == 2).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(fetch.gossip_writes_started(), 2);
        hold_tx.send_replace(true);
        until(|| store.reader().columns_for_root(&ROOT.0).unwrap().len() == 10).await;
        assert_eq!(fetch.gossip_writes_started(), 10);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_duplicate_gossip_column_starts_one_write() {
        let (hold_tx, hold_rx) = watch::channel(false);
        let (fetch, store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([3]),
            FetchLimits::default(),
            Some(hold_rx),
            None,
        );
        fetch.committed(CommittedBlock {
            root: ROOT,
            parent: Root::ZERO,
            slot: SLOT,
            commitments: [[7; 48]].into(),
        });
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        for _ in 0..2 {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index: 3,
                ssz: vec![9; 32],
                source: None,
            });
        }
        until(|| fetch.gossip_writes_started() == 1).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(fetch.gossip_writes_started(), 1);
        hold_tx.send_replace(true);
        until(|| store.reader().columns_for_root(&ROOT.0).unwrap().len() == 1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_evicted_job_aborts_its_request() {
        let started = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicUsize::new(0));
        let (head, _) = watch::channel(None);
        let (fetch, _store, _dir, head, _) = open_fetch(
            Hang {
                started: Arc::clone(&started),
                live: Arc::clone(&live),
            },
            BTreeSet::from([1]),
            FetchLimits {
                max_jobs: 1,
                ..FetchLimits::default()
            },
            None,
            Some(head),
        );
        let commit = |root, slot| CommittedBlock {
            root,
            parent: Root::ZERO,
            slot,
            commitments: [[7; 48]].into(),
        };
        let one = Root::repeat_byte(1);
        let two = Root::repeat_byte(2);
        fetch.committed(commit(one, 10));
        until(|| started.load(Ordering::Relaxed) == 1).await;
        head.send_replace(Some(two));
        fetch.committed(commit(two, 11));
        until(|| started.load(Ordering::Relaxed) == 2 && live.load(Ordering::Relaxed) == 1).await;
    }

    fn one_blob(root: Root, index: ColumnIndex, slot: Slot) -> Vec<u8> {
        DataColumnSidecar::<Minimal> {
            index,
            column: vec![Default::default(); 1].try_into().unwrap(),
            kzg_proofs: vec![[0u8; 48]; 1].try_into().unwrap(),
            slot,
            beacon_block_root: root,
        }
        .as_ssz_bytes()
    }

    /// One preset-bound sidecar, then `index`, `slot` and `root` patched into its fixed part.
    fn preset_column(root: Root, index: ColumnIndex, slot: Slot) -> Vec<u8> {
        use std::sync::OnceLock;
        static TEMPLATE: OnceLock<Vec<u8>> = OnceLock::new();
        let template = TEMPLATE.get_or_init(|| {
            use consensus_types::caps::NetworkCaps;
            let n = NetworkCaps::PRESET_BOUND.max_blobs_per_block() as usize;
            DataColumnSidecar::<Minimal> {
                index: 0,
                column: vec![Default::default(); n].try_into().unwrap(),
                kzg_proofs: vec![[0u8; 48]; n].try_into().unwrap(),
                slot: 0,
                beacon_block_root: Root::ZERO,
            }
            .as_ssz_bytes()
        });
        let mut ssz = template.clone();
        ssz[0..8].copy_from_slice(&index.to_le_bytes());
        ssz[16..24].copy_from_slice(&slot.to_le_bytes());
        ssz[24..56].copy_from_slice(root.as_slice());
        ssz
    }

    fn held(fetch: &ColumnFetch) -> usize {
        fetch.retained.load(Ordering::Acquire)
    }

    /// The columns dropped for each of [`DropReason::ALL`].
    fn dropped(fetch: &ColumnFetch) -> [u64; 6] {
        DropReason::ALL.map(|reason| {
            let count = fetch.drops.counts.get_or_create(&reason.label());
            count.get()
        })
    }

    /// The first drop gives a warning. The next one comes a minute later, with the number of columns
    /// dropped since then. An expired column is only counted.
    #[tokio::test(start_paused = true)]
    async fn a_warning_of_dropped_columns_comes_once_in_a_minute() {
        let drops = Drops::default();
        assert_eq!(drops.count(DropReason::Expired), None);
        assert_eq!(drops.count(DropReason::Budget), Some(1));
        assert_eq!(drops.count(DropReason::Queue), None);
        tokio::time::advance(WARN_EVERY - Duration::from_millis(1)).await;
        assert_eq!(drops.count(DropReason::Early), None);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(drops.count(DropReason::Expired), None);
        assert_eq!(drops.count(DropReason::Early), Some(3));
        assert_eq!(drops.count(DropReason::Early), None);
    }

    #[tokio::test]
    async fn the_metrics_have_each_reason_and_the_retained_bytes() {
        let (fetch, _store, _dir, _, _) =
            open_fetch(Empty, BTreeSet::new(), FetchLimits::default(), None, None);
        let mut registry = Registry::default();
        fetch.register_metrics(&mut registry);
        fetch.drops.count(DropReason::Queue);
        assert!(try_retain(&fetch.retained, 77));
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
        for line in [
            "da_jobs_gave_up_total 0",
            "da_gossip_columns_dropped_total{reason=\"budget\"} 0",
            "da_gossip_columns_dropped_total{reason=\"queue\"} 1",
            "da_gossip_columns_dropped_total{reason=\"early\"} 0",
            "da_gossip_columns_dropped_total{reason=\"expired\"} 0",
            "da_gossip_columns_dropped_total{reason=\"no_verdict\"} 0",
            "da_gossip_columns_dropped_total{reason=\"store\"} 0",
            "da_gossip_column_retained_bytes 77",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}:\n{text}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_column_with_no_verdict_or_no_write_is_counted() {
        /// Not a column of the spec: the store refuses it.
        const NO_COLUMN: ColumnIndex = 128;
        let sampling = BTreeSet::from([3, NO_COLUMN]);
        let (fetch, store, _dir, _, _) =
            open_fetch(Empty, sampling, FetchLimits::default(), None, None);
        fetch.committed(CommittedBlock {
            root: ROOT,
            parent: Root::ZERO,
            slot: SLOT,
            commitments: [[7; 48]].into(),
        });
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        let send = |index, source: Option<&str>| {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index,
                ssz: one_blob(ROOT, index, SLOT),
                source: source.map(str::to_owned),
            });
        };
        send(3, Some("a"));
        until_for(10, || dropped(&fetch) == [0, 0, 0, 0, 1, 0]).await;
        send(NO_COLUMN, None);
        until_for(10, || dropped(&fetch) == [0, 0, 0, 0, 1, 1]).await;
        assert!(store.reader().columns_for_root(&ROOT.0).unwrap().is_empty());
    }

    async fn until_for(secs: u64, mut ready: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while !ready() {
            assert!(std::time::Instant::now() < deadline, "timed out");
            tokio::task::yield_now().await;
        }
    }

    /// What the peers do with one request.
    #[derive(Clone)]
    enum Turn {
        /// Each column that is asked for, after this time.
        After(Duration),
        /// Those of these columns that are asked for, at once.
        Only(Vec<ColumnIndex>),
        /// A peer without a column, after this time.
        Empty(Duration),
        /// No answer.
        Never,
        /// No peer is left to ask.
        NoPeer,
    }

    /// Peers for the requests in their order: one turn of `script` for each, and then `then`.
    struct Turns {
        script: Vec<Turn>,
        then: Turn,
        log: Arc<Asked>,
    }

    /// The requests of [`Turns`].
    #[derive(Default)]
    struct Asked {
        all: Mutex<Vec<(Root, BTreeSet<ColumnIndex>)>>,
        /// Those without an answer, and the most of them at one time.
        open: AtomicUsize,
        most: AtomicUsize,
    }

    impl Asked {
        fn count(&self) -> usize {
            self.all.lock().unwrap().len()
        }
    }

    fn turns(script: impl Into<Vec<Turn>>, then: Turn) -> (Turns, Arc<Asked>) {
        let log = Arc::<Asked>::default();
        let turns = Turns {
            script: script.into(),
            then,
            log: Arc::clone(&log),
        };
        (turns, log)
    }

    impl ColumnSource for Turns {
        async fn by_root(
            &self,
            root: Root,
            columns: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            struct Open<'a>(&'a AtomicUsize);
            impl Drop for Open<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let turn = {
                let mut all = self.log.all.lock().unwrap();
                all.push((root, columns.clone()));
                all.len()
            };
            let open = self.log.open.fetch_add(1, Ordering::AcqRel) + 1;
            self.log.most.fetch_max(open, Ordering::AcqRel);
            let _open = Open(&self.log.open);
            let only = match self.script.get(turn - 1).unwrap_or(&self.then) {
                Turn::After(wait) => {
                    tokio::time::sleep(*wait).await;
                    None
                }
                Turn::Only(only) => Some(only.clone()),
                Turn::Empty(wait) => {
                    tokio::time::sleep(*wait).await;
                    Some(Vec::new())
                }
                Turn::Never => std::future::pending().await,
                Turn::NoPeer => None,
            };
            let no_peer = matches!(
                self.script.get(turn - 1).unwrap_or(&self.then),
                Turn::NoPeer
            );
            let sent = columns
                .into_iter()
                .filter(|i| !no_peer && only.as_ref().is_none_or(|only| only.contains(i)));
            Fetched {
                peer: (!no_peer).then(|| format!("peer-{turn}")),
                columns: sent.map(|i| one_blob(root, i, SLOT)).collect(),
                none_left: no_peer,
            }
        }
    }

    struct ValidKzg;

    impl KzgVerifier for ValidKzg {
        async fn verify_cells(
            &self,
            _: Vec<ethswarm_proto::verify::KzgCellProof>,
            _: Duration,
        ) -> crate::verify::client::KzgOutcome {
            crate::verify::client::KzgOutcome::Valid
        }
    }

    /// A fetcher on `source` whose payloads are due, with a cl-verify that takes each column.
    fn fetch_from(
        source: Turns,
        sampling: BTreeSet<ColumnIndex>,
        limits: FetchLimits,
    ) -> (ColumnFetch, Arc<ColumnWriter>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let inputs = Inputs {
            sampling: watch::channel(sampling).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        };
        let (source, kzg) = (Arc::new(source), Arc::new(ValidKzg));
        let payload_is_due = Arc::new(|_| Duration::ZERO);
        let fetcher =
            Fetcher::<Minimal, _, _>::new(source, kzg, Arc::clone(&store), inputs, payload_is_due);
        (fetcher.with_limits(limits).spawn(), store, dir)
    }

    async fn complete(fetch: &ColumnFetch, root: Root) {
        ended(fetch, root, FetchResult::Complete).await;
    }

    async fn ended(fetch: &ColumnFetch, root: Root, result: FetchResult) {
        let mut results = fetch.results();
        let done = results.wait_for(|all| all.get(&root) == Some(&result));
        let done = tokio::time::timeout(Duration::from_secs(600), done).await;
        done.expect("the columns come").unwrap();
    }

    const NOW: Duration = Duration::ZERO;

    /// A fetcher on `source` whose payloads are due after 9 s, and the hold of its writes.
    fn waiting_fetch(
        source: Turns,
    ) -> (
        ColumnFetch,
        watch::Sender<bool>,
        Arc<ColumnWriter>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let inputs = Inputs {
            sampling: watch::channel([3, 9].into()).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        };
        let (source, kzg) = (Arc::new(source), Arc::new(ValidKzg));
        let wait = Arc::new(|_| Duration::from_secs(9));
        let (hold, held) = watch::channel(true);
        let fetcher = Fetcher::<Minimal, _, _>::new(source, kzg, Arc::clone(&store), inputs, wait);
        (fetcher.with_write_hold(held).spawn(), hold, store, dir)
    }

    /// #2158: the job of a block waits for gossip until the payload is due. When the builder is known
    /// to have sent the payload, the missing columns are asked for at once. A column that gossip
    /// brought and that is on its way to the store is not asked for.
    #[tokio::test(start_paused = true)]
    async fn a_released_block_does_not_wait_for_gossip() {
        let (source, asked) = turns([], Turn::After(NOW));
        let (fetch, hold, _store, _dir) = waiting_fetch(source);
        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(asked.count(), 0, "gossip has its time");
        hold.send(false).unwrap();
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 3,
            ssz: one_blob(ROOT, 3, SLOT),
            source: None,
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        fetch.released(commit(ROOT, SLOT));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(*asked.all.lock().unwrap(), [(ROOT, [9].into())]);
        hold.send(true).unwrap();
        complete(&fetch, ROOT).await;
        assert!(
            start.elapsed() < Duration::from_secs(9),
            "before the payload is due"
        );
        assert_eq!(asked.count(), 1);
    }

    /// #2158: a gossip column that was dropped before its check, and before its block was committed,
    /// does not come again. So the job of that block does not wait for gossip.
    #[tokio::test(start_paused = true)]
    async fn a_block_with_a_dropped_column_does_not_wait_for_gossip() {
        let (source, asked) = turns([], Turn::After(NOW));
        let (fetch, _hold, _store, _dir) = waiting_fetch(source);
        // One peer past its share of the early buffer: its oldest column leaves.
        for index in 10..=10 + MAX_EARLY_PER_PEER as ColumnIndex {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index,
                ssz: one_blob(ROOT, index, SLOT),
                source: Some("a".into()),
            });
        }
        until_for(10, || dropped(&fetch).iter().sum::<u64>() > 0).await;
        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!((start.elapsed(), asked.count()), (NOW, 1));
    }

    /// #2145: the columns of a block that the core does not have yet are asked for at once. The
    /// answer is held as it came. Nothing of it is stored, and the block has no status, before the
    /// core commits the block. The commit needs no request then.
    #[tokio::test(start_paused = true)]
    async fn the_columns_of_a_block_that_is_ahead_wait_for_its_commit() {
        const WAIT: Duration = Duration::from_millis(300);
        let (source, asked) = turns([], Turn::After(WAIT));
        let (fetch, store, _dir) = fetch_from(source, [3, 9].into(), FetchLimits::default());
        let stored = |root: Root| store.reader().columns_for_root(&root.0).unwrap().len();
        fetch.expected(commit(ROOT, SLOT));
        tokio::time::sleep(2 * WAIT).await;
        assert_eq!((asked.count(), stored(ROOT)), (1, 0));
        assert!(held(&fetch) > 0, "the answer is held");
        assert!(!fetch.statuses().borrow().contains_key(&ROOT));

        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!((asked.count(), stored(ROOT)), (1, 2));
        assert_eq!((start.elapsed(), held(&fetch)), (NOW, 0));
    }

    /// The blocks that are ahead have a limit. One whose commit does not come gives its bytes back
    /// after the time of a job, and the job of a later commit asks again.
    #[tokio::test(start_paused = true)]
    async fn a_block_that_is_ahead_and_does_not_come_is_dropped() {
        let (source, asked) = turns([], Turn::After(NOW));
        let limits = FetchLimits::default();
        let (fetch, _store, _dir) = fetch_from(source, [3].into(), limits);
        for n in 1..=MAX_AHEAD_BLOCKS as u8 + 2 {
            fetch.expected(commit(Root::repeat_byte(n), SLOT));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(asked.count(), MAX_AHEAD_BLOCKS);
        assert!(held(&fetch) > 0);

        tokio::time::sleep(limits.job_time).await;
        assert_eq!(held(&fetch), 0);
        fetch.committed(commit(Root::repeat_byte(1), SLOT));
        complete(&fetch, Root::repeat_byte(1)).await;
        assert_eq!(asked.count(), MAX_AHEAD_BLOCKS + 1);
    }

    /// The room of an honest answer is taken before its request, in [`MAX_AHEAD_BYTES`]. So no
    /// answer of that size is dropped, which cl-p2p would count against its peer when another
    /// peer brings the columns.
    #[tokio::test(start_paused = true)]
    async fn the_room_of_an_answer_ahead_is_taken_before_its_request() {
        let (source, asked) = turns([], Turn::Never);
        let limits = FetchLimits::default();
        let (fetch, _store, _dir) = fetch_from(source, (0..128).collect(), limits);
        let column = SIDECAR_FIXED_BYTES + 8 * (2048 + PROOF_BYTES);
        let fit = MAX_AHEAD_BYTES / (128 * column);
        assert!(fit < MAX_AHEAD_BLOCKS, "{fit} blocks fit");
        for n in 1..=MAX_AHEAD_BLOCKS as u8 {
            let commitments = [[7; 48]; 8].into();
            fetch.expected(CommittedBlock {
                commitments,
                ..commit(Root::repeat_byte(n), SLOT)
            });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!((asked.count(), held(&fetch)), (fit, fit * 128 * column));
    }

    /// A committed block takes the place of a request for a block that is ahead. The answers of
    /// that block that are here stay for its commit, and their columns are not asked for again.
    #[tokio::test(start_paused = true)]
    async fn the_answers_of_a_block_ahead_stay_when_its_request_loses_its_place() {
        let (source, asked) = turns([Turn::Only(vec![3]), Turn::Never], Turn::After(NOW));
        let limits = FetchLimits {
            max_jobs: 1,
            ..FetchLimits::default()
        };
        let (fetch, _store, _dir) = fetch_from(source, [3, 9].into(), limits);
        let other = Root::repeat_byte(8);
        fetch.expected(commit(ROOT, SLOT));
        tokio::time::sleep(Duration::from_millis(1)).await;
        fetch.committed(commit(other, SLOT));
        complete(&fetch, other).await;
        assert_eq!((asked.count(), asked.open.load(Ordering::Acquire)), (3, 0));

        fetch.committed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        let all = asked.all.lock().unwrap();
        assert_eq!((all.len(), &all[3]), (4, &(ROOT, [9].into())));
    }

    /// #2145: a peer that does not answer holds a block up for the time of a request. When another
    /// block waits for the payload, a second peer is asked after [`FetchLimits::hedge_after`], and
    /// its columns complete the block. Without such a block no second request goes out.
    #[tokio::test(start_paused = true)]
    async fn a_second_peer_is_asked_when_the_first_one_is_slow() {
        let (source, asked) = turns([Turn::Never, Turn::Never], Turn::After(NOW));
        let limits = FetchLimits::default();
        let (fetch, store, _dir) = fetch_from(source, [3, 9].into(), limits);
        fetch.committed(commit(Root::repeat_byte(8), SLOT));
        tokio::time::sleep(4 * limits.hedge_after).await;
        assert_eq!(asked.count(), 1, "no block waits");

        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        tokio::time::sleep(limits.hedge_after / 2).await;
        fetch.needed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!(start.elapsed(), limits.hedge_after);
        assert_eq!(asked.count(), 3);
        assert_eq!(store.reader().columns_for_root(&ROOT.0).unwrap().len(), 2);
    }

    /// A fetcher that samples the columns 3 and 9 and does not wait for gossip. It is not spawned:
    /// the test calls it.
    fn at_hand(dir: &std::path::Path) -> Fetcher<Minimal, Empty, NoKzg> {
        let store = Arc::new(ColumnWriter::open_seeded(dir).unwrap());
        let inputs = Inputs {
            sampling: watch::channel([3, 9].into()).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        };
        let wait: GossipWait = Arc::new(|_| Duration::ZERO);
        Fetcher::new(Arc::new(Empty), Arc::new(NoKzg), store, inputs, wait)
    }

    /// With one place left for a second request, the block that another one waits for gets it, and
    /// not a block that is only near the head, also when that one has the lower slot.
    #[tokio::test(start_paused = true)]
    async fn a_needed_block_gets_its_second_request_before_a_block_near_the_head() {
        const NEEDED: Root = Root::repeat_byte(8);
        // The table of the blocks has another order each time.
        for _ in 0..16 {
            let dir = tempfile::tempdir().unwrap();
            let limits = FetchLimits {
                max_jobs: 3,
                ..FetchLimits::default()
            };
            let near: Near = Arc::new(|_| true);
            let mut fetcher = at_hand(dir.path()).with_limits(limits).with_near(near);
            fetcher.on_committed(commit(ROOT, SLOT));
            fetcher.on_needed(commit(NEEDED, SLOT + 1));
            fetcher.on_timer();
            tokio::time::advance(limits.hedge_after).await;
            fetcher.on_timer();
            let has_second = |root| {
                let job = fetcher.blocks[&root].job.as_ref().expect("a job");
                job.spare.is_some()
            };
            assert_eq!((has_second(NEEDED), has_second(ROOT)), (true, false));
        }
    }

    /// A block is near the head while its slot is at most [`NEAR_HEAD_SLOTS`] behind the slot of the
    /// wall clock, and each block is before genesis.
    #[test]
    fn a_block_is_near_the_head_for_two_slots_after_its_own() {
        let (genesis, slot_ms) = (1_000_000, 12_000);
        let at = |slot: u64, ms: u64| genesis + slot * slot_ms + ms;
        for (slot, now, near) in [
            (10, at(10, 0), true),
            (10, at(12, 11_999), true),
            (10, at(13, 0), false),
            (10, at(3, 0), true),
            (0, at(2, 11_999), true),
            (0, at(3, 0), false),
            (0, genesis - 1, true),
            (7, 0, true),
            (u64::MAX, at(13, 0), true),
        ] {
            let is_near = is_near_head(genesis, slot_ms, slot, now);
            assert_eq!(is_near, near, "slot {slot} at {now}");
        }
        // A slot of no time divides by 1 ms.
        assert!(is_near_head(genesis, 0, 10, genesis + 12));
        assert!(!is_near_head(genesis, 0, 10, genesis + 13));
    }

    /// #2167: the end of the requests by root for a block near the head has one log line. It says why
    /// the first request went, if the columns are stored, the time from that request, the number of
    /// requests, and if the second peer brought the columns. A block that is not near the head has
    /// no line.
    #[tokio::test(start_paused = true)]
    async fn the_requests_of_a_block_near_the_head_have_one_log_line() {
        const FAR: Root = Root::repeat_byte(8);
        let dir = tempfile::tempdir().unwrap();
        let mut fetcher = at_hand(dir.path()).with_near(Arc::new(|slot| slot == SLOT));
        fetcher.on_committed(commit(ROOT, SLOT));
        fetcher.on_committed(commit(FAR, SLOT - 1));
        fetcher.on_timer();
        tokio::time::advance(Duration::from_secs(1)).await;
        fetcher.hedge(ROOT);
        fetcher.hedge(FAR);
        let job = fetcher.blocks[&ROOT].job.as_ref().expect("a job");
        let second = job.spare.as_ref().expect("a second request").id;
        tokio::time::advance(Duration::from_millis(500)).await;
        for root in [ROOT, FAR] {
            fetcher.on_stored(root, Some(second), &[3, 9], None);
        }
        let told = |root| {
            fetcher.blocks[&root]
                .requests
                .and_then(|requests| requests.told)
        };
        let (why, found, by_second) = ("after_gossip_wait", true, true);
        let line = Ended {
            why,
            found,
            ms: 1500,
            requests: 2,
            by_second,
        };
        assert_eq!((told(ROOT), told(FAR)), (Some(line), None));
    }

    /// [`fetch_from`], for which a block of [`SLOT`] or later is near the head.
    fn fetch_near_the_head(
        source: Turns,
        wait: Duration,
        subscribed: Option<BTreeSet<ColumnIndex>>,
    ) -> (ColumnFetch, Arc<ColumnWriter>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let inputs = Inputs {
            sampling: watch::channel([3, 9].into()).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        };
        let (source, kzg) = (Arc::new(source), Arc::new(ValidKzg));
        let wait = Arc::new(move |_| wait);
        let mut fetcher =
            Fetcher::<Minimal, _, _>::new(source, kzg, Arc::clone(&store), inputs, wait)
                .with_near(Arc::new(|slot| slot >= SLOT));
        if let Some(subscribed) = subscribed {
            fetcher = fetcher.with_subscribed(watch::channel(subscribed).1);
        }
        (fetcher.spawn(), store, dir)
    }

    /// #2167: the columns of a block near the head are known to be missing once gossip had its
    /// time. A peer that does not answer gets a second peer beside it after
    /// [`FetchLimits::hedge_after`], with no block that waits for the payload. A block that is not
    /// near the head gets none. The second requests are of the requests of the round, as those of
    /// a block that another one waits for.
    #[tokio::test(start_paused = true)]
    async fn a_block_near_the_head_gets_a_second_peer_with_no_block_that_waits() {
        let limits = FetchLimits::default();
        let (source, asked) = turns([Turn::Never, Turn::Never], Turn::After(NOW));
        let (fetch, store, _dir) = fetch_near_the_head(source, NOW, None);
        fetch.committed(commit(Root::repeat_byte(8), SLOT - 1));
        tokio::time::sleep(4 * limits.hedge_after).await;
        assert_eq!(asked.count(), 1, "not near the head");

        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!(start.elapsed(), limits.hedge_after);
        assert_eq!(asked.count(), 3);
        assert_eq!(store.reader().columns_for_root(&ROOT.0).unwrap().len(), 2);

        let (source, asked) = turns([], Turn::Never);
        let (fetch, _store, _dir) = fetch_near_the_head(source, NOW, None);
        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        ended(&fetch, ROOT, FetchResult::GaveUp).await;
        let silent = limits.request_time + ANSWER_GRACE;
        assert_eq!(
            (asked.count(), start.elapsed()),
            (limits.max_attempts, 2 * silent)
        );
    }

    /// Before the payload is due no peer must have the columns, so a request in the wait for gossip
    /// gets no second peer near the head. The first request after that wait gets one.
    #[tokio::test(start_paused = true)]
    async fn a_request_in_the_wait_for_gossip_gets_no_second_peer_near_the_head() {
        let limits = FetchLimits::default();
        let due = Duration::from_secs(9);
        let (source, asked) = turns([Turn::Never, Turn::Never], Turn::After(NOW));
        let (fetch, _store, _dir) = fetch_near_the_head(source, due, Some([3].into()));
        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        tokio::time::sleep(due).await;
        assert_eq!(*asked.all.lock().unwrap(), [(ROOT, [9].into())]);
        complete(&fetch, ROOT).await;
        // The request of the wait ends, and the next one has its second peer.
        let silent = limits.request_time + ANSWER_GRACE;
        assert_eq!(
            (asked.count(), start.elapsed()),
            (3, silent + limits.hedge_after)
        );
    }

    /// The block that another one waits for takes the place of a request for a block that is
    /// ahead, when it must ask a second peer.
    #[tokio::test(start_paused = true)]
    async fn a_needed_block_takes_the_place_of_a_request_ahead() {
        let (source, asked) = turns([Turn::Never, Turn::Never], Turn::After(NOW));
        let limits = FetchLimits {
            max_jobs: 2,
            ..FetchLimits::default()
        };
        let (fetch, _store, _dir) = fetch_from(source, [3].into(), limits);
        let start = Instant::now();
        fetch.committed(commit(ROOT, SLOT));
        fetch.expected(commit(Root::repeat_byte(8), SLOT));
        fetch.needed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!(start.elapsed(), limits.hedge_after);
        assert_eq!((asked.count(), asked.most.load(Ordering::Acquire)), (3, 2));
    }

    /// A round asks [`FetchLimits::max_attempts`] peers that bring no column, and the second requests
    /// are of those: with peers that have no column, and with peers that do not answer. A second
    /// request that takes the place of the first one does not start the count again.
    #[tokio::test(start_paused = true)]
    async fn the_second_requests_are_of_the_attempts_of_a_round() {
        let limits = FetchLimits::default();
        let late = Duration::from_millis(1500);
        let silent = limits.request_time + ANSWER_GRACE;
        // The second request goes `hedge_after` after the first one, and the third one that long
        // after the second one, which has the place of the first one by then. With peers that do
        // not answer, the third one goes when the first one is over. It has no second request.
        // In the last case the second request is over before the first one.
        let cases = [
            (vec![], Turn::Empty(late), 2 * limits.hedge_after + late),
            (vec![], Turn::Never, silent + silent),
            (vec![Turn::Never], Turn::Empty(NOW), silent),
        ];
        for (script, turn, took) in cases {
            let (source, asked) = turns(script, turn);
            let (fetch, _store, _dir) = fetch_from(source, [3, 9].into(), limits);
            let start = Instant::now();
            fetch.committed(commit(ROOT, SLOT));
            fetch.needed(commit(ROOT, SLOT));
            ended(&fetch, ROOT, FetchResult::GaveUp).await;
            assert_eq!(
                (asked.count(), start.elapsed()),
                (limits.max_attempts, took)
            );
            assert_eq!(asked.open.load(Ordering::Acquire), 0, "no request goes on");
        }
    }

    /// The first request of a job ended and the block is not complete. The second request, which
    /// is out, goes on as its request: the job asks no peer again for the same columns, and does
    /// not end because cl-p2p has no other peer for them.
    #[tokio::test(start_paused = true)]
    async fn the_second_request_goes_on_when_the_first_one_ends() {
        const WAIT: Duration = Duration::from_millis(300);
        let (source, asked) = turns([Turn::Only(vec![3]), Turn::After(WAIT)], Turn::NoPeer);
        let (fetch, _store, _dir) = fetch_from(source, [3, 9].into(), FetchLimits::default());
        let start = Instant::now();
        fetch.expected(commit(ROOT, SLOT));
        tokio::time::sleep(WAIT / 2).await;
        // One answer is here, and the request for the other column is out.
        fetch.committed(commit(ROOT, SLOT));
        complete(&fetch, ROOT).await;
        assert_eq!((start.elapsed(), asked.count()), (WAIT, 2));
    }

    /// The requests that are out stay within [`FetchLimits::max_jobs`], with the second requests:
    /// a new job takes the place of one, and a job takes a request that was ahead as its second
    /// one only if it has a place.
    #[tokio::test(start_paused = true)]
    async fn the_requests_that_are_out_stay_within_the_limit() {
        let (source, asked) = turns([], Turn::Never);
        let limits = FetchLimits {
            max_jobs: 2,
            ..FetchLimits::default()
        };
        let (fetch, _store, _dir) = fetch_from(source, [3].into(), limits);
        fetch.committed(commit(ROOT, SLOT));
        fetch.needed(commit(ROOT, SLOT));
        tokio::time::sleep(limits.hedge_after + Duration::from_millis(1)).await;
        assert_eq!(asked.open.load(Ordering::Acquire), 2, "a second peer");
        fetch.committed(commit(Root::repeat_byte(8), SLOT));
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!((asked.count(), asked.most.load(Ordering::Acquire)), (3, 2));
        // The second request that lost its place was one of the requests of its round.
        ended(&fetch, ROOT, FetchResult::GaveUp).await;
        let of_root = |all: &[(Root, BTreeSet<ColumnIndex>)]| {
            all.iter().filter(|(root, _)| *root == ROOT).count()
        };
        assert_eq!(of_root(&asked.all.lock().unwrap()), limits.max_attempts);
        assert_eq!(asked.most.load(Ordering::Acquire), 2);

        let (source, asked) = turns([Turn::Only(vec![3])], Turn::Never);
        let limits = FetchLimits {
            max_jobs: 1,
            ..FetchLimits::default()
        };
        let (fetch, _store, _dir) = fetch_from(source, [3, 9].into(), limits);
        fetch.expected(commit(ROOT, SLOT));
        tokio::time::sleep(Duration::from_millis(1)).await;
        fetch.committed(commit(ROOT, SLOT));
        tokio::time::sleep(Duration::from_millis(1)).await;
        // The check of the answer that was here, and then one request: never both.
        assert_eq!((asked.count(), asked.most.load(Ordering::Acquire)), (3, 1));
    }

    fn commit(root: Root, slot: Slot) -> CommittedBlock {
        CommittedBlock {
            root,
            parent: Root::ZERO,
            slot,
            commitments: [[7; 48]].into(),
        }
    }

    /// The call that disconnects the sender of a bad gossip column ends after its time, and holds no
    /// bytes of the column.
    #[tokio::test(start_paused = true)]
    async fn a_disconnect_without_an_answer_ends_and_holds_no_column() {
        let calls = Arc::new(AtomicUsize::new(0));
        let source = NoDisconnect(Arc::clone(&calls));
        let sampling = BTreeSet::from([3]);
        let (fetch, _store, _dir, _, _) =
            open_fetch(source, sampling, FetchLimits::default(), None, None);
        fetch.committed(commit(ROOT, SLOT));
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 3,
            ssz: one_blob(ROOT, 3, SLOT + 1),
            source: Some("a".into()),
        });
        until(|| calls.load(Ordering::Acquire) == 1).await;
        assert_eq!(held(&fetch), 0);
        tokio::time::sleep(CONFIRM_TIME - Duration::from_millis(1)).await;
        assert_eq!(calls.load(Ordering::Acquire), 1);
        tokio::time::sleep(Duration::from_millis(2)).await;
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    /// Real sidecars fill the retained-byte cap. The next column is dropped, the counter never
    /// passes the cap, and every release path returns the counter to 0.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn retained_column_bytes_stay_under_the_cap() {
        let sample = one_blob(ROOT, 4, 11);
        assert_eq!(super::sidecar_slot(&sample), Some(11));
        let decoded = DataColumnSidecar::<Minimal>::from_ssz_bytes(&sample).unwrap();
        assert_eq!(
            (decoded.index, decoded.slot, decoded.beacon_block_root),
            (4, 11, ROOT)
        );
        let wide = preset_column(ROOT, 0, SLOT);
        assert_eq!(super::sidecar_slot(&wide), Some(SLOT));
        assert!(wide.len() > RETAINED_COLUMN_BYTES / 64);

        let sampling: BTreeSet<_> = (0..40).collect();
        let (hold_tx, hold_rx) = watch::channel(false);
        let (fetch, store, _dir, _, _) =
            open_fetch(Empty, sampling, FetchLimits::default(), Some(hold_rx), None);
        fetch.committed(commit(ROOT, SLOT));
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;

        let mut lost = None;
        let mut accepted = 0usize;
        for index in 0..40 {
            let ssz = preset_column(ROOT, index, SLOT);
            let n = ssz.len();
            let before = held(&fetch);
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index,
                ssz,
                source: None,
            });
            let after = held(&fetch);
            assert!(after <= RETAINED_COLUMN_BYTES, "retained {after}");
            if before.saturating_add(n) > RETAINED_COLUMN_BYTES {
                assert_eq!(after, before, "a column past the cap is kept");
                lost = Some(index);
                break;
            }
            assert!(after >= before);
            accepted += 1;
        }
        let lost = lost.expect("the cap was never reached");
        assert!(accepted > 1);
        assert_eq!(dropped(&fetch), [1, 0, 0, 0, 0, 0]);
        assert!(held(&fetch) > RETAINED_COLUMN_BYTES / 2);

        hold_tx.send_replace(true);
        until_for(60, || {
            store.reader().columns_for_root(&ROOT.0).unwrap().len() == accepted
        })
        .await;
        let stored = store.reader().columns_for_root(&ROOT.0).unwrap();
        assert!(stored.iter().all(|(index, _)| *index != lost));
        until_for(10, || held(&fetch) == 0).await;

        // Channel full: the send that does not fit is released at once. The queued columns are
        // copies of one index, so the fetcher releases each extra when it reads it. Column
        // indexes stop at 128, short of the channel, so the depth is not one column per index.
        let n = sample.len();
        let (hold_tx, hold_rx) = watch::channel(false);
        let (fetch, store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([0, 1]),
            FetchLimits::default(),
            Some(hold_rx),
            None,
        );
        fetch.committed(commit(ROOT, SLOT));
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        for index in 0..2 {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index,
                ssz: one_blob(ROOT, index, SLOT),
                source: None,
            });
        }
        until(|| fetch.gossip_writes_started() == 2).await;
        for _ in 0..super::QUEUE {
            fetch.gossip(GossipColumn {
                block_root: ROOT,
                index: 0,
                ssz: one_blob(ROOT, 0, SLOT),
                source: None,
            });
        }
        let full = held(&fetch);
        assert_eq!(full, (super::QUEUE + 2) * n);
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 1,
            ssz: one_blob(ROOT, 1, SLOT),
            source: None,
        });
        assert_eq!(held(&fetch), full, "a column past a full channel is kept");
        assert_eq!(dropped(&fetch), [0, 1, 0, 0, 0, 0]);
        hold_tx.send_replace(true);
        until_for(30, || held(&fetch) == 0).await;
        assert_eq!(store.reader().columns_for_root(&ROOT.0).unwrap().len(), 2);
        assert_eq!(dropped(&fetch), [0, 1, 0, 0, 0, 0], "a copy is not counted");

        // Early eviction drops the oldest column's bytes. The block then wants none of them,
        // and the buffer releases the rest.
        let (fetch, store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([999]),
            FetchLimits::default(),
            None,
            None,
        );
        let early_root = Root::repeat_byte(3);
        for index in 0..super::MAX_EARLY_COLUMNS as ColumnIndex + 1 {
            fetch.gossip(GossipColumn {
                block_root: early_root,
                index,
                ssz: one_blob(early_root, index, SLOT),
                source: None,
            });
        }
        until(|| dropped(&fetch) == [0, 0, 1, 0, 0, 0]).await;
        assert_eq!(held(&fetch), super::MAX_EARLY_COLUMNS * n);
        fetch.committed(commit(early_root, SLOT));
        until_for(10, || held(&fetch) == 0).await;
        assert!(store
            .reader()
            .columns_for_root(&early_root.0)
            .unwrap()
            .is_empty());

        // A second copy is released, and the write that finishes releases the first.
        let (hold_tx, hold_rx) = watch::channel(false);
        let (fetch, store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([3]),
            FetchLimits::default(),
            Some(hold_rx),
            None,
        );
        fetch.committed(commit(ROOT, SLOT));
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        let column = one_blob(ROOT, 3, SLOT);
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 3,
            ssz: column.clone(),
            source: None,
        });
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 3,
            ssz: column,
            source: None,
        });
        until(|| fetch.gossip_writes_started() == 1 && held(&fetch) == n).await;
        hold_tx.send_replace(true);
        until(|| store.reader().columns_for_root(&ROOT.0).unwrap().len() == 1).await;
        until_for(10, || held(&fetch) == 0).await;

        // The write task is aborted with the fetcher. Its guard releases the bytes.
        let (_hold_tx, hold_rx) = watch::channel(false);
        let (fetch, _store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([3]),
            FetchLimits::default(),
            Some(hold_rx),
            None,
        );
        fetch.committed(commit(ROOT, SLOT));
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        let retained = Arc::clone(&fetch.retained);
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 3,
            ssz: one_blob(ROOT, 3, SLOT),
            source: None,
        });
        until(|| fetch.gossip_writes_started() == 1 && retained.load(Ordering::Acquire) == n).await;
        drop(fetch);
        until_for(10, || retained.load(Ordering::Acquire) == 0).await;
    }

    /// A peer keeps its newest columns up to its share. A full buffer drops one of the peer that has the
    /// most, and no column that is checked already.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn one_peer_does_not_push_out_the_early_columns_of_the_others() {
        let limits = FetchLimits::default();
        let (fetch, _store, _dir, _, _) =
            open_fetch(Empty, BTreeSet::from([1]), limits, None, None);
        let unknown = Root::repeat_byte(9);
        let send = |peer: Option<&str>, index| {
            fetch.gossip(GossipColumn {
                block_root: unknown,
                index,
                ssz: one_blob(unknown, index, SLOT),
                source: peer.map(str::to_owned),
            });
        };
        let kept = |peer: Option<&str>| -> Vec<ColumnIndex> {
            let early = fetch.early.lock().unwrap_or_else(PoisonError::into_inner);
            let of = early.iter().filter(|e| e.column.source.as_deref() == peer);
            of.map(|e| e.column.index).collect()
        };
        let share = super::MAX_EARLY_PER_PEER as ColumnIndex;
        let queued = || fetch.columns.max_capacity() - fetch.columns.capacity();
        send(None, 0);
        send(Some("honest"), 0);
        for index in 0..2 * share {
            send(Some("a"), index);
        }
        until(|| queued() == 0 && kept(Some("a")).last() == Some(&(2 * share - 1))).await;
        let newest: Vec<_> = (share..2 * share).collect();
        assert_eq!(kept(Some("a")), newest);
        assert_eq!(dropped(&fetch), [0, 0, share, 0, 0, 0]);

        for peer in ["b", "c", "d"] {
            (0..share).for_each(|index| send(Some(peer), index));
        }
        until(|| queued() == 0 && kept(Some("d")).last() == Some(&(share - 1))).await;
        // Four shares, the column of the honest peer and the checked one: two are too many.
        assert_eq!(kept(Some("honest")), [0]);
        assert_eq!(kept(None), [0]);
        let all = fetch.early.lock().unwrap().len();
        assert_eq!(all, super::MAX_EARLY_COLUMNS);
        send(Some("honest"), 1);
        until(|| kept(Some("honest")) == [0, 1]).await;
        assert_eq!(kept(None), [0]);

        // By bytes, a column that is not checked cannot take the place of one that is.
        let early = VecDeque::from([super::EarlyColumn {
            column: GossipColumn {
                block_root: unknown,
                index: 0,
                ssz: vec![0; 8],
                source: None,
            },
            at: Instant::now(),
            slot: None,
        }]);
        let mut new = early[0].column.clone();
        let size = |column: &GossipColumn| column.ssz.len();
        assert_eq!(super::early_victim(&early, &new, size), Some(0));
        new.source = Some("a".into());
        assert_eq!(super::early_victim(&early, &new, size), None);
    }

    #[test]
    fn a_tie_drops_the_oldest_early_column_of_another_peer() {
        let column = |peer: &str, index| GossipColumn {
            block_root: Root::repeat_byte(9),
            index,
            ssz: vec![0; 8],
            source: Some(peer.to_owned()),
        };
        let early = |peers: &[&str]| -> VecDeque<_> {
            let columns = peers
                .iter()
                .zip(0..)
                .map(|(&peer, index)| column(peer, index));
            let entry = |column| super::EarlyColumn {
                column,
                at: Instant::now(),
                slot: None,
            };
            columns.map(entry).collect()
        };
        let victim =
            |peers: &[&str], new| super::early_victim(&early(peers), &column(new, 9), |_| 1);
        // The peer of the new column has none yet, as many as another one with it, and the most.
        assert_eq!(victim(&["a", "b", "c"], "honest"), Some(0));
        assert_eq!(victim(&["a", "b", "b", "c"], "a"), Some(1));
        assert_eq!(victim(&["b", "a", "a", "c"], "a"), Some(1));
        // Another peer has more.
        assert_eq!(victim(&["a", "b", "b", "b"], "a"), Some(1));
    }

    /// Unknown columns may fill the early buffer up to the byte cap. A column of a block the
    /// fetcher already knows is still stored: the oldest early column makes room for it.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_full_early_buffer_still_stores_a_known_column() {
        let (fetch, store, _dir, _, _) = open_fetch(
            Empty,
            BTreeSet::from([1]),
            FetchLimits::default(),
            None,
            None,
        );
        let unknown = Root::repeat_byte(9);
        let wide = preset_column(unknown, 0, 80).len();
        let mut saw_cap = false;
        for index in 0..40 {
            let ssz = preset_column(unknown, index, 80);
            let before = held(&fetch);
            fetch.gossip(GossipColumn {
                block_root: unknown,
                index,
                ssz,
                source: None,
            });
            let after = held(&fetch);
            assert!(after <= RETAINED_COLUMN_BYTES, "retained {after}");
            if before.saturating_add(wide) > RETAINED_COLUMN_BYTES {
                saw_cap = true;
            }
            tokio::task::yield_now().await;
        }
        assert!(saw_cap, "the unknown columns never filled the byte cap");
        // The byte budget has to sit in the early buffer. Bytes still in the channel are not
        // columns `evict_early_for` can drop, so a known column would be refused for the wrong reason.
        until_for(5, || {
            let early = fetch.early.lock().unwrap_or_else(PoisonError::into_inner);
            super::early_bytes(&early) == held(&fetch) && held(&fetch) > RETAINED_COLUMN_BYTES / 2
        })
        .await;

        fetch.committed(commit(ROOT, SLOT));
        until(|| fetch.is_data_available(ROOT) == crate::da::sampling::DaStatus::Pending).await;
        fetch.gossip(GossipColumn {
            block_root: ROOT,
            index: 1,
            ssz: preset_column(ROOT, 1, SLOT),
            source: None,
        });
        until_for(8, || {
            store.reader().columns_for_root(&ROOT.0).unwrap().len() == 1
        })
        .await;
        assert!(held(&fetch) <= RETAINED_COLUMN_BYTES);

        tokio::time::advance(FetchLimits::default().job_time).await;
        until_for(10, || held(&fetch) == 0).await;

        // A column of a slot that is now final is released without waiting out the job time.
        let (fetch, _store, _dir, _, finalized) =
            open_fetch(Empty, BTreeSet::new(), FetchLimits::default(), None, None);
        let root = Root::repeat_byte(4);
        let ssz = one_blob(root, 1, 6);
        let n = ssz.len();
        fetch.gossip(GossipColumn {
            block_root: root,
            index: 1,
            ssz,
            source: None,
        });
        until(|| {
            fetch
                .early
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
                == 1
                && held(&fetch) == n
        })
        .await;
        finalized.send_replace(6);
        until_for(10, || held(&fetch) == 0).await;
        assert_eq!(dropped(&fetch), [0, 0, 0, 1, 0, 0]);
    }

    struct FakeRecover;

    impl CellRecoverer for FakeRecover {
        fn recover_cells(
            &self,
            rows: Vec<RecoverCellsRow>,
            _: Duration,
        ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
            Box::pin(async move {
                let recovered = rows
                    .iter()
                    .map(|_| RecoveredRow {
                        cells: vec![vec![7; 2_048]; 128],
                        proofs: vec![vec![9; 48]; 128],
                    })
                    .collect();
                RecoverOutcome::Recovered(recovered)
            })
        }
    }

    fn store_n(store: &ColumnWriter, n: u64) {
        let owned: Vec<(ColumnIndex, Vec<u8>)> = (0..n)
            .map(|index| (index, one_blob(ROOT, index, SLOT)))
            .collect();
        let rows: Vec<Column<'_>> = owned
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        store.write_columns(SLOT, &ROOT.0, &rows).unwrap();
    }

    /// The fetch starts reconstruction when a block holds 64 verified columns, and not before.
    #[tokio::test]
    async fn fetch_reconstructs_from_64_verified_columns() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
            ReconstructBounds::default(),
            Arc::new(FakeRecover),
            Arc::clone(&store),
        ));
        let mut fetcher = fetcher_with(Arc::clone(&store), reconstruct);
        fetcher.on_committed(commit(ROOT, SLOT));
        store_n(&store, 63);
        fetcher.on_stored(ROOT, None, &(0..63).collect::<Vec<_>>(), None);
        assert!(
            fetcher.tasks.is_empty(),
            "63 verified columns must not start reconstruction"
        );
        store_n(&store, 64);
        fetcher.on_stored(ROOT, None, &[63], None);
        let done = fetcher.tasks.join_next().await.unwrap().unwrap();
        assert!(
            matches!(
                done,
                Done::Reconstructed(_, ReconstructOutcome::Reconstructed(_))
            ),
            "64 verified columns must start reconstruction"
        );
        fetcher.on_reconstructed(ROOT, ReconstructOutcome::Reconstructed(Vec::new()));
        let held = store.reader().columns_for_root(&ROOT.0).unwrap();
        assert_eq!(
            held.len(),
            128,
            "reconstruction must store every missing column"
        );
    }

    struct HoldRecover {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl CellRecoverer for HoldRecover {
        fn recover_cells(
            &self,
            rows: Vec<RecoverCellsRow>,
            _: Duration,
        ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                let recovered = rows
                    .iter()
                    .map(|_| RecoveredRow {
                        cells: vec![vec![7; 2_048]; 128],
                        proofs: vec![vec![9; 48]; 128],
                    })
                    .collect();
                RecoverOutcome::Recovered(recovered)
            })
        }
    }

    fn store_root(store: &ColumnWriter, root: Root, slot: Slot, n: u64) {
        let owned: Vec<(ColumnIndex, Vec<u8>)> = (0..n)
            .map(|index| (index, one_blob(root, index, slot)))
            .collect();
        let rows: Vec<Column<'_>> = owned
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        store.write_columns(slot, &root.0, &rows).unwrap();
    }

    fn fetcher_with(
        store: Arc<ColumnWriter>,
        reconstruct: Arc<Reconstruct<Minimal>>,
    ) -> Fetcher<Minimal, Empty, NoKzg> {
        fetcher_at(None, store, reconstruct)
    }

    fn fetcher_at(
        head: Option<Root>,
        store: Arc<ColumnWriter>,
        reconstruct: Arc<Reconstruct<Minimal>>,
    ) -> Fetcher<Minimal, Empty, NoKzg> {
        let inputs = Inputs {
            sampling: watch::channel(BTreeSet::from([1, 2, 3])).1,
            head: watch::channel(head).1,
            finalized: watch::channel(0).1,
        };
        Fetcher::<Minimal, _, _>::new(
            Arc::new(Empty),
            Arc::new(NoKzg),
            store,
            inputs,
            Arc::new(|_| Duration::ZERO),
        )
        .with_reconstruct(reconstruct)
    }

    /// The cap of the columns is 75% of the aggregate. The recovered columns of the head go past it, in
    /// the room of the canonical chain. The ones of another block stop at the cap. The link that the
    /// block was stored with stays.
    #[tokio::test]
    async fn the_head_is_reconstructed_above_the_cap_of_a_side_branch() {
        use cl_chain_columns::WriterOptions;
        use store_schema::budget::{Budget, Caps, Kind};

        let len = one_blob(ROOT, 0, SLOT).len() as u64;
        for (head, stored) in [(Some(ROOT), 128), (None, 96)] {
            let mut caps = Caps {
                aggregate: 128 * len,
                ..Caps::unlimited()
            };
            caps.bytes[Kind::Columns as usize] = Some(96 * len);
            let dir = tempfile::tempdir().unwrap();
            let options = WriterOptions::default();
            let budget = Arc::new(Budget::new(caps));
            let store = ColumnWriter::open_with_budget(dir.path(), options, budget).unwrap();
            store.seed_stamp().unwrap();
            let store = Arc::new(store);
            let owned: Vec<_> = (0..64).map(|i| (i, one_blob(ROOT, i, SLOT))).collect();
            let rows: Vec<_> = owned
                .iter()
                .map(|(index, ssz)| Column { index: *index, ssz })
                .collect();
            store
                .write_block_columns(SLOT, &ROOT.0, BlockLink::Start, &rows)
                .unwrap();
            let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
                ReconstructBounds::default(),
                Arc::new(FakeRecover),
                Arc::clone(&store),
            ));
            let mut fetcher = fetcher_at(head, Arc::clone(&store), reconstruct);
            fetcher.on_committed(commit(ROOT, SLOT));
            fetcher.on_stored(ROOT, None, &(0..64).collect::<Vec<_>>(), None);
            let done = fetcher.tasks.join_next().await.unwrap().unwrap();
            let Done::Reconstructed(_, outcome) = done else {
                panic!("reconstruction must finish");
            };
            let held = store.reader().columns_for_root(&ROOT.0).unwrap();
            assert_eq!(held.len(), stored, "head {head:?}: {outcome:?}");
            let whole = matches!(outcome, ReconstructOutcome::Reconstructed(_));
            assert_eq!(whole, head.is_some());
            let link = store.reader().link_of(&ROOT.0).unwrap();
            assert_eq!(link, Some(BlockLink::Start));
        }
    }

    /// A queued reconstruction must wait for a free slot. `Queued` must not spawn again.
    #[tokio::test]
    async fn queued_reconstruct_waits_for_a_free_slot() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let recover = Arc::new(HoldRecover {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
            ReconstructBounds {
                max_pending: 2,
                ..ReconstructBounds::default()
            },
            recover.clone(),
            Arc::clone(&store),
        ));
        let mut fetcher = fetcher_with(Arc::clone(&store), reconstruct);
        let root2 = Root::repeat_byte(8);
        fetcher.on_committed(commit(ROOT, SLOT));
        store_root(&store, ROOT, SLOT, 64);
        fetcher.on_stored(ROOT, None, &(0..64).collect::<Vec<_>>(), None);
        recover.started.notified().await;
        fetcher.on_committed(commit(root2, SLOT + 1));
        store_root(&store, root2, SLOT + 1, 64);
        fetcher.on_stored(root2, None, &(0..64).collect::<Vec<_>>(), None);
        let done = fetcher.tasks.join_next().await.unwrap().unwrap();
        assert!(matches!(
            done,
            Done::Reconstructed(root, ReconstructOutcome::Queued) if root == root2
        ));
        fetcher.on_reconstructed(root2, ReconstructOutcome::Queued);
        assert_eq!(fetcher.tasks.len(), 1, "Queued must not spawn again");
        recover.release.notify_one();
        let done = fetcher.tasks.join_next().await.unwrap().unwrap();
        assert!(matches!(
            done,
            Done::Reconstructed(root, ReconstructOutcome::Reconstructed(_)) if root == ROOT
        ));
        fetcher.on_reconstructed(ROOT, ReconstructOutcome::Reconstructed(Vec::new()));
        recover.release.notify_one();
        let done = fetcher.tasks.join_next().await.unwrap().unwrap();
        assert!(matches!(
            done,
            Done::Reconstructed(root, ReconstructOutcome::Reconstructed(_)) if root == root2
        ));
    }

    /// `Failed` and `Skipped` must drop the root from the waiting set.
    #[tokio::test]
    async fn failed_or_skipped_reconstruct_leaves_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
            ReconstructBounds::default(),
            Arc::new(FakeRecover),
            Arc::clone(&store),
        ));
        let mut fetcher = fetcher_with(store, reconstruct);
        fetcher.reconstruct_waiting.insert(ROOT);
        fetcher.on_reconstructed(ROOT, ReconstructOutcome::Failed("no".into()));
        assert!(
            !fetcher.reconstruct_waiting.contains(&ROOT),
            "Failed must drop the waiting root"
        );
        fetcher.reconstruct_waiting.insert(ROOT);
        fetcher.on_reconstructed(
            ROOT,
            ReconstructOutcome::Skipped(crate::da::reconstruct::Admit::TooFew),
        );
        assert!(
            !fetcher.reconstruct_waiting.contains(&ROOT),
            "Skipped must drop the waiting root"
        );
        // Failed or Skipped must not spawn the same root again.
        assert!(fetcher.tasks.is_empty(), "must not spawn again");
    }

    /// After reconstruction, each recovered column is offered for publish.
    #[tokio::test]
    async fn reconstructed_columns_are_offered_for_publish() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
            ReconstructBounds::default(),
            Arc::new(FakeRecover),
            Arc::clone(&store),
        ));
        let publisher = crate::gossip::publish::Publisher::new(crate::network::testkit::devnet());
        let mut offered = publisher.subscribe();
        let mut fetcher = fetcher_with(Arc::clone(&store), reconstruct).with_publisher(publisher);
        fetcher.on_committed(commit(ROOT, SLOT));
        store_n(&store, 64);
        fetcher.on_stored(ROOT, None, &(0..64).collect::<Vec<_>>(), None);
        let done = fetcher.tasks.join_next().await.unwrap().unwrap();
        let Done::Reconstructed(root, outcome) = done else {
            panic!("reconstruction must finish");
        };
        fetcher.on_reconstructed(root, outcome);
        let mut got = Vec::new();
        while let Ok(column) = offered.try_recv() {
            got.push(column.index);
        }
        got.sort_unstable();
        assert_eq!(
            got,
            (64..128).collect::<Vec<_>>(),
            "Each recovered column must be offered for publish."
        );
    }
}
