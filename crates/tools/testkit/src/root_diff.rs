//! Epoch-aligned checkpoints and lag-gated head/payload-status comparisons. Gaps never match.
//!
//! The checkpoints are those of the head state of each side: `cl-chain` serves a state summary
//! for its head only. Two head states are compared when both are for the same head root.

use consensus_types::primitives::Root;
use serde::{Deserialize, Serialize};

/// A checkpoint compares both its epoch and its root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Checkpoint epoch.
    pub epoch: u64,
    /// Beacon block root.
    pub root: Root,
}

/// The two checkpoints in this slice; head/payload status is a separate comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoints {
    /// Finalized checkpoint.
    pub finalized: Checkpoint,
    /// Current justified checkpoint (not previous justified).
    pub justified: Checkpoint,
}

/// Why a sample cannot establish agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gap {
    /// Our QueryService read failed.
    Ours,
    /// Reference read failed.
    Reference,
    /// Both reads failed.
    Both,
    /// The polling slot was missed; no late comparison was made.
    MissedSample,
    /// The two head roots differed in each attempt, so the two states are not the same state.
    Head,
}

/// The checkpoints of a head state, with the head block of that state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadCheckpoints {
    /// The head block. Its payload status is not a part of this comparison.
    pub head: crate::head_lag::Head,
    /// The checkpoints in the state of that head.
    pub checkpoints: Checkpoints,
}

/// One JSONL record. `match` is null for gaps, never true.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Epoch being sampled at boundary plus one slot.
    pub epoch: u64,
    /// Our checkpoints, if read successfully.
    pub ours: Option<Checkpoints>,
    /// Reference checkpoints, if read successfully.
    pub reference: Option<Checkpoints>,
    /// True/false only for a completed comparison.
    pub r#match: Option<bool>,
    /// Missing evidence, if any.
    pub gap: Option<Gap>,
    /// Our head at the last attempt. A record of `check` has no head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ours_head: Option<crate::head_lag::Head>,
    /// The head of the reference at the last attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_head: Option<crate::head_lag::Head>,
    /// The reads of both sides that this record took. 1 is a record without a retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
}

impl Record {
    /// An observed divergence, as distinct from missing evidence.
    pub fn is_mismatch(&self) -> bool {
        self.r#match == Some(false)
    }
}

/// Compare one epoch's observations.
pub fn compare(epoch: u64, ours: Option<Checkpoints>, reference: Option<Checkpoints>) -> Record {
    let (matches, gap) = match (&ours, &reference) {
        (Some(a), Some(b)) => (Some(a == b), None),
        (Some(_), None) => (None, Some(Gap::Reference)),
        (None, Some(_)) => (None, Some(Gap::Ours)),
        (None, None) => (None, Some(Gap::Both)),
    };
    Record {
        epoch,
        ours,
        reference,
        r#match: matches,
        gap,
        ours_head: None,
        reference_head: None,
        attempts: None,
    }
}

/// Compare the checkpoints of two head states. States of two different heads are a gap: they
/// are neither a match nor a mismatch.
pub fn compare_heads(
    epoch: u64,
    ours: Option<HeadCheckpoints>,
    reference: Option<HeadCheckpoints>,
) -> Record {
    let (ours_head, ours) = ours.map(|read| (read.head, read.checkpoints)).unzip();
    let (reference_head, reference) = reference.map(|read| (read.head, read.checkpoints)).unzip();
    let mut record = compare(epoch, ours, reference);
    let heads = ours_head.as_ref().zip(reference_head.as_ref());
    if heads.is_some_and(|(ours, reference)| ours.root != reference.root) {
        record.r#match = None;
        record.gap = Some(Gap::Head);
    }
    Record {
        ours_head,
        reference_head,
        ..record
    }
}

/// A sanitized tooling error: response bodies and reference URLs are never included.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Malformed/missing checkpoint data.
    #[error("invalid finality checkpoint response")]
    InvalidFinality,
    /// Reference transport, HTTP status or JSON failure.
    #[error("reference finality read failed")]
    Reference,
    /// QueryService transport, deadline or response-contract failure.
    #[error("QueryService checkpoint read failed")]
    Query,
    /// Invalid schedule or arithmetic overflow.
    #[error("invalid or overflowing epoch schedule")]
    Schedule,
    /// Record encoding failed.
    #[error("cannot encode root-diff record")]
    Record,
    /// Output failed; a partial run must not be reported as success.
    #[error("root-diff output: {0}")]
    Io(#[source] std::io::Error),
}

/// Decode the API's exact 32-byte, 0x-prefixed root; hex digits may use either case.
/// Archive canonical encodings deliberately have a separate, stricter decoder.
pub(crate) fn api_root(value: &str) -> Option<[u8; 32]> {
    let mut root = [0; 32];
    hex::decode_to_slice(value.strip_prefix("0x")?, &mut root).ok()?;
    Some(root)
}

/// Decode Beacon API finality JSON with strict decimal epochs and 32-byte roots.
pub fn parse_finality(body: &[u8]) -> Result<Checkpoints, Error> {
    #[derive(Deserialize)]
    struct Response {
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        finalized: ApiCheckpoint,
        current_justified: ApiCheckpoint,
    }
    #[derive(Deserialize)]
    struct ApiCheckpoint {
        epoch: String,
        root: String,
    }
    fn checkpoint(api: ApiCheckpoint) -> Result<Checkpoint, Error> {
        if api.epoch.is_empty() || !api.epoch.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidFinality);
        }
        let epoch = api.epoch.parse().map_err(|_| Error::InvalidFinality)?;
        let root = api_root(&api.root).ok_or(Error::InvalidFinality)?;
        Ok(Checkpoint {
            epoch,
            root: Root::from(root),
        })
    }
    let response: Response = serde_json::from_slice(body).map_err(|_| Error::InvalidFinality)?;
    Ok(Checkpoints {
        finalized: checkpoint(response.data.finalized)?,
        justified: checkpoint(response.data.current_justified)?,
    })
}

/// Checkpoint source; both production transports and deterministic fixtures implement it.
pub trait CheckpointSource: Sync {
    /// Read the head state: the head block and the checkpoints, both of one state.
    fn head_checkpoints(
        &self,
    ) -> impl std::future::Future<Output = Result<HeadCheckpoints, Error>> + Send;
}

/// Bounded Beacon API finality reads; the URL type restricts endpoints to loopback/tunnels.
#[derive(Clone, Debug)]
pub struct Reference {
    url: crate::collector::ReferenceApiUrl,
    timeout: std::time::Duration,
}

impl Reference {
    /// A reference with a deadline covering connect, headers and the bounded body.
    pub fn new(url: crate::collector::ReferenceApiUrl, timeout: std::time::Duration) -> Self {
        Self { url, timeout }
    }

    /// The head header, for the slot sampler sharing this bounded reference transport.
    pub(crate) async fn head_header(&self) -> Result<serde_json::Value, Error> {
        crate::collector::get_json_at(
            &self.url,
            "/eth/v1/beacon/headers/head",
            "/eth/v1/beacon/headers/head",
            crate::collector::MAX_JSON_BYTES,
            self.timeout,
        )
        .await
        .map_err(|_| Error::Reference)
    }

    pub(crate) async fn read_state(&self, state: &str) -> Result<Checkpoints, Error> {
        let path = format!("/eth/v1/beacon/states/{state}/finality_checkpoints");
        let body: serde_json::Value = crate::collector::get_json_at(
            &self.url,
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            &path,
            crate::collector::MAX_JSON_BYTES,
            self.timeout,
        )
        .await
        .map_err(|_| Error::Reference)?;
        parse_finality(&serde_json::to_vec(&body).map_err(|_| Error::InvalidFinality)?)
    }
}

impl CheckpointSource for Reference {
    /// The Beacon API has no read that gives a head with the checkpoints of its state. This reads
    /// the head header before and after the checkpoints of the state `head`. A head that moved
    /// between the two is no answer. One deadline covers the three reads.
    async fn head_checkpoints(&self) -> Result<HeadCheckpoints, Error> {
        use crate::head_lag::HeadSource;
        let read = async {
            let head = self.read_head().await.map_err(|_| Error::Reference)?;
            let checkpoints = self.read_state("head").await?;
            let after = self.read_head().await.map_err(|_| Error::Reference)?;
            if head != after {
                return Err(Error::Reference);
            }
            Ok(HeadCheckpoints { head, checkpoints })
        };
        tokio::time::timeout(self.timeout, read)
            .await
            .map_err(|_| Error::Reference)?
    }
}

/// Read both head states concurrently; any failure is missing evidence, never agreement.
pub async fn sample(
    epoch: u64,
    ours: &impl CheckpointSource,
    reference: &impl CheckpointSource,
) -> Record {
    let (ours, reference) = tokio::join!(ours.head_checkpoints(), reference.head_checkpoints());
    compare_heads(epoch, ours.ok(), reference.ok())
}

/// chain.v1 QueryService over UDS, with the expected server UID checked before sending bytes.
#[derive(Clone, Debug)]
pub struct QuerySource {
    socket: std::path::PathBuf,
    uid: u32,
    timeout: std::time::Duration,
}

impl QuerySource {
    /// Reconnect on every sample; a stale server/channel cannot supply a cached success.
    pub fn new(socket: std::path::PathBuf, uid: u32, timeout: std::time::Duration) -> Self {
        Self {
            socket,
            uid,
            timeout,
        }
    }

    /// Shared deadline/peer/size guard for fixed-state and named-head soak reads.
    pub(crate) async fn summary(
        &self,
        id: ethswarm_proto::chain::hot_state_id::Id,
    ) -> Result<ethswarm_proto::chain::GetStateSummaryResponse, Error> {
        use ethswarm_proto::chain::{self as pb, query_service_client::QueryServiceClient};
        let read = async {
            let channel = ipc::uds::connect_path(&self.socket, self.uid)
                .await
                .map_err(|_| Error::Query)?;
            let mut client = QueryServiceClient::new(channel).max_decoding_message_size(64 << 10);
            let mut request = tonic::Request::new(pb::GetStateSummaryRequest {
                state: Some(pb::HotStateId { id: Some(id) }),
            });
            request.set_timeout(self.timeout);
            let response = client
                .get_state_summary(request)
                .await
                .map_err(|_| Error::Query)?
                .into_inner();
            if response.state_root.len() != 32 || response.block_root.len() != 32 {
                return Err(Error::Query);
            }
            Ok(response)
        };
        tokio::time::timeout(self.timeout, read)
            .await
            .map_err(|_| Error::Query)?
    }
}

impl CheckpointSource for QuerySource {
    /// One `GetStateSummary` answer for `head`: `cl-chain` serves no other state id.
    async fn head_checkpoints(&self) -> Result<HeadCheckpoints, Error> {
        fn checkpoint(
            value: Option<ethswarm_proto::common::Checkpoint>,
        ) -> Result<Checkpoint, Error> {
            let value = value.ok_or(Error::Query)?;
            let root: [u8; 32] = value.root.try_into().map_err(|_| Error::Query)?;
            Ok(Checkpoint {
                epoch: value.epoch,
                root: Root::from(root),
            })
        }
        let response = self
            .summary(ethswarm_proto::chain::hot_state_id::Id::Named(
                "head".to_owned(),
            ))
            .await?;
        let root: [u8; 32] = response.block_root.try_into().map_err(|_| Error::Query)?;
        Ok(HeadCheckpoints {
            head: crate::head_lag::Head {
                slot: response.slot,
                root: Root::from(root),
                payload_status: None,
            },
            checkpoints: Checkpoints {
                finalized: checkpoint(response.finalized)?,
                justified: checkpoint(response.justified)?,
            },
        })
    }
}

/// Validated epoch sampling schedule, at the start of slot `epoch * slots_per_epoch + 1`.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    genesis: u64,
    seconds_per_slot: u64,
    slots_per_epoch: u64,
}

impl Schedule {
    /// Reject zero slot duration, epochs without a +1 slot, and overflowing epoch periods.
    pub fn new(genesis: u64, seconds_per_slot: u64, slots_per_epoch: u64) -> Result<Self, Error> {
        if seconds_per_slot == 0
            || slots_per_epoch < 2
            || seconds_per_slot.checked_mul(slots_per_epoch).is_none()
        {
            return Err(Error::Schedule);
        }
        let result = Self {
            genesis,
            seconds_per_slot,
            slots_per_epoch,
        };
        result.due(0)?;
        Ok(result)
    }

    /// The first slot of `epoch`. The poll is one slot later, and reads the head state then.
    pub fn sample_slot(&self, epoch: u64) -> Result<u64, Error> {
        epoch
            .checked_mul(self.slots_per_epoch)
            .ok_or(Error::Schedule)
    }

    /// Sampling time since Unix epoch.
    pub fn due(&self, epoch: u64) -> Result<std::time::Duration, Error> {
        self.sample_slot(epoch)?
            .checked_add(1)
            .and_then(|slot| slot.checked_mul(self.seconds_per_slot))
            .and_then(|seconds| self.genesis.checked_add(seconds))
            .filter(|seconds| *seconds <= u64::MAX / 1_000_000_000)
            .map(std::time::Duration::from_secs)
            .ok_or(Error::Schedule)
    }

    /// First scheduled epoch at or after `now`; subsecond precision prevents early polling.
    pub fn next_epoch(&self, now: std::time::Duration) -> Result<u64, Error> {
        let Some(delta) = now.checked_sub(self.due(0)?) else {
            return Ok(0);
        };
        let epoch = delta.as_secs() / (self.seconds_per_slot * self.slots_per_epoch);
        if self.due(epoch)? < now {
            epoch.checked_add(1).ok_or(Error::Schedule)
        } else {
            Ok(epoch)
        }
    }
}

/// A finite run. The CLI chooses the next future epoch unless explicitly overridden.
#[derive(Clone, Copy, Debug)]
pub struct RunConfig {
    /// Network timing, provided explicitly rather than assuming mainnet defaults.
    pub schedule: Schedule,
    /// First epoch to record.
    pub first_epoch: u64,
    /// Number of consecutive epochs (must be nonzero).
    pub epochs: u64,
    /// The most reads of both sides for one epoch (must be nonzero). The reads repeat while the
    /// two heads differ, or while a side gives no answer.
    pub attempts: u32,
    /// The pause between two attempts. No attempt starts after the end of the poll slot.
    pub retry: std::time::Duration,
}

/// Sticky run totals: later matches or gaps never clear a divergence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RunReport {
    /// Number of JSONL records written.
    pub samples: u64,
    /// Samples with a completed comparison.
    pub compared: u64,
    /// Completed comparisons that differed.
    pub mismatches: u64,
    /// Samples lacking evidence.
    pub gaps: u64,
    /// No sample was compared: the run says nothing about the checkpoints.
    pub nothing_compared: bool,
}

impl RunReport {
    /// 0 complete agreement; 1 any mismatch; 2 incomplete evidence without a mismatch.
    pub fn exit_code(&self) -> u8 {
        if self.mismatches > 0 {
            1
        } else if self.gaps > 0 {
            2
        } else {
            0
        }
    }
}

/// Poll fixed epoch boundaries + one slot and flush one JSONL record per epoch.
///
/// Each poll reads the head state of both sides, and compares when both are for the same head
/// root. While they are not, it reads again: at most `attempts` times, and not after the poll
/// slot. Heads that differ for that full time are a gap.
///
/// Clock and pause are injected so tests never sleep. Late polling slots become explicit gaps;
/// slow requests cannot cause interval drift or turn a missed epoch into a late match.
/// Cancelling this future stops further reads/writes. Completed records are flushed individually.
pub async fn run(
    config: RunConfig,
    ours: &impl CheckpointSource,
    reference: &impl CheckpointSource,
    clock: &impl crate::collector::Clock,
    pause: &impl crate::collector::Pause,
    output: &mut (impl tokio::io::AsyncWrite + Unpin),
) -> Result<RunReport, Error> {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let end = config
        .first_epoch
        .checked_add(config.epochs)
        .ok_or(Error::Schedule)?;
    if config.epochs == 0 || config.attempts == 0 {
        return Err(Error::Schedule);
    }
    config.schedule.due(end - 1)?;
    let slot = Duration::from_secs(config.schedule.seconds_per_slot);
    let mut report = RunReport {
        samples: 0,
        compared: 0,
        mismatches: 0,
        gaps: 0,
        nothing_compared: true,
    };
    for epoch in config.first_epoch..end {
        let due = config.schedule.due(epoch)?;
        loop {
            let now = Duration::from_nanos(clock.now().wall_ns);
            let Some(wait) = due.checked_sub(now).filter(|wait| !wait.is_zero()) else {
                break;
            };
            pause.pause(wait).await;
        }
        let now = Duration::from_nanos(clock.now().wall_ns);
        let record = if now.saturating_sub(due) >= slot {
            Record {
                gap: Some(Gap::MissedSample),
                ..compare(epoch, None, None)
            }
        } else {
            let mut attempt = 1;
            loop {
                let mut record = sample(epoch, ours, reference).await;
                record.attempts = Some(attempt);
                let next = Duration::from_nanos(clock.now().wall_ns).saturating_add(config.retry);
                if record.gap.is_none()
                    || attempt >= config.attempts
                    || next.saturating_sub(due) >= slot
                {
                    break record;
                }
                pause.pause(config.retry).await;
                attempt += 1;
            }
        };
        let mut line = serde_json::to_vec(&record).map_err(|_| Error::Record)?;
        line.push(b'\n');
        output.write_all(&line).await.map_err(Error::Io)?;
        output.flush().await.map_err(Error::Io)?;
        report.samples += 1;
        report.compared += u64::from(record.gap.is_none());
        report.mismatches += u64::from(record.is_mismatch());
        report.gaps += u64::from(record.gap.is_some());
    }
    report.nothing_compared = report.compared == 0;
    Ok(report)
}

mod head;
pub use head::{
    compare_head, run_head, HeadError, HeadEvent, HeadEvents, HeadGap, HeadRecord, HeadSnapshot,
    HeadStream, HeadSummary, PayloadStatus, STATUS_CONFIRM_PAUSE,
};
