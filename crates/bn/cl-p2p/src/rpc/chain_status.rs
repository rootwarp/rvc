//! Our Status from cl-chain: `ethswarm.chain.v1.ReqRespService/GetStatus` over its Unix socket
//! ([`ChainStatus`]), kept in the [`SharedStatus`] the swarm sends and answers from.
//!
//! cl-chain builds the Status (`cl_chain::reqresp::ViewStatus`: the head and the finality of its
//! chain); cl-p2p only maps it ([`status_from_chain`]). Every call has a deadline
//! ([`DEFAULT_CALL_DEADLINE`]), so a cl-chain that never answers one costs that call only.
//!
//! [`ChainStatusSource`] is the swarm's [`StatusSource`]: a peer's Status is judged against
//! the last good Status ([`ChainStatus::keep_current`] refreshes it), and every Status that
//! goes out (sent on a dial, or answered) is read fresh from cl-chain
//! ([`StatusSource::fresh`]), so its `earliest_available_slot` is what the column store serves
//! from at that moment, never a cached value the store has since passed (a first stored
//! column, a finality prune or a detected gap raises it).
//!
//! When a fresh read fails or passes its deadline (cl-chain is down), the last good Status goes
//! out with `earliest_available_slot = head_slot + 1`: it claims no slot up to its head, as
//! cl-chain's own Status does when its column store gives no slot, because the cached value may be
//! below what the store serves from by now. A peer that gets `2: ServerError` for each Status
//! scores us down and disconnects, so an outage within the AC8 grace would cost us our peers.
//! The cached Status itself keeps its `earliest_available_slot`. Before the first good Status
//! there is nothing to fall back to: the request is answered `2: ServerError` and nothing is sent.
//!
//! The fallback is only for a Status that goes out. The floor of a range answer
//! ([`StatusSource::fresh_or_none`]) stays the last good one, so finalized ranges are still served
//! from cl-store during the outage.

use super::inbound::{
    status_from_chain, ChainStatusError, SharedStatus, StatusLookup, StatusSource,
};
use ethswarm_proto::chain as pb;
use p2p_wire::rpc::messages::StatusV2;
use pb::req_resp_service_client::ReqRespServiceClient;
use std::sync::Arc;
use std::time::Duration;
use tonic::transport::Channel;

/// How often our Status is asked of cl-chain again by default \[est\]: 12 s, a mainnet slot,
/// often enough to follow finality, which moves once an epoch (the devnet probe's own refresh,
/// `devnet_probe::ours`, is the same).
pub const DEFAULT_STATUS_REFRESH: Duration = Duration::from_secs(12);

/// How long one `GetStatus` call may take by default \[est\]: 2 s, well within the refresh
/// interval and a peer's 5 s first-byte deadline for our answer.
pub const DEFAULT_CALL_DEADLINE: Duration = Duration::from_secs(2);

/// Why a `GetStatus` call gave no Status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatusCallError {
    /// The call failed: cl-chain is down, refused it, or has no Status yet.
    #[error("GetStatus failed: {0}")]
    Call(String),
    /// No answer within the call's deadline.
    #[error("GetStatus: no answer within its deadline")]
    Deadline,
    /// The response breaks the contract.
    #[error("GetStatus response: {0}")]
    Contract(#[from] ChainStatusError),
}

/// The `ethswarm.chain.v1.ReqRespService/GetStatus` client.
#[derive(Clone, Debug)]
pub struct ChainStatus {
    client: ReqRespServiceClient<Channel>,
    deadline: Duration,
}

impl ChainStatus {
    /// A client asking cl-chain over `channel` (a unary call: no hello), each call within
    /// [`DEFAULT_CALL_DEADLINE`].
    #[must_use]
    pub fn new(channel: Channel) -> Self {
        Self {
            client: ReqRespServiceClient::new(channel),
            deadline: DEFAULT_CALL_DEADLINE,
        }
    }

    /// The same client, each call within `deadline`.
    #[must_use]
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// The Status cl-chain serves now.
    ///
    /// # Errors
    ///
    /// [`StatusCallError`].
    pub async fn status(&self) -> Result<StatusV2, StatusCallError> {
        let mut client = self.client.clone();
        let response =
            tokio::time::timeout(self.deadline, client.get_status(pb::GetStatusRequest {}))
                .await
                .map_err(|_| StatusCallError::Deadline)?
                .map_err(|status| StatusCallError::Call(status.code().to_string()))?;
        Ok(status_from_chain(response.get_ref())?)
    }

    /// Asks once now and then every `every`, each good answer replacing the Status in
    /// `shared`; a failed one is logged and the last good Status kept. Runs until the returned
    /// task is aborted.
    #[must_use]
    pub fn keep_current(
        self,
        shared: Arc<SharedStatus>,
        every: Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                match self.status().await {
                    Ok(status) => shared.set(status),
                    Err(e) => tracing::warn!(error = %e, "our Status: keeping the last good one"),
                }
            }
        })
    }
}

/// The swarm's Status from cl-chain (see the module docs): the last good one for judging, a
/// fresh read for every Status that goes out, and the last good one with no slot claimed up to its
/// head when that read fails.
#[derive(Clone, Debug)]
pub struct ChainStatusSource {
    client: ChainStatus,
    cached: Arc<SharedStatus>,
}

impl ChainStatusSource {
    /// A source reading from `client`, nothing cached yet.
    #[must_use]
    pub fn new(client: ChainStatus) -> Self {
        Self {
            client,
            cached: Arc::new(SharedStatus::new(None)),
        }
    }

    /// The last good Status, which [`Self::keep_current`] refreshes.
    #[must_use]
    pub fn cached(&self) -> Arc<SharedStatus> {
        Arc::clone(&self.cached)
    }

    /// Refreshes the cached Status every `every` ([`ChainStatus::keep_current`]).
    #[must_use]
    pub fn keep_current(&self, every: Duration) -> tokio::task::JoinHandle<()> {
        self.client.clone().keep_current(self.cached(), every)
    }

    /// One read of cl-chain's Status, kept as the last good one.
    async fn read(self) -> Result<StatusV2, StatusCallError> {
        let status = self.client.status().await?;
        self.cached.set(status.clone());
        Ok(status)
    }

    /// [`Self::keep_current`], and [`crate::chain_link::Health`] follows each call: down after one
    /// that failed or passed its deadline, up after a good one. A killed cl-chain refuses a call at
    /// once, and only one that hangs lets it pass the deadline. A response that breaks the contract
    /// changes nothing: cl-chain is there.
    #[must_use]
    pub fn keep_current_health(
        &self,
        every: Duration,
        health: std::sync::Arc<crate::chain_link::Health>,
    ) -> tokio::task::JoinHandle<()> {
        let client = self.client.clone();
        let shared = self.cached();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(every);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                match client.status().await {
                    Ok(status) => {
                        health.recovered();
                        shared.set(status);
                    }
                    Err(e) => {
                        if matches!(e, StatusCallError::Deadline | StatusCallError::Call(_)) {
                            health.missed_deadline();
                        }
                        tracing::warn!(error = %e, "our Status: keeping the last good one");
                    }
                }
            }
        })
    }
}

/// `last` as it goes out while cl-chain gives no fresh one: it claims no slot up to its head.
pub(crate) fn claiming_no_slot(mut last: StatusV2) -> StatusV2 {
    last.earliest_available_slot = last.head_slot.saturating_add(1);
    last
}

impl StatusSource for ChainStatusSource {
    fn status(&self) -> Option<StatusV2> {
        self.cached.status()
    }

    fn fresh(&self) -> Option<StatusLookup> {
        let source = self.clone();
        Some(Box::pin(async move {
            let cached = source.cached();
            match source.read().await {
                Ok(status) => Some(status),
                Err(e) => {
                    let Some(last) = cached.status().map(claiming_no_slot) else {
                        tracing::warn!(error = %e, "no Status of ours yet: none goes out");
                        return None;
                    };
                    tracing::warn!(
                        error = %e,
                        head_slot = last.head_slot,
                        earliest_available_slot = last.earliest_available_slot,
                        "no fresh Status of ours: the last good one goes out, claiming no slot up to its head"
                    );
                    Some(last)
                }
            }
        }))
    }

    fn fresh_or_none(&self) -> Option<StatusLookup> {
        let source = self.clone();
        Some(Box::pin(async move {
            source
                .read()
                .await
                .inspect_err(|e| tracing::warn!(error = %e, "no fresh floor of ours: keeping the last good one"))
                .ok()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_link::{CachedWhileDown, Health};
    use crate::rpc::inbound::status_now;
    use cl_chain::reqresp::{
        ChainStatus as Served, ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ServeClock,
        StatusLookup,
    };
    use cl_chain_columns::ColumnWriter;
    use consensus_types::primitives::U256;
    use ethswarm_proto::common::{Checkpoint, Hello};
    use ipc::envelope::DigestTable;
    use ipc::Link;
    use network_config::{ForkName, ForkSchedule, ScheduledFork};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct Always;

    impl ServeClock for Always {
        fn serve_range(&self) -> Option<(u64, u64)> {
            Some((0, 1000))
        }

        fn fork_digest(&self, _: u64) -> Option<[u8; 4]> {
            Some([1, 2, 3, 4])
        }
    }

    /// cl-chain's Status, scripted: the next answer per call (`None`: a call that never
    /// ends), the last one again once drawn.
    struct Scripted(Mutex<Vec<Option<Result<pb::GetStatusResponse, tonic::Status>>>>);

    impl Served for Scripted {
        fn status(&self) -> StatusLookup<'_> {
            let mut answers = self.0.lock().unwrap();
            let next = if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers[0].clone()
            };
            Box::pin(async move {
                match next {
                    Some(answer) => answer,
                    None => std::future::pending().await,
                }
            })
        }
    }

    fn response(head_slot: u64) -> pb::GetStatusResponse {
        pb::GetStatusResponse {
            fork_digest: vec![1, 2, 3, 4],
            finalized: Some(Checkpoint {
                epoch: 2,
                root: vec![0xaa; 32],
            }),
            head_root: vec![0xaa; 32],
            head_slot,
            earliest_available_slot: 100,
        }
    }

    fn link() -> Link {
        let at = |epoch| ScheduledFork {
            version: [7, 0, 0, 0],
            epoch,
        };
        let hello = Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            ..Default::default()
        };
        let digests = DigestTable::new(vec![(0, ForkName::Gloas, [1, 2, 3, 4])]).unwrap();
        Link::new::<consensus_types::Mainnet>(
            hello,
            1,
            ForkSchedule::new(at(0), at(0)).unwrap(),
            digests,
        )
    }

    /// cl-chain's `ReqRespService` on a Unix socket, serving `answers` as its Status.
    async fn chain(
        answers: Vec<Result<pb::GetStatusResponse, tonic::Status>>,
    ) -> (Channel, tempfile::TempDir, tokio::sync::oneshot::Sender<()>) {
        chain_steps(answers.into_iter().map(Some).collect()).await
    }

    /// [`chain`], `None` a call that never ends.
    async fn chain_steps(
        answers: Vec<Option<Result<pb::GetStatusResponse, tonic::Status>>>,
    ) -> (Channel, tempfile::TempDir, tokio::sync::oneshot::Sender<()>) {
        chain_of(Arc::new(Scripted(Mutex::new(answers)))).await
    }

    /// [`chain`], its Status from `served`.
    async fn chain_of(
        served: Arc<dyn Served>,
    ) -> (Channel, tempfile::TempDir, tokio::sync::oneshot::Sender<()>) {
        let dir = tempfile::tempdir().unwrap();
        let writer =
            std::sync::Arc::new(ColumnWriter::open_seeded(dir.path().join("columns")).unwrap());
        let columns = std::sync::Arc::new(ColumnServer::new(
            writer as std::sync::Arc<dyn ColumnStore>,
            U256::MAX,
            std::sync::Arc::new(Always),
            ServeBudget::default(),
        ));
        let server = ReqRespServer::new(link(), columns).serving_status(served);
        let socket = dir.path().join("chain.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(ipc::stub::serve_uds(
            listener,
            tonic::service::Routes::new(server.into_service()),
            async {
                let _ = stopped.await;
            },
        ));
        let uid = ipc::uds::Ownership::current().uid;
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        (channel, dir, stop)
    }

    #[tokio::test]
    async fn the_status_is_cl_chains_mapped() {
        let (channel, _dir, _stop) = chain(vec![
            Ok(response(64)),
            Err(tonic::Status::unavailable("no sample")),
            Ok(pb::GetStatusResponse {
                head_root: vec![1; 31],
                ..response(64)
            }),
        ])
        .await;
        let client = ChainStatus::new(channel);
        let status = client.status().await.unwrap();
        assert_eq!(status, status_from_chain(&response(64)).unwrap());
        assert_eq!(status.earliest_available_slot, 100);
        assert_eq!(
            client.status().await.unwrap_err(),
            StatusCallError::Call(tonic::Code::Unavailable.to_string())
        );
        assert!(matches!(
            client.status().await.unwrap_err(),
            StatusCallError::Contract(ChainStatusError::Length {
                field: "head_root",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn the_shared_status_follows_cl_chain_and_keeps_the_last_good_one() {
        let (channel, _dir, _stop) = chain(vec![
            Err(tonic::Status::unavailable("no sample")),
            Ok(response(64)),
            Err(tonic::Status::unavailable("outage")),
            Ok(response(72)),
        ])
        .await;
        let shared = Arc::new(SharedStatus::new(None));
        let task =
            ChainStatus::new(channel).keep_current(Arc::clone(&shared), Duration::from_millis(30));
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while seen.last() != Some(&Some(72)) {
            assert!(tokio::time::Instant::now() < deadline, "{seen:?}");
            let head = shared.status().map(|s| s.head_slot);
            if seen.last() != Some(&head) {
                seen.push(head);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // None until cl-chain had a Status, then 64 through the outage, then 72.
        assert_eq!(seen, [None, Some(64), Some(72)]);
        task.abort();
    }

    /// A call that never ends is cut at its deadline, and the next refresh still runs.
    #[tokio::test]
    async fn a_stalled_call_does_not_stop_the_refresh() {
        let (channel, _dir, _stop) = chain_steps(vec![None, Some(Ok(response(64)))]).await;
        let shared = Arc::new(SharedStatus::new(None));
        let client = ChainStatus::new(channel).with_deadline(Duration::from_millis(100));
        let task = client.keep_current(Arc::clone(&shared), Duration::from_millis(30));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while shared.status().is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the refresh stopped"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(shared.status().unwrap().head_slot, 64);
        task.abort();
    }

    #[tokio::test]
    async fn a_call_past_its_deadline_is_an_error() {
        let (channel, _dir, _stop) = chain_steps(vec![None]).await;
        let client = ChainStatus::new(channel).with_deadline(Duration::from_millis(50));
        assert_eq!(client.status().await, Err(StatusCallError::Deadline));
    }

    /// A source over cl-chain's scripted `answers`, each call within 100 ms.
    async fn source(
        answers: Vec<Option<Result<pb::GetStatusResponse, tonic::Status>>>,
    ) -> (
        ChainStatusSource,
        tempfile::TempDir,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (channel, dir, stop) = chain_steps(answers).await;
        let client = ChainStatus::new(channel).with_deadline(Duration::from_millis(100));
        (ChainStatusSource::new(client), dir, stop)
    }

    fn unavailable() -> Option<Result<pb::GetStatusResponse, tonic::Status>> {
        Some(Err(tonic::Status::unavailable("outage")))
    }

    async fn fresh(source: &dyn StatusSource) -> Option<StatusV2> {
        source.fresh().expect("reads fresh").await
    }

    /// Before cl-chain ever gave a Status, a failed read gives none: nothing is made up.
    #[tokio::test]
    async fn a_failed_read_before_any_good_one_gives_no_status() {
        let (source, _dir, _stop) = source(vec![unavailable(), None, Some(Ok(response(64)))]).await;
        assert_eq!(fresh(&source).await, None, "a refused read");
        assert_eq!(fresh(&source).await, None, "a stalled read");
        assert_eq!(source.status(), None);
        assert_eq!(
            fresh(&source).await,
            Some(status_from_chain(&response(64)).unwrap())
        );
    }

    /// While cl-chain is down, the last good Status goes out and claims no slot up to its head,
    /// whether its own floor is below that or past it. The cached one keeps its floor, and the
    /// first good read is cl-chain's Status again.
    #[tokio::test]
    async fn a_failed_read_after_a_good_one_claims_no_slot_up_to_the_head() {
        for earliest_available_slot in [10, 100] {
            let first = pb::GetStatusResponse {
                earliest_available_slot,
                ..response(64)
            };
            let (source, _dir, _stop) = source(vec![
                Some(Ok(first.clone())),
                unavailable(),
                None,
                Some(Ok(response(72))),
            ])
            .await;
            let good = status_from_chain(&first).unwrap();
            assert_eq!(fresh(&source).await.as_ref(), Some(&good));
            let fallback = StatusV2 {
                earliest_available_slot: 65,
                ..good.clone()
            };
            for read in ["refused", "stalled"] {
                assert_eq!(fresh(&source).await.as_ref(), Some(&fallback), "{read}");
                assert_eq!(source.status().as_ref(), Some(&good), "{read}: kept");
            }
            let recovered = status_from_chain(&response(72)).unwrap();
            assert_eq!(recovered.earliest_available_slot, 100);
            assert_eq!(fresh(&source).await.as_ref(), Some(&recovered));
            assert_eq!(source.status(), Some(recovered));
        }
    }

    #[tokio::test]
    async fn the_fallback_does_not_overflow_at_the_last_slot() {
        let (source, _dir, _stop) = source(vec![Some(Ok(response(u64::MAX))), unavailable()]).await;
        assert!(fresh(&source).await.is_some());
        let fallback = fresh(&source).await.unwrap();
        assert_eq!(fallback.head_slot, u64::MAX);
        assert_eq!(fallback.earliest_available_slot, u64::MAX);
    }

    /// AC8: during the outage the Status that goes out claims no slot up to the head, but the floor
    /// of a range answer stays the last good one, so cl-store still serves finalized ranges. Both
    /// hold through the service's wrapper.
    #[tokio::test]
    async fn the_floor_of_a_range_answer_stays_the_last_good_one_in_an_outage() {
        let first = pb::GetStatusResponse {
            earliest_available_slot: 10,
            ..response(64)
        };
        let (source, _dir, _stop) = source(vec![Some(Ok(first)), unavailable()]).await;
        let health = Arc::new(Health::new(Duration::from_secs(12), 32));
        let service = CachedWhileDown::new(Arc::new(source.clone()), Arc::clone(&health));
        let floor = |status: Option<StatusV2>| status.map(|s| s.earliest_available_slot);
        assert_eq!(floor(status_now(&service).await), Some(10), "a good read");
        assert_eq!(floor(status_now(&service).await), Some(10), "a failed read");
        assert_eq!(floor(status_now(&source).await), Some(10), "a failed read");
        assert_eq!(floor(fresh(&service).await), Some(65), "goes out");
        // The same once the refresh has marked cl-chain down, when nothing is read any more.
        health.missed_deadline();
        assert_eq!(floor(status_now(&service).await), Some(10), "down");
        assert_eq!(
            floor(fresh(&service).await),
            Some(65),
            "goes out while down"
        );
    }

    /// cl-chain's Status until the test sets the next one, and how often it was asked.
    struct Held {
        answer: Mutex<Result<pb::GetStatusResponse, tonic::Status>>,
        asked: AtomicUsize,
    }

    impl Served for Held {
        fn status(&self) -> StatusLookup<'_> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let answer = self.answer.lock().unwrap().clone();
            Box::pin(async move { answer })
        }
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// A killed cl-chain refuses each call at once (`Unavailable`), so no call passes its deadline.
    /// That marks it down too, and the next good answer marks it up. An answer that breaks the
    /// contract comes from a cl-chain that is there: it changes nothing.
    #[tokio::test]
    async fn a_refused_refresh_marks_cl_chain_down_until_a_good_one() {
        let held = Arc::new(Held {
            answer: Mutex::new(Ok(response(64))),
            asked: AtomicUsize::new(0),
        });
        let (channel, _dir, _stop) = chain_of(Arc::clone(&held) as Arc<dyn Served>).await;
        let source = ChainStatusSource::new(ChainStatus::new(channel));
        let health = Arc::new(Health::new(Duration::from_secs(12), 32));
        let task = source.keep_current_health(Duration::from_millis(10), Arc::clone(&health));
        until("a first Status", || source.status().is_some()).await;
        assert!(!health.is_down());

        *held.answer.lock().unwrap() = Ok(pb::GetStatusResponse {
            head_root: vec![1; 31],
            ..response(64)
        });
        let asked = held.asked.load(Ordering::SeqCst);
        // The third call from here starts after the second one was judged.
        until("more calls", || {
            held.asked.load(Ordering::SeqCst) >= asked + 3
        })
        .await;
        assert!(!health.is_down(), "a broken contract is not an outage");

        *held.answer.lock().unwrap() = Err(tonic::Status::unavailable("outage"));
        until("a refused call marks it down", || health.is_down()).await;
        assert_eq!(source.status().unwrap().head_slot, 64);

        *held.answer.lock().unwrap() = Ok(response(72));
        until("a good call marks it up", || !health.is_down()).await;
        until("the new Status", || {
            source.status().unwrap().head_slot == 72
        })
        .await;
        task.abort();
    }

    /// `GetStatus`'s `earliest_available_slot`, as [`ChainStatus`] reads it, is the column
    /// store's floor. A custody hole at that floor is slot 6; the same slot held complete is 5.
    #[tokio::test]
    async fn the_status_client_reads_the_column_floor() {
        assert_eq!(column_floor(false).await, 6);
        assert_eq!(column_floor(true).await, 5);
    }

    /// The floor [`ColumnServer::status_floor`] reports, through `GetStatus`.
    async fn column_floor(complete: bool) -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let writer =
            std::sync::Arc::new(ColumnWriter::open_seeded(dir.path().join("columns")).unwrap());
        writer
            .set_custody(&cl_chain_columns::CustodyRecord {
                cgc: 4,
                cgc_set_slot: 0,
                metadata_seq: 1,
                advertised_cgc: 4,
                attnets: 0,
                configured_supernode: false,
            })
            .unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        let root = [0x11; 32];
        let indices: &[u64] = if complete { &[1, 2] } else { &[1] };
        let stored: Vec<_> = indices
            .iter()
            .map(|&index| cl_chain_columns::Column { index, ssz: b"x" })
            .collect();
        writer.write_columns(5, &root, &stored).unwrap();
        writer
            .finalize(5, &std::collections::HashSet::from([root]), 0)
            .unwrap();
        let columns = std::sync::Arc::new(ColumnServer::new(
            std::sync::Arc::clone(&writer) as std::sync::Arc<dyn ColumnStore>,
            U256::MAX,
            std::sync::Arc::new(Always),
            ServeBudget::default(),
        ));
        let server = ReqRespServer::new(link(), std::sync::Arc::clone(&columns))
            .serving_status(std::sync::Arc::new(LiveFloor(columns)));
        let socket = dir.path().join("chain.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(ipc::stub::serve_uds(
            listener,
            tonic::service::Routes::new(server.into_service()),
            async {
                let _ = stopped.await;
            },
        ));
        let uid = ipc::uds::Ownership::current().uid;
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        let earliest = ChainStatus::new(channel)
            .status()
            .await
            .unwrap()
            .earliest_available_slot;
        let _ = stop.send(());
        earliest
    }

    /// [`ColumnServer::status_floor`], served as `GetStatus`.
    struct LiveFloor(std::sync::Arc<ColumnServer>);

    impl Served for LiveFloor {
        fn status(&self) -> StatusLookup<'_> {
            let columns = std::sync::Arc::clone(&self.0);
            Box::pin(async move {
                let earliest = columns.status_floor().map_err(tonic::Status::unavailable)?;
                Ok(pb::GetStatusResponse {
                    earliest_available_slot: earliest,
                    ..response(64)
                })
            })
        }
    }
}
