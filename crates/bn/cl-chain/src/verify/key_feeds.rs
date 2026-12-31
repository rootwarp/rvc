//! The streams that feed cl-verify the keys of a finalized state: `PubkeyFeed` for the validators and
//! `BuilderKeyFeed` for the builders ([`BuilderFeed`] makes and checks its frames).
//!
//! [`KeyFeeds::start`] runs one task for each stream. A task opens its stream, feeds its registry and
//! then keeps the stream open: while it is open, cl-verify holds the registry. When the stream ends or
//! breaks, the task opens a new one after a wait, and cl-verify says on it where to go on. The wait is
//! [`FIRST_RETRY`] and doubles up to [`MAX_RETRY`]. Each step of a stream has [`STEP_TIMEOUT`].
//!
//! [`KeyFeeds::finalized`] publishes the registries of a later finalized state. Each open stream then
//! sends the new validator keys, or the builder entries from the lowest index that changed. A finality
//! update with no new entry still sends one empty frame, which reports the lag.
//!
//! # PubkeyFeed
//!
//! cl-verify reports its high-water mark after the hello. The first frame announces the registry, its
//! length and its hash. A cl-verify that just started restores its cache from that announcement: from
//! its snapshot, or over this stream from index 0. Each frame has the keys from the last mark on, at
//! most [`VALIDATOR_CHUNK_ENTRIES`]. The reply with the length of the registry ends the restore.
//!
//! # What the imports may send
//!
//! cl-verify refuses an inline key of an index that it holds, and a key must not go inline while
//! cl-verify restores its cache. [`FeedStatus`] tells the import client both
//! ([`BlsClient::with_key_feeds`](crate::verify::client::BlsClient::with_key_feeds)). A key of an
//! index that the feed has not announced yet still goes inline, once cl-verify holds the announced
//! registry.
//!
//! PubkeyFeed and VerifyBls are separate streams. A range that covers an index of an in-flight
//! inline request waits until that request's response arrives, or, once the VerifyBls stream is
//! gone, until `deadline_unix_ms +` [`MAX_CLOCK_SKEW_MS`]. A local cancel or timeout does not end
//! that wait. Once a range is ready, a new request does not carry those indices inline.

use crate::gossip::server::stopped;
use crate::verify::pubkey_feed::{entries_of, BuilderFeed, BuilderFeedError, FeedEpochs};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::Epoch;
use ethswarm_proto::common::Error as WireError;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{
    BuilderKeyEntry, BuilderKeyFeedRequest, FinalizedRegistry, PubkeyFeedRequest,
    PubkeyFeedRequestBody, PubkeyFeedResponse, PubkeyFeedResponseBody,
};
use ipc::frame::{InFrame, Inbound, OutFrame};
use ipc::hello::negotiate;
use ipc::{ContractError, Link};
use sha2::{Digest, Sha256};
use state_transition::Preset;
use std::convert::Infallible;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Response, Status, Streaming};

/// Most keys in one validator feed frame (verify.v1: at most 4,096 per frame).
pub const VALIDATOR_CHUNK_ENTRIES: u64 = 4_096;

/// The time for one step of a stream \[est\]: its open with both hellos, or one frame and its reply.
/// cl-verify waits as long for a frame while it restores.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait before the first new stream \[est\]. A stream that fed its whole registry resets it.
pub const FIRST_RETRY: Duration = Duration::from_millis(200);

/// The longest wait before a new stream \[est\].
pub const MAX_RETRY: Duration = Duration::from_secs(10);

/// verify.v1: the most the clocks of cl-chain and cl-verify may disagree, in milliseconds.
pub const MAX_CLOCK_SKEW_MS: u64 = 1_000;

/// What cl-verify holds of the finalized registries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedStatus {
    /// The length of the validator registry that the feed announces. 0 before the feed starts.
    pub validators: u64,
    /// cl-verify holds that registry, on the PubkeyFeed stream that is open now.
    pub validators_held: bool,
    /// cl-verify holds the builder registry, on the BuilderKeyFeed stream that is open now.
    pub builders_held: bool,
}

/// The two key feeds of cl-chain. A clone is the same feeds.
#[derive(Clone)]
pub struct KeyFeeds {
    client: VerifyServiceClient<Channel>,
    link: Link,
    stop: watch::Receiver<bool>,
    status: Arc<watch::Sender<FeedStatus>>,
    registry: Arc<watch::Sender<Option<Arc<Registry>>>>,
    started: Arc<AtomicBool>,
    hold: Arc<HoldBack>,
}

/// In-flight inline validator indices and the wait before a covering PubkeyFeed range.
struct HoldBack {
    /// The flights that still hold a range. The lock covers only this list.
    flights: Mutex<Vec<Arc<Flight>>>,
    changed: Notify,
    waiting: AtomicBool,
}

/// One VerifyBls request that carries validator keys inline.
struct Flight {
    /// The indices that still go inline. The lock covers only this list.
    indices: Mutex<Vec<u64>>,
    deadline_unix_ms: u64,
    state: AtomicU8,
}

/// The request is on the stream and has no response yet.
const IN_FLIGHT: u8 = 0;
/// The matching VerifyBls response arrived.
const ANSWERED: u8 = 1;
/// The VerifyBls stream ended before the response.
const GONE: u8 = 2;

/// Holds a range back until the matching response, or until the stream-gone wait ends.
pub(crate) struct InlineHold {
    hold: Arc<HoldBack>,
    flight: Arc<Flight>,
    answered: bool,
    /// True once the request is on the stream. A drop before that releases the hold at once.
    sent: bool,
}

/// The finalized registries that the feeds send.
struct Registry {
    epoch: Epoch,
    /// The keys of at most `count` validators from `start`. It reads `validators` of the finalized
    /// state, which shares its tree with the states of the core. So the feed has no copy of the keys:
    /// 83 MB for the 1,738,186 validators of Hoodi.
    keys: Box<dyn Fn(usize, usize) -> Vec<Vec<u8>> + Send + Sync>,
    announced: FinalizedRegistry,
    builders: Arc<[BuilderKeyEntry]>,
}

/// Why a stream of a feed ended.
#[derive(Debug, thiserror::Error)]
enum FeedError {
    /// cl-verify failed the stream, or broke the contract.
    #[error(transparent)]
    Contract(#[from] ContractError),
    /// The same, on the builder feed.
    #[error(transparent)]
    Builder(#[from] BuilderFeedError),
    /// cl-verify refused a frame.
    #[error("cl-verify refused a frame ({:?}): {}", .0.code(), .0.detail)]
    Refused(WireError),
    /// The stream ended.
    #[error("the stream ended")]
    Ended,
    /// A step took too long.
    #[error("no answer in {STEP_TIMEOUT:?}")]
    Late,
}

/// One feed: what it sends, and where it says that cl-verify holds it.
trait Feed: Send + Sync + 'static {
    const NAME: &'static str;

    /// The place of this feed in `status`.
    fn held(status: &mut FeedStatus) -> &mut bool;

    /// Feeds the registry on a new stream, then sends each later finality update on that stream,
    /// and waits for the end of the stream.
    fn run(&self, feeds: &KeyFeeds) -> impl Future<Output = Result<Infallible, FeedError>> + Send;
}

/// The validator feed.
struct Validators;

/// The builder feed. One task of it runs, so one stream writes at a time.
struct Builders;

impl KeyFeeds {
    /// The feeds to `client`, not started. They end once `stop` is true or its sender is gone.
    #[must_use]
    pub fn new(
        client: VerifyServiceClient<Channel>,
        link: Link,
        stop: watch::Receiver<bool>,
    ) -> Self {
        Self {
            client,
            link,
            stop,
            status: Arc::new(watch::Sender::new(FeedStatus::default())),
            registry: Arc::new(watch::Sender::new(None)),
            started: Arc::new(AtomicBool::new(false)),
            hold: Arc::new(HoldBack::new()),
        }
    }

    /// The status, and each change of it.
    #[must_use]
    pub fn status(&self) -> watch::Receiver<FeedStatus> {
        self.status.subscribe()
    }

    /// Starts both feeds on `runtime`, with the registries of `finalized`, the state of the finalized
    /// checkpoint of `epoch`. Call it once. It hashes the validator keys, so do not call it on an async
    /// worker. A later [`Self::finalized`] of a higher epoch is kept.
    pub fn start<E: Preset>(&self, runtime: &Handle, finalized: BeaconState<E>, epoch: Epoch) {
        self.publish(finalized, epoch);
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        runtime.spawn(self.clone().keep(Validators));
        runtime.spawn(self.clone().keep(Builders));
    }

    /// Publishes the registries of a later finalized state. The open streams send the new entries.
    /// A state of an epoch that is not after the one the feeds hold is ignored.
    pub fn finalized<E: Preset>(&self, state: BeaconState<E>, epoch: Epoch) {
        self.publish(state, epoch);
    }

    /// Stores the registries of `state` if `epoch` is not before the one already stored.
    fn publish<E: Preset>(&self, state: BeaconState<E>, epoch: Epoch) {
        if self
            .registry
            .borrow()
            .as_ref()
            .is_some_and(|held| held.epoch > epoch)
        {
            return;
        }
        let Some(registry) = Registry::of(&state, epoch) else {
            tracing::warn!(epoch, "the finalized state has no builder registry to feed");
            return;
        };
        self.status
            .send_modify(|status| status.validators = registry.announced.len);
        self.registry.send_replace(Some(Arc::new(registry)));
    }

    /// Records a VerifyBls request that may carry `indices` inline until `deadline_unix_ms`.
    /// Call this before the last [`FeedStatus`] check and before the request goes out.
    pub(crate) fn hold_inline(&self, indices: Vec<u64>, deadline_unix_ms: u64) -> InlineHold {
        InlineHold {
            flight: self.hold.hold(indices, deadline_unix_ms),
            hold: Arc::clone(&self.hold),
            answered: false,
            sent: false,
        }
    }

    /// Waits until no in-flight inline request covers `[start, end)`.
    pub(crate) async fn wait_range(&self, start: u64, end: u64) {
        self.hold.wait_range(start, end).await;
    }

    /// The latest published registry, waiting until [`Self::start`] or [`Self::finalized`] stores one.
    async fn latest(
        &self,
        rx: &mut watch::Receiver<Option<Arc<Registry>>>,
    ) -> Result<Arc<Registry>, FeedError> {
        loop {
            if let Some(registry) = rx.borrow().clone() {
                return Ok(registry);
            }
            rx.changed().await.map_err(|_| FeedError::Ended)?;
        }
    }

    /// Runs `feed` until the stop, on one stream after the other.
    async fn keep<F: Feed>(self, feed: F) {
        let mut stop = self.stop.clone();
        let streams = async {
            let mut wait = FIRST_RETRY;
            loop {
                let Err(why) = feed.run(&self).await;
                if self.set_held::<F>(false) {
                    wait = FIRST_RETRY;
                }
                tracing::warn!(feed = F::NAME, %why, ?wait, "a key feed stream ended");
                sleep(wait).await;
                wait = (wait * 2).min(MAX_RETRY);
            }
        };
        tokio::select! {
            () = streams => {}
            () = stopped(&mut stop) => {
                self.set_held::<F>(false);
            }
        }
    }

    /// Whether the validator feed waits to send a range that an inline request still covers.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn waiting_on_inline(&self) -> bool {
        self.hold.waiting.load(Ordering::SeqCst)
    }

    /// Says if cl-verify holds the registry of `F`, and returns what it was.
    fn set_held<F: Feed>(&self, held: bool) -> bool {
        let mut before = false;
        self.status.send_if_modified(|status| {
            before = std::mem::replace(F::held(status), held);
            before != held
        });
        before
    }

    /// Opens a stream with `call`: our hello, then the one of cl-verify.
    async fn open<Q, R, F>(
        &self,
        call: impl FnOnce(VerifyServiceClient<Channel>, ReceiverStream<Q>) -> F,
    ) -> Result<Exchange<Q, R>, FeedError>
    where
        Q: OutFrame,
        R: InFrame,
        F: Future<Output = Result<Response<Streaming<R>>, Status>>,
    {
        step(async {
            let (requests, outbound) = mpsc::channel(1);
            let ours = self.link.local();
            let hello = requests.send(Q::hello(ours.clone())).await;
            hello.map_err(|_| FeedError::Ended)?;
            let replies = call(self.client.clone(), ReceiverStream::new(outbound))
                .await
                .map_err(|status| ContractError::from_status(&status))?;
            let mut replies = Inbound::from_server(replies.into_inner());
            negotiate(&ours, &replies.hello().await?, self.link.floor())?;
            Ok(Exchange { requests, replies })
        })
        .await
    }
}

impl Registry {
    /// The registries of `state` at `epoch`. `None` if a builder key version cannot be read.
    fn of<E: Preset>(state: &BeaconState<E>, epoch: Epoch) -> Option<Self> {
        let mut sha256 = Sha256::new();
        for validator in &state.validators {
            sha256.update(validator.pubkey);
        }
        let announced = FinalizedRegistry {
            len: state.validators.len() as u64,
            sha256: sha256.finalize().to_vec(),
        };
        let builders = entries_of(state).ok()?.into();
        let validators = state.validators.clone();
        let keys = move |start: usize, count: usize| {
            let from = validators.iter_from(start).into_iter().flatten();
            let keys = from.take(count).map(|validator| validator.pubkey.to_vec());
            keys.collect()
        };
        Some(Self {
            epoch,
            keys: Box::new(keys),
            announced,
            builders,
        })
    }

    /// The epoch and the builder entries, for the builder feed. It takes the registry: `keys` has the
    /// validators of a finalized state, and a feed that waits for cl-verify must not keep them.
    fn builder_part(self: Arc<Self>) -> (Epoch, Arc<[BuilderKeyEntry]>) {
        (self.epoch, Arc::clone(&self.builders))
    }

    /// The keys from `start` on, as many as one frame takes. At the end of the registry, none. A
    /// `restored` cl-verify holds the registry of `epoch` from the last frame on. Before it, it holds
    /// one that this feed does not know, and the epoch is 0: that only raises the lag.
    fn frame(&self, start: u64, announce: bool, restored: bool) -> PubkeyFeedRequestBody {
        let end = self.announced.len.min(start + VALIDATOR_CHUNK_ENTRIES);
        let first = usize::try_from(start).unwrap_or(usize::MAX);
        let count = usize::try_from(end.saturating_sub(start)).unwrap_or(0);
        let pubkeys = (self.keys)(first, count);
        let whole = !restored || end == self.announced.len;
        PubkeyFeedRequestBody {
            start_index: start,
            count: pubkeys.len() as u64,
            pubkeys,
            finalized_registry: announce.then(|| self.announced.clone()),
            feed_finalized_epoch: if whole { self.epoch } else { 0 },
            chain_finalized_epoch: self.epoch,
        }
    }
}

/// An open stream of a feed.
struct Exchange<Q, R> {
    requests: mpsc::Sender<Q>,
    replies: Inbound<Streaming<R>>,
}

impl<Q: OutFrame, R: InFrame> Exchange<Q, R> {
    /// The next body of cl-verify.
    async fn reply(&mut self) -> Result<R::Body, FeedError> {
        step(async { self.replies.body().await?.ok_or(FeedError::Ended) }).await
    }

    /// Sends `body`, and returns its reply.
    async fn send(&mut self, body: Q::Body) -> Result<R::Body, FeedError> {
        let sent = step(async { Ok(self.requests.send(Q::body(body)).await) }).await?;
        sent.map_err(|_| FeedError::Ended)?;
        self.reply().await
    }

    /// The end of a stream that has nothing more to say, or a later registry.
    async fn idle(
        &mut self,
        rx: &mut watch::Receiver<Option<Arc<Registry>>>,
    ) -> Result<Arc<Registry>, FeedError> {
        loop {
            tokio::select! {
                body = self.replies.body() => {
                    return Err(match body {
                        Ok(None) => FeedError::Ended,
                        Ok(Some(_)) => ContractError::violation("a reply to no frame").into(),
                        Err(e) => e.into(),
                    });
                }
                changed = rx.changed() => {
                    changed.map_err(|_| FeedError::Ended)?;
                    if let Some(registry) = rx.borrow().clone() {
                        return Ok(registry);
                    }
                }
            }
        }
    }
}

impl HoldBack {
    fn new() -> Self {
        Self {
            flights: Mutex::new(Vec::new()),
            changed: Notify::new(),
            waiting: AtomicBool::new(false),
        }
    }

    fn flights(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Flight>>> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hold(&self, indices: Vec<u64>, deadline_unix_ms: u64) -> Arc<Flight> {
        let flight = Arc::new(Flight {
            indices: Mutex::new(indices),
            deadline_unix_ms,
            state: AtomicU8::new(IN_FLIGHT),
        });
        self.flights().push(Arc::clone(&flight));
        flight
    }

    fn answered(&self, flight: &Flight) {
        flight.state.store(ANSWERED, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn gone(&self, flight: &Flight) {
        flight.state.store(GONE, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    /// Whether `flight` still holds a range at `now`, and when a gone flight stops holding.
    fn holds(flight: &Flight, now: u64) -> Option<u64> {
        match flight.state.load(Ordering::SeqCst) {
            IN_FLIGHT => Some(u64::MAX),
            GONE => {
                let until = flight.deadline_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS);
                (now < until).then_some(until)
            }
            _ => None,
        }
    }

    fn keep_only(&self, flight: &Flight, indices: Vec<u64>) {
        *flight
            .indices
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = indices;
        self.changed.notify_waiters();
    }

    fn covers(flight: &Flight, start: u64, end: u64) -> bool {
        flight
            .indices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|&index| start <= index && index < end)
    }

    /// Drops finished flights. Returns whether a remaining flight covers `[start, end)`, and the
    /// earliest gone-wait end among those flights.
    fn blocking(&self, start: u64, end: u64, now: u64) -> (bool, Option<u64>) {
        let mut flights = self.flights();
        flights.retain(|flight| Self::holds(flight, now).is_some());
        let mut blocking = false;
        let mut until = None;
        for flight in flights.iter() {
            if !Self::covers(flight, start, end) {
                continue;
            }
            if let Some(end_at) = Self::holds(flight, now) {
                blocking = true;
                if end_at != u64::MAX {
                    until = Some(until.map_or(end_at, |seen: u64| seen.min(end_at)));
                }
            }
        }
        (blocking, until)
    }

    async fn wait_range(&self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let now = now_unix_ms();
            let (blocking, until) = self.blocking(start, end, now);
            if !blocking {
                self.waiting.store(false, Ordering::SeqCst);
                return;
            }
            self.waiting.store(true, Ordering::SeqCst);
            if let Some(until) = until {
                let left = until.saturating_sub(now).max(1);
                tokio::select! {
                    () = notified => {}
                    () = sleep(Duration::from_millis(left)) => {}
                }
            } else {
                notified.await;
            }
        }
    }
}

impl InlineHold {
    /// Keeps the hold only for `indices`. An empty list releases the hold at once.
    pub(crate) fn keep_only(&mut self, indices: Vec<u64>) {
        if indices.is_empty() {
            self.cancel();
            return;
        }
        self.hold.keep_only(&self.flight, indices);
    }

    /// The request is on the stream. A later drop without a response marks the stream gone.
    pub(crate) fn on_wire(&mut self) {
        self.sent = true;
    }

    /// The request did not go out. The hold ends at once, and the flight is not gone.
    pub(crate) fn cancel(&mut self) {
        self.answered = true;
        self.hold.answered(&self.flight);
    }

    /// The matching VerifyBls response arrived. The hold-back of this request ends.
    pub(crate) fn answered(&mut self) {
        self.answered = true;
        self.hold.answered(&self.flight);
    }
}

impl Drop for InlineHold {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        if self.sent {
            self.hold.gone(&self.flight);
        } else {
            self.hold.answered(&self.flight);
        }
    }
}

/// Wall-clock ms since the Unix epoch, as `deadline_unix_ms` counts them.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().try_into().unwrap_or(u64::MAX))
}

/// `work`, in [`STEP_TIMEOUT`].
async fn step<T>(work: impl Future<Output = Result<T, FeedError>>) -> Result<T, FeedError> {
    timeout(STEP_TIMEOUT, work)
        .await
        .unwrap_or(Err(FeedError::Late))
}

/// The high-water mark of `reply`, if it is not an error.
fn mark(reply: PubkeyFeedResponseBody) -> Result<u64, FeedError> {
    match reply.err {
        None => Ok(reply.high_water),
        Some(err) => Err(FeedError::Refused(err)),
    }
}

impl Feed for Validators {
    const NAME: &'static str = "PubkeyFeed";

    fn held(status: &mut FeedStatus) -> &mut bool {
        &mut status.validators_held
    }

    async fn run(&self, feeds: &KeyFeeds) -> Result<Infallible, FeedError> {
        let mut watch = feeds.registry.subscribe();
        let mut registry = feeds.latest(&mut watch).await?;
        let mut stream: Exchange<PubkeyFeedRequest, PubkeyFeedResponse> = feeds
            .open(|mut client, frames| async move { client.pubkey_feed(frames).await })
            .await?;
        let mut at = mark(stream.reply().await?)?;
        let mut restored = at > 0;
        let mut announce = true;
        loop {
            at = feed_validators(feeds, &mut stream, &registry, at, restored, announce).await?;
            feeds.set_held::<Self>(true);
            announce = false;
            restored = true;
            let next = stream.idle(&mut watch).await?;
            if next.announced.len < at {
                let why = format!(
                    "cl-verify holds {at} validators, and the finalized registry {}",
                    next.announced.len
                );
                return Err(ContractError::violation(why).into());
            }
            registry = next;
        }
    }
}

/// Sends the validator keys of `registry` from `at`, and returns the new high-water mark.
async fn feed_validators(
    feeds: &KeyFeeds,
    stream: &mut Exchange<PubkeyFeedRequest, PubkeyFeedResponse>,
    registry: &Registry,
    mut at: u64,
    restored: bool,
    mut announce: bool,
) -> Result<u64, FeedError> {
    let len = registry.announced.len;
    if at > len {
        let why = format!("cl-verify holds {at} validators, and the finalized registry {len}");
        return Err(ContractError::violation(why).into());
    }
    let mut sent = false;
    while announce || at < len {
        let frame = registry.frame(at, announce, restored);
        let end = at + frame.count;
        if frame.count > 0 {
            feeds.wait_range(at, end).await;
        }
        let next = mark(stream.send(frame).await?)?;
        // A snapshot gives cl-verify the whole registry at once, on the first frame only.
        if next != end && !(announce && next == len) {
            let why = format!("high_water {next} after a frame that ends at {end}");
            return Err(ContractError::violation(why).into());
        }
        (at, announce, sent) = (next, false, true);
    }
    if !sent {
        let frame = registry.frame(at, false, true);
        let next = mark(stream.send(frame).await?)?;
        if next != at {
            let why = format!("high_water {next} after an empty frame at {at}");
            return Err(ContractError::violation(why).into());
        }
    }
    Ok(at)
}

impl Feed for Builders {
    const NAME: &'static str = "BuilderKeyFeed";

    fn held(status: &mut FeedStatus) -> &mut bool {
        &mut status.builders_held
    }

    async fn run(&self, feeds: &KeyFeeds) -> Result<Infallible, FeedError> {
        let mut watch = feeds.registry.subscribe();
        // Not the registry: the open, the first reply and each frame can wait for [`STEP_TIMEOUT`].
        let mut part = feeds.latest(&mut watch).await?.builder_part();
        let mut stream: Exchange<BuilderKeyFeedRequest, _> = feeds
            .open(|mut client, frames| async move { client.builder_key_feed(frames).await })
            .await?;
        let mut feed = BuilderFeed::new();
        feed.start(Some(&stream.reply().await?))?;
        loop {
            let (epoch, builders) = part;
            let epochs = FeedEpochs {
                feed_finalized_epoch: epoch,
                chain_finalized_epoch: epoch,
            };
            for frame in feed.frames_of(&builders, epochs)? {
                let reply = stream.send(frame.clone()).await?;
                feed.on_reply(&frame, Some(&reply))?;
            }
            feeds.set_held::<Self>(true);
            part = stream.idle(&mut watch).await?.builder_part();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::pubkey_feed::test_state::state_with_builders;
    use consensus_types::common::Validator;
    use consensus_types::Minimal;
    use ipc::fence::item_hash;
    use ipc::testkit::fixture::v1_link;
    use ipc::uds::{Ownership, PeerCheckedConnector};
    use tonic::transport::Endpoint;

    /// verify.v1: in a restore each frame has the epoch of the announced registry. After it, a frame
    /// has the epoch of the registry that cl-verify holds with that frame.
    #[test]
    fn a_frame_names_the_epoch_of_the_registry_that_cl_verify_then_holds() {
        const LEN: u64 = 2 * VALIDATOR_CHUNK_ENTRIES + 1;
        let mut state = state_with_builders::<Minimal>(&[]);
        let validator = Validator {
            pubkey: [1; 48],
            withdrawal_credentials: Default::default(),
            effective_balance: 0,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: 0,
            withdrawable_epoch: 0,
        };
        while (state.validators.len() as u64) < LEN {
            state.validators.push(validator.clone()).unwrap();
        }
        let feed = Registry::of(&state, 7).unwrap();
        let last = LEN - VALIDATOR_CHUNK_ENTRIES;
        for (start, restored, epoch) in [
            (0, false, 7),
            (VALIDATOR_CHUNK_ENTRIES, false, 7),
            (1, true, 0),
            (last, true, 7),
            (LEN, true, 7),
        ] {
            let frame = feed.frame(start, false, restored);
            let got = (frame.feed_finalized_epoch, frame.chain_finalized_epoch);
            assert_eq!(got, (epoch, 7), "from {start}, restored: {restored}");
        }
    }

    /// verify.v1: the announced hash is SHA-256 of the keys in order, and a frame has the keys from
    /// its start, at most [`VALIDATOR_CHUNK_ENTRIES`]. The registry reads them from the list of the state.
    /// `tests/key_feeds_memory.rs` shows that it keeps no copy of them.
    #[test]
    fn the_registry_announces_and_frames_the_keys_of_the_state() {
        const LEN: u64 = VALIDATOR_CHUNK_ENTRIES + 3;
        let mut state = state_with_builders::<Minimal>(&[]);
        let mut all = Vec::new();
        for index in state.validators.len() as u64..LEN {
            let mut pubkey = [7; 48];
            pubkey[..8].copy_from_slice(&index.to_le_bytes());
            let validator = Validator {
                pubkey,
                withdrawal_credentials: Default::default(),
                effective_balance: 0,
                slashed: false,
                activation_eligibility_epoch: 0,
                activation_epoch: 0,
                exit_epoch: 0,
                withdrawable_epoch: 0,
            };
            state.validators.push(validator).unwrap();
        }
        // A finalized state has no pending update: the registry reads the tree of the list.
        state.apply_updates().unwrap();
        for validator in &state.validators {
            all.push(validator.pubkey.to_vec());
        }
        let feed = Registry::of(&state, 3).unwrap();
        assert_eq!(feed.announced.len, LEN);
        assert_eq!(feed.announced.sha256, item_hash(&all.concat()).to_vec());
        for (start, count) in [(0, VALIDATOR_CHUNK_ENTRIES), (5, VALIDATOR_CHUNK_ENTRIES)] {
            let frame = feed.frame(start, true, false);
            let (from, to) = (start as usize, (start + count).min(LEN) as usize);
            assert_eq!(
                (frame.start_index, frame.count),
                (start, (to - from) as u64)
            );
            assert_eq!(frame.pubkeys, all[from..to]);
            assert_eq!(frame.finalized_registry, Some(feed.announced.clone()));
        }
        let (last, past) = (
            feed.frame(LEN - 1, false, false),
            feed.frame(LEN, false, false),
        );
        assert_eq!(last.pubkeys, all[all.len() - 1..]);
        assert!(past.pubkeys.is_empty() && past.count == 0);
    }

    /// The builder feed keeps the builder entries of a registry, and not the registry with the
    /// validators of its state: a stream of that feed can wait while a later finality comes (#2125).
    #[test]
    fn the_builder_feed_does_not_keep_the_registry() {
        let state = state_with_builders::<Minimal>(&[3, 4]);
        let registry = Arc::new(Registry::of(&state, 5).unwrap());
        let kept = Arc::downgrade(&registry);
        let (epoch, builders) = registry.builder_part();
        assert!(kept.upgrade().is_none(), "the registry is still held");
        assert_eq!((epoch, builders.to_vec()), (5, entries_of(&state).unwrap()));
        assert_eq!(builders.len(), 2);
    }

    /// The builder feed holds no registry while its stream opens (#2125). This cl-verify takes the
    /// connection and never answers, so the feed waits in the open. A later finality then leaves
    /// nothing that keeps the first registry, with the validators of its state.
    #[tokio::test]
    async fn the_builder_feed_holds_no_registry_while_its_stream_opens() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("verify.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let connector = PeerCheckedConnector::new(&socket, Ownership::current().uid);
        let channel =
            Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector);
        let (_stop, stopped) = watch::channel(false);
        let feeds = KeyFeeds::new(VerifyServiceClient::new(channel), v1_link(), stopped);
        feeds.finalized(state_with_builders::<Minimal>(&[3, 4]), 5);
        let first = feeds.registry.borrow().as_ref().map(Arc::downgrade);
        let first = first.unwrap();

        let run = {
            let feeds = feeds.clone();
            tokio::spawn(async move { Builders.run(&feeds).await })
        };
        let _open = listener.accept().await.unwrap();
        feeds.finalized(state_with_builders::<Minimal>(&[3, 4, 5]), 6);
        assert!(
            first.upgrade().is_none(),
            "the feed holds the registry in the open"
        );
        run.abort();
    }

    /// A covering range waits until the matching response arrives.
    #[tokio::test]
    async fn a_range_waits_until_the_inline_response_arrives() {
        let hold = HoldBack::new();
        let flight = hold.hold(vec![3], now_unix_ms().saturating_add(60_000));
        let wait = hold.wait_range(3, 4);
        tokio::pin!(wait);
        tokio::select! {
            () = &mut wait => panic!("the range must wait while the inline request is in flight"),
            () = tokio::task::yield_now() => {}
        }
        hold.answered(&flight);
        wait.await;
        assert!(!hold.waiting.load(Ordering::SeqCst));
    }

    /// A range that covers no inline index does not wait.
    #[tokio::test]
    async fn a_range_that_covers_no_inline_index_does_not_wait() {
        let hold = HoldBack::new();
        let _flight = hold.hold(vec![3], now_unix_ms().saturating_add(60_000));
        hold.wait_range(4, 5).await;
    }

    /// After the stream is gone, the range waits until the deadline plus the clock skew.
    #[tokio::test]
    async fn a_gone_stream_holds_the_range_until_the_deadline_and_the_skew() {
        let hold = HoldBack::new();
        let past = now_unix_ms().saturating_sub(MAX_CLOCK_SKEW_MS + 1);
        let flight = hold.hold(vec![3], past);
        hold.gone(&flight);
        hold.wait_range(3, 4).await;
    }

    /// A hold dropped before the send ends at once, and the range does not wait for the skew.
    #[tokio::test]
    async fn a_hold_dropped_before_the_send_releases_the_range_at_once() {
        let hold = Arc::new(HoldBack::new());
        let flight = hold.hold(vec![3], now_unix_ms().saturating_add(60_000));
        drop(InlineHold {
            hold: Arc::clone(&hold),
            flight,
            answered: false,
            sent: false,
        });
        hold.wait_range(3, 4).await;
    }

    /// After the last status check, a hold keeps only the indices that still go inline.
    #[tokio::test]
    async fn a_narrowed_hold_covers_only_the_indices_that_stay_inline() {
        let hold = HoldBack::new();
        let flight = hold.hold(vec![3, 4], now_unix_ms().saturating_add(60_000));
        hold.keep_only(&flight, vec![4]);
        hold.wait_range(3, 4).await;
        let wait = hold.wait_range(4, 5);
        tokio::pin!(wait);
        tokio::select! {
            () = &mut wait => panic!("the range must wait while index 4 stays inline"),
            () = tokio::task::yield_now() => {}
        }
        hold.answered(&flight);
        wait.await;
    }
}
