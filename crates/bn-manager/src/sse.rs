use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

#[cfg(any(test, feature = "test-utils"))]
static SSE_DROP_TX: std::sync::Mutex<Vec<std::sync::mpsc::Sender<()>>> =
    std::sync::Mutex::new(Vec::new());

/// Register for one notification each time the callback channel drops an event.
#[cfg(any(test, feature = "test-utils"))]
pub fn testing_subscribe_sse_drops() -> std::sync::mpsc::Receiver<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    SSE_DROP_TX.lock().expect("sse drops").push(tx);
    rx
}

#[cfg(any(test, feature = "test-utils"))]
fn note_sse_callback_drop() {
    let mut txs = SSE_DROP_TX.lock().expect("sse drops");
    txs.retain(|tx| tx.send(()).is_ok());
}

use serde::Deserialize;

mod frame;

use frame::{SseFramer, SseMessage};

use crate::admission::LinkWatch;

/// Data from a `head` SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HeadEvent {
    pub slot: String,
    pub block: String,
    pub state: String,
    pub epoch_transition: bool,
    pub previous_duty_dependent_root: String,
    pub current_duty_dependent_root: String,
    pub execution_optimistic: bool,
}

/// Data from a `block` SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BlockEvent {
    pub slot: String,
    pub block: String,
    pub execution_optimistic: bool,
}

/// Data from a `chain_reorg` SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ChainReorgEvent {
    pub slot: String,
    pub depth: String,
    pub old_head_block: String,
    pub new_head_block: String,
    pub old_head_state: String,
    pub new_head_state: String,
    pub epoch: String,
    pub execution_optimistic: bool,
}

/// Data from a `finalized_checkpoint` SSE event.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FinalizedCheckpointEvent {
    pub block: String,
    pub state: String,
    pub epoch: String,
    pub execution_optimistic: bool,
}

/// Parsed SSE event from the beacon node event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseEvent {
    Head(HeadEvent),
    Block(BlockEvent),
    ChainReorg(ChainReorgEvent),
    FinalizedCheckpoint(FinalizedCheckpointEvent),
}

/// Errors from SSE event parsing.
#[derive(Debug, thiserror::Error)]
pub enum SseError {
    #[error("unknown event type: {0}")]
    UnknownEvent(String),
    #[error("failed to parse event data: {0}")]
    ParseError(String),
    #[error("connection error: {0}")]
    ConnectionError(String),
}

/// Parse a raw SSE event type and JSON data into an `SseEvent`.
pub fn parse_sse_event(event_type: &str, data: &str) -> Result<SseEvent, SseError> {
    match event_type {
        "head" => {
            let head: HeadEvent = serde_json::from_str(data)
                .map_err(|e| SseError::ParseError(format!("head: {e}")))?;
            Ok(SseEvent::Head(head))
        }
        "block" => {
            let block: BlockEvent = serde_json::from_str(data)
                .map_err(|e| SseError::ParseError(format!("block: {e}")))?;
            Ok(SseEvent::Block(block))
        }
        "chain_reorg" => {
            let reorg: ChainReorgEvent = serde_json::from_str(data)
                .map_err(|e| SseError::ParseError(format!("chain_reorg: {e}")))?;
            Ok(SseEvent::ChainReorg(reorg))
        }
        "finalized_checkpoint" => {
            let checkpoint: FinalizedCheckpointEvent = serde_json::from_str(data)
                .map_err(|e| SseError::ParseError(format!("finalized_checkpoint: {e}")))?;
            Ok(SseEvent::FinalizedCheckpoint(checkpoint))
        }
        other => Err(SseError::UnknownEvent(other.to_string())),
    }
}

/// Default SSE topics for event subscription.
pub const DEFAULT_SSE_TOPICS: &[&str] = &["head", "block", "chain_reorg", "finalized_checkpoint"];

/// Maximum consecutive connection failures before falling back to polling.
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

/// Retry delay when the fallback poll interval is zero (slot duration unknown).
///
/// A zero interval used to wait on shutdown, so a single beacon node stopped
/// for good after [`MAX_CONSECUTIVE_FAILURES`]. This backoff is not a slot.
const ZERO_POLL_RETRY: Duration = Duration::from_millis(200);

/// How often a connected stream with no bytes re-reads the admission generation.
///
/// A revoke during connect, or a silent socket after the revoke, has no chunk
/// on which to notice the generation move. This poll is that notice.
const SILENT_ADMISSION_POLL: Duration = Duration::from_millis(200);

/// Limit for the connection and the response headers.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Slots without a newer slot from the beacon node after which a stream is stalled.
///
/// Some missed slots are not a stall. A quiet chain changes the node at most one
/// time in this number of slots.
const STALL_SLOTS: u32 = 32;

/// Slot duration for [`STALL_SLOTS`] when the poll interval is zero.
const DEFAULT_SLOT: Duration = Duration::from_secs(12);

/// Bounded channel capacity for the callback dispatch queue (H-11).
const SSE_CALLBACK_CHANNEL_CAPACITY: usize = 64;

/// Default maximum SSE event payload size in bytes (64 KiB, H-11).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 64 * 1024;

/// Configuration for the SSE event subscriber.
#[derive(Debug, Clone)]
pub struct SseConfig {
    /// Beacon node endpoint URL (base URL, e.g., "http://localhost:5052").
    pub endpoint: String,
    /// Topics to subscribe to.
    pub topics: Vec<String>,
    /// Maximum bytes retained for one SSE frame (H-11).
    ///
    /// The pending line and the `data`, `event`, and `id` fields each stop at
    /// this size. A frame that would grow past it closes the connection.
    /// Default: 64 KiB.
    pub max_event_bytes: usize,
    pub poll_interval: Duration,
}

struct AdmittedSseEvent {
    index: usize,
    generation: u64,
    event: SseEvent,
}

impl SseConfig {
    pub fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            topics: DEFAULT_SSE_TOPICS.iter().map(|s| s.to_string()).collect(),
            max_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES,
            poll_interval: Duration::ZERO,
        }
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }
}

/// State of the SSE connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseConnectionState {
    Connected,
    Reconnecting,
    PollingFallback,
    Disconnected,
}

/// The progress of one connection. A repeated event is not progress.
struct Progress {
    last_slot: Option<u64>,
    new_slots: u32,
    since: Instant,
}

impl Progress {
    fn note(&mut self, slot: &str) {
        let Ok(slot) = slot.parse::<u64>() else { return };
        if self.last_slot.is_none_or(|last| slot > last) {
            self.last_slot = Some(slot);
            self.new_slots = self.new_slots.saturating_add(1);
            self.since = Instant::now();
        }
    }
}

/// `true` keeps the connection. `false` counts a failure and reconnects.
///
/// A `data` payload past the cap is the second guard behind the framer.
fn forward_sse_message(
    endpoint: &str,
    msg: &SseMessage,
    max_event_bytes: usize,
    tx: &tokio::sync::mpsc::Sender<AdmittedSseEvent>,
    stamp: (usize, u64),
    consecutive_failures: &mut u32,
    progress: &mut Progress,
) -> bool {
    use observability::logging::RedactedUrl;
    use tokio::sync::mpsc::error::TrySendError;
    use tracing::{debug, trace, warn};

    if msg.data.len() > max_event_bytes {
        warn!(
            size = msg.data.len(),
            cap = max_event_bytes,
            "SSE event size {} exceeds cap {}; closing connection",
            msg.data.len(),
            max_event_bytes
        );
        return false;
    }

    match parse_sse_event(&msg.event, &msg.data) {
        Ok(sse_event) => {
            let slot = match &sse_event {
                SseEvent::Head(h) => h.slot.as_str(),
                SseEvent::Block(b) => b.slot.as_str(),
                SseEvent::ChainReorg(r) => r.slot.as_str(),
                SseEvent::FinalizedCheckpoint(_) => "",
            };
            progress.note(slot);
            // One new slot for each connection is not a recovery.
            if *consecutive_failures > 0 && progress.new_slots > 1 {
                debug!(
                    previous_failures = *consecutive_failures,
                    "BN recovered, resetting failure counter"
                );
                *consecutive_failures = 0;
            }
            trace!(event_type = %msg.event, slot = slot, "SSE event received");
            let (index, generation) = stamp;
            match tx.try_send(AdmittedSseEvent { index, generation, event: sse_event }) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    warn!("SSE callback channel full; dropping event");
                    #[cfg(any(test, feature = "test-utils"))]
                    note_sse_callback_drop();
                    true
                }
                Err(TrySendError::Closed(_)) => {
                    warn!(
                        bn_url = %RedactedUrl(endpoint),
                        "SSE callback consumer exited; reconnecting"
                    );
                    false
                }
            }
        }
        Err(SseError::UnknownEvent(evt)) => {
            debug!(event_type = %evt, "ignoring unknown SSE event type");
            true
        }
        Err(e) => {
            warn!(error = %e, "failed to parse SSE event");
            true
        }
    }
}

fn content_type_is_event_stream(value: &reqwest::header::HeaderValue) -> bool {
    let Ok(text) = value.to_str() else {
        return false;
    };
    match text.split(';').next() {
        Some(essence) => essence.trim().eq_ignore_ascii_case("text/event-stream"),
        None => false,
    }
}

/// Subscribes to beacon node SSE events. Calls `callback` for each parsed event.
///
/// H-11 hardening applied:
/// - Frame cap: the pending line and the `data`, `event`, and `id` fields each
///   stop at `config.max_event_bytes` (default 64 KiB) before further bytes are
///   buffered. A frame past the cap, or definite invalid UTF-8 (checked as
///   bytes arrive, not only at EOL), closes the connection and counts as a
///   failure (reconnect, then failover).
/// - Leading U+FEFF is stripped as a character. A BOM-prefixed stream does not
///   panic the `bn.sse` task.
/// - Content-Type validation: if the server does not respond with `text/event-stream`, the
///   connection is dropped with a `warn!` log and reconnect is attempted.
/// - Bounded dispatch: callbacks are dispatched via a bounded
///   `tokio::sync::mpsc::channel(64)`.  When the channel is full, the event is dropped
///   with a `warn!` log and the SSE loop continues without blocking.
///
/// Other behaviours (unchanged):
/// - Auto-reconnects on connection drop, when the response headers do not come
///   in `RESPONSE_TIMEOUT`, and when no newer slot comes in `STALL_SLOTS`.
/// - Supports failover to secondary endpoints when multiple configs are provided.
/// - Falls back to polling after `MAX_CONSECUTIVE_FAILURES` consecutive connection failures
///   on the current endpoint before switching to the next one. A zero poll interval
///   retries after `ZERO_POLL_RETRY` instead of waiting for shutdown.
/// - Stops when `shutdown` resolves.
pub async fn subscribe_events<F>(
    configs: Vec<SseConfig>,
    callback: F,
    shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(SseEvent) + Send + Sync + 'static,
{
    let admitted = Arc::new((0..configs.len()).map(|_| AtomicBool::new(true)).collect::<Vec<_>>());
    let generations = Arc::new((0..configs.len()).map(|_| AtomicU64::new(0)).collect::<Vec<_>>());
    subscribe_events_admitted(configs, admitted, generations, callback, shutdown).await
}

/// [`subscribe_events`], skipping any endpoint whose flag is `false`.
///
/// The flag is read before each connection and per chunk.
/// A node that is unadmitted is not connected. Once the flag becomes `true`,
/// a later pass may connect.
pub async fn subscribe_events_admitted<F>(
    configs: Vec<SseConfig>,
    admitted: Arc<Vec<AtomicBool>>,
    generations: Arc<Vec<AtomicU64>>,
    callback: F,
    shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(SseEvent) + Send + Sync + 'static,
{
    subscribe_events_admitted_inner(
        configs,
        admitted,
        generations,
        callback,
        shutdown,
        None,
        None,
        None,
        None,
    )
    .await
}

/// [`subscribe_events_admitted`] with the link losses of the beacon node
/// manager.
///
/// A failed connect or a stream that breaks with a transport error is a link
/// loss of that node. A stream that the node ends requests an identity probe
/// of the node, and the node keeps serving. The stream does not connect to a
/// node with a link loss after its last identity evidence. An open stream is
/// not closed for a loss that another connection saw.
pub(crate) async fn subscribe_events_linked<F>(
    configs: Vec<SseConfig>,
    admitted: Arc<Vec<AtomicBool>>,
    generations: Arc<Vec<AtomicU64>>,
    link: LinkWatch,
    callback: F,
    shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(SseEvent) + Send + Sync + 'static,
{
    subscribe_events_admitted_inner(
        configs,
        admitted,
        generations,
        callback,
        shutdown,
        None,
        None,
        None,
        Some(link),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn subscribe_events_admitted_inner<F>(
    configs: Vec<SseConfig>,
    admitted: Arc<Vec<AtomicBool>>,
    generations: Arc<Vec<AtomicU64>>,
    callback: F,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut chunk_progress: Option<tokio::sync::watch::Sender<usize>>,
    before_callback: Option<Arc<tokio::sync::Notify>>,
    decided: Option<tokio::sync::watch::Sender<usize>>,
    link: Option<LinkWatch>,
) where
    F: Fn(SseEvent) + Send + Sync + 'static,
{
    use observability::logging::RedactedUrl;
    use reqwest::header::{ACCEPT, CONTENT_TYPE};
    use tracing::{debug, info, warn};

    if configs.is_empty() {
        warn!("No SSE endpoints configured");
        return;
    }

    // H-11: bounded callback dispatch channel — producer is the event loop,
    // consumer is a dedicated task so a slow callback never blocks the loop.
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<AdmittedSseEvent>(SSE_CALLBACK_CHANNEL_CAPACITY);
    let consumer_admitted = Arc::clone(&admitted);
    let consumer_generations = Arc::clone(&generations);
    // detached: SSE callback consumer; the event loop drops the channel on exit.
    tokio::spawn(async move {
        while let Some(tagged) = rx.recv().await {
            let still = consumer_admitted
                .get(tagged.index)
                .is_some_and(|flag| flag.load(Ordering::Acquire))
                && consumer_generations.get(tagged.index).is_some_and(|generation| {
                    generation.load(Ordering::Acquire) == tagged.generation
                });
            if still {
                if let Some(gate) = &before_callback {
                    gate.notified().await;
                }
                callback(tagged.event);
            }
            if let Some(decided) = &decided {
                decided.send_modify(|count| *count += 1);
            }
        }
    });

    // One client for the life of the subscriber. Idle pooling is off so a
    // frame we abandon is not reused as the next request's socket.
    let client = match reqwest::Client::builder().pool_max_idle_per_host(0).build() {
        Ok(client) => client,
        Err(err) => {
            warn!(error = %beacon::transport_error_text(err), "failed to build SSE HTTP client");
            return;
        }
    };

    let mut current_idx = 0;
    let mut consecutive_failures: u32 = 0;

    let endpoint_admitted =
        |index: usize| admitted.get(index).is_some_and(|flag| flag.load(Ordering::Acquire));
    // A connect also needs identity evidence after the last link loss.
    let endpoint_connectable = |index: usize| {
        endpoint_admitted(index) && link.as_ref().is_none_or(|link| link.verified(index))
    };
    let note_lost = |index: usize| {
        if let Some(link) = &link {
            link.note_lost(index);
        }
    };
    // The node ended the stream itself: it answered, so it keeps serving.
    let request_probe = |index: usize| {
        if let Some(link) = &link {
            link.request_probe(index);
        }
    };
    let generation_of = |index: usize| {
        generations.get(index).map(|generation| generation.load(Ordering::Acquire)).unwrap_or(0)
    };
    // `revoke_at` moves the generation before it clears the flag. A connect
    // between the two records the new generation with the flag still set, so
    // a cleared flag alone must also leave the socket.
    let still_held = |index: usize, connected_generation: u64| {
        generation_of(index) == connected_generation && endpoint_admitted(index)
    };
    let note_chunk = |progress: &mut Option<tokio::sync::watch::Sender<usize>>| {
        if let Some(progress) = progress {
            progress.send_modify(|count| *count += 1);
        }
    };

    loop {
        if *shutdown.borrow() {
            info!("SSE subscriber shutting down");
            return;
        }

        if !endpoint_connectable(current_idx) {
            // Start after the current index. A scan from 0 returns to a node
            // that is already failing and never reaches a later admitted peer.
            let len = configs.len();
            match (1..len)
                .map(|offset| (current_idx + offset) % len)
                .find(|&index| endpoint_connectable(index))
            {
                Some(index) => {
                    current_idx = index;
                    consecutive_failures = 0;
                }
                None => {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            info!("SSE subscriber shutting down");
                            return;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                    continue;
                }
            }
        }

        if consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            // Try failover to next endpoint if available
            if configs.len() > 1 {
                let next_idx = (current_idx + 1) % configs.len();
                warn!(
                    from = %RedactedUrl(&configs[current_idx].endpoint),
                    to = %RedactedUrl(&configs[next_idx].endpoint),
                    "SSE failover to secondary endpoint"
                );
                current_idx = next_idx;
                consecutive_failures = 0;
                continue;
            }

            // Only one endpoint, fall back to polling
            warn!(
                failures = consecutive_failures,
                "SSE max failures reached, falling back to polling"
            );
            let poll = configs[current_idx].poll_interval;
            if poll.is_zero() {
                warn!("SSE poll interval is zero; retrying the stream after a short backoff");
                tokio::select! {
                    _ = shutdown.changed() => {
                        info!("SSE subscriber shutting down during polling fallback");
                        return;
                    }
                    _ = tokio::time::sleep(ZERO_POLL_RETRY) => {
                        consecutive_failures = 0;
                        continue;
                    }
                }
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    info!("SSE subscriber shutting down during polling fallback");
                    return;
                }
                _ = tokio::time::sleep(poll) => {
                    // Don't reset counter here — require actual events to confirm BN recovery
                    consecutive_failures = 0;
                    continue;
                }
            }
        }

        let config = &configs[current_idx];
        let max_event_bytes = config.max_event_bytes;
        let topics = config.topics.join(",");
        let url =
            format!("{}/eth/v1/events?topics={}", beacon::request_base(&config.endpoint), topics);

        debug!(
            bn_url = %RedactedUrl(&config.endpoint),
            event_types = %topics,
            "Connecting to SSE stream"
        );

        let endpoint = config.endpoint.as_str();
        // Sample before the request. A revoke during `send` must not be
        // recorded as the generation this socket connected at.
        let connected_generation = generation_of(current_idx);

        let request = client.get(&url).header(ACCEPT, "text/event-stream").send();
        let response = tokio::select! {
            _ = shutdown.changed() => {
                info!("SSE subscriber shutting down");
                return;
            }
            response = tokio::time::timeout(RESPONSE_TIMEOUT, request) => match response {
                Ok(Ok(response)) => Ok(response),
                Ok(Err(err)) => {
                    note_lost(current_idx);
                    Err(beacon::transport_error_text(err))
                }
                Err(_) => Err("no response headers in time".to_string()),
            },
        };

        let mut resp = match response {
            Ok(resp) => resp,
            Err(err) => {
                warn!(
                    bn_url = %RedactedUrl(endpoint),
                    reason = %err,
                    "SSE disconnection"
                );
                consecutive_failures += 1;
                info!(
                    bn_url = %RedactedUrl(endpoint),
                    attempt = consecutive_failures,
                    "SSE reconnecting"
                );
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
        };

        if resp.status() != reqwest::StatusCode::OK {
            warn!(
                bn_url = %RedactedUrl(endpoint),
                status = %resp.status(),
                "SSE response status is not 200; dropping connection"
            );
            consecutive_failures += 1;
            drop(resp);
            info!(
                bn_url = %RedactedUrl(endpoint),
                attempt = consecutive_failures,
                "SSE reconnecting"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        }

        let content_type = resp.headers().get(CONTENT_TYPE).cloned();
        if !content_type.as_ref().is_some_and(content_type_is_event_stream) {
            warn!(
                content_type = ?content_type,
                bn_url = %RedactedUrl(endpoint),
                "SSE response Content-Type is not text/event-stream; dropping connection"
            );
            consecutive_failures += 1;
            drop(resp);
            info!(
                bn_url = %RedactedUrl(endpoint),
                attempt = consecutive_failures,
                "SSE reconnecting"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        }

        debug!(
            bn_url = %RedactedUrl(endpoint),
            event_types = %topics,
            "SSE connection established"
        );

        let mut framer = SseFramer::new(max_event_bytes);
        let mut progress = Progress { last_slot: None, new_slots: 0, since: Instant::now() };
        let slot = if config.poll_interval.is_zero() { DEFAULT_SLOT } else { config.poll_interval };
        loop {
            let chunk = tokio::select! {
                _ = shutdown.changed() => {
                    info!("SSE subscriber shutting down");
                    return;
                }
                _ = tokio::time::sleep_until(progress.since + slot * STALL_SLOTS) => {
                    warn!(
                        bn_url = %RedactedUrl(endpoint),
                        reason = "no new slot in time",
                        "SSE disconnection"
                    );
                    // Go to the next node now. A single node only reconnects.
                    consecutive_failures =
                        if configs.len() > 1 { MAX_CONSECUTIVE_FAILURES - 1 } else { 0 };
                    None
                }
                chunk = resp.chunk() => Some(chunk),
                _ = tokio::time::sleep(SILENT_ADMISSION_POLL) => {
                    if still_held(current_idx, connected_generation) {
                        continue;
                    }
                    None
                }
            };
            let Some(chunk) = chunk else {
                consecutive_failures += 1;
                break;
            };
            let reconnect = match chunk {
                Ok(Some(bytes)) => {
                    note_chunk(&mut chunk_progress);
                    // A revoke reconnects, and the loop fails over when this
                    // endpoint is no longer admitted. Dropping the chunk and
                    // staying would never reach a later admitted node.
                    if !still_held(current_idx, connected_generation) {
                        true
                    } else {
                        match framer.push(&bytes, |msg| {
                            forward_sse_message(
                                endpoint,
                                &msg,
                                max_event_bytes,
                                &tx,
                                (current_idx, connected_generation),
                                &mut consecutive_failures,
                                &mut progress,
                            )
                        }) {
                            Ok(keep_going) => !keep_going,
                            Err(err) => {
                                warn!(
                                    bn_url = %RedactedUrl(endpoint),
                                    error = %err,
                                    cap = max_event_bytes,
                                    "SSE frame rejected; closing connection"
                                );
                                true
                            }
                        }
                    }
                }
                Ok(None) => {
                    note_chunk(&mut chunk_progress);
                    // Flush a line that ended with a lone `\r` at EOF before
                    // treating the stream as closed.
                    if still_held(current_idx, connected_generation) {
                        if let Err(err) = framer.finish(|msg| {
                            forward_sse_message(
                                endpoint,
                                &msg,
                                max_event_bytes,
                                &tx,
                                (current_idx, connected_generation),
                                &mut consecutive_failures,
                                &mut progress,
                            )
                        }) {
                            warn!(
                                bn_url = %RedactedUrl(endpoint),
                                error = %err,
                                cap = max_event_bytes,
                                "SSE frame rejected; closing connection"
                            );
                        }
                    }
                    warn!(
                        bn_url = %RedactedUrl(endpoint),
                        reason = "stream ended",
                        "SSE disconnection"
                    );
                    request_probe(current_idx);
                    true
                }
                Err(err) => {
                    note_lost(current_idx);
                    warn!(
                        bn_url = %RedactedUrl(endpoint),
                        reason = %beacon::transport_error_text(err),
                        "SSE disconnection"
                    );
                    true
                }
            };
            if reconnect {
                consecutive_failures += 1;
                break;
            }
        }
        // Drop the response before the backoff so the BN sees the close.
        drop(resp);

        info!(
            bn_url = %RedactedUrl(endpoint),
            attempt = consecutive_failures,
            "SSE reconnecting"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- parse_sse_event: Head --

    #[test]
    fn test_parse_head_event() {
        let data = r#"{
            "slot": "1234",
            "block": "0xabcdef",
            "state": "0x123456",
            "epoch_transition": false,
            "previous_duty_dependent_root": "0xaaa",
            "current_duty_dependent_root": "0xbbb",
            "execution_optimistic": false
        }"#;
        let event = parse_sse_event("head", data).unwrap();
        match event {
            SseEvent::Head(h) => {
                assert_eq!(h.slot, "1234");
                assert_eq!(h.block, "0xabcdef");
                assert_eq!(h.state, "0x123456");
                assert!(!h.epoch_transition);
                assert_eq!(h.previous_duty_dependent_root, "0xaaa");
                assert_eq!(h.current_duty_dependent_root, "0xbbb");
                assert!(!h.execution_optimistic);
            }
            _ => panic!("expected Head event"),
        }
    }

    #[test]
    fn test_parse_head_event_epoch_transition() {
        let data = r#"{
            "slot": "31",
            "block": "0xabc",
            "state": "0xdef",
            "epoch_transition": true,
            "previous_duty_dependent_root": "0x111",
            "current_duty_dependent_root": "0x222",
            "execution_optimistic": true
        }"#;
        let event = parse_sse_event("head", data).unwrap();
        match event {
            SseEvent::Head(h) => {
                assert!(h.epoch_transition);
                assert!(h.execution_optimistic);
            }
            _ => panic!("expected Head event"),
        }
    }

    // -- parse_sse_event: Block --

    #[test]
    fn test_parse_block_event() {
        let data = r#"{
            "slot": "5678",
            "block": "0xdeadbeef",
            "execution_optimistic": false
        }"#;
        let event = parse_sse_event("block", data).unwrap();
        match event {
            SseEvent::Block(b) => {
                assert_eq!(b.slot, "5678");
                assert_eq!(b.block, "0xdeadbeef");
                assert!(!b.execution_optimistic);
            }
            _ => panic!("expected Block event"),
        }
    }

    // -- parse_sse_event: ChainReorg --

    #[test]
    fn test_parse_chain_reorg_event() {
        let data = r#"{
            "slot": "100",
            "depth": "2",
            "old_head_block": "0xold",
            "new_head_block": "0xnew",
            "old_head_state": "0xoldstate",
            "new_head_state": "0xnewstate",
            "epoch": "3",
            "execution_optimistic": false
        }"#;
        let event = parse_sse_event("chain_reorg", data).unwrap();
        match event {
            SseEvent::ChainReorg(r) => {
                assert_eq!(r.slot, "100");
                assert_eq!(r.depth, "2");
                assert_eq!(r.old_head_block, "0xold");
                assert_eq!(r.new_head_block, "0xnew");
                assert_eq!(r.old_head_state, "0xoldstate");
                assert_eq!(r.new_head_state, "0xnewstate");
                assert_eq!(r.epoch, "3");
                assert!(!r.execution_optimistic);
            }
            _ => panic!("expected ChainReorg event"),
        }
    }

    // -- parse_sse_event: FinalizedCheckpoint --

    #[test]
    fn test_parse_finalized_checkpoint_event() {
        let data = r#"{
            "block": "0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf",
            "state": "0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9",
            "epoch": "2",
            "execution_optimistic": false
        }"#;
        let event = parse_sse_event("finalized_checkpoint", data).unwrap();
        match event {
            SseEvent::FinalizedCheckpoint(f) => {
                assert_eq!(
                    f.block,
                    "0x9a2fefd2fdb57f74993c7780ea5b9030d2897b615b89f808011ca5aebed54eaf"
                );
                assert_eq!(
                    f.state,
                    "0x600e852a08c1200654ddf11025f1ceacb3c2e74bdd5c630cde0838b2591b69f9"
                );
                assert_eq!(f.epoch, "2");
                assert!(!f.execution_optimistic);
            }
            _ => panic!("expected FinalizedCheckpoint event"),
        }
    }

    // -- parse_sse_event: errors --

    #[test]
    fn test_parse_unknown_event_type() {
        let result = parse_sse_event("unknown_topic", "{}");
        assert!(result.is_err());
        match result.unwrap_err() {
            SseError::UnknownEvent(t) => assert_eq!(t, "unknown_topic"),
            other => panic!("expected UnknownEvent, got: {other}"),
        }
    }

    #[test]
    fn test_parse_invalid_json_head() {
        let result = parse_sse_event("head", "not json");
        assert!(result.is_err());
        match result.unwrap_err() {
            SseError::ParseError(msg) => assert!(msg.contains("head")),
            other => panic!("expected ParseError, got: {other}"),
        }
    }

    #[test]
    fn test_parse_invalid_json_block() {
        let result = parse_sse_event("block", "{invalid}");
        assert!(result.is_err());
        match result.unwrap_err() {
            SseError::ParseError(msg) => assert!(msg.contains("block")),
            other => panic!("expected ParseError, got: {other}"),
        }
    }

    #[test]
    fn test_parse_invalid_json_chain_reorg() {
        let result = parse_sse_event("chain_reorg", "");
        assert!(result.is_err());
        match result.unwrap_err() {
            SseError::ParseError(msg) => assert!(msg.contains("chain_reorg")),
            other => panic!("expected ParseError, got: {other}"),
        }
    }

    #[test]
    fn test_parse_invalid_json_finalized_checkpoint() {
        let result = parse_sse_event("finalized_checkpoint", "[]");
        assert!(result.is_err());
        match result.unwrap_err() {
            SseError::ParseError(msg) => assert!(msg.contains("finalized_checkpoint")),
            other => panic!("expected ParseError, got: {other}"),
        }
    }

    #[test]
    fn test_parse_head_missing_field() {
        let data = r#"{"slot": "1"}"#;
        let result = parse_sse_event("head", data);
        assert!(result.is_err());
    }

    // -- SseEvent variants --

    #[test]
    fn test_sse_event_debug() {
        let head = SseEvent::Head(HeadEvent {
            slot: "0".to_string(),
            block: "0x00".to_string(),
            state: "0x00".to_string(),
            epoch_transition: false,
            previous_duty_dependent_root: "0x00".to_string(),
            current_duty_dependent_root: "0x00".to_string(),
            execution_optimistic: false,
        });
        let debug = format!("{:?}", head);
        assert!(debug.contains("Head"));
    }

    #[test]
    fn test_sse_event_clone() {
        let event = SseEvent::Block(BlockEvent {
            slot: "1".to_string(),
            block: "0xabc".to_string(),
            execution_optimistic: false,
        });
        let cloned = event.clone();
        assert_eq!(event, cloned);
    }

    // -- SseError display --

    #[test]
    fn test_sse_error_unknown_display() {
        let err = SseError::UnknownEvent("foo".to_string());
        assert_eq!(err.to_string(), "unknown event type: foo");
    }

    #[test]
    fn test_sse_error_parse_display() {
        let err = SseError::ParseError("bad json".to_string());
        assert_eq!(err.to_string(), "failed to parse event data: bad json");
    }

    #[test]
    fn test_sse_error_connection_display() {
        let err = SseError::ConnectionError("timeout".to_string());
        assert_eq!(err.to_string(), "connection error: timeout");
    }

    // -- SseConfig --

    #[test]
    fn test_sse_config_new_defaults() {
        let config = SseConfig::new("http://localhost:5052".to_string());
        assert_eq!(config.endpoint, "http://localhost:5052");
        assert_eq!(config.topics.len(), 4);
        assert!(config.topics.contains(&"head".to_string()));
        assert!(config.topics.contains(&"block".to_string()));
        assert!(config.topics.contains(&"chain_reorg".to_string()));
        assert!(config.topics.contains(&"finalized_checkpoint".to_string()));
    }

    #[test]
    fn test_sse_config_clone() {
        let config = SseConfig::new("http://localhost:5052".to_string());
        let cloned = config.clone();
        assert_eq!(cloned.endpoint, config.endpoint);
        assert_eq!(cloned.topics, config.topics);
    }

    // -- SseConnectionState --

    #[test]
    fn test_connection_state_variants() {
        assert_eq!(SseConnectionState::Connected, SseConnectionState::Connected);
        assert_ne!(SseConnectionState::Connected, SseConnectionState::Disconnected);
        assert_ne!(SseConnectionState::Reconnecting, SseConnectionState::PollingFallback);
    }

    // -- DEFAULT_SSE_TOPICS --

    #[test]
    fn test_default_topics() {
        assert_eq!(DEFAULT_SSE_TOPICS.len(), 4);
        assert_eq!(DEFAULT_SSE_TOPICS[0], "head");
        assert_eq!(DEFAULT_SSE_TOPICS[1], "block");
        assert_eq!(DEFAULT_SSE_TOPICS[2], "chain_reorg");
        assert_eq!(DEFAULT_SSE_TOPICS[3], "finalized_checkpoint");
    }

    // -- Integration: subscribe_events --

    #[tokio::test]
    async fn test_subscribe_events_shutdown_immediately() {
        let (tx, rx) = tokio::sync::watch::channel(true);
        let config = SseConfig::new("http://localhost:1".to_string());
        let callback = |_event: SseEvent| {};

        subscribe_events(vec![config], callback, rx).await;
        drop(tx);
    }

    /// Helper: start a TCP-based SSE server that writes raw SSE frames.
    async fn start_sse_server(sse_body: &str) -> (u16, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = sse_body.to_string();

        let handle = tokio::spawn(async move {
            // Accept multiple connections (for reconnect tests)
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    // Read the HTTP request (discard it)
                    let mut buf = [0u8; 4096];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;

                    // Send chunked HTTP response with SSE content-type
                    let headers = "HTTP/1.1 200 OK\r\n\
                         Content-Type: text/event-stream\r\n\
                         Cache-Control: no-cache\r\n\
                         Transfer-Encoding: chunked\r\n\
                         \r\n"
                        .to_string();
                    let _ = stream.write_all(headers.as_bytes()).await;

                    // Send body as a single chunk
                    let chunk = format!("{:x}\r\n{}\r\n", body.len(), body);
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.flush().await;

                    // Keep connection open for a bit so client can read events
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

                    // Send terminating chunk
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                });
            }
        });

        (port, handle)
    }

    #[tokio::test]
    async fn test_subscribe_events_receives_head_event() {
        use std::sync::{Arc, Mutex};

        let sse_body = "event: head\ndata: {\"slot\":\"999\",\"block\":\"0xabc\",\"state\":\"0xdef\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0x111\",\"current_duty_dependent_root\":\"0x222\",\"execution_optimistic\":false}\n\n";

        let (port, server_handle) = start_sse_server(sse_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let config = SseConfig::new(format!("http://127.0.0.1:{port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![config],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        // Wait for events to arrive
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        server_handle.abort();

        let received = events.lock().unwrap();
        assert!(!received.is_empty(), "should have received at least one event");
        match &received[0] {
            SseEvent::Head(h) => {
                assert_eq!(h.slot, "999");
                assert_eq!(h.block, "0xabc");
            }
            other => panic!("expected Head event, got: {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_subscribe_events_receives_multiple_events() {
        use std::sync::{Arc, Mutex};

        let sse_body = concat!(
            "event: head\n",
            "data: {\"slot\":\"100\",\"block\":\"0xa\",\"state\":\"0xb\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0xc\",\"current_duty_dependent_root\":\"0xd\",\"execution_optimistic\":false}\n\n",
            "event: block\n",
            "data: {\"slot\":\"100\",\"block\":\"0xa\",\"execution_optimistic\":false}\n\n",
            "event: finalized_checkpoint\n",
            "data: {\"block\":\"0xe\",\"state\":\"0xf\",\"epoch\":\"3\",\"execution_optimistic\":false}\n\n",
        );

        let (port, server_handle) = start_sse_server(sse_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let config = SseConfig::new(format!("http://127.0.0.1:{port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![config],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if events.lock().unwrap().len() >= 3 {
                break;
            }
        }

        tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        server_handle.abort();

        let received = events.lock().unwrap();
        assert!(received.len() >= 3, "expected at least 3 events, got {}", received.len());
        assert!(matches!(&received[0], SseEvent::Head(_)));
        assert!(matches!(&received[1], SseEvent::Block(_)));
        assert!(matches!(&received[2], SseEvent::FinalizedCheckpoint(_)));
    }

    #[tokio::test]
    async fn test_subscribe_events_ignores_unknown_event_types() {
        use std::sync::{Arc, Mutex};

        let sse_body = concat!(
            "event: attestation\n",
            "data: {\"some\":\"data\"}\n\n",
            "event: head\n",
            "data: {\"slot\":\"50\",\"block\":\"0xa\",\"state\":\"0xb\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0xc\",\"current_duty_dependent_root\":\"0xd\",\"execution_optimistic\":false}\n\n",
        );

        let (port, server_handle) = start_sse_server(sse_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let config = SseConfig::new(format!("http://127.0.0.1:{port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![config],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        server_handle.abort();

        let received = events.lock().unwrap();
        assert_eq!(received.len(), 1, "expected exactly 1 event, got {}", received.len());
        assert!(matches!(&received[0], SseEvent::Head(_)));
    }

    #[tokio::test]
    async fn test_subscribe_events_reconnects_on_connection_drop() {
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connect_count: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let connect_count_clone = connect_count.clone();

        let server_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let count_clone = connect_count_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;

                    let n = {
                        let mut count = count_clone.lock().unwrap();
                        *count += 1;
                        *count
                    };

                    let sse_body = format!(
                        "event: head\ndata: {{\"slot\":\"{}\",\"block\":\"0xa\",\"state\":\"0xb\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0xc\",\"current_duty_dependent_root\":\"0xd\",\"execution_optimistic\":false}}\n\n",
                        n
                    );

                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let chunk = format!("{:x}\r\n{}\r\n", sse_body.len(), sse_body);
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.flush().await;

                    // Close immediately to simulate drop
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                });
            }
        });

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let (tx, rx) = tokio::sync::watch::channel(false);
        let config = SseConfig::new(format!("http://127.0.0.1:{port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![config],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        // Wait for at least 2 connections (reconnect happened)
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if events.lock().unwrap().len() >= 2 {
                break;
            }
        }

        tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        server_handle.abort();

        let received = events.lock().unwrap();
        assert!(
            received.len() >= 2,
            "expected at least 2 events from reconnects, got {}",
            received.len()
        );

        let total_connects = *connect_count.lock().unwrap();
        assert!(total_connects >= 2, "expected at least 2 connections, got {}", total_connects);
    }

    #[tokio::test]
    async fn test_subscribe_events_empty_configs() {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let callback = |_event: SseEvent| {};
        // Should return immediately without panic
        subscribe_events(vec![], callback, rx).await;
    }

    #[tokio::test]
    async fn test_subscribe_events_failover_to_secondary() {
        use std::sync::{Arc, Mutex};

        // Primary endpoint: always refuses connections (port with no listener)
        // Secondary endpoint: serves events
        let sse_body = "event: head\ndata: {\"slot\":\"42\",\"block\":\"0xa\",\"state\":\"0xb\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0xc\",\"current_duty_dependent_root\":\"0xd\",\"execution_optimistic\":false}\n\n";

        let (secondary_port, server_handle) = start_sse_server(sse_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();

        let (tx, rx) = tokio::sync::watch::channel(false);

        // Primary: unreachable port, secondary: our server
        let configs = vec![
            SseConfig::new("http://127.0.0.1:1".to_string()),
            SseConfig::new(format!("http://127.0.0.1:{secondary_port}")),
        ];

        let handle = tokio::spawn(async move {
            subscribe_events(
                configs,
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        // Wait for failover and event reception
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        server_handle.abort();

        let received = events.lock().unwrap();
        assert!(
            !received.is_empty(),
            "should have received events from secondary endpoint after failover"
        );
        match &received[0] {
            SseEvent::Head(h) => assert_eq!(h.slot, "42"),
            other => panic!("expected Head event, got: {:?}", other),
        }
    }

    fn head_json(slot: &str) -> String {
        format!(
            "{{\"slot\":\"{slot}\",\"block\":\"0xabc\",\"state\":\"0xdef\",\
             \"epoch_transition\":false,\"previous_duty_dependent_root\":\"0x111\",\
             \"current_duty_dependent_root\":\"0x222\",\"execution_optimistic\":false}}"
        )
    }

    /// Send `body` once and leave the socket open. No terminating chunk, so a
    /// client that keeps the stream after the bytes have arrived does not see
    /// end-of-stream.
    async fn start_holding_sse_server(body: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let headers = "HTTP/1.1 200 OK\r\n\
                         Content-Type: text/event-stream\r\n\
                         Cache-Control: no-cache\r\n\
                         Transfer-Encoding: chunked\r\n\
                         \r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let chunk = format!("{:x}\r\n", body.len());
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.write_all(b"\r\n").await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                });
            }
        });
        (port, handle)
    }

    /// Drip `payload` in small HTTP chunks. Stop when the client closes or the
    /// payload is exhausted. Returns bytes of payload written on this connection.
    async fn drip_sse_payload(stream: &mut tokio::net::TcpStream, payload: &[u8]) -> usize {
        use tokio::io::AsyncWriteExt;

        let headers = "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream\r\n\
             Cache-Control: no-cache\r\n\
             Transfer-Encoding: chunked\r\n\
             \r\n";
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return 0;
        }
        let mut written = 0usize;
        while written < payload.len() {
            let end = (written + 1024).min(payload.len());
            let piece = &payload[written..end];
            let header = format!("{:x}\r\n", piece.len());
            let write = async {
                stream.write_all(header.as_bytes()).await?;
                stream.write_all(piece).await?;
                stream.write_all(b"\r\n").await?;
                stream.flush().await?;
                Ok::<(), std::io::Error>(())
            };
            match tokio::time::timeout(std::time::Duration::from_millis(150), write).await {
                Ok(Ok(())) => written = end,
                _ => break,
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        written
    }

    #[tokio::test]
    async fn test_subscribe_events_leading_bom_is_parsed_without_panic() {
        use std::sync::{Arc, Mutex};

        let sse_body = format!("\u{feff}event: head\ndata: {}\n\n", head_json("7"));

        let (port, server_handle) = start_sse_server(&sse_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let config = SseConfig::new(format!("http://127.0.0.1:{port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![config],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        let _ = tx.send(true);
        let joined = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        server_handle.abort();

        let joined = joined.expect("subscriber timed out");
        assert!(joined.is_ok(), "leading U+FEFF must not panic the subscriber: {joined:?}");

        let received = events.lock().unwrap();
        assert!(!received.is_empty(), "BOM-prefixed head event must be parsed");
        match &received[0] {
            SseEvent::Head(h) => assert_eq!(h.slot, "7"),
            other => panic!("expected Head event, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_oversize_incomplete_line_closes_before_buffering_the_rest() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::net::TcpListener;

        const CAP: usize = 4 * 1024;
        const OFFERED: usize = 256 * 1024;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connects = Arc::new(AtomicUsize::new(0));
        let first_written = Arc::new(AtomicUsize::new(0));
        let connects_srv = connects.clone();
        let first_srv = first_written.clone();

        let server_handle = tokio::spawn(async move {
            let payload = vec![b'x'; OFFERED];
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let n = connects_srv.fetch_add(1, Ordering::SeqCst);
                let payload = payload.clone();
                let first_srv = first_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let written = drip_sse_payload(&mut stream, &payload).await;
                    if n == 0 {
                        first_srv.store(written, Ordering::SeqCst);
                    }
                });
            }
        });

        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut config = SseConfig::new(format!("http://127.0.0.1:{port}"));
        config.max_event_bytes = CAP;

        let handle = tokio::spawn(async move {
            subscribe_events(vec![config], |_event: SseEvent| {}, rx).await;
        });

        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if connects.load(Ordering::SeqCst) >= 2 && first_written.load(Ordering::SeqCst) > 0 {
                break;
            }
        }

        tx.send(true).unwrap();
        let joined = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        server_handle.abort();

        assert!(joined.is_ok(), "oversize line must not hang or panic the subscriber");
        let joined = joined.unwrap();
        assert!(joined.is_ok(), "oversize line must not panic the subscriber: {joined:?}");

        let connects = connects.load(Ordering::SeqCst);
        let written = first_written.load(Ordering::SeqCst);
        assert!(
            connects >= 2,
            "oversize incomplete line must close and reconnect, connects={connects} written={written}"
        );
        assert!(
            written < OFFERED,
            "incomplete line was buffered to the end ({written} of {OFFERED})"
        );
        // Socket and HTTP read-ahead sit above the framer cap. The framer unit
        // test pins retained bytes to the cap; this bound is the connection.
        assert!(
            written <= CAP * 8,
            "incomplete line was not cut off near {CAP} bytes (wrote {written})"
        );
    }

    #[tokio::test]
    async fn test_oversize_multi_data_event_fails_over() {
        use std::sync::{Arc, Mutex};

        const CAP: usize = 2048;
        // Many small `data:` lines and no blank line. The accumulated field
        // crosses the cap before a complete event exists.
        let line = b"data: 0123456789abcdef\n";
        let mut payload = Vec::new();
        while payload.len() < CAP * 8 {
            payload.extend_from_slice(line);
        }

        let (primary_port, primary_handle) = start_holding_sse_server(payload).await;
        let secondary_body = format!("event: head\ndata: {}\n\n", head_json("42"));
        let (secondary_port, secondary_handle) = start_sse_server(&secondary_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();
        let (tx, rx) = tokio::sync::watch::channel(false);

        let mut primary = SseConfig::new(format!("http://127.0.0.1:{primary_port}"));
        primary.max_event_bytes = CAP;
        let mut secondary = SseConfig::new(format!("http://127.0.0.1:{secondary_port}"));
        secondary.max_event_bytes = CAP;

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![primary, secondary],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        tx.send(true).unwrap();
        let joined = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        primary_handle.abort();
        secondary_handle.abort();

        let joined = joined.expect("subscriber timed out");
        assert!(joined.is_ok(), "oversize data field must not panic: {joined:?}");
        let received = events.lock().unwrap();
        assert!(
            !received.is_empty(),
            "oversize multi-data event must count as a failure and fail over"
        );
        match &received[0] {
            SseEvent::Head(h) => assert_eq!(h.slot, "42"),
            other => panic!("expected Head event from the secondary BN, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_invalid_utf8_without_newline_fails_over() {
        use std::sync::{Arc, Mutex};

        // Invalid byte mid-line, then idle — no EOL. from_utf8_lossy at EOL
        // would never fire; the connection must close and fail over now.
        let payload = b"data: hi\xff".to_vec();
        let (primary_port, primary_handle) = start_holding_sse_server(payload).await;
        let secondary_body = format!("event: head\ndata: {}\n\n", head_json("99"));
        let (secondary_port, secondary_handle) = start_sse_server(&secondary_body).await;

        let events: Arc<Mutex<Vec<SseEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();
        let (tx, rx) = tokio::sync::watch::channel(false);

        let primary = SseConfig::new(format!("http://127.0.0.1:{primary_port}"));
        let secondary = SseConfig::new(format!("http://127.0.0.1:{secondary_port}"));

        let handle = tokio::spawn(async move {
            subscribe_events(
                vec![primary, secondary],
                move |event| {
                    events_clone.lock().unwrap().push(event);
                },
                rx,
            )
            .await;
        });

        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if !events.lock().unwrap().is_empty() {
                break;
            }
        }

        tx.send(true).unwrap();
        let joined = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        primary_handle.abort();
        secondary_handle.abort();

        let joined = joined.expect("subscriber timed out");
        assert!(joined.is_ok(), "invalid UTF-8 must not panic: {joined:?}");
        let received = events.lock().unwrap();
        assert!(
            !received.is_empty(),
            "invalid UTF-8 mid-line must close and fail over without waiting for EOL"
        );
        match &received[0] {
            SseEvent::Head(h) => assert_eq!(h.slot, "99"),
            other => panic!("expected Head event from the secondary BN, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_oversize_id_field_closes_and_reconnects() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        const CAP: usize = 1024;
        let mut body = b"id: ".to_vec();
        body.extend(std::iter::repeat_n(b'i', CAP * 8));

        let connects = Arc::new(AtomicUsize::new(0));
        let connects_srv = connects.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                connects_srv.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let mut buf = [0u8; 4096];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let chunk = format!("{:x}\r\n", body.len());
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.write_all(b"\r\n").await;
                    let _ = stream.flush().await;
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                });
            }
        });

        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut config = SseConfig::new(format!("http://127.0.0.1:{port}"));
        config.max_event_bytes = CAP;
        let handle = tokio::spawn(async move {
            subscribe_events(vec![config], |_event: SseEvent| {}, rx).await;
        });

        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if connects.load(Ordering::SeqCst) >= 2 {
                break;
            }
        }

        tx.send(true).unwrap();
        let joined = tokio::time::timeout(std::time::Duration::from_secs(3), handle).await;
        server_handle.abort();
        assert!(joined.unwrap().is_ok(), "oversize id field must not panic");
        let connects = connects.load(Ordering::SeqCst);
        assert!(connects >= 2, "oversize id field must close and reconnect, connects={connects}");
    }

    fn head_frame(slot: &str) -> String {
        format!(
            "event: head\ndata: {{\"slot\":\"{slot}\",\"block\":\"0xabc\",\"state\":\"0xdef\",\"epoch_transition\":false,\"previous_duty_dependent_root\":\"0x11\",\"current_duty_dependent_root\":\"0x22\",\"execution_optimistic\":false}}\n\n"
        )
    }

    /// Chunked SSE server. Each body is one HTTP chunk. `release` gates every body after the first.
    async fn gated_sse_server(
        bodies: Vec<String>,
        release: Arc<AtomicBool>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_task = Arc::clone(&accepts);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_task.fetch_add(1, Ordering::SeqCst);
                let bodies = bodies.clone();
                let release = Arc::clone(&release);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    for (index, body) in bodies.iter().enumerate() {
                        if index > 0 {
                            while !release.load(Ordering::Acquire) {
                                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            }
                            // Let the subscriber observe the admission flag between chunks.
                            if index > 1 {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        }
                        let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                        let _ = stream.write_all(chunk.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), accepts, handle)
    }

    #[tokio::test]
    async fn sse_failover_reaches_a_later_admitted_node() {
        use std::sync::Mutex;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let failing_port = listener.local_addr().unwrap().port();
        let failing_server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                drop(stream);
            }
        });

        let hold = Arc::new(AtomicBool::new(true));
        let (skipped_url, skipped_hits, skipped_server) =
            gated_sse_server(vec![head_frame("1")], Arc::clone(&hold)).await;
        let (healthy_url, healthy_hits, healthy_server) =
            gated_sse_server(vec![head_frame("2")], Arc::clone(&hold)).await;
        let admitted =
            Arc::new(vec![AtomicBool::new(true), AtomicBool::new(false), AtomicBool::new(true)]);
        let generations = Arc::new(vec![AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn({
            let admitted = Arc::clone(&admitted);
            let generations = Arc::clone(&generations);
            async move {
                subscribe_events_admitted(
                    vec![
                        SseConfig::new(format!("http://127.0.0.1:{failing_port}")),
                        SseConfig::new(skipped_url),
                        SseConfig::new(healthy_url),
                    ],
                    admitted,
                    generations,
                    move |event| {
                        events_cb.lock().unwrap().push(event);
                    },
                    shutdown_rx,
                )
                .await;
            }
        });

        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if healthy_hits.load(Ordering::SeqCst) > 0 && !events.lock().unwrap().is_empty() {
                break;
            }
        }
        assert_eq!(
            skipped_hits.load(Ordering::SeqCst),
            0,
            "failover must not connect the unadmitted middle node"
        );
        assert!(
            healthy_hits.load(Ordering::SeqCst) > 0,
            "the later admitted node must be used after the first node fails"
        );
        let delivered = events.lock().unwrap().clone();
        assert!(
            delivered.iter().any(|event| matches!(event, SseEvent::Head(head) if head.slot == "2")),
            "head from the later admitted node must be delivered: {delivered:?}"
        );
        assert!(
            delivered.iter().all(|event| match event {
                SseEvent::Head(head) => head.slot != "1",
                SseEvent::ChainReorg(reorg) => reorg.slot != "1",
                SseEvent::Block(_) | SseEvent::FinalizedCheckpoint(_) => true,
            }),
            "the unadmitted node must not deliver events: {delivered:?}"
        );
        shutdown_tx.send(true).unwrap();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        failing_server.abort();
        skipped_server.abort();
        healthy_server.abort();
    }

    struct SseProbe {
        release: tokio::sync::mpsc::Sender<()>,
        written: tokio::sync::watch::Receiver<usize>,
        /// Set when the subscriber closes the socket after the last frame.
        closed: tokio::sync::watch::Receiver<bool>,
        progress: tokio::sync::watch::Receiver<usize>,
        decided: tokio::sync::watch::Receiver<usize>,
        events: Arc<std::sync::Mutex<Vec<SseEvent>>>,
        admitted: Arc<Vec<AtomicBool>>,
        generations: Arc<Vec<AtomicU64>>,
        shutdown: tokio::sync::watch::Sender<bool>,
        handle: tokio::task::JoinHandle<()>,
        server: tokio::task::JoinHandle<()>,
        gate: Arc<tokio::sync::Notify>,
    }

    impl SseProbe {
        async fn start(frames: Vec<String>, hold: bool) -> Self {
            use std::sync::Mutex;
            use tokio::io::AsyncWriteExt;
            use tokio::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (release, mut release_rx) = tokio::sync::mpsc::channel::<()>(4);
            let (written_tx, written) = tokio::sync::watch::channel(0usize);
            let (closed_tx, closed) = tokio::sync::watch::channel(false);
            let server = tokio::spawn(async move {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                let mut buf = [0u8; 1024];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
                let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                let _ = stream.write_all(headers.as_bytes()).await;
                for (index, body) in frames.iter().enumerate() {
                    if index > 0 && release_rx.recv().await.is_none() {
                        return;
                    }
                    let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.flush().await;
                    written_tx.send_modify(|count| *count += 1);
                }
                let mut tail = [0u8; 64];
                tokio::select! {
                    _ = release_rx.recv() => {}
                    _ = tokio::io::AsyncReadExt::read(&mut stream, &mut tail) => {
                        closed_tx.send_replace(true);
                    }
                }
            });
            let admitted = Arc::new(vec![AtomicBool::new(true)]);
            let generations = Arc::new(vec![AtomicU64::new(0)]);
            let (progress_tx, progress) = tokio::sync::watch::channel(0usize);
            let (decided_tx, decided) = tokio::sync::watch::channel(0usize);
            let gate = Arc::new(tokio::sync::Notify::new());
            let events = Arc::new(Mutex::new(Vec::new()));
            let events_cb = Arc::clone(&events);
            let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
            let handle = tokio::spawn({
                let admitted = Arc::clone(&admitted);
                let generations = Arc::clone(&generations);
                let gate = Arc::clone(&gate);
                async move {
                    subscribe_events_admitted_inner(
                        vec![SseConfig::new(format!("http://127.0.0.1:{port}"))],
                        admitted,
                        generations,
                        move |event| events_cb.lock().unwrap().push(event),
                        shutdown_rx,
                        Some(progress_tx),
                        hold.then_some(gate),
                        hold.then_some(decided_tx),
                        None,
                    )
                    .await;
                }
            });
            Self {
                release,
                written,
                closed,
                progress,
                decided,
                events,
                admitted,
                generations,
                shutdown,
                handle,
                server,
                gate,
            }
        }

        async fn until(&mut self, written: usize, progress: usize) {
            let _ = self.written.wait_for(|count| *count >= written).await;
            let _ = self.progress.wait_for(|count| *count >= progress).await;
        }

        fn revoke(&self, bump: bool) {
            self.admitted[0].store(false, Ordering::Release);
            if bump {
                self.generations[0].fetch_add(1, Ordering::Release);
            }
        }

        async fn finish(self) -> Vec<SseEvent> {
            self.shutdown.send(true).unwrap();
            let _ = self.handle.await;
            self.server.abort();
            self.events.lock().unwrap().clone()
        }
    }

    /// The chunk after a revoke is not delivered. The stream leaves the
    /// socket either on that chunk or on the admission poll, whichever comes
    /// first, so the test waits for the chunk decision or the close.
    #[tokio::test(flavor = "current_thread")]
    async fn sse_drops_the_first_chunk_after_admission_is_revoked() {
        let mut probe = SseProbe::start(vec![head_frame("1"), head_frame("2")], false).await;
        probe.until(1, 1).await;
        probe.revoke(false);
        probe.release.send(()).await.unwrap();
        let _ = probe.written.wait_for(|count| *count >= 2).await;
        tokio::select! {
            _ = probe.progress.wait_for(|count| *count >= 2) => {}
            _ = probe.closed.wait_for(|closed| *closed) => {}
        }
        let delivered = probe.finish().await;
        assert!(
            delivered.iter().any(|event| matches!(event, SseEvent::Head(head) if head.slot == "1")),
            "{delivered:?}"
        );
        assert!(
            delivered
                .iter()
                .all(|event| !matches!(event, SseEvent::Head(head) if head.slot == "2")),
            "{delivered:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sse_drops_queued_events_after_revocation() {
        let mut probe = SseProbe::start(vec![head_frame("1"), head_frame("2")], true).await;
        probe.until(1, 1).await;
        probe.release.send(()).await.unwrap();
        probe.until(2, 2).await;
        probe.revoke(true);
        probe.gate.notify_one();
        // One wake covers the event that was already past the stamp check.
        // A missing stamp check waits on the gate again and this timeout fires.
        let decided = tokio::time::timeout(
            Duration::from_secs(2),
            probe.decided.wait_for(|count| *count >= 2),
        )
        .await;
        assert!(
            decided.is_ok(),
            "a revoked queued event must be dropped without another callback wake"
        );
        drop(decided);
        let delivered = probe.finish().await;
        assert!(
            delivered
                .iter()
                .all(|event| !matches!(event, SseEvent::Head(head) if head.slot == "2")),
            "{delivered:?}"
        );
    }

    /// Each connection gets the headers and one head frame. Then the server
    /// ends the stream with the last chunk, or, with `broken`, closes the
    /// socket before it. The counter is the number of connections.
    async fn head_then_close(broken: bool) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&connects);
        let last_chunk = if broken { "" } else { "0\r\n\r\n" };
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = AsyncReadExt::read(&mut stream, &mut buf).await;
                let body = head_frame("1");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n{last_chunk}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });
        (format!("http://127.0.0.1:{port}"), connects)
    }

    fn linked_subscriber(
        url: String,
        link: LinkWatch,
    ) -> (tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(subscribe_events_linked(
            vec![SseConfig::new(url)],
            Arc::new(vec![AtomicBool::new(true)]),
            Arc::new(vec![AtomicU64::new(0)]),
            link,
            |_event| {},
            shutdown_rx,
        ));
        (shutdown, handle)
    }

    fn beacon_client(url: &str) -> beacon::BeaconClient {
        beacon::BeaconClient::new(beacon::BeaconClientConfig::new(url)).unwrap()
    }

    /// A stream that breaks with a transport error is a link loss of its
    /// node. The stream connects to the node again only after an identity
    /// probe records evidence.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_broken_stream_is_a_link_loss_and_reconnects_only_after_evidence() {
        let (url, connects) = head_then_close(true).await;
        let client = beacon_client(&url);
        let link = LinkWatch::new(std::slice::from_ref(&client));
        let (shutdown, handle) = linked_subscriber(url, link.clone());

        assert!(spin_until(|| client.link_losses() == 1).await, "the break is a link loss");
        let early = spin_for(Duration::from_secs(10), || connects.load(Ordering::SeqCst) > 1).await;
        assert!(!early, "no connect before evidence");
        link.record_evidence(0, link.mark(0));
        let again = spin_until(|| connects.load(Ordering::SeqCst) > 1).await;
        assert!(again, "evidence lets the stream connect again");
        stop_subscriber(shutdown, handle);
    }

    /// A stream that the node ends is not a link loss. It requests an
    /// identity probe, the node stays verified, and the stream connects again
    /// with no probe in between.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_end_requests_a_probe_and_is_not_a_link_loss() {
        let (url, connects) = head_then_close(false).await;
        let client = beacon_client(&url);
        let link = LinkWatch::new(std::slice::from_ref(&client));
        let (shutdown, handle) = linked_subscriber(url, link.clone());

        assert!(spin_until(|| link.probe_due(0)).await, "the end requests a probe");
        assert_eq!(client.link_losses(), 0, "the end is not a link loss");
        assert!(link.verified(0), "the node keeps serving");
        let again = spin_until(|| connects.load(Ordering::SeqCst) > 1).await;
        assert!(again, "the stream connects again before a probe");
        link.record_evidence(0, link.mark(0));
        assert!(!link.probe_due(0), "evidence answers the request");
        stop_subscriber(shutdown, handle);
    }

    /// A refused connect is a link loss of the node.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_refused_connect_is_a_link_loss() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        drop(listener);
        let client = beacon_client(&url);
        let link = LinkWatch::new(std::slice::from_ref(&client));
        let (shutdown, handle) = linked_subscriber(url, link.clone());
        assert!(spin_until(|| client.link_losses() >= 1).await, "a refused connect is a loss");
        assert!(!link.verified(0));
        stop_subscriber(shutdown, handle);
    }

    /// Advance paused time until `pred` is true. Production reconnect and
    /// zero-poll backoff are `tokio::time::sleep`, so the test does not sleep
    /// on the wall clock.
    async fn spin_until(pred: impl FnMut() -> bool) -> bool {
        spin_for(Duration::from_secs(25), pred).await
    }

    async fn spin_for(limit: Duration, mut pred: impl FnMut() -> bool) -> bool {
        for _ in 0..limit.as_millis() / 500 {
            for _ in 0..25 {
                tokio::task::yield_now().await;
            }
            if pred() {
                return true;
            }
            tokio::time::advance(Duration::from_millis(500)).await;
        }
        false
    }

    async fn one_shot_sse(
        frames: Vec<String>,
    ) -> (
        String,
        tokio::sync::mpsc::Sender<()>,
        tokio::sync::watch::Receiver<usize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (release_tx, mut release_rx) = tokio::sync::mpsc::channel::<()>(4);
        let (written_tx, written) = tokio::sync::watch::channel(0usize);
        let server = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = AsyncReadExt::read(&mut stream, &mut buf).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes()).await;
            for (index, body) in frames.iter().enumerate() {
                if index > 0 && release_rx.recv().await.is_none() {
                    return;
                }
                let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                let _ = stream.write_all(chunk.as_bytes()).await;
                let _ = stream.flush().await;
                written_tx.send_modify(|count| *count += 1);
            }
            std::future::pending::<()>().await;
        });
        (format!("http://127.0.0.1:{port}"), release_tx, written, server)
    }

    /// First `failures` connections answer 503. The next one is an SSE head.
    async fn status_then_head(
        failures: usize,
        slot: &str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = head_frame(slot);
        let server = tokio::spawn(async move {
            let mut seen = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                seen += 1;
                let fail = seen <= failures;
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = AsyncReadExt::read(&mut stream, &mut buf).await;
                    if fail {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                    let _ = stream.write_all(headers.as_bytes()).await;
                    let _ = stream.write_all(chunk.as_bytes()).await;
                    let _ = stream.flush().await;
                    std::future::pending::<()>().await;
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), server)
    }

    fn stop_subscriber(
        shutdown: tokio::sync::watch::Sender<bool>,
        handle: tokio::task::JoinHandle<()>,
    ) {
        shutdown.send(true).unwrap();
        handle.abort();
    }

    /// A revoke that bumps the generation must leave the socket and deliver a
    /// later admitted node's head. The post-revoke chunk on the old socket
    /// is not delivered.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_generation_revoke_fails_over_to_the_next_admitted_node() {
        use std::sync::Mutex;

        let (revoked_url, release, written, revoked_server) =
            one_shot_sse(vec![head_frame("1"), head_frame("2")]).await;
        let (next_url, next_server) = status_then_head(0, "9").await;
        let admitted = Arc::new(vec![AtomicBool::new(true), AtomicBool::new(true)]);
        let generations = Arc::new(vec![AtomicU64::new(1), AtomicU64::new(0)]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn({
            let admitted = Arc::clone(&admitted);
            let generations = Arc::clone(&generations);
            async move {
                subscribe_events_admitted(
                    vec![SseConfig::new(revoked_url), SseConfig::new(next_url)],
                    admitted,
                    generations,
                    move |event| {
                        events_cb.lock().unwrap().push(event);
                    },
                    shutdown_rx,
                )
                .await;
            }
        });

        let saw_first = spin_until(|| {
            *written.borrow() >= 1
                && events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|event| matches!(event, SseEvent::Head(head) if head.slot == "1"))
        })
        .await;
        assert!(saw_first, "the first head must arrive before the revoke");

        admitted[0].store(false, Ordering::Release);
        generations[0].fetch_add(1, Ordering::Release);
        release.send(()).await.unwrap();

        let saw_failover = spin_until(|| {
            events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, SseEvent::Head(head) if head.slot == "9"))
        })
        .await;
        let delivered = events.lock().unwrap().clone();
        assert!(saw_failover, "a generation revoke must fail over: {delivered:?}");
        assert!(
            delivered
                .iter()
                .all(|event| !matches!(event, SseEvent::Head(head) if head.slot == "2")),
            "the post-revoke chunk must not be delivered: {delivered:?}"
        );

        stop_subscriber(shutdown_tx, handle);
        revoked_server.abort();
        next_server.abort();
    }

    struct TwoNodes {
        admitted: Arc<Vec<AtomicBool>>,
        events: Arc<std::sync::Mutex<Vec<SseEvent>>>,
        shutdown: tokio::sync::watch::Sender<bool>,
        handle: tokio::task::JoinHandle<()>,
    }

    /// Subscribes to `[revoked_url, next_url]`, both admitted at generation 0.
    fn subscribe_two(revoked_url: String, next_url: String) -> TwoNodes {
        let admitted = Arc::new(vec![AtomicBool::new(true), AtomicBool::new(true)]);
        let generations = Arc::new(vec![AtomicU64::new(0), AtomicU64::new(0)]);
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn({
            let admitted = Arc::clone(&admitted);
            async move {
                subscribe_events_admitted(
                    vec![SseConfig::new(revoked_url), SseConfig::new(next_url)],
                    admitted,
                    generations,
                    move |event| events_cb.lock().unwrap().push(event),
                    shutdown_rx,
                )
                .await;
            }
        });
        TwoNodes { admitted, events, shutdown, handle }
    }

    fn has_head(events: &std::sync::Mutex<Vec<SseEvent>>, slot: &str) -> bool {
        events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, SseEvent::Head(head) if head.slot == slot))
    }

    /// `revoke_at` moves the generation before it clears the flag. A connect
    /// between the two samples the new generation with the flag still set.
    /// The flag then clears with no generation move. A silent stream must
    /// still leave the node on the admission poll.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_flag_cleared_at_the_connected_generation_fails_over_on_a_silent_stream() {
        let (revoked_url, _release, written, revoked_server) =
            one_shot_sse(vec![head_frame("1")]).await;
        let (next_url, next_server) = status_then_head(0, "9").await;
        let TwoNodes { admitted, events, shutdown, handle } = subscribe_two(revoked_url, next_url);

        let saw_first = spin_until(|| *written.borrow() >= 1 && has_head(&events, "1")).await;
        assert!(saw_first, "the first head must arrive before the flag clears");
        admitted[0].store(false, Ordering::Release);

        let saw_failover = spin_until(|| has_head(&events, "9")).await;
        let delivered = events.lock().unwrap().clone();
        assert!(saw_failover, "a cleared flag must fail over: {delivered:?}");

        stop_subscriber(shutdown, handle);
        revoked_server.abort();
        next_server.abort();
    }

    /// The same race, with chunks that come faster than the admission poll.
    /// The chunk path must leave the node, not drop the chunk and stay.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_flag_cleared_at_the_connected_generation_fails_over_on_a_busy_stream() {
        let mut frames = vec![head_frame("1")];
        frames.extend(std::iter::repeat_n(": ping\n\n".to_string(), 2_000));
        let (revoked_url, release, written, revoked_server) = one_shot_sse(frames).await;
        let (next_url, next_server) = status_then_head(0, "9").await;
        let TwoNodes { admitted, events, shutdown, handle } = subscribe_two(revoked_url, next_url);

        let saw_first = spin_until(|| *written.borrow() >= 1 && has_head(&events, "1")).await;
        assert!(saw_first, "the first head must arrive before the flag clears");
        admitted[0].store(false, Ordering::Release);

        let step = SILENT_ADMISSION_POLL / 10;
        let mut saw_failover = false;
        for _ in 0..1_000 {
            let _ = release.try_send(());
            for _ in 0..25 {
                tokio::task::yield_now().await;
            }
            if has_head(&events, "9") {
                saw_failover = true;
                break;
            }
            tokio::time::advance(step).await;
        }
        let delivered = events.lock().unwrap().clone();
        assert!(saw_failover, "a chunk on a cleared flag must fail over: {delivered:?}");

        stop_subscriber(shutdown, handle);
        revoked_server.abort();
        next_server.abort();
    }

    /// Poll interval 0 used to wait on shutdown after max failures. The stream
    /// must back off [`ZERO_POLL_RETRY`] and deliver a head once the node accepts.
    ///
    /// The gap between the last failing accept and the successful one includes
    /// the reconnect sleep plus that backoff. Dropping the backoff leaves only
    /// the reconnect sleep, and this assertion fails.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_zero_poll_retries_after_max_connection_failures() {
        use std::sync::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let failures = MAX_CONSECUTIVE_FAILURES as usize;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = head_frame("7");
        let accepts = Arc::new(Mutex::new(Vec::<tokio::time::Instant>::new()));
        let server = tokio::spawn({
            let accepts = Arc::clone(&accepts);
            async move {
                let mut seen = 0usize;
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    accepts.lock().unwrap().push(tokio::time::Instant::now());
                    seen += 1;
                    let fail = seen <= failures;
                    let body = body.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = AsyncReadExt::read(&mut stream, &mut buf).await;
                        if fail {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                        let _ = stream.write_all(headers.as_bytes()).await;
                        let _ = stream.write_all(chunk.as_bytes()).await;
                        let _ = stream.flush().await;
                        std::future::pending::<()>().await;
                    });
                }
            }
        });
        let admitted = Arc::new(vec![AtomicBool::new(true)]);
        let generations = Arc::new(vec![AtomicU64::new(0)]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut config = SseConfig::new(format!("http://127.0.0.1:{port}"));
        config.poll_interval = Duration::ZERO;
        let handle = tokio::spawn(async move {
            subscribe_events_admitted(
                vec![config],
                admitted,
                generations,
                move |event| {
                    events_cb.lock().unwrap().push(event);
                },
                shutdown_rx,
            )
            .await;
        });

        let saw = spin_until(|| {
            events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, SseEvent::Head(head) if head.slot == "7"))
        })
        .await;
        let delivered = events.lock().unwrap().clone();
        assert!(saw, "zero poll must retry after max failures: {delivered:?}");
        let stamps = accepts.lock().unwrap().clone();
        assert!(
            stamps.len() > failures,
            "the retry must connect after {failures} failures: {stamps:?}"
        );
        let gap = stamps[failures].saturating_duration_since(stamps[failures - 1]);
        assert!(
            gap >= Duration::from_millis(500) + ZERO_POLL_RETRY,
            "removing ZERO_POLL_RETRY leaves only the reconnect sleep: gap {gap:?}"
        );

        stop_subscriber(shutdown_tx, handle);
        server.abort();
    }

    /// Headers stay unwritten until `release`. A revoke during that connect
    /// has no body byte. The subscriber must still leave for the next node.
    async fn hold_before_headers() -> (
        String,
        tokio::sync::watch::Receiver<usize>,
        Arc<tokio::sync::Notify>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let release = Arc::new(tokio::sync::Notify::new());
        let (accepted_tx, accepted) = tokio::sync::watch::channel(0usize);
        let server = tokio::spawn({
            let release = Arc::clone(&release);
            async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    accepted_tx.send_modify(|count| *count += 1);
                    let release = Arc::clone(&release);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let _ = AsyncReadExt::read(&mut stream, &mut buf).await;
                        release.notified().await;
                        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let _ = stream.write_all(headers.as_bytes()).await;
                        let _ = stream.flush().await;
                        std::future::pending::<()>().await;
                    });
                }
            }
        });
        (format!("http://127.0.0.1:{port}"), accepted, release, server)
    }

    /// Generation is sampled before the request. A revoke while the connect is
    /// still waiting for headers, with no later body, must fail over.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_silent_revoke_during_connect_fails_over() {
        use std::sync::Mutex;
        let (revoked_url, accepted, release, revoked_server) = hold_before_headers().await;
        let (next_url, next_server) = status_then_head(0, "9").await;
        let admitted = Arc::new(vec![AtomicBool::new(true), AtomicBool::new(true)]);
        let generations = Arc::new(vec![AtomicU64::new(1), AtomicU64::new(0)]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn({
            let admitted = Arc::clone(&admitted);
            let generations = Arc::clone(&generations);
            async move {
                subscribe_events_admitted(
                    vec![SseConfig::new(revoked_url), SseConfig::new(next_url)],
                    admitted,
                    generations,
                    move |event| {
                        events_cb.lock().unwrap().push(event);
                    },
                    shutdown_rx,
                )
                .await;
            }
        });

        let connected = spin_until(|| *accepted.borrow() >= 1).await;
        assert!(connected, "the first connect must be in flight before the revoke");
        admitted[0].store(false, Ordering::Release);
        generations[0].fetch_add(1, Ordering::Release);
        release.notify_one();

        let saw_failover = spin_until(|| {
            events
                .lock()
                .unwrap()
                .iter()
                .any(|event| matches!(event, SseEvent::Head(head) if head.slot == "9"))
        })
        .await;
        let delivered = events.lock().unwrap().clone();
        assert!(saw_failover, "a silent revoke during connect must fail over: {delivered:?}");

        stop_subscriber(shutdown_tx, handle);
        revoked_server.abort();
        next_server.abort();
    }

    #[tokio::test]
    async fn sse_request_does_not_contain_the_node_name() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/bn-a#geth", listener.local_addr().unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(subscribe_events(vec![SseConfig::new(url)], |_| {}, shutdown_rx));
        let mut buf = [0u8; 2048];
        let request = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read(&mut buf).await.unwrap()
        };
        let length = tokio::time::timeout(Duration::from_secs(60), request).await.expect("request");
        stop_subscriber(shutdown_tx, handle);
        let text = String::from_utf8_lossy(&buf[..length]);
        assert!(text.starts_with("GET /bn-a/eth/v1/events?"), "{text}");
    }

    /// Each connection waits for `first`, sends `count` frames, one each `every`,
    /// and then closes. `frame` gets the number of the frame from the server start.
    async fn repeating_sse(
        frame: fn(usize) -> String,
        first: Duration,
        every: Duration,
        count: usize,
    ) -> (String, Arc<std::sync::Mutex<Vec<Instant>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stamps = Arc::clone(&accepts);
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                stamps.lock().unwrap().push(Instant::now());
                let sent = Arc::clone(&sent);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    tokio::time::sleep(first).await;
                    for _ in 0..count {
                        let body = frame(sent.fetch_add(1, Ordering::SeqCst));
                        let chunk = format!("{:x}\r\n{body}\r\n", body.len());
                        if stream.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(every).await;
                    }
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), accepts)
    }

    fn comment(_: usize) -> String {
        ": ping\n\n".to_string()
    }

    fn new_head(number: usize) -> String {
        head_frame(&number.to_string())
    }

    fn same_head(_: usize) -> String {
        head_frame("1")
    }

    const SLOT: Duration = Duration::from_secs(12);

    /// `true` when the subscriber leaves `first` and gets the head of the next node.
    async fn fails_over_from(first: String) -> bool {
        let (next, _server) = status_then_head(0, "999").await;
        let (seen_tx, seen) = tokio::sync::watch::channel(false);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let configs = [first, next].map(|url| SseConfig::new(url).with_poll_interval(SLOT));
        let handle = tokio::spawn(subscribe_events(
            configs.into(),
            move |event| {
                if matches!(event, SseEvent::Head(head) if head.slot == "999") {
                    seen_tx.send_replace(true);
                }
            },
            shutdown_rx,
        ));
        let left = spin_for(Duration::from_secs(1200), || *seen.borrow()).await;
        stop_subscriber(shutdown_tx, handle);
        left
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_node_without_response_headers_fails_over() {
        let (url, _accepted, _release, _server) = hold_before_headers().await;
        assert!(fails_over_from(url).await);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_comment_only_node_fails_over() {
        let (url, _) = repeating_sse(comment, Duration::ZERO, SLOT, usize::MAX).await;
        assert!(fails_over_from(url).await);
    }

    /// One new head for each connection does not hide the stall or the close after it.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_node_with_one_event_for_each_connection_fails_over() {
        for after in [Duration::from_secs(100_000), Duration::from_millis(100)] {
            let (url, _) = repeating_sse(new_head, Duration::from_secs(35), after, 1).await;
            assert!(fails_over_from(url).await, "the connection stays open for {after:?}");
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_node_that_replays_a_head_fails_over() {
        let (url, _) = repeating_sse(same_head, Duration::ZERO, SLOT, usize::MAX).await;
        assert!(fails_over_from(url).await);
    }

    /// Five missed slots are not a stall. A proxy can also close a good stream at intervals.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_node_with_new_heads_is_kept() {
        for every in [SLOT, SLOT * 6] {
            let (url, accepts) = repeating_sse(new_head, Duration::ZERO, every, 8).await;
            assert!(!fails_over_from(url).await, "one head each {every:?}");
            let accepts = accepts.lock().unwrap();
            assert!(accepts.len() > 1, "{accepts:?}");
            for pair in accepts.windows(2) {
                assert!(pair[1] - pair[0] >= every * 8, "cut early: {accepts:?}");
            }
        }
    }

    /// No node has a block. The subscriber changes the node at most one time in 32 slots.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn sse_quiet_chain_does_not_flap() {
        let slot = SLOT / 2;
        for nodes in [1, 2] {
            let mut configs = Vec::new();
            let mut accepts = Vec::new();
            for _ in 0..nodes {
                let (url, stamps) = repeating_sse(comment, Duration::ZERO, SLOT, usize::MAX).await;
                configs.push(SseConfig::new(url).with_poll_interval(slot));
                accepts.push(stamps);
            }
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let handle = tokio::spawn(subscribe_events(configs, |_| {}, shutdown_rx));
            spin_for(Duration::from_secs(1200), || false).await;
            stop_subscriber(shutdown_tx, handle);
            let mut all: Vec<Instant> =
                accepts.iter().flat_map(|stamps| stamps.lock().unwrap().clone()).collect();
            all.sort();
            assert!(all.len() > 3, "{nodes} nodes: {all:?}");
            for pair in all.windows(2) {
                let gap = pair[1] - pair[0];
                assert!(gap >= slot * 32 && gap < slot * 33, "{nodes} nodes: {gap:?}");
            }
        }
    }

    type Fields = Vec<(String, String)>;

    const PATH_MARKER: &str = "path-marker-1209";
    const QUERY_MARKER: &str = "query-marker-1209";
    const USER_MARKER: &str = "user-marker-1209";

    /// Keeps the fields of each event and signals each disconnection.
    struct DisconnectionLog(Arc<std::sync::Mutex<Vec<Fields>>>, Arc<tokio::sync::Notify>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DisconnectionLog {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Vec::new();
            event.record(&mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                fields.push((field.name().to_string(), format!("{value:?}")));
            });
            let disconnection = fields
                .iter()
                .any(|(name, value)| name == "message" && value == "SSE disconnection");
            self.0.lock().expect("The lock must not be poisoned.").push(fields);
            if disconnection {
                self.1.notify_one();
            }
        }
    }

    /// Runs the subscriber on `http://user:<marker>@<host>/<marker>/?<marker>`
    /// until its first disconnection. Returns the `reason` of that event. No
    /// field has a marker. `bn_url` shows the endpoint through `RedactedUrl`
    /// (#669, #1045), which hides only the userinfo.
    async fn first_disconnection_reason(host: &str) -> String {
        use tracing_subscriber::layer::SubscriberExt;

        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let disconnected = Arc::new(tokio::sync::Notify::new());
        let layer = DisconnectionLog(Arc::clone(&events), Arc::clone(&disconnected));
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        let endpoint = format!("http://user:{USER_MARKER}@{host}/{PATH_MARKER}/?{QUERY_MARKER}");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let subscriber = subscribe_events(vec![SseConfig::new(endpoint)], |_| {}, shutdown_rx);
        tokio::pin!(subscriber);
        tokio::select! {
            _ = &mut subscriber => panic!("The subscriber must run until the shutdown."),
            _ = disconnected.notified() => {}
        }
        shutdown_tx.send(true).expect("The subscriber must hold the receiver.");
        subscriber.await;

        let events = events.lock().expect("The lock must not be poisoned.");
        for fields in events.iter() {
            for (name, value) in fields {
                let markers: &[&str] = if name == "bn_url" {
                    &[USER_MARKER]
                } else {
                    &[PATH_MARKER, QUERY_MARKER, USER_MARKER]
                };
                for marker in markers {
                    assert!(
                        !value.contains(marker),
                        "The field {name} contains {marker}: {fields:?}"
                    );
                }
            }
        }
        events
            .iter()
            .find(|fields| fields.iter().any(|(_, value)| value == "SSE disconnection"))
            .and_then(|fields| fields.iter().find(|(name, _)| name == "reason"))
            .map(|(_, reason)| reason.clone())
            .expect("The disconnection event must have a reason.")
    }

    /// #1209: reqwest adds the request URL, with the endpoint path and query,
    /// to the text of a connect error. The `reason` must not have it.
    #[tokio::test(flavor = "current_thread")]
    async fn sse_connect_error_reason_has_no_request_url() {
        let reason = first_disconnection_reason("127.0.0.1:9").await;

        assert!(reason.contains("error sending request"), "The reason must be the class: {reason}");
    }

    /// #1209: the stream breaks after its first chunk (a chunk-size line that
    /// is not hex). The `reason` of the `resp.chunk()` error must not have the
    /// request URL. reqwest 0.12.28 gives a body error no URL. The source scan
    /// `reqwest_error_text_has_no_url` fails if this site logs the raw error.
    #[tokio::test(flavor = "current_thread")]
    async fn sse_mid_stream_chunk_error_reason_has_no_request_url() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let host = listener.local_addr().expect("The listener must have an address.").to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await;
            let first = ": first chunk\n\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                 Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\nzz\r\n",
                first.len()
            );
            stream.write_all(response.as_bytes()).await.expect("write");
            stream.flush().await.expect("flush");
            let _ = stream.read(&mut request).await;
        });

        let reason = first_disconnection_reason(&host).await;
        server.abort();

        assert!(reason.contains("body"), "The reason must be the body error class: {reason}");
    }
}
