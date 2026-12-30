//! Request concurrency and cost budgets for the Beacon API (ARCH §2b, V-11).
//!
//! - **Concurrency.** At most [`RequestLimits::global`] requests are in flight
//!   at once, and at most [`RequestLimits::per_client`] from one [`ClientId`].
//!   A request is in flight until its response body ends or is dropped, so a
//!   state or a validator list that still streams keeps its slots. A request
//!   above either cap answers 429 with the beacon-APIs error body and no
//!   `data`. `/eth/v1/events` is not under these caps: [`crate::sse`] has its own.
//! - **Cost budget.** A validator `id` list over [`RequestLimits::validator_count`]
//!   answers 413 and sends no array. Each comma-separated id counts.
//! - **State size.** A JSON state read (`/eth/v1/beacon/states/...`, without the
//!   validator routes) has the budget [`RequestLimits::state_size`]. The SSZ of
//!   `/eth/v2/debug/beacon/states/{state_id}` has its own,
//!   [`RequestLimits::debug_state_size`], because a public-network state is far
//!   larger than any JSON answer. No body is buffered to measure it: a known
//!   length over the budget answers 413 and sends no partial body, and a body
//!   of unknown length ends in an error at the budget. An unfiltered validator
//!   list has no byte budget here. Its size follows the registry, and the
//!   concurrency caps limit how many are open.
//! - **Identity.** [`ClientId`] is the peer IP. [`crate::server::serve`] inserts
//!   it. A request without one shares the anonymous client.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use http_body::{Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::server::{ApiError, ApiState};

/// In-flight requests of every client together, unless the config says otherwise.
pub const DEFAULT_GLOBAL_CONCURRENCY: usize = 32;

/// In-flight requests of one client, unless the config says otherwise.
pub const DEFAULT_PER_CLIENT_CONCURRENCY: usize = 8;

/// Validator `id` values one list request may name.
pub const DEFAULT_VALIDATOR_COUNT_BUDGET: u64 = 64;

/// JSON bytes one state read may return.
pub const DEFAULT_STATE_SIZE_BUDGET: usize = 16_777_216;

/// SSZ bytes one debug state read may return: 1 GiB, the bound of a stored `BeaconState`.
/// The measured Hoodi state is 234,500,681 bytes, so [`DEFAULT_STATE_SIZE_BUDGET`] cannot hold it.
pub const DEFAULT_DEBUG_STATE_SIZE_BUDGET: usize = 1 << 30;

/// How long a full SSE queue may stay full before the reader is closed.
pub const DEFAULT_SLOW_READER_DEADLINE_MS: u64 = 5_000;

/// [`DEFAULT_SLOW_READER_DEADLINE_MS`] as a duration.
#[must_use]
pub const fn slow_reader_deadline() -> Duration {
    Duration::from_millis(DEFAULT_SLOW_READER_DEADLINE_MS)
}

/// The identity of one client: its IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub IpAddr);

impl ClientId {
    /// The client used when the request has no peer address.
    pub const ANONYMOUS: Self = Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

/// Concurrency caps and per-route cost budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLimits {
    /// In-flight requests of every client together. Not zero.
    pub global: usize,
    /// In-flight requests of one [`ClientId`]. Not zero.
    pub per_client: usize,
    /// Validator `id` values one request may name. Not zero.
    pub validator_count: u64,
    /// JSON bytes one state read may return. Not zero.
    pub state_size: usize,
    /// SSZ bytes one `/eth/v2/debug/beacon/states/{state_id}` read may stream. Not zero.
    pub debug_state_size: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            global: DEFAULT_GLOBAL_CONCURRENCY,
            per_client: DEFAULT_PER_CLIENT_CONCURRENCY,
            validator_count: DEFAULT_VALIDATOR_COUNT_BUDGET,
            state_size: DEFAULT_STATE_SIZE_BUDGET,
            debug_state_size: DEFAULT_DEBUG_STATE_SIZE_BUDGET,
        }
    }
}

/// Shared counters for [`apply`].
#[derive(Clone)]
struct Gate {
    limits: RequestLimits,
    global: Arc<Semaphore>,
    clients: Arc<Mutex<HashMap<ClientId, usize>>>,
}

impl Gate {
    fn new(limits: RequestLimits) -> Self {
        Self {
            global: Arc::new(Semaphore::new(limits.global.max(1))),
            clients: Arc::new(Mutex::new(HashMap::new())),
            limits,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ClientId, usize>> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one global slot and one slot of `id`, or `None` if either cap is full.
    fn try_enter(&self, id: ClientId) -> Option<Ticket> {
        let permit = Arc::clone(&self.global).try_acquire_owned().ok()?;
        let mut counts = self.lock();
        let n = counts.entry(id).or_insert(0);
        if *n >= self.limits.per_client {
            return None;
        }
        *n += 1;
        Some(Ticket {
            gate: self.clone(),
            id,
            _permit: permit,
        })
    }

    fn leave(&self, id: ClientId) {
        let mut counts = self.lock();
        if let Some(n) = counts.get_mut(&id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&id);
            }
        }
    }
}

/// Holds the concurrency slots until the response body ends or is dropped ([`HeldBody`]).
struct Ticket {
    gate: Gate,
    id: ClientId,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.leave(self.id);
    }
}

/// A response body that holds the slots of its request until it ends, fails or is dropped.
struct HeldBody {
    inner: Body,
    ticket: Option<Ticket>,
}

impl http_body::Body for HeldBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if !matches!(frame, Some(Ok(_))) {
            self.ticket = None;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A response body that ends in an error before it passes `left` more bytes.
struct CappedBody {
    inner: Body,
    left: u64,
}

impl http_body::Body for CappedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(Ok(frame)) = &frame {
            let len = frame.data_ref().map_or(0, |data| data.len() as u64);
            let Some(left) = self.left.checked_sub(len) else {
                // Drops the source, so nothing more is read from it.
                self.inner = Body::empty();
                return Poll::Ready(Some(Err(axum::Error::new(OVER_STATE_BUDGET))));
            };
            self.left = left;
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Puts the concurrency and cost-budget layers on `router`.
pub fn apply(router: Router<ApiState>, limits: RequestLimits) -> Router<ApiState> {
    let gate = Gate::new(limits);
    router
        .layer(middleware::from_fn(move |request, next| {
            budget(limits, request, next)
        }))
        .layer(middleware::from_fn(move |request, next| {
            concurrency(gate.clone(), request, next)
        }))
}

async fn concurrency(gate: Gate, request: Request, next: Next) -> Response {
    let id = request
        .extensions()
        .get::<ClientId>()
        .copied()
        .unwrap_or(ClientId::ANONYMOUS);
    let Some(ticket) = gate.try_enter(id) else {
        return too_many();
    };
    next.run(request).await.map(|inner| {
        Body::new(HeldBody {
            inner,
            ticket: Some(ticket),
        })
    })
}

fn too_many() -> Response {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests are in flight",
    )
    .into_response()
}

async fn budget(limits: RequestLimits, request: Request, next: Next) -> Response {
    if let Some(refused) = validator_ids_over_budget(request.uri(), limits.validator_count) {
        return refused;
    }
    let size = state_budget(request.uri().path(), &limits);
    let response = next.run(request).await;
    match size {
        Some(size) => cap_state_body(response, size),
        None => response,
    }
}

/// The byte budget of a state read. `None` for each other route.
fn state_budget(path: &str, limits: &RequestLimits) -> Option<usize> {
    if path.starts_with("/eth/v2/debug/beacon/states/") {
        Some(limits.debug_state_size)
    } else if path.starts_with("/eth/v1/beacon/states/") && !path.contains("/validators") {
        Some(limits.state_size)
    } else {
        None
    }
}

fn validator_ids_over_budget(uri: &Uri, budget: u64) -> Option<Response> {
    let path = uri.path();
    if !path.contains("/validators") {
        return None;
    }
    let query = uri.query()?;
    let mut count = 0_u64;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key == "id" {
            // As the handler reads it: one value can name many ids.
            count = count.saturating_add(value.split(',').count() as u64);
        }
    }
    // More than 64 ids is 414 in the handler. The budget answers 413 only
    // inside that URI cap, so a list is never truncated and 414 stays.
    const URI_ID_CAP: u64 = 64;
    (count > budget && count <= URI_ID_CAP).then(|| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The validator list exceeds the request budget",
        )
        .into_response()
    })
}

const OVER_STATE_BUDGET: &str = "The state read exceeds the request budget";

/// Refuses a 200 whose length is known and over `budget`. Counts the bytes of each other one.
fn cap_state_body(response: Response, budget: usize) -> Response {
    if response.status() != StatusCode::OK {
        return response;
    }
    let left = budget as u64;
    let declared = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.parse().ok());
    let known = http_body::Body::size_hint(response.body()).lower();
    if known.max(declared.unwrap_or(0)) > left {
        return ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, OVER_STATE_BUDGET).into_response();
    }
    response.map(|inner| Body::new(CappedBody { inner, left }))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::{Body, Bytes};
    use axum::routing::get;
    use axum::Router;
    use http::header::CONTENT_TYPE;
    use http::{HeaderMap, Request, StatusCode};
    use http_body_util::BodyExt;
    use tokio::sync::{watch, Notify};
    use tower::ServiceExt;

    use super::*;
    use crate::node_state::NodeState;
    use crate::routes::beacon::{BeaconStates, GeneratedState, StateCatalog};
    use crate::server::{self, ApiState};
    use crate::testing::{self, json};

    fn client(n: u8) -> ClientId {
        ClientId(IpAddr::V4(Ipv4Addr::new(127, 0, 0, n)))
    }

    fn state() -> ApiState {
        testing::api_state(NodeState::new(testing::clock()))
    }

    /// A handler that stays in flight until `release` is true.
    async fn hold(
        axum::Extension(started): axum::Extension<Arc<Notify>>,
        axum::Extension(mut release): axum::Extension<watch::Receiver<bool>>,
    ) -> &'static str {
        started.notify_one();
        let _ = release.wait_for(|done| *done).await;
        "held"
    }

    fn held_app(
        limits: RequestLimits,
        started: Arc<Notify>,
        release: watch::Receiver<bool>,
    ) -> Router {
        let held = Router::<ApiState>::new()
            .route("/hold", get(hold))
            .layer(axum::Extension(started))
            .layer(axum::Extension(release));
        apply(held, limits).with_state(state())
    }

    async fn get_as(app: &Router, uri: &str, id: ClientId) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        request.extensions_mut().insert(id);
        testing::request(app, request).await
    }

    fn assert_429(status: StatusCode, headers: &HeaderMap, body: &[u8]) {
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "a request above the concurrency limit must answer 429, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(body);
        assert_eq!(parsed.as_object().unwrap().len(), 2, "{parsed}");
        assert_eq!(parsed["code"], 429);
        assert!(
            parsed.get("data").is_none(),
            "a 429 body must not carry partial data: {parsed}"
        );
        assert!(!parsed["message"].as_str().unwrap().is_empty());
    }

    async fn within_429(app: &Router, uri: &str, id: ClientId) -> (StatusCode, HeaderMap, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(2), get_as(app, uri, id))
            .await
            .expect("a request above the limit must answer, not wait")
    }

    /// Above the per-client or the global concurrency limit the answer is 429
    /// and the body has no partial data.
    #[tokio::test]
    async fn concurrency_429() {
        let started = Arc::new(Notify::new());
        let (release, released) = watch::channel(false);
        let limits = RequestLimits {
            global: 2,
            per_client: 1,
            ..RequestLimits::default()
        };
        let app = held_app(limits, started.clone(), released);

        let first = {
            let app = app.clone();
            tokio::spawn(async move { get_as(&app, "/hold", client(1)).await })
        };
        started.notified().await;

        let (status, headers, body) = within_429(&app, "/hold", client(1)).await;
        assert_429(status, &headers, &body);

        let second = {
            let app = app.clone();
            tokio::spawn(async move { get_as(&app, "/hold", client(2)).await })
        };
        started.notified().await;

        let (status, headers, body) = within_429(&app, "/hold", client(3)).await;
        assert_429(status, &headers, &body);

        release.send_replace(true);
        let (status, _, body) = first.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let (status, _, body) = second.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    }

    /// A validator list whose `id` count is over the budget answers 413 and
    /// sends no `data` array.
    #[tokio::test]
    async fn validator_count_budget() {
        let limits = RequestLimits {
            validator_count: 2,
            ..RequestLimits::default()
        };
        let app = apply(crate::routes::beacon::routes(), limits).with_state(state());
        let (status, headers, body) = get_as(
            &app,
            "/eth/v1/beacon/states/head/validators?id=0&id=1&id=2",
            client(1),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "a validator id list over the count budget must answer 413, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(&body);
        assert!(
            parsed.get("data").is_none(),
            "an over-budget validator list must not send a data array: {parsed}"
        );
    }

    /// A state read whose body is over the size budget answers 413 and sends
    /// no partial body.
    #[tokio::test]
    async fn state_size_budget() {
        async fn big() -> String {
            "x".repeat(64)
        }
        let limits = RequestLimits {
            state_size: 16,
            ..RequestLimits::default()
        };
        let app = apply(
            Router::<ApiState>::new().route("/eth/v1/beacon/states/head/root", get(big)),
            limits,
        )
        .with_state(state());
        let (status, headers, body) =
            get_as(&app, "/eth/v1/beacon/states/head/root", client(1)).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "a state body over the size budget must answer 413, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(&body);
        assert!(
            parsed.get("data").is_none(),
            "an over-budget state read must not send partial data: {parsed}"
        );
        assert!(
            !body.windows(64).any(|w| w == [b'x'; 64]),
            "the 413 body must replace the oversized payload, got {} bytes",
            body.len()
        );
    }

    const VALIDATORS: &str = "/eth/v1/beacon/states/head/validators";
    const DEBUG_STATE: &str = "/eth/v2/debug/beacon/states/finalized";

    /// The response of `uri` with its body unread.
    async fn open_as(app: &Router, uri: &str, id: ClientId) -> Response {
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        request.extensions_mut().insert(id);
        app.clone().oneshot(request).await.unwrap()
    }

    /// The validator routes over a generated state of `count` validators.
    fn validators_app(limits: RequestLimits, count: u64) -> Router {
        let catalog = StateCatalog::new();
        catalog.insert_generated(GeneratedState {
            slot: 1,
            count,
            epoch: 0,
            finalized: true,
            store_optimistic: false,
            stamp_slot: 1,
            probe: None,
        });
        apply(crate::routes::beacon::routes(), limits).with_state(ApiState {
            states: BeaconStates::Catalog(catalog),
            ..state()
        })
    }

    /// An unfiltered validator list keeps its slots until its body ends or is dropped, for the
    /// per-client cap and for the global cap.
    #[tokio::test]
    async fn a_streaming_body_holds_its_slots() {
        let limits = RequestLimits {
            global: 2,
            per_client: 1,
            ..RequestLimits::default()
        };
        let app = validators_app(limits, 100);

        let mut first = open_as(&app, VALIDATORS, client(1)).await.into_body();
        first.frame().await.unwrap().unwrap();
        let (status, headers, body) = get_as(&app, VALIDATORS, client(1)).await;
        assert_429(status, &headers, &body);
        let second = open_as(&app, VALIDATORS, client(2)).await;
        assert_eq!(second.status(), StatusCode::OK);
        let (status, headers, body) = get_as(&app, VALIDATORS, client(3)).await;
        assert_429(status, &headers, &body);

        // The end of the stream frees the slots, also while the body value is still there.
        while let Some(frame) = first.frame().await {
            frame.unwrap();
        }
        let (status, _, _) = get_as(&app, VALIDATORS, client(1)).await;
        assert_eq!(status, StatusCode::OK, "a finished body must free its slot");
        // So does a client that goes away.
        drop(second);
        let (status, _, _) = get_as(&app, VALIDATORS, client(2)).await;
        assert_eq!(status, StatusCode::OK, "a dropped body must free its slot");
        drop(first);
    }

    /// The adapters keep the exact length, so a JSON answer still gets `Content-Length`.
    #[tokio::test]
    async fn a_whole_body_keeps_its_content_length() {
        let app =
            apply(crate::routes::node::routes(), RequestLimits::default()).with_state(state());
        let response = open_as(&app, "/eth/v1/node/version", client(1)).await;
        let length = response.headers()[http::header::CONTENT_LENGTH].clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(length, body.len().to_string());
    }

    /// `id=0,1,2` names three validators, as the handler reads it.
    #[tokio::test]
    async fn comma_separated_ids_count_against_the_budget() {
        let limits = RequestLimits {
            validator_count: 2,
            ..RequestLimits::default()
        };
        let app = validators_app(limits, 100);
        for (query, want) in [
            ("id=0,1", StatusCode::OK),
            ("id=0,1,2", StatusCode::PAYLOAD_TOO_LARGE),
            ("id=0%2C1%2C2", StatusCode::PAYLOAD_TOO_LARGE),
            ("id=0,1&id=2", StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let (status, _, body) = get_as(&app, &format!("{VALIDATORS}?{query}"), client(1)).await;
            assert_eq!(status, want, "{query}: {}", String::from_utf8_lossy(&body));
        }
        // Above the 64 ids of the URI, the answer stays 414.
        let ids: Vec<String> = (0..65).map(|id| id.to_string()).collect();
        let uri = format!("{VALIDATORS}?id={}", ids.join(","));
        let (status, _, _) = get_as(&app, &uri, client(1)).await;
        assert_eq!(status, StatusCode::URI_TOO_LONG);
    }

    /// A debug state route that streams `chunks` chunks of 8 bytes and counts the ones it made.
    fn debug_app(
        limits: RequestLimits,
        chunks: usize,
        declared: Option<usize>,
    ) -> (Router, Arc<AtomicUsize>) {
        let made = Arc::new(AtomicUsize::new(0));
        let counted = made.clone();
        let handler = move || {
            let made = counted.clone();
            async move {
                let chunks = (0..chunks).map(move |_| {
                    made.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, std::convert::Infallible>(Bytes::from_static(b"xxxxxxxx"))
                });
                let body = Body::from_stream(futures_util::stream::iter(chunks));
                let mut response = body.into_response();
                if let Some(length) = declared {
                    response
                        .headers_mut()
                        .insert(http::header::CONTENT_LENGTH, length.into());
                }
                response
            }
        };
        let routes =
            Router::<ApiState>::new().route("/eth/v2/debug/beacon/states/{state_id}", get(handler));
        (apply(routes, limits).with_state(state()), made)
    }

    fn debug_limits() -> RequestLimits {
        RequestLimits {
            state_size: 8,
            debug_state_size: 32,
            ..RequestLimits::default()
        }
    }

    /// A debug state has its own budget: it is larger than `state_size`, and it is not buffered.
    #[tokio::test]
    async fn a_debug_state_streams_past_the_json_budget() {
        let defaults = RequestLimits::default();
        assert_eq!(defaults.state_size, 16 << 20);
        assert_eq!(defaults.debug_state_size, 1 << 30);

        let (app, made) = debug_app(debug_limits(), 4, Some(32));
        let response = open_as(&app, DEBUG_STATE, client(1)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(made.load(Ordering::SeqCst), 0, "the body is not buffered");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), 32);
    }

    /// A debug state that declares more than its budget is 413 before a byte is read.
    #[tokio::test]
    async fn a_debug_state_over_its_budget_is_413() {
        let (app, made) = debug_app(debug_limits(), 5, Some(40));
        let (status, headers, body) = get_as(&app, DEBUG_STATE, client(1)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        assert_eq!(json(&body)["code"], 413);
        assert_eq!(made.load(Ordering::SeqCst), 0, "no chunk is read");
    }

    /// Without a declared length, the running count stops the body at the budget.
    #[tokio::test]
    async fn a_debug_state_without_a_length_stops_at_its_budget() {
        let (app, made) = debug_app(debug_limits(), 100, None);
        let mut body = open_as(&app, DEBUG_STATE, client(1)).await.into_body();
        let mut sent = 0;
        let stopped = loop {
            match body.frame().await {
                Some(Ok(frame)) => sent += frame.into_data().unwrap().len(),
                Some(Err(_)) => break true,
                None => break false,
            }
        };
        assert!(stopped, "a body over the budget must end in an error");
        assert_eq!(sent, 32);
        assert_eq!(made.load(Ordering::SeqCst), 5, "nothing is read after it");
        assert!(body.frame().await.is_none());
        // The error freed the slot.
        let limits = RequestLimits {
            per_client: 1,
            ..debug_limits()
        };
        let (app, _) = debug_app(limits, 100, None);
        let mut failed = open_as(&app, DEBUG_STATE, client(1)).await.into_body();
        while let Some(Ok(_)) = failed.frame().await {}
        let next = open_as(&app, DEBUG_STATE, client(1)).await;
        assert_eq!(next.status(), StatusCode::OK);
    }

    /// The loopback bind of ARCH §2b still refuses a non-loopback address.
    #[test]
    fn bind_stays_loopback() {
        let bind = server::HttpBind::default();
        assert!(bind.addr.ip().is_loopback());
        assert!(bind.check().is_ok());
        let public = server::HttpBind {
            addr: "0.0.0.0:5052".parse().unwrap(),
            allow_non_loopback: false,
        };
        assert!(public.check().is_err());
    }
}
