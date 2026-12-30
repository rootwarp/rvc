//! `/eth/v1/validator/prepare_beacon_proposer` and
//! `/eth/v1/validator/beacon_committee_subscriptions` (beacon-APIs).
//!
//! Each body names validator indices. cl-api sends those indices to cl-chain
//! (`QueryService/NoteNodeValidators`). The fee recipient and the committee fields are not
//! stored: this node does not produce a block yet. A body that is not the JSON of the Beacon
//! API is 400. Without cl-chain the answer is 503.
//!
//! The headers are checked before the body is read: a foreign `Origin` is 403, and a body that is
//! not `application/json` is 415. A body over 2 MiB, or an array over 32,768 items, is 413.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use ethswarm_proto::chain::query_service_client::QueryServiceClient;
use ethswarm_proto::chain::NoteNodeValidatorsRequest;
use serde::de::IgnoredAny;
use serde_json::Value;
use tonic::transport::Channel;

use crate::server::{host_and_port, ApiError, ApiState};

const CHAIN_DEADLINE: Duration = Duration::from_secs(5);
const CHAIN_DOWN: &str = "Beacon chain is unavailable";
/// Bytes of one POST body. A proposer preparation is about 92 bytes, so this is about 22,000 of them.
const MAX_BODY_BYTES: usize = 2 << 20;
/// Items of one POST body. More than [`MAX_BODY_BYTES`] holds of complete items, so it refuses
/// only an array of items that are too short to be real.
const MAX_ITEMS: usize = 32_768;

/// The validator routes that name the indices of this node.
pub fn routes() -> Router<ApiState> {
    Router::new()
        .route(
            "/eth/v1/validator/prepare_beacon_proposer",
            post(prepare_beacon_proposer),
        )
        .route(
            "/eth/v1/validator/beacon_committee_subscriptions",
            post(beacon_committee_subscriptions),
        )
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

async fn prepare_beacon_proposer(
    State(state): State<ApiState>,
    ValidatorIndices(indices): ValidatorIndices,
) -> Result<StatusCode, ApiError> {
    note(&state, indices).await
}

async fn beacon_committee_subscriptions(
    State(state): State<ApiState>,
    ValidatorIndices(indices): ValidatorIndices,
) -> Result<StatusCode, ApiError> {
    note(&state, indices).await
}

/// The validator indices of a POST. The body is read only after [`check_post`] accepts the headers.
struct ValidatorIndices(Vec<u64>);

impl<S: Send + Sync> FromRequest<S> for ValidatorIndices {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        check_post(request.headers())?;
        let body = Bytes::from_request(request, state)
            .await
            .map_err(|refused| ApiError::new(refused.status(), refused.body_text()))?;
        indices_of(&body).map(Self)
    }
}

/// A validator POST is JSON. A foreign `Origin` is refused.
fn check_post(headers: &HeaderMap) -> Result<(), ApiError> {
    reject_foreign_origin(headers)?;
    require_json(headers)
}

fn require_json(headers: &HeaderMap) -> Result<(), ApiError> {
    let unsupported = || {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        )
    };
    let Some(value) = headers.get(axum::http::header::CONTENT_TYPE) else {
        return Err(unsupported());
    };
    let Ok(value) = value.to_str() else {
        return Err(unsupported());
    };
    let media = value.split(';').next().unwrap_or("").trim();
    if media.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(unsupported())
    }
}

fn reject_foreign_origin(headers: &HeaderMap) -> Result<(), ApiError> {
    let mut origins = headers.get_all(axum::http::header::ORIGIN).iter();
    if origins.all(|origin| origin.to_str().is_ok_and(is_local_origin)) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Origin is not allowed",
        ))
    }
}

/// Whether `origin` is `http(s)://host[:port]` (RFC 6454 §6.2) with a loopback name as the host.
/// [`host_and_port`] refuses userinfo, a path, a query, a fragment, and text after `]`.
fn is_local_origin(origin: &str) -> bool {
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .and_then(host_and_port);
    authority.is_some_and(|authority| {
        let host = authority.host();
        (authority.as_str() == host || authority.port_u16().is_some()) && local_origin_host(host)
    })
}

fn local_origin_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn indices_of(body: &[u8]) -> Result<Vec<u64>, ApiError> {
    // Counts the items without keeping them, before the array is built.
    let count = serde_json::from_slice::<Vec<IgnoredAny>>(body)
        .map_err(|_| ApiError::bad_request("Invalid JSON"))?
        .len();
    if count > MAX_ITEMS {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Too many validators in request",
        ));
    }
    let value: Value =
        serde_json::from_slice(body).map_err(|_| ApiError::bad_request("Invalid JSON"))?;
    let items = value
        .as_array()
        .ok_or_else(|| ApiError::bad_request("Invalid JSON"))?;
    let mut indices = Vec::with_capacity(items.len());
    for item in items {
        let index = item
            .get("validator_index")
            .ok_or_else(|| ApiError::bad_request("Invalid validator_index"))?;
        indices.push(parse_index(index)?);
    }
    Ok(indices)
}

fn parse_index(value: &Value) -> Result<u64, ApiError> {
    match value {
        Value::String(text) => text
            .parse()
            .map_err(|_| ApiError::bad_request("Invalid validator_index")),
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| ApiError::bad_request("Invalid validator_index")),
        _ => Err(ApiError::bad_request("Invalid validator_index")),
    }
}

async fn note(state: &ApiState, indices: Vec<u64>) -> Result<StatusCode, ApiError> {
    let Some(chain) = state.chain.clone() else {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN));
    };
    note_on(chain, indices).await
}

async fn note_on(
    mut chain: QueryServiceClient<Channel>,
    indices: Vec<u64>,
) -> Result<StatusCode, ApiError> {
    let request = NoteNodeValidatorsRequest { indices };
    tokio::time::timeout(CHAIN_DEADLINE, chain.note_node_validators(request))
        .await
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN))?
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, CHAIN_DOWN))?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::node_state::NodeState;
    use crate::testing::{self, json, request, router};
    use axum::body::Body;
    use axum::http::Request;

    async fn post(app: &axum::Router, uri: &str, body: &str) -> (StatusCode, Vec<u8>) {
        let req = Request::post(uri)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (status, _, body) = request(app, req).await;
        (status, body)
    }

    /// A POST with no cl-chain is 503. Bad JSON is 400. The routes exist.
    #[tokio::test]
    async fn a_validator_post_without_the_chain_is_unavailable() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let (status, bytes) = post(&app, "/eth/v1/validator/prepare_beacon_proposer", body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json(&bytes)["message"], CHAIN_DOWN);

        let sub = r#"[{"validator_index":"1","committee_index":"0","committees_at_slot":"1","slot":"1","is_aggregator":false}]"#;
        let (status, _) = post(
            &app,
            "/eth/v1/validator/beacon_committee_subscriptions",
            sub,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let (status, bytes) = post(
            &app,
            "/eth/v1/validator/prepare_beacon_proposer",
            "not-json",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json(&bytes)["code"], 400);
    }

    /// The parser reads the quoted index of the Beacon API, and a JSON number.
    #[test]
    fn the_parser_reads_each_validator_index() {
        assert_eq!(
            indices_of(br#"[{"validator_index":"7"},{"validator_index":8}]"#).unwrap(),
            vec![7, 8]
        );
        assert!(indices_of(br#"{"validator_index":"1"}"#).is_err());
        assert!(indices_of(br#"[{"fee_recipient":"0x00"}]"#).is_err());
    }

    /// A POST whose `Content-Type` is not `application/json` is 415.
    #[tokio::test]
    async fn a_validator_post_without_json_is_unsupported() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let req = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(Body::from(body))
            .unwrap();
        let (status, _, bytes) = request(&app, req).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(json(&bytes)["code"], 415);
    }

    /// A POST with a foreign `Origin` is refused. A local `Origin` still reaches the handler.
    #[tokio::test]
    async fn a_validator_post_from_a_foreign_origin_is_refused() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = r#"[{"validator_index":"1","fee_recipient":"0x0000000000000000000000000000000000000000"}]"#;
        let foreign = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ORIGIN, "https://evil.example")
            .body(Body::from(body))
            .unwrap();
        let (status, _, bytes) = request(&app, foreign).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json(&bytes)["code"], 403);

        let local = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ORIGIN, "http://127.0.0.1:5052")
            .body(Body::from(body))
            .unwrap();
        let (status, _, _) = request(&app, local).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    const PREPARE: &str = "/eth/v1/validator/prepare_beacon_proposer";
    const SUBSCRIBE: &str = "/eth/v1/validator/beacon_committee_subscriptions";

    /// Only `http(s)://` and a local host, with a port or without one, is a local `Origin`.
    #[test]
    fn an_origin_is_parsed_strictly() {
        let check = |origins: &[&str]| {
            let mut headers = HeaderMap::new();
            for origin in origins {
                headers.append(http::header::ORIGIN, origin.parse().unwrap());
            }
            reject_foreign_origin(&headers).map_err(|refused| refused.status)
        };
        for origin in [
            "http://localhost",
            "http://localhost:5052",
            "https://LOCALHOST:3000",
            "http://127.0.0.1:5052",
            "http://[::1]",
            "http://[::1]:5052",
        ] {
            assert_eq!(check(&[origin]), Ok(()), "{origin}");
        }
        for origin in [
            "http://localhost:5052@evil.com",
            "http://localhost@evil.com",
            "http://evil.com@localhost",
            "http://[::1]evil.com",
            "http://[::1]:5052@evil.com",
            "http://[::1].evil.com:5052",
            "http://localhost.evil.com",
            "http://localhost:5052/",
            "http://localhost/path",
            "http://localhost?query",
            "http://localhost#fragment",
            "http://localhost:",
            "http://localhost:port",
            "http://localhost:99999",
            "http://localhost:5052:5052",
            "http://",
            "ftp://localhost",
            "localhost:5052",
            "null",
            "",
        ] {
            assert_eq!(check(&[origin]), Err(StatusCode::FORBIDDEN), "{origin}");
        }
        assert_eq!(
            check(&["http://localhost", "http://evil.com"]),
            Err(StatusCode::FORBIDDEN),
            "each Origin counts"
        );
    }

    /// The audit's two origins are refused through the router, on both routes.
    #[tokio::test]
    async fn a_disguised_foreign_origin_is_refused() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        for uri in [PREPARE, SUBSCRIBE] {
            for origin in ["http://localhost:5052@evil.com", "http://[::1]evil.com"] {
                let req = Request::post(uri)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .header(http::header::ORIGIN, origin)
                    .body(Body::from("[]"))
                    .unwrap();
                let (status, _, _) = request(&app, req).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{uri} {origin}");
            }
        }
    }

    /// The headers are checked first: a refused POST does not read one byte of its body.
    #[tokio::test]
    async fn a_refused_post_does_not_read_its_body() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        for uri in [PREPARE, SUBSCRIBE] {
            for (content_type, origin, want) in [
                ("text/plain", None, StatusCode::UNSUPPORTED_MEDIA_TYPE),
                (
                    "application/json",
                    Some("https://evil.example"),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let read = Arc::new(AtomicUsize::new(0));
                let reads = read.clone();
                // 64 MiB, far above the body limit.
                let chunks = (0..64).map(move |_| {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, std::convert::Infallible>(Bytes::from(vec![b' '; 1 << 20]))
                });
                let mut req = Request::post(uri).header(http::header::CONTENT_TYPE, content_type);
                if let Some(origin) = origin {
                    req = req.header(http::header::ORIGIN, origin);
                }
                let body = Body::from_stream(futures_util::stream::iter(chunks));
                let (status, _, _) = request(&app, req.body(body).unwrap()).await;
                assert_eq!(status, want, "{uri}");
                assert_eq!(read.load(Ordering::SeqCst), 0, "{uri} read its body");
            }
        }
    }

    /// A body over the byte limit is 413 with the error body of the Beacon API.
    #[tokio::test]
    async fn an_oversized_body_is_413() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let body = " ".repeat((2 << 20) + 1);
        for uri in [PREPARE, SUBSCRIBE] {
            let (status, bytes) = post(&app, uri, &body).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(json(&bytes)["code"], 413);
        }
    }

    /// An array over the item limit is 413, although its bytes fit. One at the limit is read.
    #[tokio::test]
    async fn an_array_with_too_many_items_is_413() {
        let app = router(testing::api_state(NodeState::new(testing::clock())));
        let items = |count: usize| {
            let items = vec![r#"{"validator_index":"1"}"#; count].join(",");
            assert!(items.len() < 2 << 20);
            format!("[{items}]")
        };
        assert_eq!(indices_of(items(32_768).as_bytes()).unwrap().len(), 32_768);
        for uri in [PREPARE, SUBSCRIBE] {
            let (status, bytes) = post(&app, uri, &items(32_769)).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(json(&bytes)["code"], 413);
        }
    }
}
