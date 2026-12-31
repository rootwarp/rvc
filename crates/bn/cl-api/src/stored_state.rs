//! The five beacon state routes over one real cl-store snapshot.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use beacon_api_types::Spec;
use cl_store::fixture::{minimal_link, Chain, VALIDATORS_PAST_JSON_CAP};
use cl_store::server::StoreServer;
use ethswarm_proto::chain as chain_pb;
use ethswarm_proto::chain::query_service_client::QueryServiceClient;
use ethswarm_proto::chain::query_service_server::{QueryService, QueryServiceServer};
use ethswarm_proto::common::{Checkpoint, Envelope, PayloadType, ReadStamp};
use ethswarm_proto::store::store_service_server::{StoreService, StoreServiceServer};
use ethswarm_proto::store::{self as store_pb};
use futures_util::stream::{self, Stream};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use ipc::frame::OutFrame;
use ipc::uds::PeerCheckedConnector;
use ipc::Link;
use serde_json::json;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Endpoint;
use tonic::{Request as RpcRequest, Response as RpcResponse, Status};
use tower::ServiceExt;

use crate::node_state::{ChainHead, NodeState};
use crate::openapi::check_response;
use crate::routes::beacon::BeaconStates;
use crate::server::ApiState;
use crate::testing::{self, api_state};

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Served {
    app: axum::Router,
    state: ApiState,
    stop: tokio::sync::oneshot::Sender<()>,
    done: tokio::sync::oneshot::Receiver<()>,
    _socket: Socket,
}

async fn served(chain: &Chain) -> Served {
    served_stop(chain, None).await
}

async fn served_stop(chain: &Chain, stop_after: Option<usize>) -> Served {
    let link = minimal_link();
    let mut server = StoreServer::new(link.clone(), Arc::new(chain.reader()));
    if let Some(chunks) = stop_after {
        server = server.with_validator_stop(chunks);
    }
    listen(server.routes(), link, Some(chain.head_slot)).await
}

/// Slot 8 is a stored epoch snapshot. Slot 9 is canonical and has no row, so it is 404.
#[tokio::test]
async fn a_stored_snapshot_is_served_on_the_five_routes() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), false);
    let served = served(&chain).await;
    let app = &served.app;

    let (status, body) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    let root = testing::json(&body);
    assert_eq!(root["data"]["root"], hex(&chain.epoch_state));
    assert_eq!(root["finalized"], true);
    assert_eq!(root["execution_optimistic"], false);

    let (status, body) = get(app, "/eth/v1/beacon/states/finalized/fork").await;
    assert_eq!(status, StatusCode::OK);
    let fork = testing::json(&body);
    assert_eq!(fork["data"]["previous_version"], hex(&chain.fork_previous));
    assert_eq!(fork["data"]["current_version"], hex(&chain.fork_current));
    assert_eq!(fork["data"]["epoch"], chain.fork_epoch.to_string());
    assert_eq!(fork["finalized"], true);

    let (status, body) = get(app, "/eth/v1/beacon/states/8/finality_checkpoints").await;
    assert_eq!(status, StatusCode::OK);
    let finality = testing::json(&body);
    assert_eq!(
        finality["data"]["current_justified"]["root"],
        hex(&chain.current_justified_root)
    );
    assert_eq!(
        finality["data"]["previous_justified"]["root"],
        hex(&chain.previous_justified_root)
    );
    assert_eq!(
        finality["data"]["finalized"]["root"],
        hex(&chain.finalized_checkpoint_root)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::OK);
    let rows = testing::json(&body);
    assert_eq!(rows["data"][0]["balance"], chain.epoch_balance.to_string());
    assert_eq!(rows["data"][0]["status"], "active_ongoing");
    assert_eq!(
        rows["data"][0]["validator"]["pubkey"],
        hex(&chain.epoch_pubkey)
    );
    assert_eq!(
        rows["data"][0]["validator"]["withdrawal_credentials"],
        hex(&chain.epoch_credentials)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators/0").await;
    assert_eq!(status, StatusCode::OK);
    let one = testing::json(&body);
    assert_eq!(one["data"]["index"], "0");
    assert_eq!(one["data"]["balance"], chain.epoch_balance.to_string());

    let state_id = hex(&chain.epoch_state);
    let (status, body) = get(app, &format!("/eth/v1/beacon/states/{state_id}/root")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(testing::json(&body)["data"]["root"], state_id);

    let (status, body) = get(app, "/eth/v1/beacon/states/genesis/root").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        testing::json(&body)["data"]["root"],
        hex(&chain.genesis_state)
    );

    for uri in [
        "/eth/v1/beacon/states/head/root",
        "/eth/v1/beacon/states/9/root",
        "/eth/v1/beacon/states/4/root",
        "/eth/v1/beacon/states/justified/root",
        "/eth/v1/beacon/states/0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee/root",
    ] {
        let (status, body) = get(app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(testing::json(&body)["message"], "State not found");
    }

    drop(served.stop);
    let _ = served.done.await;
}

const HEAD_ROOT: &str = "/eth/v1/beacon/states/head/root";
const HEAD_FINALITY: &str = "/eth/v1/beacon/states/head/finality_checkpoints";

/// cl-chain with a scripted `GetStateSummary`. `None` never answers.
struct HeadSummary {
    answer: Option<chain_pb::GetStateSummaryResponse>,
    asked: Arc<AtomicU64>,
}

#[tonic::async_trait]
impl QueryService for HeadSummary {
    async fn get_state_summary(
        &self,
        request: RpcRequest<chain_pb::GetStateSummaryRequest>,
    ) -> Result<RpcResponse<chain_pb::GetStateSummaryResponse>, Status> {
        let id = request.into_inner().state.and_then(|state| state.id);
        assert_eq!(id, Some(chain_pb::hot_state_id::Id::Named("head".into())));
        self.asked.fetch_add(1, Ordering::SeqCst);
        match &self.answer {
            Some(answer) => Ok(RpcResponse::new(answer.clone())),
            None => std::future::pending().await,
        }
    }

    async fn get_fork_choice(
        &self,
        _: RpcRequest<chain_pb::GetForkChoiceRequest>,
    ) -> Result<RpcResponse<chain_pb::GetForkChoiceResponse>, Status> {
        idle()
    }

    async fn get_hot_state(
        &self,
        _: RpcRequest<chain_pb::GetHotStateRequest>,
    ) -> Result<RpcResponse<chain_pb::GetHotStateResponse>, Status> {
        idle()
    }

    async fn get_hot_validators(
        &self,
        _: RpcRequest<chain_pb::GetHotValidatorsRequest>,
    ) -> Result<RpcResponse<chain_pb::GetHotValidatorsResponse>, Status> {
        idle()
    }

    async fn get_hot_committees(
        &self,
        _: RpcRequest<chain_pb::GetHotCommitteesRequest>,
    ) -> Result<RpcResponse<chain_pb::GetHotCommitteesResponse>, Status> {
        idle()
    }

    async fn get_duties(
        &self,
        _: RpcRequest<chain_pb::GetDutiesRequest>,
    ) -> Result<RpcResponse<chain_pb::GetDutiesResponse>, Status> {
        idle()
    }

    async fn produce(
        &self,
        _: RpcRequest<chain_pb::ProduceRequest>,
    ) -> Result<RpcResponse<chain_pb::ProduceResponse>, Status> {
        idle()
    }

    async fn submit(
        &self,
        _: RpcRequest<chain_pb::SubmitRequest>,
    ) -> Result<RpcResponse<chain_pb::SubmitResponse>, Status> {
        idle()
    }

    async fn note_node_validators(
        &self,
        _: RpcRequest<chain_pb::NoteNodeValidatorsRequest>,
    ) -> Result<RpcResponse<chain_pb::NoteNodeValidatorsResponse>, Status> {
        idle()
    }
}

/// A summary with a value of its own in each field.
fn summary() -> chain_pb::GetStateSummaryResponse {
    let checkpoint = |epoch: u8| {
        Some(Checkpoint {
            epoch: epoch.into(),
            root: vec![epoch; 32],
        })
    };
    chain_pb::GetStateSummaryResponse {
        slot: 9,
        state_root: vec![0xa1; 32],
        block_root: vec![0xb2; 32],
        previous_justified: checkpoint(0x14),
        justified: checkpoint(0x15),
        finalized: checkpoint(0x13),
        stamp: Some(ReadStamp {
            as_of_seq: 7,
            as_of_root: vec![0xb2; 32],
            as_of_slot: 9,
            execution_optimistic: true,
            finalized: false,
        }),
        ..Default::default()
    }
}

/// The API of `served`, which asks a cl-chain on `socket` for its head.
fn with_chain(served: &Served, socket: &Path) -> axum::Router {
    let connector = PeerCheckedConnector::new(socket, ipc::peercred::effective_uid());
    let channel = Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector);
    testing::router(ApiState {
        chain: Some(QueryServiceClient::new(channel)),
        ..served.state.clone()
    })
}

/// [`with_chain`] on a cl-chain that gives `answer`, and the count of its calls.
fn with_summary(
    served: &Served,
    socket: &Path,
    answer: Option<chain_pb::GetStateSummaryResponse>,
) -> (axum::Router, Arc<AtomicU64>, testing::RunningChain) {
    let asked = Arc::new(AtomicU64::new(0));
    let service = QueryServiceServer::new(HeadSummary {
        answer,
        asked: Arc::clone(&asked),
    });
    let chain = testing::serve_routes_uds(socket, tonic::service::Routes::new(service));
    (with_chain(served, socket), asked, chain)
}

/// The head is slot 9, and cl-store has no state of it (404). cl-chain answers for that head, with the
/// flags of its stamp. Each other id is still a read of cl-store.
#[tokio::test]
async fn a_head_between_two_snapshots_is_answered_by_cl_chain() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), false);
    let served = served(&chain).await;
    let socket = dir.path().join("chain.sock");
    let (app, asked, _chain) = with_summary(&served, &socket, Some(summary()));
    for uri in [HEAD_ROOT, HEAD_FINALITY] {
        assert_eq!(ready(&served.app, uri).await.0, StatusCode::NOT_FOUND);
    }

    let spec = Spec::load();
    let checkpoint = |epoch: u8| json!({"epoch": epoch.to_string(), "root": hex(&[epoch; 32])});
    let finality = json!({
        "previous_justified": checkpoint(0x14),
        "current_justified": checkpoint(0x15),
        "finalized": checkpoint(0x13),
    });
    for (path, uri, data) in [
        (
            "/eth/v1/beacon/states/{state_id}/root",
            HEAD_ROOT,
            json!({ "root": hex(&[0xa1; 32]) }),
        ),
        (
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            HEAD_FINALITY,
            finality,
        ),
    ] {
        let (status, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        let want = json!({"execution_optimistic": true, "finalized": false, "data": data});
        assert_eq!(testing::json(&body), want, "{uri}");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let status = check_response(&spec, &app, path, request, &mut BTreeSet::new()).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 4);

    let epoch_state = hex(&chain.epoch_state);
    for tail in ["root", "finality_checkpoints"] {
        for (id, want) in [
            ("8", StatusCode::OK),
            ("finalized", StatusCode::OK),
            ("genesis", StatusCode::OK),
            (epoch_state.as_str(), StatusCode::OK),
            ("9", StatusCode::NOT_FOUND),
            ("justified", StatusCode::NOT_FOUND),
        ] {
            let uri = format!("/eth/v1/beacon/states/{id}/{tail}");
            let (status, body) = get(&app, &uri).await;
            assert_eq!(status, want, "{uri}");
            assert_eq!(body, get(&served.app, &uri).await.1, "{uri}");
        }
    }
    assert_eq!(asked.load(Ordering::SeqCst), 4);

    drop(served.stop);
    let _ = served.done.await;
}

/// cl-store has a state for its head here, but it can be an older head. So a summary without a
/// field that the route needs is 503, and not a read of cl-store.
#[tokio::test]
async fn an_incomplete_summary_of_the_head_is_503() {
    type Edit = fn(&mut chain_pb::GetStateSummaryResponse);
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), true);
    let served = served(&chain).await;
    for uri in [HEAD_ROOT, HEAD_FINALITY] {
        assert_eq!(ready(&served.app, uri).await.0, StatusCode::OK);
    }
    let edits: [(&str, Edit, bool, bool); 9] = [
        ("no stamp", |s| s.stamp = None, false, false),
        ("no state_root", |s| s.state_root.clear(), false, true),
        (
            "a 31-byte state_root",
            |s| s.state_root.truncate(31),
            false,
            true,
        ),
        (
            "no previous_justified",
            |s| s.previous_justified = None,
            true,
            false,
        ),
        ("no justified", |s| s.justified = None, true, false),
        ("no finalized", |s| s.finalized = None, true, false),
        (
            "a short previous_justified",
            |s| shorten(&mut s.previous_justified),
            true,
            false,
        ),
        (
            "a short justified",
            |s| shorten(&mut s.justified),
            true,
            false,
        ),
        (
            "a short finalized",
            |s| shorten(&mut s.finalized),
            true,
            false,
        ),
    ];
    for (i, (what, edit, root_ok, finality_ok)) in edits.into_iter().enumerate() {
        let mut answer = summary();
        edit(&mut answer);
        let socket = dir.path().join(format!("chain-{i}.sock"));
        let (app, _, _chain) = with_summary(&served, &socket, Some(answer));
        for (uri, ok) in [(HEAD_ROOT, root_ok), (HEAD_FINALITY, finality_ok)] {
            let (status, body) = get(&app, uri).await;
            if ok {
                assert_eq!(status, StatusCode::OK, "{what}: {uri}");
            } else {
                assert_chain_down(status, &body, &format!("{what}: {uri}"));
            }
        }
    }

    drop(served.stop);
    let _ = served.done.await;
}

fn shorten(checkpoint: &mut Option<Checkpoint>) {
    checkpoint.as_mut().expect("a checkpoint").root.pop();
}

fn assert_chain_down(status: StatusCode, body: &[u8], what: &str) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
    let message = &testing::json(body)["message"];
    assert_eq!(message, "Beacon chain is unavailable", "{what}");
}

/// A cl-chain that is down, or that does not answer in time, is 503, and not a read of cl-store.
#[tokio::test]
async fn a_head_without_an_answer_of_cl_chain_is_503() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), true);
    let served = served(&chain).await;
    for uri in [HEAD_ROOT, HEAD_FINALITY] {
        assert_eq!(ready(&served.app, uri).await.0, StatusCode::OK);
    }
    let down = with_chain(&served, &dir.path().join("none.sock"));
    let (silent, asked, _chain) = with_summary(&served, &dir.path().join("chain.sock"), None);
    for uri in [HEAD_ROOT, HEAD_FINALITY] {
        let (status, body) = get(&down, uri).await;
        assert_chain_down(status, &body, uri);
        // The call is with cl-chain before the time moves past its deadline.
        let before = asked.load(Ordering::SeqCst);
        let call = tokio::spawn({
            let silent = silent.clone();
            async move { get(&silent, uri).await }
        });
        while asked.load(Ordering::SeqCst) == before {
            assert!(!call.is_finished(), "{uri} did not ask cl-chain");
            tokio::task::yield_now().await;
        }
        tokio::time::pause();
        let (status, body) = call.await.expect("an answer");
        tokio::time::resume();
        assert_chain_down(status, &body, uri);
    }

    drop(served.stop);
    let _ = served.done.await;
}

/// The unfiltered list is past the 16 MiB unary ceiling. It is still 200, and every index is in it.
/// One id of the same snapshot stays a unary 200 of one row.
#[tokio::test]
async fn an_over_16_mib_validator_list_answers_200() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open_with(dir.path(), false, VALIDATORS_PAST_JSON_CAP);
    let served = served(&chain).await;
    let app = &served.app;

    let (status, body) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        testing::json(&body)["data"]["root"],
        hex(&chain.epoch_state)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::OK);
    let parsed = testing::json(&body);
    let rows = parsed["data"].as_array().expect("data array");
    assert_eq!(rows.len(), VALIDATORS_PAST_JSON_CAP);
    assert_eq!(rows[0]["index"], "0");
    let last = VALIDATORS_PAST_JSON_CAP - 1;
    assert_eq!(rows[last]["index"], last.to_string());

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators?id=0").await;
    assert_eq!(status, StatusCode::OK);
    let one = testing::json(&body);
    assert_eq!(one["data"].as_array().map(Vec::len), Some(1));
    assert_eq!(one["data"][0]["index"], "0");

    // A status filter stays on the unary read, which still refuses this list.
    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators?status=active").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        testing::json(&body)["message"],
        "Beacon store is unavailable"
    );

    drop(served.stop);
    let _ = served.done.await;
}

/// Overload before the first chunk is 503 and sends no array. The root route still answers.
#[tokio::test]
async fn overload_before_the_first_chunk_is_503() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open(dir.path(), false);
    let served = served_stop(&chain, Some(0)).await;
    let app = &served.app;

    let (status, body) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        testing::json(&body)["data"]["root"],
        hex(&chain.epoch_state)
    );

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let parsed = testing::json(&body);
    assert_eq!(parsed["message"], "Beacon store is unavailable");
    assert!(parsed.get("data").is_none());

    drop(served.stop);
    let _ = served.done.await;
}

/// A failure after the first chunk aborts the HTTP body. The bytes already sent are not
/// a finished JSON document, and the store's detail is not in them. One id stays unary.
#[tokio::test]
async fn overload_after_the_first_chunk_does_not_close_json() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open_with(dir.path(), false, 40);
    let served = served_stop(&chain, Some(1)).await;
    let app = &served.app;

    let (status, _) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);

    let response = app
        .clone()
        .oneshot(
            Request::get("/eth/v1/beacon/states/8/validators")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("validators");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut before = Vec::new();
    let mut saw_error = false;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                assert!(!saw_error, "a frame after the body error");
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                before.extend_from_slice(&data);
            }
            Err(_) => {
                saw_error = true;
                break;
            }
        }
    }
    assert!(saw_error, "the body ends in an error");
    assert!(!before.is_empty(), "the error follows the first bytes");
    assert!(!before.ends_with(b"]}"));
    assert!(serde_json::from_slice::<serde_json::Value>(&before).is_err());
    assert!(!before.windows(7).any(|window| window == b"exceeds"));

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators?id=0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(testing::json(&body)["data"][0]["index"], "0");

    drop(served.stop);
    let _ = served.done.await;
}

/// No validators is still a stamped 200. The flags match the root route of the same snapshot.
#[tokio::test]
async fn an_empty_validator_list_carries_the_stamp_flags() {
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open_with(dir.path(), false, 0);
    let served = served(&chain).await;
    let app = &served.app;

    let (status, root) = ready(app, "/eth/v1/beacon/states/8/root").await;
    assert_eq!(status, StatusCode::OK);
    let root = testing::json(&root);

    let (status, body) = get(app, "/eth/v1/beacon/states/8/validators").await;
    assert_eq!(status, StatusCode::OK);
    let body = testing::json(&body);
    assert_eq!(body["data"].as_array().map(Vec::len), Some(0));
    assert_eq!(body["finalized"], root["finalized"]);
    assert_eq!(body["execution_optimistic"], root["execution_optimistic"]);
    assert_eq!(body["finalized"], true);

    drop(served.stop);
    let _ = served.done.await;
}

/// Hello and then no body is the store being down, not an empty list with invented flags.
#[tokio::test]
async fn a_validator_stream_that_ends_after_hello_is_503() {
    let link = minimal_link();
    let served = listen(
        tonic::service::Routes::new(StoreServiceServer::new(HoodiRows {
            link: link.clone(),
            hello_only: true,
        })),
        link,
        None,
    )
    .await;
    let app = &served.app;
    let mut up = false;
    for _ in 0..50 {
        let (status, _) = get(app, "/eth/v1/beacon/states/head/root").await;
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            up = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(up, "the scripted store did not answer");

    let (status, body) = get(app, "/eth/v1/beacon/states/head/validators").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(testing::json(&body).get("data").is_none());

    drop(served.stop);
    let _ = served.done.await;
}

/// The open deadline is 2 s. A Hoodi list runs longer than that. The clock goes past 2 s once the
/// 200 is there, so the snapshot is open, and the list still arrives. The test does not depend on how
/// often the store looks at the clock. `HoodiRows` does not apply this deadline.
#[tokio::test]
async fn a_store_list_outlives_the_open_deadline() {
    // More rows than the client's 2 MiB window takes, so the store makes the others after the jump.
    const ROWS: usize = 8_000;
    let dir = tempfile::tempdir().expect("dir");
    let chain = Chain::open_with(dir.path(), false, ROWS);
    let link = minimal_link();
    let (clock, late) = late_clock();
    let server = StoreServer::new(link.clone(), Arc::new(chain.reader())).with_clock(clock);
    let served = listen(server.routes(), link, Some(chain.head_slot)).await;

    let list = Request::get("/eth/v1/beacon/states/8/validators").body(Body::empty());
    let response = served.app.clone().oneshot(list.unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    late.store(true, Ordering::SeqCst);
    let body = response.into_body().collect().await.expect("a whole list");
    let rows = testing::json(&body.to_bytes());
    assert_eq!(rows["data"].as_array().map(Vec::len), Some(ROWS));

    drop(served.stop);
    let _ = served.done.await;
}

/// A reader that stops after the first bytes, past the chunk send timeout, does not get a
/// finished JSON document. The store releases the list and the HTTP body ends in an error.
#[tokio::test(start_paused = true)]
async fn a_stalled_chunk_reader_does_not_finish_json() {
    let dir = tempfile::tempdir().expect("dir");
    // More unread JSON than the client's 2 MiB HTTP/2 stream window. The
    // response holds the first chunk. The rest fills that window, and the next
    // send waits out [`cl_store::server::VALIDATOR_CHUNK_SEND_TIMEOUT`].
    let chain = Chain::open_with(dir.path(), false, 8_000);
    let served = served(&chain).await;
    let app = &served.app;

    let response = app
        .clone()
        .oneshot(
            Request::get("/eth/v1/beacon/states/8/validators")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("validators");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut before = Vec::new();
    let first = body
        .frame()
        .await
        .expect("a frame")
        .expect("the first bytes");
    if let Ok(data) = first.into_data() {
        before.extend_from_slice(&data);
    }
    assert!(!before.is_empty(), "the 200 has a body");

    // `spawn_blocking` inhibits auto-advance for the whole emit, so a tokio
    // sleep never reaches the send timeout. This wait lets the encoder fill
    // the window on real time; tokio time stays paused until the jump below.
    tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(500)))
        .await
        .expect("window fill");
    tokio::time::advance(cl_store::server::VALIDATOR_CHUNK_SEND_TIMEOUT + Duration::from_millis(1))
        .await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    let mut saw_error = false;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                assert!(!saw_error, "a frame after the body error");
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                before.extend_from_slice(&data);
            }
            Err(_) => {
                saw_error = true;
                break;
            }
        }
    }
    assert!(
        saw_error,
        "the body ends in an error; {} bytes, tail {}",
        before.len(),
        String::from_utf8_lossy(&before[before.len().saturating_sub(64)..])
    );
    assert!(
        !before.ends_with(b"]}"),
        "a stalled list is not closed: {}",
        String::from_utf8_lossy(&before[before.len().saturating_sub(64)..])
    );
    assert!(serde_json::from_slice::<serde_json::Value>(&before).is_err());

    drop(served.stop);
    let _ = served.done.await;
}

/// A clock that stands, and that is 3 s on once the flag is set: past
/// [`cl_store::server::DEFAULT_TIMEOUT`] and inside the stream bound.
fn late_clock() -> (cl_store::reader::Clock, Arc<AtomicBool>) {
    let (t0, late) = (Instant::now(), Arc::new(AtomicBool::new(false)));
    let is_late = Arc::clone(&late);
    let clock =
        move || t0 + Duration::from_secs(if is_late.load(Ordering::SeqCst) { 3 } else { 0 });
    (Arc::new(clock), late)
}

/// Hoodi-scale rows from a scripted store. `ru_maxrss` is sampled before oneshot and does not
/// fall when a buffer is freed, so a collected body (~150 MB of these rows) still shows.
#[tokio::test]
async fn a_hoodi_scale_store_list_stays_under_the_rss_bound() {
    let link = minimal_link();
    let served = listen(
        tonic::service::Routes::new(StoreServiceServer::new(HoodiRows {
            link: link.clone(),
            hello_only: false,
        })),
        link,
        None,
    )
    .await;
    let app = served.app.clone();
    let mut measured = None;
    for _ in 0..50 {
        let before = high_water_bytes();
        let response = app
            .clone()
            .oneshot(
                Request::get("/eth/v1/beacon/states/head/validators")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("validators");
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            tokio::task::yield_now().await;
            continue;
        }
        measured = Some((before, response));
        break;
    }
    let (before, response) = measured.expect("store accepted the list");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "application/json"
    );
    let mut body = response.into_body();
    let mut peak = before;
    let mut bytes = 0u64;
    let mut indexes = 0u64;
    let mut frames = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("body frame");
        let Ok(data) = frame.into_data() else {
            continue;
        };
        bytes += u64::try_from(data.len()).expect("frame len");
        indexes += count_marker(&data);
        frames += 1;
        if frames.is_multiple_of(512) {
            peak = peak.max(high_water_bytes());
        }
    }
    peak = peak.max(high_water_bytes());
    assert_eq!(indexes, HOODI_VALIDATORS);
    assert!(bytes > 100_000_000, "body {bytes} frames {frames}");
    assert!(
        peak - before < 128 * 1024 * 1024,
        "growth {} before {before} peak {peak}",
        peak - before
    );

    drop(served.stop);
    let _ = served.done.await;
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let (status, _, body) = testing::get(app, uri).await;
    (status, body)
}

async fn ready(app: &axum::Router, uri: &str) -> (StatusCode, Vec<u8>) {
    for _ in 0..50 {
        let (status, _, body) = testing::get(app, uri).await;
        if status != StatusCode::SERVICE_UNAVAILABLE {
            return (status, body);
        }
        tokio::task::yield_now().await;
    }
    let (status, _, body) = testing::get(app, uri).await;
    (status, body)
}

async fn listen(routes: tonic::service::Routes, link: Link, head_slot: Option<u64>) -> Served {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let socket = Socket(PathBuf::from(format!(
        "/tmp/r1546-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    let _ = std::fs::remove_file(&socket.0);
    let listener = UnixListener::bind(&socket.0).expect("socket");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let path = socket.0.clone();
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_routes(routes)
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = stopped.await;
            })
            .await;
        let _ = done_tx.send(());
    });
    for _ in 0..50 {
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let mut state = api_state(NodeState::new(testing::clock()));
    if let Some(head_slot) = head_slot {
        state.node.record_head(ChainHead {
            head_slot,
            optimistic: false,
            el_offline: false,
        });
    }
    state.states = BeaconStates::connect(&socket.0, ipc::peercred::effective_uid(), link);
    Served {
        app: testing::router(state.clone()),
        state,
        stop,
        done: done_rx,
        _socket: socket,
    }
}

const HOODI_VALIDATORS: u64 = 1_664_885;

type Scripted<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

fn idle<T>() -> Result<T, Status> {
    Err(Status::unimplemented("scripted validators"))
}

/// Emits Hoodi-scale validator rows one chunk at a time. There is no decoded state.
/// `hello_only` sends the hello and no body, and rejects `GetState`, so a test can tell
/// "the server is up" from "the socket is not connected yet".
struct HoodiRows {
    link: Link,
    hello_only: bool,
}

#[tonic::async_trait]
impl StoreService for HoodiRows {
    type GetDataColumnsStream = Scripted<store_pb::GetDataColumnsResponse>;
    type GetBlocksByRangeStream = Scripted<store_pb::GetBlocksByRangeResponse>;
    type GetDataColumnsByRangeStream = Scripted<store_pb::GetDataColumnsByRangeResponse>;
    type GetBlocksByHeadStream = Scripted<store_pb::GetBlocksByHeadResponse>;
    type GetBlocksByRootStream = Scripted<store_pb::GetBlocksByRootResponse>;
    type GetEnvelopesByRangeStream = Scripted<store_pb::GetEnvelopesByRangeResponse>;
    type GetEnvelopesByRootStream = Scripted<store_pb::GetEnvelopesByRootResponse>;
    type GetValidatorsStream = Scripted<store_pb::GetValidatorsResponse>;
    type GetStateSszStream = Scripted<store_pb::GetStateSszResponse>;

    async fn get_block(
        &self,
        _: RpcRequest<store_pb::GetBlockRequest>,
    ) -> Result<RpcResponse<store_pb::GetBlockResponse>, Status> {
        idle()
    }

    async fn get_state(
        &self,
        _: RpcRequest<store_pb::GetStateRequest>,
    ) -> Result<RpcResponse<store_pb::GetStateResponse>, Status> {
        if self.hello_only {
            return Err(Status::invalid_argument("scripted"));
        }
        idle()
    }

    async fn get_data_columns(
        &self,
        _: RpcRequest<store_pb::GetDataColumnsRequest>,
    ) -> Result<RpcResponse<Self::GetDataColumnsStream>, Status> {
        idle()
    }

    async fn get_payload_envelope(
        &self,
        _: RpcRequest<store_pb::GetPayloadEnvelopeRequest>,
    ) -> Result<RpcResponse<store_pb::GetPayloadEnvelopeResponse>, Status> {
        idle()
    }

    async fn get_blocks_by_range(
        &self,
        _: RpcRequest<store_pb::GetBlocksByRangeRequest>,
    ) -> Result<RpcResponse<Self::GetBlocksByRangeStream>, Status> {
        idle()
    }

    async fn get_data_columns_by_range(
        &self,
        _: RpcRequest<store_pb::GetDataColumnsByRangeRequest>,
    ) -> Result<RpcResponse<Self::GetDataColumnsByRangeStream>, Status> {
        idle()
    }

    async fn get_chain_head(
        &self,
        _: RpcRequest<store_pb::GetChainHeadRequest>,
    ) -> Result<RpcResponse<store_pb::GetChainHeadResponse>, Status> {
        idle()
    }

    async fn get_blocks_by_head(
        &self,
        _: RpcRequest<store_pb::GetBlocksByHeadRequest>,
    ) -> Result<RpcResponse<Self::GetBlocksByHeadStream>, Status> {
        idle()
    }

    async fn get_blocks_by_root(
        &self,
        _: RpcRequest<store_pb::GetBlocksByRootRequest>,
    ) -> Result<RpcResponse<Self::GetBlocksByRootStream>, Status> {
        idle()
    }

    async fn get_envelopes_by_range(
        &self,
        _: RpcRequest<store_pb::GetEnvelopesByRangeRequest>,
    ) -> Result<RpcResponse<Self::GetEnvelopesByRangeStream>, Status> {
        idle()
    }

    async fn get_envelopes_by_root(
        &self,
        _: RpcRequest<store_pb::GetEnvelopesByRootRequest>,
    ) -> Result<RpcResponse<Self::GetEnvelopesByRootStream>, Status> {
        idle()
    }

    async fn get_validators(
        &self,
        request: RpcRequest<store_pb::GetValidatorsRequest>,
    ) -> Result<RpcResponse<Self::GetValidatorsStream>, Status> {
        self.link
            .accept_hello_field(request.into_inner().hello.as_ref())
            .map_err(|err| err.to_status())?;
        let link = self.link.clone();
        if self.hello_only {
            let hello = ipc::hello::stream_hello(&link.local())
                .map_err(|err| err.to_status())?
                .1;
            return Ok(RpcResponse::new(Box::pin(stream::once(async move {
                Ok(store_pb::GetValidatorsResponse::hello(hello))
            }))));
        }
        Ok(RpcResponse::new(Box::pin(hoodi_frames(link))))
    }

    async fn get_state_ssz(
        &self,
        _: RpcRequest<store_pb::GetStateSszRequest>,
    ) -> Result<RpcResponse<Self::GetStateSszStream>, Status> {
        idle()
    }
}

enum HoodiFeed {
    Hello(Link),
    Rows { link: Link, index: u64, seq: u64 },
}

fn hoodi_frames(
    link: Link,
) -> impl Stream<Item = Result<store_pb::GetValidatorsResponse, Status>> + Send {
    stream::unfold(HoodiFeed::Hello(link), |feed| async move {
        match feed {
            HoodiFeed::Hello(link) => {
                let hello = ipc::hello::stream_hello(&link.local()).ok()?.1;
                Some((
                    Ok(store_pb::GetValidatorsResponse::hello(hello)),
                    HoodiFeed::Rows {
                        link,
                        index: 0,
                        seq: 1,
                    },
                ))
            }
            HoodiFeed::Rows { link, index, seq } => {
                if index >= HOODI_VALIDATORS {
                    return None;
                }
                let end = (index + 32).min(HOODI_VALIDATORS);
                let mut ssz =
                    Vec::with_capacity(usize::try_from(end - index).expect("chunk") * 128);
                for row in index..end {
                    if row > 0 {
                        ssz.push(b',');
                    }
                    push_fat_row(&mut ssz, row);
                }
                Some((
                    Ok(hoodi_body(&link, seq, ssz)),
                    HoodiFeed::Rows {
                        link,
                        index: end,
                        seq: seq + 1,
                    },
                ))
            }
        }
    })
}

fn hoodi_body(link: &Link, seq: u64, ssz: Vec<u8>) -> store_pb::GetValidatorsResponse {
    let digest = link.fork_digest_at_slot(8).expect("fulu digest");
    store_pb::GetValidatorsResponse::body(store_pb::GetValidatorsResponseBody {
        chunk: Some(Envelope {
            fork_digest: digest.to_vec(),
            slot: 8,
            root: vec![2; 32],
            ssz,
            payload_type: PayloadType::Json as i32,
            trace_id: Vec::new(),
            seq,
        }),
        meta: Some(store_pb::ReadMeta {
            as_of_seq: 1,
            as_of_root: vec![1; 32],
            as_of_slot: 8,
            execution_optimistic: false,
            finalized: true,
        }),
        error: None,
    })
}

fn push_fat_row(out: &mut Vec<u8>, index: u64) {
    out.extend_from_slice(br#"{"index":""#);
    out.extend_from_slice(index.to_string().as_bytes());
    out.extend_from_slice(
        br#"","pad":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
    );
}

fn count_marker(buf: &[u8]) -> u64 {
    const MARK: &[u8] = b"\"index\":";
    u64::try_from(
        buf.windows(MARK.len())
            .filter(|window| *window == MARK)
            .count(),
    )
    .expect("count fits")
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/support/maxrss.rs"
));
