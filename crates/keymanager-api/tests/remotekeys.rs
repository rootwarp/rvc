//! Router tests: `/eth/v1/remotekeys` and remote-key URL validation.

mod common;

use std::sync::mpsc;
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use common::*;
use http_body_util::BodyExt;
use parking_lot::Mutex;
use rvc_keymanager_api::handlers::{
    delete_remote_keys, import_remote_keys, AppState, RemoteKeyLimits,
};
use rvc_keymanager_api::lifecycle::ConfigTouch;
use rvc_keymanager_api::traits::{
    DeleteRemoteKeyError, ImportRemoteKeyError, Pubkey, RemoteKeyManager,
};
use rvc_keymanager_api::types::{
    DeleteRemoteKeyResult, DeleteRemoteKeyStatus, DeleteRemoteKeysRequest,
    DeleteRemoteKeysResponse, ImportRemoteKeyResult, ImportRemoteKeyStatus,
    ImportRemoteKeysRequest, ImportRemoteKeysResponse, ListKeystoresResponse,
    ListRemoteKeysResponse, RemoteKeyImport,
};
use rvc_keymanager_api::url_validator::DnsLookupLimit;
use rvc_keymanager_api::{DoppelgangerLifecycle, ImportKind};
use tower::ServiceExt;

// --- GET /eth/v1/remotekeys tests ---

#[tokio::test]
async fn test_list_remote_keys_empty() {
    let app = TestApp::new();
    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ListRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert!(resp.data.is_empty());
}

#[tokio::test]
async fn test_list_remote_keys_with_entries() {
    let app = TestApp::with_remote_keys(vec![
        (test_pubkey(1), "https://8.8.8.8:9001".into()),
        (test_pubkey(2), "https://8.8.8.8:9002".into()),
    ]);

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ListRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 2);
    assert_eq!(resp.data[0].pubkey, format!("0x{}", test_pubkey_hex(1)));
    assert_eq!(resp.data[0].url, "https://8.8.8.8:9001");
    assert!(!resp.data[0].readonly);
    assert_eq!(resp.data[1].pubkey, format!("0x{}", test_pubkey_hex(2)));
    assert_eq!(resp.data[1].url, "https://8.8.8.8:9002");
}

// --- POST /eth/v1/remotekeys tests ---

#[tokio::test]
async fn test_import_single_remote_key() {
    let app = TestApp::new();
    let request_body = serde_json::json!({
        "remote_keys": [{
            "pubkey": format!("0x{}", test_pubkey_hex(1)),
            "url": "https://8.8.8.8:9000"
        }]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Imported);

    assert!(app.remote_key_manager.has_remote_key(&test_pubkey(1)));
}

#[tokio::test]
async fn test_import_multiple_remote_keys() {
    let app = TestApp::new();
    let request_body = serde_json::json!({
        "remote_keys": [
            {"pubkey": format!("0x{}", test_pubkey_hex(1)), "url": "https://8.8.8.8:9001"},
            {"pubkey": format!("0x{}", test_pubkey_hex(2)), "url": "https://8.8.8.8:9002"}
        ]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 2);
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Imported);
    assert_eq!(resp.data[1].status, ImportRemoteKeyStatus::Imported);
}

#[tokio::test]
async fn test_import_duplicate_remote_key() {
    let app = TestApp::with_remote_keys(vec![(test_pubkey(1), "https://8.8.8.8:9000".into())]);
    let request_body = serde_json::json!({
        "remote_keys": [{
            "pubkey": format!("0x{}", test_pubkey_hex(1)),
            "url": "https://8.8.8.8:9000"
        }]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Duplicate);
}

#[tokio::test]
async fn test_import_remote_key_invalid_pubkey() {
    let app = TestApp::new();
    let request_body = serde_json::json!({
        "remote_keys": [{
            "pubkey": "not_valid_hex!",
            "url": "https://8.8.8.8:9000"
        }]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Error);
}

// --- DELETE /eth/v1/remotekeys tests ---

#[tokio::test]
async fn test_delete_existing_remote_key() {
    let app = TestApp::with_remote_keys(vec![(test_pubkey(1), "https://8.8.8.8:9000".into())]);
    let request_body = serde_json::json!({
        "pubkeys": [format!("0x{}", test_pubkey_hex(1))]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: DeleteRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, DeleteRemoteKeyStatus::Deleted);
    assert!(!app.remote_key_manager.has_remote_key(&test_pubkey(1)));
}

#[tokio::test]
async fn test_delete_nonexistent_remote_key() {
    let app = TestApp::new();
    let request_body = serde_json::json!({
        "pubkeys": [format!("0x{}", test_pubkey_hex(99))]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: DeleteRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, DeleteRemoteKeyStatus::NotFound);
}

#[tokio::test]
async fn test_delete_remote_key_invalid_pubkey() {
    let app = TestApp::new();
    let request_body = serde_json::json!({
        "pubkeys": ["not_valid_hex!"]
    });

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: DeleteRemoteKeysResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.data.len(), 1);
    assert_eq!(resp.data[0].status, DeleteRemoteKeyStatus::Error);
}

// --- Remote key readonly in list_keystores ---

#[tokio::test]
async fn test_list_keystores_remote_keys_readonly() {
    let mut app = TestApp::with_keys(vec![test_pubkey(1)]);
    app.remote_key_manager = Arc::new(MockRemoteKeyManager::with_keys(vec![(
        test_pubkey(2),
        "https://8.8.8.8:9000".into(),
    )]));

    let response = app
        .router()
        .oneshot(
            axum::http::Request::builder()
                .uri("/eth/v1/keystores")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let resp: ListKeystoresResponse = serde_json::from_slice(&body).unwrap();
    // COR-05: list_keystores now returns only local keys
    assert_eq!(resp.data.len(), 1);
    // Only local key present
    assert_eq!(resp.data[0].validating_pubkey, format!("0x{}", test_pubkey_hex(1)));
    assert!(!resp.data[0].readonly);
}

// --- Import remote key result message omission ---

#[test]
fn test_import_remote_key_success_omits_empty_message() {
    let result =
        ImportRemoteKeyResult { status: ImportRemoteKeyStatus::Imported, message: String::new() };
    let json = serde_json::to_value(&result).unwrap();
    assert!(
        json.get("message").is_none(),
        "success result should not have 'message' key, got: {json}"
    );
}

#[test]
fn test_delete_remote_key_success_omits_empty_message() {
    let result =
        DeleteRemoteKeyResult { status: DeleteRemoteKeyStatus::Deleted, message: String::new() };
    let json = serde_json::to_value(&result).unwrap();
    assert!(
        json.get("message").is_none(),
        "success result should not have 'message' key, got: {json}"
    );
}

// --- SEC-05: URL validation in import_remote_keys ---

#[tokio::test]
async fn test_import_remote_key_rejects_http_without_flag() {
    let app = TestApp::new().with_allow_insecure_remote_signer(false);
    let router = app.router();

    let body = serde_json::json!({
        "remote_keys": [{
            "pubkey": format!("0x{}", test_pubkey_hex(1)),
            "url": "http://signer.example.com:9000"
        }]
    })
    .to_string();

    let response = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    let body_bytes =
        http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Error);
    assert!(resp.data[0].message.contains("HTTP not allowed"));
}

#[tokio::test]
async fn test_import_remote_key_rejects_file_scheme() {
    let app = TestApp::new().with_allow_insecure_remote_signer(false);
    let router = app.router();

    let body = serde_json::json!({
        "remote_keys": [{
            "pubkey": format!("0x{}", test_pubkey_hex(1)),
            "url": "file:///etc/passwd"
        }]
    })
    .to_string();

    let response = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    let body_bytes =
        http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Error);
    assert!(resp.data[0].message.contains("Unsupported URL scheme"));
}

#[tokio::test]
async fn test_import_remote_key_rejects_private_ip() {
    let app = TestApp::new().with_allow_insecure_remote_signer(false);
    let router = app.router();

    let body = serde_json::json!({
        "remote_keys": [{
            "pubkey": format!("0x{}", test_pubkey_hex(1)),
            "url": "https://127.0.0.1:9000"
        }]
    })
    .to_string();

    let response = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/eth/v1/remotekeys")
                .header("Authorization", format!("Bearer {}", common::DEFAULT_TEST_TOKEN))
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();

    let body_bytes =
        http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();
    let resp: ImportRemoteKeysResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(resp.data[0].status, ImportRemoteKeyStatus::Error);
    assert!(resp.data[0].message.contains("Private/reserved IP"));
}

// --- Remote key calls wait off the async worker (#933) ---

/// Bounds a channel wait so a broken test fails instead of hanging.
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(5);

/// Each import and delete waits in the adapter, as on a `TrackedKeys` lock
/// that a keystore import holds, until the test releases it. Records whether
/// each release came within [`HANG_GUARD`].
struct GatedRemoteKeyManager {
    entered: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
    releases: Mutex<Vec<bool>>,
}

impl GatedRemoteKeyManager {
    fn wait_for_release(&self) {
        self.entered.lock().send(()).expect("the test holds the receiver");
        let released = self.release.lock().recv_timeout(HANG_GUARD).is_ok();
        self.releases.lock().push(released);
    }
}

impl RemoteKeyManager for GatedRemoteKeyManager {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        Vec::new()
    }

    fn has_remote_key(&self, _: &Pubkey) -> bool {
        false
    }

    fn import_remote_key(&self, _: Pubkey, _: String) -> Result<(), ImportRemoteKeyError> {
        self.wait_for_release();
        Ok(())
    }

    fn delete_remote_key(&self, _: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.wait_for_release();
        Ok(true)
    }
}

struct Gate {
    remote: Arc<GatedRemoteKeyManager>,
    entered: Arc<Mutex<mpsc::Receiver<()>>>,
    release: mpsc::Sender<()>,
}

impl Gate {
    fn new() -> Self {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        Self {
            remote: Arc::new(GatedRemoteKeyManager {
                entered: Mutex::new(entered_tx),
                release: Mutex::new(release_rx),
                releases: Mutex::new(Vec::new()),
            }),
            entered: Arc::new(Mutex::new(entered_rx)),
            release: release_tx,
        }
    }

    /// Waits on the blocking pool, so this task needs a free async worker.
    async fn wait_for_entry(&self) {
        let entered = Arc::clone(&self.entered);
        tokio::task::spawn_blocking(move || entered.lock().recv_timeout(HANG_GUARD))
            .await
            .expect("entry wait")
            .expect("the adapter call did not start");
    }

    fn release(&self) {
        self.release.send(()).expect("the adapter holds the receiver");
    }

    fn releases(&self) -> Vec<bool> {
        self.remote.releases.lock().clone()
    }
}

fn lifecycle(app: &TestApp) -> DoppelgangerLifecycle {
    lifecycle_with_window(app, std::time::Duration::ZERO)
}

fn lifecycle_with_window(app: &TestApp, window: std::time::Duration) -> DoppelgangerLifecycle {
    DoppelgangerLifecycle::new(
        window,
        app.doppelganger_monitor.clone(),
        app.validator_manager.clone(),
    )
}

/// Returns after each section that holds `state_lock` when it is called. A
/// remote DELETE of a key that no backend holds takes that lock and changes
/// nothing.
async fn after_state_lock(doppelganger: Arc<DoppelgangerLifecycle>) {
    tokio::task::spawn_blocking(move || {
        doppelganger.finish_delete(&test_pubkey(99), ImportKind::Remote, ConfigTouch::Skip)
    })
    .await
    .expect("state_lock wait");
}

fn remote_state(
    app: &TestApp,
    remote: Arc<dyn RemoteKeyManager>,
    doppelganger: DoppelgangerLifecycle,
) -> Arc<AppState> {
    remote_state_with_dns(app, remote, doppelganger, DnsLookupLimit::default())
}

fn remote_state_with_dns(
    app: &TestApp,
    remote: Arc<dyn RemoteKeyManager>,
    doppelganger: DoppelgangerLifecycle,
    dns: DnsLookupLimit,
) -> Arc<AppState> {
    Arc::new(AppState {
        keystore_manager: app.keystore_manager.clone(),
        slashing_protection: app.slashing_protection.clone(),
        validator_manager: app.validator_manager.clone(),
        doppelganger: Arc::new(doppelganger),
        remote_key_manager: remote,
        config_manager: app.config_manager.clone(),
        exit_manager: None,
        allow_insecure_remote_signer: true,
        attesting_enabled: app.attesting_enabled.clone(),
        last_set_attesting_enabled: std::sync::Mutex::new(None),
        import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: RemoteKeyLimits { dns, ..RemoteKeyLimits::default() },
    })
}

fn import_request(id: u8) -> Json<ImportRemoteKeysRequest> {
    Json(ImportRemoteKeysRequest {
        remote_keys: vec![RemoteKeyImport {
            pubkey: format!("0x{}", test_pubkey_hex(id)),
            url: "https://8.8.8.8:9000".into(),
        }],
    })
}

fn delete_request(id: u8) -> Json<DeleteRemoteKeysRequest> {
    Json(DeleteRemoteKeysRequest { pubkeys: vec![format!("0x{}", test_pubkey_hex(id))] })
}

/// On a one-worker runtime, the test task runs and releases the import while
/// the import waits in the adapter.
#[tokio::test(flavor = "current_thread")]
async fn remote_import_waits_off_the_async_worker() {
    let app = TestApp::new();
    let gate = Gate::new();
    let state = remote_state(&app, gate.remote.clone(), lifecycle(&app));

    let import = tokio::spawn(import_remote_keys(State(state), import_request(1)));
    gate.wait_for_entry().await;
    gate.release();
    let Json(response) = import.await.expect("import handler");

    assert_eq!(response.data[0].status, ImportRemoteKeyStatus::Imported);
    assert_eq!(gate.releases(), [true], "the import held the only async worker");
}

/// The same for a remote DELETE, which waits for the key-set lock of its adapter.
#[tokio::test(flavor = "current_thread")]
async fn remote_delete_waits_off_the_async_worker() {
    let app = TestApp::new();
    let gate = Gate::new();
    let state = remote_state(&app, gate.remote.clone(), lifecycle(&app));

    let delete = tokio::spawn(delete_remote_keys(State(state), delete_request(1)));
    gate.wait_for_entry().await;
    gate.release();
    let Json(response) = delete.await.expect("delete handler");

    assert_eq!(response.data[0].status, DeleteRemoteKeyStatus::Deleted);
    assert_eq!(gate.releases(), [true], "the delete held the only async worker");
}

/// A client disconnect drops the handler while the import waits. The import
/// and `on_import` run in one blocking task, so the key still joins the
/// doppelganger monitor.
///
/// `key_loaded` runs under `state_lock`, before `start_monitoring`, so the
/// test waits for `state_lock` before it reads the monitor. The window does
/// not end in the test, so no enable task calls `stop_monitoring`.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_remote_import_still_runs_on_import() {
    let app = TestApp::new();
    let gate = Gate::new();
    let (seen_tx, seen_rx) = mpsc::channel();
    let seen_tx = Mutex::new(seen_tx);
    let window = std::time::Duration::from_secs(3600);
    let doppelganger =
        lifecycle_with_window(&app, window).with_key_loaded(Arc::new(move |pk, kind| {
            let _ = seen_tx.lock().send((*pk, kind));
            true
        }));
    let state = remote_state(&app, gate.remote.clone(), doppelganger);
    let doppelganger = Arc::clone(&state.doppelganger);

    let import = tokio::spawn(import_remote_keys(State(state), import_request(1)));
    gate.wait_for_entry().await;
    import.abort();
    assert!(import.await.expect_err("the handler was aborted").is_cancelled());
    gate.release();
    let seen = tokio::task::spawn_blocking(move || seen_rx.recv_timeout(HANG_GUARD))
        .await
        .expect("on_import wait");

    assert_eq!(seen, Ok((test_pubkey(1), ImportKind::Remote)), "on_import did not run");
    after_state_lock(doppelganger).await;
    assert_eq!(*app.doppelganger_monitor.monitored.lock(), [test_pubkey(1)]);
}

/// The adapter panics on each call.
struct PanickingRemoteKeyManager;

impl RemoteKeyManager for PanickingRemoteKeyManager {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        Vec::new()
    }

    fn has_remote_key(&self, _: &Pubkey) -> bool {
        false
    }

    fn import_remote_key(&self, _: Pubkey, _: String) -> Result<(), ImportRemoteKeyError> {
        panic!("injected remote import panic");
    }

    fn delete_remote_key(&self, _: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        panic!("injected remote delete panic");
    }
}

/// A panic in the blocking task is an error item with no detail, not a
/// success.
#[tokio::test]
async fn a_panicked_remote_key_call_is_an_error_item() {
    let app = TestApp::new();
    let state = remote_state(&app, Arc::new(PanickingRemoteKeyManager), lifecycle(&app));

    let Json(imported) = import_remote_keys(State(Arc::clone(&state)), import_request(1)).await;
    let Json(deleted) = delete_remote_keys(State(state), delete_request(1)).await;

    assert_eq!(imported.data[0].status, ImportRemoteKeyStatus::Error);
    assert_eq!(deleted.data[0].status, DeleteRemoteKeyStatus::Error);
    for message in [&imported.data[0].message, &deleted.data[0].message] {
        assert!(message.starts_with("key error (request_id="), "got {message:?}");
    }
}

// --- Remote key calls share a limit of blocking threads (#1188) ---

/// The default limit of remote-key calls on the blocking pool.
const LIMIT: usize = 2;

/// How long the test waits for a call over the limit to start. The correct
/// code waits the full time. Without the limit, the calls over the limit
/// start in much less time.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(250);

/// Holds each import and delete in the adapter, as on a `TrackedKeys` lock
/// that a keystore import holds, until the test opens the gate.
#[derive(Default)]
struct HeldRemoteKeyManager {
    open: Mutex<bool>,
    opened: parking_lot::Condvar,
}

impl HeldRemoteKeyManager {
    fn hold(&self) {
        let mut open = self.open.lock();
        let deadline = std::time::Instant::now() + HANG_GUARD;
        while !*open && !self.opened.wait_until(&mut open, deadline).timed_out() {}
    }

    fn open(&self) {
        *self.open.lock() = true;
        self.opened.notify_all();
    }
}

impl RemoteKeyManager for HeldRemoteKeyManager {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        Vec::new()
    }

    fn has_remote_key(&self, _: &Pubkey) -> bool {
        false
    }

    fn import_remote_key(&self, _: Pubkey, _: String) -> Result<(), ImportRemoteKeyError> {
        self.hold();
        Ok(())
    }

    fn delete_remote_key(&self, _: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.hold();
        Ok(true)
    }
}

#[derive(Default)]
struct Running {
    now: usize,
    peak: usize,
}

/// Counts the remote-key calls that run on a blocking thread.
///
/// The blocking task of a call enters the span of its handler. On a
/// current-thread runtime, each other enter of that span is on the test
/// thread, where the handler future is polled. The blocking task exits the
/// span before it releases its permit, so the exit of a call is counted
/// before the next call can enter.
struct BlockingCalls {
    test_thread: std::thread::ThreadId,
    running: Mutex<Running>,
    changed: parking_lot::Condvar,
}

impl BlockingCalls {
    /// Counts from now until the guard is dropped. Call it on the test
    /// thread of a current-thread runtime.
    fn install() -> (Arc<Self>, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt;
        let calls = Arc::new(Self {
            test_thread: std::thread::current().id(),
            running: Mutex::new(Running::default()),
            changed: parking_lot::Condvar::new(),
        });
        let layer = CountLayer(Arc::clone(&calls));
        let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        (calls, guard)
    }

    fn is_blocking_call(&self, metadata: &tracing::Metadata<'_>) -> bool {
        matches!(metadata.name(), "keymanager.import_remote_keys" | "keymanager.delete_remote_keys")
            && std::thread::current().id() != self.test_thread
    }

    fn change(&self, f: impl FnOnce(&mut Running)) {
        let mut running = self.running.lock();
        f(&mut running);
        running.peak = running.peak.max(running.now);
        self.changed.notify_all();
    }

    /// Waits until more than `count` calls run, or `limit` elapses. Returns
    /// the number of calls that run. Blocks, so call it off the runtime.
    fn wait_for_more_than(&self, count: usize, limit: std::time::Duration) -> usize {
        let mut running = self.running.lock();
        let deadline = std::time::Instant::now() + limit;
        while running.now <= count && !self.changed.wait_until(&mut running, deadline).timed_out() {
        }
        running.now
    }

    fn peak(&self) -> usize {
        self.running.lock().peak
    }
}

struct CountLayer(Arc<BlockingCalls>);

impl<S> tracing_subscriber::Layer<S> for CountLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if ctx.metadata(id).is_some_and(|m| self.0.is_blocking_call(m)) {
            self.0.change(|r| r.now += 1);
        }
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if ctx.metadata(id).is_some_and(|m| self.0.is_blocking_call(m)) {
            self.0.change(|r| r.now -= 1);
        }
    }
}

/// Waits on the blocking pool, so that the runtime polls the handlers.
async fn running_after(
    calls: &Arc<BlockingCalls>,
    count: usize,
    limit: std::time::Duration,
) -> usize {
    let calls = Arc::clone(calls);
    tokio::task::spawn_blocking(move || calls.wait_for_more_than(count, limit))
        .await
        .expect("test wait task")
}

#[derive(Clone, Copy)]
enum RemoteCall {
    Import,
    Delete,
}

impl RemoteCall {
    fn spawn(self, state: &Arc<AppState>, id: u8) -> tokio::task::JoinHandle<bool> {
        let state = Arc::clone(state);
        match self {
            Self::Import => tokio::spawn(async move {
                let Json(response) = import_remote_keys(State(state), import_request(id)).await;
                response.data[0].status == ImportRemoteKeyStatus::Imported
            }),
            Self::Delete => tokio::spawn(async move {
                let Json(response) = delete_remote_keys(State(state), delete_request(id)).await;
                response.data[0].status == DeleteRemoteKeyStatus::Deleted
            }),
        }
    }
}

/// Sends the requests at the same time while the adapter holds each call.
/// Only the limit of calls runs on the blocking pool. The other requests
/// wait until a call returns, and then each request completes.
async fn assert_calls_stay_at_the_limit(requests: &[RemoteCall]) {
    assert!(requests.len() > LIMIT + 1, "the test needs requests over the limit");
    let (calls, _guard) = BlockingCalls::install();
    let app = TestApp::new();
    let remote = Arc::new(HeldRemoteKeyManager::default());
    let state = remote_state(&app, remote.clone(), lifecycle(&app));

    let handles: Vec<_> =
        requests.iter().zip(1u8..).map(|(call, id)| call.spawn(&state, id)).collect();

    assert_eq!(
        running_after(&calls, LIMIT - 1, HANG_GUARD).await,
        LIMIT,
        "the limit did not start"
    );
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT, "a call over the limit started");

    remote.open();
    for handle in handles {
        let done = tokio::time::timeout(HANG_GUARD, handle).await.expect("request hung");
        assert!(done.expect("request task"), "a request over the limit did not complete");
    }
    assert_eq!(calls.peak(), LIMIT, "more calls than the limit ran on the blocking pool");
}

#[tokio::test(flavor = "current_thread")]
async fn remote_imports_over_the_limit_wait_for_a_free_call() {
    assert_calls_stay_at_the_limit(&[RemoteCall::Import; 5]).await;
}

#[tokio::test(flavor = "current_thread")]
async fn remote_deletes_over_the_limit_wait_for_a_free_call() {
    assert_calls_stay_at_the_limit(&[RemoteCall::Delete; 5]).await;
}

/// Imports and deletes take permits from one limit.
#[tokio::test(flavor = "current_thread")]
async fn remote_imports_and_deletes_share_one_limit() {
    use RemoteCall::{Delete, Import};
    assert_calls_stay_at_the_limit(&[Import, Delete, Import, Delete, Import, Delete]).await;
}

/// A client disconnect drops the handler while its call runs. The call keeps
/// its permit until it returns, so a new request waits.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_remote_key_request_keeps_its_permit_until_the_call_returns() {
    let (calls, _guard) = BlockingCalls::install();
    let app = TestApp::new();
    let remote = Arc::new(HeldRemoteKeyManager::default());
    let state = remote_state(&app, remote.clone(), lifecycle(&app));

    let dropped: Vec<_> = [(RemoteCall::Import, 1), (RemoteCall::Delete, 2)]
        .into_iter()
        .map(|(call, id)| call.spawn(&state, id))
        .collect();
    assert_eq!(
        running_after(&calls, LIMIT - 1, HANG_GUARD).await,
        LIMIT,
        "the limit did not start"
    );
    for handle in dropped {
        handle.abort();
        assert!(handle.await.expect_err("the handler was aborted").is_cancelled());
    }

    let next = RemoteCall::Import.spawn(&state, 3);
    assert_eq!(
        running_after(&calls, LIMIT, SETTLE).await,
        LIMIT,
        "a dropped request gave its permit away before its call returned"
    );

    remote.open();
    let done = tokio::time::timeout(HANG_GUARD, next).await.expect("request hung");
    assert!(done.expect("request task"), "the next request did not complete");
    assert_eq!(calls.peak(), LIMIT);
}

// --- DNS lookups of the remote signer URL check have their own limit (#1188) ---

#[derive(Default)]
struct Lookups {
    inside: usize,
    peak: usize,
    entered: usize,
    open: bool,
}

/// A resolver that does not answer until the test opens it. It answers with
/// a public address.
#[derive(Default)]
struct HeldResolver {
    lookups: Mutex<Lookups>,
    changed: parking_lot::Condvar,
}

impl HeldResolver {
    fn resolve(&self) -> std::io::Result<Vec<std::net::IpAddr>> {
        let mut lookups = self.lookups.lock();
        lookups.inside += 1;
        lookups.entered += 1;
        lookups.peak = lookups.peak.max(lookups.inside);
        self.changed.notify_all();
        let deadline = std::time::Instant::now() + HANG_GUARD;
        while !lookups.open && !self.changed.wait_until(&mut lookups, deadline).timed_out() {}
        lookups.inside -= 1;
        self.changed.notify_all();
        Ok(vec![std::net::IpAddr::from([8, 8, 8, 8])])
    }

    fn limit(self: &Arc<Self>, permits: usize, timeout: std::time::Duration) -> DnsLookupLimit {
        let resolver = Arc::clone(self);
        DnsLookupLimit::new(permits, timeout, Arc::new(move |_, _| resolver.resolve()))
    }

    /// Waits until more than `count` lookups run, or `limit` elapses.
    /// Returns the number of lookups that run. Blocks.
    fn wait_for_more_than(&self, count: usize, limit: std::time::Duration) -> usize {
        let mut lookups = self.lookups.lock();
        let deadline = std::time::Instant::now() + limit;
        while lookups.inside <= count
            && !self.changed.wait_until(&mut lookups, deadline).timed_out()
        {}
        lookups.inside
    }

    fn open(&self) {
        self.lookups.lock().open = true;
        self.changed.notify_all();
    }

    fn peak(&self) -> usize {
        self.lookups.lock().peak
    }

    fn entered(&self) -> usize {
        self.lookups.lock().entered
    }
}

async fn lookups_after(
    resolver: &Arc<HeldResolver>,
    count: usize,
    limit: std::time::Duration,
) -> usize {
    let resolver = Arc::clone(resolver);
    tokio::task::spawn_blocking(move || resolver.wait_for_more_than(count, limit))
        .await
        .expect("test wait task")
}

/// A remote key manager that accepts each call at once.
fn open_remote() -> Arc<HeldRemoteKeyManager> {
    let remote = Arc::new(HeldRemoteKeyManager::default());
    remote.open();
    remote
}

fn domain_import(state: &Arc<AppState>, id: u8) -> tokio::task::JoinHandle<ImportRemoteKeyResult> {
    domain_import_from(state, id, "https://signer.example:9000")
}

fn domain_import_from(
    state: &Arc<AppState>,
    id: u8,
    url: &str,
) -> tokio::task::JoinHandle<ImportRemoteKeyResult> {
    let state = Arc::clone(state);
    let url = url.to_owned();
    tokio::spawn(async move {
        let request = Json(ImportRemoteKeysRequest {
            remote_keys: vec![RemoteKeyImport {
                pubkey: format!("0x{}", test_pubkey_hex(id)),
                url,
            }],
        });
        let Json(mut response) = import_remote_keys(State(state), request).await;
        response.data.remove(0)
    })
}

async fn finished<T>(handle: tokio::task::JoinHandle<T>, what: &str) -> T {
    let joined = tokio::time::timeout(HANG_GUARD, handle).await;
    assert!(joined.is_ok(), "{what} did not finish");
    joined.expect("checked").expect("request task")
}

/// A lookup that does not answer ends the URL check with an error item. The
/// item names only the host: not the credentials, path or query of the URL.
#[tokio::test]
async fn a_dns_lookup_that_does_not_answer_times_out() {
    let app = TestApp::new();
    let resolver = Arc::new(HeldResolver::default());
    let dns = resolver.limit(1, std::time::Duration::from_millis(200));
    let state = remote_state_with_dns(&app, open_remote(), lifecycle(&app), dns);
    let url = "https://operator:hunter2@signer.example:9000/sign-path?token=t0ps3cret";

    let result = finished(domain_import_from(&state, 1, url), "the import").await;
    resolver.open();

    assert_eq!(result.status, ImportRemoteKeyStatus::Error);
    assert_eq!(result.message, "DNS resolution for signer.example did not finish in 200ms");
    for part in ["operator", "hunter2", "sign-path", "token", "t0ps3cret", "9000"] {
        assert!(!result.message.contains(part), "the error contains {part:?}");
    }
}

/// Only the limit of lookups runs at a time. The other checks wait, and then
/// each import completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_lookups_run_at_most_the_limit_at_once() {
    let app = TestApp::new();
    let resolver = Arc::new(HeldResolver::default());
    let state =
        remote_state_with_dns(&app, open_remote(), lifecycle(&app), resolver.limit(2, HANG_GUARD));

    let imports: Vec<_> = (1..=4).map(|id| domain_import(&state, id)).collect();
    assert_eq!(lookups_after(&resolver, 1, HANG_GUARD).await, 2, "the limit did not start");
    assert_eq!(lookups_after(&resolver, 2, SETTLE).await, 2, "a lookup over the limit started");

    resolver.open();
    for import in imports {
        assert_eq!(finished(import, "an import").await.status, ImportRemoteKeyStatus::Imported);
    }
    assert_eq!(resolver.peak(), 2);
}

/// A check that timed out does not give its permit to the next check: the
/// lookup still holds a blocking thread until the resolver returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_dns_lookup_keeps_its_permit_until_the_resolver_returns() {
    let app = TestApp::new();
    let resolver = Arc::new(HeldResolver::default());
    let dns = resolver.limit(1, std::time::Duration::from_millis(200));
    let state = remote_state_with_dns(&app, open_remote(), lifecycle(&app), dns);

    let first = finished(domain_import(&state, 1), "the first import").await;
    assert_eq!(first.status, ImportRemoteKeyStatus::Error, "{}", first.message);
    let second = finished(domain_import(&state, 2), "the second import").await;
    resolver.open();

    assert_eq!(second.status, ImportRemoteKeyStatus::Error, "{}", second.message);
    assert_eq!(resolver.entered(), 1, "a second lookup started while the first one still ran");
}

/// Lookups that do not answer hold every DNS permit, and one more import
/// waits for a permit. A remote DELETE does not wait for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_dns_does_not_stall_remote_deletes() {
    let app = TestApp::new();
    let resolver = Arc::new(HeldResolver::default());
    let state =
        remote_state_with_dns(&app, open_remote(), lifecycle(&app), resolver.limit(2, HANG_GUARD));

    let imports: Vec<_> = (1..=3).map(|id| domain_import(&state, id)).collect();
    assert_eq!(lookups_after(&resolver, 1, HANG_GUARD).await, 2, "the lookups did not start");
    let delete = tokio::spawn(delete_remote_keys(State(Arc::clone(&state)), delete_request(9)));
    let deleted = tokio::time::timeout(SETTLE * 4, delete).await;
    resolver.open();

    assert!(deleted.is_ok(), "the remote DELETE waited for the DNS lookups");
    let Json(response) = deleted.expect("checked").expect("delete task");
    assert_eq!(response.data[0].status, DeleteRemoteKeyStatus::Deleted);
    for import in imports {
        assert_eq!(finished(import, "an import").await.status, ImportRemoteKeyStatus::Imported);
    }
}
