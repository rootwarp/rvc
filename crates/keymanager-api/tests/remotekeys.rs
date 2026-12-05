//! Router tests: `/eth/v1/remotekeys` and remote-key URL validation.

mod common;

use std::sync::mpsc;
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use common::*;
use http_body_util::BodyExt;
use parking_lot::Mutex;
use rvc_keymanager_api::handlers::{delete_remote_keys, import_remote_keys, AppState};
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
