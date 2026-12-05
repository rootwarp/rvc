//! `DELETE /eth/v1/keystores` waits for the key lock off the async worker.
//!
//! The VC adapters take the `TrackedKeys` lock in `membership_for_delete`,
//! the quiesce gate close, `delete_exported_keystore` and `end_delete_export`.
//! A keystore import holds that lock across its file writes and fsyncs. The
//! doubles here wait in one of these calls, as on that lock, until the test
//! releases it.

mod common;

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::Json;
use common::*;
use parking_lot::Mutex;
use rvc_keymanager_api::error::ApiError;
use rvc_keymanager_api::handlers::{delete_keystores, AppState};
use rvc_keymanager_api::lifecycle::ConfigTouch;
use rvc_keymanager_api::traits::{
    DeleteKeystoreError, ExportedInterchange, ImportKeystoreError, KeystoreManager, Pubkey,
    QuiesceError, SigningQuiesce, SlashingProtection, SlashingProtectionError, ValidatorManager,
};
use rvc_keymanager_api::types::{DeleteKeystoresRequest, DeleteKeystoresResponse, DeleteStatus};
use rvc_keymanager_api::{DoppelgangerLifecycle, ImportKind};
use tokio::sync::Notify;

/// Bounds a channel wait so a broken test fails instead of hanging.
const HANG_GUARD: Duration = Duration::from_secs(5);

/// The call that waits for the test.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    Membership,
    Delete,
    End,
    Close,
    Nothing,
}

/// One wait point. Records whether each release came within [`HANG_GUARD`].
struct Gate {
    entered_tx: Mutex<mpsc::Sender<()>>,
    entered_rx: Arc<Mutex<mpsc::Receiver<()>>>,
    release_tx: mpsc::Sender<()>,
    release_rx: Mutex<mpsc::Receiver<()>>,
    releases: Mutex<Vec<bool>>,
}

impl Gate {
    fn new() -> Arc<Self> {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        Arc::new(Self {
            entered_tx: Mutex::new(entered_tx),
            entered_rx: Arc::new(Mutex::new(entered_rx)),
            release_tx,
            release_rx: Mutex::new(release_rx),
            releases: Mutex::new(Vec::new()),
        })
    }

    fn wait(&self) {
        self.entered_tx.lock().send(()).expect("the test holds the receiver");
        let released = self.release_rx.lock().recv_timeout(HANG_GUARD).is_ok();
        self.releases.lock().push(released);
    }

    /// Waits on the blocking pool, so this task needs a free async worker.
    async fn wait_for_entry(&self) {
        let entered = Arc::clone(&self.entered_rx);
        tokio::task::spawn_blocking(move || entered.lock().recv_timeout(HANG_GUARD))
            .await
            .expect("entry wait")
            .expect("the gated call did not start");
    }

    fn release(&self) {
        self.release_tx.send(()).expect("the gate holds the receiver");
    }

    fn releases(&self) -> Vec<bool> {
        self.releases.lock().clone()
    }
}

/// Holds one loaded key. The call that `wait` names waits on the gate.
/// Sends the members of each `end_delete_export`.
struct GatedKeystoreManager {
    keys: Mutex<Vec<Pubkey>>,
    gate: Arc<Gate>,
    wait: Wait,
    panic_on_delete: bool,
    panic_on_begin: bool,
    ended: Mutex<mpsc::Sender<Vec<Pubkey>>>,
}

impl GatedKeystoreManager {
    fn wait_if(&self, wait: Wait) {
        if self.wait == wait {
            self.gate.wait();
        }
    }
}

#[async_trait]
impl KeystoreManager for GatedKeystoreManager {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.keys.lock().clone()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.keys.lock().contains(pubkey)
    }

    async fn import_keystore(&self, _: &str, _: &str) -> Result<Pubkey, ImportKeystoreError> {
        Err(ImportKeystoreError::Io("not used".into()))
    }

    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
        if self.panic_on_delete {
            panic!("injected keystore delete panic");
        }
        self.wait_if(Wait::Delete);
        let mut keys = self.keys.lock();
        let present = keys.contains(pubkey);
        keys.retain(|key| key != pubkey);
        Ok(present)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        self.wait_if(Wait::Membership);
        let keys = self.keys.lock();
        candidates.iter().copied().filter(|pubkey| keys.contains(pubkey)).collect()
    }

    fn begin_delete_export(&self, _: &[Pubkey]) {
        if self.panic_on_begin {
            panic!("injected begin_delete_export panic");
        }
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        self.wait_if(Wait::End);
        let _ = self.ended.lock().send(members.to_vec());
    }
}

/// `close` waits on the gate when `wait` is [`Wait::Close`].
struct GatedQuiesce {
    gate: Arc<Gate>,
    wait: Wait,
    closed: Mutex<Vec<Pubkey>>,
}

#[async_trait]
impl SigningQuiesce for GatedQuiesce {
    async fn quiesce(&self, _: &Pubkey, _: Duration) -> Result<(), QuiesceError> {
        Ok(())
    }

    fn close(&self, pubkey: &Pubkey) {
        if self.wait == Wait::Close {
            self.gate.wait();
        }
        self.closed.lock().push(*pubkey);
    }
}

/// Every disable fails to persist.
struct FailingDisable;

impl ValidatorManager for FailingDisable {
    fn add_validator(&self, _: Pubkey, _: bool) -> Result<(), String> {
        Ok(())
    }

    fn remove_validator(&self, _: &Pubkey) -> Result<bool, String> {
        Ok(false)
    }

    fn set_validator_enabled(&self, _: &Pubkey, _: bool) -> Result<(), String> {
        Err("injected disable failure".into())
    }
}

/// The export never ends. Notifies when it starts.
struct StalledExport {
    started: Notify,
}

#[async_trait]
impl SlashingProtection for StalledExport {
    async fn import_interchange(&self, _: &str) -> Result<(), SlashingProtectionError> {
        Ok(())
    }

    async fn export_interchange(
        &self,
        _: &[Pubkey],
    ) -> Result<ExportedInterchange, SlashingProtectionError> {
        self.started.notify_one();
        std::future::pending().await
    }
}

struct Setup {
    wait: Wait,
    panic_on_delete: bool,
    panic_on_begin: bool,
    failing_disable: bool,
    slashing: Option<Arc<dyn SlashingProtection>>,
}

impl Setup {
    fn waiting_in(wait: Wait) -> Self {
        Self {
            wait,
            panic_on_delete: false,
            panic_on_begin: false,
            failing_disable: false,
            slashing: None,
        }
    }
}

struct Harness {
    app: TestApp,
    gate: Arc<Gate>,
    keystores: Arc<GatedKeystoreManager>,
    quiesce: Arc<GatedQuiesce>,
    ended: Arc<Mutex<mpsc::Receiver<Vec<Pubkey>>>>,
    state: Arc<AppState>,
}

impl Harness {
    fn new(setup: Setup) -> Self {
        let app = TestApp::new();
        app.validator_manager.validators.lock().push((test_pubkey(1), true));
        app.doppelganger_monitor.monitored.lock().push(test_pubkey(1));
        let gate = Gate::new();
        let (ended_tx, ended_rx) = mpsc::channel();
        let keystores = Arc::new(GatedKeystoreManager {
            keys: Mutex::new(vec![test_pubkey(1)]),
            gate: Arc::clone(&gate),
            wait: setup.wait,
            panic_on_delete: setup.panic_on_delete,
            panic_on_begin: setup.panic_on_begin,
            ended: Mutex::new(ended_tx),
        });
        let quiesce = Arc::new(GatedQuiesce {
            gate: Arc::clone(&gate),
            wait: setup.wait,
            closed: Mutex::new(Vec::new()),
        });
        let validator_manager: Arc<dyn ValidatorManager> = if setup.failing_disable {
            Arc::new(FailingDisable)
        } else {
            app.validator_manager.clone()
        };
        let doppelganger = DoppelgangerLifecycle::new(
            Duration::ZERO,
            app.doppelganger_monitor.clone(),
            validator_manager,
        )
        .with_signing_quiesce(Arc::clone(&quiesce) as _, Duration::from_secs(1));
        let state = Arc::new(AppState {
            keystore_manager: keystores.clone(),
            slashing_protection: setup.slashing.unwrap_or_else(|| app.slashing_protection.clone()),
            validator_manager: app.validator_manager.clone(),
            doppelganger: Arc::new(doppelganger),
            remote_key_manager: app.remote_key_manager.clone(),
            config_manager: app.config_manager.clone(),
            exit_manager: None,
            allow_insecure_remote_signer: true,
            attesting_enabled: app.attesting_enabled.clone(),
            last_set_attesting_enabled: std::sync::Mutex::new(None),
            import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
            remote_key_limits: Default::default(),
        });
        Self { app, gate, keystores, quiesce, ended: Arc::new(Mutex::new(ended_rx)), state }
    }

    fn delete(&self) -> tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>> {
        let request = DeleteKeystoresRequest { pubkeys: vec![format!("0x{}", test_pubkey_hex(1))] };
        tokio::spawn(delete_keystores(State(Arc::clone(&self.state)), Json(request)))
    }

    fn ended_now(&self) -> Option<Vec<Pubkey>> {
        self.ended.lock().try_recv().ok()
    }

    async fn wait_for_end(&self) -> Vec<Pubkey> {
        self.end_within_guard().await.expect("end_delete_export did not run")
    }

    async fn end_within_guard(&self) -> Option<Vec<Pubkey>> {
        let ended = Arc::clone(&self.ended);
        tokio::task::spawn_blocking(move || ended.lock().recv_timeout(HANG_GUARD).ok())
            .await
            .expect("end wait")
    }

    /// Returns after each section that holds `state_lock` when it is called.
    async fn after_state_lock(&self) {
        let doppelganger = Arc::clone(&self.state.doppelganger);
        tokio::task::spawn_blocking(move || {
            doppelganger.finish_delete(&test_pubkey(99), ImportKind::Local, ConfigTouch::Skip)
        })
        .await
        .expect("state_lock wait");
    }

    fn assert_deleted(&self) {
        assert!(self.keystores.keys.lock().is_empty(), "the keystore stayed");
        assert!(self.app.validator_manager.validators.lock().is_empty(), "the config row stayed");
        assert!(
            self.app.doppelganger_monitor.monitored.lock().is_empty(),
            "monitoring was not cancelled"
        );
    }
}

fn exported_pubkeys(response: &DeleteKeystoresResponse) -> Vec<String> {
    let json: serde_json::Value =
        serde_json::from_str(&response.slashing_protection).expect("interchange JSON");
    json["data"]
        .as_array()
        .expect("interchange data")
        .iter()
        .map(|record| record["pubkey"].as_str().expect("record pubkey").to_owned())
        .collect()
}

/// On a one-worker runtime, the test task runs and releases the DELETE while
/// the DELETE waits in the call that `wait` names.
async fn assert_delete_waits_off_the_async_worker(wait: Wait) {
    let h = Harness::new(Setup::waiting_in(wait));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    assert!(!delete.is_finished(), "the DELETE answered before the gated call ended");
    h.gate.release();
    let Json(response) = delete.await.expect("delete handler").expect("delete response");

    assert_eq!(h.gate.releases(), [true], "the DELETE held the only async worker");
    assert_eq!(response.data[0].status, DeleteStatus::Deleted);
    h.assert_deleted();
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_membership_waits_off_the_async_worker() {
    assert_delete_waits_off_the_async_worker(Wait::Membership).await;
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_waits_off_the_async_worker() {
    assert_delete_waits_off_the_async_worker(Wait::Delete).await;
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_export_end_waits_off_the_async_worker() {
    assert_delete_waits_off_the_async_worker(Wait::End).await;
}

/// A disable that was not persisted closes the signing gate of the key. The
/// close waits off the async worker, and the DELETE still fails.
#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_close_after_a_failed_disable_waits_off_the_async_worker() {
    let h = Harness::new(Setup { failing_disable: true, ..Setup::waiting_in(Wait::Close) });

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    h.gate.release();
    let result = delete.await.expect("delete handler");

    assert_eq!(h.gate.releases(), [true], "the DELETE held the only async worker");
    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "validator disable was not persisted; no keystores deleted");
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)]);
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(h.ended_now(), Some(vec![test_pubkey(1)]), "the count did not end before the error");
}

/// A disable that was not persisted closes the signing gate of each member
/// and deletes nothing.
#[tokio::test]
async fn a_failed_disable_closes_the_gate_and_deletes_nothing() {
    let h = Harness::new(Setup { failing_disable: true, ..Setup::waiting_in(Wait::Nothing) });

    let result = h.delete().await.expect("delete handler");

    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "validator disable was not persisted; no keystores deleted");
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)], "the signing gate stayed open");
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(h.ended_now(), Some(vec![test_pubkey(1)]), "the count did not end before the error");
}

/// With no wait, the DELETE result and the export are those of the handler
/// before the blocking tasks: the member snapshot reaches the adapter.
#[tokio::test]
async fn keystore_delete_result_and_export_are_unchanged() {
    let h = Harness::new(Setup::waiting_in(Wait::Nothing));

    let Json(response) = h.delete().await.expect("delete handler").expect("delete response");

    assert_eq!(response.data.len(), 1);
    assert_eq!(response.data[0].message, "");
    assert_eq!(response.data[0].status, DeleteStatus::Deleted);
    assert_eq!(exported_pubkeys(&response), [format!("0x{}", test_pubkey_hex(1))]);
    h.assert_deleted();
    assert_eq!(
        h.ended_now(),
        Some(vec![test_pubkey(1)]),
        "the count did not end before the response"
    );
}

/// A client disconnect drops the handler while the delete waits. The delete
/// and its `finish_delete` run to their end in the blocking task, and the in-flight DELETE count drops
/// only after it.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_keystore_delete_still_finishes_its_teardown() {
    let h = Harness::new(Setup::waiting_in(Wait::Delete));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());

    assert_eq!(h.ended_now(), None, "the in-flight count dropped before the delete ended");
    h.gate.release();
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    h.after_state_lock().await;

    assert_eq!(h.gate.releases(), [true]);
    h.assert_deleted();
}

/// A client disconnect drops the handler during the export, when the handler
/// holds the only handle on the in-flight count. The count ends off the async
/// worker.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_keystore_delete_ends_its_count_off_the_async_worker() {
    let export = Arc::new(StalledExport { started: Notify::new() });
    let h = Harness::new(Setup {
        slashing: Some(Arc::clone(&export) as _),
        ..Setup::waiting_in(Wait::End)
    });

    let delete = h.delete();
    export.started.notified().await;
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());
    h.gate.wait_for_entry().await;
    h.gate.release();

    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    assert_eq!(h.gate.releases(), [true], "the dropped handler ended the count on the worker");
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
}

/// `fmt` output buffer for a thread-local subscriber.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    /// Capture the `fmt` log of this thread until the guard drops.
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let writer = logs.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish(),
        );
        (logs, guard)
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().clone()).expect("utf8 log")
    }
}

/// A panic in the blocking task is an error item with no detail, and the
/// in-flight DELETE count still drops. The server log gives the kind of the
/// failed task, and no part of the panic payload (#1168).
#[tokio::test(flavor = "current_thread")]
async fn a_panicked_keystore_delete_is_an_error_item() {
    let (logs, _log_guard) = LogBuf::capture();
    let h = Harness::new(Setup { panic_on_delete: true, ..Setup::waiting_in(Wait::Nothing) });

    let Json(response) = h.delete().await.expect("delete handler").expect("delete response");
    let text = logs.text();
    assert!(!text.contains("injected keystore delete panic"), "{text}");
    assert!(text.contains("keystore delete task") && text.contains(" panicked"), "{text}");

    assert_eq!(response.data.len(), 1);
    assert_eq!(response.data[0].status, DeleteStatus::Error);
    let message = &response.data[0].message;
    assert!(message.starts_with("key error (request_id="), "got {message:?}");
    assert!(!message.contains("injected keystore delete panic"), "got {message:?}");
    assert!(!message.contains("panicked"), "got {message:?}");
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    assert_eq!(h.app.validator_manager.validators.lock().len(), 1, "the config row was removed");
}

/// A client disconnect drops the handler while the signing-gate close waits.
/// The in-flight count ends only after that close: a late close must not
/// quiesce a key that a later DELETE and re-import admitted.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_keystore_delete_ends_its_count_after_the_gate_close() {
    let h = Harness::new(Setup::waiting_in(Wait::Close));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());

    assert_eq!(h.ended_now(), None, "the in-flight count ended before the gate close");
    h.gate.release();
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)]);
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
}

/// A panic in `begin_delete_export` fails the DELETE, and the in-flight count
/// that `membership_for_delete` took still ends. The log gives the kind of the
/// failed task, and no part of the panic payload (#1168).
#[tokio::test(flavor = "current_thread")]
async fn a_panicked_begin_delete_export_still_ends_the_count() {
    let (logs, _log_guard) = LogBuf::capture();
    let h = Harness::new(Setup { panic_on_begin: true, ..Setup::waiting_in(Wait::Nothing) });

    let result = h.delete().await.expect("delete handler");
    let text = logs.text();
    assert!(!text.contains("injected begin_delete_export panic"), "{text}");
    assert!(
        text.lines().any(|l| l.contains("keystore delete membership task did not finish")
            && l.contains("kind=\"panicked\"")
            && l.contains("task_id=")),
        "{text}"
    );

    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "keystore delete failed; no keystores deleted");
    assert_eq!(
        h.end_within_guard().await,
        Some(vec![test_pubkey(1)]),
        "the in-flight count leaked"
    );
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(*h.app.validator_manager.validators.lock(), [(test_pubkey(1), true)]);
}
