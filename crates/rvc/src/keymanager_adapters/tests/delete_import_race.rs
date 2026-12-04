//! #1090: a DELETE between the end of an import and `on_import`.
//!
//! The production adapters sit behind the real router. [`Paused`] holds the
//! import after its adapter call returned, so `tracked_keys` is free, and before
//! the handler calls `on_import`.

use std::sync::mpsc;
use std::time::Duration;

use doppelganger::ForwardWindowStatus;
use http_body_util::BodyExt;
use keymanager_api::traits::{DeleteKeystoreError, DeleteRemoteKeyError};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::*;

const HANG_GUARD: Duration = Duration::from_secs(20);

struct Paused<T> {
    inner: T,
    imported: mpsc::SyncSender<()>,
    resume: parking_lot::Mutex<mpsc::Receiver<()>>,
}

impl<T> Paused<T> {
    fn new(inner: T) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (imported, imported_rx) = mpsc::sync_channel(1);
        let (resume_tx, resume) = mpsc::channel();
        let paused = Self { inner, imported, resume: parking_lot::Mutex::new(resume) };
        (Arc::new(paused), imported_rx, resume_tx)
    }

    fn pause(&self) {
        self.imported.send(()).expect("the test waits for the import");
        self.resume.lock().recv_timeout(HANG_GUARD).expect("the test resumes the import");
    }
}

#[async_trait::async_trait]
impl KeystoreManager for Paused<KeystoreManagerAdapter> {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.inner.list_keys()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.inner.has_key(pubkey)
    }

    async fn import_keystore(
        &self,
        json: &str,
        password: &str,
    ) -> Result<Pubkey, ImportKeystoreError> {
        let imported = self.inner.import_keystore(json, password).await;
        self.pause();
        imported
    }

    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
        self.inner.delete_keystore(pubkey)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        self.inner.membership_for_delete(candidates)
    }

    fn begin_delete_export(&self, members: &[Pubkey]) {
        self.inner.begin_delete_export(members);
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        self.inner.end_delete_export(members);
    }
}

impl RemoteKeyManager for Paused<Arc<RemoteKeyManagerAdapter>> {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        self.inner.list_remote_keys()
    }

    fn has_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.inner.has_remote_key(pubkey)
    }

    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError> {
        let imported = self.inner.import_remote_key(pubkey, url);
        self.pause();
        imported
    }

    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.inner.delete_remote_key(pubkey)
    }
}

/// What is left of the key after the DELETE and the import both answered.
#[derive(Debug, PartialEq, Eq)]
struct Leftover {
    import_status: String,
    delete_status: String,
    loaded: bool,
    validator_row: bool,
    enable_task: bool,
    window: ForwardWindowStatus,
}

/// POST `import`, DELETE the key while the import is paused, then resume it.
async fn delete_before_on_import(uri: &'static str, import: Value, delete: Value) -> Leftover {
    let fixture = remote_and_keystore_fixture();
    let public = crypto::PublicKey::from_bytes(
        &hex::decode(delete["pubkeys"][0].as_str().unwrap().trim_start_matches("0x")).unwrap(),
    )
    .unwrap();
    let pk = public.to_bytes();
    let (keystores, keystore_imported, keystore_resume) = Paused::new(fixture.keystore);
    let (remotes, remote_imported, remote_resume) = Paused::new(Arc::clone(&fixture.remote));
    let epoch: Arc<dyn Fn() -> Epoch + Send + Sync> = Arc::new(|| 5);
    let token = "deadbeef".repeat(8);
    let server = keymanager_api::KeymanagerServer::new(
        keymanager_api::KeymanagerDeps {
            keystore_manager: keystores,
            slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
                Arc::new(SlashingDb::open_in_memory().unwrap()),
                [0x11; 32],
            )),
            validator_manager: Arc::new(ValidatorManagerAdapter::new(Arc::clone(&fixture.store))),
            doppelganger_monitor: Arc::new(ForwardWindowMonitor::new(
                Arc::clone(&fixture.machine),
                epoch,
            )),
            remote_key_manager: remotes,
            config_manager: Arc::new(ValidatorConfigManagerAdapter::new(Arc::clone(
                &fixture.store,
            ))),
            exit_manager: None,
            signing_quiesce: None,
        },
        keymanager_api::KeymanagerSettings {
            token: token.clone(),
            doppelganger_window: Duration::from_secs(768),
            ..Default::default()
        },
    );
    let send = move |router: axum::Router, method: &'static str, body: Value| {
        let request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        async move {
            let response = router.oneshot(request).await.unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            body["data"][0]["status"].as_str().unwrap_or_default().to_string()
        }
    };

    let (imported, resume) = if uri.ends_with("remotekeys") {
        (remote_imported, remote_resume)
    } else {
        (keystore_imported, keystore_resume)
    };
    let import = tokio::spawn(send(server.router(), "POST", import));
    tokio::task::spawn_blocking(move || imported.recv_timeout(HANG_GUARD))
        .await
        .unwrap()
        .expect("the import pauses before on_import");
    let delete_status = send(server.router(), "DELETE", delete).await;
    resume.send(()).unwrap();

    Leftover {
        import_status: import.await.unwrap(),
        delete_status,
        loaded: fixture.composite.has_any_backend(&pk),
        validator_row: fixture.store.get_config(&pk).is_some(),
        enable_task: server.doppelganger_lifecycle().current_cancel_token(&pk).is_some(),
        window: fixture.machine.status(&public),
    }
}

fn nothing_left() -> Leftover {
    Leftover {
        import_status: "imported".into(),
        delete_status: "deleted".into(),
        loaded: false,
        validator_row: false,
        enable_task: false,
        window: ForwardWindowStatus::Unmonitored,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_before_on_import_leaves_nothing_of_a_keystore() {
    let sk = SecretKey::generate();
    let keystore = Keystore::encrypt(
        &sk,
        b"testpass",
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .unwrap();
    let leftover = delete_before_on_import(
        "/eth/v1/keystores",
        json!({ "keystores": [keystore.to_json().unwrap()], "passwords": ["testpass"] }),
        json!({ "pubkeys": [pubkey_hex(sk.public_key().to_bytes())] }),
    )
    .await;
    assert_eq!(leftover, nothing_left());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_before_on_import_leaves_nothing_of_a_remote_key() {
    let pubkey = pubkey_hex(SecretKey::generate().public_key().to_bytes());
    let leftover = delete_before_on_import(
        "/eth/v1/remotekeys",
        json!({ "remote_keys": [{ "pubkey": pubkey, "url": "https://1.1.1.1" }] }),
        json!({ "pubkeys": [pubkey] }),
    )
    .await;
    assert_eq!(leftover, nothing_left());
}
