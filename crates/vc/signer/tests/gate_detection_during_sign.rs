//! #1316: a doppelganger detection that latches while a `SigningGate` sign is
//! in the backend drops the signature.
//!
//! `SigningGate` (signer-server) has no store gate, so it has no sign-start
//! gate. The check after the backend returns reads the detection latch, as the
//! start gate of a `SignerService` with a store gate does (#1312). The backend
//! finishes, and the caller gets `BlockedByDoppelganger` and no signature. A
//! slashable row stays, because the backend has signed.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use crypto::{KeyManager, LocalSigner, PublicKey, SecretKey, Signature, Signer, SigningError};
use doppelganger::SigningEnablement;
use eth_types::Root;
use rvc_signer::{SigningGate, SigningGateError};
use slashing::SlashingDb;
use tokio::sync::Notify;
use Event::{Detect, End, Start};

const GVR: Root = [0x6d; 32];
const ROOT: Root = [0x16; 32];
/// Bounds a lost wake-up. A correct run never waits this long.
const JOIN_GUARD: Duration = Duration::from_secs(10);

/// One entry of the event record: the start or the end of a backend call, or
/// the detection that the test stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Start,
    Detect,
    End,
}

/// The detection latch and the event record. The enablement, the backend and
/// the test share it.
#[derive(Default)]
struct Record {
    detected: AtomicBool,
    events: Mutex<Vec<Event>>,
}

impl Record {
    fn push(&self, event: Event) {
        self.events.lock().expect("events").push(event);
    }

    fn detect(&self) {
        self.detected.store(true, Ordering::SeqCst);
        self.push(Detect);
    }

    fn events(&self) -> Vec<Event> {
        self.events.lock().expect("events").clone()
    }
}

/// The doppelganger enablement: open until the test stores a detection.
struct DetectionLatch(Arc<Record>);

impl SigningEnablement for DetectionLatch {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        !self.0.detected.load(Ordering::SeqCst)
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        self.0.detected.load(Ordering::SeqCst)
    }
}

/// The BLS backend: it records the start and the end of each call, and it
/// waits for the test to release it before it signs.
struct HeldSigner {
    inner: LocalSigner,
    record: Arc<Record>,
    started: Notify,
    release: Notify,
}

#[async_trait]
impl Signer for HeldSigner {
    async fn sign(
        &self,
        signing_root: &Root,
        pubkey: &[u8; 48],
    ) -> Result<Signature, SigningError> {
        self.record.push(Start);
        self.started.notify_one();
        self.release.notified().await;
        let signature = self.inner.sign(signing_root, pubkey).await;
        self.record.push(End);
        signature
    }

    fn public_keys(&self) -> Vec<[u8; 48]> {
        self.inner.public_keys()
    }
}

struct Fixture {
    pubkey: PublicKey,
    record: Arc<Record>,
    backend: Arc<HeldSigner>,
    gate: Arc<SigningGate>,
    db: Arc<SlashingDb>,
}

impl Fixture {
    fn new() -> Self {
        let sk = SecretKey::generate();
        let pubkey = sk.public_key();
        let mut keys = KeyManager::new();
        keys.insert(sk);
        let record = Arc::new(Record::default());
        let backend = Arc::new(HeldSigner {
            inner: LocalSigner::new(keys),
            record: Arc::clone(&record),
            started: Notify::new(),
            release: Notify::new(),
        });
        let db = common::open_db();
        let gate = Arc::new(common::gate_with_raw_signer(
            Arc::clone(&db),
            Arc::new(DetectionLatch(Arc::clone(&record))),
            Arc::clone(&backend) as Arc<dyn Signer>,
            JOIN_GUARD,
        ));
        Self { pubkey, record, backend, gate, db }
    }

    /// Start `sign`, run `change` while the backend holds the call, then
    /// release the backend and return the result of the sign.
    async fn change_during_the_backend_sign<F>(
        &self,
        sign: F,
        change: impl FnOnce(),
    ) -> Result<Vec<u8>, SigningGateError>
    where
        F: std::future::Future<Output = Result<Vec<u8>, SigningGateError>> + Send + 'static,
    {
        let task = tokio::spawn(sign);
        tokio::time::timeout(JOIN_GUARD, self.backend.started.notified())
            .await
            .expect("the backend must start");
        change();
        self.backend.release.notify_one();
        tokio::time::timeout(JOIN_GUARD, task)
            .await
            .expect("the sign must end")
            .expect("the sign task must not panic")
    }

    fn sign(&self, duty: Duty) -> impl std::future::Future<Output = SignResult> + Send + 'static {
        let (gate, pubkey) = (Arc::clone(&self.gate), self.pubkey.clone());
        async move {
            match duty {
                Duty::SelectionProof => gate.sign_selection_proof(&pubkey, ROOT).await,
                Duty::RandaoReveal => gate.sign_randao_reveal(&pubkey, ROOT).await,
                Duty::VoluntaryExit => gate.sign_voluntary_exit(&pubkey, ROOT).await,
                Duty::Block => gate.sign_block(&pubkey, 7, ROOT, GVR, "test").await,
                Duty::Attestation => gate.sign_attestation(&pubkey, 2, 3, ROOT, GVR, "test").await,
            }
        }
    }

    /// The reserved slashing rows of the key: blocks, then attestations.
    fn rows(&self) -> (usize, usize) {
        let pubkey_hex = hex::encode(self.pubkey.to_bytes());
        let blocks = self.db.get_blocks(&pubkey_hex).expect("get_blocks").len();
        let attestations = self.db.get_attestations(&pubkey_hex).expect("get_attestations").len();
        (blocks, attestations)
    }
}

type SignResult = Result<Vec<u8>, SigningGateError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Duty {
    SelectionProof,
    RandaoReveal,
    VoluntaryExit,
    Block,
    Attestation,
}

const DUTIES: [Duty; 5] =
    [Duty::SelectionProof, Duty::RandaoReveal, Duty::VoluntaryExit, Duty::Block, Duty::Attestation];

/// The reserved rows that a sign of `duty` leaves: blocks, then attestations.
fn reserved_rows(duty: Duty) -> (usize, usize) {
    match duty {
        Duty::Block => (1, 0),
        Duty::Attestation => (0, 1),
        Duty::SelectionProof | Duty::RandaoReveal | Duty::VoluntaryExit => (0, 0),
    }
}

/// #1316: a detection latches while the backend signs. The backend finishes,
/// and the caller gets the doppelganger refusal and no signature. A slashable
/// row stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detection_during_the_backend_sign_gets_no_signature() {
    for duty in DUTIES {
        let fx = Fixture::new();
        let result = fx.change_during_the_backend_sign(fx.sign(duty), || fx.record.detect()).await;

        assert_eq!(
            fx.record.events(),
            [Start, Detect, End],
            "{duty:?}: the started sign must end."
        );
        assert!(
            matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
            "{duty:?}: the caller must get the doppelganger refusal and no signature. \
             The result was {result:?}."
        );
        assert_eq!(fx.rows(), reserved_rows(duty), "{duty:?}: a dropped signature keeps its row.");
    }
}

/// #1316: with no detection, the same held sign returns the signature. This
/// shows that the fixture signs when nothing changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sign_with_no_detection_returns_the_signature() {
    for duty in DUTIES {
        let fx = Fixture::new();
        let result = fx.change_during_the_backend_sign(fx.sign(duty), || {}).await;

        assert_eq!(fx.record.events(), [Start, End], "{duty:?}: the sign must end.");
        assert!(result.is_ok(), "{duty:?}: the sign must return a signature: {result:?}");
        assert_eq!(fx.rows(), reserved_rows(duty), "{duty:?}: a signed duty keeps its row.");
    }
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `fut` under a thread-local WARN subscriber and return its WARN lines.
/// The current-thread runtime runs each spawned task on this thread.
async fn with_warns<T>(fut: impl std::future::Future<Output = T>) -> (T, Vec<String>) {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let out = fut.await;
    drop(guard);
    let text = String::from_utf8(logs.0.lock().expect("log buffer").clone()).expect("utf8");
    let warns = text.lines().filter(|line| line.contains("WARN")).map(str::to_string).collect();
    (out, warns)
}

/// The latch is set, but the enablement still opens signing. This is the
/// state when a detection latches between the enablement check and the
/// sign-start check.
struct DetectedAfterTheEnablementCheck;

impl SigningEnablement for DetectedAfterTheEnablementCheck {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        true
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        true
    }
}

/// #1316 review: the sign-start check of a `SigningGate` non-slashable sign
/// refuses before the backend call. The caller gets the doppelganger refusal,
/// the backend gets no call, and one WARN names the cause.
#[tokio::test]
async fn a_start_check_refusal_gets_no_backend_call_and_a_warn_that_names_the_cause() {
    let fx = Fixture::new();
    let gate = common::gate_with_raw_signer(
        Arc::clone(&fx.db),
        Arc::new(DetectedAfterTheEnablementCheck),
        Arc::clone(&fx.backend) as Arc<dyn Signer>,
        JOIN_GUARD,
    );
    let (result, warns) = with_warns(gate.sign_selection_proof(&fx.pubkey, ROOT)).await;

    assert!(
        matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
        "the caller must get the doppelganger refusal. The result was {result:?}."
    );
    assert_eq!(fx.record.events(), [], "the backend must get no call");
    assert!(
        warns.len() == 1
            && warns[0].contains("sign-start check refused")
            && warns[0].contains("refusal=doppelganger detection"),
        "one WARN must name the cause: {warns:?}"
    );
}

/// #1316 review: a `SigningGate` non-slashable signature that the check after
/// the backend drops gets one WARN that names the cause.
#[tokio::test]
async fn a_dropped_signature_gets_a_warn_that_names_the_cause() {
    let fx = Fixture::new();
    let (result, warns) = with_warns(
        fx.change_during_the_backend_sign(fx.sign(Duty::SelectionProof), || fx.record.detect()),
    )
    .await;

    assert!(
        matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
        "the caller must get no signature. The result was {result:?}."
    );
    assert!(
        warns.len() == 1
            && warns[0].contains("dropped the signature")
            && warns[0].contains("refusal=doppelganger detection"),
        "one WARN must name the cause: {warns:?}"
    );
}
