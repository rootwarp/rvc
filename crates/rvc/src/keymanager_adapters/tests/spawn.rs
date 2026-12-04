use super::*;

// ── RF5-08: spawn_keymanager_api / build_keymanager_api ─────────────────

use crate::config::Config;
use crate::deletion_denylist::DeletionDenylist;

fn test_fork_schedule() -> Arc<ForkSchedule> {
    Arc::new(ForkSchedule {
        genesis_fork_version: [0, 0, 0, 0],
        altair_fork_epoch: 10,
        altair_fork_version: [1, 0, 0, 0],
        bellatrix_fork_epoch: 20,
        bellatrix_fork_version: [2, 0, 0, 0],
        capella_fork_epoch: 30,
        capella_fork_version: [3, 0, 0, 0],
        deneb_fork_epoch: 40,
        deneb_fork_version: [4, 0, 0, 0],
        electra_fork_epoch: 50,
        electra_fork_version: [5, 0, 0, 0],
        fulu_fork_epoch: 60,
        fulu_fork_version: [6, 0, 0, 0],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [7, 0, 0, 0],
    })
}

fn spawn_test_deps(
    keystore_dir: &Path,
    forward_window_machine: Option<Arc<ForwardWindowMachine>>,
) -> KeymanagerApiDeps {
    use crate::key_admission::KeyAdmissionService;

    let composite = create_empty_composite_signer();
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer = Arc::new(
        SignerService::new(composite.clone(), Arc::clone(&slashing_db))
            .with_enablement(always_enabled()),
    );
    let beacon_config = beacon::BeaconClientConfig::new("http://127.0.0.1:9");
    let beacon_client: Arc<dyn bn_manager::BeaconNodeClient> =
        Arc::new(BeaconClient::new(beacon_config).expect("test beacon client"));
    let (key_gen_tx, _rx) = watch::channel(0u64);
    let pubkey_map = create_pubkey_map();
    let validator_store = Arc::new(ValidatorStore::new([0u8; 20], 100));
    let deletion_denylist =
        Arc::new(DeletionDenylist::empty_at(keystore_dir.join(".rvc.deleted_keys")));
    let epoch_clock = Arc::new(MonotonicEpochClock::new(0, 12_000));
    let admissions = Arc::new(KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        key_gen_tx.clone(),
        Arc::clone(&composite),
        Arc::clone(&validator_store),
        Arc::clone(&deletion_denylist),
        forward_window_machine.clone(),
        Arc::clone(&epoch_clock),
    ));
    KeymanagerApiDeps {
        composite_signer: composite,
        slashing_db,
        genesis_validators_root: [0x11u8; 32],
        validator_store,
        beacon_client,
        signer,
        fork_schedule: test_fork_schedule(),
        deletion_denylist,
        attesting_enabled: Arc::new(AtomicBool::new(true)),
        forward_window_machine,
        epoch_clock,
        pubkey_map,
        key_gen_tx,
        admissions,
        quiesce_registry: Arc::new(crate::quiesce::QuiesceRegistry::new()),
        slot_clock: {
            let clock = Arc::new(timing::MockSlotClock::new(
                1_606_824_023,
                std::time::Duration::from_secs(12),
                32,
            ));
            clock.set_slot_with_offset_ms(0, 8_000);
            clock
        },
        tracked_keys: Arc::new(crate::quiesce::TrackedKeys::new()),
    }
}

fn spawn_test_config(dir: &TempDir, enabled: bool, address: &str) -> Config {
    Config {
        keymanager: crate::config::KeymanagerConfig {
            enabled,
            address: Some(address.to_string()),
            token_file: Some(dir.path().join("km-token.txt")),
            ..Default::default()
        },
        keystore_path: dir.path().to_path_buf(),
        doppelganger_detection: true,
        disable_keystore_locking: true,
        allow_fresh_db: true,
        ..Default::default()
    }
}

/// Disabled config must not construct adapters, token file, or re-arm.
#[test]
fn test_spawn_keymanager_api_disabled_constructs_nothing() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, false, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);

    let built = build_keymanager_api(&config, deps).expect("disabled must succeed");
    assert!(built.is_none(), "disabled keymanager must construct nothing");
    assert!(
        !config.keymanager.token_file.as_ref().unwrap().exists(),
        "token file must not be created when disabled"
    );

    // spawn path is also a no-op
    let deps = spawn_test_deps(dir.path(), None);
    let (exec, _rx) = TaskExecutor::new(CancellationToken::new());
    let started = spawn_keymanager_api(&config, deps, None, &exec).expect("disabled spawn is Ok");
    assert!(!started, "disabled spawn must not start a task");
    assert!(exec.registered_names().is_empty());
}

/// Both monitor variants re-arm exactly once (single call site after branch).
#[test]
fn test_spawn_keymanager_api_rearms_gate_exactly_once_for_both_monitors() {
    let dir = TempDir::new().unwrap();
    // Real BLS key: ForwardWindowMonitor validates encoding; the time-based
    // gate accepts any 48-byte array.
    let crypto_pk = SecretKey::generate().public_key();
    let pk: Pubkey = crypto_pk.to_bytes();
    let now_unix =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    std::fs::write(
        import_meta_path(dir.path(), &pk),
        format!("{{\"imported_unix_seconds\":{now_unix}}}"),
    )
    .unwrap();

    // 1) Disabled / no-machine path (window non-zero so re-arm still runs)
    {
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::Disabled);
        assert!(!built.doppelganger_window.is_zero());
        assert!(
            built.doppelganger_monitor.is_doppelganger_safe(&pk),
            "always-safe Disabled monitor stays safe after re-arm"
        );
    }

    // 2) Forward-window path — same sidecar, fresh machine
    {
        struct NoPrior;
        impl slashing::SlashingDbReader for NoPrior {
            fn last_signed_attestation(
                &self,
                _pubkey: &str,
                _gvr: &Root,
            ) -> Option<slashing::TargetEpoch> {
                None
            }
        }
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(NoPrior);
        let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xefu8; 32]));
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::ForwardWindow);
        assert!(
            !built.doppelganger_monitor.is_doppelganger_safe(&pk),
            "forward-window monitor must re-arm recent import exactly once"
        );
        // Machine registered the key as Pending (import-strict)
        assert_eq!(machine.status(&crypto_pk), doppelganger::ForwardWindowStatus::Pending);
    }
}

/// Two epochs at a 6 s slot is 384 s. A 12 s clock would hold for 768 s.
#[test]
fn test_spawn_keymanager_api_six_second_slots_hold_for_two_epochs() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let mut deps = spawn_test_deps(dir.path(), None);
    deps.slot_clock =
        Arc::new(timing::MockSlotClock::new(1_606_824_023, std::time::Duration::from_secs(6), 32));
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert_eq!(built.doppelganger_window, std::time::Duration::from_secs(384));
}

/// Opt-out (`forward_window_machine: None`) selects the always-safe monitor.
///
/// Written against `DoppelgangerMonitorKind::Disabled` so this is RED until
/// the TimeBasedGate rename lands (ARCH-7c).
#[test]
fn test_doppelganger_optout_monitor_reports_every_key_safe() {
    let dir = TempDir::new().unwrap();
    let mut config = spawn_test_config(&dir, true, "127.0.0.1:0");
    config.doppelganger_detection = false;
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert_eq!(
        built.monitor_kind,
        DoppelgangerMonitorKind::Disabled,
        "opt-out must select the always-safe Disabled monitor"
    );
    assert!(
        built.doppelganger_window.is_zero(),
        "opt-out window is Duration::ZERO (keys enable immediately)"
    );

    let unknown = test_pubkey(0x11);
    assert!(
        built.doppelganger_monitor.is_doppelganger_safe(&unknown),
        "unknown key is immediately safe on the opt-out path"
    );

    let monitored = test_pubkey(0x22);
    built.doppelganger_monitor.start_monitoring(monitored);
    assert!(
        built.doppelganger_monitor.is_doppelganger_safe(&monitored),
        "freshly start_monitoring-ed key is immediately safe on the opt-out path"
    );
}

/// Zero window must skip `scan_and_rearm_gate` (spawn.rs re-arm guard).
#[test]
#[tracing_test::traced_test]
fn test_doppelganger_optout_rearm_is_not_invoked_on_zero_window() {
    let dir = TempDir::new().unwrap();
    let pk = test_pubkey(0x33);
    let now_unix =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    std::fs::write(
        import_meta_path(dir.path(), &pk),
        format!("{{\"imported_unix_seconds\":{now_unix}}}"),
    )
    .unwrap();

    let mut config = spawn_test_config(&dir, true, "127.0.0.1:0");
    config.doppelganger_detection = false;
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert!(built.doppelganger_window.is_zero());
    assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::Disabled);
    assert!(!logs_contain("re-arming"), "zero window must not invoke scan_and_rearm_gate");
}

/// Machine present → ForwardWindow monitor is selected.
#[test]
fn test_spawn_keymanager_api_uses_forward_window_monitor_when_machine_present() {
    let dir = TempDir::new().unwrap();
    struct NoPrior;
    impl slashing::SlashingDbReader for NoPrior {
        fn last_signed_attestation(
            &self,
            _pubkey: &str,
            _gvr: &Root,
        ) -> Option<slashing::TargetEpoch> {
            None
        }
    }
    let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(NoPrior);
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xabu8; 32]));
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), Some(machine));
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert_eq!(
        built.monitor_kind,
        DoppelgangerMonitorKind::ForwardWindow,
        "forward_window_machine must select ForwardWindow monitor"
    );
}

/// Non-loopback bind emits the security warning (behavior preserved).
#[test]
#[tracing_test::traced_test]
fn test_spawn_keymanager_api_warns_on_non_loopback_bind() {
    let dir = TempDir::new().unwrap();
    // 0.0.0.0:0 is non-loopback; bind is not attempted by build_keymanager_api.
    let config = spawn_test_config(&dir, true, "0.0.0.0:0");
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert!(!built.addr.ip().is_loopback());
    assert!(logs_contain("non-loopback address"), "must warn when Keymanager binds non-loopback");
}

/// Loopback remains the default when the keymanager address is unset.
#[test]
fn keymanager_bind_addr_defaults_to_loopback() {
    let dir = TempDir::new().unwrap();
    let mut config = spawn_test_config(&dir, true, "0.0.0.0:1");
    config.keymanager.address = None;
    let addr = keymanager_bind_addr(&config).expect("default addr");
    assert_eq!(addr, "127.0.0.1:5062".parse().unwrap());
    assert!(addr.ip().is_loopback(), "unset keymanager address must stay on loopback");
}

/// `build_keymanager_api` must forward the DB's `GroupCommitConfig` into the
/// import gate. Reverting `spawn.rs` to `ImportWindowGate::new(clock)` (default
/// knobs) fails both independent variations below.
#[test]
fn build_keymanager_api_wires_group_commit_config_into_import_gate() {
    use crate::keymanager_adapters::import_window::ImportWindowGate;
    use slashing::GroupCommitConfig;
    use std::time::Duration;
    use timing::{MockSlotClock, SlotClock};

    let default_post = ImportWindowGate::new(Arc::new(MockSlotClock::new(
        1_606_824_023,
        Duration::from_secs(12),
        32,
    )) as Arc<dyn SlotClock>)
    .post_admit();

    // Vary batch_size with the default wait-to-fill.
    {
        let dir = TempDir::new().unwrap();
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let cfg = GroupCommitConfig {
            batch_size: GroupCommitConfig::DEFAULT_BATCH_SIZE * 2,
            wait_to_fill: GroupCommitConfig::DEFAULT_WAIT_TO_FILL,
        };
        deps.slashing_db.set_group_commit(cfg);
        let expected = ImportWindowGate::new(Arc::clone(&deps.slot_clock)).with_group_commit(cfg);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_ne!(
            expected.post_admit(),
            default_post,
            "fixture batch_size must change post_admit vs default"
        );
        assert_eq!(
            built.import_window_gate.post_admit(),
            expected.post_admit(),
            "spawn must wire batch_size from the DB into the gate"
        );
    }

    // Vary wait_to_fill_ms with the default batch_size.
    {
        let dir = TempDir::new().unwrap();
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let cfg = GroupCommitConfig {
            batch_size: GroupCommitConfig::DEFAULT_BATCH_SIZE,
            wait_to_fill: Duration::from_millis(50),
        };
        deps.slashing_db.set_group_commit(cfg);
        let expected = ImportWindowGate::new(Arc::clone(&deps.slot_clock)).with_group_commit(cfg);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_ne!(
            expected.post_admit(),
            default_post,
            "fixture wait_to_fill must change post_admit vs default"
        );
        assert_eq!(
            built.import_window_gate.post_admit(),
            expected.post_admit(),
            "spawn must wire wait_to_fill from the DB into the gate"
        );
    }
}

/// Enabled spawn registers on the executor and drains after token cancel.
#[tokio::test]
async fn test_spawn_keymanager_api_returns_a_joinable_handle() {
    use std::time::Duration;

    use crate::bootstrap::executor::{TaskExecutor, TierBudget};

    let dir = TempDir::new().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = spawn_test_config(&dir, true, &addr.to_string());
    let deps = spawn_test_deps(dir.path(), None);
    let token = CancellationToken::new();
    let (exec, _rx) = TaskExecutor::new(token.clone());
    let started = spawn_keymanager_api(&config, deps, Some(listener), &exec).expect("spawn");
    assert!(started, "enabled must start keymanager_api");
    assert_eq!(exec.registered_names(), vec!["keymanager_api"]);

    // Wait until the listener accepts.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    token.cancel();
    let outcome =
        tokio::time::timeout(Duration::from_secs(2), exec.shutdown(TierBudget::default()))
            .await
            .expect("keymanager must complete within 2s after cancel");
    assert!(
        outcome.joined.contains(&"keymanager_api") || outcome.aborted.contains(&"keymanager_api"),
        "keymanager_api must be drained"
    );
}

/// The monitor `build_keymanager_api` returns skips a late cancel while a key
/// backend holds the key, and cancels once none does.
#[test]
fn built_monitor_skips_cancel_while_a_backend_holds_the_key() {
    use doppelganger::ForwardWindowStatus;

    let dir = TempDir::new().unwrap();
    let reader: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xab; 32]));
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
    let composite = Arc::clone(&deps.composite_signer);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let monitor = &built.doppelganger_monitor;
    let secret = SecretKey::generate();
    let public = secret.public_key();
    let pk = public.to_bytes();
    machine.register_for_import(&public, 5);
    let mut seen = Vec::new();

    composite.add_local_key(secret);
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    assert!(composite.remove_local_key(&pk));
    composite.add_remote_key(pk, Arc::new(LocalSigner::new(KeyManager::new())));
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    assert!(composite.remove_remote_key(&pk));
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    let grpc = add_grpc_remote_key(&composite).public_key();
    machine.register_for_import(&grpc, 5);
    monitor.cancel_monitoring(&grpc.to_bytes());
    seen.push(machine.status(&grpc));

    assert_eq!(
        seen,
        [
            ForwardWindowStatus::Pending,
            ForwardWindowStatus::Pending,
            ForwardWindowStatus::Unmonitored,
            ForwardWindowStatus::Pending,
        ],
        "[K local, K remote, K in no backend, gRPC key]"
    );
}

/// 628-4: the keystore, remote and signing-quiesce adapters hold the one
/// `TrackedKeys` the caller passes in, so every keymanager key-set writer
/// serialises on it.
#[test]
fn adapters_share_one_tracked_keys() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);
    let shared = Arc::clone(&deps.tracked_keys);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let held = &built.adapter_tracked_keys;

    assert_eq!(
        [
            Arc::ptr_eq(&shared, &held.keystore),
            Arc::ptr_eq(&shared, &held.remote),
            Arc::ptr_eq(&shared, &held.signing_quiesce),
        ],
        [true; 3],
        "[keystore, remote, signing quiesce] adapter on deps.tracked_keys"
    );
}

/// The keystore adapter admits, and the remote DELETE cancels windows,
/// through the one `deps.admissions` the secret-provider refresh also uses.
#[test]
fn adapters_admit_and_cancel_through_deps_admissions() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);
    let admissions = Arc::clone(&deps.admissions);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert_eq!(
        [
            Arc::ptr_eq(&built.keystore_admissions, &admissions),
            built.remote_window_cancel.as_ref().is_some_and(|held| Arc::ptr_eq(held, &admissions)),
        ],
        [true; 2],
        "[keystore admits, remote cancels] through deps.admissions"
    );
}

/// A keystore the cheap test KDF can decrypt, and its pubkey.
fn test_keystore() -> (String, crypto::PublicKey) {
    let sk = SecretKey::generate();
    let keystore = Keystore::encrypt(
        &sk,
        b"testpass",
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    (keystore.to_json().expect("json"), sk.public_key())
}

/// 628-3: the client disconnects while the import decrypts, so the handler
/// never arms the enable task. The import arms it, and the key stays disabled
/// and `Pending` until its window ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnected_import_arms_the_enable_task_and_stays_disabled() {
    use doppelganger::ForwardWindowStatus;
    use std::sync::mpsc;

    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let reader: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().unwrap());
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0x11; 32]));
    let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
    let store = Arc::clone(&deps.validator_store);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let life = built.server.doppelganger_lifecycle();

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = parking_lot::Mutex::new(release_rx);
    built.keystore_adapter.set_during_blocking_hook(Arc::new(move || {
        let _ = entered_tx.send(());
        let _ = release_rx.lock().recv_timeout(std::time::Duration::from_secs(10));
    }));
    let (json, public) = test_keystore();
    let pk = public.to_bytes();
    let adapter = Arc::clone(&built.keystore_adapter);
    let handler = tokio::spawn(async move { adapter.import_keystore(&json, "testpass").await });
    let entered = tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(std::time::Duration::from_secs(10))
    });
    entered.await.unwrap().expect("the import reaches the blocking pool");
    handler.abort();
    assert!(handler.await.unwrap_err().is_cancelled(), "the handler is dropped");
    release_tx.send(()).unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while life.current_cancel_token(&pk).is_none() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(life.current_cancel_token(&pk).is_some(), "the import arms the enable task");
    assert!(!store.is_signing_enabled(&pk), "the key stays disabled in its window");
    assert!(store.get_config(&pk).unwrap().doppelganger_hold_until.is_some(), "the hold is open");
    assert_eq!(machine.status(&public), ForwardWindowStatus::Pending, "the signer gate is closed");
}

/// #1090 for a disconnected import: the key is deleted after the import ended
/// and before the dropped handler runs the finisher.
///
/// The test polls the import one time. The result then waits in the join handle,
/// and the drop of the future runs the finisher on this thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_before_the_finisher_leaves_nothing_of_a_disconnected_import() {
    use doppelganger::ForwardWindowStatus;
    use std::task::{Context, Poll, Wake, Waker};
    use tower::ServiceExt;

    struct Finished(std::sync::mpsc::SyncSender<()>);
    impl Wake for Finished {
        fn wake(self: Arc<Self>) {
            let _ = self.0.try_send(());
        }
    }

    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let reader: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().unwrap());
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0x11; 32]));
    let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
    let store = Arc::clone(&deps.validator_store);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let life = built.server.doppelganger_lifecycle();
    let (json, public) = test_keystore();
    let pk = public.to_bytes();

    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Finished(finished_tx)));
    let mut import = built.keystore_adapter.import_keystore(&json, "testpass");
    let polled = import.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(matches!(polled, Poll::Pending), "the import runs on the blocking pool");
    finished_rx.recv_timeout(std::time::Duration::from_secs(10)).expect("the import ends");
    assert!(built.keystore_adapter.has_key(&pk), "the import loaded the key");

    let token = std::fs::read_to_string(&built.token_path).unwrap();
    let request = axum::http::Request::builder()
        .method("DELETE")
        .uri("/eth/v1/keystores")
        .header("Authorization", format!("Bearer {}", token.trim()))
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(
            serde_json::json!({ "pubkeys": [pubkey_hex(pk)] }).to_string(),
        ))
        .unwrap();
    let response = built.server.router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(!built.keystore_adapter.has_key(&pk), "the DELETE removed the key");

    drop(import);

    assert!(life.current_cancel_token(&pk).is_none(), "no enable task for a deleted key");
    assert!(store.get_config(&pk).is_none(), "no validator row for a deleted key");
    assert_eq!(machine.status(&public), ForwardWindowStatus::Unmonitored);
}

/// The handler arms the enable task of an import it receives. The finisher
/// must not arm a second one.
#[tokio::test]
async fn received_import_does_not_run_the_finisher() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    let runs = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&runs);
    adapter.set_import_finisher(Arc::new(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
    }));
    let (json, public) = test_keystore();

    let imported = adapter.import_keystore(&json, "testpass").await;

    assert_eq!(imported.unwrap(), public.to_bytes());
    assert_eq!(runs.load(Ordering::SeqCst), 0);
}
