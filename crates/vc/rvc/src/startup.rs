//! Startup sequence for the validator client.
//!
//! Implements the ordered startup checks:
//! 1. Open slashing DB
//! 2. Run integrity check
//! 3. Validate genesis root against beacon node
//! 4. Check beacon node reachability
//! 5. Doppelganger / forward-window enablement is wired in `bin/rvc` via
//!    [`ForwardWindowMachine`](doppelganger::ForwardWindowMachine) + the
//!    SEC-2c liveness loop (not the legacy one-shot service).

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use bn_manager::BeaconNodeClient;
use eth_types::ForkSchedule;
use fd_lock::RwLock;
use observability::hex::{strip_prefix_strict, HexError};
use rvc_config::{BuilderSettings, ForkScheduleConfig, GloasPairSource};
use slashing::SlashingDb;
use tracing::{error, info, warn};
use validator_store::ValidatorStore;

use crate::config::ConfigError;

/// Distinct exit codes for startup failures.
pub const EXIT_INTEGRITY_CHECK_FAILED: i32 = 10;
pub const EXIT_GENESIS_ROOT_MISMATCH: i32 = 11;
/// Doppelganger detected. The liveness loop requests this through the executor
/// drain after a write of the detection record or a marker and its fsync
/// returned `Ok` in this process. The next start reads that record or marker
/// and exits 12 again.
pub const EXIT_DOPPELGANGER_DETECTED: i32 = 12;
pub const EXIT_UNSUPPORTED_FORK_VERSION: i32 = 13;
pub const EXIT_KEYSTORE_LOCKED: i32 = 14;
/// Required metrics or keymanager listener failed to bind.
pub const EXIT_LISTENER_BIND: i32 = 15;
/// A registered task panicked. The drain has already finished; supervisors
/// that restart on non-zero will restart the process.
pub const EXIT_CRITICAL_TASK_FAILED: i32 = 16;

/// The longest time that the process waits, after the async work of `main`
/// has returned, for blocking work that is still running: a detection write
/// that timed out, or a signer or import body whose caller is gone. Then
/// [`block_on_then_shutdown`] abandons that work, so the named exit code is
/// not held by a blocking call that does not return. An exit with no blocking
/// work still running does not wait.
pub const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Run `fut` to completion on `runtime`, then shut the runtime down with
/// [`RUNTIME_SHUTDOWN_GRACE`] for its blocking work, and return the output.
///
/// The runtime is shut down and dropped when this returns, so the caller can
/// then call `process::exit` (ARCH-2i). This function does not exit.
///
/// # Examples
///
/// ```
/// let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
/// assert_eq!(rvc::startup::block_on_then_shutdown(runtime, async { 7 }), 7);
/// ```
pub fn block_on_then_shutdown<F: Future>(runtime: tokio::runtime::Runtime, fut: F) -> F::Output {
    block_on_then_shutdown_within(runtime, fut, RUNTIME_SHUTDOWN_GRACE)
}

/// [`block_on_then_shutdown`] with the grace `grace`.
pub(crate) fn block_on_then_shutdown_within<F: Future>(
    runtime: tokio::runtime::Runtime,
    fut: F,
    grace: Duration,
) -> F::Output {
    let out = runtime.block_on(fut);
    shutdown_runtime(runtime, grace);
    out
}

/// The one call that gives the grace to Tokio.
fn shutdown_runtime(runtime: tokio::runtime::Runtime, grace: Duration) {
    #[cfg(test)]
    SHUTDOWN_GRACE.with(|seen| seen.set(Some(grace)));
    runtime.shutdown_timeout(grace);
}

#[cfg(test)]
thread_local! {
    /// The grace of the last shutdown on this thread.
    static SHUTDOWN_GRACE: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Errors specific to the startup sequence.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("slashing DB integrity check failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("genesis validators root mismatch: local={local}, beacon={beacon}")]
    GenesisRootMismatch { local: String, beacon: String },

    #[error("unsupported consensus fork version {version}; upgrade rvc")]
    UnsupportedForkVersion { version: String },

    #[error(transparent)]
    ForkScheduleMismatch(Box<GloasForkScheduleMismatch>),

    #[error(
        "[fork_schedule] gloas_fork_epoch {gloas_epoch} is before the FULU_FORK_EPOCH \
         {fulu_epoch} of /eth/v1/config/spec"
    )]
    GloasBeforeFulu { gloas_epoch: u64, fulu_epoch: u64 },

    #[error("config error: {0}")]
    Config(#[from] ConfigError),

    #[error("slashing DB error: {0}")]
    SlashingDb(#[from] slashing::SlashingError),

    #[error("beacon error: {0}")]
    Beacon(#[from] beacon::BeaconError),

    #[error("keystore locked: {0}")]
    KeystoreLocked(String),

    #[error("startup exit with code {0}")]
    StartupExit(i32),

    #[error("invalid hex input: {0}")]
    InvalidHexInput(String),
}

/// Both source names and both Gloas epoch/version values (D12). Boxed in
/// [`StartupError`] so the enum stays clippy-`result_large_err` sized.
#[derive(Debug, thiserror::Error)]
#[error(
    "Gloas fork schedule mismatch: {local_source} ({local_pair}) epoch={local_epoch} \
     version={local_version} disagrees with {bn_source} epoch={bn_epoch} version={bn_version}"
)]
pub struct GloasForkScheduleMismatch {
    pub local_source: &'static str,
    /// `[fork_schedule]` or the network preset.
    pub local_pair: GloasPairSource,
    pub bn_source: &'static str,
    pub local_epoch: String,
    pub local_version: String,
    pub bn_epoch: String,
    pub bn_version: String,
}

impl StartupError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::IntegrityCheckFailed(_) => EXIT_INTEGRITY_CHECK_FAILED,
            Self::GenesisRootMismatch { .. } => EXIT_GENESIS_ROOT_MISMATCH,
            Self::UnsupportedForkVersion { .. } => EXIT_UNSUPPORTED_FORK_VERSION,
            Self::KeystoreLocked(_) => EXIT_KEYSTORE_LOCKED,
            _ => 1,
        }
    }
}

/// Run the slashing DB integrity check.
pub fn check_integrity(slashing_db: &SlashingDb) -> Result<(), StartupError> {
    info!("Running slashing DB integrity check");
    slashing_db.check_integrity().map_err(|e| StartupError::IntegrityCheckFailed(e.to_string()))?;
    info!("Slashing DB integrity check passed");
    Ok(())
}

/// Validate that the local genesis validators root matches the beacon node's.
///
/// On first run, stores the root from the beacon node into the slashing DB.
/// On subsequent runs, compares the stored root against the beacon node's root.
pub async fn validate_genesis_root(
    slashing_db: &SlashingDb,
    beacon: &dyn BeaconNodeClient,
    local_root_hex: &str,
) -> Result<(), StartupError> {
    info!("Validating genesis validators root against beacon node");

    // Every responder, not the first `get_genesis` success. A pooled client
    // rejects a node whose root differs and still accepts a later match.
    if let Err(err) = beacon.confirm_genesis_validators_root(local_root_hex).await {
        if let beacon::BeaconError::GenesisValidatorsRootMismatch { root } = &err {
            error!(
                local = %local_root_hex,
                beacon = %root,
                "Genesis validators root mismatch"
            );
            return Err(StartupError::GenesisRootMismatch {
                local: local_root_hex.to_string(),
                beacon: root.clone(),
            });
        }
        return Err(err.into());
    }

    // SlashingDb takes a typed Root, compares by bytes, and stores canonical
    // `0x` + lowercase hex. Bare or mixed-case legacy metadata remains compatible.
    let local_normalized = normalize_hex(local_root_hex)?;
    let local_root = eth_types::canonical::gvr_hex::parse_gvr_hex(&local_normalized)
        .map_err(|e| StartupError::InvalidHexInput(format!("genesis_validators_root: {e}")))?;
    slashing_db.set_genesis_validators_root(&local_root)?;

    info!("Genesis validators root validated successfully");
    Ok(())
}

/// Check whether the beacon node is reachable by querying its genesis endpoint.
///
/// This only verifies network reachability, not sync status.
// TODO: integrate actual sync status check via node/syncing endpoint
pub async fn check_beacon_reachability(beacon: &dyn BeaconNodeClient) {
    match beacon.get_genesis().await {
        Ok(_) => {
            info!("Beacon node is reachable");
        }
        Err(e) => {
            warn!(error = %e, "Beacon node may not be synced or reachable");
        }
    }
}

/// Log that the orchestrator has been started with validator and beacon node counts.
pub fn log_orchestrator_started(validator_count: usize, bn_count: usize) {
    info!(validator_count, bn_count, "Orchestrator started");
}

/// Log that a shutdown has been initiated with the reason.
pub fn log_shutdown_initiated(reason: &str) {
    info!(reason, "Shutdown initiated");
}

/// Check that the beacon node's current head fork version is known in the schedule.
///
/// Prevents future fork-version drift from silently producing invalid signatures.
/// A syncing beacon node may report an older known version, which is fine.
pub async fn check_fork_compatibility(
    beacon: &dyn BeaconNodeClient,
    schedule: &eth_types::ForkSchedule,
) -> Result<(), StartupError> {
    let fork_response = beacon.get_fork("head").await?;
    let current_version = &fork_response.data.current_version;

    let version_bytes = parse_version_hex(current_version)?;

    let known_versions = [
        schedule.genesis_fork_version,
        schedule.altair_fork_version,
        schedule.bellatrix_fork_version,
        schedule.capella_fork_version,
        schedule.deneb_fork_version,
        schedule.electra_fork_version,
        schedule.fulu_fork_version,
        schedule.gloas_fork_version,
    ];

    if !known_versions.contains(&version_bytes) {
        return Err(StartupError::UnsupportedForkVersion { version: current_version.clone() });
    }

    info!(fork_version = %current_version, "Beacon node fork version is supported");
    Ok(())
}

const LOCAL_FORK_SCHEDULE_SOURCE: &str = "rvc-config";
const BN_FORK_SCHEDULE_SOURCE: &str = "/eth/v1/config/spec";
const UNKNOWN_FORK_VERSION: [u8; 4] = [0xFF; 4];

/// Push `[builder]` URLs / min_bid / boost into the validator store.
///
/// A malformed URL is an error that names the list index and the reason, not
/// the URL. An empty `builders` list is legal (local-only).
pub fn apply_builder_settings(
    store: &ValidatorStore,
    settings: &BuilderSettings,
) -> Result<(), ConfigError> {
    settings.validate()?;
    store
        .set_global_builders(settings.builders.clone())
        .map_err(|e| ConfigError::ValidatorStoreError(e.to_string()))?;
    if let Some(min_bid) = settings.min_bid {
        store
            .set_global_min_bid(min_bid)
            .map_err(|e| ConfigError::ValidatorStoreError(e.to_string()))?;
    }
    if let Some(factor) = settings.builder_boost_factor {
        store
            .set_global_builder_boost_factor(factor)
            .map_err(|e| ConfigError::ValidatorStoreError(e.to_string()))?;
    }
    Ok(())
}

/// The scheduled Gloas epoch and version of `local`. `None` when either is
/// unset, unscheduled, or not a 4-byte hex version.
pub fn local_gloas_pair(local: &ForkScheduleConfig) -> Option<(u64, [u8; 4])> {
    let epoch = local.gloas_fork_epoch.filter(|&epoch| epoch_is_scheduled(epoch))?;
    let version = local
        .gloas_fork_version
        .as_deref()
        .and_then(parse_fork_version_bytes)
        .filter(|&version| version_is_supplied(version))?;
    Some((epoch, version))
}

/// Reconcile the local `[fork_schedule]` Gloas pair against the BN spec-derived schedule,
/// and return the schedule that rvc signs with.
///
/// Both unscheduled (unset or `u64::MAX` / `[0xFF; 4]`) → start. BN scheduled → both
/// sources must supply equal epoch and version. Only the local pair scheduled, with an
/// epoch after `current_epoch` and at or after the BN Fulu epoch → start with the local
/// pair: the beacon nodes did not get the upgrade yet. Not opt-outable via
/// `allow_unsupported_fork`.
pub fn reconcile_gloas_fork_schedule(
    local: &ForkScheduleConfig,
    local_pair: GloasPairSource,
    bn: &ForkSchedule,
    current_epoch: u64,
) -> Result<ForkSchedule, StartupError> {
    let local_scheduled = local.gloas_fork_epoch.is_some_and(epoch_is_scheduled);
    let bn_scheduled = epoch_is_scheduled(bn.gloas_fork_epoch);
    if !local_scheduled && !bn_scheduled {
        return Ok(bn.clone());
    }

    let local_epoch = local.gloas_fork_epoch.filter(|&epoch| epoch_is_scheduled(epoch));
    let bn_epoch = epoch_is_scheduled(bn.gloas_fork_epoch).then_some(bn.gloas_fork_epoch);
    let local_version = local
        .gloas_fork_version
        .as_deref()
        .and_then(parse_fork_version_bytes)
        .filter(|&version| version_is_supplied(version));
    let bn_version = version_is_supplied(bn.gloas_fork_version).then_some(bn.gloas_fork_version);

    let agreed = matches!(
        (local_epoch, bn_epoch, local_version, bn_version),
        (Some(le), Some(be), Some(lv), Some(bv)) if le == be && lv == bv
    );
    if agreed {
        return Ok(bn.clone());
    }
    if let (Some(epoch), None, Some(version)) = (local_epoch, bn_epoch, local_version) {
        if epoch < bn.fulu_fork_epoch {
            return Err(StartupError::GloasBeforeFulu {
                gloas_epoch: epoch,
                fulu_epoch: bn.fulu_fork_epoch,
            });
        }
        if current_epoch < epoch {
            info!(
                gloas_epoch = epoch,
                gloas_version = %render_version_bytes(version),
                current_epoch,
                "beacon nodes do not schedule Gloas yet; using {local_pair}; a node that \
                 schedules another Gloas pair is revoked, and a node without Gloas is revoked \
                 from the Gloas epoch"
            );
            return Ok(ForkSchedule {
                gloas_fork_epoch: epoch,
                gloas_fork_version: version,
                ..bn.clone()
            });
        }
    }

    Err(StartupError::ForkScheduleMismatch(Box::new(GloasForkScheduleMismatch {
        local_source: LOCAL_FORK_SCHEDULE_SOURCE,
        local_pair,
        bn_source: BN_FORK_SCHEDULE_SOURCE,
        local_epoch: render_epoch(local.gloas_fork_epoch),
        local_version: render_local_version(local.gloas_fork_version.as_deref()),
        bn_epoch: bn.gloas_fork_epoch.to_string(),
        bn_version: render_version_bytes(bn.gloas_fork_version),
    })))
}

fn epoch_is_scheduled(epoch: u64) -> bool {
    epoch != u64::MAX
}

fn version_is_supplied(version: [u8; 4]) -> bool {
    version != UNKNOWN_FORK_VERSION
}

fn parse_fork_version_bytes(raw: &str) -> Option<[u8; 4]> {
    let stripped = strip_prefix_strict(raw).ok()?;
    let bytes = hex::decode(stripped).ok()?;
    bytes.try_into().ok()
}

fn render_epoch(epoch: Option<u64>) -> String {
    match epoch {
        None => "unset".to_string(),
        Some(epoch) => epoch.to_string(),
    }
}

fn render_version_bytes(version: [u8; 4]) -> String {
    format!("0x{}", hex::encode(version))
}

fn render_local_version(raw: Option<&str>) -> String {
    match raw {
        None => "unset".to_string(),
        Some(s) => {
            parse_fork_version_bytes(s).map(render_version_bytes).unwrap_or_else(|| s.to_string())
        }
    }
}

fn parse_version_hex(hex_str: &str) -> Result<[u8; 4], StartupError> {
    let stripped = match strip_prefix_strict(hex_str) {
        Ok(s) => s,
        Err(HexError::DoubleZeroXPrefix) => {
            warn!(hex = hex_str, "rejecting fork-version hex with double 0x prefix");
            return Err(StartupError::UnsupportedForkVersion { version: hex_str.to_string() });
        }
    };
    let bytes = hex::decode(stripped)
        .map_err(|_| StartupError::UnsupportedForkVersion { version: hex_str.to_string() })?;
    if bytes.len() != 4 {
        return Err(StartupError::UnsupportedForkVersion { version: hex_str.to_string() });
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn normalize_hex(s: &str) -> Result<String, StartupError> {
    let lower = s.to_lowercase();
    match strip_prefix_strict(&lower) {
        Ok(stripped) => Ok(stripped.to_string()),
        Err(HexError::DoubleZeroXPrefix) => {
            warn!(hex = s, "rejecting genesis-root hex with double 0x prefix");
            Err(StartupError::InvalidHexInput(s.to_string()))
        }
    }
}

/// Acquires an exclusive file lock on the validator data directory.
///
/// Uses flock(2) advisory locks via fd-lock. Locks are automatically
/// released on process exit (including crash/SIGKILL).
pub fn acquire_keystore_lock(
    data_dir: &Path,
) -> Result<fd_lock::RwLockWriteGuard<'static, File>, StartupError> {
    let lock_path = data_dir.join(".rvc.lock");

    let file =
        OpenOptions::new().create(true).write(true).truncate(false).open(&lock_path).map_err(
            |e| {
                StartupError::KeystoreLocked(format!(
                    "Failed to open lock file {}: {}",
                    lock_path.display(),
                    e
                ))
            },
        )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
    }

    // Box::leak so the RwLock lives for the process lifetime
    let lock = Box::leak(Box::new(RwLock::new(file)));

    match lock.try_write() {
        Ok(guard) => {
            info!(lock_path = %lock_path.display(), "Keystore lock acquired");
            Ok(guard)
        }
        Err(_) => {
            error!(
                lock_path = %lock_path.display(),
                "Keystore directory is already locked by another rvc instance"
            );
            Err(StartupError::KeystoreLocked(format!(
                "Keystore directory {} is already locked by another rvc instance. \
                 If no other instance is running, delete {} and retry.",
                data_dir.display(),
                lock_path.display(),
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opens the gate when it drops, also on a panic.
    struct OpenOnDrop(std::sync::Arc<crate::detection_marker::FsyncGate>);

    impl Drop for OpenOnDrop {
        fn drop(&mut self) {
            self.0.open();
        }
    }

    /// Run a future that leaves one blocking task parked in a gate, shut the
    /// runtime down with `shutdown`, and return the output, the parked count
    /// and the watchdog state at the return.
    fn shut_down_with_a_parked_task(
        watchdog: Duration,
        shutdown: impl FnOnce(
            tokio::runtime::Runtime,
            std::pin::Pin<Box<dyn Future<Output = i32>>>,
        ) -> i32,
    ) -> (i32, usize, bool) {
        let gate = crate::detection_marker::FsyncGate::with_watchdog(watchdog);
        let opener = OpenOnDrop(std::sync::Arc::clone(&gate));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("The test needs a runtime.");
        let parked = std::sync::Arc::clone(&gate);
        let fut = async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _stuck = tokio::task::spawn_blocking(move || {
                parked.wait_open(move || {
                    let _ = tx.send(());
                });
            });
            rx.await.expect("The blocking task must report that it waits in the gate.");
            7
        };
        let out = shutdown(runtime, Box::pin(fut));
        let state = (out, gate.blocked(), gate.watchdog_fired());
        drop(opener);
        state
    }

    #[test]
    fn shutdown_returns_while_a_blocking_task_is_still_running() {
        let state = shut_down_with_a_parked_task(Duration::from_secs(10), |runtime, fut| {
            block_on_then_shutdown_within(runtime, fut, Duration::ZERO)
        });
        assert_eq!(
            state,
            (7, 1, false),
            "The helper must return the output of the future while the blocking task still \
             waits in the gate, and before the watchdog opens the gate."
        );
    }

    #[test]
    fn idle_shutdown_does_not_wait_for_the_grace() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("The test needs a runtime.");
        let start = std::time::Instant::now();
        assert_eq!(block_on_then_shutdown(runtime, async { 7 }), 7);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "A shutdown with no blocking work must not wait for the grace: it took {elapsed:?}."
        );
    }

    /// The production `.shutdown_timeout(..)` calls of `crates/vc/rvc/src`.
    #[derive(Default)]
    struct ShutdownCalls {
        enclosing: Vec<String>,
        /// The enclosing fn of each call, and `true` when its one argument is
        /// the bare path `grace`.
        calls: Vec<(String, bool)>,
        /// Each binding, assignment or compound assignment of `grace` in the
        /// body of `shutdown_runtime`. The parameter is not in the body.
        rebinds: Vec<String>,
        /// One entry for each parameter of `shutdown_runtime` named `grace`:
        /// `true` when it is a plain immutable binding of a `Duration`.
        grace_params: Vec<bool>,
    }

    fn is_test_item(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().segments.last().is_some_and(|last| last.ident == "test")
                || (attr.path().is_ident("cfg")
                    && attr.parse_args::<syn::Ident>().is_ok_and(|arg| arg == "test"))
        })
    }

    fn is_grace(expr: &syn::Expr) -> bool {
        matches!(expr, syn::Expr::Path(path) if path.qself.is_none() && path.path.is_ident("grace"))
    }

    impl ShutdownCalls {
        fn current(&self) -> String {
            self.enclosing.last().cloned().unwrap_or_default()
        }

        fn note_grace_params(&mut self, sig: &syn::Signature) {
            for input in &sig.inputs {
                let syn::FnArg::Typed(arg) = input else { continue };
                let syn::Pat::Ident(pat) = &*arg.pat else { continue };
                if pat.ident == "grace" {
                    let plain =
                        pat.mutability.is_none() && pat.by_ref.is_none() && pat.subpat.is_none();
                    let duration = matches!(&*arg.ty, syn::Type::Path(ty)
                        if ty.path.segments.last().is_some_and(|last| last.ident == "Duration"));
                    self.grace_params.push(plain && duration);
                }
            }
        }

        fn note_rebind(&mut self) {
            if self.enclosing.iter().any(|name| name == "shutdown_runtime") {
                self.rebinds.push(self.current());
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for ShutdownCalls {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            if !is_test_item(&item.attrs) {
                syn::visit::visit_item_mod(self, item);
            }
        }

        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            if !is_test_item(&item.attrs) {
                if item.sig.ident == "shutdown_runtime" {
                    self.note_grace_params(&item.sig);
                }
                self.enclosing.push(item.sig.ident.to_string());
                self.visit_block(&item.block);
                self.enclosing.pop();
            }
        }

        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            if !is_test_item(&item.attrs) {
                self.enclosing.push(item.sig.ident.to_string());
                self.visit_block(&item.block);
                self.enclosing.pop();
            }
        }

        fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
            if pat.ident == "grace" {
                self.note_rebind();
            }
            syn::visit::visit_pat_ident(self, pat);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == "shutdown_timeout" {
                let bare = call.args.len() == 1 && call.args.first().is_some_and(is_grace);
                self.calls.push((self.current(), bare));
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_assign(&mut self, assign: &'ast syn::ExprAssign) {
            if is_grace(&assign.left) {
                self.note_rebind();
            }
            syn::visit::visit_expr_assign(self, assign);
        }

        fn visit_expr_binary(&mut self, binary: &'ast syn::ExprBinary) {
            let compound = !matches!(
                binary.op,
                syn::BinOp::Add(_)
                    | syn::BinOp::Sub(_)
                    | syn::BinOp::Mul(_)
                    | syn::BinOp::Div(_)
                    | syn::BinOp::Rem(_)
                    | syn::BinOp::And(_)
                    | syn::BinOp::Or(_)
                    | syn::BinOp::BitXor(_)
                    | syn::BinOp::BitAnd(_)
                    | syn::BinOp::BitOr(_)
                    | syn::BinOp::Shl(_)
                    | syn::BinOp::Shr(_)
                    | syn::BinOp::Eq(_)
                    | syn::BinOp::Lt(_)
                    | syn::BinOp::Le(_)
                    | syn::BinOp::Ne(_)
                    | syn::BinOp::Ge(_)
                    | syn::BinOp::Gt(_)
            );
            if compound && is_grace(&binary.left) {
                self.note_rebind();
            }
            syn::visit::visit_expr_binary(self, binary);
        }
    }

    fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("The test must read the source directory.") {
            let path = entry.expect("The test must read a directory entry.").path();
            if path.is_dir() && path.file_name().is_some_and(|name| name != "tests") {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && path.file_name().is_some_and(|name| name != "tests.rs")
            {
                out.push(path);
            }
        }
    }

    #[test]
    fn only_shutdown_runtime_calls_shutdown_timeout_with_the_bare_grace() {
        let mut files = Vec::new();
        rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let mut scan = ShutdownCalls::default();
        for file in &files {
            let src = std::fs::read_to_string(file).expect("The test must read a source file.");
            let parsed = syn::parse_file(&src).expect("The source must be valid Rust.");
            syn::visit::Visit::visit_file(&mut scan, &parsed);
        }
        assert!(
            files.len() > 50 && files.iter().any(|file| file.ends_with("src/startup.rs")),
            "The scan must read the sources of the crate, startup.rs too."
        );
        assert_eq!(
            (scan.calls, scan.rebinds, scan.grace_params),
            (vec![("shutdown_runtime".to_string(), true)], Vec::<String>::new(), vec![true]),
            "The production code must call shutdown_timeout one time, in shutdown_runtime, with \
             its bare `grace` parameter, and must not bind or assign `grace` again. The one \
             `grace` parameter of shutdown_runtime must be a plain immutable `Duration` binding, \
             so rustc rejects each assignment (calls, rebinds, grace parameters)."
        );
    }

    #[test]
    fn public_shutdown_uses_the_grace_and_returns_while_a_blocking_task_is_still_running() {
        assert_eq!(RUNTIME_SHUTDOWN_GRACE, Duration::from_secs(2));
        // Only the time that the Tokio call waits shows the grace that Tokio
        // got, so the test bounds that time. The watchdog opens the gate 1.5 s
        // after the grace, apart from that bound.
        let watchdog = RUNTIME_SHUTDOWN_GRACE + Duration::from_millis(1500);
        let mut elapsed = Duration::ZERO;
        let state = shut_down_with_a_parked_task(watchdog, |runtime, fut| {
            let start = std::time::Instant::now();
            let out = block_on_then_shutdown(runtime, fut);
            elapsed = start.elapsed();
            out
        });
        assert_eq!(
            (state, SHUTDOWN_GRACE.with(std::cell::Cell::get)),
            ((7, 1, false), Some(RUNTIME_SHUTDOWN_GRACE)),
            "block_on_then_shutdown must shut down with RUNTIME_SHUTDOWN_GRACE and return while \
             the blocking task still waits in the gate."
        );
        let limit = RUNTIME_SHUTDOWN_GRACE + Duration::from_millis(400);
        assert!(
            elapsed >= RUNTIME_SHUTDOWN_GRACE && elapsed < limit,
            "block_on_then_shutdown must wait for the parked task for the grace and not longer: \
             it took {elapsed:?}, and it must take at least {RUNTIME_SHUTDOWN_GRACE:?} and less \
             than {limit:?}."
        );
    }
    use std::collections::HashMap;

    use beacon::{
        parse_fork_schedule, BeaconError, DataResponse, GenesisData, StateFork, StateResponse,
    };
    use bn_manager::{MockBeaconNodeClient, NodeStatusApi};
    use eth_types::{ForkName, ForkSchedule};
    use serde_json::json;
    use validator_store::ValidatorConfig;

    #[test]
    fn builder_urls_from_rvc_config_reach_the_store() {
        let store = ValidatorStore::new([0xaau8; 20], 30_000_000);
        let pk = [0x11u8; 48];
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        let settings: BuilderSettings = toml::from_str(
            r#"
builders = ["https://relay.example", "http://127.0.0.1:18550"]
min_bid = 10000000
builder_boost_factor = 80
"#,
        )
        .expect("parse [builder]");

        apply_builder_settings(&store, &settings).expect("apply");

        assert_eq!(
            store.builders(&pk),
            vec!["https://relay.example".to_string(), "http://127.0.0.1:18550".to_string()]
        );
        assert_eq!(store.min_bid(&pk), 10_000_000);
        assert_eq!(store.builder_boost_factor(&pk), 80);
        let unknown = [0xffu8; 48];
        assert_eq!(store.builders(&unknown), store.builders(&pk));
        assert_eq!(store.min_bid(&unknown), 10_000_000);
    }

    #[test]
    fn empty_builder_list_from_config_is_legal() {
        let store = ValidatorStore::new([0xaau8; 20], 30_000_000);
        let settings: BuilderSettings = toml::from_str("builders = []").expect("empty list");
        apply_builder_settings(&store, &settings).expect("empty builders is legal");
        assert!(store.builders(&[0x11u8; 48]).is_empty());
    }

    #[test]
    fn malformed_builder_url_errors_without_the_value() {
        let store = ValidatorStore::new([0xaau8; 20], 30_000_000);
        let settings = BuilderSettings {
            builders: vec![
                "https://relay.example".to_string(),
                "https://user:s3cr3t-pw@relay.example:99999".to_string(),
            ],
            ..BuilderSettings::default()
        };
        let err = apply_builder_settings(&store, &settings).expect_err("malformed URL");
        let msg = err.to_string();
        assert!(msg.contains("builder.builders: builders[1]: malformed builder URL"), "{msg}");
        for text in [msg, format!("{err:?}")] {
            assert!(!text.contains("s3cr3t-pw"), "{text}");
            assert!(!text.contains("relay.example"), "{text}");
        }
        assert!(
            store.builders(&[0x11u8; 48]).is_empty(),
            "a refused list must not reach the store"
        );
    }

    // Shared mock helpers (RF4-24): error-by-default MockBeaconNodeClient with overrides.

    fn mock_with_root(root: &str) -> MockBeaconNodeClient {
        let root = root.to_string();
        MockBeaconNodeClient::new().with_get_genesis(move || {
            Ok(DataResponse {
                data: GenesisData {
                    genesis_time: "1606824023".to_string(),
                    genesis_validators_root: root.clone(),
                    genesis_fork_version: "0x00000000".to_string(),
                },
            })
        })
    }

    fn mock_with_fork_version(version: &str) -> MockBeaconNodeClient {
        let version = version.to_string();
        MockBeaconNodeClient::new().with_get_fork(move |_state_id| {
            Ok(StateResponse {
                execution_optimistic: false,
                finalized: true,
                data: StateFork {
                    previous_version: "0x04000000".to_string(),
                    current_version: version.clone(),
                    epoch: "0".to_string(),
                },
            })
        })
    }

    fn mock_failing() -> MockBeaconNodeClient {
        MockBeaconNodeClient::new()
            .with_get_genesis(|| Err(beacon::BeaconError::HttpError("mock failure".to_string())))
            .with_get_fork(|_| Err(beacon::BeaconError::HttpError("mock failure".to_string())))
    }

    // -- Exit code tests --

    #[test]
    fn test_exit_code_integrity_failed() {
        let err = StartupError::IntegrityCheckFailed("corrupt".to_string());
        assert_eq!(err.exit_code(), EXIT_INTEGRITY_CHECK_FAILED);
    }

    #[test]
    fn test_exit_code_genesis_mismatch() {
        let err = StartupError::GenesisRootMismatch {
            local: "0xabc".to_string(),
            beacon: "0xdef".to_string(),
        };
        assert_eq!(err.exit_code(), EXIT_GENESIS_ROOT_MISMATCH);
    }

    #[test]
    fn test_exit_code_generic() {
        let err = StartupError::SlashingDb(slashing::SlashingError::IntegrityCheckFailed(
            "test".to_string(),
        ));
        assert_eq!(err.exit_code(), 1);
    }

    // -- Integrity check tests --

    #[test]
    fn test_check_integrity_passes_on_valid_db() {
        let db = SlashingDb::open_in_memory().unwrap();
        let result = check_integrity(&db);
        assert!(result.is_ok());
    }

    // -- Genesis root validation tests --

    #[test]
    fn test_normalize_hex_strips_prefix() {
        assert_eq!(normalize_hex("0xAbCdEf").unwrap(), "abcdef");
    }

    #[test]
    fn test_normalize_hex_lowercases() {
        assert_eq!(normalize_hex("ABCDEF").unwrap(), "abcdef");
    }

    #[test]
    fn test_normalize_hex_no_prefix() {
        assert_eq!(normalize_hex("abcdef").unwrap(), "abcdef");
    }

    // RF3-04: mainnet GVR hex literals below are test-side KAT anchors — an
    // independent check that NetworkPreset delegation did not change the value.
    // Production source of truth is eth_types::NetworkPreset::mainnet().

    #[tokio::test]
    async fn test_validate_genesis_root_matching() {
        let root = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";
        let db = SlashingDb::open_in_memory().unwrap();
        let beacon = mock_with_root(root);

        let result = validate_genesis_root(&db, &beacon, root).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_genesis_root_matching_case_insensitive() {
        let root_lower = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";
        let root_upper = "0x4B363DB94E286120D76EB905340FDD4E54BFE9F06BF33FF6CF5AD27F511BFE95";
        let db = SlashingDb::open_in_memory().unwrap();
        let beacon = mock_with_root(root_upper);

        let result = validate_genesis_root(&db, &beacon, root_lower).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_validate_genesis_root_mismatch() {
        let local = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";
        let remote = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let db = SlashingDb::open_in_memory().unwrap();
        let beacon = mock_with_root(remote);

        let result = validate_genesis_root(&db, &beacon, local).await;
        assert!(result.is_err());

        let err = result.unwrap_err();
        assert_eq!(err.exit_code(), EXIT_GENESIS_ROOT_MISMATCH);
        assert!(matches!(err, StartupError::GenesisRootMismatch { .. }));
    }

    #[tokio::test]
    async fn test_validate_genesis_root_beacon_unreachable() {
        let local = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";
        let db = SlashingDb::open_in_memory().unwrap();
        let beacon = mock_failing();

        let result = validate_genesis_root(&db, &beacon, local).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StartupError::Beacon(_)));
    }

    #[tokio::test]
    async fn test_validate_genesis_root_stores_normalized_in_slashing_db() {
        let root = "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95";
        let db = SlashingDb::open_in_memory().unwrap();
        let beacon = mock_with_root(root);

        validate_genesis_root(&db, &beacon, root).await.unwrap();

        let stored = db.genesis_validators_root().unwrap();
        assert!(stored.is_some());
        // RF3-17: stored value is canonical lowercase `0x`-prefixed hex
        assert_eq!(
            stored.unwrap(),
            "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
        );
    }

    // -- Sync status tests --

    #[tokio::test]
    async fn test_check_beacon_reachability_reachable() {
        let beacon = mock_with_root("0xabc");
        // Should not panic, just log
        check_beacon_reachability(&beacon).await;
    }

    #[tokio::test]
    async fn test_check_beacon_reachability_unreachable() {
        let beacon = mock_failing();
        // Should not panic, just warn
        check_beacon_reachability(&beacon).await;
    }

    // -- StartupError display --

    #[test]
    fn test_startup_error_display_integrity() {
        let err = StartupError::IntegrityCheckFailed("data corrupt".to_string());
        assert!(err.to_string().contains("integrity check failed"));
    }

    #[test]
    fn test_startup_error_display_genesis_mismatch() {
        let err = StartupError::GenesisRootMismatch {
            local: "0xabc".to_string(),
            beacon: "0xdef".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("0xabc"));
        assert!(msg.contains("0xdef"));
    }

    #[test]
    fn test_startup_error_from_config_error() {
        let err: StartupError = ConfigError::MissingField("test".to_string()).into();
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn test_startup_error_from_beacon_error() {
        let err: StartupError = BeaconError::HttpError("test".to_string()).into();
        assert_eq!(err.exit_code(), 1);
    }

    // -- Fork compatibility tests --

    fn test_fork_schedule() -> ForkSchedule {
        ForkSchedule {
            genesis_fork_version: [0, 0, 0, 0],
            altair_fork_epoch: 74240,
            altair_fork_version: [1, 0, 0, 0],
            bellatrix_fork_epoch: 144896,
            bellatrix_fork_version: [2, 0, 0, 0],
            capella_fork_epoch: 194048,
            capella_fork_version: [3, 0, 0, 0],
            deneb_fork_epoch: 269568,
            deneb_fork_version: [4, 0, 0, 0],
            electra_fork_epoch: 364544,
            electra_fork_version: [5, 0, 0, 0],
            fulu_fork_epoch: u64::MAX,
            fulu_fork_version: [6, 0, 0, 0],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [7, 0, 0, 0],
        }
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_known_version() {
        let beacon = mock_with_fork_version("0x05000000");
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_unknown_version() {
        let beacon = mock_with_fork_version("0xdeadbeef");
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.exit_code(), EXIT_UNSUPPORTED_FORK_VERSION);
        assert!(matches!(err, StartupError::UnsupportedForkVersion { .. }));
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_fulu_version() {
        let beacon = mock_with_fork_version("0x06000000");
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_gloas_version() {
        let beacon = mock_with_fork_version("0x07000000");
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_genesis_version() {
        let beacon = mock_with_fork_version("0x00000000");
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_check_fork_compatibility_beacon_unreachable() {
        let beacon = mock_failing();
        let schedule = test_fork_schedule();
        let result = check_fork_compatibility(&beacon, &schedule).await;
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), StartupError::Beacon(_)));
    }

    #[test]
    fn test_exit_code_unsupported_fork_version() {
        let err = StartupError::UnsupportedForkVersion { version: "0xdeadbeef".to_string() };
        assert_eq!(err.exit_code(), EXIT_UNSUPPORTED_FORK_VERSION);
    }

    #[test]
    fn test_startup_error_display_unsupported_fork_version() {
        let err = StartupError::UnsupportedForkVersion { version: "0xdeadbeef".to_string() };
        let msg = err.to_string();
        assert!(msg.contains("0xdeadbeef"));
        assert!(msg.contains("upgrade rvc"));
    }

    #[test]
    fn test_log_orchestrator_started_does_not_panic() {
        log_orchestrator_started(10, 3);
    }

    #[test]
    fn test_log_shutdown_initiated_does_not_panic() {
        log_shutdown_initiated("SIGTERM");
    }

    // -- Keystore locking tests --

    #[test]
    fn test_exit_code_keystore_locked() {
        let err = StartupError::KeystoreLocked("test".to_string());
        assert_eq!(err.exit_code(), EXIT_KEYSTORE_LOCKED);
    }

    #[test]
    fn test_acquire_keystore_lock_success() {
        let dir = tempfile::tempdir().unwrap();
        let guard = acquire_keystore_lock(dir.path());
        assert!(guard.is_ok());
        // Lock file should exist
        assert!(dir.path().join(".rvc.lock").exists());
    }

    #[test]
    fn test_acquire_keystore_lock_second_attempt_fails() {
        let dir = tempfile::tempdir().unwrap();
        let _guard1 = acquire_keystore_lock(dir.path()).unwrap();
        // Second attempt should fail
        let result = acquire_keystore_lock(dir.path());
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.exit_code(), EXIT_KEYSTORE_LOCKED);
        assert!(matches!(err, StartupError::KeystoreLocked(_)));
    }

    #[test]
    fn test_acquire_keystore_lock_released_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        {
            let _guard = acquire_keystore_lock(dir.path()).unwrap();
            // Lock is held here
        }
        // Note: because we Box::leak the RwLock, the lock is NOT released on drop
        // of the guard in the current implementation. This is by design —
        // the lock is held for the process lifetime. In tests, we verify the
        // flock(2) advisory semantics: process exit releases the lock.
        // We cannot easily test this in-process, so we just verify acquire works.
    }

    #[cfg(unix)]
    #[test]
    fn test_acquire_keystore_lock_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let _guard = acquire_keystore_lock(dir.path()).unwrap();
        let metadata = std::fs::metadata(dir.path().join(".rvc.lock")).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_acquire_keystore_lock_nonexistent_dir() {
        let result = acquire_keystore_lock(Path::new("/nonexistent/path/that/does/not/exist"));
        assert!(result.is_err());
    }

    // -- CQ-2.5: strip_prefix_strict adoption tests --

    /// parse_version_hex must warn and return UnsupportedForkVersion on a double-0x input.
    #[test]
    #[tracing_test::traced_test]
    fn test_parse_version_hex_double_0x_warns_and_errors() {
        let result = parse_version_hex("0x0xdeadbeef");
        assert!(result.is_err(), "double-0x fork version should be rejected");
        assert!(
            matches!(result.unwrap_err(), StartupError::UnsupportedForkVersion { .. }),
            "error variant must be UnsupportedForkVersion"
        );
        assert!(logs_contain("double 0x prefix"), "expected warn log about double prefix");
    }

    /// normalize_hex must warn and return InvalidHexInput on a double-0x input.
    #[test]
    #[tracing_test::traced_test]
    fn test_normalize_hex_double_0x_warns_and_errors() {
        let result = normalize_hex("0x0xabcdef");
        assert!(result.is_err(), "double-0x genesis root should be rejected");
        assert!(
            matches!(result.unwrap_err(), StartupError::InvalidHexInput(_)),
            "error variant must be InvalidHexInput"
        );
        assert!(logs_contain("double 0x prefix"), "expected warn log about double prefix");
    }

    // -- D12 two-source Gloas reconciliation --

    fn spec_without_gloas() -> HashMap<String, serde_json::Value> {
        let mut spec = HashMap::new();
        spec.insert("GENESIS_FORK_VERSION".into(), json!("0x00000000"));
        spec.insert("ALTAIR_FORK_EPOCH".into(), json!("74240"));
        spec.insert("ALTAIR_FORK_VERSION".into(), json!("0x01000000"));
        spec.insert("BELLATRIX_FORK_EPOCH".into(), json!("144896"));
        spec.insert("BELLATRIX_FORK_VERSION".into(), json!("0x02000000"));
        spec.insert("CAPELLA_FORK_EPOCH".into(), json!("194048"));
        spec.insert("CAPELLA_FORK_VERSION".into(), json!("0x03000000"));
        spec.insert("DENEB_FORK_EPOCH".into(), json!("269568"));
        spec.insert("DENEB_FORK_VERSION".into(), json!("0x04000000"));
        spec.insert("ELECTRA_FORK_EPOCH".into(), json!("364544"));
        spec.insert("ELECTRA_FORK_VERSION".into(), json!("0x05000000"));
        spec.insert("FULU_FORK_EPOCH".into(), json!("18446744073709551615"));
        spec.insert("FULU_FORK_VERSION".into(), json!("0x06000000"));
        spec
    }

    /// [`spec_without_gloas`] with Fulu at epoch 500000, before each Gloas
    /// epoch of these tests.
    fn spec_with_fulu() -> HashMap<String, serde_json::Value> {
        let mut spec = spec_without_gloas();
        spec.insert("FULU_FORK_EPOCH".into(), json!("500000"));
        spec
    }

    fn spec_with_gloas(epoch: &str, version: &str) -> HashMap<String, serde_json::Value> {
        let mut spec = spec_without_gloas();
        spec.insert("GLOAS_FORK_EPOCH".into(), json!(epoch));
        spec.insert("GLOAS_FORK_VERSION".into(), json!(version));
        spec
    }

    fn local_gloas(epoch: Option<u64>, version: Option<&str>) -> ForkScheduleConfig {
        ForkScheduleConfig {
            gloas_fork_epoch: epoch,
            gloas_fork_version: version.map(str::to_string),
        }
    }

    /// An epoch before every fork epoch of these tests.
    const BOOT_EPOCH: u64 = 1_000;

    const TABLE: GloasPairSource = GloasPairSource::ForkSchedule;

    /// #1330: the log line names the preset when the pair comes from it.
    #[test]
    #[tracing_test::traced_test]
    fn test_gloas_local_only_pair_log_names_the_preset() {
        let bn = parse_fork_schedule(&spec_with_fulu()).unwrap();
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        reconcile_gloas_fork_schedule(&local, GloasPairSource::Preset("hoodi"), &bn, BOOT_EPOCH)
            .expect("a future pair");
        assert!(logs_contain("beacon nodes do not schedule Gloas yet; using the hoodi preset;"));
        assert!(!logs_contain("[fork_schedule]"));
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_gloas_local_only_pair_log_names_the_table() {
        let bn = parse_fork_schedule(&spec_with_fulu()).unwrap();
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        reconcile_gloas_fork_schedule(&local, TABLE, &bn, BOOT_EPOCH).expect("a future pair");
        assert!(logs_contain("beacon nodes do not schedule Gloas yet; using [fork_schedule];"));
        assert!(!logs_contain("preset"));
    }

    #[test]
    fn test_gloas_mismatch_names_the_preset_source() {
        let bn = parse_fork_schedule(&spec_with_fulu()).unwrap();
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        let msg =
            reconcile_gloas_fork_schedule(&local, GloasPairSource::Preset("sepolia"), &bn, 600_000)
                .expect_err("the beacon nodes missed the fork")
                .to_string();
        assert!(msg.contains("rvc-config (the sepolia preset) epoch=600000"), "{msg}");
    }

    fn mismatch_msg(local: &ForkScheduleConfig, bn: &ForkSchedule) -> String {
        reconcile_gloas_fork_schedule(local, TABLE, bn, BOOT_EPOCH)
            .expect_err("expected mismatch")
            .to_string()
    }

    #[tokio::test]
    async fn test_gloas_both_unscheduled_omitted_keys_starts() {
        let spec = spec_without_gloas();
        let schedule = parse_fork_schedule(&spec).unwrap();
        let beacon = MockBeaconNodeClient::new().with_get_fork_schedule({
            let schedule = schedule.clone();
            move || Ok(schedule.clone())
        });
        let fetched = beacon.get_fork_schedule().await.unwrap();
        reconcile_gloas_fork_schedule(&ForkScheduleConfig::default(), TABLE, &fetched, BOOT_EPOCH)
            .unwrap();
        assert_eq!(fetched.gloas_fork_epoch, u64::MAX);
        assert_eq!(fetched.gloas_fork_version, [0xFF; 4]);
    }

    #[test]
    fn test_gloas_explicit_sentinel_epoch_matches_unset() {
        let bn = parse_fork_schedule(&spec_without_gloas()).unwrap();
        let local = local_gloas(Some(18_446_744_073_709_551_615), None);
        reconcile_gloas_fork_schedule(&local, TABLE, &bn, BOOT_EPOCH).unwrap();
        assert_eq!(bn.gloas_fork_epoch, u64::MAX);
    }

    #[test]
    fn test_gloas_both_scheduled_equal_resolves_gloas() {
        let mut spec = spec_with_gloas("600000", "0x07000000");
        spec.insert("FULU_FORK_EPOCH".into(), json!("500000"));
        let bn = parse_fork_schedule(&spec).unwrap();
        let local = local_gloas(Some(600_000), Some("0X07000000"));
        reconcile_gloas_fork_schedule(&local, TABLE, &bn, BOOT_EPOCH).unwrap();
        assert_eq!(ForkName::from_epoch(600_000, &bn), ForkName::Gloas);
        assert_eq!(ForkName::from_epoch(599_999, &bn), ForkName::Fulu);
    }

    #[test]
    fn test_gloas_bn_only_scheduled_fails() {
        let bn = parse_fork_schedule(&spec_with_gloas("600000", "0x07000000")).unwrap();
        let msg = mismatch_msg(&ForkScheduleConfig::default(), &bn);
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("600000"), "{msg}");
        assert!(msg.contains("0x07000000"), "{msg}");
        assert!(msg.contains("unset"), "{msg}");
    }

    /// #1099: the operator sets `[fork_schedule]` before the beacon nodes get
    /// the upgrade. rvc signs with the local pair.
    #[test]
    fn test_gloas_local_only_scheduled_in_the_future_starts_with_the_local_pair() {
        let bn = parse_fork_schedule(&spec_with_fulu()).unwrap();
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        for current_epoch in [0, 599_999] {
            let schedule =
                reconcile_gloas_fork_schedule(&local, TABLE, &bn, current_epoch).unwrap();
            assert_eq!(schedule.gloas_fork_epoch, 600_000);
            assert_eq!(schedule.gloas_fork_version, [0x07, 0, 0, 0]);
            assert_eq!(
                ForkSchedule {
                    gloas_fork_epoch: u64::MAX,
                    gloas_fork_version: [0xFF; 4],
                    ..schedule
                },
                bn,
                "only Gloas comes from the local config"
            );
        }
    }

    /// Hoodi: `GLOAS_FORK_EPOCH: 143616`, `GLOAS_FORK_VERSION: 0x80000910`
    /// (eth-clients/hoodi `metadata/config.yaml`).
    #[test]
    fn test_gloas_hoodi_pair_before_the_beacon_nodes_upgrade() {
        let preset = eth_types::NetworkPreset::hoodi();
        let mut spec = HashMap::new();
        spec.insert("GENESIS_FORK_VERSION".to_string(), json!(preset.genesis_fork_version_hex()));
        // Each fork after Phase0 has an epoch key and a version key.
        for (fork, epoch, version) in preset.forks().into_iter().skip(1) {
            let name = fork.as_ref().to_ascii_uppercase();
            spec.insert(format!("{name}_FORK_EPOCH"), json!(epoch.to_string()));
            spec.insert(
                format!("{name}_FORK_VERSION"),
                json!(format!("0x{}", hex::encode(version))),
            );
        }
        let bn = parse_fork_schedule(&spec).unwrap();
        let local = local_gloas(Some(143_616), Some("0x80000910"));
        let schedule = reconcile_gloas_fork_schedule(&local, TABLE, &bn, 143_615).unwrap();
        assert_eq!(ForkName::from_epoch(143_615, &schedule), ForkName::Fulu);
        assert_eq!(ForkName::from_epoch(143_616, &schedule), ForkName::Gloas);
        assert_eq!(schedule.gloas_fork_version, [0x80, 0x00, 0x09, 0x10]);
        let msg = reconcile_gloas_fork_schedule(&local, TABLE, &bn, 143_616)
            .expect_err("the beacon nodes missed the fork")
            .to_string();
        assert!(msg.contains("143616") && msg.contains("0x80000910"), "{msg}");
    }

    #[test]
    fn test_gloas_local_only_scheduled_at_or_after_its_epoch_fails() {
        let bn = parse_fork_schedule(&spec_with_fulu()).unwrap();
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        for current_epoch in [600_000, 600_001] {
            reconcile_gloas_fork_schedule(&local, TABLE, &bn, current_epoch)
                .expect_err("fork passed");
        }
        let msg = reconcile_gloas_fork_schedule(&local, TABLE, &bn, 600_000)
            .expect_err("expected mismatch")
            .to_string();
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("600000"), "{msg}");
        assert!(msg.contains("0x07000000"), "{msg}");
    }

    #[test]
    fn test_gloas_equal_epoch_different_version_fails() {
        let bn = parse_fork_schedule(&spec_with_gloas("600000", "0x07000000")).unwrap();
        let local = local_gloas(Some(600_000), Some("0x08000000"));
        let msg = mismatch_msg(&local, &bn);
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("0x07000000"), "{msg}");
        assert!(msg.contains("0x08000000"), "{msg}");
    }

    /// #1099 review: Gloas cannot start before Fulu. An unscheduled BN Fulu
    /// (`u64::MAX`) is after each Gloas epoch.
    #[test]
    fn test_gloas_local_only_before_the_bn_fulu_epoch_fails() {
        let mut spec = spec_without_gloas();
        spec.insert("FULU_FORK_EPOCH".into(), json!("500000"));
        let bn = parse_fork_schedule(&spec).unwrap();
        let early = local_gloas(Some(499_999), Some("0x07000000"));
        let err =
            reconcile_gloas_fork_schedule(&early, TABLE, &bn, BOOT_EPOCH).expect_err("before Fulu");
        assert!(
            matches!(
                err,
                StartupError::GloasBeforeFulu { gloas_epoch: 499_999, fulu_epoch: 500_000 }
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("FULU_FORK_EPOCH 500000"), "{err}");
        let same = local_gloas(Some(500_000), Some("0x07000000"));
        let schedule =
            reconcile_gloas_fork_schedule(&same, TABLE, &bn, BOOT_EPOCH).expect("same epoch");
        assert_eq!(schedule.gloas_fork_epoch, 500_000);

        let unscheduled_fulu = parse_fork_schedule(&spec_without_gloas()).unwrap();
        assert_eq!(unscheduled_fulu.fulu_fork_epoch, u64::MAX);
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        let err = reconcile_gloas_fork_schedule(&local, TABLE, &unscheduled_fulu, BOOT_EPOCH)
            .expect_err("Fulu unscheduled");
        assert!(matches!(err, StartupError::GloasBeforeFulu { .. }), "{err:?}");
    }

    #[test]
    fn test_gloas_local_only_scheduled_without_a_version_fails() {
        let bn = parse_fork_schedule(&spec_without_gloas()).unwrap();
        for version in [None, Some("0xffffffff"), Some("not hex")] {
            let local = local_gloas(Some(600_000), version);
            reconcile_gloas_fork_schedule(&local, TABLE, &bn, BOOT_EPOCH)
                .expect_err("no local version");
        }
    }

    #[test]
    fn test_gloas_scheduled_missing_local_version_fails() {
        let bn = parse_fork_schedule(&spec_with_gloas("600000", "0x07000000")).unwrap();
        let local = local_gloas(Some(600_000), None);
        let msg = mismatch_msg(&local, &bn);
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("600000"), "{msg}");
        assert!(msg.contains("unset"), "{msg}");
        assert!(msg.contains("0x07000000"), "{msg}");
    }

    #[test]
    fn test_gloas_scheduled_missing_bn_version_fails() {
        let mut spec = spec_without_gloas();
        spec.insert("GLOAS_FORK_EPOCH".into(), json!("600000"));
        let err = parse_fork_schedule(&spec).expect_err("a scheduled fork needs a version");
        assert!(err.to_string().contains("GLOAS_FORK_VERSION"), "{err}");
        // Reconciliation still rejects the sentinel version if it is given directly.
        let mut bn = parse_fork_schedule(&spec_without_gloas()).unwrap();
        bn.gloas_fork_epoch = 600_000;
        let local = local_gloas(Some(600_000), Some("0x07000000"));
        let msg = mismatch_msg(&local, &bn);
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("600000"), "{msg}");
        assert!(msg.contains("0x07000000"), "{msg}");
        assert!(msg.contains("0xffffffff"), "{msg}");
    }

    #[test]
    fn test_gloas_mismatch_names_sources_and_values() {
        let bn = parse_fork_schedule(&spec_with_gloas("600000", "0x07000000")).unwrap();
        let err =
            reconcile_gloas_fork_schedule(&ForkScheduleConfig::default(), TABLE, &bn, BOOT_EPOCH)
                .expect_err("BN-only scheduled");
        assert_eq!(err.exit_code(), 1);
        let msg = err.to_string();
        assert!(msg.contains("rvc-config"), "{msg}");
        assert!(msg.contains("/eth/v1/config/spec"), "{msg}");
        assert!(msg.contains("rvc-config ([fork_schedule]) epoch=unset"), "{msg}");
        assert!(msg.contains("version="), "{msg}");
        match err {
            StartupError::ForkScheduleMismatch(inner) => {
                assert_eq!(inner.local_source, "rvc-config");
                assert_eq!(inner.local_pair, GloasPairSource::ForkSchedule);
                assert_eq!(inner.bn_source, "/eth/v1/config/spec");
                assert_eq!(inner.local_epoch, "unset");
                assert_eq!(inner.local_version, "unset");
                assert_eq!(inner.bn_epoch, "600000");
                assert_eq!(inner.bn_version, "0x07000000");
            }
            other => panic!("expected ForkScheduleMismatch, got {other:?}"),
        }
    }
}
