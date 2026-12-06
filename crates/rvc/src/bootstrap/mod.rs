//! Validator-client bootstrap phases and composition root.
//!
//! Each phase is a free function that takes [`Config`](crate::config::Config) (and
//! explicit parameters) and returns a small named output struct. [`run`] composes
//! the phases, spawns the duty orchestrator on [`executor::TaskExecutor`], and
//! drains registered tasks on signal or panic (ARCH-2h).
//!
//! Phases never take `&mut BootstrapCtx`. A phase function returns `Result` and
//! writes no health status, so unit tests can exercise it without a metrics
//! server. The `health` module computes the readiness on each request.

mod beacon;
mod enablement;
pub mod executor;
mod health;
mod keys;
mod run;
mod services;
mod signer_probe;
mod slashing;
mod tasks;

pub use beacon::{connect_beacon, BeaconHandles};
pub use enablement::{wire_signing_enablement, EnablementHandles};
pub use executor::{ShutdownOutcome, ShutdownReason, ShutdownTier, TaskExecutor, TierBudget};
pub use keys::{load_signing_keys, LoadedKeys};
#[cfg(any(test, feature = "test-utils"))]
pub use run::run_with_slot_clock;
#[cfg(test)]
pub(crate) use run::{
    await_shutdown_and_drain_with_signal, drain_detection, keep_keystore_lock_on_detection,
    spawn_secret_provider_refresh, DetectionShutdown, ShutdownInputs,
};
pub use run::{run, RunOptions};
pub use services::{build_services, ServiceHandles};
pub use slashing::{open_slashing_db, KeystoreLockGuard, SlashingDbHandles};
pub use tasks::{
    bind_required_listeners, check_metrics_bind_gate, spawn_background_tasks,
    spawn_proposer_sync_monitor, spawn_sse_subscriber, spawn_sync_monitor, RequiredListeners,
    METRICS_ALLOW_NON_LOOPBACK_ENV, PROPOSER_SYNC_MONITOR_CANCEL_TASK_NAME,
    PROPOSER_SYNC_MONITOR_TASK_NAME, SSE_CANCEL_TASK_NAME, SSE_TASK_NAME,
    SYNC_MONITOR_CANCEL_TASK_NAME, SYNC_MONITOR_TASK_NAME,
};

use std::sync::Arc;

// `::slashing` is the external crate; submodule `slashing` would otherwise shadow it.
use ::slashing::SlashingDb;

use crate::config::ConfigError;
use crate::deletion_denylist::{DeletionDenylist, DeletionDenylistError};
use crate::keymanager_adapters::SpawnKeymanagerApiError;
use crate::startup::{StartupError, EXIT_CRITICAL_TASK_FAILED, EXIT_LISTENER_BIND};

/// Values produced by bootstrap phases and consumed by later ones.
///
/// # Invariant
///
/// Every field is populated by exactly one phase and never reassigned. Fields are
/// never an `Option<T>` used as a phase-ordering flag; optional values represent
/// genuine runtime configuration (for example, keystore locking disabled by the
/// operator).
///
/// # Growth rule
///
/// Each subsequent phase may add **at most three** named, doc-commented fields.
/// Prefer returning a small phase-output struct and moving it into this context
/// from `run()` rather than growing a god-blob of interdependent locals.
pub struct BootstrapCtx {
    /// Opened, integrity-checked slashing protection database
    /// (`open_slashing_db`).
    pub slashing_db: Arc<SlashingDb>,
    /// Exclusive keystore-dir lock. `None` only when `disable_keystore_locking`
    /// is set — not a phase-ordering flag.
    pub keystore_lock: Option<KeystoreLockGuard>,
    /// Persistent Keymanager deletion denylist (SEC-1b) (`open_slashing_db`).
    pub deletion_denylist: Arc<DeletionDenylist>,
}

impl BootstrapCtx {
    /// Seed the context from the first phase output.
    pub fn from_slashing_handles(handles: SlashingDbHandles) -> Self {
        Self {
            slashing_db: handles.db,
            keystore_lock: handles.keystore_lock,
            deletion_denylist: handles.denylist,
        }
    }
}

/// Errors from bootstrap phase functions and [`run`].
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Startup(#[from] StartupError),

    #[error(transparent)]
    Denylist(#[from] DeletionDenylistError),

    #[error(transparent)]
    Slashing(#[from] ::slashing::SlashingError),

    /// Validator index resolution failed while doppelganger detection is on.
    #[error("validator index resolution failed; doppelganger detection requires indices: {0}")]
    IndexResolution(String),

    #[error(transparent)]
    Keymanager(#[from] SpawnKeymanagerApiError),

    #[error(transparent)]
    MetricsBind(#[from] crypto::InsecureGateError),

    /// Invalid runtime configuration (e.g. slashed action string, gRPC address).
    #[error("{0}")]
    InvalidConfig(String),

    /// A required listener failed to bind. Names the listener and address.
    ///
    /// Distinct from [`Self::MetricsBind`], which is the non-loopback metrics
    /// config refusal and still exits 1.
    #[error("failed to bind {listener} listener at {addr}: {source}")]
    ListenerBind { listener: &'static str, addr: std::net::SocketAddr, source: std::io::Error },

    /// A registered task panicked. The executor drain has already finished.
    #[error("critical task '{task}' failed; process exiting")]
    CriticalTaskFailed { task: &'static str },

    /// Doppelganger detection requested a drain. Exit 12.
    #[error("doppelganger detected; process exiting")]
    DoppelgangerDetected,

    /// The orchestrator had no epoch boundary runner task to spawn.
    #[error(
        "duty orchestrator has no `{}` task to spawn",
        crate::orchestrator::epoch_boundary::TASK_NAME
    )]
    EpochBoundaryRunnerMissing,
}

impl BootstrapError {
    /// Process exit code for this failure (matches prior `run_validator` behavior).
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Startup(e) => e.exit_code(),
            Self::CriticalTaskFailed { .. } => EXIT_CRITICAL_TASK_FAILED,
            Self::ListenerBind { .. } => EXIT_LISTENER_BIND,
            Self::DoppelgangerDetected => crate::startup::EXIT_DOPPELGANGER_DETECTED,
            _ => 1,
        }
    }

    /// Whether this is a keystore lock contention / acquisition failure.
    pub fn is_keystore_locked(&self) -> bool {
        matches!(self, Self::Startup(StartupError::KeystoreLocked(_)))
    }

    /// The named process exit status of this failure (NFR-3). `None` when the
    /// failure has no named status: `main` then returns the error with the
    /// default status.
    ///
    /// # Examples
    ///
    /// ```
    /// use rvc::bootstrap::BootstrapError;
    ///
    /// assert_eq!(BootstrapError::DoppelgangerDetected.named_exit_code(), Some(12));
    /// assert_eq!(BootstrapError::InvalidConfig("x".into()).named_exit_code(), None);
    /// ```
    pub fn named_exit_code(&self) -> Option<i32> {
        let code = self.exit_code();
        (self.is_keystore_locked() || code != 1).then_some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::startup::{
        StartupError, EXIT_CRITICAL_TASK_FAILED, EXIT_GENESIS_ROOT_MISMATCH,
        EXIT_INTEGRITY_CHECK_FAILED, EXIT_KEYSTORE_LOCKED, EXIT_LISTENER_BIND,
        EXIT_UNSUPPORTED_FORK_VERSION,
    };

    /// ARCH-2i / NFR-3: BootstrapError maps each named startup failure to EXIT_*.
    #[test]
    fn test_bootstrap_error_exit_codes_map_startup_gates() {
        let cases: &[(BootstrapError, i32)] = &[
            (
                BootstrapError::Startup(StartupError::IntegrityCheckFailed("x".into())),
                EXIT_INTEGRITY_CHECK_FAILED,
            ),
            (
                BootstrapError::Startup(StartupError::GenesisRootMismatch {
                    local: "a".into(),
                    beacon: "b".into(),
                }),
                EXIT_GENESIS_ROOT_MISMATCH,
            ),
            (
                BootstrapError::Startup(StartupError::UnsupportedForkVersion {
                    version: "0xdead".into(),
                }),
                EXIT_UNSUPPORTED_FORK_VERSION,
            ),
            (
                BootstrapError::Startup(StartupError::KeystoreLocked("held".into())),
                EXIT_KEYSTORE_LOCKED,
            ),
            (
                BootstrapError::CriticalTaskFailed { task: "duty_orchestrator" },
                EXIT_CRITICAL_TASK_FAILED,
            ),
            (
                BootstrapError::ListenerBind {
                    listener: "metrics",
                    addr: "127.0.0.1:9".parse().expect("addr"),
                    source: std::io::Error::new(std::io::ErrorKind::AddrInUse, "in use"),
                },
                EXIT_LISTENER_BIND,
            ),
            (BootstrapError::EpochBoundaryRunnerMissing, 1),
        ];
        for (err, want) in cases {
            assert_eq!(err.exit_code(), *want, "exit_code for {err}");
        }
        let locked = BootstrapError::Startup(StartupError::KeystoreLocked("held".into()));
        assert!(locked.is_keystore_locked());
        assert!(!BootstrapError::InvalidConfig("x".into()).is_keystore_locked());
    }
}
