//! Keymanager API adapters bridging domain traits to VC runtime services.
//!
//! Split one file per adapter (RF6-26 / F6). Shared key-set notification lives in
//! [`notifier::KeyChangeNotifier`].

mod config;
mod doppelganger;
mod import_window;
mod kdf_budget;
mod keystore;
mod notifier;
mod remote_keys;
mod slashing;
mod spawn;
mod validator;
mod voluntary_exit;

#[cfg(test)]
mod tests;

/// `"<what> task <id> <kind>"` for a blocking task that did not finish, where
/// the kind is `cancelled` or `panicked`. The text of `err` can contain the
/// panic payload, thus it is not used.
fn task_failure(what: &str, err: &tokio::task::JoinError) -> String {
    let kind = if err.is_cancelled() { "cancelled" } else { "panicked" };
    format!("{what} task {} {kind}", err.id())
}

pub use config::ValidatorConfigManagerAdapter;
pub use doppelganger::{scan_and_rearm_gate, DoppelgangerDisabledMonitor, ForwardWindowMonitor};
pub use keystore::KeystoreManagerAdapter;
pub use notifier::KeyChangeNotifier;
pub use remote_keys::RemoteKeyManagerAdapter;
pub use slashing::SlashingProtectionAdapter;
pub use spawn::{
    build_keymanager_api, keymanager_bind_addr, spawn_keymanager_api, BuiltKeymanagerApi,
    DoppelgangerMonitorKind, KeymanagerApiDeps, SpawnKeymanagerApiError,
};
pub use validator::ValidatorManagerAdapter;
pub use voluntary_exit::VoluntaryExitManagerAdapter;

#[cfg(test)]
pub(crate) use kdf_budget::KdfBudgetConfig;
