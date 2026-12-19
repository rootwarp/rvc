//! cl-store's `[store]` table in `/etc/ethswarm/cl-store.toml` (svc-runtime's
//! [`Config::section`]):
//!
//! ```toml
//! [store]
//! store_dir = "/var/lib/ethswarm-chain/store"            # the store env cl-chain writes
//! columns_dir = "/var/lib/ethswarm-chain/columns"        # optional: the column env it writes
//! chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"  # optional, this default
//! chain_uid = 990                                        # the UID cl-chain runs as
//! ```
//!
//! An unknown key is refused. The two directories hold MDBX envs, which cl-store opens read-only
//! and never creates: one that is not there yet is opened when it appears ([`crate::recover`]).
//! They must differ, because MDBX refuses a second open of one env in one process. `store_dir`
//! has no default, because cl-chain's config has none for that env yet. Without `columns_dir`,
//! `GetDataColumnsByRange` answers `UNIMPLEMENTED`: cl-chain serves columns itself.
//!
//! The follower ([`crate::follow`]) reaches cl-chain's `EventsService` on `chain_socket` only if
//! its server runs as `chain_uid` (`ipc::uds::PeerCheckedConnector`), and cl-chain's method ACL
//! must give cl-store [`CHAIN_METHODS`](crate::follow::CHAIN_METHODS):
//!
//! ```toml
//! # cl-chain.toml
//! [callers]
//! cl-store = 995                                         # the UID cl-store runs as
//! [methods]
//! "/ethswarm.chain.v1.EventsService/Subscribe" = ["cl-api", "cl-store"]
//! ```

use std::path::PathBuf;

use serde::Deserialize;
use svc_runtime::Config;

/// cl-chain's socket unless `chain_socket` says otherwise.
pub const DEFAULT_CHAIN_SOCKET: &str = "/run/ethswarm/cl-chain/cl-chain.sock";

/// The `[store]` table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSettings {
    /// The directory of the store env (blocks, states, the stamp), absolute.
    pub store_dir: PathBuf,
    /// The directory of the column env, absolute and not `store_dir`. `None`: no column reads.
    #[serde(default)]
    pub columns_dir: Option<PathBuf>,
    /// cl-chain's socket, absolute.
    #[serde(default = "default_chain_socket")]
    pub chain_socket: PathBuf,
    /// The UID cl-chain's server must run as.
    pub chain_uid: u32,
}

fn default_chain_socket() -> PathBuf {
    PathBuf::from(DEFAULT_CHAIN_SOCKET)
}

/// Why the `[store]` table was refused.
#[derive(Debug, thiserror::Error)]
#[error("config: {0}")]
pub struct SettingsError(String);

impl StoreSettings {
    /// The `[store]` table of `config`.
    ///
    /// # Errors
    ///
    /// The table does not parse, has no `store_dir` or no `chain_uid`, has an unknown key or a
    /// relative path, or names one directory for both envs.
    pub fn load(config: &Config) -> Result<Self, SettingsError> {
        let settings: Self = config.section().map_err(|e| SettingsError(e.to_string()))?;
        for (key, path) in [
            ("store_dir", Some(&settings.store_dir)),
            ("columns_dir", settings.columns_dir.as_ref()),
            ("chain_socket", Some(&settings.chain_socket)),
        ] {
            if let Some(path) = path.filter(|path| !path.is_absolute()) {
                let path = path.display();
                return Err(SettingsError(format!(
                    "[store] {key} {path} is not an absolute path"
                )));
            }
        }
        if settings.columns_dir.as_ref() == Some(&settings.store_dir) {
            return Err(SettingsError(
                "[store] columns_dir is store_dir: one process cannot open one env twice".into(),
            ));
        }
        Ok(settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn config(store: &str) -> Config {
        let text = format!(
            "network = \"sepolia\"\nmetrics_port = 9106\n\
             [socket]\ngroup = 994\n\
             [callers]\ncl-api = 990\n\
             [methods]\n\"/ethswarm.store.v1.StoreService/GetBlock\" = [\"cl-api\"]\n{store}"
        );
        Config::from_toml("cl-store", &text, Path::new("cl-store.toml")).unwrap()
    }

    /// `[store]`: the store env's directory (`store_dir`, required), the column env's
    /// (`columns_dir`, optional), cl-chain's events socket (`chain_socket`, cl-chain's default
    /// socket unless set) and the UID its server must run as (`chain_uid`, required).
    #[test]
    fn store_table() {
        let least = "[store]\nstore_dir = \"/srv/store\"\nchain_uid = 990\n";
        assert_eq!(
            StoreSettings::load(&config(least)).unwrap(),
            StoreSettings {
                store_dir: "/srv/store".into(),
                columns_dir: None,
                chain_socket: DEFAULT_CHAIN_SOCKET.into(),
                chain_uid: 990,
            }
        );
        let full = "[store]\nstore_dir = \"/srv/store\"\ncolumns_dir = \"/srv/columns\"\n\
                    chain_socket = \"/run/x/chain.sock\"\nchain_uid = 7\n";
        assert_eq!(
            StoreSettings::load(&config(full)).unwrap(),
            StoreSettings {
                store_dir: "/srv/store".into(),
                columns_dir: Some("/srv/columns".into()),
                chain_socket: "/run/x/chain.sock".into(),
                chain_uid: 7,
            }
        );
    }

    /// Another service's config with a `[store]` table is refused.
    #[test]
    fn the_store_table_is_cl_stores_only() {
        let api = "network = \"sepolia\"\nmetrics_port = 9105\n[socket]\ngroup = 994\n\
                   [store]\nchain_uid = 990\n";
        let err = Config::from_toml("cl-api", api, Path::new("cl-api.toml")).unwrap_err();
        assert!(
            matches!(&err, svc_runtime::config::ConfigError::ForeignTable { table, service }
                if table == "store" && service == "cl-api"),
            "{err}"
        );
    }

    /// Each refusal names the key it is about: no table, a missing required key, an unknown
    /// key, a relative path, and one directory for both envs (MDBX refuses a second open of an
    /// env in one process, so one of the two would never open).
    #[test]
    fn a_refused_store_table_names_the_key() {
        let dir = "store_dir = \"/srv/store\"\n";
        for (table, key) in [
            (String::new(), "store_dir"),
            ("chain_uid = 1\n".into(), "store_dir"),
            (dir.into(), "chain_uid"),
            (
                format!("{dir}chain_uid = 1\nstore_dirr = \"/x\"\n"),
                "store_dirr",
            ),
            (
                format!("{dir}chain_uid = 1\nchain_socket = \"run/chain.sock\"\n"),
                "chain_socket",
            ),
            (
                "store_dir = \"srv/store\"\nchain_uid = 1\n".into(),
                "store_dir",
            ),
            (
                format!("{dir}columns_dir = \"columns\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
            (
                format!("{dir}columns_dir = \"/srv/./store/\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
        ] {
            let err = StoreSettings::load(&config(&format!("[store]\n{table}"))).unwrap_err();
            assert!(err.to_string().contains(key), "{table:?}: {err}");
        }
        assert!(StoreSettings::load(&config("")).is_err(), "no table");
    }
}
