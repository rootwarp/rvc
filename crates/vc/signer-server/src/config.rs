use std::path::{Path, PathBuf};

use clap::Parser;
use observability::toml_error::classify_document_message;
use rvc_config::ForkScheduleConfig;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::proto::signer_v2::partial_sign_typed_duty_request::Duty as TypedDuty;

// ── Built-in defaults (single source of truth for merge + docs) ──────────────

/// Default gRPC listen address (loopback).
pub const DEFAULT_LISTEN_ADDRESS: &str = "127.0.0.1:50052";

/// Default HTTP Remote Signing API listen address: **loopback** on the
/// Web3Signer port 9000.
///
/// Secure-by-default: the address is passed verbatim to `TcpListener::bind`
/// (there is no host normalization), so the default must be a concrete bindable
/// host. Loopback works out of the box for a same-host validator client and
/// fails safe (not exposed) for a remote one — an operator with a remote VC must
/// consciously set a routable **private-network** address behind a firewall, and
/// must never bind a public interface (see `docs/web3signer-http-api.md`).
pub const DEFAULT_HTTP_LISTEN_ADDRESS: &str = "127.0.0.1:9000";

/// Default HTTP TLS mode: mutual TLS (the recommended posture, FR-29).
pub const DEFAULT_HTTP_TLS_MODE: &str = "mtls";

/// Default keystore hot-reload interval (seconds).
pub const DEFAULT_RELOAD_INTERVAL_SECS: u64 = 30;

/// Default DVT per-peer RPC timeout (milliseconds).
pub const DEFAULT_DVT_TIMEOUT_MS: u64 = 2000;

/// Default Prometheus metrics listen address.
pub const DEFAULT_METRICS_ADDRESS: &str = "127.0.0.1:9101";

/// Default network name for builder-registration genesis fork version.
pub const DEFAULT_NETWORK: &str = "mainnet";

/// Default console log format token.
pub const DEFAULT_LOG_FORMAT: &str = "pretty";

// ── Signing backend ──────────────────────────────────────────────────────────

/// Signing backend type.
///
/// Kept as an enum end-to-end (CLI → TOML → [`ResolvedConfig`] → `server::build_backend`)
/// so selection is exhaustively matched at compile time. `Display` / [`Self::as_str`]
/// exist only for metric labels, audit logs, and operator-facing text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// Local keystore-based signing
    #[default]
    Basic,
    /// Distributed Validator Technology (DVT) signing
    #[cfg(feature = "dvt")]
    Dvt,
}

impl Backend {
    /// Stable wire/label string for metrics and audit logs (`"basic"` / `"dvt"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            #[cfg(feature = "dvt")]
            Self::Dvt => "dvt",
        }
    }
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── TOML config surface ──────────────────────────────────────────────────────

/// The top level accepts unknown keys, because operators can give `rvc-signer` the file of `rvc`.
#[derive(Debug, Default, Deserialize)]
pub struct SignerConfig {
    pub signer: Option<SignerSection>,
    /// Same `[fork_schedule]` table as the VC. Unset = Gloas unscheduled
    /// (`u64::MAX` sentinel). FU-33 uses `gloas_fork_epoch` from here — not a
    /// second `[signer]` knob — so a shared operator file cannot leave the
    /// remote-signer DB lenient.
    #[serde(default)]
    pub fork_schedule: ForkScheduleConfig,
}

/// TLS posture for the HTTP Remote Signing API listener (FR-28/FR-29, ADR-004).
///
/// In both modes the server presents a certificate and the CA stays required;
/// only the *client*-auth requirement differs. Server authentication is never
/// weakened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpTlsMode {
    /// Mutual TLS: client cert required and verified against the configured CA.
    /// Recommended/default posture (Lighthouse).
    Mtls,
    /// Server-TLS-only: server presents a cert; client cert is optional/absent.
    /// Required for Prysm. Only the client-auth requirement is relaxed (opt-in).
    ServerTlsOnly,
}

impl HttpTlsMode {
    /// Parse from the config/CLI string. Accepts `"mtls"` and
    /// `"server-tls-only"`; any other value is a hard resolve error (no silent
    /// fallback).
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "mtls" => Ok(Self::Mtls),
            "server-tls-only" => Ok(Self::ServerTlsOnly),
            // The value is not in the error: the error is logged.
            _ => Err("invalid [signer.http] tls_mode or --http-tls-mode: expected \"mtls\" or \"server-tls-only\""
                .to_string()),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerSection {
    pub listen_address: Option<String>,
    pub keystore_dir: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    /// Removed in v0.7.0 and without effect. Accepted so that an old file still starts.
    pub password_dir: Option<serde::de::IgnoredAny>,
    pub backend: Option<Backend>,
    pub dry_run: Option<bool>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_ca_cert: Option<PathBuf>,
    pub reload_interval_secs: Option<u64>,
    /// ISSUE-4.6 / L-6: keystore hot-reload is opt-in. When unset (or false)
    /// the reloader is not spawned regardless of `reload_interval_secs`.
    pub enable_hot_reload: Option<bool>,
    /// Network name for builder-registration genesis fork version
    /// (`mainnet` / `hoodi` / `holesky` / `sepolia`). Default `mainnet`.
    pub network: Option<String>,
    /// Chain of the slashing database, as `0x` hex. Default: the root of `network`, if set.
    pub genesis_validators_root: Option<String>,
    pub dvt: Option<DvtConfig>,
    /// Opt-in Web3Signer HTTP API listener block (FR-25/27/28/30). Absent =
    /// HTTP disabled; gRPC stays default-on.
    pub http: Option<HttpSection>,
    /// Max slashing-DB reserve checks per COMMIT (`[signer] group_commit_batch_size`).
    pub group_commit_batch_size: Option<usize>,
    /// Milliseconds to wait for a group-commit batch to fill
    /// (`[signer] group_commit_wait_to_fill_ms`).
    pub group_commit_wait_to_fill_ms: Option<u64>,
}

/// Opt-in `[signer.http]` config block for the Web3Signer HTTP API.
///
/// Parsed/resolved only in this phase — the listener is wired in Phase 3. The
/// HTTP TLS material is independent of the gRPC listener's (FR-30), so gRPC can
/// run mTLS while HTTP runs server-TLS-only.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    /// Enable the HTTP API. Default `false` (opt-in, FR-27).
    pub enabled: Option<bool>,
    /// Listen address. Default `127.0.0.1:9000` (FR-25); set an explicit
    /// private-network address for a remote validator client.
    pub listen_address: Option<String>,
    /// `"mtls"` (default) or `"server-tls-only"` (FR-28/29).
    pub tls_mode: Option<String>,
    /// Server cert / key / client CA — independent of the gRPC TLS material.
    /// The CA is required in both modes (the requirement is enforced in Phase 3;
    /// here the path is only resolved).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_ca_cert: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DvtConfig {
    pub peers: Option<Vec<String>>,
    pub threshold: Option<u64>,
    pub index: Option<u64>,
    pub timeout_ms: Option<u64>,
    /// Use the key share of this node for voluntary exits. Default `false`.
    pub allow_voluntary_exits: Option<bool>,
    /// Fee recipients (0x hex) for builder registrations and proposer preferences. Default: none.
    pub allow_fee_recipients: Option<Vec<String>>,
}

/// Duties that need the decision of a threshold of DVT operators. Default: refused.
#[derive(Debug, Clone, Default)]
pub struct DvtAllowedDuties {
    pub voluntary_exits: bool,
    pub fee_recipients: Vec<[u8; 20]>,
}

impl DvtAllowedDuties {
    /// The error names the setting that refuses `duty`.
    pub fn check(&self, duty: &TypedDuty) -> Result<(), &'static str> {
        let fee_recipient = match duty {
            TypedDuty::VoluntaryExit(_) if self.voluntary_exits => return Ok(()),
            TypedDuty::VoluntaryExit(_) => {
                return Err("a voluntary exit needs allow_voluntary_exits in [signer.dvt]");
            }
            TypedDuty::BuilderRegistration(d) => &d.fee_recipient,
            TypedDuty::ProposerPreferences(d) => &d.fee_recipient,
            TypedDuty::RandaoEpoch(_)
            | TypedDuty::SyncSelection(_)
            | TypedDuty::AggregationSlot(_) => return Ok(()),
        };
        if self.fee_recipients.iter().any(|allowed| allowed[..] == fee_recipient[..]) {
            Ok(())
        } else {
            Err("the fee recipient is not in allow_fee_recipients of [signer.dvt]")
        }
    }
}

// ── Resolved runtime config ──────────────────────────────────────────────────

#[derive(Debug)]
pub struct ResolvedConfig {
    pub listen_address: String,
    pub keystore_dir: PathBuf,
    pub password_file: Option<PathBuf>,
    pub backend: Backend,
    pub dry_run: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_ca_cert: Option<PathBuf>,
    pub reload_interval_secs: u64,
    /// ISSUE-4.6 / L-6: hot-reload is opt-in. The reloader is only spawned
    /// when this is `true` AND `reload_interval_secs > 0`.
    pub enable_hot_reload: bool,
    pub dvt_peers: Vec<String>,
    pub dvt_threshold: Option<u64>,
    pub dvt_index: Option<u64>,
    pub dvt_timeout_ms: u64,
    pub dvt_allowed_duties: DvtAllowedDuties,
    /// Web3Signer HTTP API (opt-in; default off). gRPC is unaffected by these.
    pub http_enabled: bool,
    pub http_listen_address: String,
    pub http_tls_mode: HttpTlsMode,
    pub http_tls_cert: Option<PathBuf>,
    pub http_tls_key: Option<PathBuf>,
    pub http_tls_ca_cert: Option<PathBuf>,
    /// Network genesis fork version for builder registration (from NetworkPreset).
    pub genesis_fork_version: [u8; 4],
    /// The only chain that the slashing database accepts. `None` = the operator named no chain.
    pub genesis_validators_root: Option<eth_types::Root>,

    // ── Serve-runtime fields ─────────────────────────────────────────────────
    /// Allow starting without TLS (`--insecure`).
    pub insecure: bool,
    /// Data directory for signer state (default: parent of keystore_dir).
    pub data_dir: Option<PathBuf>,
    /// Disable slashing protection (also requires `RVC_ALLOW_INSECURE=true`).
    pub disable_slashing_protection: bool,
    /// Allow creating a fresh empty slashing DB when the path is missing.
    pub init_slashing_db: bool,
    /// Max slashing-DB reserve checks per COMMIT. `None` = default 50.
    pub group_commit_batch_size: Option<usize>,
    /// Milliseconds to wait for a group-commit batch to fill. `None` = default 1.
    pub group_commit_wait_to_fill_ms: Option<u64>,
    /// Gloas fork epoch for the FU-33 `None==None` leniency gate.
    /// `u64::MAX` is the unscheduled sentinel.
    pub gloas_fork_epoch: u64,
    /// Prometheus metrics listen address.
    pub metrics_address: String,
    /// Opt-in SIGHUP log-level reload (owned by `main` / `init_logging`).
    pub enable_log_reload: bool,
    /// Optional primary client-CN allow-list path (SEC-4).
    pub allowed_client_cns: Option<PathBuf>,
    /// DVT allow-list TOML path (required when backend=dvt).
    #[cfg(feature = "dvt")]
    pub dvt_allowed_peers: Option<PathBuf>,
}

// ── CLI args (serve subcommand) ──────────────────────────────────────────────

/// Arguments for `rvc-signer serve`.
///
/// Fields that previously carried clap `default_value` / `default_value_t` are
/// now `Option<T>` (or plain `bool` with `SetTrue` for pure opt-in flags) so
/// "not passed" is representable. Built-in defaults live only in
/// [`merge_with_cli`] / the `DEFAULT_*` constants — never inferred by comparing
/// a filled clap default against a magic string.
///
/// Precedence: **explicit CLI > config file > built-in default**. An operator
/// who passes `--listen-address 127.0.0.1:50052` (the built-in default value)
/// still wins over a config-file override.
#[derive(Parser, Debug, Clone, Default)]
pub struct ServeArgs {
    /// Path to config.toml file
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// gRPC listen address (host:port) [default: 127.0.0.1:50052]
    #[arg(long)]
    pub listen_address: Option<String>,

    /// Path to the keystore directory
    #[arg(long)]
    pub keystore_dir: Option<PathBuf>,

    /// Path to a single password file used for all keystores
    #[arg(long)]
    pub password_file: Option<PathBuf>,

    /// Path to the TLS certificate file (PEM)
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// Path to the TLS private key file (PEM)
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Path to the TLS CA certificate file for client authentication (PEM)
    #[arg(long)]
    pub tls_ca_cert: Option<PathBuf>,

    /// Enable the Web3Signer HTTP Remote Signing API (opt-in; gRPC stays on).
    /// Parsed/resolved only for now; the listener is wired in a later phase.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub http_enabled: bool,

    /// HTTP Remote Signing API listen address (host:port) [default: 127.0.0.1:9000]
    #[arg(long)]
    pub http_listen_address: Option<String>,

    /// HTTP API TLS mode: "mtls" (default) or "server-tls-only"
    #[arg(long)]
    pub http_tls_mode: Option<String>,

    /// HTTP API server certificate (PEM). Independent of the gRPC TLS material.
    #[arg(long)]
    pub http_tls_cert: Option<PathBuf>,

    /// HTTP API server private key (PEM). Independent of the gRPC TLS material.
    #[arg(long)]
    pub http_tls_key: Option<PathBuf>,

    /// HTTP API client CA certificate (PEM). Required in both TLS modes.
    #[arg(long)]
    pub http_tls_ca_cert: Option<PathBuf>,

    /// Validate configuration and exit without starting the server
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Allow starting without TLS (NOT recommended for production)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub insecure: bool,

    /// Data directory for signer state (default: parent of keystore_dir).
    /// The slashing protection DB is stored here as signer-slashing.db.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// Disable slashing protection (UNSAFE).
    /// Requires ALSO setting RVC_ALLOW_INSECURE=true in the environment.
    /// Both checks are required to prevent accidental opt-out.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub disable_slashing_protection: bool,

    /// Allow creating a fresh empty signer slashing DB when the path is missing
    /// (SEC-3). DANGEROUS on a previously-active signer: the new DB has zero
    /// signing history and can enable double-signing / slashing. Use only for
    /// genuine first-time deployments. A 0-byte or corrupt DB is always a hard
    /// error regardless of this flag.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub init_slashing_db: bool,

    /// Max slashing-DB reserve checks per COMMIT [default: 50].
    #[arg(long)]
    pub slashing_group_commit_batch_size: Option<usize>,

    /// Milliseconds to wait for a group-commit batch to fill [default: 1]. 0 = no wait.
    #[arg(long)]
    pub slashing_group_commit_wait_to_fill_ms: Option<u64>,

    /// Signing backend to use [default: basic]
    #[arg(long, value_enum)]
    pub backend: Option<Backend>,

    /// Prometheus metrics listen address (host:port) [default: 127.0.0.1:9101]
    #[arg(long)]
    pub metrics_address: Option<String>,

    /// Enable keystore hot-reload (ISSUE-4.6 / L-6).
    ///
    /// Disabled by default. When enabled, the signer periodically rescans
    /// `keystore_dir` and reconciles the loaded set with files on disk —
    /// a key-injection vector if the directory is writable by anyone other
    /// than the signer UID. Requires the directory to be 0o700 and owned
    /// by the signer UID at every reload pass; otherwise the reload is
    /// skipped with a warn log.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub enable_hot_reload: bool,

    /// Keystore hot-reload interval in seconds (only honoured when
    /// `--enable-hot-reload` is set) [default: 30]
    #[arg(long)]
    pub reload_interval: Option<u64>,

    /// Enable runtime log-level reload on SIGHUP (opt-in; issue 5.4).
    ///
    /// When set, sending `SIGHUP` to the process re-reads `RUST_LOG` and swaps
    /// the active log filter in place — raising or lowering verbosity without a
    /// restart. Disabled by default so the steady-state log path is unchanged;
    /// the always-on reload *layer* is free on the disabled hot path either way.
    /// Distinct from `--enable-hot-reload` (which reloads keystores, not logs).
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub enable_log_reload: bool,

    /// Console log output format: `pretty` (default, human-readable) or `json`
    /// (one structured object per event, for log-aggregation backends). Also
    /// settable via the `RVC_LOG_FORMAT` env var; an explicit flag wins. Identical
    /// to `bin/rvc`'s `--log-format` (issue 5.5); console-only (rvc-signer wires no
    /// file appender, see ADR-004 / OPERATOR_GUIDE §7).
    #[arg(long)]
    pub log_format: Option<String>,

    /// Comma-separated list of DVT peer addresses (host:port)
    #[cfg(feature = "dvt")]
    #[arg(long, value_delimiter = ',')]
    pub dvt_peers: Vec<String>,

    /// DVT threshold for signature reconstruction
    #[cfg(feature = "dvt")]
    #[arg(long)]
    pub dvt_threshold: Option<u64>,

    /// This node's DVT share index
    #[cfg(feature = "dvt")]
    #[arg(long)]
    pub dvt_index: Option<u64>,

    /// DVT per-peer RPC timeout in milliseconds [default: 2000]
    #[cfg(feature = "dvt")]
    #[arg(long)]
    pub dvt_timeout: Option<u64>,

    /// Path to the DVT allow-list TOML file (required when backend=dvt).
    /// Format: `[[peer]]` entries with peer_cn and share_index.
    #[cfg(feature = "dvt")]
    #[arg(long)]
    pub dvt_allowed_peers: Option<PathBuf>,

    /// Path to the primary (non-DVT) client-CN allow-list TOML (SEC-4).
    ///
    /// Optional. When set, only listed mTLS Common Names may invoke signing
    /// RPCs on the primary `SignerService`. Format:
    ///
    /// ```toml
    /// [[client]]
    /// client_cn = "validator-client-1.local"
    /// ```
    ///
    /// When unset, a startup warning is logged and any CA-issued client cert is
    /// accepted (backward compatible). mTLS remains mandatory either way.
    #[arg(long)]
    pub allowed_client_cns: Option<PathBuf>,

    /// Network name for builder-registration genesis fork version
    /// (`mainnet`, `hoodi`, `holesky`, `sepolia`) [default: mainnet].
    /// Both gRPC and HTTP use this single source so identical registrations
    /// produce identical signatures across transports.
    #[arg(long)]
    pub network: Option<String>,

    /// Genesis validators root of the chain that this signer signs for (0x hex).
    /// The signer stores it and then refuses each duty for another chain.
    /// [default: the root of `--network`, if that is set]
    #[arg(long)]
    pub genesis_validators_root: Option<String>,
}

// ── Load / merge ─────────────────────────────────────────────────────────────

pub fn load_config(path: &Path) -> Result<SignerConfig, Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config file {}: {}", path.display(), e))?;
    let config: SignerConfig =
        toml::from_str(&content).map_err(|e| parse_error_without_value(&e, &content))?;
    let mut password_dir =
        config.signer.as_ref().is_some_and(|signer| signer.password_dir.is_some());
    for key in misplaced_keys(&content) {
        let section = match key.as_str() {
            "password_dir" => {
                password_dir = true;
                continue;
            }
            "dvt" => "[signer.dvt]",
            "http" => "[signer.http]",
            _ => "[signer]",
        };
        tracing::warn!(
            key = %key,
            section,
            "rvc-signer ignores this key at the top level of the configuration file. \
             If it is for rvc-signer, move it to the section"
        );
    }
    if password_dir {
        tracing::warn!("password_dir has no effect. Use password_file in [signer]");
    }
    Ok(config)
}

/// The error is logged, and a value or a source line can hold a secret.
fn parse_error_without_value(err: &toml::de::Error, content: &str) -> String {
    let classified = classify_document_message(err.message(), err.span(), Some(content));
    // The text of an unknown key has no line.
    let line = match (&classified.unknown_key, classified.line) {
        (Some(_), Some(line)) => format!(" at line {line}"),
        _ => String::new(),
    };
    format!("failed to parse config: {classified}{line}")
}

/// Keys of `[signer]` that are at the top level of the file.
fn misplaced_keys(content: &str) -> Vec<String> {
    let top: toml::Table = toml::from_str(content).unwrap_or_default();
    top.into_iter().map(|(key, _)| key).filter(|key| is_signer_key(key)).collect()
}

fn is_signer_key(key: &str) -> bool {
    // serde refuses an unknown key before it reads the value, so the value can be of any type.
    let probe = toml::Table::from_iter([(key.to_string(), toml::Value::Boolean(false))]);
    match SignerSection::deserialize(toml::Value::Table(probe)) {
        Ok(_) => true,
        Err(e) => !e.message().starts_with("unknown field"),
    }
}

/// Load the config file (if any) and merge with CLI args.
///
/// Precedence: explicit CLI (`Some` / flag set) > file > built-in default.
pub fn resolve_config(args: &ServeArgs) -> Result<ResolvedConfig, Box<dyn std::error::Error>> {
    let file_config =
        if let Some(ref path) = args.config { load_config(path)? } else { SignerConfig::default() };
    merge_with_cli(file_config, args)
}

/// Merge file config with CLI args into a fully-resolved runtime config.
///
/// An explicitly-passed CLI value **always wins**, even when it equals the
/// built-in default (fixes the previous "value equals default ⇒ not passed"
/// heuristic).
pub fn merge_with_cli(
    config: SignerConfig,
    cli: &ServeArgs,
) -> Result<ResolvedConfig, Box<dyn std::error::Error>> {
    let section = config.signer.unwrap_or_default();
    let dvt = section.dvt.unwrap_or_default();

    let listen_address = cli
        .listen_address
        .clone()
        .or(section.listen_address)
        .unwrap_or_else(|| DEFAULT_LISTEN_ADDRESS.to_string());

    let keystore_dir = cli.keystore_dir.clone().or(section.keystore_dir).ok_or(
        "keystore_dir is required (set via --keystore-dir or config [signer].keystore_dir)",
    )?;

    let password_file = cli.password_file.clone().or(section.password_file);

    let backend = cli.backend.or(section.backend).unwrap_or(Backend::Basic);

    // Opt-in flags: CLI SetTrue OR TOML true (cannot cleanly pass explicit false).
    let dry_run = cli.dry_run || section.dry_run.unwrap_or(false);

    let tls_cert = cli.tls_cert.clone().or(section.tls_cert);
    let tls_key = cli.tls_key.clone().or(section.tls_key);
    let tls_ca_cert = cli.tls_ca_cert.clone().or(section.tls_ca_cert);

    let reload_interval_secs = cli
        .reload_interval
        .or(section.reload_interval_secs)
        .unwrap_or(DEFAULT_RELOAD_INTERVAL_SECS);

    // ISSUE-4.6 / L-6: hot-reload opt-in. CLI flag OR TOML true.
    let enable_hot_reload = cli.enable_hot_reload || section.enable_hot_reload.unwrap_or(false);

    #[cfg(feature = "dvt")]
    let dvt_peers = if !cli.dvt_peers.is_empty() {
        cli.dvt_peers.clone()
    } else {
        dvt.peers.unwrap_or_default()
    };
    #[cfg(not(feature = "dvt"))]
    let dvt_peers = dvt.peers.unwrap_or_default();

    #[cfg(feature = "dvt")]
    let dvt_threshold = cli.dvt_threshold.or(dvt.threshold);
    #[cfg(not(feature = "dvt"))]
    let dvt_threshold = dvt.threshold;

    #[cfg(feature = "dvt")]
    let dvt_index = cli.dvt_index.or(dvt.index);
    #[cfg(not(feature = "dvt"))]
    let dvt_index = dvt.index;

    #[cfg(feature = "dvt")]
    let dvt_timeout_ms = cli.dvt_timeout.or(dvt.timeout_ms).unwrap_or(DEFAULT_DVT_TIMEOUT_MS);
    #[cfg(not(feature = "dvt"))]
    let dvt_timeout_ms = dvt.timeout_ms.unwrap_or(DEFAULT_DVT_TIMEOUT_MS);

    let mut dvt_allowed_duties = DvtAllowedDuties {
        voluntary_exits: dvt.allow_voluntary_exits.unwrap_or(false),
        fee_recipients: Vec::new(),
    };
    for (entry, value) in (1..).zip(dvt.allow_fee_recipients.unwrap_or_default()) {
        let mut address = [0u8; 20];
        hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(&value), &mut address).map_err(
            |_| format!("invalid allow_fee_recipients entry {entry}: expected 20 bytes of hex"),
        )?;
        dvt_allowed_duties.fee_recipients.push(address);
    }

    // --- Web3Signer HTTP API (opt-in; FR-25/27/28/30). ---
    let http = section.http.unwrap_or_default();

    // Opt-in: CLI flag OR TOML `enabled = true` (mirrors `enable_hot_reload`).
    let http_enabled = cli.http_enabled || http.enabled.unwrap_or(false);

    let http_listen_address = cli
        .http_listen_address
        .clone()
        .or(http.listen_address)
        .unwrap_or_else(|| DEFAULT_HTTP_LISTEN_ADDRESS.to_string());

    // CLI > TOML > default; the resolved string is then parsed into the enum,
    // so an invalid value is a hard error rather than a silent fallback.
    let http_tls_mode_str = cli
        .http_tls_mode
        .clone()
        .or(http.tls_mode)
        .unwrap_or_else(|| DEFAULT_HTTP_TLS_MODE.to_string());
    let http_tls_mode = HttpTlsMode::parse(&http_tls_mode_str)?;

    // Independent of the gRPC TLS material (FR-30) — do not alias the gRPC paths.
    let http_tls_cert = cli.http_tls_cert.clone().or(http.tls_cert);
    let http_tls_key = cli.http_tls_key.clone().or(http.tls_key);
    let http_tls_ca_cert = cli.http_tls_ca_cert.clone().or(http.tls_ca_cert);

    // Network genesis for builder registration: CLI > TOML > mainnet.
    let network = cli.network.clone().or(section.network);
    let network_name = network.as_deref().unwrap_or(DEFAULT_NETWORK);
    let genesis_fork_version = resolve_network_genesis_fork_version(network_name)?;
    let genesis_validators_root = resolve_genesis_validators_root(
        network.as_deref(),
        cli.genesis_validators_root.as_deref().or(section.genesis_validators_root.as_deref()),
    )?;
    if network.is_none() {
        // #1330: the Gloas epoch of the slashing DB comes from the network preset.
        if let Some(name) = genesis_validators_root.as_ref().and_then(named_testnet_of_root) {
            return Err(unset_network_error(name).into());
        }
        tracing::warn!(
            "no network is set; rvc-signer assumes mainnet. A Hoodi or Sepolia signer must set \
             --network or [signer] network, so that its slashing database follows the Gloas fork"
        );
    }
    // #1330: the Gloas pair of the network preset fills an empty `[fork_schedule]`, as in rvc.
    let (fork_schedule, _) = config
        .fork_schedule
        .with_preset_gloas(gloas_preset(network.as_deref(), genesis_validators_root.as_ref()))?;

    Ok(ResolvedConfig {
        listen_address,
        keystore_dir,
        password_file,
        backend,
        dry_run,
        tls_cert,
        tls_key,
        tls_ca_cert,
        reload_interval_secs,
        enable_hot_reload,
        dvt_peers,
        dvt_threshold,
        dvt_index,
        dvt_timeout_ms,
        dvt_allowed_duties,
        http_enabled,
        http_listen_address,
        http_tls_mode,
        http_tls_cert,
        http_tls_key,
        http_tls_ca_cert,
        genesis_fork_version,
        genesis_validators_root,
        insecure: cli.insecure,
        data_dir: cli.data_dir.clone(),
        disable_slashing_protection: cli.disable_slashing_protection,
        init_slashing_db: cli.init_slashing_db,
        group_commit_batch_size: cli
            .slashing_group_commit_batch_size
            .or(section.group_commit_batch_size),
        group_commit_wait_to_fill_ms: cli
            .slashing_group_commit_wait_to_fill_ms
            .or(section.group_commit_wait_to_fill_ms),
        gloas_fork_epoch: fork_schedule.gloas_fork_epoch.unwrap_or(u64::MAX),
        metrics_address: cli
            .metrics_address
            .clone()
            .unwrap_or_else(|| DEFAULT_METRICS_ADDRESS.to_string()),
        enable_log_reload: cli.enable_log_reload,
        allowed_client_cns: cli.allowed_client_cns.clone(),
        #[cfg(feature = "dvt")]
        dvt_allowed_peers: cli.dvt_allowed_peers.clone(),
    })
}

/// Map a network name onto [`eth_types::NetworkPreset`] genesis fork version.
///
/// The error does not contain `name`, because it is logged.
pub fn resolve_network_genesis_fork_version(
    name: &str,
) -> Result<[u8; 4], Box<dyn std::error::Error>> {
    eth_types::network_from_name(name)
        .map(|p| p.genesis_fork_version)
        .ok_or_else(|| "unknown network: expected mainnet, hoodi, holesky, or sepolia".into())
}

/// The preset whose Gloas pair the slashing database uses.
///
/// Without a network, mainnet applies only to the mainnet root or to no root.
/// A custom chain has no preset: it uses its own `[fork_schedule]`.
fn gloas_preset(
    network: Option<&str>,
    root: Option<&eth_types::Root>,
) -> Option<&'static eth_types::NetworkPreset> {
    match network {
        Some(name) => eth_types::network_from_name(name),
        None => eth_types::network_from_name(DEFAULT_NETWORK)
            .filter(|mainnet| root.is_none_or(|root| *root == mainnet.genesis_validators_root)),
    }
}

/// The named networks other than mainnet.
pub(crate) fn named_testnets() -> impl Iterator<Item = &'static eth_types::NetworkPreset> {
    eth_types::network_presets().iter().filter(|preset| preset.name != DEFAULT_NETWORK)
}

/// The named network other than mainnet whose genesis validators root is `root`.
pub(crate) fn named_testnet_of_root(root: &eth_types::Root) -> Option<&'static str> {
    named_testnets()
        .find(|preset| preset.genesis_validators_root == *root)
        .map(|preset| preset.name)
}

/// The error for a chain of a named testnet when no network is set.
pub(crate) fn unset_network_error(name: &str) -> String {
    format!(
        "the genesis validators root is the {name} root, but no network is set: set \
         --network {name} or [signer] network = \"{name}\", so that the slashing database \
         follows the Gloas fork of {name}"
    )
}

/// The chain that the operator named. The default network is not a decision of the operator.
fn resolve_genesis_validators_root(
    network: Option<&str>,
    root: Option<&str>,
) -> Result<Option<eth_types::Root>, Box<dyn std::error::Error>> {
    let preset = network.and_then(eth_types::network_from_name).map(|p| p.genesis_validators_root);
    let Some(root) = root else { return Ok(preset) };
    let root = eth_types::canonical::gvr_hex::parse_gvr_hex(root)
        .map_err(|e| format!("invalid genesis_validators_root: {e}"))?;
    if root == [0; 32] {
        return Err("genesis_validators_root must not be all zeros".into());
    }
    if preset.is_some_and(|preset| preset != root) {
        return Err("genesis_validators_root does not match the configured network".into());
    }
    Ok(Some(root))
}

/// Load the shared keystore password for `serve`.
///
/// Requires `--password-file` / `signer.password_file`. A missing source is a
/// hard startup error (RF1-10): the previous empty-string fallback deferred
/// failure into confusing per-keystore decrypt errors.
pub fn load_serve_password(
    resolved: &ResolvedConfig,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let Some(ref file) = resolved.password_file else {
        return Err(
            "password source is required: set --password-file or [signer].password_file".into()
        );
    };
    read_password_file(file)
        .map_err(|e| format!("failed to read password file {}: {}", file.display(), e).into())
}

/// Reads a signer password file and removes its trailing `\n` characters.
///
/// The password is kept only in [`Zeroizing`] buffers, see
/// [`crypto::read_password_file`].
pub fn read_password_file(path: &Path) -> std::io::Result<Zeroizing<String>> {
    crypto::read_password_file(path, |text| text.trim_end_matches('\n'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_toml(content: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f
    }

    /// Empty CLI args (= nothing passed): all Options None, flags false.
    fn empty_cli() -> ServeArgs {
        ServeArgs::default()
    }

    fn cli_with_keystore(dir: &str) -> ServeArgs {
        ServeArgs { keystore_dir: Some(PathBuf::from(dir)), ..empty_cli() }
    }

    // --- load_config tests ---

    #[test]
    fn test_load_config_full() {
        let f = write_toml(
            r#"
[signer]
listen_address = "0.0.0.0:9000"
keystore_dir = "/data/keystores"
password_file = "/data/password.txt"
backend = "basic"
tls_cert = "/tls/cert.pem"
tls_key = "/tls/key.pem"
tls_ca_cert = "/tls/ca.pem"

[signer.dvt]
peers = ["peer1:50052", "peer2:50052"]
threshold = 2
index = 0
timeout_ms = 5000
"#,
        );

        let cfg = load_config(f.path()).unwrap();
        let s = cfg.signer.unwrap();
        assert_eq!(s.listen_address.unwrap(), "0.0.0.0:9000");
        assert_eq!(s.keystore_dir.unwrap(), PathBuf::from("/data/keystores"));
        assert_eq!(s.password_file.unwrap(), PathBuf::from("/data/password.txt"));
        assert_eq!(s.backend.unwrap(), Backend::Basic);
        assert_eq!(s.tls_cert.unwrap(), PathBuf::from("/tls/cert.pem"));
        assert_eq!(s.tls_key.unwrap(), PathBuf::from("/tls/key.pem"));
        assert_eq!(s.tls_ca_cert.unwrap(), PathBuf::from("/tls/ca.pem"));

        let dvt = s.dvt.unwrap();
        assert_eq!(dvt.peers.unwrap(), vec!["peer1:50052", "peer2:50052"]);
        assert_eq!(dvt.threshold.unwrap(), 2);
        assert_eq!(dvt.index.unwrap(), 0);
        assert_eq!(dvt.timeout_ms.unwrap(), 5000);
    }

    #[test]
    fn test_load_config_partial() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/data/keystores"
"#,
        );

        let cfg = load_config(f.path()).unwrap();
        let s = cfg.signer.unwrap();
        assert_eq!(s.keystore_dir.unwrap(), PathBuf::from("/data/keystores"));
        assert!(s.listen_address.is_none());
        assert!(s.backend.is_none());
        assert!(s.dvt.is_none());
    }

    #[test]
    fn test_load_config_empty_file() {
        let f = write_toml("");
        let cfg = load_config(f.path()).unwrap();
        assert!(cfg.signer.is_none());
    }

    #[test]
    fn test_load_config_nonexistent_file() {
        let result = load_config(Path::new("/nonexistent/config.toml"));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("failed to read config file"));
    }

    #[test]
    fn test_load_config_invalid_toml() {
        let f = write_toml("[invalid toml!!! =");
        let result = load_config(f.path());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("failed to parse config"));
    }

    #[test]
    fn test_load_config_refuses_an_unknown_key_in_each_signer_section() {
        for section in ["signer", "signer.dvt", "signer.http"] {
            let f = write_toml(&format!("# file\n[{section}]\nno_such_key = \"s3cret\"\n"));
            let err = load_config(f.path()).unwrap_err().to_string();
            assert!(err.contains("unknown key `no_such_key` at line 3"), "{section}: {err}");
            assert!(
                !err.contains("s3cret"),
                "{section}: the value must not be in the error: {err}"
            );
        }
    }

    /// `rvc-signer` logs this error, and a value can be a secret in the wrong place.
    #[test]
    fn test_load_config_error_does_not_contain_the_value() {
        for (content, expected) in [
            ("[signer]\ndry_run = \"s3cret\"\n", "invalid type: expected a boolean at line 2"),
            ("[signer]\nbackend = \"s3cret\"\n", "unknown variant: expected "),
            ("[signer]\nreload_interval_secs = -73567\n", "invalid value: expected u64 at line 2"),
            ("signer = \"s3cret\"\n", "invalid type: expected struct SignerSection at line 1"),
            ("[signer]\nlisten_address = s3cret\n", "at line 2"),
        ] {
            let err = load_config(write_toml(content).path()).unwrap_err().to_string();
            assert!(err.contains(expected), "{content}: {err}");
            assert!(!err.contains("s3cret") && !err.contains("73567"), "{content}: {err}");
        }
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_load_config_warns_that_password_dir_has_no_effect() {
        for content in [
            "[signer]\npassword_dir = \"/old\"\n",
            "password_dir = \"/old\"\n[signer]\nkeystore_dir = \"/ks\"\n",
        ] {
            load_config(write_toml(content).path()).expect("an old file still starts");
        }
        logs_assert(|lines| {
            let count = |text: &str| lines.iter().filter(|line| line.contains(text)).count();
            match (count("password_dir has no effect"), count("move it to the section")) {
                (2, 0) => Ok(()),
                other => Err(format!("{other:?}: {lines:#?}")),
            }
        });
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_load_config_warns_for_a_signer_key_at_the_top_level() {
        let content = r#"
genesis_validators_root = "0x01"
beacon_url = "http://localhost:5052"

[http]
enabled = true

[slashing]
group_commit_batch_size = 50

[fork_schedule]
gloas_fork_epoch = 100

[signer]
keystore_dir = "/ks"
"#;
        assert_eq!(misplaced_keys(content), ["genesis_validators_root", "http"]);

        load_config(write_toml(content).path()).expect("a misplaced key does not stop the start");
        assert!(logs_contain("rvc-signer ignores this key at the top level"));
        assert!(logs_contain("[signer.http]"));
    }

    /// Operators can give `rvc-signer` the file of `rvc`.
    #[test]
    fn test_load_config_accepts_the_example_file_of_rvc() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../config.example.toml");
        load_config(Path::new(path)).expect("the file of rvc");
    }

    #[test]
    fn test_load_config_dvt_section_only() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"

[signer.dvt]
threshold = 3
index = 1
"#,
        );

        let cfg = load_config(f.path()).unwrap();
        let dvt = cfg.signer.unwrap().dvt.unwrap();
        assert_eq!(dvt.threshold.unwrap(), 3);
        assert_eq!(dvt.index.unwrap(), 1);
        assert!(dvt.peers.is_none());
        assert!(dvt.timeout_ms.is_none());
    }

    // --- merge_with_cli tests ---

    #[test]
    fn test_merge_defaults_only() {
        let cli = cli_with_keystore("/cli/keystores");
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert_eq!(resolved.listen_address, DEFAULT_LISTEN_ADDRESS);
        assert_eq!(resolved.keystore_dir, PathBuf::from("/cli/keystores"));
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.dvt_timeout_ms, DEFAULT_DVT_TIMEOUT_MS);
        assert!(resolved.dvt_peers.is_empty());
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::mainnet().genesis_fork_version
        );
    }

    #[test]
    fn test_network_toml_holesky_when_cli_default() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                network: Some("holesky".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::holesky().genesis_fork_version
        );
    }

    #[test]
    fn test_network_cli_overrides_toml() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                network: Some("mainnet".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let cli = ServeArgs {
            keystore_dir: Some(PathBuf::from("/ks")),
            network: Some("sepolia".to_string()),
            ..empty_cli()
        };
        let resolved = merge_with_cli(config, &cli).unwrap();
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::sepolia().genesis_fork_version
        );
    }

    #[test]
    fn test_genesis_validators_root_needs_an_operator_decision() {
        let resolve = |network: Option<&str>, root: Option<&str>| {
            let config = SignerConfig {
                signer: Some(SignerSection {
                    keystore_dir: Some(PathBuf::from("/ks")),
                    network: network.map(String::from),
                    genesis_validators_root: root.map(String::from),
                    ..Default::default()
                }),
                ..Default::default()
            };
            merge_with_cli(config, &empty_cli())
                .map(|resolved| resolved.genesis_validators_root)
                .map_err(|e| e.to_string())
        };
        let hoodi = eth_types::NetworkPreset::hoodi().genesis_validators_root;
        let devnet = format!("0x{}", "ab".repeat(32));

        assert_eq!(resolve(None, None), Ok(None));
        assert_eq!(resolve(Some("hoodi"), None), Ok(Some(hoodi)));
        assert_eq!(resolve(None, Some(devnet.as_str())), Ok(Some([0xab; 32])));
        assert!(resolve(Some("hoodi"), Some(devnet.as_str())).unwrap_err().contains("network"));
        assert!(resolve(None, Some("0x00")).unwrap_err().contains("invalid"));
        assert!(resolve(None, Some("00".repeat(32).as_str())).unwrap_err().contains("zeros"));
    }

    #[test]
    fn test_genesis_validators_root_cli_overrides_toml() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                genesis_validators_root: Some("ab".repeat(32)),
                ..Default::default()
            }),
            ..Default::default()
        };
        let cli = ServeArgs {
            genesis_validators_root: Some("cd".repeat(32)),
            ..cli_with_keystore("/ks")
        };
        let resolved = merge_with_cli(config, &cli).unwrap();
        assert_eq!(resolved.genesis_validators_root, Some([0xcd; 32]));
    }

    #[test]
    fn test_network_unknown_is_hard_error() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                network: Some("not-a-network".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = merge_with_cli(config, &empty_cli()).unwrap_err().to_string();
        assert!(err.contains("unknown network"), "error: {err}");
    }

    /// `rvc-signer` logs these errors, and a value can be a secret in the wrong place.
    #[test]
    fn test_resolve_errors_do_not_contain_the_value() {
        let secret = || Some("s3cret".to_string());
        let file = |signer: SignerSection| SignerConfig {
            signer: Some(SignerSection { keystore_dir: Some(PathBuf::from("/ks")), ..signer }),
            ..Default::default()
        };
        let http = HttpSection { tls_mode: secret(), ..Default::default() };
        let dvt = DvtConfig {
            allow_fee_recipients: Some(vec!["ab".repeat(20), "s3cret".to_string()]),
            ..Default::default()
        };
        for (config, cli, expected) in [
            (
                file(SignerSection { network: secret(), ..Default::default() }),
                empty_cli(),
                "unknown network: expected mainnet, hoodi, holesky, or sepolia",
            ),
            (
                SignerConfig::default(),
                ServeArgs { network: secret(), ..cli_with_keystore("/ks") },
                "unknown network: expected mainnet, hoodi, holesky, or sepolia",
            ),
            (
                file(SignerSection { http: Some(http), ..Default::default() }),
                empty_cli(),
                "invalid [signer.http] tls_mode or --http-tls-mode: expected \"mtls\" or \"server-tls-only\"",
            ),
            (
                SignerConfig::default(),
                ServeArgs { http_tls_mode: secret(), ..cli_with_keystore("/ks") },
                "invalid [signer.http] tls_mode or --http-tls-mode: expected \"mtls\" or \"server-tls-only\"",
            ),
            (
                file(SignerSection { dvt: Some(dvt), ..Default::default() }),
                empty_cli(),
                "invalid allow_fee_recipients entry 2: expected 20 bytes of hex",
            ),
        ] {
            assert_eq!(merge_with_cli(config, &cli).unwrap_err().to_string(), expected);
        }
    }

    #[test]
    fn test_resolve_network_genesis_fork_version_table() {
        assert_eq!(
            resolve_network_genesis_fork_version("mainnet").unwrap(),
            eth_types::NetworkPreset::mainnet().genesis_fork_version
        );
        assert_eq!(
            resolve_network_genesis_fork_version("hoodi").unwrap(),
            eth_types::NetworkPreset::hoodi().genesis_fork_version
        );
        assert_eq!(
            resolve_network_genesis_fork_version("holesky").unwrap(),
            eth_types::NetworkPreset::holesky().genesis_fork_version
        );
        assert_eq!(
            resolve_network_genesis_fork_version("sepolia").unwrap(),
            eth_types::NetworkPreset::sepolia().genesis_fork_version
        );
        assert!(resolve_network_genesis_fork_version("goerli").is_err());
    }

    #[test]
    fn test_merge_config_values_used_when_cli_unset() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                listen_address: Some("0.0.0.0:9000".to_string()),
                keystore_dir: Some(PathBuf::from("/config/ks")),
                password_file: Some(PathBuf::from("/config/pw.txt")),
                #[cfg(feature = "dvt")]
                backend: Some(Backend::Dvt),
                #[cfg(not(feature = "dvt"))]
                backend: Some(Backend::Basic),
                tls_cert: Some(PathBuf::from("/config/cert.pem")),
                dvt: Some(DvtConfig {
                    peers: Some(vec!["p1:5000".to_string()]),
                    threshold: Some(2),
                    index: Some(1),
                    timeout_ms: Some(3000),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let resolved = merge_with_cli(config, &empty_cli()).unwrap();

        assert_eq!(resolved.listen_address, "0.0.0.0:9000");
        assert_eq!(resolved.keystore_dir, PathBuf::from("/config/ks"));
        assert_eq!(resolved.password_file.unwrap(), PathBuf::from("/config/pw.txt"));
        #[cfg(feature = "dvt")]
        assert_eq!(resolved.backend, Backend::Dvt);
        #[cfg(not(feature = "dvt"))]
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.tls_cert.unwrap(), PathBuf::from("/config/cert.pem"));
        assert_eq!(resolved.dvt_peers, vec!["p1:5000"]);
        assert_eq!(resolved.dvt_threshold.unwrap(), 2);
        assert_eq!(resolved.dvt_index.unwrap(), 1);
        assert_eq!(resolved.dvt_timeout_ms, 3000);
    }

    #[test]
    fn test_merge_cli_overrides_config() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                listen_address: Some("0.0.0.0:9000".to_string()),
                keystore_dir: Some(PathBuf::from("/config/ks")),
                #[cfg(feature = "dvt")]
                backend: Some(Backend::Dvt),
                #[cfg(not(feature = "dvt"))]
                backend: Some(Backend::Basic),
                dvt: Some(DvtConfig {
                    peers: Some(vec!["config-peer:5000".to_string()]),
                    threshold: Some(2),
                    index: Some(1),
                    timeout_ms: Some(3000),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let cli = ServeArgs {
            listen_address: Some("10.0.0.1:8080".to_string()),
            keystore_dir: Some(PathBuf::from("/cli/ks")),
            password_file: Some(PathBuf::from("/cli/pw.txt")),
            backend: Some(Backend::Basic),
            tls_cert: Some(PathBuf::from("/cli/cert.pem")),
            #[cfg(feature = "dvt")]
            dvt_peers: vec!["cli-peer:6000".to_string()],
            #[cfg(feature = "dvt")]
            dvt_threshold: Some(3),
            #[cfg(feature = "dvt")]
            dvt_index: Some(0),
            #[cfg(feature = "dvt")]
            dvt_timeout: Some(5000),
            ..empty_cli()
        };

        let resolved = merge_with_cli(config, &cli).unwrap();

        assert_eq!(resolved.listen_address, "10.0.0.1:8080");
        assert_eq!(resolved.keystore_dir, PathBuf::from("/cli/ks"));
        assert_eq!(resolved.password_file.unwrap(), PathBuf::from("/cli/pw.txt"));
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.tls_cert.unwrap(), PathBuf::from("/cli/cert.pem"));
        #[cfg(feature = "dvt")]
        {
            assert_eq!(resolved.dvt_peers, vec!["cli-peer:6000"]);
            assert_eq!(resolved.dvt_threshold.unwrap(), 3);
            assert_eq!(resolved.dvt_index.unwrap(), 0);
            assert_eq!(resolved.dvt_timeout_ms, 5000);
        }
    }

    #[test]
    fn test_load_config_dry_run() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"
dry_run = true
"#,
        );

        let cfg = load_config(f.path()).unwrap();
        let s = cfg.signer.unwrap();
        assert_eq!(s.dry_run, Some(true));
    }

    #[test]
    fn test_merge_dry_run_from_config() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                dry_run: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };

        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert!(resolved.dry_run);
    }

    #[test]
    fn test_merge_dry_run_cli_overrides_config() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                dry_run: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };

        let cli = ServeArgs { dry_run: true, ..empty_cli() };
        let resolved = merge_with_cli(config, &cli).unwrap();
        assert!(resolved.dry_run);
    }

    #[test]
    fn test_merge_dry_run_defaults_false() {
        let cli = cli_with_keystore("/ks");
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert!(!resolved.dry_run);
    }

    #[test]
    fn test_merge_missing_keystore_dir_errors() {
        let result = merge_with_cli(SignerConfig::default(), &empty_cli());

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("keystore_dir is required"));
    }

    // RF1-10: deleted `test_merge_password_dir_from_config` and
    // `test_merge_cli_password_dir_overrides_config` (plumbing for removed field).

    #[test]
    fn test_missing_password_source_is_startup_error() {
        let cli = cli_with_keystore("/ks");
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert!(resolved.password_file.is_none());

        let err = load_serve_password(&resolved).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("--password-file") || msg.contains("password_file"),
            "error should name --password-file; got: {msg}"
        );
        assert!(
            msg.contains("password source is required"),
            "error should be explicit about missing source; got: {msg}"
        );
    }

    #[test]
    fn test_password_file_still_resolves() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b"s3cret\n").unwrap();
        let path = f.path().to_path_buf();

        let cli = ServeArgs {
            keystore_dir: Some(PathBuf::from("/ks")),
            password_file: Some(path),
            ..empty_cli()
        };
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        let password = load_serve_password(&resolved).unwrap();
        // Trailing newline is trimmed (same behavior as pre-RF1-10).
        assert_eq!(password.as_str(), "s3cret");
    }

    #[test]
    fn test_read_password_file_removes_only_trailing_newlines() {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(b" s3cret\r\n\n").unwrap();

        let password = read_password_file(f.path()).unwrap();

        assert_eq!(password.as_str(), " s3cret\r");
    }

    #[test]
    fn test_unreadable_password_file_error_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing-password");
        let cli = ServeArgs {
            keystore_dir: Some(PathBuf::from("/ks")),
            password_file: Some(path.clone()),
            ..empty_cli()
        };
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();

        let err = load_serve_password(&resolved).unwrap_err();

        assert!(
            err.to_string()
                .starts_with(&format!("failed to read password file {}: ", path.display())),
            "got: {err}"
        );
    }

    #[test]
    fn test_config_with_legacy_password_dir_key() {
        // A stale `password_dir` key must not break load, and must not be
        // treated as a password source.
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"
password_dir = "/legacy/pwdir"
"#,
        );
        let cfg = load_config(f.path()).unwrap();
        let section = cfg.signer.as_ref().unwrap();
        assert_eq!(section.keystore_dir.as_ref().unwrap(), &PathBuf::from("/ks"));
        assert!(section.password_file.is_none());

        let resolved = merge_with_cli(cfg, &empty_cli()).unwrap();
        assert!(resolved.password_file.is_none());
        let err = load_serve_password(&resolved).unwrap_err();
        assert!(
            err.to_string().contains("password source is required"),
            "legacy password_dir must not satisfy the password source"
        );
    }

    // --- [signer.http] config surface (Issue 1.3, FR-25/27/28/30) ---

    #[test]
    fn test_load_http_section_full() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"

[signer.http]
enabled = true
listen_address = "0.0.0.0:9000"
tls_mode = "server-tls-only"
tls_cert = "/http/cert.pem"
tls_key = "/http/key.pem"
tls_ca_cert = "/http/ca.pem"
"#,
        );
        let cfg = load_config(f.path()).unwrap();
        let http = cfg.signer.unwrap().http.unwrap();
        assert_eq!(http.enabled, Some(true));
        assert_eq!(http.listen_address.unwrap(), "0.0.0.0:9000");
        assert_eq!(http.tls_mode.unwrap(), "server-tls-only");
        assert_eq!(http.tls_cert.unwrap(), PathBuf::from("/http/cert.pem"));
        assert_eq!(http.tls_key.unwrap(), PathBuf::from("/http/key.pem"));
        assert_eq!(http.tls_ca_cert.unwrap(), PathBuf::from("/http/ca.pem"));
    }

    #[test]
    fn test_http_defaults_when_block_absent() {
        // No [signer.http]: HTTP disabled, default address/mode, gRPC untouched.
        let cli = cli_with_keystore("/ks");
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert!(!resolved.http_enabled);
        assert_eq!(resolved.http_listen_address, DEFAULT_HTTP_LISTEN_ADDRESS);
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::Mtls);
        assert!(resolved.http_tls_cert.is_none());
        assert!(resolved.http_tls_key.is_none());
        assert!(resolved.http_tls_ca_cert.is_none());
        // gRPC-side resolution unchanged by the absent HTTP block.
        assert_eq!(resolved.listen_address, DEFAULT_LISTEN_ADDRESS);
        assert_eq!(resolved.backend, Backend::Basic);
    }

    #[test]
    fn test_http_resolved_from_file() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                http: Some(HttpSection {
                    enabled: Some(true),
                    listen_address: Some("0.0.0.0:9000".to_string()),
                    tls_mode: Some("server-tls-only".to_string()),
                    tls_cert: Some(PathBuf::from("/http/cert.pem")),
                    tls_key: Some(PathBuf::from("/http/key.pem")),
                    tls_ca_cert: Some(PathBuf::from("/http/ca.pem")),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert!(resolved.http_enabled);
        assert_eq!(resolved.http_listen_address, "0.0.0.0:9000");
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::ServerTlsOnly);
        assert_eq!(resolved.http_tls_cert.unwrap(), PathBuf::from("/http/cert.pem"));
        assert_eq!(resolved.http_tls_key.unwrap(), PathBuf::from("/http/key.pem"));
        assert_eq!(resolved.http_tls_ca_cert.unwrap(), PathBuf::from("/http/ca.pem"));
    }

    #[test]
    fn test_http_cli_overrides_file() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                http: Some(HttpSection {
                    enabled: Some(false),
                    listen_address: Some("0.0.0.0:9000".to_string()),
                    tls_mode: Some("mtls".to_string()),
                    tls_cert: Some(PathBuf::from("/file/cert.pem")),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let cli = ServeArgs {
            keystore_dir: Some(PathBuf::from("/ks")),
            http_enabled: true,
            http_listen_address: Some("127.0.0.1:7000".to_string()),
            http_tls_mode: Some("server-tls-only".to_string()),
            http_tls_cert: Some(PathBuf::from("/cli/cert.pem")),
            ..empty_cli()
        };
        let resolved = merge_with_cli(config, &cli).unwrap();
        assert!(resolved.http_enabled); // CLI flag OR file → enabled
        assert_eq!(resolved.http_listen_address, "127.0.0.1:7000");
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::ServerTlsOnly);
        assert_eq!(resolved.http_tls_cert.unwrap(), PathBuf::from("/cli/cert.pem"));
    }

    #[test]
    fn test_http_invalid_tls_mode_is_hard_error() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                http: Some(HttpSection {
                    tls_mode: Some("none".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = merge_with_cli(config, &empty_cli()).unwrap_err().to_string();
        assert!(err.contains("tls_mode"), "error must name the offending field: {err}");
    }

    #[test]
    fn test_http_default_mode_is_mtls_when_enabled_without_mode() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                http: Some(HttpSection { enabled: Some(true), ..Default::default() }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert!(resolved.http_enabled);
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::Mtls);
        assert_eq!(resolved.http_listen_address, DEFAULT_HTTP_LISTEN_ADDRESS);
    }

    // ── RF5-23: Option-CLI precedence (F31 bug fix) ──────────────────────────

    /// An explicitly passed CLI value that equals the built-in default must
    /// beat the config file (the F31 default-equals-unset bug).
    #[test]
    fn test_explicit_cli_value_equal_to_default_beats_config_file() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                listen_address: Some("0.0.0.0:9999".to_string()),
                network: Some("holesky".to_string()),
                reload_interval_secs: Some(99),
                #[cfg(feature = "dvt")]
                backend: Some(Backend::Dvt),
                #[cfg(not(feature = "dvt"))]
                backend: Some(Backend::Basic),
                http: Some(HttpSection {
                    listen_address: Some("0.0.0.0:1".to_string()),
                    tls_mode: Some("server-tls-only".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        // Explicitly pass values that equal the built-in defaults.
        let cli = ServeArgs {
            listen_address: Some(DEFAULT_LISTEN_ADDRESS.to_string()),
            network: Some(DEFAULT_NETWORK.to_string()),
            reload_interval: Some(DEFAULT_RELOAD_INTERVAL_SECS),
            backend: Some(Backend::Basic),
            http_listen_address: Some(DEFAULT_HTTP_LISTEN_ADDRESS.to_string()),
            http_tls_mode: Some(DEFAULT_HTTP_TLS_MODE.to_string()),
            ..empty_cli()
        };
        let resolved = merge_with_cli(config, &cli).unwrap();
        assert_eq!(
            resolved.listen_address, DEFAULT_LISTEN_ADDRESS,
            "explicit CLI default-equal value must beat file"
        );
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::mainnet().genesis_fork_version,
            "explicit --network mainnet must beat file holesky"
        );
        assert_eq!(resolved.reload_interval_secs, DEFAULT_RELOAD_INTERVAL_SECS);
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.http_listen_address, DEFAULT_HTTP_LISTEN_ADDRESS);
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::Mtls);
    }

    #[test]
    fn test_unset_flag_falls_back_to_config_file() {
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                listen_address: Some("10.1.2.3:4444".to_string()),
                reload_interval_secs: Some(7),
                network: Some("sepolia".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert_eq!(resolved.listen_address, "10.1.2.3:4444");
        assert_eq!(resolved.reload_interval_secs, 7);
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::sepolia().genesis_fork_version
        );
    }

    #[test]
    fn test_unset_flag_and_no_file_uses_builtin_default() {
        let cli = cli_with_keystore("/ks");
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert_eq!(resolved.listen_address, DEFAULT_LISTEN_ADDRESS);
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.reload_interval_secs, DEFAULT_RELOAD_INTERVAL_SECS);
        assert_eq!(resolved.dvt_timeout_ms, DEFAULT_DVT_TIMEOUT_MS);
        assert_eq!(resolved.http_listen_address, DEFAULT_HTTP_LISTEN_ADDRESS);
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::Mtls);
        assert_eq!(resolved.metrics_address, DEFAULT_METRICS_ADDRESS);
        assert_eq!(
            resolved.genesis_fork_version,
            eth_types::NetworkPreset::mainnet().genesis_fork_version
        );
    }

    #[test]
    fn test_dvt_duties_are_off_until_the_operator_allows_them() {
        let resolve = |dvt: DvtConfig| {
            let signer = Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                dvt: Some(dvt),
                ..Default::default()
            });
            merge_with_cli(SignerConfig { signer, ..Default::default() }, &empty_cli())
                .map(|resolved| resolved.dvt_allowed_duties)
                .map_err(|e| e.to_string())
        };
        let recipients = |value: String| DvtConfig {
            allow_fee_recipients: Some(vec![value]),
            ..Default::default()
        };

        let duties = resolve(DvtConfig::default()).unwrap();
        assert!(!duties.voluntary_exits);
        assert!(duties.fee_recipients.is_empty());

        let exits = DvtConfig { allow_voluntary_exits: Some(true), ..Default::default() };
        assert!(resolve(exits).unwrap().voluntary_exits);

        let duties = resolve(recipients(format!("0x{}", "ab".repeat(20)))).unwrap();
        assert_eq!(duties.fee_recipients, vec![[0xab; 20]]);
        assert!(resolve(recipients("0xab".to_string())).unwrap_err().contains("invalid"));
    }

    #[test]
    fn test_dvt_flags_resolve_under_both_feature_sets() {
        // Non-dvt (and dvt) builds always resolve timeout from file/default when
        // the CLI flag is absent. With the dvt feature, an explicit CLI value wins.
        let config = SignerConfig {
            signer: Some(SignerSection {
                keystore_dir: Some(PathBuf::from("/ks")),
                dvt: Some(DvtConfig {
                    timeout_ms: Some(4242),
                    peers: Some(vec!["file-peer:1".to_string()]),
                    threshold: Some(2),
                    index: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved_file = merge_with_cli(config, &empty_cli()).unwrap();
        assert_eq!(resolved_file.dvt_timeout_ms, 4242);
        assert_eq!(resolved_file.dvt_peers, vec!["file-peer:1"]);
        assert_eq!(resolved_file.dvt_threshold, Some(2));
        assert_eq!(resolved_file.dvt_index, Some(1));

        #[cfg(feature = "dvt")]
        {
            let config = SignerConfig {
                signer: Some(SignerSection {
                    keystore_dir: Some(PathBuf::from("/ks")),
                    dvt: Some(DvtConfig {
                        timeout_ms: Some(4242),
                        peers: Some(vec!["file-peer:1".to_string()]),
                        threshold: Some(2),
                        index: Some(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let cli = ServeArgs {
                dvt_timeout: Some(DEFAULT_DVT_TIMEOUT_MS),
                dvt_peers: vec!["cli-peer:9".to_string()],
                dvt_threshold: Some(3),
                dvt_index: Some(0),
                ..empty_cli()
            };
            let resolved = merge_with_cli(config, &cli).unwrap();
            assert_eq!(
                resolved.dvt_timeout_ms, DEFAULT_DVT_TIMEOUT_MS,
                "explicit CLI default-equal dvt timeout must beat file"
            );
            assert_eq!(resolved.dvt_peers, vec!["cli-peer:9"]);
            assert_eq!(resolved.dvt_threshold, Some(3));
            assert_eq!(resolved.dvt_index, Some(0));
        }
    }

    #[test]
    fn test_fork_schedule_toml_sets_gloas_fork_epoch_without_signer_knob() {
        let resolved = merge_with_cli(SignerConfig::default(), &cli_with_keystore("/ks")).unwrap();
        assert_eq!(resolved.gloas_fork_epoch, u64::MAX);

        let config: SignerConfig = toml::from_str(
            r#"
[signer]
keystore_dir = "/ks"

[fork_schedule]
gloas_fork_epoch = 100
"#,
        )
        .expect("[fork_schedule] must parse on SignerConfig");
        assert_eq!(config.fork_schedule.gloas_fork_epoch, Some(100));
        let resolved = merge_with_cli(config, &empty_cli()).unwrap();
        assert_eq!(resolved.gloas_fork_epoch, 100);

        let sentinel: SignerConfig = toml::from_str(
            r#"
[signer]
keystore_dir = "/ks"

[fork_schedule]
gloas_fork_epoch = "18446744073709551615"
"#,
        )
        .expect("sentinel decimal string");
        let resolved = merge_with_cli(sentinel, &empty_cli()).unwrap();
        assert_eq!(resolved.gloas_fork_epoch, u64::MAX);
    }

    fn network_config(network: &str, fork_schedule: &str) -> SignerConfig {
        toml::from_str(&format!(
            "[signer]\nkeystore_dir = \"/ks\"\nnetwork = \"{network}\"\n\n[fork_schedule]\n{fork_schedule}"
        ))
        .expect("signer.toml")
    }

    /// #1330: a named network that schedules Gloas supplies the epoch.
    #[test]
    fn test_gloas_fork_epoch_of_the_network_preset_without_fork_schedule() {
        for (network, epoch) in
            [("hoodi", 143_616), ("sepolia", 353_024), ("mainnet", u64::MAX), ("holesky", u64::MAX)]
        {
            let resolved = merge_with_cli(network_config(network, ""), &empty_cli()).unwrap();
            assert_eq!(resolved.gloas_fork_epoch, epoch, "{network}");
        }
        let cli = ServeArgs { network: Some("hoodi".into()), ..cli_with_keystore("/ks") };
        let resolved = merge_with_cli(SignerConfig::default(), &cli).unwrap();
        assert_eq!(resolved.gloas_fork_epoch, 143_616, "--network hoodi");
    }

    #[test]
    fn test_fork_schedule_equal_to_the_network_preset_starts() {
        for table in [
            "gloas_fork_epoch = 143616\ngloas_fork_version = \"0x80000910\"\n",
            "gloas_fork_epoch = 143616\n",
            "gloas_fork_version = \"0x80000910\"\n",
        ] {
            let resolved = merge_with_cli(network_config("hoodi", table), &empty_cli())
                .unwrap_or_else(|e| panic!("{table}: {e}"));
            assert_eq!(resolved.gloas_fork_epoch, 143_616, "{table}");
        }
    }

    #[test]
    fn test_fork_schedule_other_than_the_network_preset_refuses_to_start() {
        for (network, table) in [
            ("hoodi", "gloas_fork_epoch = 143617\n"),
            ("hoodi", "gloas_fork_epoch = \"18446744073709551615\"\n"),
            ("hoodi", "gloas_fork_version = \"0x90000076\"\n"),
            ("sepolia", "gloas_fork_epoch = 143616\ngloas_fork_version = \"0x80000910\"\n"),
        ] {
            let err = merge_with_cli(network_config(network, table), &empty_cli())
                .expect_err("another Gloas pair")
                .to_string();
            assert!(
                err.contains("[fork_schedule]") && err.contains(&format!("{network} preset")),
                "{network} {table}: {err}"
            );
        }
    }

    const NETWORK_UNSET_WARNING: &str = "no network is set; rvc-signer assumes mainnet";

    fn count_warnings(lines: &[&str]) -> usize {
        lines.iter().filter(|l| l.contains(" WARN ") && l.contains(NETWORK_UNSET_WARNING)).count()
    }

    /// #1330: a Hoodi or Sepolia signer without `network` keeps the lenient
    /// None==None rule after Gloas, so the start warns one time.
    #[test]
    #[tracing_test::traced_test]
    fn test_unset_network_warns_one_time_that_it_assumes_mainnet() {
        let resolved = merge_with_cli(SignerConfig::default(), &cli_with_keystore("/ks")).unwrap();
        assert_eq!(resolved.gloas_fork_epoch, u64::MAX);
        logs_assert(|lines| match count_warnings(lines) {
            1 if lines.iter().any(|l| {
                l.contains("A Hoodi or Sepolia signer must set --network or [signer] network")
                    && l.contains("Gloas")
            }) =>
            {
                Ok(())
            }
            n => Err(format!("{n} warnings: {lines:#?}")),
        });
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_unset_network_with_a_custom_root_warns_and_starts() {
        let cli = ServeArgs {
            genesis_validators_root: Some(format!("0x{}", "ab".repeat(32))),
            ..cli_with_keystore("/ks")
        };
        merge_with_cli(SignerConfig::default(), &cli).expect("a custom chain has no network name");
        logs_assert(|lines| match count_warnings(lines) {
            1 => Ok(()),
            n => Err(format!("{n} warnings: {lines:#?}")),
        });
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_set_network_does_not_warn() {
        merge_with_cli(network_config("mainnet", ""), &empty_cli()).unwrap();
        merge_with_cli(network_config("hoodi", ""), &empty_cli()).unwrap();
        let cli = ServeArgs { network: Some("sepolia".into()), ..cli_with_keystore("/ks") };
        merge_with_cli(SignerConfig::default(), &cli).unwrap();
        logs_assert(|lines| match count_warnings(lines) {
            0 => Ok(()),
            n => Err(format!("{n} warnings: {lines:#?}")),
        });
    }

    /// #1330: the root of a named network other than mainnet, without
    /// `network`, stops the start.
    #[test]
    fn test_unset_network_with_a_named_testnet_root_refuses_to_start() {
        for preset in [
            eth_types::NetworkPreset::hoodi(),
            eth_types::NetworkPreset::sepolia(),
            eth_types::NetworkPreset::holesky(),
        ] {
            let root = format!("0x{}", hex::encode(preset.genesis_validators_root));
            let cli = ServeArgs { genesis_validators_root: Some(root), ..cli_with_keystore("/ks") };
            let err = merge_with_cli(SignerConfig::default(), &cli)
                .expect_err("a testnet root without network")
                .to_string();
            let name = preset.name;
            assert!(
                err.contains(&format!("{name} root"))
                    && err.contains(&format!("network = \"{name}\"")),
                "{name}: {err}"
            );
        }
        let root = format!(
            "0x{}",
            hex::encode(eth_types::NetworkPreset::mainnet().genesis_validators_root)
        );
        let cli = ServeArgs { genesis_validators_root: Some(root), ..cli_with_keystore("/ks") };
        merge_with_cli(SignerConfig::default(), &cli)
            .expect("the mainnet root is the default network");
    }

    /// #1330 review: without a network, only the mainnet root (or no root)
    /// takes the mainnet preset. A custom chain uses its own `[fork_schedule]`.
    #[test]
    fn test_gloas_preset_of_a_custom_root_without_network_is_none() {
        use eth_types::NetworkPreset;
        let custom: eth_types::Root = [0xab; 32];
        let mainnet = NetworkPreset::mainnet().genesis_validators_root;
        let name = |preset: Option<&NetworkPreset>| preset.map(|preset| preset.name);
        assert_eq!(name(gloas_preset(None, None)), Some("mainnet"));
        assert_eq!(name(gloas_preset(None, Some(&mainnet))), Some("mainnet"));
        assert_eq!(name(gloas_preset(None, Some(&custom))), None);
        assert_eq!(name(gloas_preset(Some("hoodi"), None)), Some("hoodi"));
        assert_eq!(name(gloas_preset(Some("mainnet"), Some(&mainnet))), Some("mainnet"));
    }

    /// Defaults are named constants in this module — a source-level pin so
    /// they are not reintroduced as clap `default_value` magic elsewhere.
    #[test]
    fn test_defaults_defined_in_exactly_one_place() {
        // Table-driven pin of the constants merge uses.
        let table: &[(&str, &str)] = &[
            ("listen", DEFAULT_LISTEN_ADDRESS),
            ("http_listen", DEFAULT_HTTP_LISTEN_ADDRESS),
            ("http_tls_mode", DEFAULT_HTTP_TLS_MODE),
            ("metrics", DEFAULT_METRICS_ADDRESS),
            ("network", DEFAULT_NETWORK),
            ("log_format", DEFAULT_LOG_FORMAT),
        ];
        assert_eq!(table[0].1, "127.0.0.1:50052");
        assert_eq!(table[1].1, "127.0.0.1:9000");
        assert_eq!(table[2].1, "mtls");
        assert_eq!(table[3].1, "127.0.0.1:9101");
        assert_eq!(table[4].1, "mainnet");
        assert_eq!(table[5].1, "pretty");
        assert_eq!(DEFAULT_RELOAD_INTERVAL_SECS, 30);
        assert_eq!(DEFAULT_DVT_TIMEOUT_MS, 2000);

        // Empty CLI + empty file must resolve to those constants.
        let resolved = merge_with_cli(SignerConfig::default(), &cli_with_keystore("/ks")).unwrap();
        assert_eq!(resolved.listen_address, DEFAULT_LISTEN_ADDRESS);
        assert_eq!(resolved.reload_interval_secs, DEFAULT_RELOAD_INTERVAL_SECS);
        assert_eq!(resolved.dvt_timeout_ms, DEFAULT_DVT_TIMEOUT_MS);
        assert_eq!(resolved.metrics_address, DEFAULT_METRICS_ADDRESS);
        assert_eq!(resolved.http_listen_address, DEFAULT_HTTP_LISTEN_ADDRESS);
        assert_eq!(resolved.http_tls_mode, HttpTlsMode::Mtls);
        assert_eq!(resolved.backend, Backend::Basic);
    }

    /// Clap parse: omitting a defaulted flag leaves `None` / false, not the
    /// filled default string.
    #[test]
    fn test_serve_args_parse_leaves_defaults_as_none() {
        // `ServeArgs` is an `Args`/`Parser` struct (subcommand body); the first
        // token is the binary name and is ignored by clap.
        let args = ServeArgs::try_parse_from(["rvc-signer"]).expect("empty serve args parse");
        assert!(args.listen_address.is_none());
        assert!(args.backend.is_none());
        assert!(args.reload_interval.is_none());
        assert!(args.http_listen_address.is_none());
        assert!(args.http_tls_mode.is_none());
        assert!(args.network.is_none());
        assert!(args.metrics_address.is_none());
        assert!(args.log_format.is_none());
        assert!(!args.dry_run);
        assert!(!args.http_enabled);
        assert!(!args.enable_hot_reload);
    }

    #[test]
    fn test_serve_args_parse_explicit_default_equal_values() {
        let args = ServeArgs::try_parse_from([
            "serve",
            "--listen-address",
            DEFAULT_LISTEN_ADDRESS,
            "--backend",
            "basic",
            "--reload-interval",
            "30",
            "--network",
            "mainnet",
            "--http-listen-address",
            DEFAULT_HTTP_LISTEN_ADDRESS,
            "--http-tls-mode",
            DEFAULT_HTTP_TLS_MODE,
            "--metrics-address",
            DEFAULT_METRICS_ADDRESS,
            "--log-format",
            "pretty",
        ])
        .expect("explicit default-equal flags must parse");
        assert_eq!(args.listen_address.as_deref(), Some(DEFAULT_LISTEN_ADDRESS));
        assert_eq!(args.backend, Some(Backend::Basic));
        assert_eq!(args.reload_interval, Some(30));
        assert_eq!(args.network.as_deref(), Some("mainnet"));
        assert_eq!(args.http_listen_address.as_deref(), Some(DEFAULT_HTTP_LISTEN_ADDRESS));
        assert_eq!(args.http_tls_mode.as_deref(), Some(DEFAULT_HTTP_TLS_MODE));
        assert_eq!(args.metrics_address.as_deref(), Some(DEFAULT_METRICS_ADDRESS));
        assert_eq!(args.log_format.as_deref(), Some("pretty"));
    }

    #[test]
    fn test_resolve_config_loads_file_and_merges() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/from-file/ks"
listen_address = "0.0.0.0:1"
"#,
        );
        let args = ServeArgs {
            config: Some(f.path().to_path_buf()),
            listen_address: Some(DEFAULT_LISTEN_ADDRESS.to_string()),
            ..empty_cli()
        };
        let resolved = resolve_config(&args).unwrap();
        assert_eq!(resolved.keystore_dir, PathBuf::from("/from-file/ks"));
        assert_eq!(
            resolved.listen_address, DEFAULT_LISTEN_ADDRESS,
            "explicit CLI default-equal must beat file via resolve_config"
        );
    }

    // ── RF5-24: Backend stays an enum through ResolvedConfig ─────────────────

    #[test]
    fn test_backend_deserializes_from_toml_as_enum() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"
backend = "basic"
"#,
        );
        let cfg = load_config(f.path()).unwrap();
        assert_eq!(cfg.signer.as_ref().unwrap().backend, Some(Backend::Basic));
        let resolved = merge_with_cli(cfg, &empty_cli()).unwrap();
        assert_eq!(resolved.backend, Backend::Basic);
        assert_eq!(resolved.backend.as_str(), "basic");
    }

    #[test]
    fn test_invalid_backend_value_rejected_at_deserialization() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"
backend = "not-a-backend"
"#,
        );
        let err = load_config(f.path()).unwrap_err().to_string();
        assert!(
            err.contains("backend") || err.contains("not-a-backend") || err.contains("unknown"),
            "invalid backend must fail deserialization clearly: {err}"
        );
    }

    #[test]
    fn test_backend_label_strings_unchanged_in_metrics() {
        // External contract: metric/audit label tokens are exactly these strings.
        assert_eq!(Backend::Basic.as_str(), "basic");
        assert_eq!(Backend::Basic.to_string(), "basic");
        #[cfg(feature = "dvt")]
        {
            assert_eq!(Backend::Dvt.as_str(), "dvt");
            assert_eq!(Backend::Dvt.to_string(), "dvt");
        }
    }

    #[cfg(feature = "dvt")]
    #[test]
    fn test_dvt_backend_selected_by_enum_match() {
        let f = write_toml(
            r#"
[signer]
keystore_dir = "/ks"
backend = "dvt"
"#,
        );
        let cfg = load_config(f.path()).unwrap();
        assert_eq!(cfg.signer.as_ref().unwrap().backend, Some(Backend::Dvt));
        let resolved = merge_with_cli(cfg, &empty_cli()).unwrap();
        assert_eq!(resolved.backend, Backend::Dvt);
        match resolved.backend {
            Backend::Dvt => {}
            Backend::Basic => panic!("TOML backend=dvt must resolve to Backend::Dvt"),
        }
    }
}
