//! Beacon-node connection section (ARCH-4h).
//!
//! Invented `[beacon]` table: these knobs were bare top-level Config fields
//! (VD-4.2). Nested tables accept section-relative names only (4f SEC). Flat
//! `beacon_url` / `beacon_nodes` / `beacon_max_body_bytes` stay on `ConfigWire`.
//!
//! ARCH-4j: the four BN timeout knobs live here as `Option<u64>` seconds.
//! Defaults come from `bn_manager::OperationTimeouts::default()` at fold time
//! (A-4.12), not from literals in this crate. `bn_sync_tolerances` is TOML-only.

use serde::{Deserialize, Serialize};

/// Clap declaration for the `[beacon]` knobs (ADR-008).
///
/// Field names are section-relative; `--flag` strings stay the pre-move longs.
#[derive(Debug, Clone, PartialEq, Default, clap::Args)]
pub struct BeaconArgs {
    /// Beacon node URL (e.g., http://localhost:5052)
    #[arg(id = "beacon_url", long = "beacon-url")]
    pub url: Option<String>,

    /// Comma-separated list of beacon node URLs for multi-BN support
    #[arg(id = "beacon_nodes", long = "beacon-nodes", value_delimiter = ',')]
    pub nodes: Option<Vec<String>>,

    /// Maximum JSON response body size in bytes from the beacon node.
    ///
    /// Requests whose body (or Content-Length) exceeds this value are rejected
    /// before the full body is allocated.  Raise this only if your beacon node
    /// legitimately returns larger responses.
    ///
    /// Default when unset: 33554432 (32 MiB), from `Config::default()`.
    #[arg(id = "beacon_max_body_bytes", long = "beacon-max-body-bytes")]
    pub max_body_bytes: Option<usize>,

    /// Block production timeout in seconds.
    ///
    /// Default when unset: `OperationTimeouts::default().block_production`.
    #[arg(long = "block-production-timeout")]
    pub block_production_timeout: Option<u64>,

    /// Attestation fetch timeout in seconds.
    ///
    /// Default when unset: `OperationTimeouts::default().attestation_fetch`.
    #[arg(long = "attestation-timeout")]
    pub attestation_timeout: Option<u64>,

    /// Aggregate fetch and submit timeout in seconds.
    ///
    /// Sets both `aggregate_fetch` and `aggregate_submit`. Default when unset:
    /// `OperationTimeouts::default()` for those two fields.
    #[arg(long = "aggregate-timeout")]
    pub aggregate_timeout: Option<u64>,

    /// Duty fetch timeout in seconds.
    ///
    /// Default when unset: `OperationTimeouts::default().duty_fetch`.
    #[arg(long = "duty-fetch-timeout")]
    pub duty_fetch_timeout: Option<u64>,
}

/// `[beacon]` table (section-relative names only; no flat aliases).
///
/// `bn_sync_tolerances` is TOML-only. `beacon_nodes_config` stays on the rvc
/// wire wrapper because it names `BnRole`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BeaconConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    /// TOML-only sync-tolerance string (no CLI flag).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bn_sync_tolerances: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_production_timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_timeout: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duty_fetch_timeout: Option<u64>,
}
