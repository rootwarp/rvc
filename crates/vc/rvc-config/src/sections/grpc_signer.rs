//! gRPC remote-signer section (ARCH-4f).
//!
//! Clap group, TOML `[grpc_signer]` table, and `Config.grpc_signer` share this module.
//! Fields are `Option<T>` with no clap `default_value` (ADR-009).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Clap declaration for the gRPC signer knobs (ADR-008).
///
/// Field names are section-relative; `--flag` strings stay the pre-move longs.
#[derive(Debug, Clone, PartialEq, Eq, Default, clap::Args)]
pub struct GrpcSignerArgs {
    /// gRPC remote signer URL (e.g., <https://signer.example.com:50051>)
    #[arg(id = "grpc_signer_url", long = "grpc-signer-url")]
    pub url: Option<String>,

    /// Path to the client TLS certificate for gRPC signer mTLS
    #[arg(id = "grpc_signer_tls_cert", long = "grpc-signer-tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// Path to the client TLS private key for gRPC signer mTLS
    #[arg(id = "grpc_signer_tls_key", long = "grpc-signer-tls-key")]
    pub tls_key: Option<PathBuf>,

    /// Path to the CA certificate for gRPC signer mTLS
    #[arg(id = "grpc_signer_tls_ca_cert", long = "grpc-signer-tls-ca-cert")]
    pub tls_ca_cert: Option<PathBuf>,
}

/// gRPC remote signer connection settings (resolved / `Config` field).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcSignerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_cert: Option<PathBuf>,
}
