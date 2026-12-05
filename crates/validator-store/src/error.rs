//! Validator-store errors.
//!
//! [`classify_document_error`] turns a toml deserialize error into key, line,
//! column, and [`ParseKind`]. `ConfigError` in `rvc` and
//! [`ValidatorStoreError::TomlParse`] both render that result, and `rvc-signer`
//! uses the same classifier from `observability::toml_error`. The toml error
//! itself is never stored: its Display quotes the source line, and a validators
//! file can hold builder URLs.

use observability::toml_error;
use thiserror::Error;

pub use observability::toml_error::{
    escape_controls, escape_key, ClassifiedToml, ParseKind, UNRECOGNIZED_PARSE,
};

/// Classify a document-level toml error. `content` supplies line and column.
///
/// The returned value does not borrow `err`. Drop `err` after this call.
pub fn classify_document_error(err: &toml::de::Error, content: Option<&str>) -> ClassifiedToml {
    toml_error::classify_document_message(err.message(), err.span(), content)
}

/// Classify a semantic deserialize error. Unrecognised messages become
/// [`ParseKind::Other`] and line/column are absent.
pub fn classify_data_error(err: &toml::de::Error) -> ClassifiedToml {
    toml_error::classify_data_message(err.message())
}

#[derive(Debug, Error)]
pub enum ValidatorStoreError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// A validators-file parse failure.
    ///
    /// The toml error is not stored, so Display, Debug, and `source` cannot
    /// quote the source line or the unexpected value. Display adds the line
    /// of an unknown key, which [`ClassifiedToml`] does not show.
    #[error("{}{}", .0, unknown_key_line(.0))]
    TomlParse(ClassifiedToml),
    #[error("config error: {0}")]
    Config(String),
    /// The durable update did not publish.
    ///
    /// The pubkey was absent when the candidate was cloned, or its identity
    /// changed during the write (removed or replaced) and the in-flight delta
    /// was dropped. Neither case is a successful publish.
    #[error("validator not found")]
    NotFound,
    /// Reload refused a missing or zero `[defaults] fee_recipient`.
    ///
    /// Boot keeps its own check in `ServiceBuilder::build_validator_store`.
    /// `load_from_config` still accepts a zero default so tests and the
    /// doppelganger-hold pre-read can open a file that has not been checked.
    #[error(
        "[defaults] fee_recipient is the zero address \
         (0x0000000000000000000000000000000000000000); \
         reload refuses a missing or zero default fee recipient"
    )]
    ZeroDefaultFeeRecipient,
    /// A `[[validators]]` row sets `fee_recipient` to the zero address.
    ///
    /// Load and reload both refuse the file. Display names the row with the
    /// full `0x` pubkey, the form that the validators file uses.
    #[error(
        "validator {} fee_recipient is the zero address \
         (0x0000000000000000000000000000000000000000); set a non-zero address \
         or remove fee_recipient from that [[validators]] row",
        pubkey_hex(.pubkey)
    )]
    ZeroValidatorFeeRecipient {
        /// Pubkey of the `[[validators]]` row.
        pubkey: [u8; 48],
    },
    /// Two `[[validators]]` rows have the same pubkey.
    ///
    /// Load and reload both refuse the file: a later row could enable a key
    /// that an earlier row disables.
    #[error(
        "validator {} has more than one [[validators]] row; keep one row for each pubkey",
        pubkey_hex(.pubkey)
    )]
    DuplicateValidator {
        /// Pubkey of the repeated rows.
        pubkey: [u8; 48],
    },
}

/// ` at line N` for an unknown key with a line. Empty for every other error:
/// [`ClassifiedToml`] Display already shows their line and column.
fn unknown_key_line(classified: &ClassifiedToml) -> String {
    match (&classified.unknown_key, classified.line) {
        (Some(_), Some(line)) => format!(" at line {line}"),
        _ => String::new(),
    }
}

/// Full `0x` hex of a validator pubkey, as the validators file writes it.
fn pubkey_hex(pubkey: &[u8; 48]) -> String {
    format!("0x{}", hex::encode(pubkey))
}
