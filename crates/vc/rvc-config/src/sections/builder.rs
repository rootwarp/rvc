//! Global builder URLs and `min_bid` for `produceBlockV4`. TOML `[builder]` only.
//!
//! Empty `builders` is legal (local-only). Unknown keys fail deserialize so a
//! typo cannot sit inert. No clap group — `OPERATOR_KNOB_NAMES` stays at 75.

use serde::{Deserialize, Serialize};

use crate::{ConfigError, ConfigSource};

/// SSZ `MAX_BUILDER_URL_SIZE` (beacon-APIs PR #630); keep in lock-step with
/// `beacon::v4_wire::MAX_BUILDER_URL_SIZE` without taking a beacon edge.
const MAX_BUILDER_URL_SIZE: usize = 2048;

/// Global builder settings that populate `ValidatorStore` at startup.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BuilderSettings {
    /// Builder URLs. Empty means request none (local-only / p2p-only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builders: Vec<String>,
    /// Minimum bid in Gwei. `None` uses the store's built-in fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bid: Option<u64>,
    /// Global `builder_boost_factor`. `None` uses the store's built-in fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_boost_factor: Option<u64>,
}

impl BuilderSettings {
    /// `true` when every field is at its TOML-default (omit from Config snapshots).
    pub fn is_default(&self) -> bool {
        self.builders.is_empty() && self.min_bid.is_none() && self.builder_boost_factor.is_none()
    }

    /// Reject a malformed builder URL. The error names the list index and the
    /// reason, not the URL.
    ///
    /// Same http/https+host rules and text as the builder URL check of
    /// `validator-store`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_builder_urls(&self.builders)?;
        if let Some(min_bid) = self.min_bid {
            reject_above_toml_i64("builder.min_bid", min_bid)?;
        }
        if let Some(factor) = self.builder_boost_factor {
            reject_above_toml_i64("builder.builder_boost_factor", factor)?;
        }
        Ok(())
    }
}

fn reject_above_toml_i64(field: &'static str, value: u64) -> Result<(), ConfigError> {
    if value > i64::MAX as u64 {
        return Err(ConfigError::Invalid {
            field,
            message: format!("{value} exceeds i64::MAX; TOML cannot store it"),
            source_layer: ConfigSource::Default,
        });
    }
    Ok(())
}

/// `builders[i]: <reason>` for the first refused URL. The error has no part of
/// the URL, because its userinfo can hold a credential.
fn validate_builder_urls(builders: &[String]) -> Result<(), ConfigError> {
    let Some((index, reason)) = builders
        .iter()
        .enumerate()
        .find_map(|(index, raw)| builder_url_problem(raw).map(|reason| (index, reason)))
    else {
        return Ok(());
    };
    Err(ConfigError::Invalid {
        field: "builder.builders",
        message: format!("builders[{index}]: {reason}"),
        source_layer: ConfigSource::Default,
    })
}

fn builder_url_problem(raw: &str) -> Option<String> {
    if raw.len() > MAX_BUILDER_URL_SIZE {
        return Some(format!("builder URL exceeds {MAX_BUILDER_URL_SIZE} bytes"));
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return Some("malformed builder URL".to_string());
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Some("builder URL must start with http:// or https://".to_string());
    }
    if parsed.host_str().is_none() {
        return Some("malformed builder URL".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_table_is_legal_local_only() {
        let cfg: BuilderSettings = toml::from_str("").expect("empty");
        assert!(cfg.builders.is_empty());
        assert!(cfg.min_bid.is_none());
        assert!(cfg.builder_boost_factor.is_none());
        cfg.validate().expect("empty builders list is legal");
    }

    #[test]
    fn empty_builders_array_is_legal() {
        let cfg: BuilderSettings = toml::from_str("builders = []").expect("empty array");
        assert!(cfg.builders.is_empty());
        cfg.validate().expect("[] is legal");
    }

    #[test]
    fn url_list_and_min_bid_parse() {
        let cfg: BuilderSettings = toml::from_str(
            r#"
builders = ["https://relay.example", "http://127.0.0.1:18550"]
min_bid = 10000000
builder_boost_factor = 80
"#,
        )
        .expect("parse");
        assert_eq!(
            cfg.builders,
            vec!["https://relay.example".to_string(), "http://127.0.0.1:18550".to_string()]
        );
        assert_eq!(cfg.min_bid, Some(10_000_000));
        assert_eq!(cfg.builder_boost_factor, Some(80));
        cfg.validate().expect("well-formed URLs");
    }

    #[test]
    fn min_bid_and_boost_above_i64_max_are_rejected() {
        let above = (i64::MAX as u64).saturating_add(1);
        let min_bid = BuilderSettings { min_bid: Some(above), ..BuilderSettings::default() };
        assert!(min_bid.validate().is_err(), "min_bid above i64::MAX must be rejected");
        let boost =
            BuilderSettings { builder_boost_factor: Some(above), ..BuilderSettings::default() };
        assert!(boost.validate().is_err(), "builder_boost_factor above i64::MAX must be rejected");
    }

    const SECRET: &str = "s3cr3t-pw";

    /// Display and Debug of the refusal. Both must be free of the URL.
    fn refusal(builders: &[&str]) -> (String, String) {
        let cfg = BuilderSettings {
            builders: builders.iter().map(ToString::to_string).collect(),
            ..BuilderSettings::default()
        };
        let err = cfg.validate().expect_err("refused builder URL");
        (err.to_string(), format!("{err:?}"))
    }

    fn assert_refusal_without_the_value(builders: &[&str], expected: &str) {
        let (msg, debug) = refusal(builders);
        assert_eq!(msg, expected);
        for text in [&msg, &debug] {
            for raw in builders {
                assert!(!text.contains(raw), "{text}");
            }
            assert!(!text.contains(SECRET), "{text}");
            assert!(!text.contains("relay.example"), "{text}");
        }
    }

    #[test]
    fn malformed_url_errors_without_the_value() {
        assert_refusal_without_the_value(
            &["not a url"],
            "builder.builders: builders[0]: malformed builder URL (from default)",
        );
    }

    #[test]
    fn ftp_url_errors_without_the_value() {
        assert_refusal_without_the_value(
            &["ftp://relay.example"],
            "builder.builders: builders[0]: builder URL must start with http:// or https:// \
             (from default)",
        );
    }

    #[test]
    fn file_url_errors_without_the_value() {
        let (msg, debug) = refusal(&["file:///tmp/builder"]);
        assert_eq!(
            msg,
            "builder.builders: builders[0]: builder URL must start with http:// or https:// \
             (from default)"
        );
        for text in [&msg, &debug] {
            assert!(!text.contains("file:"), "{text}");
            assert!(!text.contains("/tmp/builder"), "{text}");
        }
    }

    #[test]
    fn userinfo_url_too_long_errors_without_the_value() {
        let raw =
            format!("https://user:{SECRET}@relay.example/{}", "a".repeat(MAX_BUILDER_URL_SIZE));
        assert_refusal_without_the_value(
            &[&raw],
            "builder.builders: builders[0]: builder URL exceeds 2048 bytes (from default)",
        );
    }

    #[test]
    fn userinfo_url_malformed_errors_without_the_value() {
        let raw = format!("https://user:{SECRET}@relay.example:99999");
        assert_refusal_without_the_value(
            &[&raw],
            "builder.builders: builders[0]: malformed builder URL (from default)",
        );
    }

    #[test]
    fn userinfo_url_with_wrong_scheme_errors_without_the_value() {
        let raw = format!("ftp://user:{SECRET}@relay.example");
        assert_refusal_without_the_value(
            &[&raw],
            "builder.builders: builders[0]: builder URL must start with http:// or https:// \
             (from default)",
        );
    }

    #[test]
    fn userinfo_url_with_an_empty_host_errors_without_the_value() {
        let raw = format!("https://user:{SECRET}@");
        assert_refusal_without_the_value(
            &[&raw],
            "builder.builders: builders[0]: malformed builder URL (from default)",
        );
    }

    #[test]
    fn refusal_names_the_index_of_the_first_bad_url() {
        let bad = format!("ftp://user:{SECRET}@relay.example");
        let later = format!("https://user:{SECRET}@relay.example:99999");
        assert_refusal_without_the_value(
            &["https://ok.example", "http://127.0.0.1:18550", &bad, &later],
            "builder.builders: builders[2]: builder URL must start with http:// or https:// \
             (from default)",
        );
    }

    #[test]
    fn unknown_builder_key_fails_naming_the_key() {
        let err = toml::from_str::<BuilderSettings>("not_a_builder_key = 1")
            .expect_err("unknown builder key must fail");
        let msg = err.to_string();
        assert!(msg.contains("not_a_builder_key"), "{msg}");
    }
}
