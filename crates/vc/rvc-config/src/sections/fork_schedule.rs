//! Local Gloas fork schedule. TOML `[fork_schedule]` only — no clap group.
//!
//! Unset and the `u64::MAX` sentinel are both unscheduled. Runtime
//! reconciliation against the BN spec lives in the validator client.

use std::fmt;

use eth_types::{NetworkPreset, Version};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// Local Gloas epoch/version pair for two-source startup reconciliation.
///
/// Unknown `[fork_schedule]` keys fail deserialize so a typo cannot sit inert.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ForkScheduleConfig {
    /// `u64::MAX` (and the decimal string form) is the unscheduled sentinel.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_epoch",
        skip_serializing_if = "Option::is_none"
    )]
    pub gloas_fork_epoch: Option<u64>,
    /// Hex text (`0x` / `0X`); compared as 4 bytes at startup, not as a string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gloas_fork_version: Option<String>,
}

impl ForkScheduleConfig {
    /// This table with the Gloas pair of `preset`, and the source of the pair.
    ///
    /// rvc and rvc-signer use this rule. A preset that schedules Gloas
    /// supplies each key that the table does not set. A key that the table
    /// sets must be equal to the preset value. Without a preset pair, the
    /// table does not change.
    pub fn with_preset_gloas(
        &self,
        preset: Option<&NetworkPreset>,
    ) -> Result<(Self, GloasPairSource), PresetGloasMismatch> {
        let Some((preset, (epoch, version))) =
            preset.and_then(|preset| preset.gloas_fork.map(|pair| (preset, pair)))
        else {
            return Ok((self.clone(), GloasPairSource::ForkSchedule));
        };
        let epoch_agrees = self.gloas_fork_epoch.is_none_or(|local| local == epoch);
        let version_agrees = self
            .gloas_fork_version
            .as_deref()
            .is_none_or(|raw| parse_version(raw) == Some(version));
        if !(epoch_agrees && version_agrees) {
            return Err(PresetGloasMismatch {
                local_epoch: self
                    .gloas_fork_epoch
                    .map_or_else(|| "unset".to_string(), |epoch| epoch.to_string()),
                local_version: self.gloas_fork_version.clone().unwrap_or_else(|| "unset".into()),
                network: preset.name,
                epoch,
                version: render_version(version),
            });
        }
        let source = if *self == Self::default() {
            GloasPairSource::Preset(preset.name)
        } else {
            GloasPairSource::ForkSchedule
        };
        let schedule = Self {
            gloas_fork_epoch: Some(epoch),
            gloas_fork_version: Some(
                self.gloas_fork_version.clone().unwrap_or_else(|| render_version(version)),
            ),
        };
        Ok((schedule, source))
    }
}

/// Source of the local Gloas pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GloasPairSource {
    /// `[fork_schedule]`, also when it is empty and no preset schedules Gloas.
    ForkSchedule,
    /// The named network preset. `[fork_schedule]` sets no key.
    Preset(&'static str),
}

impl fmt::Display for GloasPairSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForkSchedule => f.write_str("[fork_schedule]"),
            Self::Preset(network) => write!(f, "the {network} preset"),
        }
    }
}

/// `[fork_schedule]` sets a Gloas value other than the value of the network preset.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "[fork_schedule] gloas_fork_epoch {local_epoch} gloas_fork_version {local_version} does \
     not match {network} preset (epoch {epoch}, version {version})"
)]
pub struct PresetGloasMismatch {
    local_epoch: String,
    local_version: String,
    network: &'static str,
    epoch: u64,
    version: String,
}

/// Four bytes of hex text, with an optional `0x` or `0X` prefix.
fn parse_version(raw: &str) -> Option<Version> {
    let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).unwrap_or(raw);
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok().map(u32::to_be_bytes)
}

fn render_version(version: Version) -> String {
    format!("0x{:08x}", u32::from_be_bytes(version))
}

/// TOML integers are i64, so the far-future sentinel must also accept a decimal string.
fn deserialize_optional_epoch<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct EpochVisitor;

    impl<'de> Visitor<'de> for EpochVisitor {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a u64 epoch, or a decimal string")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            u64::try_from(v).map(Some).map_err(E::custom)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            v.parse::<u64>().map(Some).map_err(E::custom)
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            self.visit_str(&v)
        }
    }

    deserializer.deserialize_any(EpochVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(epoch: Option<u64>, version: Option<&str>) -> ForkScheduleConfig {
        ForkScheduleConfig {
            gloas_fork_epoch: epoch,
            gloas_fork_version: version.map(str::to_string),
        }
    }

    /// #1330: rvc and rvc-signer fill an empty table from the preset pair.
    #[test]
    fn empty_table_takes_the_preset_gloas_pair() {
        for (preset, want) in [
            (NetworkPreset::hoodi(), table(Some(143_616), Some("0x80000910"))),
            (NetworkPreset::sepolia(), table(Some(353_024), Some("0x90000076"))),
        ] {
            let (effective, source) =
                ForkScheduleConfig::default().with_preset_gloas(Some(preset)).expect("preset");
            assert_eq!(effective, want, "{}", preset.name);
            assert_eq!(source, GloasPairSource::Preset(preset.name));
            assert_eq!(source.to_string(), format!("the {} preset", preset.name));
        }
    }

    #[test]
    fn table_equal_to_the_preset_is_the_table() {
        for local in [
            table(Some(143_616), Some("0x80000910")),
            table(Some(143_616), Some("0X80000910")),
            table(Some(143_616), None),
            table(None, Some("80000910")),
        ] {
            let (effective, source) =
                local.with_preset_gloas(Some(NetworkPreset::hoodi())).expect("same pair");
            assert_eq!(effective.gloas_fork_epoch, Some(143_616), "{local:?}");
            let version = effective.gloas_fork_version.expect("version");
            assert_eq!(version.to_ascii_lowercase().trim_start_matches("0x"), "80000910");
            assert_eq!(source, GloasPairSource::ForkSchedule, "{local:?}");
            assert_eq!(source.to_string(), "[fork_schedule]");
        }
    }

    #[test]
    fn table_other_than_the_preset_is_refused() {
        for local in [
            table(Some(143_617), Some("0x80000910")),
            table(Some(143_616), Some("0x80000911")),
            table(Some(u64::MAX), None),
            table(None, Some("not hex")),
            table(None, Some("0x0x800009")),
            table(None, Some("+8000910")),
            table(None, Some("0x8000091")),
        ] {
            let err = local
                .with_preset_gloas(Some(NetworkPreset::hoodi()))
                .expect_err("another pair")
                .to_string();
            assert!(
                err.contains("[fork_schedule]")
                    && err.contains("hoodi preset (epoch 143616, version 0x80000910)"),
                "{local:?}: {err}"
            );
        }
    }

    /// A version with a zero first byte: a sign or another prefix before
    /// seven digits must not read as the same 4 bytes.
    #[test]
    fn version_with_a_sign_is_refused() {
        let preset = NetworkPreset {
            gloas_fork: Some((600_000, [0x07, 0, 0, 0])),
            ..*NetworkPreset::mainnet()
        };
        for raw in ["+7000000", "0x+7000000", "-7000000", " 7000000"] {
            let err = table(None, Some(raw)).with_preset_gloas(Some(&preset));
            assert!(err.is_err(), "{raw}: {err:?}");
        }
        for raw in ["07000000", "0x07000000"] {
            table(None, Some(raw)).with_preset_gloas(Some(&preset)).expect(raw);
        }
    }

    #[test]
    fn table_without_a_preset_pair_is_unchanged() {
        let local = table(Some(600_000), Some("0x07000000"));
        for preset in [None, Some(NetworkPreset::mainnet()), Some(NetworkPreset::holesky())] {
            let (effective, source) = local.with_preset_gloas(preset).expect("the table");
            assert_eq!(effective, local);
            assert_eq!(source, GloasPairSource::ForkSchedule);
        }
        let (effective, source) =
            ForkScheduleConfig::default().with_preset_gloas(None).expect("empty");
        assert_eq!(effective, ForkScheduleConfig::default());
        assert_eq!(source, GloasPairSource::ForkSchedule);
    }

    #[test]
    fn empty_table_is_unset() {
        let cfg: ForkScheduleConfig = toml::from_str("").expect("empty");
        assert!(cfg.gloas_fork_epoch.is_none());
        assert!(cfg.gloas_fork_version.is_none());
    }

    #[test]
    fn integer_epoch_and_version_parse() {
        let cfg: ForkScheduleConfig = toml::from_str(
            r#"
gloas_fork_epoch = 600000
gloas_fork_version = "0x07000000"
"#,
        )
        .expect("parse");
        assert_eq!(cfg.gloas_fork_epoch, Some(600000));
        assert_eq!(cfg.gloas_fork_version.as_deref(), Some("0x07000000"));
    }

    #[test]
    fn sentinel_epoch_string_parses_as_u64_max() {
        let cfg: ForkScheduleConfig = toml::from_str(
            r#"
gloas_fork_epoch = "18446744073709551615"
"#,
        )
        .expect("sentinel decimal string");
        assert_eq!(cfg.gloas_fork_epoch, Some(u64::MAX));
        assert!(cfg.gloas_fork_version.is_none());
    }

    #[test]
    fn unknown_fork_schedule_key_fails_naming_the_key() {
        let err = toml::from_str::<ForkScheduleConfig>("not_a_fork_key = 1")
            .expect_err("unknown fork_schedule key must fail");
        let msg = err.to_string();
        assert!(msg.contains("not_a_fork_key"), "{msg}");
    }
}
