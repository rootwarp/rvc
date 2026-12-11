//! Named network presets (mainnet / hoodi / holesky / sepolia).
//!
//! Loaded from `network-config`. Each fork epoch and version is a scalar of the
//! pinned eth-clients `config.yaml`. Genesis time and the validators root are
//! [`network_config::Network::genesis`]. `Custom` is not modelled here.

use std::sync::LazyLock;

use crate::{Epoch, ForkName, ForkSchedule, Root, Version};

/// Consensus network identity constants used for signing-domain construction
/// and genesis-parameter resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkPreset {
    pub name: &'static str,
    pub genesis_fork_version: Version,
    pub genesis_validators_root: Root,
    pub altair_fork_epoch: Epoch,
    pub altair_fork_version: Version,
    pub bellatrix_fork_epoch: Epoch,
    pub bellatrix_fork_version: Version,
    pub capella_fork_epoch: Epoch,
    pub capella_fork_version: Version,
    pub deneb_fork_epoch: Epoch,
    pub deneb_fork_version: Version,
    pub electra_fork_epoch: Epoch,
    pub electra_fork_version: Version,
    pub fulu_fork_epoch: Epoch,
    pub fulu_fork_version: Version,
    /// Gloas epoch and version of the published network config. `None` when
    /// that config does not schedule Gloas. Beacon nodes that did not get the
    /// upgrade yet do not schedule it either: see `[fork_schedule]` in
    /// `docs/gloas-upgrade.md`.
    pub gloas_fork: Option<(Epoch, Version)>,
    pub genesis_time: u64,
}

impl NetworkPreset {
    /// Ethereum mainnet.
    pub fn mainnet() -> &'static Self {
        &loaded()[0]
    }

    /// Hoodi testnet.
    pub fn hoodi() -> &'static Self {
        &loaded()[1]
    }

    /// Holesky testnet.
    pub fn holesky() -> &'static Self {
        &loaded()[2]
    }

    /// Sepolia testnet.
    pub fn sepolia() -> &'static Self {
        &loaded()[3]
    }

    /// The eight-fork schedule of this preset.
    ///
    /// An unscheduled Gloas fork is epoch `u64::MAX` and version `[0xFF; 4]`.
    pub fn fork_schedule(&self) -> ForkSchedule {
        let (gloas_fork_epoch, gloas_fork_version) =
            self.gloas_fork.unwrap_or((u64::MAX, [0xff; 4]));
        ForkSchedule {
            genesis_fork_version: self.genesis_fork_version,
            altair_fork_epoch: self.altair_fork_epoch,
            altair_fork_version: self.altair_fork_version,
            bellatrix_fork_epoch: self.bellatrix_fork_epoch,
            bellatrix_fork_version: self.bellatrix_fork_version,
            capella_fork_epoch: self.capella_fork_epoch,
            capella_fork_version: self.capella_fork_version,
            deneb_fork_epoch: self.deneb_fork_epoch,
            deneb_fork_version: self.deneb_fork_version,
            electra_fork_epoch: self.electra_fork_epoch,
            electra_fork_version: self.electra_fork_version,
            fulu_fork_epoch: self.fulu_fork_epoch,
            fulu_fork_version: self.fulu_fork_version,
            gloas_fork_epoch,
            gloas_fork_version,
        }
    }

    /// Activation epoch and version of each fork from Phase0 to Fulu.
    ///
    /// Gloas is not here: it is [`Self::gloas_fork`], because a beacon node
    /// that did not get the upgrade yet does not schedule it. To look up a fork by chain, find the preset in [`all`] by
    /// [`Self::genesis_validators_root`].
    pub fn forks(&self) -> [(ForkName, Epoch, Version); 7] {
        [
            (ForkName::Phase0, 0, self.genesis_fork_version),
            (ForkName::Altair, self.altair_fork_epoch, self.altair_fork_version),
            (ForkName::Bellatrix, self.bellatrix_fork_epoch, self.bellatrix_fork_version),
            (ForkName::Capella, self.capella_fork_epoch, self.capella_fork_version),
            (ForkName::Deneb, self.deneb_fork_epoch, self.deneb_fork_version),
            (ForkName::Electra, self.electra_fork_epoch, self.electra_fork_version),
            (ForkName::Fulu, self.fulu_fork_epoch, self.fulu_fork_version),
        ]
    }

    /// Lowercase `0x`-prefixed hex of [`Self::genesis_validators_root`].
    ///
    /// Derived from the byte constant — never a second literal.
    pub fn genesis_validators_root_hex(&self) -> String {
        format!("0x{}", hex::encode(self.genesis_validators_root))
    }

    /// Lowercase `0x`-prefixed hex of [`Self::genesis_fork_version`].
    ///
    /// Derived from the byte constant — never a second literal.
    pub fn genesis_fork_version_hex(&self) -> String {
        format!("0x{}", hex::encode(self.genesis_fork_version))
    }

    /// Lowercase `0x`-prefixed hex of [`Self::capella_fork_version`].
    ///
    /// Derived from the byte constant — never a second literal.
    pub fn capella_fork_version_hex(&self) -> String {
        format!("0x{}", hex::encode(self.capella_fork_version))
    }
}

fn loaded() -> &'static [NetworkPreset; 4] {
    static PRESETS: LazyLock<[NetworkPreset; 4]> = LazyLock::new(|| {
        [
            preset_from(network_config::Network::Mainnet),
            preset_from(network_config::Network::Hoodi),
            preset_from(network_config::Network::Holesky),
            preset_from(network_config::Network::Sepolia),
        ]
    });
    &PRESETS
}

fn preset_from(network: network_config::Network) -> NetworkPreset {
    let config = network_config::ChainConfig::load(network)
        .unwrap_or_else(|err| panic!("pinned {network} config loads: {err}"));
    let schedule = ForkSchedule::from_chain_config(&config)
        .unwrap_or_else(|err| panic!("pinned {network} fork schedule: {err}"));
    let genesis = network.genesis().unwrap_or_else(|| panic!("pinned {network} genesis"));
    let gloas_fork = (schedule.gloas_fork_epoch != u64::MAX)
        .then_some((schedule.gloas_fork_epoch, schedule.gloas_fork_version));
    NetworkPreset {
        name: network.name(),
        genesis_fork_version: schedule.genesis_fork_version,
        genesis_validators_root: genesis.genesis_validators_root,
        altair_fork_epoch: schedule.altair_fork_epoch,
        altair_fork_version: schedule.altair_fork_version,
        bellatrix_fork_epoch: schedule.bellatrix_fork_epoch,
        bellatrix_fork_version: schedule.bellatrix_fork_version,
        capella_fork_epoch: schedule.capella_fork_epoch,
        capella_fork_version: schedule.capella_fork_version,
        deneb_fork_epoch: schedule.deneb_fork_epoch,
        deneb_fork_version: schedule.deneb_fork_version,
        electra_fork_epoch: schedule.electra_fork_epoch,
        electra_fork_version: schedule.electra_fork_version,
        fulu_fork_epoch: schedule.fulu_fork_epoch,
        fulu_fork_version: schedule.fulu_fork_version,
        gloas_fork,
        genesis_time: genesis.genesis_time,
    }
}

/// Every named preset, in the order mainnet, hoodi, holesky, sepolia.
pub fn all() -> &'static [NetworkPreset] {
    loaded()
}

/// Resolve a named preset by case-insensitive name.
///
/// Returns `None` for unknown names (including `"custom"` — that is not a preset).
pub fn from_name(name: &str) -> Option<&'static NetworkPreset> {
    let lower = name.to_ascii_lowercase();
    all().iter().find(|preset| preset.name == lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------------------
    // KAT anchors — copy-pasted from the two existing sources of truth.
    // Write by paste only; never retype. These pin RF3-03 against drift.
    // ---------------------------------------------------------------------------

    /// Byte literals copied from `bin/rvc-keygen/src/network.rs`.
    struct KeygenKat {
        name: &'static str,
        genesis_fork_version: [u8; 4],
        genesis_validators_root: [u8; 32],
        capella_fork_version: [u8; 4],
    }

    /// Hex + genesis_time literals copied from `crates/vc/rvc/src/config/network.rs`.
    struct RvcKat {
        name: &'static str,
        genesis_validators_root_hex: &'static str,
        genesis_time: u64,
    }

    const KEYGEN_KATS: &[KeygenKat] = &[
        KeygenKat {
            name: "mainnet",
            genesis_fork_version: [0x00, 0x00, 0x00, 0x00],
            genesis_validators_root: [
                0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f,
                0xdd, 0x4e, 0x54, 0xbf, 0xe9, 0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f,
                0x51, 0x1b, 0xfe, 0x95,
            ],
            capella_fork_version: [0x03, 0x00, 0x00, 0x00],
        },
        KeygenKat {
            name: "hoodi",
            genesis_fork_version: [0x10, 0x00, 0x09, 0x10],
            genesis_validators_root: [
                0x21, 0x2f, 0x13, 0xfc, 0x4d, 0xf0, 0x78, 0xb6, 0xcb, 0x7d, 0xb2, 0x28, 0xf1, 0xc8,
                0x30, 0x75, 0x66, 0xdc, 0xec, 0xf9, 0x00, 0x86, 0x74, 0x01, 0xa9, 0x20, 0x23, 0xd7,
                0xba, 0x99, 0xcb, 0x5f,
            ],
            capella_fork_version: [0x40, 0x00, 0x09, 0x10],
        },
        KeygenKat {
            name: "holesky",
            genesis_fork_version: [0x01, 0x01, 0x70, 0x00],
            genesis_validators_root: [
                0x91, 0x43, 0xaa, 0x7c, 0x61, 0x5a, 0x7f, 0x71, 0x15, 0xe2, 0xb6, 0xaa, 0xc3, 0x19,
                0xc0, 0x35, 0x29, 0xdf, 0x82, 0x42, 0xae, 0x70, 0x5f, 0xba, 0x9d, 0xf3, 0x9b, 0x79,
                0xc5, 0x9f, 0xa8, 0xb1,
            ],
            capella_fork_version: [0x04, 0x01, 0x70, 0x00],
        },
        KeygenKat {
            name: "sepolia",
            genesis_fork_version: [0x90, 0x00, 0x00, 0x69],
            genesis_validators_root: [
                0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61,
                0x05, 0x2a, 0xcf, 0x3f, 0x92, 0x09, 0xc0, 0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09,
                0xed, 0x9b, 0x80, 0x78,
            ],
            capella_fork_version: [0x90, 0x00, 0x00, 0x72],
        },
    ];

    const RVC_KATS: &[RvcKat] = &[
        RvcKat {
            name: "mainnet",
            genesis_validators_root_hex:
                "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
            genesis_time: 1606824023,
        },
        RvcKat {
            name: "hoodi",
            genesis_validators_root_hex:
                "0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f",
            genesis_time: 1742213400,
        },
        RvcKat {
            name: "holesky",
            genesis_validators_root_hex:
                "0x9143aa7c615a7f7115e2b6aac319c03529df8242ae705fba9df39b79c59fa8b1",
            genesis_time: 1695902400,
        },
        RvcKat {
            name: "sepolia",
            genesis_validators_root_hex:
                "0xd8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
            genesis_time: 1655733600,
        },
    ];

    /// Fork keys of the official network configs, copied as text.
    ///
    /// - mainnet: `configs/mainnet.yaml` of `ethereum/consensus-specs` at `a0d94fdc844c713f44e80e5ab53b57c497f24bed`
    /// - hoodi: `metadata/config.yaml` of `eth-clients/hoodi` at `615af5e5c734f1515f1ee1b9f935220bb2601b50`
    /// - holesky: `metadata/config.yaml` of `eth-clients/holesky` at `8aec65f11f0c986d6b76b2eb902420635eb9b815`
    /// - sepolia: `metadata/config.yaml` of `eth-clients/sepolia` at `ddd2eb069df914017a3a40672dfb56e7e895e129`
    const CONFIG_KATS: &[(&str, &str)] = &[
        (
            "mainnet",
            "GENESIS_FORK_VERSION: 0x00000000
             ALTAIR_FORK_VERSION: 0x01000000
             ALTAIR_FORK_EPOCH: 74240
             BELLATRIX_FORK_VERSION: 0x02000000
             BELLATRIX_FORK_EPOCH: 144896
             CAPELLA_FORK_VERSION: 0x03000000
             CAPELLA_FORK_EPOCH: 194048
             DENEB_FORK_VERSION: 0x04000000
             DENEB_FORK_EPOCH: 269568
             ELECTRA_FORK_VERSION: 0x05000000
             ELECTRA_FORK_EPOCH: 364032
             FULU_FORK_VERSION: 0x06000000
             FULU_FORK_EPOCH: 411392
             GLOAS_FORK_VERSION: 0x07000000
             GLOAS_FORK_EPOCH: 18446744073709551615",
        ),
        (
            "hoodi",
            "GENESIS_FORK_VERSION: 0x10000910
             ALTAIR_FORK_VERSION: 0x20000910
             ALTAIR_FORK_EPOCH: 0
             BELLATRIX_FORK_VERSION: 0x30000910
             BELLATRIX_FORK_EPOCH: 0
             CAPELLA_FORK_VERSION: 0x40000910
             CAPELLA_FORK_EPOCH: 0
             DENEB_FORK_VERSION: 0x50000910
             DENEB_FORK_EPOCH: 0
             ELECTRA_FORK_VERSION: 0x60000910
             ELECTRA_FORK_EPOCH: 2048
             FULU_FORK_VERSION: 0x70000910
             FULU_FORK_EPOCH: 50688
             GLOAS_FORK_VERSION: 0x80000910
             GLOAS_FORK_EPOCH: 143616",
        ),
        (
            "holesky",
            "GENESIS_FORK_VERSION: 0x01017000
             ALTAIR_FORK_VERSION: 0x02017000
             ALTAIR_FORK_EPOCH: 0
             BELLATRIX_FORK_VERSION: 0x03017000
             BELLATRIX_FORK_EPOCH: 0
             CAPELLA_FORK_VERSION: 0x04017000
             CAPELLA_FORK_EPOCH: 256
             DENEB_FORK_VERSION: 0x05017000
             DENEB_FORK_EPOCH: 29696
             ELECTRA_FORK_VERSION: 0x06017000
             ELECTRA_FORK_EPOCH: 115968
             FULU_FORK_VERSION: 0x07017000
             FULU_FORK_EPOCH: 165120",
        ),
        (
            "sepolia",
            "GENESIS_FORK_VERSION: 0x90000069
             ALTAIR_FORK_VERSION: 0x90000070
             ALTAIR_FORK_EPOCH: 50
             BELLATRIX_FORK_VERSION: 0x90000071
             BELLATRIX_FORK_EPOCH: 100
             CAPELLA_FORK_VERSION: 0x90000072
             CAPELLA_FORK_EPOCH: 56832
             DENEB_FORK_VERSION: 0x90000073
             DENEB_FORK_EPOCH: 132608
             ELECTRA_FORK_VERSION: 0x90000074
             ELECTRA_FORK_EPOCH: 222464
             FULU_FORK_VERSION: 0x90000075
             FULU_FORK_EPOCH: 272640
             GLOAS_FORK_VERSION: 0x90000076
             GLOAS_FORK_EPOCH: 353024",
        ),
    ];

    #[test]
    fn preset_forks_match_the_official_network_configs() {
        assert_eq!(CONFIG_KATS.len(), all().len());
        for (name, config) in CONFIG_KATS {
            let value = |key: String| {
                config
                    .lines()
                    .find_map(|line| line.trim().strip_prefix(&format!("{key}: ")))
                    .unwrap_or_else(|| panic!("{name}: no {key}"))
            };
            for (fork, epoch, version) in from_name(name).expect("preset").forks() {
                let key = fork.as_ref().to_ascii_uppercase();
                let (version_key, want_epoch) = if fork == ForkName::Phase0 {
                    ("GENESIS_FORK_VERSION".to_string(), "0")
                } else {
                    (format!("{key}_FORK_VERSION"), value(format!("{key}_FORK_EPOCH")))
                };
                assert_eq!(epoch.to_string(), want_epoch, "{name} {fork:?} epoch");
                assert_eq!(
                    format!("0x{}", hex::encode(version)),
                    value(version_key),
                    "{name} {fork:?} version"
                );
            }
        }
    }

    /// A config without `GLOAS_FORK_EPOCH`, or with the far-future epoch, does
    /// not schedule Gloas.
    #[test]
    fn preset_gloas_fork_matches_the_official_network_configs() {
        for (name, config) in CONFIG_KATS {
            let value = |key: &str| {
                config.lines().find_map(|line| line.trim().strip_prefix(&format!("{key}: ")))
            };
            let want = value("GLOAS_FORK_EPOCH")
                .filter(|epoch| *epoch != u64::MAX.to_string())
                .map(|epoch| {
                    let version = value("GLOAS_FORK_VERSION").expect("version");
                    (epoch.to_string(), version.to_string())
                });
            let got = from_name(name)
                .expect("preset")
                .gloas_fork
                .map(|(epoch, version)| (epoch.to_string(), format!("0x{}", hex::encode(version))));
            assert_eq!(got, want, "{name}");
        }
    }

    /// Each named preset is the pinned `network-config` chain: fork scalars and genesis.
    #[test]
    fn presets_read_the_pinned_chain_config() {
        for network in network_config::Network::ALL {
            let config = network_config::ChainConfig::load(network).unwrap();
            let preset = from_name(network.name()).unwrap();
            let name = network.name();
            let genesis = network.genesis().unwrap();
            let uint = |key| config.required_uint(key).unwrap();
            let version = |key| config.required_version(key).unwrap();
            assert_eq!(preset.name, name);
            assert_eq!(preset.genesis_time, genesis.genesis_time, "{name}");
            assert_eq!(preset.genesis_validators_root, genesis.genesis_validators_root, "{name}");
            assert_eq!(preset.genesis_fork_version, version("GENESIS_FORK_VERSION"), "{name}");
            assert_eq!(preset.altair_fork_epoch, uint("ALTAIR_FORK_EPOCH"), "{name}");
            assert_eq!(preset.altair_fork_version, version("ALTAIR_FORK_VERSION"), "{name}");
            assert_eq!(preset.bellatrix_fork_epoch, uint("BELLATRIX_FORK_EPOCH"), "{name}");
            assert_eq!(preset.bellatrix_fork_version, version("BELLATRIX_FORK_VERSION"), "{name}");
            assert_eq!(preset.capella_fork_epoch, uint("CAPELLA_FORK_EPOCH"), "{name}");
            assert_eq!(preset.capella_fork_version, version("CAPELLA_FORK_VERSION"), "{name}");
            assert_eq!(preset.deneb_fork_epoch, uint("DENEB_FORK_EPOCH"), "{name}");
            assert_eq!(preset.deneb_fork_version, version("DENEB_FORK_VERSION"), "{name}");
            assert_eq!(preset.electra_fork_epoch, uint("ELECTRA_FORK_EPOCH"), "{name}");
            assert_eq!(preset.electra_fork_version, version("ELECTRA_FORK_VERSION"), "{name}");
            assert_eq!(preset.fulu_fork_epoch, uint("FULU_FORK_EPOCH"), "{name}");
            assert_eq!(preset.fulu_fork_version, version("FULU_FORK_VERSION"), "{name}");
            let gloas_epoch = config.optional_uint("GLOAS_FORK_EPOCH").unwrap();
            let gloas_version = config.optional_version("GLOAS_FORK_VERSION").unwrap();
            let want = match (gloas_epoch, gloas_version) {
                (Some(epoch), Some(version)) if epoch != u64::MAX => Some((epoch, version)),
                _ => None,
            };
            assert_eq!(preset.gloas_fork, want, "{name}");
            assert_eq!(
                preset.fork_schedule(),
                ForkSchedule::from_chain_config(&config).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn hoodi_and_sepolia_schedule_gloas_and_mainnet_and_holesky_do_not() {
        assert_eq!(NetworkPreset::hoodi().gloas_fork, Some((143_616, [0x80, 0x00, 0x09, 0x10])));
        assert_eq!(NetworkPreset::sepolia().gloas_fork, Some((353_024, [0x90, 0x00, 0x00, 0x76])));
        assert_eq!(NetworkPreset::mainnet().gloas_fork, None);
        assert_eq!(NetworkPreset::holesky().gloas_fork, None);
    }

    #[test]
    fn test_preset_hex_accessor_matches_keygen_byte_literal() {
        assert_eq!(KEYGEN_KATS.len(), 4);
        assert_eq!(all().len(), 4);

        for kat in KEYGEN_KATS {
            let preset = from_name(kat.name).expect("preset must exist for keygen KAT name");
            assert_eq!(
                preset.genesis_validators_root, kat.genesis_validators_root,
                "GVR bytes mismatch for {}",
                kat.name
            );
            assert_eq!(
                preset.genesis_fork_version, kat.genesis_fork_version,
                "genesis fork version mismatch for {}",
                kat.name
            );
            assert_eq!(
                preset.capella_fork_version, kat.capella_fork_version,
                "capella fork version mismatch for {}",
                kat.name
            );
        }

        for kat in RVC_KATS {
            let preset = from_name(kat.name).expect("preset must exist for rvc KAT name");
            assert_eq!(
                preset.genesis_validators_root_hex(),
                kat.genesis_validators_root_hex,
                "GVR hex accessor mismatch for {}",
                kat.name
            );
        }
    }

    #[test]
    fn test_genesis_time_matches_rvc_config_literals() {
        for kat in RVC_KATS {
            let preset = from_name(kat.name).expect("preset must exist");
            assert_eq!(
                preset.genesis_time, kat.genesis_time,
                "genesis_time mismatch for {}",
                kat.name
            );
        }
    }

    #[test]
    fn test_from_name_is_case_insensitive_and_rejects_unknown() {
        assert_eq!(from_name("mainnet").map(|p| p.name), Some("mainnet"));
        assert_eq!(from_name("MAINNET").map(|p| p.name), Some("mainnet"));
        assert_eq!(from_name("MainNet").map(|p| p.name), Some("mainnet"));
        assert_eq!(from_name("hoodi").map(|p| p.name), Some("hoodi"));
        assert_eq!(from_name("HOODI").map(|p| p.name), Some("hoodi"));
        assert_eq!(from_name("holesky").map(|p| p.name), Some("holesky"));
        assert_eq!(from_name("HOLESKY").map(|p| p.name), Some("holesky"));
        assert_eq!(from_name("sepolia").map(|p| p.name), Some("sepolia"));
        assert_eq!(from_name("SEPOLIA").map(|p| p.name), Some("sepolia"));

        assert!(from_name("unknown").is_none());
        assert!(from_name("custom").is_none());
        assert!(from_name("goerli").is_none());
        assert!(from_name("").is_none());
    }

    #[test]
    fn test_all_networks_have_distinct_gvr() {
        let mut seen = std::collections::HashSet::new();
        for preset in all() {
            assert!(
                seen.insert(preset.genesis_validators_root),
                "duplicate GVR for network {}",
                preset.name
            );
        }
        assert_eq!(seen.len(), all().len());
    }

    #[test]
    fn test_hex_accessors_are_derived_from_bytes() {
        for preset in all() {
            let expected_gvr = format!("0x{}", hex::encode(preset.genesis_validators_root));
            let expected_genesis_fv = format!("0x{}", hex::encode(preset.genesis_fork_version));
            let expected_capella_fv = format!("0x{}", hex::encode(preset.capella_fork_version));
            assert_eq!(preset.genesis_validators_root_hex(), expected_gvr);
            assert_eq!(preset.genesis_fork_version_hex(), expected_genesis_fv);
            assert_eq!(preset.capella_fork_version_hex(), expected_capella_fv);
            assert!(preset.genesis_validators_root_hex().starts_with("0x"));
            assert_eq!(preset.genesis_validators_root_hex().len(), 2 + 64);
            assert_eq!(preset.genesis_fork_version_hex().len(), 2 + 8);
        }
    }

    #[test]
    fn test_all_lists_every_named_const() {
        assert_eq!(all().len(), 4);
        assert_eq!(all()[0], *NetworkPreset::mainnet());
        assert_eq!(all()[1], *NetworkPreset::hoodi());
        assert_eq!(all()[2], *NetworkPreset::holesky());
        assert_eq!(all()[3], *NetworkPreset::sepolia());
    }
}
