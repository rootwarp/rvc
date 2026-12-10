//! Named network presets (mainnet / hoodi / holesky / sepolia).
//!
//! Single source of truth for genesis fork version, genesis validators root (GVR),
//! Capella fork version, and genesis time. Byte fields are authoritative; hex
//! accessors format those bytes so no hex literal is written twice.
//!
//! Consumers (keygen, rvc config) adopt this table in RF3-04. `Custom` is not
//! modelled here — it is an `Option`-returning concern on the rvc side.

use crate::{Epoch, ForkName, Root, Version};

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
    pub const MAINNET: Self = Self {
        name: "mainnet",
        genesis_fork_version: [0x00, 0x00, 0x00, 0x00],
        genesis_validators_root: [
            0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f,
            0xdd, 0x4e, 0x54, 0xbf, 0xe9, 0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f,
            0x51, 0x1b, 0xfe, 0x95,
        ],
        altair_fork_epoch: 74240,
        altair_fork_version: [0x01, 0x00, 0x00, 0x00],
        bellatrix_fork_epoch: 144896,
        bellatrix_fork_version: [0x02, 0x00, 0x00, 0x00],
        capella_fork_epoch: 194048,
        capella_fork_version: [0x03, 0x00, 0x00, 0x00],
        deneb_fork_epoch: 269568,
        deneb_fork_version: [0x04, 0x00, 0x00, 0x00],
        electra_fork_epoch: 364032,
        electra_fork_version: [0x05, 0x00, 0x00, 0x00],
        fulu_fork_epoch: 411392,
        fulu_fork_version: [0x06, 0x00, 0x00, 0x00],
        gloas_fork: None,
        genesis_time: 1606824023,
    };

    /// Hoodi testnet.
    pub const HOODI: Self = Self {
        name: "hoodi",
        genesis_fork_version: [0x10, 0x00, 0x09, 0x10],
        genesis_validators_root: [
            0x21, 0x2f, 0x13, 0xfc, 0x4d, 0xf0, 0x78, 0xb6, 0xcb, 0x7d, 0xb2, 0x28, 0xf1, 0xc8,
            0x30, 0x75, 0x66, 0xdc, 0xec, 0xf9, 0x00, 0x86, 0x74, 0x01, 0xa9, 0x20, 0x23, 0xd7,
            0xba, 0x99, 0xcb, 0x5f,
        ],
        altair_fork_epoch: 0,
        altair_fork_version: [0x20, 0x00, 0x09, 0x10],
        bellatrix_fork_epoch: 0,
        bellatrix_fork_version: [0x30, 0x00, 0x09, 0x10],
        capella_fork_epoch: 0,
        capella_fork_version: [0x40, 0x00, 0x09, 0x10],
        deneb_fork_epoch: 0,
        deneb_fork_version: [0x50, 0x00, 0x09, 0x10],
        electra_fork_epoch: 2048,
        electra_fork_version: [0x60, 0x00, 0x09, 0x10],
        fulu_fork_epoch: 50688,
        fulu_fork_version: [0x70, 0x00, 0x09, 0x10],
        // eth-clients/hoodi `metadata/config.yaml` at 615af5e5c734f1515f1ee1b9f935220bb2601b50.
        gloas_fork: Some((143616, [0x80, 0x00, 0x09, 0x10])),
        genesis_time: 1742213400,
    };

    /// Holesky testnet.
    pub const HOLESKY: Self = Self {
        name: "holesky",
        genesis_fork_version: [0x01, 0x01, 0x70, 0x00],
        genesis_validators_root: [
            0x91, 0x43, 0xaa, 0x7c, 0x61, 0x5a, 0x7f, 0x71, 0x15, 0xe2, 0xb6, 0xaa, 0xc3, 0x19,
            0xc0, 0x35, 0x29, 0xdf, 0x82, 0x42, 0xae, 0x70, 0x5f, 0xba, 0x9d, 0xf3, 0x9b, 0x79,
            0xc5, 0x9f, 0xa8, 0xb1,
        ],
        altair_fork_epoch: 0,
        altair_fork_version: [0x02, 0x01, 0x70, 0x00],
        bellatrix_fork_epoch: 0,
        bellatrix_fork_version: [0x03, 0x01, 0x70, 0x00],
        capella_fork_epoch: 256,
        capella_fork_version: [0x04, 0x01, 0x70, 0x00],
        deneb_fork_epoch: 29696,
        deneb_fork_version: [0x05, 0x01, 0x70, 0x00],
        electra_fork_epoch: 115968,
        electra_fork_version: [0x06, 0x01, 0x70, 0x00],
        fulu_fork_epoch: 165120,
        fulu_fork_version: [0x07, 0x01, 0x70, 0x00],
        gloas_fork: None,
        genesis_time: 1695902400,
    };

    /// Sepolia testnet.
    pub const SEPOLIA: Self = Self {
        name: "sepolia",
        genesis_fork_version: [0x90, 0x00, 0x00, 0x69],
        genesis_validators_root: [
            0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61,
            0x05, 0x2a, 0xcf, 0x3f, 0x92, 0x09, 0xc0, 0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09,
            0xed, 0x9b, 0x80, 0x78,
        ],
        altair_fork_epoch: 50,
        altair_fork_version: [0x90, 0x00, 0x00, 0x70],
        bellatrix_fork_epoch: 100,
        bellatrix_fork_version: [0x90, 0x00, 0x00, 0x71],
        capella_fork_epoch: 56832,
        capella_fork_version: [0x90, 0x00, 0x00, 0x72],
        deneb_fork_epoch: 132608,
        deneb_fork_version: [0x90, 0x00, 0x00, 0x73],
        electra_fork_epoch: 222464,
        electra_fork_version: [0x90, 0x00, 0x00, 0x74],
        fulu_fork_epoch: 272640,
        fulu_fork_version: [0x90, 0x00, 0x00, 0x75],
        // eth-clients/sepolia `metadata/config.yaml` at ddd2eb069df914017a3a40672dfb56e7e895e129.
        gloas_fork: Some((353024, [0x90, 0x00, 0x00, 0x76])),
        genesis_time: 1655733600,
    };

    /// Activation epoch and version of each fork from Phase0 to Fulu.
    ///
    /// Gloas is not here: it is [`Self::gloas_fork`], because a beacon node
    /// that did not get the upgrade yet does not schedule it. To look up a fork by chain, find the preset in [`ALL`] by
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

/// Module-level aliases matching the historical free-const style in keygen.
pub const MAINNET: NetworkPreset = NetworkPreset::MAINNET;
pub const HOODI: NetworkPreset = NetworkPreset::HOODI;
pub const HOLESKY: NetworkPreset = NetworkPreset::HOLESKY;
pub const SEPOLIA: NetworkPreset = NetworkPreset::SEPOLIA;

/// All known named presets, in declaration order.
pub const ALL: &[&NetworkPreset] = &[
    &NetworkPreset::MAINNET,
    &NetworkPreset::HOODI,
    &NetworkPreset::HOLESKY,
    &NetworkPreset::SEPOLIA,
];

/// Resolve a named preset by case-insensitive name.
///
/// Returns `None` for unknown names (including `"custom"` — that is not a preset).
pub fn from_name(name: &str) -> Option<&'static NetworkPreset> {
    let lower = name.to_ascii_lowercase();
    ALL.iter().copied().find(|p| p.name == lower)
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
        assert_eq!(CONFIG_KATS.len(), ALL.len());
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

    #[test]
    fn hoodi_and_sepolia_schedule_gloas_and_mainnet_and_holesky_do_not() {
        assert_eq!(NetworkPreset::HOODI.gloas_fork, Some((143_616, [0x80, 0x00, 0x09, 0x10])));
        assert_eq!(NetworkPreset::SEPOLIA.gloas_fork, Some((353_024, [0x90, 0x00, 0x00, 0x76])));
        assert_eq!(NetworkPreset::MAINNET.gloas_fork, None);
        assert_eq!(NetworkPreset::HOLESKY.gloas_fork, None);
    }

    #[test]
    fn test_preset_hex_accessor_matches_keygen_byte_literal() {
        assert_eq!(KEYGEN_KATS.len(), 4);
        assert_eq!(ALL.len(), 4);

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
        for preset in ALL {
            assert!(
                seen.insert(preset.genesis_validators_root),
                "duplicate GVR for network {}",
                preset.name
            );
        }
        assert_eq!(seen.len(), ALL.len());
    }

    #[test]
    fn test_hex_accessors_are_derived_from_bytes() {
        for preset in ALL {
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
        assert_eq!(ALL.len(), 4);
        assert_eq!(*ALL[0], NetworkPreset::MAINNET);
        assert_eq!(*ALL[1], NetworkPreset::HOODI);
        assert_eq!(*ALL[2], NetworkPreset::HOLESKY);
        assert_eq!(*ALL[3], NetworkPreset::SEPOLIA);
        // Free aliases match associated consts.
        assert_eq!(MAINNET, NetworkPreset::MAINNET);
        assert_eq!(HOODI, NetworkPreset::HOODI);
        assert_eq!(HOLESKY, NetworkPreset::HOLESKY);
        assert_eq!(SEPOLIA, NetworkPreset::SEPOLIA);
    }
}
