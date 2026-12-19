//! `/eth/v1/config/{spec,fork_schedule,deposit_contract}` (beacon-APIs `01e99a6`
//! `apis/config/`), all built once from the network's [`ChainConfig`] ([`ConfigData::new`]).
//!
//! - `spec` holds every `config.yaml` value as written, every value of the `PRESET_BASE` preset
//!   ([`preset_values`]) and the spec constants ([`SPEC_CONSTANTS`]): integers as decimal
//!   strings, `0x` values as hex strings, and the lists (`BLOB_SCHEDULE`, ...) as arrays of
//!   objects of strings. The node compiles the presets and constants in, so a config that gives
//!   one of them another value stops cl-api at startup. So does an unknown `PRESET_BASE`.
//! - `fork_schedule` lists every fork of the config, oldest first. That is phase0 at epoch 0 with
//!   `GENESIS_FORK_VERSION`, each of Altair to Electra that has a version and an epoch, then Fulu
//!   and Gloas from the [`ForkSchedule`](network_config::ForkSchedule). beacon-APIs asks for "all
//!   forks, past present and future, of which this node is aware", so a fork that the config puts
//!   at `FAR_FUTURE_EPOCH` is listed with that epoch. Gloas is not listed if the config has no
//!   Gloas keys.
//! - `deposit_contract` holds `DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS`. A config
//!   without them, or with values that do not parse, stops cl-api at startup.

use axum::body::Bytes;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::StatusCode;
use network_config::{
    preset_values, ChainConfig, ConfigError, ForkName, Version, FAR_FUTURE_EPOCH, SPEC_CONSTANTS,
};
use serde_json::{json, Map, Value};

use crate::server::{json_bytes, ApiState, JsonOnly};

/// The forks before Fulu that a config may have, oldest first.
const EARLIER_FORKS: [&str; 5] = ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA"];

/// The encoded config responses.
#[derive(Clone, Debug)]
pub struct ConfigData {
    spec: Bytes,
    fork_schedule: Bytes,
    deposit_contract: Bytes,
}

/// Why the network config cannot be served.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigDataError {
    #[error("the network config has no {0}")]
    Missing(&'static str),
    #[error("{key} = {value:?} in the network config is not {expected}")]
    Invalid {
        key: String,
        value: String,
        expected: &'static str,
    },
    /// The preset of `PRESET_BASE` cannot be read.
    #[error(transparent)]
    Preset(#[from] ConfigError),
}

impl ConfigData {
    /// The responses of `chain`.
    ///
    /// # Errors
    ///
    /// The deposit contract keys are missing or malformed, a fork key does not parse,
    /// `PRESET_BASE` is unknown, or the config changes a preset value or a constant.
    pub fn new(chain: &ChainConfig) -> Result<Self, ConfigDataError> {
        let encode = |data: Value| Bytes::from(json!({ "data": data }).to_string());
        Ok(Self {
            spec: encode(spec(chain)?),
            fork_schedule: encode(fork_schedule(chain)?),
            deposit_contract: encode(deposit_contract(chain)?),
        })
    }
}

/// The config routes.
pub fn routes() -> Router<ApiState> {
    let serve = |body: fn(&ConfigData) -> &Bytes| {
        get(
            move |_: JsonOnly, State(state): State<ApiState>| async move {
                json_bytes(StatusCode::OK, body(&state.config).clone())
            },
        )
    };
    Router::new()
        .route("/eth/v1/config/spec", serve(|c| &c.spec))
        .route("/eth/v1/config/fork_schedule", serve(|c| &c.fork_schedule))
        .route(
            "/eth/v1/config/deposit_contract",
            serve(|c| &c.deposit_contract),
        )
}

fn invalid(key: &str, value: &str, expected: &'static str) -> ConfigDataError {
    ConfigDataError::Invalid {
        key: key.to_owned(),
        value: value.to_owned(),
        expected,
    }
}

/// The config, then the preset values and constants that it does not have. Every scalar is a
/// string, and every list is an array of objects of strings.
fn spec(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let mut data: Map<String, Value> = chain
        .scalars()
        .map(|(key, value)| (key.to_owned(), Value::from(value)))
        .collect();
    for (key, records) in chain.lists() {
        let records = records
            .iter()
            .map(|record| {
                let fields = record
                    .iter()
                    .map(|(f, v)| (f.clone(), Value::from(v.as_str())));
                Value::Object(fields.collect())
            })
            .collect();
        data.insert(key.to_owned(), Value::Array(records));
    }
    let preset = preset_values(chain.preset_base())?;
    let preset = preset
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()));
    for (key, value) in preset.chain(SPEC_CONSTANTS.iter().copied()) {
        match chain.get(key) {
            None => {
                data.insert(key.to_owned(), Value::from(value));
            }
            Some(configured) if configured.eq_ignore_ascii_case(value) => {}
            Some(configured) => {
                let expected = "the value of the preset or of the spec constant";
                return Err(invalid(key, configured, expected));
            }
        }
    }
    Ok(Value::Object(data))
}

/// `0x` and 8 hex digits.
fn parse_version(s: &str) -> Option<Version> {
    let digits = s
        .strip_prefix("0x")
        .filter(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u32::from_str_radix(digits, 16).ok().map(u32::to_be_bytes)
}

fn hex(version: Version) -> String {
    format!("0x{:08x}", u32::from_be_bytes(version))
}

/// Phase0, the earlier forks the config has, then Fulu and Gloas.
fn fork_schedule(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let mut forks = vec![(chain.genesis_fork_version(), 0, String::new())];
    for name in EARLIER_FORKS {
        let (version_key, epoch_key) =
            (format!("{name}_FORK_VERSION"), format!("{name}_FORK_EPOCH"));
        let (Some(version), Some(epoch)) = (chain.get(&version_key), chain.get(&epoch_key)) else {
            continue;
        };
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| invalid(&epoch_key, epoch, "a uint64"))?;
        let version = parse_version(version)
            .ok_or_else(|| invalid(&version_key, version, "0x and 8 hex digits"))?;
        forks.push((version, epoch, epoch_key));
    }
    let schedule = chain.fork_schedule();
    for fork in ForkName::ALL {
        let key = format!("{}_FORK_EPOCH", fork.as_str().to_ascii_uppercase());
        if chain.get(&key).is_some() {
            let epoch = schedule.fork_epoch(fork).unwrap_or(FAR_FUTURE_EPOCH);
            forks.push((schedule.fork_version(fork), epoch, key));
        }
    }
    let (mut previous, mut previous_epoch) = (chain.genesis_fork_version(), 0);
    let mut data = Vec::with_capacity(forks.len());
    for (version, epoch, key) in forks {
        if epoch < previous_epoch {
            let expected = "at or after the epoch of the fork before it";
            return Err(invalid(&key, &epoch.to_string(), expected));
        }
        data.push(json!({
            "previous_version": hex(previous),
            "current_version": hex(version),
            "epoch": epoch.to_string(),
        }));
        (previous, previous_epoch) = (version, epoch);
    }
    Ok(Value::Array(data))
}

fn deposit_contract(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let get = |key: &'static str| chain.get(key).ok_or(ConfigDataError::Missing(key));
    let chain_id = get("DEPOSIT_CHAIN_ID")?;
    let chain_id: u64 = chain_id
        .parse()
        .map_err(|_| invalid("DEPOSIT_CHAIN_ID", chain_id, "a uint64"))?;
    let address = get("DEPOSIT_CONTRACT_ADDRESS")?;
    let digits = address.strip_prefix("0x").unwrap_or_default();
    if digits.len() != 40 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        let expected = "0x and 40 hex digits";
        return Err(invalid("DEPOSIT_CONTRACT_ADDRESS", address, expected));
    }
    Ok(json!({ "chain_id": chain_id.to_string(), "address": address }))
}

#[cfg(test)]
mod tests {
    use consensus_types::preset::{EthSpec, Mainnet, Minimal};
    use consensus_types::signing;
    use http::StatusCode;
    use network_config::{ChainConfig, ForkName, Network};
    use serde_json::{json, Value};
    use ssz_types::typenum::Unsigned;

    use super::*;
    use crate::node_state::NodeState;
    use crate::testing::{self, get, json, router};

    async fn data(chain: &ChainConfig, uri: &str) -> Value {
        let state = ApiState {
            config: std::sync::Arc::new(ConfigData::new(chain).unwrap()),
            ..testing::api_state(NodeState::new(testing::clock()))
        };
        let (status, headers, body) = get(&router(state), uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(headers[http::header::CONTENT_TYPE], "application/json");
        let body = json(&body);
        assert_eq!(body.as_object().unwrap().len(), 1, "only data: {body}");
        body["data"].clone()
    }

    fn is_hex(s: &str) -> bool {
        s.strip_prefix("0x")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    fn is_decimal(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    /// A devnet config with the deposit keys, `extra` lines and `from` replaced by `to`.
    fn devnet(from: &str, to: &str, extra: &str) -> ChainConfig {
        let text = format!(
            "{}DEPOSIT_CHAIN_ID: 3151908\n\
             DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa\n{extra}",
            ipc::testkit::devnet::DEVNET_CONFIG.replace(from, to)
        );
        ChainConfig::from_devnet_yaml(text.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn spec_string_integers() {
        for network in Network::ALL {
            let chain = ChainConfig::load(network).unwrap();
            let data = data(&chain, "/eth/v1/config/spec").await;
            let data = data.as_object().unwrap();
            // Every scalar, as written; every list, as an array.
            let scalars: Vec<(&str, &str)> = chain.scalars().collect();
            assert!(scalars.len() > 50, "{network}");
            for (key, records) in chain.lists() {
                assert_eq!(data[key].as_array().unwrap().len(), records.len(), "{key}");
            }
            // Then every preset value and constant. None of them is also in the config.
            let preset = preset_values(chain.preset_base()).unwrap().len();
            let config = scalars.len() + chain.lists().count();
            assert_eq!(
                data.len(),
                config + preset + SPEC_CONSTANTS.len(),
                "{network}"
            );
            for (key, value) in &scalars {
                assert_eq!(data[*key], Value::String((*value).into()), "{key}");
            }
            // Only strings: integers in decimal, the rest in hex, two names.
            for (key, value) in data {
                match value {
                    Value::String(s) => assert!(
                        is_decimal(s)
                            || is_hex(s)
                            || ["PRESET_BASE", "CONFIG_NAME"].contains(&key.as_str()),
                        "{network} {key} = {s:?}"
                    ),
                    Value::Array(records) => {
                        assert!(!records.is_empty(), "{key}");
                        for record in records {
                            for (field, v) in record.as_object().unwrap() {
                                assert!(v.as_str().is_some_and(is_decimal), "{key}.{field} = {v}");
                            }
                        }
                    }
                    other => panic!("{network} {key} = {other}: not a string"),
                }
            }
            // The blob schedule, from the typed reader.
            let blobs: Vec<Value> = chain
                .blob_schedule()
                .iter()
                .map(|b| {
                    json!({
                        "EPOCH": b.epoch.to_string(),
                        "MAX_BLOBS_PER_BLOCK": b.max_blobs_per_block.to_string(),
                    })
                })
                .collect();
            assert_eq!(data["BLOB_SCHEDULE"], Value::Array(blobs), "{network}");
        }
        // Sepolia, spelled out.
        let data = data(
            &ChainConfig::load(Network::Sepolia).unwrap(),
            "/eth/v1/config/spec",
        )
        .await;
        assert_eq!(data["SECONDS_PER_SLOT"], "12");
        assert_eq!(data["SLOT_DURATION_MS"], "12000");
        assert_eq!(data["DEPOSIT_CHAIN_ID"], "11155111");
        assert_eq!(data["GLOAS_FORK_EPOCH"], "353024");
        assert_eq!(data["TERMINAL_TOTAL_DIFFICULTY"], "17000000000000000");
        assert_eq!(data["FULU_FORK_VERSION"], "0x90000075");
        assert_eq!(data["PRESET_BASE"], "mainnet");
        assert_eq!(data["CONFIG_NAME"], "sepolia");
        assert_eq!(
            data["BLOB_SCHEDULE"],
            json!([
                {"EPOCH": "274176", "MAX_BLOBS_PER_BLOCK": "15"},
                {"EPOCH": "275712", "MAX_BLOBS_PER_BLOCK": "21"},
            ])
        );
        assert_eq!(
            data["GAS_LIMIT_SCHEDULE"],
            json!([{"EPOCH": "353024", "GAS_LIMIT": "200000000"}])
        );
    }

    /// Asserts that `data` has each `(key, value)` of `expected`.
    fn assert_values(data: &Value, expected: &[(&str, String)]) {
        for (key, value) in expected {
            assert_eq!(data[*key], Value::String(value.clone()), "{key}");
        }
    }

    /// The preset values that the node compiles in, by their spec name.
    fn compiled_preset<E: EthSpec>() -> Vec<(&'static str, String)> {
        let lengths = [
            ("SLOTS_PER_EPOCH", E::SlotsPerEpoch::to_u64()),
            (
                "SLOTS_PER_HISTORICAL_ROOT",
                E::SlotsPerHistoricalRoot::to_u64(),
            ),
            ("HISTORICAL_ROOTS_LIMIT", E::HistoricalRootsLimit::to_u64()),
            (
                "EPOCHS_PER_HISTORICAL_VECTOR",
                E::EpochsPerHistoricalVector::to_u64(),
            ),
            (
                "EPOCHS_PER_SLASHINGS_VECTOR",
                E::EpochsPerSlashingsVector::to_u64(),
            ),
            (
                "VALIDATOR_REGISTRY_LIMIT",
                E::ValidatorRegistryLimit::to_u64(),
            ),
            (
                "MAX_VALIDATORS_PER_COMMITTEE",
                E::MaxValidatorsPerCommittee::to_u64(),
            ),
            ("MAX_COMMITTEES_PER_SLOT", E::MaxCommitteesPerSlot::to_u64()),
            ("SYNC_COMMITTEE_SIZE", E::SyncCommitteeSize::to_u64()),
            ("MAX_PROPOSER_SLASHINGS", E::MaxProposerSlashings::to_u64()),
            (
                "MAX_ATTESTER_SLASHINGS_ELECTRA",
                E::MaxAttesterSlashings::to_u64(),
            ),
            ("MAX_ATTESTATIONS_ELECTRA", E::MaxAttestations::to_u64()),
            ("MAX_DEPOSITS", E::MaxDeposits::to_u64()),
            ("MAX_VOLUNTARY_EXITS", E::MaxVoluntaryExits::to_u64()),
            (
                "MAX_BLS_TO_EXECUTION_CHANGES",
                E::MaxBlsToExecutionChanges::to_u64(),
            ),
            (
                "MAX_WITHDRAWALS_PER_PAYLOAD",
                E::MaxWithdrawalsPerPayload::to_u64(),
            ),
            (
                "MAX_BLOB_COMMITMENTS_PER_BLOCK",
                E::MaxBlobCommitmentsPerBlock::to_u64(),
            ),
            ("PENDING_DEPOSITS_LIMIT", E::PendingDepositsLimit::to_u64()),
            (
                "PENDING_PARTIAL_WITHDRAWALS_LIMIT",
                E::PendingPartialWithdrawalsLimit::to_u64(),
            ),
            (
                "PENDING_CONSOLIDATIONS_LIMIT",
                E::PendingConsolidationsLimit::to_u64(),
            ),
            ("NUMBER_OF_COLUMNS", E::NumberOfColumns::to_u64()),
            ("PTC_SIZE", E::PtcSize::to_u64()),
            (
                "MAX_PAYLOAD_ATTESTATIONS",
                E::MaxPayloadAttestations::to_u64(),
            ),
            ("SHUFFLE_ROUND_COUNT", E::SHUFFLE_ROUND_COUNT.into()),
            (
                "MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE",
                E::MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE,
            ),
        ];
        lengths.map(|(key, value)| (key, value.to_string())).into()
    }

    /// The values of `PRESET_BASE`'s preset, from phase0 to Gloas: those the node compiles in,
    /// and a few spelled out from `presets/{mainnet,minimal}` at consensus-specs v1.7.0-beta.4.
    #[tokio::test]
    async fn spec_has_the_presets_of_the_preset_base() {
        const SPEC: &str = "/eth/v1/config/spec";
        for network in Network::ALL {
            let mainnet = data(&ChainConfig::load(network).unwrap(), SPEC).await;
            assert_values(&mainnet, &compiled_preset::<Mainnet>());
            assert_eq!(mainnet["SLOTS_PER_EPOCH"], "32", "{network}");
            assert_eq!(mainnet["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"], "256");
            assert_eq!(mainnet["MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP"], "16384");
            assert_eq!(mainnet["FIELD_ELEMENTS_PER_BLOB"], "4096");
            assert_eq!(mainnet["MAX_BUILDERS_PER_WITHDRAWALS_SWEEP"], "16384");
        }
        let minimal = data(&devnet("", "", ""), SPEC).await;
        assert_values(&minimal, &compiled_preset::<Minimal>());
        assert_eq!(minimal["PRESET_BASE"], "minimal");
        assert_eq!(minimal["SLOTS_PER_EPOCH"], "8");
        assert_eq!(minimal["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"], "8");
        assert_eq!(minimal["MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP"], "16");
        assert_eq!(minimal["FIELD_ELEMENTS_PER_BLOB"], "4096");
        assert_eq!(minimal["MAX_BUILDERS_PER_WITHDRAWALS_SWEEP"], "16");
    }

    /// The spec constants are the same for each preset, and they are those the node signs with.
    #[tokio::test]
    async fn spec_has_the_constants() {
        let domains = [
            ("DOMAIN_BEACON_PROPOSER", signing::DOMAIN_BEACON_PROPOSER),
            ("DOMAIN_BEACON_ATTESTER", signing::DOMAIN_BEACON_ATTESTER),
            ("DOMAIN_RANDAO", signing::DOMAIN_RANDAO),
            ("DOMAIN_DEPOSIT", signing::DOMAIN_DEPOSIT),
            ("DOMAIN_VOLUNTARY_EXIT", signing::DOMAIN_VOLUNTARY_EXIT),
            ("DOMAIN_SELECTION_PROOF", signing::DOMAIN_SELECTION_PROOF),
            (
                "DOMAIN_AGGREGATE_AND_PROOF",
                signing::DOMAIN_AGGREGATE_AND_PROOF,
            ),
            ("DOMAIN_SYNC_COMMITTEE", signing::DOMAIN_SYNC_COMMITTEE),
            (
                "DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF",
                signing::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
            ),
            (
                "DOMAIN_CONTRIBUTION_AND_PROOF",
                signing::DOMAIN_CONTRIBUTION_AND_PROOF,
            ),
            (
                "DOMAIN_BLS_TO_EXECUTION_CHANGE",
                signing::DOMAIN_BLS_TO_EXECUTION_CHANGE,
            ),
            ("DOMAIN_BEACON_BUILDER", signing::DOMAIN_BEACON_BUILDER),
            ("DOMAIN_PTC_ATTESTER", signing::DOMAIN_PTC_ATTESTER),
            (
                "DOMAIN_PROPOSER_PREFERENCES",
                signing::DOMAIN_PROPOSER_PREFERENCES,
            ),
            ("DOMAIN_BUILDER_DEPOSIT", signing::DOMAIN_BUILDER_DEPOSIT),
            ("DOMAIN_APPLICATION_MASK", signing::DOMAIN_APPLICATION_MASK),
        ];
        let sepolia = ChainConfig::load(Network::Sepolia).unwrap();
        for chain in [sepolia, devnet("", "", "")] {
            let data = data(&chain, "/eth/v1/config/spec").await;
            for (key, domain) in domains {
                assert_eq!(data[key], hex(domain), "{key}");
            }
            let served = data.as_object().unwrap().keys();
            assert_eq!(
                served.filter(|key| key.starts_with("DOMAIN_")).count(),
                domains.len()
            );
            assert_values(
                &data,
                &[
                    ("DOMAIN_AGGREGATE_AND_PROOF", "0x06000000".into()),
                    ("BLS_WITHDRAWAL_PREFIX", "0x00".into()),
                    ("COMPOUNDING_WITHDRAWAL_PREFIX", "0x02".into()),
                    ("BUILDER_WITHDRAWAL_PREFIX", "0xb0".into()),
                    ("TARGET_AGGREGATORS_PER_COMMITTEE", "16".into()),
                    ("TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE", "16".into()),
                    ("SYNC_COMMITTEE_SUBNET_COUNT", "4".into()),
                    ("WEIGHT_DENOMINATOR", "64".into()),
                    ("FAR_FUTURE_EPOCH", FAR_FUTURE_EPOCH.to_string()),
                    (
                        "BUILDER_INDEX_SELF_BUILD",
                        signing::BUILDER_INDEX_SELF_BUILD.to_string(),
                    ),
                ],
            );
        }
    }

    /// The node compiles the presets and constants in, so a config cannot change one. The same
    /// value, with hex digits in either case, is served.
    #[tokio::test]
    async fn config_cannot_change_a_preset_or_a_constant() {
        for (line, key) in [
            ("SLOTS_PER_EPOCH: 32\n", "SLOTS_PER_EPOCH"),
            ("DOMAIN_RANDAO: 0x02000001\n", "DOMAIN_RANDAO"),
        ] {
            let refused = ConfigData::new(&devnet("", "", line));
            assert!(
                matches!(&refused, Err(ConfigDataError::Invalid { key: k, .. }) if k == key),
                "{line}: {refused:?}"
            );
        }
        let same = devnet(
            "",
            "",
            "SLOTS_PER_EPOCH: 8\nDOMAIN_BLS_TO_EXECUTION_CHANGE: 0x0A000000\n",
        );
        let served = ConfigData::new(&same);
        assert!(served.is_ok(), "{served:?}");
        let data = data(&same, "/eth/v1/config/spec").await;
        assert_eq!(data["SLOTS_PER_EPOCH"], "8");
        assert_eq!(data["DOMAIN_BLS_TO_EXECUTION_CHANGE"], "0x0A000000");
        // Without a preset there are no values to serve.
        let unknown = devnet("PRESET_BASE: 'minimal'", "PRESET_BASE: 'gnosis'", "");
        assert!(matches!(
            ConfigData::new(&unknown),
            Err(ConfigDataError::Preset(ConfigError::Invalid { key: "PRESET_BASE", value, .. }))
                if value == "gnosis"
        ));
    }

    fn fork(previous: &str, current: &str, epoch: u64) -> Value {
        json!({"previous_version": previous, "current_version": current, "epoch": epoch.to_string()})
    }

    #[tokio::test]
    async fn fork_schedule() {
        let chain = ChainConfig::load(Network::Sepolia).unwrap();
        let data = data(&chain, "/eth/v1/config/fork_schedule").await;
        assert_eq!(
            data,
            json!([
                fork("0x90000069", "0x90000069", 0),
                fork("0x90000069", "0x90000070", 50),
                fork("0x90000070", "0x90000071", 100),
                fork("0x90000071", "0x90000072", 56832),
                fork("0x90000072", "0x90000073", 132608),
                fork("0x90000073", "0x90000074", 222464),
                fork("0x90000074", "0x90000075", 272640),
                fork("0x90000075", "0x90000076", 353024),
            ])
        );
        // Fulu and Gloas are the ForkSchedule's.
        let schedule = chain.fork_schedule();
        let forks = data.as_array().unwrap();
        for (entry, name) in forks[forks.len() - 2..].iter().zip(ForkName::ALL) {
            let version = schedule.fork_version(name);
            let hex = format!(
                "0x{}",
                version
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            assert_eq!(entry["current_version"], hex, "{name}");
            assert_eq!(
                entry["epoch"],
                schedule.fork_epoch(name).unwrap().to_string()
            );
        }
        // A devnet: Electra has an epoch but no version, so it is not listed. Forks that the
        // config puts at FAR_FUTURE_EPOCH are listed: the node knows them.
        let far = devnet(
            "GLOAS_FORK_EPOCH: 2",
            "GLOAS_FORK_EPOCH: 18446744073709551615",
            "",
        );
        assert_eq!(
            data_of(&far).await,
            json!([
                fork("0x00000001", "0x00000001", 0),
                fork("0x00000001", "0x60000001", 0),
                fork("0x60000001", "0x70000001", u64::MAX),
            ])
        );
        // Mainnet's config has no Gloas keys, so Fulu is its last fork.
        let mainnet = ChainConfig::load(Network::Mainnet).unwrap();
        assert_eq!(mainnet.get("GLOAS_FORK_EPOCH"), None);
        assert_eq!(
            data_of(&mainnet).await.as_array().unwrap().last(),
            Some(&fork("0x05000000", "0x06000000", 411_392))
        );
        // A fork before Fulu that is not scheduled comes after no scheduled fork: refused.
        let unscheduled_altair = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x01000001\nALTAIR_FORK_EPOCH: 18446744073709551615\n",
        );
        assert!(matches!(
            ConfigData::new(&unscheduled_altair),
            Err(ConfigDataError::Invalid { key, .. }) if key == "FULU_FORK_EPOCH"
        ));
        let both = devnet("", "", "");
        assert_eq!(
            data_of(&both).await,
            json!([
                fork("0x00000001", "0x00000001", 0),
                fork("0x00000001", "0x60000001", 0),
                fork("0x60000001", "0x70000001", 2),
            ])
        );
        // A fork version that does not parse, or a fork before the one it follows, is refused.
        let bad = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x0102\nALTAIR_FORK_EPOCH: 0\n",
        );
        assert!(matches!(
            ConfigData::new(&bad),
            Err(ConfigDataError::Invalid { key, .. }) if key == "ALTAIR_FORK_VERSION"
        ));
        // Altair at 5 and Fulu at 0: Fulu is the fork out of order.
        let late = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x01000001\nALTAIR_FORK_EPOCH: 5\n",
        );
        assert!(matches!(
            ConfigData::new(&late),
            Err(ConfigDataError::Invalid { key, .. }) if key == "FULU_FORK_EPOCH"
        ));
    }

    async fn data_of(chain: &ChainConfig) -> Value {
        data(chain, "/eth/v1/config/fork_schedule").await
    }

    #[tokio::test]
    async fn deposit_contract() {
        let sepolia = ChainConfig::load(Network::Sepolia).unwrap();
        assert_eq!(
            data(&sepolia, "/eth/v1/config/deposit_contract").await,
            json!({"chain_id": "11155111", "address": "0x7f02C3E3c98b133055B8B348B2Ac625669Ed295D"})
        );
        let hoodi = ChainConfig::load(Network::Hoodi).unwrap();
        let data_hoodi = data(&hoodi, "/eth/v1/config/deposit_contract").await;
        assert_eq!(data_hoodi["chain_id"], "560048");
        assert_eq!(
            data_hoodi["address"].as_str(),
            hoodi.get("DEPOSIT_CONTRACT_ADDRESS")
        );
        // Without the keys, or with values that do not parse, there is nothing to serve.
        let none =
            ChainConfig::from_devnet_yaml(ipc::testkit::devnet::DEVNET_CONFIG.as_bytes()).unwrap();
        assert_eq!(
            ConfigData::new(&none).unwrap_err(),
            ConfigDataError::Missing("DEPOSIT_CHAIN_ID")
        );
        for (from, to, key) in [
            (
                "DEPOSIT_CHAIN_ID: 3151908",
                "DEPOSIT_CHAIN_ID: 0x30",
                "DEPOSIT_CHAIN_ID",
            ),
            (
                "0x00000000219ab540356cBB839Cbe05303d7705Fa",
                "0x00000000219ab540356cBB839Cbe05303d7705",
                "DEPOSIT_CONTRACT_ADDRESS",
            ),
            (
                "0x00000000219ab540356cBB839Cbe05303d7705Fa",
                "0x00000000219ab540356cBB839Cbe05303d7705Fg",
                "DEPOSIT_CONTRACT_ADDRESS",
            ),
        ] {
            let text = format!(
                "{}DEPOSIT_CHAIN_ID: 3151908\n\
                 DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa\n",
                ipc::testkit::devnet::DEVNET_CONFIG
            )
            .replace(from, to);
            let chain = ChainConfig::from_devnet_yaml(text.as_bytes()).unwrap();
            assert!(
                matches!(ConfigData::new(&chain), Err(ConfigDataError::Invalid { key: k, .. }) if k == key),
                "{to}"
            );
        }
    }
}
