//! Wire types for the node routes and the event stream at beacon-APIs `01e99a6`.

use serde::{Deserialize, Serialize, Serializer};

/// A beacon-APIs `uint64`: a quoted decimal of digits only.
///
/// A bare JSON number, a sign, or an empty string does not decode. `0031`
/// decodes as 31 and encodes as `"31"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Quoted(pub u64);

impl Quoted {
    /// The integer.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<String> for Quoted {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        // Digits only: `u64::from_str` would also take a leading `+`.
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{s:?} is not a quoted decimal"));
        }
        s.parse().map(Self).map_err(|e| format!("{s:?}: {e}"))
    }
}

impl Serialize for Quoted {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// A root or a hash: `0x` and 64 hex digits, stored in lowercase.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Hex32(String);

impl Hex32 {
    /// The canonical `0x` lowercase text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Hex32 {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        match s.strip_prefix("0x") {
            Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Ok(Self(s.to_ascii_lowercase()))
            }
            _ => Err(format!("{s:?} is not 0x and 32 bytes of hex")),
        }
    }
}

impl Serialize for Hex32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl AsRef<str> for Hex32 {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// `{ "data": T }` as the beacon APIs wrap a successful body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataResponse<T> {
    /// The route's data object.
    pub data: T,
}

/// `/eth/v1/node/syncing` `data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncingData {
    /// The node's head slot, as a quoted decimal.
    pub head_slot: Quoted,
    /// Slots between the head and the wall-clock slot, as a quoted decimal.
    pub sync_distance: Quoted,
    /// `true` while the node is still syncing.
    pub is_syncing: bool,
    /// `true` while the node follows an optimistic head.
    pub is_optimistic: bool,
    /// `true` when the execution client is offline.
    pub el_offline: bool,
}

/// `/eth/v1/node/version` `data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeVersionData {
    /// The beacon node's version string.
    pub version: String,
}

/// `head` event data (beacon-APIs `01e99a6`, without `payload_status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadEvent {
    /// The head slot.
    pub slot: Quoted,
    /// The head block root.
    pub block: Hex32,
    /// The head state root.
    pub state: Hex32,
    /// `true` when this slot is the first of an epoch.
    pub epoch_transition: bool,
    /// The previous epoch's duty dependent root.
    pub previous_duty_dependent_root: Hex32,
    /// The current epoch's duty dependent root.
    pub current_duty_dependent_root: Hex32,
    /// `true` when the head is optimistic.
    pub execution_optimistic: bool,
}

/// `block` event data. `builder_index` and `block_hash` are present from Gloas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockEvent {
    /// The block's slot.
    pub slot: Quoted,
    /// The block root.
    pub block: Hex32,
    /// `true` when the block is optimistic.
    pub execution_optimistic: bool,
    /// The payload builder, quoted, when the block carries a bid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_index: Option<Quoted>,
    /// The execution block hash, when the block carries a bid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<Hex32>,
}

/// `chain_reorg` event data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainReorgEvent {
    /// The slot of the new head.
    pub slot: Quoted,
    /// How many slots the old and new chains differ by.
    pub depth: Quoted,
    /// The old head's block root.
    pub old_head_block: Hex32,
    /// The new head's block root.
    pub new_head_block: Hex32,
    /// The old head's state root.
    pub old_head_state: Hex32,
    /// The new head's state root.
    pub new_head_state: Hex32,
    /// The epoch of the new head.
    pub epoch: Quoted,
    /// `true` when the new head is optimistic.
    pub execution_optimistic: bool,
}

/// `finalized_checkpoint` event data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedCheckpointEvent {
    /// The finalized block root.
    pub block: Hex32,
    /// The finalized state root.
    pub state: Hex32,
    /// The finalized epoch.
    pub epoch: Quoted,
    /// `true` when the checkpoint is optimistic.
    pub execution_optimistic: bool,
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{json, Value};

    use super::*;
    use crate::{Spec, BEACON_APIS_COMMIT, EVENTSTREAM_FIXTURE};

    fn json_from<T: DeserializeOwned>(value: &Value) -> T {
        serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{e}: {value}"))
    }

    fn examples() -> Value {
        let spec: Value = serde_json::from_str(EVENTSTREAM_FIXTURE).expect("eventstream fixture");
        assert_eq!(spec["source"]["commit"], BEACON_APIS_COMMIT);
        spec["examples"].clone()
    }

    #[test]
    fn quoted_is_a_digit_string_and_hex32_is_32_bytes() {
        assert!(serde_json::from_str::<Quoted>("1").is_err());
        assert!(serde_json::from_str::<Quoted>("\"+31\"").is_err());
        assert!(serde_json::from_str::<Quoted>("\"\"").is_err());
        assert!(serde_json::from_str::<Quoted>("\"-1\"").is_err());
        assert!(serde_json::from_str::<Quoted>("\"18446744073709551616\"").is_err());
        let q: Quoted = serde_json::from_str("\"0031\"").unwrap();
        assert_eq!(q.get(), 31);
        assert_eq!(serde_json::to_string(&q).unwrap(), "\"31\"");
        assert_eq!(Quoted(u64::MAX).get(), u64::MAX);

        assert!(serde_json::from_str::<Hex32>("\"0xab\"").is_err());
        assert!(serde_json::from_str::<Hex32>(&format!("\"{}\"", "ab".repeat(32))).is_err());
        let upper = format!("\"0x{}\"", "AB".repeat(32));
        let hex: Hex32 = serde_json::from_str(&upper).unwrap();
        assert_eq!(hex.as_str(), format!("0x{}", "ab".repeat(32)));
    }

    #[test]
    fn eventstream_examples_round_trip() {
        let examples = examples();
        let head: HeadEvent = json_from(&examples["head"]);
        assert_eq!(head.slot.get(), 10);
        assert_eq!(serde_json::to_value(&head).unwrap(), examples["head"]);

        let block: BlockEvent = json_from(&examples["block"]);
        assert_eq!(block.builder_index.map(Quoted::get), Some(42));
        assert!(block.block_hash.is_some());
        assert_eq!(serde_json::to_value(&block).unwrap(), examples["block"]);

        let finalized: FinalizedCheckpointEvent = json_from(&examples["finalized_checkpoint"]);
        assert_eq!(finalized.epoch.get(), 2);
        assert_eq!(serde_json::to_value(&finalized).unwrap(), examples["finalized_checkpoint"]);

        let reorg: ChainReorgEvent = json_from(&examples["chain_reorg"]);
        assert_eq!((reorg.slot.get(), reorg.depth.get()), (200, 50));
        assert_eq!(serde_json::to_value(&reorg).unwrap(), examples["chain_reorg"]);
    }

    #[test]
    fn a_block_without_a_bid_omits_the_gloas_fields() {
        let text = r#"{"slot":"10","block":"0x1111111111111111111111111111111111111111111111111111111111111111","execution_optimistic":false}"#;
        let block: BlockEvent = serde_json::from_str(text).unwrap();
        assert_eq!((block.builder_index, block.block_hash.is_none()), (None, true));
        let value = serde_json::to_value(&block).unwrap();
        assert!(value.get("builder_index").is_none());
        assert!(value.get("block_hash").is_none());
    }

    #[test]
    fn syncing_and_version_match_the_openapi_schema() {
        let spec = Spec::load();
        assert_eq!(spec.root["source"]["commit"], BEACON_APIS_COMMIT);
        spec.self_check();
        let syncing = DataResponse {
            data: SyncingData {
                head_slot: Quoted(1),
                sync_distance: Quoted(0),
                is_syncing: false,
                is_optimistic: false,
                el_offline: false,
            },
        };
        let syncing_schema = spec
            .json_schema(spec.response("/eth/v1/node/syncing", 200).expect("syncing"))
            .expect("syncing schema");
        let errors = spec.errors(syncing_schema, &serde_json::to_value(&syncing).unwrap());
        assert!(errors.is_empty(), "{errors:?}");

        let version = DataResponse {
            data: NodeVersionData { version: "ethswarm/1.0.0-rc.1/x86_64-linux".to_owned() },
        };
        let version_schema = spec
            .json_schema(spec.response("/eth/v1/node/version", 200).expect("version"))
            .expect("version schema");
        let errors = spec.errors(version_schema, &serde_json::to_value(&version).unwrap());
        assert!(errors.is_empty(), "{errors:?}");

        // A numeric slot is not the beacon-APIs uint64.
        let mut wrong = serde_json::to_value(&syncing).unwrap();
        wrong["data"]["head_slot"] = json!(1);
        assert!(!spec.errors(syncing_schema, &wrong).is_empty());
    }
}
