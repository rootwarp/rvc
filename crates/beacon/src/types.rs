use std::collections::HashMap;

use eth_types::{
    BeaconBlock, BlindedBeaconBlock, BlockContents, Epoch, ForkName, ForkSchedule,
    PayloadAttestationData, SyncCommitteeContribution, SyncCommitteeDuty, Version,
};
use serde::{Deserialize, Serialize};

use crate::error::bn_text;
use crate::ssz_deser;
use crate::v4_wire::{
    FIELD_BLOBS, FIELD_BLOCK, FIELD_EXECUTION_PAYLOAD_ENVELOPE, FIELD_KZG_PROOFS,
};
use crate::BeaconError;

/// JSON object or raw SSZ bytes for a V4 envelope/blob/proof field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireBody {
    Json(serde_json::Value),
    Ssz(Vec<u8>),
}

/// Gloas produce-block V4 body when `payload_included` is true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GloasBlockContents {
    pub block: BeaconBlock,
    pub execution_payload_envelope: WireBody,
    pub kzg_proofs: WireBody,
    pub blobs: WireBody,
    /// Bounded inner `BeaconBlock` SSZ for `[offset][sig][block]` framing.
    pub block_ssz: Option<Vec<u8>>,
}

/// V4 produce-block `data`: bare `BeaconBlock` or payload-inclusive `BlockContents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProduceBlockV4Body {
    BeaconBlock { block: BeaconBlock, block_ssz: Option<Vec<u8>> },
    BlockContents(GloasBlockContents),
}

/// A checkpoint in the beacon chain consisting of an epoch and block root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub epoch: String,
    pub root: String,
}

/// Data for an attestation, containing the vote information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    pub slot: String,
    pub index: String,
    pub beacon_block_root: String,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

/// A single attestation in the Electra (v2) `SingleAttestation` format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleAttestation {
    // `quoted_u64` still accepts a bare integer; Beacon-API Uint64 does not.
    #[serde(with = "serde_utils::quoted_u64::require_quotes")]
    pub committee_index: u64,
    #[serde(with = "serde_utils::quoted_u64::require_quotes")]
    pub attester_index: u64,
    pub data: AttestationData,
    pub signature: String,
}

/// A pre-Electra (Phase 0 through Deneb) attestation with aggregation bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyAttestation {
    pub aggregation_bits: String,
    pub data: AttestationData,
    pub signature: String,
}

/// Fork-versioned attestation for submission endpoints.
#[derive(Debug, Clone, Serialize)]
pub enum VersionedAttestation {
    PreElectra(Vec<LegacyAttestation>),
    Electra(Vec<SingleAttestation>),
    Fulu(Vec<SingleAttestation>),
    Gloas(Vec<SingleAttestation>),
}

/// Fork-versioned aggregate attestation for fetch responses.
#[derive(Debug, Clone)]
pub enum VersionedAggregateAttestation {
    PreElectra(eth_types::Attestation),
    Electra(eth_types::ElectraAttestation),
    Fulu(eth_types::ElectraAttestation),
    Gloas(eth_types::ElectraAttestation),
}

/// Fork-versioned signed aggregate and proof for submission.
#[derive(Debug, Clone)]
pub enum VersionedSignedAggregateAndProof {
    PreElectra(Vec<eth_types::SignedAggregateAndProof>),
    Electra(Vec<eth_types::SignedElectraAggregateAndProof>),
    Fulu(Vec<eth_types::SignedElectraAggregateAndProof>),
    Gloas(Vec<eth_types::SignedElectraAggregateAndProof>),
}

/// Header of a beacon block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockHeader {
    pub slot: String,
    pub proposer_index: String,
    pub parent_root: String,
    pub state_root: String,
    pub body_root: String,
}

/// Attester duty information for a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttesterDuty {
    pub pubkey: String,
    pub validator_index: String,
    pub committee_index: String,
    pub committee_length: String,
    pub committees_at_slot: String,
    pub validator_committee_index: String,
    pub slot: String,
}

/// Wrapper for beacon API data responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataResponse<T> {
    pub data: T,
}

/// Wrapper for beacon API data responses with dependent root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependentRootResponse<T> {
    pub dependent_root: String,
    pub execution_optimistic: bool,
    pub data: T,
}

/// Wrapper for beacon API responses with execution optimistic flag (no dependent root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOptimisticResponse<T> {
    pub execution_optimistic: bool,
    pub data: T,
}

/// Response type for attester duties endpoint.
pub type AttesterDutiesResponse = DependentRootResponse<Vec<AttesterDuty>>;

/// Proposer duty information for a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerDuty {
    pub pubkey: String,
    pub validator_index: String,
    pub slot: String,
}

/// Response type for proposer duties endpoint.
pub type ProposerDutiesResponse = DependentRootResponse<Vec<ProposerDuty>>;

/// PTC duty information for a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtcDuty {
    pub pubkey: String,
    pub validator_index: String,
    pub slot: String,
}

/// Response type for the PTC duties endpoint.
pub type PtcDutiesResponse = DependentRootResponse<Vec<PtcDuty>>;

/// Response type for the payload attestation data endpoint.
pub type PayloadAttestationDataResponse = DataResponse<PayloadAttestationData>;

/// Response from the produce block v3/v4 endpoint, including header metadata.
///
/// Supports both JSON and SSZ content types. When the BN responds with SSZ,
/// `is_ssz` is `true` and `ssz_bytes` contains the raw SSZ-encoded block.
/// When JSON, `data` contains the parsed JSON value.
#[derive(Debug, Clone)]
pub struct ProduceBlockResponse {
    pub data: serde_json::Value,
    pub is_blinded: bool,
    pub consensus_version: String,
    pub execution_payload_value: Option<String>,
    /// Whether the response was received as SSZ (`application/octet-stream`).
    pub is_ssz: bool,
    /// Raw SSZ bytes when the BN responded with SSZ content type.
    pub ssz_bytes: Option<Vec<u8>>,
    /// Required on V4 (fail closed); V3 defaults false.
    pub payload_included: bool,
    pub builder_url: Option<String>,
    /// `Eth-Consensus-Block-Value`, whole wei.
    ///
    /// [`block_value`] adds this to the execution payload value. A missing or
    /// unparsable header contributes 0.
    pub consensus_block_value: Option<String>,
    /// Prepare and duty caches. Clones share one decode.
    ///
    /// The prepare cache decodes again when a header field that it reads
    /// changes, but not when `data` or `ssz_bytes` changes. The duty cache has
    /// no key: it keeps its first decode. Do not change a field of the response
    /// or of a clone after a check.
    pub candidate_memo: std::sync::Arc<crate::prepare_check::CandidateMemo>,
}

/// One produce-block response and the beacon node that returned it.
#[derive(Debug, Clone)]
pub struct RankedBlock {
    /// Index in the beacon-node pool. `0` when the client has a single node.
    pub bn_index: usize,
    pub response: ProduceBlockResponse,
}

/// One ETH, in wei.
const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;

/// Ranking ignores a claimed total above this.
///
/// 1,000 ETH. A block at or below the cap keeps its parsed wei. A larger
/// claim ranks as 0 and is logged. The block is not rejected for the claim.
pub const MAX_PLAUSIBLE_BLOCK_VALUE_WEI: u128 = 1_000 * WEI_PER_ETH;

/// Execution-payload wei plus consensus-block wei.
///
/// Each header is a whole decimal. A missing, empty, signed, or non-digit
/// header is 0, as is a digit string that does not fit in `u128`. The sum
/// saturates at `u128::MAX`, then a total above
/// [`MAX_PLAUSIBLE_BLOCK_VALUE_WEI`] returns 0.
pub fn block_value(resp: &ProduceBlockResponse) -> u128 {
    let total = claimed_total(resp);
    if total > MAX_PLAUSIBLE_BLOCK_VALUE_WEI {
        tracing::warn!(
            value_parse = %display_value_parse(resp),
            cap_wei = MAX_PLAUSIBLE_BLOCK_VALUE_WEI,
            "claimed block value above plausibility cap"
        );
        return 0;
    }
    total
}

fn claimed_total(resp: &ProduceBlockResponse) -> u128 {
    wei_or_zero(resp.execution_payload_value.as_deref())
        .saturating_add(wei_or_zero(resp.consensus_block_value.as_deref()))
}

/// `exec=<label>, consensus=<label>`.
///
/// A parsed header is `ok:<wei>`. A missing header is `missing`. Any other
/// header is `unparsed:"<raw>"`: the copied raw is at most 64 bytes, and a
/// quote, backslash, or control character is `?`. A parsed total above
/// [`MAX_PLAUSIBLE_BLOCK_VALUE_WEI`] appends `, total=implausible`.
pub fn display_value_parse(resp: &ProduceBlockResponse) -> String {
    let mut label = format!(
        "exec={}, consensus={}",
        label_wei_header(resp.execution_payload_value.as_deref()),
        label_wei_header(resp.consensus_block_value.as_deref()),
    );
    if claimed_total(resp) > MAX_PLAUSIBLE_BLOCK_VALUE_WEI {
        label.push_str(", total=implausible");
    }
    label
}

fn label_wei_header(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "missing".to_string();
    };
    match parse_whole_wei(raw) {
        Some(wei) => format!("ok:{wei}"),
        None => format!("unparsed:\"{}\"", capped_header_text(raw)),
    }
}

fn parse_whole_wei(raw: &str) -> Option<u128> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// At most 64 characters. Quotes and controls cannot break the log field.
fn capped_header_text(raw: &str) -> String {
    const CAP: usize = 64;
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= CAP {
            break;
        }
        let ch = match ch {
            '"' | '\\' | '\n' | '\r' => '?',
            other if other.is_control() => '?',
            other => other,
        };
        if out.len() + ch.len_utf8() > CAP {
            break;
        }
        out.push(ch);
    }
    out
}

fn wei_or_zero(raw: Option<&str>) -> u128 {
    raw.and_then(parse_whole_wei).unwrap_or(0)
}

impl ProduceBlockResponse {
    /// Parses `data` into block contents, keeping [`eth_types::BeaconBlock::body`] as SSZ bytes.
    ///
    /// A JSON object body is decoded with [`eth_types::body_fork_layout`] of
    /// `consensus_version` through [`eth_types::block_body_json::decode`]. Hex
    /// bodies are unchanged. Gloas and pre-Deneb object bodies fail closed.
    /// `BeaconBlock`'s `hex_vec` serde is not used on the object itself.
    ///
    /// A `0X` hex prefix and a `+`-prefixed integer string are rejected on this
    /// value, including inside the body, before that decode.
    pub fn parse_full_block(&self) -> Result<BlockContents, BeaconError> {
        eth_types::block_object(&self.data)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;
        eth_types::block_body_json::reject_beacon_api_lenient_spellings(&self.data)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;
        let mut data = self.data.clone();
        replace_json_body_with_ssz(&mut data, &self.consensus_version, false)?;
        serde_json::from_value(data)
            .map_err(|e| BeaconError::ParseError(format!("invalid block contents: {}", bn_text(e))))
    }

    /// Parses `data` into a blinded block, keeping [`eth_types::BlindedBeaconBlock::body`] as SSZ bytes.
    ///
    /// A JSON object body is decoded with [`eth_types::body_fork_layout`] of
    /// `consensus_version` through [`eth_types::block_body_json::decode_blinded`].
    /// A hex body is kept as SSZ only when it decodes as that same layout.
    /// Gloas and pre-Deneb object bodies fail closed.
    /// `BlindedBeaconBlock`'s `hex_vec` serde is not used on the object itself.
    /// A hybrid document is rejected. A decode error leaves `data` unchanged.
    ///
    /// The block object may only contain `slot`, `proposer_index`,
    /// `parent_root`, `state_root`, and `body`. Nested keys the re-encoded body
    /// does not contain are rejected inside `decode_blinded`.
    pub fn parse_blinded_block(&self) -> Result<BlindedBeaconBlock, BeaconError> {
        let block = eth_types::block_object(&self.data)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;
        reject_unknown_blinded_block_keys(block)?;
        let mut data = self.data.clone();
        eth_types::block_body_json::reject_beacon_api_lenient_spellings(&data)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;
        replace_json_body_with_ssz(&mut data, &self.consensus_version, true)?;
        serde_json::from_value(data)
            .map_err(|e| BeaconError::ParseError(format!("invalid blinded block: {}", bn_text(e))))
    }

    /// Decode a V4 produce body and require `payload_included` to match the container.
    ///
    /// `BlockContents` versus `BeaconBlock` is only the wire container. Selection
    /// mode uses the bid `builder_index` inside the block, not this container.
    pub fn decode_v4_body(&self) -> Result<ProduceBlockV4Body, BeaconError> {
        if self.is_ssz {
            self.decode_v4_ssz()
        } else {
            self.decode_v4_json()
        }
    }

    fn decode_v4_json(&self) -> Result<ProduceBlockV4Body, BeaconError> {
        eth_types::block_object(&self.data)
            .map_err(|err| BeaconError::ParseError(err.to_string()))?;
        let is_contents = json_is_gloas_block_contents(&self.data);
        match (self.payload_included, is_contents) {
            (true, true) => {
                Ok(ProduceBlockV4Body::BlockContents(parse_gloas_block_contents_json(&self.data)?))
            }
            (false, false) => {
                let block = parse_json_beacon_block(&self.data)?;
                Ok(ProduceBlockV4Body::BeaconBlock { block, block_ssz: None })
            }
            (true, false) => Err(BeaconError::ParseError(
                "payload_included is true but decoded shape is BeaconBlock, not BlockContents"
                    .to_string(),
            )),
            (false, true) => Err(BeaconError::ParseError(
                "payload_included is false but decoded shape is BlockContents, not BeaconBlock"
                    .to_string(),
            )),
        }
    }

    fn decode_v4_ssz(&self) -> Result<ProduceBlockV4Body, BeaconError> {
        let bytes = self.ssz_bytes.as_deref().ok_or_else(|| {
            BeaconError::ParseError("SSZ produce response missing ssz_bytes".to_string())
        })?;
        if bytes.is_empty() {
            return Err(BeaconError::ParseError("received empty SSZ body from beacon node".into()));
        }
        let is_contents = ssz_deser::looks_like_gloas_block_contents(bytes);
        match (self.payload_included, is_contents) {
            (true, true) => {
                let parsed = ssz_deser::deserialize_gloas_block_contents(bytes)?;
                Ok(ProduceBlockV4Body::BlockContents(GloasBlockContents {
                    block: parsed.block,
                    execution_payload_envelope: WireBody::Ssz(parsed.envelope_ssz),
                    kzg_proofs: WireBody::Ssz(parsed.kzg_proofs),
                    blobs: WireBody::Ssz(parsed.blobs),
                    block_ssz: Some(parsed.block_ssz),
                }))
            }
            (false, false) => {
                let (block, offset) = ssz_deser::deserialize_beacon_block_from_ssz(
                    bytes,
                    ssz_deser::SszBlockFormat::BeaconBlock,
                )?;
                Ok(ProduceBlockV4Body::BeaconBlock {
                    block,
                    block_ssz: Some(bytes[offset..].to_vec()),
                })
            }
            (true, false) => Err(BeaconError::ParseError(
                "payload_included is true but SSZ shape is BeaconBlock, not BlockContents"
                    .to_string(),
            )),
            (false, true) => Err(BeaconError::ParseError(
                "payload_included is false but SSZ shape is BlockContents, not BeaconBlock"
                    .to_string(),
            )),
        }
    }
}

/// Swap a Beacon-API object body for canonical SSZ hex so block serde stays `hex_vec`.
///
/// String bodies (already-SSZ payloads) are left in place. A blinded hex body
/// must still decode under `consensus_version`'s layout; a mismatch errors
/// before the field is replaced. `blinded` selects
/// [`eth_types::block_body_json::decode_blinded`]; otherwise the full-body
/// decoder. Gloas and pre-Deneb object bodies error before the field is replaced.
fn replace_json_body_with_ssz(
    data: &mut serde_json::Value,
    consensus_version: &str,
    blinded: bool,
) -> Result<(), BeaconError> {
    let Some(body) = json_body_field(data) else {
        return Ok(());
    };
    if !body.is_object() {
        if blinded {
            if let Some(text) = body.as_str() {
                check_blinded_hex_body(text, consensus_version)?;
            }
        }
        return Ok(());
    }
    let layout = eth_types::body_fork_layout(consensus_version).ok_or_else(|| {
        BeaconError::ParseError(format!(
            "JSON block body is unsupported for consensus version {}",
            bn_text(consensus_version)
        ))
    })?;
    let decoded = if blinded {
        eth_types::block_body_json::decode_blinded(body, layout)
    } else {
        eth_types::block_body_json::decode(body, layout)
    };
    let ssz = decoded.map_err(|err| {
        BeaconError::ParseError(format!("invalid JSON block body: {}", bn_text(err)))
    })?;
    *body = serde_json::Value::String(format!("0x{}", hex::encode(ssz)));
    Ok(())
}

/// Hex SSZ must be the blinded container for `consensus_version`.
///
/// Auto-detect would accept a Deneb body under an Electra header, sign it,
/// and only fail when publish encodes that header's layout.
fn check_blinded_hex_body(text: &str, consensus_version: &str) -> Result<(), BeaconError> {
    let Some(digits) = text.strip_prefix("0x") else {
        return Ok(());
    };
    let bytes = hex::decode(digits).map_err(|err| {
        BeaconError::ParseError(format!(
            "invalid JSON blinded block body: invalid SSZ body encoding: {}",
            bn_text(err)
        ))
    })?;
    let layout = eth_types::body_fork_layout(consensus_version).ok_or_else(|| {
        BeaconError::ParseError(format!(
            "JSON block body is unsupported for consensus version {}",
            bn_text(consensus_version)
        ))
    })?;
    eth_types::blinded_body_tree_hash_root_for_layout(&bytes, layout).map_err(|err| {
        BeaconError::ParseError(format!("invalid JSON blinded block body: {}", bn_text(err)))
    })?;
    Ok(())
}

const BLINDED_BLOCK_JSON_KEYS: &[&str] =
    &["slot", "proposer_index", "parent_root", "state_root", "body"];

/// The blinded block object has five fields. Any other key is dropped by
/// serde, so reject it before the body is decoded. The shown name is at most
/// 64 Unicode scalars, with control characters and line separators replaced,
/// so a long or hostile key cannot fill or split the error string.
fn reject_unknown_blinded_block_keys(block: &serde_json::Value) -> Result<(), BeaconError> {
    let Some(map) = block.as_object() else {
        return Ok(());
    };
    for key in map.keys() {
        if !BLINDED_BLOCK_JSON_KEYS.contains(&key.as_str()) {
            return Err(BeaconError::ParseError(format!(
                "unknown JSON field `{}`",
                shown_json_field(key)
            )));
        }
    }
    Ok(())
}

fn shown_json_field(key: &str) -> String {
    key.chars()
        .take(64)
        .map(
            |ch| {
                if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
                    '\u{fffd}'
                } else {
                    ch
                }
            },
        )
        .collect()
}

fn json_body_field(data: &mut serde_json::Value) -> Option<&mut serde_json::Value> {
    if data.get("block").is_some() {
        data.get_mut("block")?.get_mut("body")
    } else {
        data.get_mut("body")
    }
}

fn json_is_gloas_block_contents(data: &serde_json::Value) -> bool {
    data.get(FIELD_BLOCK).is_some()
        && data.get(FIELD_EXECUTION_PAYLOAD_ENVELOPE).is_some()
        && data.get(FIELD_KZG_PROOFS).is_some()
        && data.get(FIELD_BLOBS).is_some()
}

fn parse_gloas_block_contents_json(
    data: &serde_json::Value,
) -> Result<GloasBlockContents, BeaconError> {
    let block = parse_json_beacon_block(data.get(FIELD_BLOCK).ok_or_else(|| {
        BeaconError::ParseError(format!("BlockContents missing '{FIELD_BLOCK}'"))
    })?)?;
    let execution_payload_envelope =
        data.get(FIELD_EXECUTION_PAYLOAD_ENVELOPE).cloned().ok_or_else(|| {
            BeaconError::ParseError(format!(
                "BlockContents missing '{FIELD_EXECUTION_PAYLOAD_ENVELOPE}'"
            ))
        })?;
    let kzg_proofs = data.get(FIELD_KZG_PROOFS).cloned().ok_or_else(|| {
        BeaconError::ParseError(format!("BlockContents missing '{FIELD_KZG_PROOFS}'"))
    })?;
    let blobs = data
        .get(FIELD_BLOBS)
        .cloned()
        .ok_or_else(|| BeaconError::ParseError(format!("BlockContents missing '{FIELD_BLOBS}'")))?;
    Ok(GloasBlockContents {
        block,
        execution_payload_envelope: WireBody::Json(execution_payload_envelope),
        kzg_proofs: WireBody::Json(kzg_proofs),
        blobs: WireBody::Json(blobs),
        block_ssz: None,
    })
}

/// Parse a JSON `BeaconBlock`. Hex `body` uses the eth-types contract; a nested
/// Gloas JSON object is accepted and stored as opaque JSON bytes (not SSZ).
fn parse_json_beacon_block(value: &serde_json::Value) -> Result<BeaconBlock, BeaconError> {
    if let Ok(block) = serde_json::from_value::<BeaconBlock>(value.clone()) {
        return Ok(block);
    }
    let slot = json_quoted_u64(value.get("slot"), "slot")?;
    let proposer_index = json_quoted_u64(value.get("proposer_index"), "proposer_index")?;
    let parent_root = json_root_hex(value.get("parent_root"), "parent_root")?;
    let state_root = json_root_hex(value.get("state_root"), "state_root")?;
    let body = match value.get("body") {
        Some(body) if body.is_object() || body.is_array() => {
            serde_json::to_vec(body).map_err(|e| {
                BeaconError::ParseError(format!("invalid beacon block body: {}", bn_text(e)))
            })?
        }
        Some(serde_json::Value::String(s)) => decode_hex_bytes(s, "body")?,
        Some(_) => {
            return Err(BeaconError::ParseError("invalid beacon block body".to_string()));
        }
        None => return Err(BeaconError::ParseError("beacon block missing body".to_string())),
    };
    Ok(BeaconBlock { slot, proposer_index, parent_root, state_root, body })
}

fn json_quoted_u64(value: Option<&serde_json::Value>, field: &str) -> Result<u64, BeaconError> {
    match value {
        Some(serde_json::Value::String(s)) => s.parse::<u64>().map_err(|_| {
            BeaconError::ParseError(format!("invalid beacon block {field}: {}", bn_text(s)))
        }),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| BeaconError::ParseError(format!("invalid beacon block {field}"))),
        _ => Err(BeaconError::ParseError(format!("beacon block missing {field}"))),
    }
}

fn json_root_hex(value: Option<&serde_json::Value>, field: &str) -> Result<[u8; 32], BeaconError> {
    let s = value
        .and_then(|v| v.as_str())
        .ok_or_else(|| BeaconError::ParseError(format!("beacon block missing {field}")))?;
    let bytes = decode_hex_bytes(s, field)?;
    bytes
        .try_into()
        .map_err(|_| BeaconError::ParseError(format!("beacon block {field} must be 32 bytes")))
}

fn decode_hex_bytes(s: &str, field: &str) -> Result<Vec<u8>, BeaconError> {
    let hex_str = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(hex_str).map_err(|e| {
        BeaconError::ParseError(format!("invalid beacon block {field}: {}", bn_text(e)))
    })
}

/// Response type for attestation data endpoint.
pub type AttestationDataResponse = DataResponse<AttestationData>;

/// Response type for sync committee duties endpoint.
pub type SyncCommitteeDutiesResponse = ExecutionOptimisticResponse<Vec<SyncCommitteeDuty>>;

/// Response type for sync committee contribution endpoint.
pub type SyncCommitteeContributionResponse = DataResponse<SyncCommitteeContribution>;

/// Block root data from the beacon API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRootData {
    pub root: String,
}

/// Response type for the block root endpoint.
///
/// `execution_optimistic` is `None` when the beacon node does not send it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRootResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_optimistic: Option<bool>,
    pub data: BlockRootData,
}

/// Block header fields from `GET /eth/v1/beacon/headers/{block_id}`.
///
/// The beacon header message has no fork. The produced block's consensus
/// version is checked against the duty fork separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeaderSummary {
    pub root: [u8; 32],
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
}

pub use eth_types::SignedAggregateAndProof;
pub use eth_types::SignedContributionAndProof;
pub use eth_types::SyncCommitteeMessage;

/// Validator information from the beacon state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorData {
    pub index: String,
    pub status: String,
    pub validator: ValidatorInfo,
}

/// Public key information for a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    pub pubkey: String,
}

/// Response type for the validators state endpoint.
pub type ValidatorsResponse = DataResponse<Vec<ValidatorData>>;

/// Genesis information from the beacon chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisData {
    pub genesis_time: String,
    pub genesis_validators_root: String,
    pub genesis_fork_version: String,
}

/// Response type for the genesis endpoint.
pub type GenesisResponse = DataResponse<GenesisData>;

/// Response type for the config spec endpoint.
pub type ConfigSpecResponse = DataResponse<HashMap<String, serde_json::Value>>;

/// Fork information from the beacon state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFork {
    pub previous_version: String,
    pub current_version: String,
    pub epoch: String,
}

/// Wrapper for beacon API state responses with execution optimistic and finalized flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateResponse<T> {
    pub execution_optimistic: bool,
    pub finalized: bool,
    pub data: T,
}

/// Response type for the beacon state fork endpoint.
pub type StateForkResponse = StateResponse<StateFork>;

/// Parses a `/eth/v1/config/spec` map into a [`ForkSchedule`].
///
/// Extracts fork epoch and version fields. Version fields are hex-encoded
/// (e.g. `"0x00000000"`) and epoch fields are decimal strings (e.g. `"74240"`).
/// `FULU_*` and `GLOAS_*` are optional: a missing epoch key means unscheduled
/// (`u64::MAX`), and an unscheduled fork with no version key gets `[0xFF; 4]`.
/// A scheduled optional fork (epoch not
/// `u64::MAX`) must have its version key, because the sentinel version would
/// give wrong signing domains after that fork. A present but malformed value
/// is a parse error naming that key.
///
/// There is no `/eth/v1/config/fork_schedule` client method —
/// [`crate::BeaconClient::get_config_spec`] (`/eth/v1/config/spec`) and
/// [`crate::BeaconClient::get_fork_schedule`] (which derives from it) are
/// the only schedule sources. This function is the BN half of the two-source
/// contract; issue 2.10 reconciles the spec-derived schedule against a local
/// `rvc-config` pair.
pub fn parse_fork_schedule(
    spec: &HashMap<String, serde_json::Value>,
) -> Result<ForkSchedule, BeaconError> {
    let (fulu_fork_epoch, fulu_fork_version) =
        parse_optional_fork(spec, "FULU_FORK_EPOCH", "FULU_FORK_VERSION")?;
    let (gloas_fork_epoch, gloas_fork_version) =
        parse_optional_fork(spec, "GLOAS_FORK_EPOCH", "GLOAS_FORK_VERSION")?;
    Ok(ForkSchedule {
        genesis_fork_version: parse_version(spec, "GENESIS_FORK_VERSION")?,
        altair_fork_epoch: parse_epoch(spec, "ALTAIR_FORK_EPOCH")?,
        altair_fork_version: parse_version(spec, "ALTAIR_FORK_VERSION")?,
        bellatrix_fork_epoch: parse_epoch(spec, "BELLATRIX_FORK_EPOCH")?,
        bellatrix_fork_version: parse_version(spec, "BELLATRIX_FORK_VERSION")?,
        capella_fork_epoch: parse_epoch(spec, "CAPELLA_FORK_EPOCH")?,
        capella_fork_version: parse_version(spec, "CAPELLA_FORK_VERSION")?,
        deneb_fork_epoch: parse_epoch(spec, "DENEB_FORK_EPOCH")?,
        deneb_fork_version: parse_version(spec, "DENEB_FORK_VERSION")?,
        electra_fork_epoch: parse_epoch(spec, "ELECTRA_FORK_EPOCH")?,
        electra_fork_version: parse_version(spec, "ELECTRA_FORK_VERSION")?,
        fulu_fork_epoch,
        fulu_fork_version,
        gloas_fork_epoch,
        gloas_fork_version,
    })
}

/// Epoch and version of a fork whose keys can be absent. A missing epoch is
/// unscheduled. A missing version is allowed only for an unscheduled fork.
fn parse_optional_fork(
    spec: &HashMap<String, serde_json::Value>,
    epoch_key: &str,
    version_key: &str,
) -> Result<(Epoch, Version), BeaconError> {
    let epoch = parse_epoch_optional(spec, epoch_key, u64::MAX)?;
    let version = parse_optional_fork_version(spec, version_key, epoch)?;
    Ok((epoch, version))
}

fn parse_optional_fork_version(
    spec: &HashMap<String, serde_json::Value>,
    version_key: &str,
    epoch: Epoch,
) -> Result<Version, BeaconError> {
    if epoch == u64::MAX {
        parse_version_optional(spec, version_key, UNSCHEDULED_FORK_VERSION)
    } else {
        parse_version(spec, version_key)
    }
}

/// Spec keys for each [`ForkSchedule::entries`] row: epoch key, version key,
/// and whether a missing epoch key means the fork is unscheduled.
const FORK_SCHEDULE_KEYS: [(Option<&str>, &str, bool); ForkName::COUNT] = [
    (None, "GENESIS_FORK_VERSION", false),
    (Some("ALTAIR_FORK_EPOCH"), "ALTAIR_FORK_VERSION", false),
    (Some("BELLATRIX_FORK_EPOCH"), "BELLATRIX_FORK_VERSION", false),
    (Some("CAPELLA_FORK_EPOCH"), "CAPELLA_FORK_VERSION", false),
    (Some("DENEB_FORK_EPOCH"), "DENEB_FORK_VERSION", false),
    (Some("ELECTRA_FORK_EPOCH"), "ELECTRA_FORK_VERSION", false),
    (Some("FULU_FORK_EPOCH"), "FULU_FORK_VERSION", true),
    (Some("GLOAS_FORK_EPOCH"), "GLOAS_FORK_VERSION", true),
];

const UNSCHEDULED_FORK_VERSION: Version = [0xFF, 0xFF, 0xFF, 0xFF];

/// Result of [`compare_fork_schedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkScheduleAgreement {
    Match,
    /// At least one key parsed to a different value.
    Mismatch,
    /// No key disagrees, but a required key is missing or unparsable.
    Incomplete,
}

/// Compares each fork epoch and version key of a `/eth/v1/config/spec` map
/// against `expected`, one key at a time.
///
/// A malformed key does not hide a disagreement on another key. A missing
/// `FULU_FORK_EPOCH` or `GLOAS_FORK_EPOCH` reads as unscheduled, as in
/// [`parse_fork_schedule`], so it disagrees with a scheduled local fork. A
/// scheduled epoch with no version key is [`ForkScheduleAgreement::Incomplete`].
/// When a fork is unscheduled (epoch `u64::MAX`) in `expected`, its version
/// is compared only if the spec schedules that fork. No signing domain uses
/// the version of a fork that never activates.
pub fn compare_fork_schedule(
    spec: &HashMap<String, serde_json::Value>,
    expected: &ForkSchedule,
) -> ForkScheduleAgreement {
    let mut complete = true;
    for ((_, want_epoch, want_version), (epoch_key, version_key, optional)) in
        expected.entries().into_iter().zip(FORK_SCHEDULE_KEYS)
    {
        let epoch = epoch_key.map(|key| match optional {
            true => parse_epoch_optional(spec, key, u64::MAX),
            false => parse_epoch(spec, key),
        });
        let version_matters =
            want_epoch != u64::MAX || matches!(epoch, Some(Ok(got)) if got != u64::MAX);
        // An absent version is evidence only when the epoch parsed as unscheduled.
        let version = version_matters.then(|| match (optional, &epoch) {
            (true, Some(Ok(got))) => parse_optional_fork_version(spec, version_key, *got),
            _ => parse_version(spec, version_key),
        });
        let epoch_agrees = epoch.map(|epoch| epoch.map(|got| got == want_epoch));
        let version_agrees = version.map(|version| version.map(|got| got == want_version));
        for agrees in epoch_agrees.into_iter().chain(version_agrees) {
            match agrees {
                Ok(true) => {}
                Ok(false) => return ForkScheduleAgreement::Mismatch,
                Err(_) => complete = false,
            }
        }
    }
    if complete {
        ForkScheduleAgreement::Match
    } else {
        ForkScheduleAgreement::Incomplete
    }
}

/// Parses slot duration in milliseconds from a `/eth/v1/config/spec` map.
///
/// Accepts either BN wire spelling:
///
/// - `SLOT_DURATION_MS` (milliseconds, used as-is)
/// - `SECONDS_PER_SLOT` (seconds, converted as `seconds * 1000`)
///
/// Exactly one key is sufficient. Both may be present during a deprecation
/// window and are accepted when they agree exactly. Neither key, or both
/// present with unequal values, is a parse error. Extra keys such as
/// `INTERVALS_PER_SLOT` are ignored.
///
/// The parsed length must sit in
/// [`eth_types::MIN_SLOT_DURATION_MS`]..=[`eth_types::MAX_SLOT_DURATION_MS`].
/// Zero and an unbounded value are parse errors. There is no 12 s fallback.
pub fn parse_slot_duration_ms(
    spec: &HashMap<String, serde_json::Value>,
) -> Result<u64, BeaconError> {
    const SLOT_DURATION_MS_KEY: &str = "SLOT_DURATION_MS";
    const SECONDS_PER_SLOT_KEY: &str = "SECONDS_PER_SLOT";

    let ms = match (spec.get(SLOT_DURATION_MS_KEY), spec.get(SECONDS_PER_SLOT_KEY)) {
        (None, None) => Err(BeaconError::ParseError(format!(
            "missing config keys: {SLOT_DURATION_MS_KEY} and {SECONDS_PER_SLOT_KEY}"
        ))),
        (Some(value), None) => parse_positive_u64(value, SLOT_DURATION_MS_KEY),
        (None, Some(value)) => seconds_per_slot_to_ms(value),
        (Some(ms_value), Some(seconds_value)) => {
            let slot_duration_ms = parse_positive_u64(ms_value, SLOT_DURATION_MS_KEY)?;
            let from_seconds = seconds_per_slot_to_ms(seconds_value)?;
            if slot_duration_ms == from_seconds {
                Ok(slot_duration_ms)
            } else {
                let ms_raw = value_to_string(ms_value, SLOT_DURATION_MS_KEY)?;
                let seconds_raw = value_to_string(seconds_value, SECONDS_PER_SLOT_KEY)?;
                Err(BeaconError::ParseError(format!(
                    "conflicting slot duration: {SECONDS_PER_SLOT_KEY}={} {SLOT_DURATION_MS_KEY}={}",
                    bn_text(seconds_raw),
                    bn_text(ms_raw)
                )))
            }
        }
    }?;
    bound_slot_duration_ms(ms)
}

/// `SLOTS_PER_EPOCH` from a config spec. Missing or zero is an error.
///
/// Callers compare the value to the network preset. This function does not
/// substitute 32 when the key is absent.
pub fn parse_slots_per_epoch(
    spec: &HashMap<String, serde_json::Value>,
) -> Result<u64, BeaconError> {
    const KEY: &str = "SLOTS_PER_EPOCH";
    let value = spec
        .get(KEY)
        .ok_or_else(|| BeaconError::ParseError(format!("missing config key: {KEY}")))?;
    let parsed = value_to_string(value, KEY)?;
    let n = parsed
        .parse::<u64>()
        .map_err(|e| BeaconError::ParseError(format!("invalid {KEY}: {}", bn_text(e))))?;
    if n == 0 {
        return Err(BeaconError::ParseError(format!("{KEY} must be greater than zero")));
    }
    Ok(n)
}

fn bound_slot_duration_ms(ms: u64) -> Result<u64, BeaconError> {
    if (eth_types::MIN_SLOT_DURATION_MS..=eth_types::MAX_SLOT_DURATION_MS).contains(&ms) {
        Ok(ms)
    } else {
        Err(BeaconError::ParseError(format!(
            "slot duration {ms} ms is outside {}..={}",
            eth_types::MIN_SLOT_DURATION_MS,
            eth_types::MAX_SLOT_DURATION_MS
        )))
    }
}

fn parse_positive_u64(value: &serde_json::Value, key: &str) -> Result<u64, BeaconError> {
    let s = value_to_string(value, key)?;
    let n = s.parse::<u64>().map_err(|e| {
        BeaconError::ParseError(format!("invalid slot duration for {key}: {}", bn_text(e)))
    })?;
    if n == 0 {
        return Err(BeaconError::ParseError(format!(
            "slot duration must be greater than zero for {key}"
        )));
    }
    Ok(n)
}

fn seconds_per_slot_to_ms(value: &serde_json::Value) -> Result<u64, BeaconError> {
    let seconds = parse_positive_u64(value, "SECONDS_PER_SLOT")?;
    seconds.checked_mul(1000).ok_or_else(|| {
        BeaconError::ParseError(format!("slot duration overflow for SECONDS_PER_SLOT: {seconds}"))
    })
}

fn value_to_string(value: &serde_json::Value, key: &str) -> Result<String, BeaconError> {
    match value {
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::Bool(b) => Ok(b.to_string()),
        other => Err(BeaconError::ParseError(format!(
            "unsupported value type for {}: expected string or number, got {}",
            key,
            json_type_name(other)
        ))),
    }
}

fn json_type_name(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn parse_epoch(spec: &HashMap<String, serde_json::Value>, key: &str) -> Result<Epoch, BeaconError> {
    let value = spec
        .get(key)
        .ok_or_else(|| BeaconError::ParseError(format!("missing config key: {}", key)))?;
    let s = value_to_string(value, key)?;
    s.parse::<u64>()
        .map_err(|e| BeaconError::ParseError(format!("invalid epoch for {key}: {}", bn_text(e))))
}

fn parse_version(
    spec: &HashMap<String, serde_json::Value>,
    key: &str,
) -> Result<Version, BeaconError> {
    let value = spec
        .get(key)
        .ok_or_else(|| BeaconError::ParseError(format!("missing config key: {}", key)))?;
    parse_version_value(value, key)
}

fn parse_version_value(value: &serde_json::Value, key: &str) -> Result<Version, BeaconError> {
    let s = value_to_string(value, key)?;
    let hex_str = s.strip_prefix("0x").unwrap_or(&s);
    let bytes = hex::decode(hex_str)
        .map_err(|e| BeaconError::ParseError(format!("invalid hex for {key}: {}", bn_text(e))))?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| BeaconError::ParseError(format!("version must be 4 bytes for {}", key)))?;
    Ok(arr)
}

fn parse_epoch_optional(
    spec: &HashMap<String, serde_json::Value>,
    key: &str,
    default: u64,
) -> Result<Epoch, BeaconError> {
    match spec.get(key) {
        None => Ok(default),
        Some(value) => {
            let s = value_to_string(value, key)?;
            s.parse::<u64>().map_err(|e| {
                BeaconError::ParseError(format!("invalid epoch for {key}: {}", bn_text(e)))
            })
        }
    }
}

fn parse_version_optional(
    spec: &HashMap<String, serde_json::Value>,
    key: &str,
    default: Version,
) -> Result<Version, BeaconError> {
    match spec.get(key) {
        None => Ok(default),
        Some(value) => parse_version_value(value, key),
    }
}

/// Proposer preparation data sent to the beacon node to register fee recipients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerPreparation {
    pub validator_index: String,
    pub fee_recipient: String,
}

/// Beacon committee subscription data for attestation subnet management.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconCommitteeSubscription {
    pub validator_index: String,
    pub committee_index: String,
    pub committees_at_slot: String,
    pub slot: String,
    pub is_aggregator: bool,
}

/// Sync-committee subnet subscription for
/// `POST /eth/v1/validator/sync_committee_subscriptions`.
///
/// Integers go on the wire quoted, as on [`SyncCommitteeDuty`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCommitteeSubscription {
    #[serde(with = "serde_utils::quoted_u64")]
    pub validator_index: u64,
    #[serde(with = "serde_utils::quoted_u64_vec")]
    pub sync_committee_indices: Vec<u64>,
    /// First epoch at which the subscription no longer applies.
    #[serde(with = "serde_utils::quoted_u64")]
    pub until_epoch: u64,
}

/// Validator liveness data from the beacon node.
///
/// Per the standard Eth2 Beacon API (`POST /eth/v1/validator/liveness/{epoch}`),
/// only `index` and `is_live` are returned. The epoch is already a parameter
/// to the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorLiveness {
    pub index: String,
    pub is_live: bool,
}

/// Response type for the validator liveness endpoint.
pub type ValidatorLivenessResponse = DataResponse<Vec<ValidatorLiveness>>;

/// Sync status data from the beacon node's `/eth/v1/node/syncing` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncingData {
    pub head_slot: String,
    pub sync_distance: String,
    pub is_syncing: bool,
    pub is_optimistic: bool,
    pub el_offline: bool,
}

/// Response type for the node syncing endpoint.
pub type SyncingResponse = DataResponse<SyncingData>;

/// Node version data from the beacon node's `/eth/v1/node/version` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NodeVersionData {
    pub version: String,
}

/// Response type for the node version v1 endpoint.
pub type NodeVersionResponse = DataResponse<NodeVersionData>;

/// Engine-API `ClientVersionV1` object used by `/eth/v2/node/version`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClientVersionV1 {
    pub code: String,
    pub name: String,
    pub version: String,
    pub commit: String,
}

/// Node version data from `/eth/v2/node/version`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NodeVersionV2Data {
    pub beacon_node: ClientVersionV1,
    #[serde(default)]
    pub execution_client: Option<ClientVersionV1>,
}

impl NodeVersionV2Data {
    /// User-agent-style string for logs (`{name}/{version}`).
    pub fn version_string(&self) -> String {
        format!("{}/{}", self.beacon_node.name, self.beacon_node.version)
    }
}

/// Response type for the node version v2 endpoint.
pub type NodeVersionV2Response = DataResponse<NodeVersionV2Data>;

/// Error details for a single attestation that failed validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAttestationError {
    pub index: u32,
    pub message: String,
}

/// One failed item in a beacon-APIs `IndexedErrorMessage` (400 partial submit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedFailure {
    pub index: u32,
    pub message: String,
}

/// beacon-APIs `IndexedErrorMessage` body on a 400 partial-failure submit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedErrorMessage {
    pub code: u16,
    pub message: String,
    pub failures: Vec<IndexedFailure>,
}

/// Result of submitting attestations to the beacon node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitAttestationResult {
    Success,
    PartialFailure { failures: Vec<IndexedAttestationError> },
}

/// Result of `POST /eth/v1/validator/builder_preferences`.
///
/// A 400 `IndexedErrorMessage` is [`Self::PartialFailure`]: listed entries
/// failed, the others were submitted. It is not a BN fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitBuilderPreferencesResult {
    Success,
    PartialFailure { failures: Vec<IndexedFailure> },
}

impl SubmitAttestationResult {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    pub fn failures(&self) -> &[IndexedAttestationError] {
        match self {
            Self::Success => &[],
            Self::PartialFailure { failures } => failures,
        }
    }
}

impl SubmitBuilderPreferencesResult {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    pub fn failures(&self) -> &[IndexedFailure] {
        match self {
            Self::Success => &[],
            Self::PartialFailure { failures } => failures,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eth_types::ForkName;
    use serde_json::json;

    #[test]
    fn test_checkpoint_deserialize() {
        let json = r#"{
            "epoch": "123456",
            "root": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
        }"#;

        let checkpoint: Checkpoint = serde_json::from_str(json).unwrap();
        assert_eq!(checkpoint.epoch, "123456");
        assert_eq!(
            checkpoint.root,
            "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
        );
    }

    #[test]
    fn test_checkpoint_serialize() {
        let checkpoint = Checkpoint { epoch: "123456".to_string(), root: "0x1234".to_string() };

        let json = serde_json::to_string(&checkpoint).unwrap();
        assert!(json.contains("\"epoch\":\"123456\""));
        assert!(json.contains("\"root\":\"0x1234\""));
    }

    #[test]
    fn test_attestation_data_deserialize() {
        let json = r#"{
            "slot": "1000",
            "index": "1",
            "beacon_block_root": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "source": {
                "epoch": "100",
                "root": "0x1111111111111111111111111111111111111111111111111111111111111111"
            },
            "target": {
                "epoch": "101",
                "root": "0x2222222222222222222222222222222222222222222222222222222222222222"
            }
        }"#;

        let data: AttestationData = serde_json::from_str(json).unwrap();
        assert_eq!(data.slot, "1000");
        assert_eq!(data.index, "1");
        assert_eq!(data.source.epoch, "100");
        assert_eq!(data.target.epoch, "101");
    }

    #[test]
    fn test_attestation_deserialize() {
        let json = r#"{
            "committee_index": "1",
            "attester_index": "42",
            "data": {
                "slot": "1000",
                "index": "1",
                "beacon_block_root": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                "source": {
                    "epoch": "100",
                    "root": "0x1111111111111111111111111111111111111111111111111111111111111111"
                },
                "target": {
                    "epoch": "101",
                    "root": "0x2222222222222222222222222222222222222222222222222222222222222222"
                }
            },
            "signature": "0xsignature"
        }"#;

        let attestation: SingleAttestation = serde_json::from_str(json).unwrap();
        assert_eq!(attestation.committee_index, 1);
        assert_eq!(attestation.attester_index, 42);
        assert_eq!(attestation.data.slot, "1000");
        assert_eq!(attestation.signature, "0xsignature");
    }

    #[test]
    fn single_attestation_quoted_form_round_trips() {
        let json = r#"{"committee_index":"3","attester_index":"42","data":{"slot":"1000","index":"1","beacon_block_root":"0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890","source":{"epoch":"100","root":"0x1111111111111111111111111111111111111111111111111111111111111111"},"target":{"epoch":"101","root":"0x2222222222222222222222222222222222222222222222222222222222222222"}},"signature":"0xsignature"}"#;
        let attestation: SingleAttestation = serde_json::from_str(json).unwrap();
        let reserialized = serde_json::to_string(&attestation).unwrap();
        assert_eq!(reserialized, json);
        let again: SingleAttestation = serde_json::from_str(&reserialized).unwrap();
        assert_eq!(again, attestation);
    }

    #[test]
    fn single_attestation_rejects_an_unquoted_integer() {
        let committee = r#"{"committee_index":3,"attester_index":"42","data":{"slot":"1000","index":"1","beacon_block_root":"0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890","source":{"epoch":"100","root":"0x1111111111111111111111111111111111111111111111111111111111111111"},"target":{"epoch":"101","root":"0x2222222222222222222222222222222222222222222222222222222222222222"}},"signature":"0xsignature"}"#;
        let err = serde_json::from_str::<SingleAttestation>(committee).unwrap_err();
        assert!(err.to_string().contains("unquoted"), "{err}");

        let attester = r#"{"committee_index":"3","attester_index":42,"data":{"slot":"1000","index":"1","beacon_block_root":"0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890","source":{"epoch":"100","root":"0x1111111111111111111111111111111111111111111111111111111111111111"},"target":{"epoch":"101","root":"0x2222222222222222222222222222222222222222222222222222222222222222"}},"signature":"0xsignature"}"#;
        let err = serde_json::from_str::<SingleAttestation>(attester).unwrap_err();
        assert!(err.to_string().contains("unquoted"), "{err}");
    }

    #[test]
    fn test_beacon_block_header_deserialize() {
        let json = r#"{
            "slot": "5000",
            "proposer_index": "123",
            "parent_root": "0xparentroot",
            "state_root": "0xstateroot",
            "body_root": "0xbodyroot"
        }"#;

        let header: BeaconBlockHeader = serde_json::from_str(json).unwrap();
        assert_eq!(header.slot, "5000");
        assert_eq!(header.proposer_index, "123");
        assert_eq!(header.parent_root, "0xparentroot");
        assert_eq!(header.state_root, "0xstateroot");
        assert_eq!(header.body_root, "0xbodyroot");
    }

    #[test]
    fn test_attester_duty_deserialize() {
        let json = r#"{
            "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
            "validator_index": "1234",
            "committee_index": "1",
            "committee_length": "128",
            "committees_at_slot": "64",
            "validator_committee_index": "25",
            "slot": "10000"
        }"#;

        let duty: AttesterDuty = serde_json::from_str(json).unwrap();
        assert_eq!(duty.validator_index, "1234");
        assert_eq!(duty.committee_index, "1");
        assert_eq!(duty.committee_length, "128");
        assert_eq!(duty.committees_at_slot, "64");
        assert_eq!(duty.validator_committee_index, "25");
        assert_eq!(duty.slot, "10000");
    }

    #[test]
    fn test_data_response_deserialize() {
        let json = r#"{
            "data": {
                "epoch": "123",
                "root": "0xroot"
            }
        }"#;

        let response: DataResponse<Checkpoint> = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.epoch, "123");
        assert_eq!(response.data.root, "0xroot");
    }

    #[test]
    fn test_dependent_root_response_deserialize() {
        let json = r#"{
            "dependent_root": "0xdeproot",
            "execution_optimistic": false,
            "data": [{
                "pubkey": "0xpubkey",
                "validator_index": "1",
                "committee_index": "0",
                "committee_length": "128",
                "committees_at_slot": "64",
                "validator_committee_index": "10",
                "slot": "100"
            }]
        }"#;

        let response: DependentRootResponse<Vec<AttesterDuty>> =
            serde_json::from_str(json).unwrap();
        assert_eq!(response.dependent_root, "0xdeproot");
        assert!(!response.execution_optimistic);
        assert_eq!(response.data.len(), 1);
        assert_eq!(response.data[0].validator_index, "1");
    }

    #[test]
    fn test_ptc_duty_deserialize() {
        let json = r#"{
            "pubkey": "0xpubkey",
            "validator_index": "7",
            "slot": "42"
        }"#;

        let duty: PtcDuty = serde_json::from_str(json).unwrap();
        assert_eq!(duty.pubkey, "0xpubkey");
        assert_eq!(duty.validator_index, "7");
        assert_eq!(duty.slot, "42");
    }

    #[test]
    fn test_indexed_attestation_error_deserialize() {
        let json = r#"{
            "index": 0,
            "message": "Invalid signature"
        }"#;

        let error: IndexedAttestationError = serde_json::from_str(json).unwrap();
        assert_eq!(error.index, 0);
        assert_eq!(error.message, "Invalid signature");
    }

    #[test]
    fn test_indexed_error_message_deserialize() {
        let json = r#"{
            "code": 400,
            "message": "some failures",
            "failures": [{"index": 1, "message": "builder rejected"}]
        }"#;
        let err: IndexedErrorMessage = serde_json::from_str(json).unwrap();
        assert_eq!(err.code, 400);
        assert_eq!(err.failures.len(), 1);
        assert_eq!(err.failures[0].index, 1);
        assert_eq!(err.failures[0].message, "builder rejected");
    }

    #[test]
    fn test_submit_attestation_result_success() {
        let result = SubmitAttestationResult::Success;
        assert!(result.is_success());
        assert!(result.failures().is_empty());
    }

    #[test]
    fn test_genesis_data_deserialize() {
        let json = r#"{
            "genesis_time": "1606824023",
            "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
            "genesis_fork_version": "0x00000000"
        }"#;

        let genesis: GenesisData = serde_json::from_str(json).unwrap();
        assert_eq!(genesis.genesis_time, "1606824023");
        assert_eq!(
            genesis.genesis_validators_root,
            "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"
        );
        assert_eq!(genesis.genesis_fork_version, "0x00000000");
    }

    #[test]
    fn test_genesis_data_serialize() {
        let genesis = GenesisData {
            genesis_time: "1606824023".to_string(),
            genesis_validators_root:
                "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95".to_string(),
            genesis_fork_version: "0x00000000".to_string(),
        };
        let json = serde_json::to_string(&genesis).unwrap();
        assert!(json.contains("\"genesis_time\":\"1606824023\""));
        assert!(json.contains("\"genesis_fork_version\":\"0x00000000\""));
    }

    #[test]
    fn test_genesis_response_deserialize() {
        let json = r#"{
            "data": {
                "genesis_time": "1606824023",
                "genesis_validators_root": "0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
                "genesis_fork_version": "0x00000000"
            }
        }"#;

        let response: GenesisResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.genesis_time, "1606824023");
    }

    #[test]
    fn test_config_spec_response_deserialize() {
        let json = r#"{
            "data": {
                "GENESIS_FORK_VERSION": "0x00000000",
                "ALTAIR_FORK_EPOCH": "74240",
                "ALTAIR_FORK_VERSION": "0x01000000",
                "SECONDS_PER_SLOT": "12",
                "SLOTS_PER_EPOCH": "32"
            }
        }"#;

        let response: ConfigSpecResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.get("GENESIS_FORK_VERSION").unwrap(), "0x00000000");
        assert_eq!(response.data.get("ALTAIR_FORK_EPOCH").unwrap(), "74240");
        assert_eq!(response.data.get("SECONDS_PER_SLOT").unwrap(), "12");
        assert_eq!(response.data.get("SLOTS_PER_EPOCH").unwrap(), "32");
        assert_eq!(response.data.len(), 5);
    }

    #[test]
    fn test_state_fork_deserialize() {
        let json = r#"{
            "previous_version": "0x00000000",
            "current_version": "0x04000000",
            "epoch": "269568"
        }"#;

        let fork: StateFork = serde_json::from_str(json).unwrap();
        assert_eq!(fork.previous_version, "0x00000000");
        assert_eq!(fork.current_version, "0x04000000");
        assert_eq!(fork.epoch, "269568");
    }

    #[test]
    fn test_state_fork_response_deserialize() {
        let json = r#"{
            "execution_optimistic": false,
            "finalized": true,
            "data": {
                "previous_version": "0x03000000",
                "current_version": "0x04000000",
                "epoch": "269568"
            }
        }"#;

        let response: StateForkResponse = serde_json::from_str(json).unwrap();
        assert!(!response.execution_optimistic);
        assert!(response.finalized);
        assert_eq!(response.data.previous_version, "0x03000000");
        assert_eq!(response.data.current_version, "0x04000000");
        assert_eq!(response.data.epoch, "269568");
    }

    fn mainnet_config_spec() -> HashMap<String, serde_json::Value> {
        let mut spec = HashMap::new();
        spec.insert("GENESIS_FORK_VERSION".to_string(), json!("0x00000000"));
        spec.insert("ALTAIR_FORK_EPOCH".to_string(), json!("74240"));
        spec.insert("ALTAIR_FORK_VERSION".to_string(), json!("0x01000000"));
        spec.insert("BELLATRIX_FORK_EPOCH".to_string(), json!("144896"));
        spec.insert("BELLATRIX_FORK_VERSION".to_string(), json!("0x02000000"));
        spec.insert("CAPELLA_FORK_EPOCH".to_string(), json!("194048"));
        spec.insert("CAPELLA_FORK_VERSION".to_string(), json!("0x03000000"));
        spec.insert("DENEB_FORK_EPOCH".to_string(), json!("269568"));
        spec.insert("DENEB_FORK_VERSION".to_string(), json!("0x04000000"));
        spec.insert("ELECTRA_FORK_EPOCH".to_string(), json!("364544"));
        spec.insert("ELECTRA_FORK_VERSION".to_string(), json!("0x05000000"));
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("18446744073709551615"));
        spec.insert("FULU_FORK_VERSION".to_string(), json!("0x06000000"));
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("18446744073709551615"));
        spec.insert("GLOAS_FORK_VERSION".to_string(), json!("0x07000000"));
        spec
    }

    #[test]
    fn test_parse_fork_schedule_mainnet() {
        let spec = mainnet_config_spec();
        let schedule = parse_fork_schedule(&spec).unwrap();

        assert_eq!(schedule.genesis_fork_version, [0, 0, 0, 0]);
        assert_eq!(schedule.altair_fork_epoch, 74240);
        assert_eq!(schedule.altair_fork_version, [1, 0, 0, 0]);
        assert_eq!(schedule.bellatrix_fork_epoch, 144896);
        assert_eq!(schedule.bellatrix_fork_version, [2, 0, 0, 0]);
        assert_eq!(schedule.capella_fork_epoch, 194048);
        assert_eq!(schedule.capella_fork_version, [3, 0, 0, 0]);
        assert_eq!(schedule.deneb_fork_epoch, 269568);
        assert_eq!(schedule.deneb_fork_version, [4, 0, 0, 0]);
        assert_eq!(schedule.electra_fork_epoch, 364544);
        assert_eq!(schedule.electra_fork_version, [5, 0, 0, 0]);
        assert_eq!(schedule.fulu_fork_epoch, u64::MAX);
        assert_eq!(schedule.fulu_fork_version, [6, 0, 0, 0]);
        assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
        assert_eq!(schedule.gloas_fork_version, [7, 0, 0, 0]);
    }

    #[test]
    fn compare_fork_schedule_matches_the_parsed_schedule() {
        let spec = mainnet_config_spec();
        let local = parse_fork_schedule(&spec).unwrap();
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Match);
    }

    #[test]
    fn compare_fork_schedule_flags_a_different_future_fork_epoch() {
        let local = parse_fork_schedule(&mainnet_config_spec()).unwrap();
        let mut spec = mainnet_config_spec();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("411392"));
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Mismatch);
    }

    fn fully_scheduled_config_spec() -> HashMap<String, serde_json::Value> {
        let mut spec = mainnet_config_spec();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("411392"));
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("500000"));
        spec
    }

    #[test]
    fn compare_fork_schedule_flags_every_epoch_and_version_key() {
        let local = parse_fork_schedule(&fully_scheduled_config_spec()).unwrap();
        for (epoch_key, version_key, _) in FORK_SCHEDULE_KEYS {
            for key in epoch_key.into_iter().chain([version_key]) {
                let mut spec = fully_scheduled_config_spec();
                let changed =
                    if key.ends_with("_EPOCH") { json!("1") } else { json!("0x0a0b0c0d") };
                spec.insert(key.to_string(), changed);
                assert_eq!(
                    compare_fork_schedule(&spec, &local),
                    ForkScheduleAgreement::Mismatch,
                    "{key} is compared"
                );
            }
        }
    }

    #[test]
    fn compare_fork_schedule_malformed_key_does_not_hide_a_mismatch() {
        let local = parse_fork_schedule(&mainnet_config_spec()).unwrap();
        let mut spec = mainnet_config_spec();
        spec.insert("ALTAIR_FORK_EPOCH".to_string(), json!("not_a_number"));
        spec.insert("ELECTRA_FORK_VERSION".to_string(), json!("0x0a000000"));
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Mismatch);
    }

    #[test]
    fn compare_fork_schedule_missing_required_key_is_incomplete() {
        let local = parse_fork_schedule(&mainnet_config_spec()).unwrap();
        let mut spec = mainnet_config_spec();
        spec.remove("DENEB_FORK_VERSION");
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Incomplete);
        spec = mainnet_config_spec();
        spec.insert("CAPELLA_FORK_EPOCH".to_string(), json!("not_a_number"));
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Incomplete);
    }

    #[test]
    fn compare_fork_schedule_absent_future_fork_key_reads_as_unscheduled() {
        let mut without_gloas = mainnet_config_spec();
        without_gloas.remove("GLOAS_FORK_EPOCH");
        without_gloas.remove("GLOAS_FORK_VERSION");
        let unscheduled = parse_fork_schedule(&without_gloas).unwrap();
        assert_eq!(
            compare_fork_schedule(&without_gloas, &unscheduled),
            ForkScheduleAgreement::Match
        );

        let mut scheduled_spec = mainnet_config_spec();
        scheduled_spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("500000"));
        let scheduled = parse_fork_schedule(&scheduled_spec).unwrap();
        assert_eq!(
            compare_fork_schedule(&without_gloas, &scheduled),
            ForkScheduleAgreement::Mismatch,
            "a BN that omits a fork the local schedule activates disagrees"
        );
    }

    #[test]
    fn compare_fork_schedule_ignores_the_version_of_a_fork_unscheduled_on_both_sides() {
        let local = parse_fork_schedule(&mainnet_config_spec()).unwrap();
        assert_eq!(local.gloas_fork_version, [7, 0, 0, 0]);
        let mut without_gloas = mainnet_config_spec();
        without_gloas.remove("GLOAS_FORK_EPOCH");
        without_gloas.remove("GLOAS_FORK_VERSION");
        assert_eq!(
            compare_fork_schedule(&without_gloas, &local),
            ForkScheduleAgreement::Match,
            "an absent future-fork key matches a local fork that is not scheduled"
        );
        let mut placeholder = mainnet_config_spec();
        placeholder.insert("FULU_FORK_VERSION".to_string(), json!("0x0a0b0c0d"));
        assert_eq!(compare_fork_schedule(&placeholder, &local), ForkScheduleAgreement::Match);
    }

    #[test]
    fn compare_fork_schedule_scheduled_fork_without_version_is_not_a_match() {
        let mut local = parse_fork_schedule(&fully_scheduled_config_spec()).unwrap();
        local.gloas_fork_version = UNSCHEDULED_FORK_VERSION;
        let mut spec = fully_scheduled_config_spec();
        spec.remove("GLOAS_FORK_VERSION");
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Incomplete);
    }

    #[test]
    fn compare_fork_schedule_malformed_epoch_of_an_unscheduled_fork_is_incomplete() {
        let local = parse_fork_schedule(&mainnet_config_spec()).unwrap();
        let mut spec = mainnet_config_spec();
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("not_a_number"));
        spec.insert("GLOAS_FORK_VERSION".to_string(), json!("0x0a0b0c0d"));
        assert_eq!(compare_fork_schedule(&spec, &local), ForkScheduleAgreement::Incomplete);
    }

    #[test]
    fn test_parse_fork_schedule_unscheduled_forks() {
        let mut spec = mainnet_config_spec();
        spec.insert("ELECTRA_FORK_EPOCH".to_string(), json!("18446744073709551615"));
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.electra_fork_epoch, u64::MAX);
    }

    #[test]
    fn test_parse_fork_schedule_missing_key() {
        let mut spec = mainnet_config_spec();
        spec.remove("ALTAIR_FORK_EPOCH");
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("ALTAIR_FORK_EPOCH"));
    }

    #[test]
    fn test_parse_fork_schedule_invalid_epoch() {
        let mut spec = mainnet_config_spec();
        spec.insert("DENEB_FORK_EPOCH".to_string(), json!("not_a_number"));
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("DENEB_FORK_EPOCH"));
    }

    #[test]
    fn test_parse_fork_schedule_invalid_version_hex() {
        let mut spec = mainnet_config_spec();
        spec.insert("CAPELLA_FORK_VERSION".to_string(), json!("0xZZZZZZZZ"));
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("CAPELLA_FORK_VERSION"));
    }

    #[test]
    fn test_parse_fork_schedule_wrong_version_length() {
        let mut spec = mainnet_config_spec();
        spec.insert("GENESIS_FORK_VERSION".to_string(), json!("0x0000"));
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("GENESIS_FORK_VERSION"));
    }

    #[test]
    fn test_parse_fork_schedule_version_without_0x_prefix() {
        let mut spec = mainnet_config_spec();
        spec.insert("GENESIS_FORK_VERSION".to_string(), json!("00000000"));
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.genesis_fork_version, [0, 0, 0, 0]);
    }

    fn assert_parse_error_contains(result: Result<u64, BeaconError>, needles: &[&str]) {
        let err = result.expect_err("expected BeaconError::ParseError");
        assert!(matches!(err, BeaconError::ParseError(_)), "expected ParseError, got {err:?}");
        let msg = err.to_string();
        for needle in needles {
            assert!(msg.contains(needle), "error {msg:?} should contain {needle:?}");
        }
    }

    #[test]
    fn test_parse_slot_duration_ms_master_keyset() {
        let mut spec = mainnet_config_spec();
        spec.insert("SLOT_DURATION_MS".to_string(), json!("12000"));
        assert!(!spec.contains_key("SECONDS_PER_SLOT"));
        assert!(!spec.contains_key("INTERVALS_PER_SLOT"));
        assert_eq!(parse_slot_duration_ms(&spec).unwrap(), 12_000);
    }

    #[test]
    fn test_parse_slot_duration_ms_legacy_keyset() {
        let mut spec = mainnet_config_spec();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!("12"));
        spec.insert("INTERVALS_PER_SLOT".to_string(), json!("3"));
        assert!(!spec.contains_key("SLOT_DURATION_MS"));
        assert_eq!(parse_slot_duration_ms(&spec).unwrap(), 12_000);
    }

    #[test]
    fn test_parse_slot_duration_ms_both_agreeing() {
        let mut spec = mainnet_config_spec();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!("12"));
        spec.insert("SLOT_DURATION_MS".to_string(), json!("12000"));
        assert_eq!(parse_slot_duration_ms(&spec).unwrap(), 12_000);
    }

    #[test]
    fn test_parse_slot_duration_ms_conflicting_keys_error() {
        let mut spec = mainnet_config_spec();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!("12"));
        spec.insert("SLOT_DURATION_MS".to_string(), json!("13000"));
        assert_parse_error_contains(
            parse_slot_duration_ms(&spec),
            &["SECONDS_PER_SLOT", "SLOT_DURATION_MS", "12", "13000"],
        );
    }

    #[test]
    fn test_parse_slot_duration_ms_neither_key() {
        let spec = mainnet_config_spec();
        assert_parse_error_contains(
            parse_slot_duration_ms(&spec),
            &["SECONDS_PER_SLOT", "SLOT_DURATION_MS"],
        );
    }

    #[test]
    fn test_parse_slot_duration_ms_zero() {
        let mut spec = HashMap::new();
        spec.insert("SLOT_DURATION_MS".to_string(), json!(0));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["SLOT_DURATION_MS"]);

        let mut spec = HashMap::new();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!(0));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["SECONDS_PER_SLOT"]);
    }

    #[test]
    fn test_parse_slot_duration_ms_above_bound() {
        let mut spec = HashMap::new();
        spec.insert("SLOT_DURATION_MS".to_string(), json!("86400000"));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["outside", "86400000"]);

        let mut spec = HashMap::new();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!("100"));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["outside"]);
    }

    #[test]
    fn test_parse_slots_per_epoch_missing_and_zero() {
        let spec = HashMap::new();
        assert_parse_error_contains(parse_slots_per_epoch(&spec), &["SLOTS_PER_EPOCH"]);
        let mut spec = HashMap::new();
        spec.insert("SLOTS_PER_EPOCH".to_string(), json!("0"));
        assert_parse_error_contains(parse_slots_per_epoch(&spec), &["greater than zero"]);
        let mut spec = HashMap::new();
        spec.insert("SLOTS_PER_EPOCH".to_string(), json!("32"));
        assert_eq!(parse_slots_per_epoch(&spec).unwrap(), 32);
    }

    #[test]
    fn test_parse_slot_duration_ms_non_numeric() {
        let mut spec = HashMap::new();
        spec.insert("SLOT_DURATION_MS".to_string(), json!("abc"));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["SLOT_DURATION_MS"]);

        let mut spec = HashMap::new();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!("abc"));
        assert_parse_error_contains(parse_slot_duration_ms(&spec), &["SECONDS_PER_SLOT"]);
    }

    #[test]
    fn test_parse_slot_duration_ms_numeric_values() {
        let mut spec = HashMap::new();
        spec.insert("SECONDS_PER_SLOT".to_string(), json!(12));
        spec.insert("SLOT_DURATION_MS".to_string(), json!(12000));
        assert_eq!(parse_slot_duration_ms(&spec).unwrap(), 12_000);
    }

    #[test]
    fn test_validator_liveness_deserialize_standard_spec() {
        let json = r#"{
            "index": "1234",
            "is_live": true
        }"#;

        let liveness: ValidatorLiveness = serde_json::from_str(json).unwrap();
        assert_eq!(liveness.index, "1234");
        assert!(liveness.is_live);
    }

    #[test]
    fn test_validator_liveness_deserialize_not_live() {
        let json = r#"{
            "index": "5678",
            "is_live": false
        }"#;

        let liveness: ValidatorLiveness = serde_json::from_str(json).unwrap();
        assert_eq!(liveness.index, "5678");
        assert!(!liveness.is_live);
    }

    #[test]
    fn test_validator_liveness_deserialize_with_extra_fields() {
        // Lighthouse returns an extra `epoch` field; serde should ignore it.
        let json = r#"{
            "index": "1234",
            "epoch": "100",
            "is_live": true
        }"#;

        let liveness: ValidatorLiveness = serde_json::from_str(json).unwrap();
        assert_eq!(liveness.index, "1234");
        assert!(liveness.is_live);
    }

    #[test]
    fn test_validator_liveness_response_deserialize() {
        let json = r#"{
            "data": [
                {
                    "index": "1234",
                    "is_live": true
                },
                {
                    "index": "5678",
                    "is_live": false
                }
            ]
        }"#;

        let response: ValidatorLivenessResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.len(), 2);
        assert!(response.data[0].is_live);
        assert!(!response.data[1].is_live);
    }

    #[test]
    fn test_submit_attestation_result_partial_failure() {
        let result = SubmitAttestationResult::PartialFailure {
            failures: vec![
                IndexedAttestationError { index: 0, message: "Invalid signature".to_string() },
                IndexedAttestationError {
                    index: 2,
                    message: "Attestation already known".to_string(),
                },
            ],
        };
        assert!(!result.is_success());
        assert_eq!(result.failures().len(), 2);
        assert_eq!(result.failures()[0].index, 0);
        assert_eq!(result.failures()[1].index, 2);
    }

    #[test]
    fn test_proposer_duty_deserialize() {
        let json = r#"{
            "pubkey": "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a",
            "validator_index": "1234",
            "slot": "320000"
        }"#;

        let duty: ProposerDuty = serde_json::from_str(json).unwrap();
        assert_eq!(duty.validator_index, "1234");
        assert_eq!(duty.slot, "320000");
    }

    #[test]
    fn test_proposer_duties_response_deserialize() {
        let json = r#"{
            "dependent_root": "0xdeproot",
            "execution_optimistic": false,
            "data": [{
                "pubkey": "0xpubkey",
                "validator_index": "1",
                "slot": "100"
            }]
        }"#;

        let response: ProposerDutiesResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.dependent_root, "0xdeproot");
        assert_eq!(response.data.len(), 1);
        assert_eq!(response.data[0].slot, "100");
    }

    #[test]
    fn test_proposer_duties_v2_body_deserializes_as_v1_shape() {
        // beacon-APIs proposer.v2.yaml uses the same GetProposerDutiesResponse
        // schema as v1 (dependent_root, execution_optimistic, data[]).
        let json = r#"{
            "dependent_root": "0xabc",
            "execution_optimistic": true,
            "data": [{
                "pubkey": "0xpubkey",
                "validator_index": "7",
                "slot": "32"
            }]
        }"#;
        let response: ProposerDutiesResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.dependent_root, "0xabc");
        assert!(response.execution_optimistic);
        assert_eq!(response.data[0].validator_index, "7");
        assert_eq!(response.data[0].slot, "32");
    }

    #[test]
    fn test_node_version_v2_deserialize_with_execution_client() {
        let json = r#"{
            "data": {
                "beacon_node": {
                    "code": "LH",
                    "name": "Lighthouse",
                    "version": "v8.0.1",
                    "commit": "0xced49dd2"
                },
                "execution_client": {
                    "code": "NM",
                    "name": "Nethermind",
                    "version": "v1.35.8",
                    "commit": "0xc066aee2"
                }
            }
        }"#;
        let response: NodeVersionV2Response = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.beacon_node.code, "LH");
        assert_eq!(response.data.version_string(), "Lighthouse/v8.0.1");
        assert_eq!(response.data.execution_client.as_ref().unwrap().name, "Nethermind");
    }

    #[test]
    fn test_node_version_v2_deserialize_without_execution_client() {
        let json = r#"{
            "data": {
                "beacon_node": {
                    "code": "LH",
                    "name": "Lighthouse",
                    "version": "v8.0.1",
                    "commit": "0xced49dd2"
                }
            }
        }"#;
        let response: NodeVersionV2Response = serde_json::from_str(json).unwrap();
        assert!(response.data.execution_client.is_none());
        assert_eq!(response.data.version_string(), "Lighthouse/v8.0.1");
    }

    #[test]
    fn test_produce_block_response_parse_full_block() {
        let block_json = serde_json::json!({
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        });

        let response = ProduceBlockResponse {
            data: block_json,
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("12345".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        };

        let block = response.parse_full_block().unwrap();
        assert_eq!(block.block().slot, 100);
        assert_eq!(block.block().proposer_index, 42);
    }

    const DENEB_BLINDED_BODY_JSON: &str =
        include_str!("../../eth-types/tests/fixtures/beacon_api/deneb_blinded_block_body.json");
    const ELECTRA_BLINDED_BODY_JSON: &str =
        include_str!("../../eth-types/tests/fixtures/beacon_api/electra_blinded_block_body.json");

    fn blinded_body_fixture(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("blinded body fixture")
    }

    fn blinded_produce(data: serde_json::Value, consensus_version: &str) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data,
            is_blinded: true,
            consensus_version: consensus_version.to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        }
    }

    fn kat_blinded_block(body: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "slot": "3000000",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "11".repeat(32)),
            "state_root": format!("0x{}", "22".repeat(32)),
            "body": body,
        })
    }

    #[test]
    fn test_produce_block_response_parse_blinded_block() {
        let block_json = serde_json::json!({
            "slot": "200",
            "proposer_index": "99",
            "parent_root": format!("0x{}", "03".repeat(32)),
            "state_root": format!("0x{}", "04".repeat(32)),
            "body": blinded_body_fixture(DENEB_BLINDED_BODY_JSON),
        });

        let response = blinded_produce(block_json, "deneb");
        let block = response.parse_blinded_block().unwrap();
        assert_eq!(block.slot, 200);
        assert_eq!(block.proposer_index, 99);
        assert_eq!(block.body, eth_types::external_vector_blinded_deneb_body().as_ssz_bytes());
        assert!(response.data["body"].is_object(), "stored produce body stays JSON");
    }

    #[test]
    fn json_blinded_electra_produce_parses_to_the_external_block_root() {
        let response = blinded_produce(
            kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON)),
            "electra",
        );
        let block = response.parse_blinded_block().expect("electra blinded JSON");
        let root = block.try_tree_hash_root().expect("blinded block root");
        assert_eq!(
            hex::encode(root.as_slice()),
            eth_types::EXTERNAL_BLINDED_ELECTRA_BLOCK_ROOT_HEX
        );
        assert!(response.data["body"].is_object());

        let fulu = blinded_produce(
            kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON)),
            "fulu",
        );
        let fulu_block = fulu.parse_blinded_block().expect("fulu reuses the electra body");
        assert_eq!(
            hex::encode(fulu_block.try_tree_hash_root().expect("fulu root").as_slice()),
            eth_types::EXTERNAL_BLINDED_ELECTRA_BLOCK_ROOT_HEX
        );
    }

    #[test]
    fn json_blinded_hex_body_passes_through_unchanged() {
        let ssz = eth_types::external_vector_blinded_electra_body().as_ssz_bytes();
        let response = blinded_produce(
            kat_blinded_block(serde_json::Value::String(format!("0x{}", hex::encode(&ssz)))),
            "electra",
        );
        let block = response.parse_blinded_block().expect("hex body");
        assert_eq!(block.body, ssz);
        assert_eq!(
            hex::encode(block.try_tree_hash_root().expect("root").as_slice()),
            eth_types::EXTERNAL_BLINDED_ELECTRA_BLOCK_ROOT_HEX
        );
        assert!(response.data["body"].is_string());
    }

    #[test]
    fn json_blinded_deneb_hex_body_under_electra_is_a_parse_error() {
        let ssz = eth_types::external_vector_blinded_deneb_body().as_ssz_bytes();
        let body = serde_json::Value::String(format!("0x{}", hex::encode(ssz)));
        for version in ["electra", "fulu"] {
            let response = blinded_produce(kat_blinded_block(body.clone()), version);
            let original = response.data.clone();
            match response.parse_blinded_block() {
                Err(BeaconError::ParseError(msg)) => {
                    assert!(
                        msg.contains("invalid JSON blinded block body")
                            && msg.contains("invalid SSZ body encoding"),
                        "{version}: {msg}"
                    );
                }
                other => panic!("{version}: expected ParseError, got {other:?}"),
            }
            assert_eq!(response.data, original, "{version}");
        }
    }

    #[test]
    fn parse_blinded_block_rejects_an_unknown_block_field() {
        let mut data = kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON));
        data["not_a_block_field"] = serde_json::json!(1);
        let response = blinded_produce(data, "electra");
        match response.parse_blinded_block() {
            Err(BeaconError::ParseError(msg)) => {
                assert!(msg.contains("not_a_block_field"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn parse_blinded_block_unknown_field_error_caps_and_replaces_control_characters() {
        let mut data = kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON));
        let key = format!("bad\n\u{2028}{}", "k".repeat(80));
        data[&key] = serde_json::json!(1);
        let err = blinded_produce(data, "electra").parse_blinded_block().expect_err("hostile key");
        let text = err.to_string();
        let expected = format!("bad\u{fffd}\u{fffd}{}", "k".repeat(59));
        assert!(text.contains(&expected), "{text}");
        assert!(!text.contains('\n') && !text.contains('\u{2028}'), "{text}");
        assert!(!text.contains(&"k".repeat(60)), "{text}");
    }

    #[test]
    fn parse_full_block_rejects_lenient_spellings() {
        let parent = format!("0x{}", "01".repeat(32));
        let state = format!("0x{}", "02".repeat(32));
        let mut uppercase = serde_json::json!({
            "slot": "100",
            "proposer_index": "42",
            "parent_root": parent.replacen("0x", "0X", 1),
            "state_root": state,
            "body": "0xdead"
        });
        let err = full_produce(uppercase.clone(), "deneb").parse_full_block().expect_err("0X");
        assert!(err.to_string().contains("lowercase 0x"), "{err}");

        uppercase["parent_root"] = serde_json::json!(parent);
        uppercase["slot"] = serde_json::json!("+100");
        let err = full_produce(uppercase, "deneb").parse_full_block().expect_err("plus slot");
        assert!(err.to_string().contains("leading +"), "{err}");

        let mut body: serde_json::Value =
            serde_json::from_str(ELECTRA_FULL_BODY_JSON).expect("body");
        let randao = body["randao_reveal"].as_str().expect("randao").to_string();
        body["randao_reveal"] = serde_json::Value::String(randao.replacen("0x", "0X", 1));
        let err = full_produce(kat_blinded_block(body.clone()), "electra")
            .parse_full_block()
            .expect_err("0X inside body");
        assert!(err.to_string().contains("lowercase 0x"), "{err}");

        body["randao_reveal"] = serde_json::Value::String(randao);
        body["execution_payload"]["block_number"] = serde_json::json!("+1");
        let err = full_produce(kat_blinded_block(body), "electra")
            .parse_full_block()
            .expect_err("plus inside body");
        assert!(err.to_string().contains("leading +"), "{err}");
    }

    const ELECTRA_FULL_BODY_JSON: &str =
        include_str!("../../eth-types/tests/fixtures/beacon_api/electra_block_body.json");

    fn full_produce(data: serde_json::Value, consensus_version: &str) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data,
            is_blinded: false,
            consensus_version: consensus_version.to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        }
    }

    #[test]
    fn json_blinded_gloas_and_pre_deneb_fail_with_parse_and_leave_the_body() {
        let body = blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON);
        let gloas = blinded_produce(kat_blinded_block(body.clone()), "gloas");
        match gloas.parse_blinded_block() {
            Err(BeaconError::ParseError(msg)) => {
                assert_eq!(
                    msg,
                    "invalid JSON block body: Gloas BeaconBlockBody layout is not supported"
                );
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
        assert!(gloas.data["body"].is_object());

        for version in ["phase0", "altair", "bellatrix", "capella"] {
            let response = blinded_produce(kat_blinded_block(body.clone()), version);
            match response.parse_blinded_block() {
                Err(BeaconError::ParseError(msg)) => {
                    assert_eq!(
                        msg,
                        format!("JSON block body is unsupported for consensus version {version}")
                    );
                }
                other => panic!("{version}: expected ParseError, got {other:?}"),
            }
            assert!(response.data["body"].is_object(), "{version}");
        }
    }

    #[test]
    fn json_blinded_partial_body_is_rejected_as_a_whole() {
        let mut body = blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON);
        body.as_object_mut().expect("object").remove("randao_reveal");
        let response = blinded_produce(kat_blinded_block(body), "electra");
        let original = response.data.clone();
        match response.parse_blinded_block() {
            Err(BeaconError::ParseError(msg)) => {
                assert!(msg.contains("invalid JSON block body"), "{msg}");
                assert!(msg.contains("randao_reveal"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
        assert_eq!(response.data, original);

        let mut bad_header = kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON));
        bad_header["parent_root"] = serde_json::json!("0x11");
        let response = blinded_produce(bad_header, "electra");
        let original = response.data.clone();
        match response.parse_blinded_block() {
            Err(BeaconError::ParseError(msg)) => {
                assert!(msg.starts_with("invalid blinded block:"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
        assert_eq!(response.data, original);
        assert!(response.data["body"].is_object());
    }

    #[test]
    fn blinded_hybrid_document_is_rejected() {
        let nested = kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON));
        let mut hybrid = nested.clone();
        hybrid["block"] = nested;
        let response = blinded_produce(hybrid, "electra");
        match response.parse_blinded_block() {
            Err(BeaconError::ParseError(msg)) => {
                assert!(msg.contains("both top-level block fields and a nested block"), "{msg}");
            }
            other => panic!("expected hybrid ParseError, got {other:?}"),
        }
    }

    #[test]
    fn test_produce_block_response_parse_invalid_data() {
        let response = ProduceBlockResponse {
            data: serde_json::json!({"invalid": "data"}),
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        };

        assert!(response.parse_full_block().is_err());
    }

    fn sample_beacon_block_json() -> serde_json::Value {
        serde_json::json!({
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": "0xdead"
        })
    }

    fn sample_block_contents_json() -> serde_json::Value {
        serde_json::json!({
            "block": sample_beacon_block_json(),
            "execution_payload_envelope": { "builder_index": "0" },
            "kzg_proofs": ["0xaa"],
            "blobs": ["0xbb"]
        })
    }

    fn produce_json(data: serde_json::Value, payload_included: bool) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data,
            is_blinded: false,
            consensus_version: "gloas".to_string(),
            execution_payload_value: None,
            is_ssz: false,
            ssz_bytes: None,
            payload_included,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: crate::prepare_check::CandidateMemo::arc(),
        }
    }

    #[test]
    fn test_decode_v4_json_beacon_block() {
        let body = produce_json(sample_beacon_block_json(), false).decode_v4_body().unwrap();
        match body {
            ProduceBlockV4Body::BeaconBlock { block, block_ssz } => {
                assert_eq!(block.slot, 100);
                assert!(block_ssz.is_none());
            }
            other => panic!("expected BeaconBlock, got {other:?}"),
        }
    }

    #[test]
    fn test_decode_v4_json_block_contents() {
        let body = produce_json(sample_block_contents_json(), true).decode_v4_body().unwrap();
        match body {
            ProduceBlockV4Body::BlockContents(contents) => {
                assert_eq!(contents.block.slot, 100);
                assert_eq!(
                    contents.execution_payload_envelope,
                    WireBody::Json(serde_json::json!({ "builder_index": "0" }))
                );
                assert_eq!(contents.kzg_proofs, WireBody::Json(serde_json::json!(["0xaa"])));
                assert_eq!(contents.blobs, WireBody::Json(serde_json::json!(["0xbb"])));
            }
            other => panic!("expected BlockContents, got {other:?}"),
        }
    }

    #[test]
    fn test_decode_v4_json_payload_included_mismatch_is_typed_error() {
        let err = produce_json(sample_beacon_block_json(), true).decode_v4_body().unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains("payload_included"), "{msg}");
                assert!(msg.contains("BeaconBlock"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }

        let err = produce_json(sample_block_contents_json(), false).decode_v4_body().unwrap_err();
        match err {
            BeaconError::ParseError(msg) => {
                assert!(msg.contains("payload_included"), "{msg}");
                assert!(msg.contains("BlockContents"), "{msg}");
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn decode_v4_json_rejects_a_document_without_exactly_one_block_object() {
        let mut hybrid_contents = sample_block_contents_json();
        hybrid_contents["slot"] = serde_json::json!("7");
        let mut hybrid_block = sample_beacon_block_json();
        hybrid_block["block"] = sample_beacon_block_json();
        let mut string_block = sample_block_contents_json();
        string_block["block"] = serde_json::json!("0x");
        for (data, payload_included, reason) in [
            (hybrid_contents, true, eth_types::BlockObjectError::Hybrid),
            (hybrid_block, false, eth_types::BlockObjectError::Hybrid),
            (string_block, true, eth_types::BlockObjectError::NotAnObject),
            (serde_json::json!([]), false, eth_types::BlockObjectError::NotAnObject),
            (serde_json::Value::Null, true, eth_types::BlockObjectError::NotAnObject),
        ] {
            let shown = data.to_string();
            let err = produce_json(data, payload_included).decode_v4_body().expect_err(&shown);
            assert!(err.to_string().contains(&reason.to_string()), "{shown}: {err}");
        }
    }

    #[test]
    fn test_decode_v4_json_nested_gloas_body_object() {
        let nested = serde_json::json!({
            "slot": "100",
            "proposer_index": "42",
            "parent_root": format!("0x{}", "01".repeat(32)),
            "state_root": format!("0x{}", "02".repeat(32)),
            "body": { "randao_reveal": "0xaa", "graffiti": "0xbb" }
        });
        let body = produce_json(nested, false).decode_v4_body().unwrap();
        match body {
            ProduceBlockV4Body::BeaconBlock { block, .. } => {
                assert_eq!(block.slot, 100);
                assert_eq!(block.proposer_index, 42);
                assert!(!block.body.is_empty());
            }
            other => panic!("expected BeaconBlock, got {other:?}"),
        }
    }

    #[test]
    fn test_proposer_preparation_serialize() {
        let prep = ProposerPreparation {
            validator_index: "1234".to_string(),
            fee_recipient: "0xabcf8e0d4e9587369b2301d0790347320302cc09".to_string(),
        };

        let json = serde_json::to_string(&prep).unwrap();
        assert!(json.contains("\"validator_index\":\"1234\""));
        assert!(json.contains("\"fee_recipient\":\"0xabcf8e0d4e9587369b2301d0790347320302cc09\""));
    }

    #[test]
    fn test_proposer_preparation_deserialize() {
        let json = r#"{
            "validator_index": "1234",
            "fee_recipient": "0xabcf8e0d4e9587369b2301d0790347320302cc09"
        }"#;

        let prep: ProposerPreparation = serde_json::from_str(json).unwrap();
        assert_eq!(prep.validator_index, "1234");
        assert_eq!(prep.fee_recipient, "0xabcf8e0d4e9587369b2301d0790347320302cc09");
    }

    #[test]
    fn test_beacon_committee_subscription_serialize() {
        let sub = BeaconCommitteeSubscription {
            validator_index: "1234".to_string(),
            committee_index: "1".to_string(),
            committees_at_slot: "64".to_string(),
            slot: "10000".to_string(),
            is_aggregator: true,
        };

        let json = serde_json::to_string(&sub).unwrap();
        assert!(json.contains("\"validator_index\":\"1234\""));
        assert!(json.contains("\"committee_index\":\"1\""));
        assert!(json.contains("\"committees_at_slot\":\"64\""));
        assert!(json.contains("\"slot\":\"10000\""));
        assert!(json.contains("\"is_aggregator\":true"));
    }

    #[test]
    fn test_beacon_committee_subscription_deserialize() {
        let json = r#"{
            "validator_index": "1234",
            "committee_index": "1",
            "committees_at_slot": "64",
            "slot": "10000",
            "is_aggregator": false
        }"#;

        let sub: BeaconCommitteeSubscription = serde_json::from_str(json).unwrap();
        assert_eq!(sub.validator_index, "1234");
        assert_eq!(sub.committee_index, "1");
        assert_eq!(sub.committees_at_slot, "64");
        assert_eq!(sub.slot, "10000");
        assert!(!sub.is_aggregator);
    }

    #[test]
    fn sync_committee_subscription_round_trips_quoted_ints() {
        let json =
            r#"{"validator_index":"7","sync_committee_indices":["1","300"],"until_epoch":"512"}"#;

        let sub: SyncCommitteeSubscription = serde_json::from_str(json).unwrap();
        assert_eq!(
            sub,
            SyncCommitteeSubscription {
                validator_index: 7,
                sync_committee_indices: vec![1, 300],
                until_epoch: 512,
            }
        );
        assert_eq!(serde_json::to_string(&sub).unwrap(), json);
    }

    #[test]
    fn test_node_version_data_deserialize() {
        let json = r#"{"version": "Lighthouse/v7.1.0-a1b2c3d/x86_64-linux"}"#;
        let data: NodeVersionData = serde_json::from_str(json).unwrap();
        assert_eq!(data.version, "Lighthouse/v7.1.0-a1b2c3d/x86_64-linux");
    }

    #[test]
    fn test_node_version_response_deserialize() {
        let json = r#"{"data":{"version":"Lighthouse/v7.1.0-a1b2c3d/x86_64-linux"}}"#;
        let response: NodeVersionResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.version, "Lighthouse/v7.1.0-a1b2c3d/x86_64-linux");
    }

    #[test]
    fn test_syncing_data_deserialize_synced() {
        let json = r#"{
            "head_slot": "1000",
            "sync_distance": "0",
            "is_syncing": false,
            "is_optimistic": false,
            "el_offline": false
        }"#;

        let data: SyncingData = serde_json::from_str(json).unwrap();
        assert_eq!(data.head_slot, "1000");
        assert_eq!(data.sync_distance, "0");
        assert!(!data.is_syncing);
        assert!(!data.is_optimistic);
        assert!(!data.el_offline);
    }

    #[test]
    fn test_syncing_data_deserialize_syncing() {
        let json = r#"{
            "head_slot": "500",
            "sync_distance": "500",
            "is_syncing": true,
            "is_optimistic": true,
            "el_offline": false
        }"#;

        let data: SyncingData = serde_json::from_str(json).unwrap();
        assert!(data.is_syncing);
        assert!(data.is_optimistic);
        assert_eq!(data.sync_distance, "500");
    }

    #[test]
    fn test_syncing_response_deserialize() {
        let json = r#"{
            "data": {
                "head_slot": "1000",
                "sync_distance": "0",
                "is_syncing": false,
                "is_optimistic": false,
                "el_offline": false
            }
        }"#;

        let response: SyncingResponse = serde_json::from_str(json).unwrap();
        assert_eq!(response.data.head_slot, "1000");
        assert!(!response.data.is_syncing);
    }

    #[test]
    fn test_legacy_attestation_serde_roundtrip() {
        let att = LegacyAttestation {
            aggregation_bits: "0xff03".to_string(),
            data: AttestationData {
                slot: "1000".to_string(),
                index: "1".to_string(),
                beacon_block_root: "0xroot".to_string(),
                source: Checkpoint { epoch: "100".to_string(), root: "0xsource".to_string() },
                target: Checkpoint { epoch: "101".to_string(), root: "0xtarget".to_string() },
            },
            signature: "0xsig".to_string(),
        };
        let json = serde_json::to_string(&att).unwrap();
        let deserialized: LegacyAttestation = serde_json::from_str(&json).unwrap();
        assert_eq!(att, deserialized);
    }

    #[test]
    fn test_legacy_attestation_deserialize() {
        let json = r#"{
            "aggregation_bits": "0xff03",
            "data": {
                "slot": "1000",
                "index": "1",
                "beacon_block_root": "0xroot",
                "source": {
                    "epoch": "100",
                    "root": "0xsource"
                },
                "target": {
                    "epoch": "101",
                    "root": "0xtarget"
                }
            },
            "signature": "0xsig"
        }"#;

        let att: LegacyAttestation = serde_json::from_str(json).unwrap();
        assert_eq!(att.aggregation_bits, "0xff03");
        assert_eq!(att.data.slot, "1000");
        assert_eq!(att.signature, "0xsig");
    }

    #[test]
    fn test_versioned_attestation_pre_electra() {
        let legacy = LegacyAttestation {
            aggregation_bits: "0xff".to_string(),
            data: AttestationData {
                slot: "100".to_string(),
                index: "0".to_string(),
                beacon_block_root: "0xroot".to_string(),
                source: Checkpoint { epoch: "3".to_string(), root: "0xs".to_string() },
                target: Checkpoint { epoch: "4".to_string(), root: "0xt".to_string() },
            },
            signature: "0xsig".to_string(),
        };
        let versioned = VersionedAttestation::PreElectra(vec![legacy]);
        assert!(matches!(versioned, VersionedAttestation::PreElectra(ref v) if v.len() == 1));
    }

    #[test]
    fn test_versioned_attestation_electra() {
        let single = SingleAttestation {
            committee_index: 1,
            attester_index: 42,
            data: AttestationData {
                slot: "100".to_string(),
                index: "0".to_string(),
                beacon_block_root: "0xroot".to_string(),
                source: Checkpoint { epoch: "3".to_string(), root: "0xs".to_string() },
                target: Checkpoint { epoch: "4".to_string(), root: "0xt".to_string() },
            },
            signature: "0xsig".to_string(),
        };
        let versioned = VersionedAttestation::Electra(vec![single]);
        assert!(matches!(versioned, VersionedAttestation::Electra(ref v) if v.len() == 1));
    }

    #[test]
    fn test_versioned_attestation_gloas() {
        let single = SingleAttestation {
            committee_index: 1,
            attester_index: 42,
            data: AttestationData {
                slot: "100".to_string(),
                index: "1".to_string(),
                beacon_block_root: "0xroot".to_string(),
                source: Checkpoint { epoch: "3".to_string(), root: "0xs".to_string() },
                target: Checkpoint { epoch: "4".to_string(), root: "0xt".to_string() },
            },
            signature: "0xsig".to_string(),
        };
        let versioned = VersionedAttestation::Gloas(vec![single]);
        assert!(matches!(versioned, VersionedAttestation::Gloas(ref v) if v.len() == 1));
    }

    #[test]
    fn test_versioned_aggregate_attestation_pre_electra() {
        let att = eth_types::Attestation {
            aggregation_bits: vec![0xff],
            data: eth_types::AttestationData {
                slot: 100,
                index: 1,
                beacon_block_root: [1u8; 32],
                source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
            },
            signature: vec![0xaa; 96],
        };
        let versioned = VersionedAggregateAttestation::PreElectra(att);
        assert!(matches!(versioned, VersionedAggregateAttestation::PreElectra(_)));
    }

    #[test]
    fn test_versioned_aggregate_attestation_electra() {
        let att = eth_types::ElectraAttestation {
            aggregation_bits: vec![0xff],
            data: eth_types::AttestationData {
                slot: 100,
                index: 1,
                beacon_block_root: [1u8; 32],
                source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
            },
            signature: vec![0xaa; 96],
            committee_bits: vec![0x01; 8],
        };
        let versioned = VersionedAggregateAttestation::Electra(att);
        assert!(matches!(versioned, VersionedAggregateAttestation::Electra(_)));
    }

    #[test]
    fn test_versioned_aggregate_attestation_gloas() {
        let att = eth_types::ElectraAttestation {
            aggregation_bits: vec![0xff],
            data: eth_types::AttestationData {
                slot: 100,
                index: 1,
                beacon_block_root: [1u8; 32],
                source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
            },
            signature: vec![0xaa; 96],
            committee_bits: vec![0x01; 8],
        };
        let versioned = VersionedAggregateAttestation::Gloas(att);
        assert!(matches!(versioned, VersionedAggregateAttestation::Gloas(_)));
    }

    #[test]
    fn test_versioned_signed_aggregate_and_proof_pre_electra() {
        let proofs = vec![eth_types::SignedAggregateAndProof {
            message: eth_types::AggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::Attestation {
                    aggregation_bits: vec![0xff],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }];
        let versioned = VersionedSignedAggregateAndProof::PreElectra(proofs);
        assert!(
            matches!(versioned, VersionedSignedAggregateAndProof::PreElectra(ref v) if v.len() == 1)
        );
    }

    #[test]
    fn test_versioned_signed_aggregate_and_proof_electra() {
        let proofs = vec![eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }];
        let versioned = VersionedSignedAggregateAndProof::Electra(proofs);
        assert!(
            matches!(versioned, VersionedSignedAggregateAndProof::Electra(ref v) if v.len() == 1)
        );
    }

    #[test]
    fn test_versioned_signed_aggregate_and_proof_gloas() {
        let proofs = vec![eth_types::SignedElectraAggregateAndProof {
            message: eth_types::ElectraAggregateAndProof {
                aggregator_index: 42,
                aggregate: eth_types::ElectraAttestation {
                    aggregation_bits: vec![0xff],
                    data: eth_types::AttestationData {
                        slot: 100,
                        index: 1,
                        beacon_block_root: [1u8; 32],
                        source: eth_types::Checkpoint { epoch: 3, root: [2u8; 32] },
                        target: eth_types::Checkpoint { epoch: 4, root: [3u8; 32] },
                    },
                    signature: vec![0xaa; 96],
                    committee_bits: vec![0x01; 8],
                },
                selection_proof: vec![0xbb; 96],
            },
            signature: vec![0xcc; 96],
        }];
        let versioned = VersionedSignedAggregateAndProof::Gloas(proofs);
        assert!(
            matches!(versioned, VersionedSignedAggregateAndProof::Gloas(ref v) if v.len() == 1)
        );
    }

    #[test]
    fn test_parse_epoch_from_number_value() {
        let mut spec = HashMap::new();
        spec.insert("ALTAIR_FORK_EPOCH".to_string(), json!(74240));
        let epoch = parse_epoch(&spec, "ALTAIR_FORK_EPOCH").unwrap();
        assert_eq!(epoch, 74240);
    }

    #[test]
    fn test_parse_epoch_from_string_value() {
        let mut spec = HashMap::new();
        spec.insert("ALTAIR_FORK_EPOCH".to_string(), json!("74240"));
        let epoch = parse_epoch(&spec, "ALTAIR_FORK_EPOCH").unwrap();
        assert_eq!(epoch, 74240);
    }

    #[test]
    fn test_parse_version_from_string_value() {
        let mut spec = HashMap::new();
        spec.insert("ALTAIR_FORK_VERSION".to_string(), json!("0x01000000"));
        let version = parse_version(&spec, "ALTAIR_FORK_VERSION").unwrap();
        assert_eq!(version, [1, 0, 0, 0]);
    }

    #[test]
    fn test_value_to_string_unsupported_type() {
        let result = value_to_string(&json!([1, 2]), "TEST_KEY");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("TEST_KEY"));
        assert!(err.contains("array"));
    }

    #[test]
    fn test_config_spec_response_deserialize_mixed_types() {
        let json_str = r#"{
            "data": {
                "ALTAIR_FORK_EPOCH": "74240",
                "SECONDS_PER_SLOT": 12,
                "GENESIS_FORK_VERSION": "0x00000000"
            }
        }"#;
        let response: ConfigSpecResponse = serde_json::from_str(json_str).unwrap();
        assert_eq!(response.data.get("ALTAIR_FORK_EPOCH").unwrap(), &json!("74240"));
        assert_eq!(response.data.get("SECONDS_PER_SLOT").unwrap(), &json!(12));
        assert_eq!(response.data.get("GENESIS_FORK_VERSION").unwrap(), &json!("0x00000000"));
    }

    #[test]
    fn test_parse_fork_schedule_with_numeric_epochs() {
        let mut spec = mainnet_config_spec();
        spec.insert("ALTAIR_FORK_EPOCH".to_string(), json!(74240));
        spec.insert("BELLATRIX_FORK_EPOCH".to_string(), json!(144896));
        spec.insert("CAPELLA_FORK_EPOCH".to_string(), json!(194048));
        spec.insert("DENEB_FORK_EPOCH".to_string(), json!(269568));
        spec.insert("ELECTRA_FORK_EPOCH".to_string(), json!(364544));
        spec.insert("FULU_FORK_EPOCH".to_string(), json!(18446744073709551615_u64));
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!(18446744073709551615_u64));
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.altair_fork_epoch, 74240);
        assert_eq!(schedule.bellatrix_fork_epoch, 144896);
        assert_eq!(schedule.capella_fork_epoch, 194048);
        assert_eq!(schedule.deneb_fork_epoch, 269568);
        assert_eq!(schedule.electra_fork_epoch, 364544);
        assert_eq!(schedule.fulu_fork_epoch, u64::MAX);
        assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
    }

    #[test]
    fn test_parse_fork_schedule_with_fulu() {
        let mut spec = mainnet_config_spec();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("500000"));
        spec.insert("FULU_FORK_VERSION".to_string(), json!("0x06000000"));
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.fulu_fork_epoch, 500000);
        assert_eq!(schedule.fulu_fork_version, [6, 0, 0, 0]);
    }

    #[test]
    fn test_parse_fork_schedule_without_fulu() {
        let mut spec = mainnet_config_spec();
        spec.remove("FULU_FORK_EPOCH");
        spec.remove("FULU_FORK_VERSION");
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.fulu_fork_epoch, u64::MAX);
        assert_eq!(schedule.fulu_fork_version, [0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_parse_fork_schedule_without_gloas() {
        let mut spec = mainnet_config_spec();
        spec.remove("GLOAS_FORK_EPOCH");
        spec.remove("GLOAS_FORK_VERSION");
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
        assert_eq!(schedule.gloas_fork_version, [0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_parse_fork_schedule_scheduled_fork_without_version_fails() {
        for (epoch_key, version_key) in
            [("FULU_FORK_EPOCH", "FULU_FORK_VERSION"), ("GLOAS_FORK_EPOCH", "GLOAS_FORK_VERSION")]
        {
            let mut spec = mainnet_config_spec();
            spec.insert(epoch_key.to_string(), json!("600000"));
            spec.remove(version_key);
            let err = parse_fork_schedule(&spec).expect_err("scheduled fork needs a version");
            assert!(err.to_string().contains(version_key), "{err}");
        }
    }

    #[test]
    fn test_parse_fork_schedule_unscheduled_fork_without_version_uses_sentinel() {
        let mut spec = mainnet_config_spec();
        spec.remove("GLOAS_FORK_VERSION");
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
        assert_eq!(schedule.gloas_fork_version, [0xFF; 4]);
    }

    #[test]
    fn test_parse_fork_schedule_invalid_gloas_epoch() {
        let mut spec = mainnet_config_spec();
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("not_a_number"));
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("GLOAS_FORK_EPOCH"));
    }

    #[test]
    fn test_parse_fork_schedule_invalid_gloas_version() {
        let mut spec = mainnet_config_spec();
        spec.insert("GLOAS_FORK_VERSION".to_string(), json!("0xZZZZZZZZ"));
        let result = parse_fork_schedule(&spec);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("GLOAS_FORK_VERSION"));
    }

    #[test]
    fn test_parse_fork_schedule_with_gloas() {
        let mut spec = mainnet_config_spec();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("500000"));
        spec.insert("FULU_FORK_VERSION".to_string(), json!("0x06000000"));
        spec.insert("GLOAS_FORK_EPOCH".to_string(), json!("600000"));
        spec.insert("GLOAS_FORK_VERSION".to_string(), json!("0x07000000"));
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.gloas_fork_epoch, 600000);
        assert_eq!(schedule.gloas_fork_version, [0x07, 0, 0, 0]);
        assert_eq!(ForkName::from_epoch(600000, &schedule), ForkName::Gloas);
        assert_eq!(ForkName::from_epoch(599999, &schedule), ForkName::Fulu);
    }

    #[test]
    fn test_parse_fork_schedule_omitted_fulu_and_gloas_share_version_sentinel() {
        // Both omitted keys default to [0xFF; 4]. SignContext::resolve first-matches
        // Fulu for that sentinel (`typed_signer::tests::test_resolve_sentinel_collision_first_matches_fulu`).
        // Issue 2.10's conditional fail-closed rule confines the collision to the
        // fully-unscheduled case.
        let mut spec = mainnet_config_spec();
        spec.remove("FULU_FORK_EPOCH");
        spec.remove("FULU_FORK_VERSION");
        spec.remove("GLOAS_FORK_EPOCH");
        spec.remove("GLOAS_FORK_VERSION");
        let schedule = parse_fork_schedule(&spec).unwrap();
        assert_eq!(schedule.fulu_fork_epoch, u64::MAX);
        assert_eq!(schedule.gloas_fork_epoch, u64::MAX);
        assert_eq!(schedule.fulu_fork_version, [0xFF; 4]);
        assert_eq!(schedule.gloas_fork_version, [0xFF; 4]);
    }

    #[test]
    fn test_parse_epoch_optional_missing() {
        let spec: HashMap<String, serde_json::Value> = HashMap::new();
        let result = parse_epoch_optional(&spec, "MISSING_KEY", 42).unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn test_parse_epoch_optional_present() {
        let mut spec = HashMap::new();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("123456"));
        let result = parse_epoch_optional(&spec, "FULU_FORK_EPOCH", u64::MAX).unwrap();
        assert_eq!(result, 123456);
    }

    #[test]
    fn test_parse_epoch_optional_invalid() {
        let mut spec = HashMap::new();
        spec.insert("FULU_FORK_EPOCH".to_string(), json!("not_a_number"));
        let result = parse_epoch_optional(&spec, "FULU_FORK_EPOCH", u64::MAX);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("FULU_FORK_EPOCH"));
    }

    #[test]
    fn test_parse_version_optional_missing() {
        let spec: HashMap<String, serde_json::Value> = HashMap::new();
        let result = parse_version_optional(&spec, "MISSING_KEY", [0xAA; 4]).unwrap();
        assert_eq!(result, [0xAA, 0xAA, 0xAA, 0xAA]);
    }

    #[test]
    fn test_parse_version_optional_present() {
        let mut spec = HashMap::new();
        spec.insert("FULU_FORK_VERSION".to_string(), json!("0x06000000"));
        let result =
            parse_version_optional(&spec, "FULU_FORK_VERSION", [0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        assert_eq!(result, [6, 0, 0, 0]);
    }

    #[test]
    fn test_parse_version_optional_invalid() {
        let mut spec = HashMap::new();
        spec.insert("FULU_FORK_VERSION".to_string(), json!("0xZZZZZZZZ"));
        let result = parse_version_optional(&spec, "FULU_FORK_VERSION", [0xFF; 4]);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("FULU_FORK_VERSION"));
    }

    #[test]
    fn a_bad_block_slot_is_capped_in_the_parse_error() {
        let slot = serde_json::Value::String(format!("{}TAIL", "9x".repeat(200)));
        let err = json_quoted_u64(Some(&slot), "slot").expect_err("not a number");
        let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
        let prefix = "invalid beacon block slot: 9x";
        assert!(message.starts_with(prefix), "{message}");
        assert!(!message.contains("TAIL"), "{message}");
        assert!(message.len() <= prefix.len() + crate::error::MAX_BN_TEXT + 3, "{message}");
    }

    #[test]
    fn a_long_conflicting_slot_duration_is_capped_in_the_parse_error() {
        let padded = |n: &str| serde_json::Value::String(format!("{}{n}", "0".repeat(1000)));
        for (seconds, ms) in
            [(padded("12"), serde_json::json!("6000")), (serde_json::json!("12"), padded("6000"))]
        {
            let spec = HashMap::from([
                ("SECONDS_PER_SLOT".to_string(), seconds),
                ("SLOT_DURATION_MS".to_string(), ms),
            ]);
            let err = parse_slot_duration_ms(&spec).expect_err("12 s and 6000 ms conflict");
            let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
            assert!(
                message.starts_with("conflicting slot duration: SECONDS_PER_SLOT="),
                "{message}"
            );
            assert!(message.len() <= 64 + 2 * (crate::error::MAX_BN_TEXT + 3), "{message}");
        }
    }

    #[test]
    fn a_long_consensus_version_is_capped_in_the_parse_error() {
        let version = format!("{}TAIL", "v".repeat(400));
        let prefix = "JSON block body is unsupported for consensus version ";
        let object = kat_blinded_block(blinded_body_fixture(ELECTRA_BLINDED_BODY_JSON));
        let hex = kat_blinded_block(serde_json::Value::String("0x00".to_string()));
        for data in [object, hex] {
            let err = blinded_produce(data, &version).parse_blinded_block().expect_err("unknown");
            let BeaconError::ParseError(message) = err else { panic!("{err:?}") };
            assert!(message.starts_with(prefix), "{message}");
            assert!(!message.contains("TAIL"), "{message}");
            assert_eq!(message.len(), prefix.len() + crate::error::MAX_BN_TEXT + 3, "{message}");
        }
    }
}
