//! Shared pre-sign check for one produce candidate.
//!
//! bn-manager ranks with this. block-service builds the header from the same
//! [`Prepared`] value. A failure does not close the soft window and is not signed.

use std::any::Any;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

use eth_types::{
    body_fork_layout, expected_kzg_proof_count, BeaconBlock, BlindedBeaconBlock, BlockContents,
    ForkName,
};

use crate::shape::ShapeConstraint;
use crate::ssz_deser::{self, SszBlockFormat};
use crate::types::{GloasBlockContents, ProduceBlockResponse, ProduceBlockV4Body, WireBody};
use crate::BeaconError;

/// One KZG proof on the SSZ wire.
const KZG_PROOF_BYTES: usize = 48;
/// One blob on the SSZ wire.
const BLOB_BYTES: usize = 131_072;

/// Prepare result for one candidate. Clones share it.
#[derive(Debug)]
pub struct CandidateMemo {
    prepare: Mutex<Option<PrepareSlot>>,
    /// bn-manager stores decoded duty fields here. One type per candidate.
    duty: DutyCache,
}

struct DutyCache {
    value: OnceLock<Box<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for DutyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DutyCache").field("filled", &self.value.get().is_some()).finish()
    }
}

#[derive(Debug, Clone)]
struct PrepareSlot {
    key: PrepareKey,
    outcome: Result<Arc<Prepared>, PrepareReject>,
}

/// The call arguments and every field that [`check_preparable`] reads, except
/// the body.
///
/// `data` and `ssz_bytes` are not in the key: they must not change after the
/// first check of the response or of one of its clones. A new field that the
/// prepare path reads goes into this key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrepareKey {
    fork: ForkName,
    shape: ShapeConstraint,
    is_blinded: bool,
    is_ssz: bool,
    consensus_version: String,
    has_builder_url: bool,
    payload_included: bool,
}

impl PrepareKey {
    fn new(response: &ProduceBlockResponse, fork: ForkName, shape: ShapeConstraint) -> Self {
        Self {
            fork,
            shape,
            is_blinded: response.is_blinded,
            is_ssz: response.is_ssz,
            consensus_version: response.consensus_version.clone(),
            has_builder_url: response.builder_url.is_some(),
            payload_included: response.payload_included,
        }
    }
}

impl CandidateMemo {
    /// Empty cache shared by clones of the response.
    pub fn arc() -> Arc<Self> {
        Arc::new(Self { prepare: Mutex::new(None), duty: DutyCache { value: OnceLock::new() } })
    }

    /// First call runs `init`. Later calls return that value.
    ///
    /// The cache holds one type. A second type is a programming error.
    pub fn cached_duty<T: Send + Sync + 'static>(&self, init: impl FnOnce() -> T) -> &T {
        let boxed = self.duty.value.get_or_init(|| Box::new(init()));
        boxed.downcast_ref::<T>().expect("duty cache stores one type")
    }
}

/// A candidate that can be signed.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub block_root: [u8; 32],
    pub kind: PreparedKind,
}

/// Decoded body the signer and the publisher both use.
#[derive(Debug, Clone)]
pub enum PreparedKind {
    JsonFull(BlockContents),
    JsonBlinded(BlindedBeaconBlock),
    SszFull { block: BeaconBlock, block_ssz: Vec<u8>, kzg_proofs: Vec<u8>, blobs: Vec<u8> },
    SszBlinded { block: BlindedBeaconBlock, ssz: Vec<u8> },
    Gloas(GloasPrepared),
}

/// A Gloas block whose bid, and envelope for a self-build, belong to it.
#[derive(Debug, Clone)]
pub struct GloasPrepared {
    pub block: BeaconBlock,
    /// `None` when the beacon node answered in JSON.
    pub block_ssz: Option<Vec<u8>>,
    /// `Some` only for a self-build bid.
    pub envelope: Option<GloasEnvelope>,
}

/// The execution payload envelope that the proposer signs after the block.
#[derive(Debug, Clone)]
pub struct GloasEnvelope {
    pub body: WireBody,
    pub blobs: WireBody,
    pub kzg_proofs: WireBody,
    /// Hash tree root of the unsigned envelope.
    pub root: [u8; 32],
}

/// Why a candidate is not signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrepareReject {
    /// Blinded production at a Gloas slot, or a header that says `gloas`.
    #[error("blinded block at gloas")]
    BlindedAtGloas,
    /// `Eth-Consensus-Version` is not the slot fork. `got` is the header text.
    #[error("consensus version {got} != {expected}")]
    ConsensusVersion { expected: String, got: String },
    /// [`ShapeConstraint`] rejects the blinded flag, or the Gloas bid.
    #[error("shape")]
    Shape,
    /// SSZ format has no named arm for this version.
    #[error("unknown ssz consensus version {0}")]
    UnknownSszVersion(String),
    /// Decode, layout, root, or KZG cardinality.
    #[error("{0}")]
    Parse(String),
    /// A Gloas body or envelope that does not decode.
    #[error(transparent)]
    Gloas(#[from] eth_types::GloasError),
}

/// Decode `response` under `slot_fork` and `shape`.
///
/// The result is cached on the response, and clones of the response share it.
/// A later call with the same fork, shape and header fields does not decode
/// again and returns the same [`Arc`]. Poisoned cache locks keep the inner value.
///
/// # Errors
///
/// Blinded at Gloas, a version that is not `slot_fork`, a shape the constraint
/// rejects, or a body that cannot be rooted. From Gloas, also a bid or an
/// envelope that does not belong to the block.
pub fn check_preparable(
    response: &ProduceBlockResponse,
    slot_fork: ForkName,
    shape: ShapeConstraint,
) -> Result<Arc<Prepared>, PrepareReject> {
    let key = PrepareKey::new(response, slot_fork, shape);
    let mut guard = response.candidate_memo.prepare.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(slot) = guard.as_ref().filter(|slot| slot.key == key) {
        return slot.outcome.clone();
    }
    let outcome = compute_preparable(response, slot_fork, shape).map(Arc::new);
    *guard = Some(PrepareSlot { key, outcome: outcome.clone() });
    outcome
}

fn compute_preparable(
    response: &ProduceBlockResponse,
    slot_fork: ForkName,
    shape: ShapeConstraint,
) -> Result<Prepared, PrepareReject> {
    if response.is_blinded
        && (slot_fork >= ForkName::Gloas || response.consensus_version == "gloas")
    {
        return Err(PrepareReject::BlindedAtGloas);
    }
    match ForkName::from_str(&response.consensus_version) {
        Ok(got) if got == slot_fork => {}
        Ok(got) => {
            return Err(PrepareReject::ConsensusVersion {
                expected: slot_fork.as_ref().to_string(),
                got: got.as_ref().to_string(),
            });
        }
        Err(_) => {
            return Err(PrepareReject::ConsensusVersion {
                expected: slot_fork.as_ref().to_string(),
                got: response.consensus_version.clone(),
            });
        }
    }
    if slot_fork >= ForkName::Gloas {
        return prepare_gloas(response, shape);
    }
    if !shape.allows_blinded_flag(response.is_blinded) {
        return Err(PrepareReject::Shape);
    }
    if response.is_ssz {
        prepare_ssz(response)
    } else if response.is_blinded {
        prepare_blinded_json(response)
    } else {
        prepare_full_json(response)
    }
}

/// The shape is the bid `builder_index`: a Gloas block has no blinded form.
fn prepare_gloas(
    response: &ProduceBlockResponse,
    shape: ShapeConstraint,
) -> Result<Prepared, PrepareReject> {
    let (block, block_ssz, envelope) = match response.decode_v4_body().map_err(parse_err)? {
        ProduceBlockV4Body::BeaconBlock { block, block_ssz } => (block, block_ssz, None),
        ProduceBlockV4Body::BlockContents(GloasBlockContents {
            block,
            block_ssz,
            execution_payload_envelope,
            kzg_proofs,
            blobs,
        }) => (block, block_ssz, Some((execution_payload_envelope, blobs, kzg_proofs))),
    };
    let bid = eth_types::gloas_bid_binding(&block.body)?;
    if !shape.allows_builder_index(bid.builder_index) {
        return Err(PrepareReject::Shape);
    }
    if envelope.is_some() && response.builder_url.is_some() {
        return Err(PrepareReject::Parse(
            "BlockContents must not include Eth-Builder-Url".to_string(),
        ));
    }
    let self_build = bid.builder_index == eth_types::BUILDER_INDEX_SELF_BUILD;
    if envelope.is_some() != self_build {
        return Err(PrepareReject::Parse(if self_build {
            "self-build bid requires an execution payload envelope".to_string()
        } else {
            "execution payload envelope requires a self-build bid".to_string()
        }));
    }
    if bid.slot != block.slot {
        return Err(PrepareReject::Parse(format!(
            "bid slot {} does not match block slot {}",
            bid.slot, block.slot
        )));
    }
    require_root(
        "bid parent_block_root",
        bid.parent_block_root,
        "block parent",
        block.parent_root,
    )?;
    let header = eth_types::HeaderFields {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
    };
    let block_root = eth_types::gloas_block_root(&header, &block.body)?;
    let envelope = envelope
        .map(|(body, blobs, kzg_proofs)| {
            let root = bound_envelope_root(&body, bid.builder_index, block_root, &block)?;
            Ok::<_, PrepareReject>(GloasEnvelope { body, blobs, kzg_proofs, root })
        })
        .transpose()?;
    Ok(Prepared {
        block_root,
        kind: PreparedKind::Gloas(GloasPrepared { block, block_ssz, envelope }),
    })
}

/// Root of an envelope that belongs to `block`.
fn bound_envelope_root(
    body: &WireBody,
    builder_index: u64,
    block_root: [u8; 32],
    block: &BeaconBlock,
) -> Result<[u8; 32], PrepareReject> {
    let ssz = envelope_ssz(body)?;
    let binding = eth_types::gloas_envelope_binding(&ssz)?;
    if binding.builder_index != builder_index {
        return Err(PrepareReject::Parse(format!(
            "self-build envelope builder_index {} does not match bid builder_index {builder_index}",
            binding.builder_index
        )));
    }
    require_root(
        "self-build envelope beacon_block_root",
        binding.beacon_block_root,
        "block",
        block_root,
    )?;
    require_root(
        "self-build envelope parent_beacon_block_root",
        binding.parent_beacon_block_root,
        "block parent",
        block.parent_root,
    )?;
    Ok(eth_types::gloas_execution_payload_envelope_root(&ssz)?)
}

fn require_root(
    field: &str,
    got: [u8; 32],
    expected_name: &str,
    expected: [u8; 32],
) -> Result<(), PrepareReject> {
    if got == expected {
        return Ok(());
    }
    Err(PrepareReject::Parse(format!(
        "{field} 0x{} does not match {expected_name} root 0x{}",
        hex::encode(got),
        hex::encode(expected)
    )))
}

/// The envelope root needs SSZ. JSON is accepted only as hex-encoded SSZ.
fn envelope_ssz(body: &WireBody) -> Result<Vec<u8>, PrepareReject> {
    let not_ssz = "JSON execution payload envelope is not island SSZ";
    match body {
        WireBody::Ssz(bytes) => Ok(bytes.clone()),
        WireBody::Json(serde_json::Value::String(text)) => {
            hex::decode(text.strip_prefix("0x").unwrap_or(text))
                .map_err(|err| PrepareReject::Parse(format!("{not_ssz}: {err}")))
        }
        WireBody::Json(_) => Err(PrepareReject::Parse(not_ssz.to_string())),
    }
}

fn prepare_full_json(response: &ProduceBlockResponse) -> Result<Prepared, PrepareReject> {
    let contents = response.parse_full_block().map_err(parse_err)?;
    match &contents {
        BlockContents::BlockAndBlobs { kzg_proofs, blobs, .. } => {
            check_kzg_lens(&response.consensus_version, kzg_proofs.len(), blobs.len())?;
            check_element_sizes("kzg proof", kzg_proofs, KZG_PROOF_BYTES)?;
            check_element_sizes("blob", blobs, BLOB_BYTES)?;
        }
        // A fork with a full-body layout publishes `SignedBlockContents`. A bare
        // block has no proofs or blobs for it. Other forks fail in `full_root`.
        BlockContents::Block(_) if body_fork_layout(&response.consensus_version).is_some() => {
            return Err(PrepareReject::Parse(format!(
                "bare JSON block for consensus version {}: expected block, kzg_proofs and blobs",
                response.consensus_version
            )));
        }
        BlockContents::Block(_) => {}
    }
    let block = contents.block().clone();
    let root = full_root(&block, &response.consensus_version)?;
    Ok(Prepared { block_root: root, kind: PreparedKind::JsonFull(contents) })
}

fn prepare_blinded_json(response: &ProduceBlockResponse) -> Result<Prepared, PrepareReject> {
    let block = response.parse_blinded_block().map_err(parse_err)?;
    let root = blinded_root(&block, &response.consensus_version)?;
    Ok(Prepared { block_root: root, kind: PreparedKind::JsonBlinded(block) })
}

fn prepare_ssz(response: &ProduceBlockResponse) -> Result<Prepared, PrepareReject> {
    let bytes = response
        .ssz_bytes
        .as_deref()
        .ok_or_else(|| PrepareReject::Parse("SSZ response missing ssz_bytes".to_string()))?;
    let format = ssz_format(response)?;
    if response.is_blinded {
        let (block, _) = ssz_deser::deserialize_blinded_beacon_block_from_ssz(bytes, format)
            .map_err(parse_err)?;
        let root = blinded_root(&block, &response.consensus_version)?;
        return Ok(Prepared {
            block_root: root,
            kind: PreparedKind::SszBlinded { block, ssz: bytes.to_vec() },
        });
    }
    if format == SszBlockFormat::BlockContents {
        let contents =
            ssz_deser::deserialize_block_contents_ssz(bytes, format).map_err(parse_err)?;
        let (proof_count, blob_count) = ssz_kzg_counts(contents.kzg_proofs, contents.blobs)?;
        check_kzg_lens(&response.consensus_version, proof_count, blob_count)?;
        let root = full_root(&contents.block, &response.consensus_version)?;
        return Ok(Prepared {
            block_root: root,
            kind: PreparedKind::SszFull {
                block: contents.block,
                block_ssz: contents.block_ssz.to_vec(),
                kzg_proofs: contents.kzg_proofs.to_vec(),
                blobs: contents.blobs.to_vec(),
            },
        });
    }
    // Same rule as the bare JSON block: a fork with a full-body layout
    // publishes block contents.
    if body_fork_layout(&response.consensus_version).is_some() {
        return Err(PrepareReject::Parse(format!(
            "bare SSZ block for consensus version {}: expected block, kzg_proofs and blobs",
            response.consensus_version
        )));
    }
    let (block, _) =
        ssz_deser::deserialize_beacon_block_from_ssz(bytes, format).map_err(parse_err)?;
    let root = full_root(&block, &response.consensus_version)?;
    Ok(Prepared {
        block_root: root,
        kind: PreparedKind::SszFull {
            block,
            block_ssz: bytes.to_vec(),
            kzg_proofs: Vec::new(),
            blobs: Vec::new(),
        },
    })
}

fn blinded_root(block: &BlindedBeaconBlock, version: &str) -> Result<[u8; 32], PrepareReject> {
    let layout = body_fork_layout(version).ok_or_else(|| {
        PrepareReject::Parse(format!(
            "JSON blinded block is unsupported for consensus version {version}"
        ))
    })?;
    block.try_tree_hash_root_for_layout(layout).map(|hash| hash.0).map_err(|err| {
        PrepareReject::Parse(format!("invalid blinded block body for tree_hash_root: {err}"))
    })
}

fn full_root(block: &BeaconBlock, version: &str) -> Result<[u8; 32], PrepareReject> {
    let layout = body_fork_layout(version).ok_or_else(|| {
        PrepareReject::Parse(format!(
            "full block body is unsupported for consensus version {version}"
        ))
    })?;
    block.try_tree_hash_root_for_layout(layout).map(|hash| hash.0).map_err(|err| {
        PrepareReject::Parse(format!("invalid block body for tree_hash_root: {err}"))
    })
}

fn ssz_format(response: &ProduceBlockResponse) -> Result<SszBlockFormat, PrepareReject> {
    let fork = ForkName::from_str(&response.consensus_version)
        .map_err(|_| PrepareReject::UnknownSszVersion(response.consensus_version.clone()))?;
    if response.is_blinded {
        return Ok(SszBlockFormat::BeaconBlock);
    }
    #[allow(clippy::match_same_arms)]
    Ok(match fork {
        ForkName::Deneb | ForkName::Electra | ForkName::Fulu => SszBlockFormat::BlockContents,
        ForkName::Gloas
        | ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella => SszBlockFormat::BeaconBlock,
    })
}

fn check_element_sizes(
    name: &str,
    elements: &[Vec<u8>],
    width: usize,
) -> Result<(), PrepareReject> {
    match elements.iter().position(|element| element.len() != width) {
        None => Ok(()),
        Some(index) => Err(PrepareReject::Parse(format!(
            "{name} {index} has {} bytes, expected {width}",
            elements[index].len()
        ))),
    }
}

fn ssz_kzg_counts(proofs: &[u8], blobs: &[u8]) -> Result<(usize, usize), PrepareReject> {
    Ok((byte_count(proofs, KZG_PROOF_BYTES)?, byte_count(blobs, BLOB_BYTES)?))
}

fn byte_count(bytes: &[u8], width: usize) -> Result<usize, PrepareReject> {
    if !bytes.len().is_multiple_of(width) {
        return Err(PrepareReject::Parse(format!(
            "kzg proof cardinality: byte length {} is not a multiple of {width}",
            bytes.len()
        )));
    }
    Ok(bytes.len() / width)
}

fn check_kzg_lens(
    version: &str,
    proof_count: usize,
    blob_count: usize,
) -> Result<(), PrepareReject> {
    let fork = ForkName::from_str(version).map_err(|_| {
        PrepareReject::Parse(format!(
            "kzg proof cardinality: unknown fork {version} ({proof_count} proofs, {blob_count} blobs)"
        ))
    })?;
    let expected = expected_kzg_proof_count(fork, blob_count).map_err(|err| {
        PrepareReject::Parse(format!(
            "kzg proof cardinality is not defined for fork {version} ({proof_count} proofs, {blob_count} blobs): {err}"
        ))
    })?;
    if proof_count != expected {
        return Err(PrepareReject::Parse(format!(
            "kzg proof cardinality mismatch for fork {version}: expected {expected} proofs, got {proof_count} proofs for {blob_count} blobs"
        )));
    }
    Ok(())
}

fn parse_err(err: BeaconError) -> PrepareReject {
    match err {
        BeaconError::ParseError(message) => PrepareReject::Parse(message),
        other => PrepareReject::Parse(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(
        data: serde_json::Value,
        version: &str,
        blinded: bool,
        ssz: Option<Vec<u8>>,
    ) -> ProduceBlockResponse {
        ProduceBlockResponse {
            data,
            is_blinded: blinded,
            consensus_version: version.into(),
            execution_payload_value: Some("1".into()),
            is_ssz: ssz.is_some(),
            ssz_bytes: ssz,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: CandidateMemo::arc(),
        }
    }

    fn check(
        data: serde_json::Value,
        version: &str,
        blinded: bool,
        fork: ForkName,
    ) -> Result<Arc<Prepared>, PrepareReject> {
        check_preparable(&response(data, version, blinded, None), fork, ShapeConstraint::Any)
    }

    fn check_ssz(
        bytes: Vec<u8>,
        version: &str,
        blinded: bool,
        fork: ForkName,
    ) -> Result<Arc<Prepared>, PrepareReject> {
        check_preparable(
            &response(serde_json::Value::Null, version, blinded, Some(bytes)),
            fork,
            ShapeConstraint::Any,
        )
    }

    fn hex32(byte: &str) -> String {
        format!("0x{}", byte.repeat(32))
    }

    fn contents(body: serde_json::Value, proofs: usize, blobs: usize) -> serde_json::Value {
        serde_json::json!({
            "block": {
                "slot": "1",
                "proposer_index": "1",
                "parent_root": hex32("11"),
                "state_root": hex32("22"),
                "body": body,
            },
            "kzg_proofs": vec![sized_hex("ab", KZG_PROOF_BYTES); proofs],
            "blobs": vec![sized_hex("cd", BLOB_BYTES); blobs],
        })
    }

    fn sized_hex(byte: &str, len: usize) -> String {
        format!("0x{}", byte.repeat(len))
    }

    fn deneb_contents(proofs: usize, blobs: usize) -> serde_json::Value {
        let body = serde_json::to_value(eth_types::external_vector_deneb_body()).expect("body");
        contents(body, proofs, blobs)
    }

    fn frame(block: &[u8], proofs: &[u8], blobs: &[u8]) -> Vec<u8> {
        let kzg = 12 + block.len() as u32;
        let blobs_at = kzg + proofs.len() as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(&kzg.to_le_bytes());
        out.extend_from_slice(&blobs_at.to_le_bytes());
        out.extend_from_slice(block);
        out.extend_from_slice(proofs);
        out.extend_from_slice(blobs);
        out
    }

    fn encoded(body: Vec<u8>) -> Vec<u8> {
        eth_types::encode_beacon_block_ssz(
            &eth_types::BeaconBlock {
                slot: 1,
                proposer_index: 1,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body,
            },
            0,
        )
    }

    fn blinded_json() -> serde_json::Value {
        let body =
            serde_json::to_value(eth_types::external_vector_blinded_deneb_body()).expect("body");
        serde_json::json!({
            "slot": "1",
            "proposer_index": "1",
            "parent_root": hex32("11"),
            "state_root": hex32("22"),
            "body": body,
        })
    }

    #[test]
    fn check_preparable_matches_block_service_prepare() {
        assert!(check(deneb_contents(0, 0), "deneb", false, ForkName::Deneb).is_ok());
        let extra = check(deneb_contents(2, 1), "deneb", false, ForkName::Deneb).unwrap_err();
        assert!(extra.to_string().contains("kzg proof cardinality"), "{extra}");

        let electra_hex = serde_json::json!(format!(
            "0x{}",
            hex::encode(eth_types::external_vector_electra_body().as_ssz_bytes())
        ));
        let short = check(contents(electra_hex.clone(), 1, 1), "fulu", false, ForkName::Fulu);
        assert!(short.unwrap_err().to_string().contains("expected 128"));
        assert!(check(contents(electra_hex.clone(), 128, 1), "fulu", false, ForkName::Fulu).is_ok());

        let deneb = deneb_contents(0, 0)["block"].clone();
        let fulu = contents(electra_hex.clone(), 0, 0)["block"].clone();
        for (block, version, fork) in [
            (deneb, "deneb", ForkName::Deneb),
            (fulu.clone(), "electra", ForkName::Electra),
            (fulu, "fulu", ForkName::Fulu),
        ] {
            let bare = check(block, version, false, fork).unwrap_err();
            assert!(bare.to_string().contains("bare JSON block"), "{version}: {bare}");
        }

        let mut hybrid = deneb_contents(0, 0);
        let slot = hybrid["block"]["slot"].clone();
        hybrid["slot"] = slot;
        assert!(check(hybrid, "deneb", false, ForkName::Deneb).is_err(), "hybrid");

        let blinded = blinded_json();
        assert!(check(blinded.clone(), "deneb", true, ForkName::Deneb).is_ok());
        assert!(
            check(blinded.clone(), "fulu", true, ForkName::Fulu).is_err(),
            "deneb body under fulu"
        );
        let local = check_preparable(
            &response(blinded, "deneb", true, None),
            ForkName::Deneb,
            ShapeConstraint::LocalOnly,
        );
        assert!(matches!(local, Err(PrepareReject::Shape)));

        let pre = serde_json::json!({"slot":"1","proposer_index":"1","parent_root":"0x11","state_root":"0x22","body":{}});
        assert!(check(pre, "bellatrix", false, ForkName::Bellatrix)
            .unwrap_err()
            .to_string()
            .contains("unsupported"));

        let deneb_block = encoded(eth_types::external_vector_deneb_body().as_ssz_bytes());
        assert!(check_ssz(frame(&deneb_block, &[], &[]), "deneb", false, ForkName::Deneb).is_ok());
        let bad = frame(&deneb_block, &[0u8; 96], &vec![0u8; BLOB_BYTES]);
        assert!(check_ssz(bad, "deneb", false, ForkName::Deneb)
            .unwrap_err()
            .to_string()
            .contains("kzg proof cardinality"));
        let electra_block = encoded(eth_types::external_vector_electra_body().as_ssz_bytes());
        let fulu_short = frame(&electra_block, &[0u8; KZG_PROOF_BYTES], &vec![0u8; BLOB_BYTES]);
        assert!(check_ssz(fulu_short, "fulu", false, ForkName::Fulu)
            .unwrap_err()
            .to_string()
            .contains("expected 128"));
        let mut shifted = frame(&deneb_block, &[], &[]);
        shifted[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(check_ssz(shifted, "deneb", false, ForkName::Deneb).is_err(), "blobs offset");
        assert!(check_ssz(encoded(vec![0u8; 8]), "capella", false, ForkName::Capella)
            .unwrap_err()
            .to_string()
            .contains("unsupported"));

        let blinded_ssz = eth_types::encode_blinded_beacon_block_ssz(
            &eth_types::BlindedBeaconBlock {
                slot: 1,
                proposer_index: 1,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body: eth_types::external_vector_blinded_deneb_body().as_ssz_bytes(),
            },
            0,
        );
        assert!(check_ssz(blinded_ssz, "deneb", true, ForkName::Deneb).is_ok());
        let gloas = check(serde_json::Value::Null, "gloas", true, ForkName::Gloas);
        assert!(matches!(gloas, Err(PrepareReject::BlindedAtGloas)));
    }

    #[test]
    fn json_kzg_proof_and_blob_must_have_the_wire_size() {
        let mut short_proof = deneb_contents(1, 1);
        short_proof["kzg_proofs"][0] = sized_hex("ab", KZG_PROOF_BYTES - 1).into();
        let short = check(short_proof, "deneb", false, ForkName::Deneb).err();
        let expected = PrepareReject::Parse("kzg proof 0 has 47 bytes, expected 48".into());
        assert_eq!(short, Some(expected));

        let mut long_blob = deneb_contents(1, 1);
        long_blob["blobs"][0] = sized_hex("cd", BLOB_BYTES + 1).into();
        let long = check(long_blob, "deneb", false, ForkName::Deneb).err();
        let expected = PrepareReject::Parse("blob 0 has 131073 bytes, expected 131072".into());
        assert_eq!(long, Some(expected));

        assert!(check(deneb_contents(1, 1), "deneb", false, ForkName::Deneb).is_ok());
    }

    #[test]
    fn check_preparable_shares_the_cached_block() {
        let first = response(deneb_contents(0, 0), "deneb", false, None);
        let prepared = check_preparable(&first, ForkName::Deneb, ShapeConstraint::Any).unwrap();
        let again =
            check_preparable(&first.clone(), ForkName::Deneb, ShapeConstraint::Any).unwrap();
        assert!(Arc::ptr_eq(&prepared, &again), "a cache hit must not copy the block");
    }

    /// A clone shares the memo. A changed header field must not read the
    /// outcome of the original.
    #[test]
    fn memo_decodes_again_when_a_header_field_changes() {
        let deneb = ForkName::Deneb;
        let blinded = response(blinded_json(), "deneb", true, None);
        assert!(check_preparable(&blinded, deneb, ShapeConstraint::Any).is_ok());
        let mut full = blinded.clone();
        full.is_blinded = false;
        assert!(check_preparable(&full, deneb, ShapeConstraint::Any).is_err(), "is_blinded");

        assert!(check_preparable(&blinded, deneb, ShapeConstraint::Any).is_ok());
        let mut ssz = blinded.clone();
        ssz.is_ssz = true;
        assert!(check_preparable(&ssz, deneb, ShapeConstraint::Any).is_err(), "is_ssz");

        assert!(check_preparable(&blinded, deneb, ShapeConstraint::Any).is_ok());
        let mut renamed = blinded.clone();
        renamed.consensus_version = "electra".into();
        let result = check_preparable(&renamed, deneb, ShapeConstraint::Any);
        assert!(matches!(result, Err(PrepareReject::ConsensusVersion { .. })), "{result:?}");

        let self_build = Gloas::self_build().response();
        assert!(check_preparable(&self_build, ForkName::Gloas, ShapeConstraint::Any).is_ok());
        let mut relayed = self_build.clone();
        relayed.builder_url = Some("https://b".into());
        let result = check_preparable(&relayed, ForkName::Gloas, ShapeConstraint::Any);
        let relay_rejected = result.as_ref().is_err_and(|err| err.to_string().contains("Url"));
        assert!(relay_rejected, "{result:?}");

        assert!(check_preparable(&self_build, ForkName::Gloas, ShapeConstraint::Any).is_ok());
        let mut no_payload = self_build.clone();
        no_payload.payload_included = false;
        let result = check_preparable(&no_payload, ForkName::Gloas, ShapeConstraint::Any);
        let payload_rejected =
            result.as_ref().is_err_and(|err| err.to_string().contains("payload_included is false"));
        assert!(payload_rejected, "{result:?}");
    }

    /// The pre-Gloas SSZ path roots a bare block only for a fork without a
    /// full-body layout. A fork with one publishes block contents.
    #[test]
    fn bare_ssz_block_of_a_layout_fork_is_rejected() {
        let block = encoded(eth_types::external_vector_electra_body().as_ssz_bytes());
        let bare = response(serde_json::Value::Null, "gloas", false, Some(block));
        assert_eq!(
            prepare_ssz(&bare).err(),
            Some(PrepareReject::Parse(
                "bare SSZ block for consensus version gloas: expected block, kzg_proofs and blobs"
                    .into()
            ))
        );
    }

    const PARENT: [u8; 32] = [0x11; 32];

    /// A Gloas V4 response from the consensus-spec body and envelope vectors.
    struct Gloas {
        builder_index: u64,
        bid_slot: u64,
        bid_parent: [u8; 32],
        envelope: Option<(u64, [u8; 32])>,
        envelope_root: Option<[u8; 32]>,
        builder_url: Option<String>,
    }

    impl Gloas {
        fn self_build() -> Self {
            Self {
                builder_index: u64::MAX,
                bid_slot: 7,
                bid_parent: PARENT,
                envelope: Some((u64::MAX, PARENT)),
                envelope_root: None,
                builder_url: None,
            }
        }

        fn builder_win() -> Self {
            Self { builder_index: 1, envelope: None, ..Self::self_build() }
        }

        fn response(self) -> ProduceBlockResponse {
            let spec = |text: &str| hex::decode(text).expect("spec hex");
            let body = eth_types::body_with_bid_binding(
                &spec(rvc_spec_vectors::gloas_spec_kat::SPEC_GLOAS_BEACON_BLOCK_BODY_SSZ),
                self.builder_index,
                self.bid_slot,
                self.bid_parent,
            )
            .expect("spec body");
            let block = serde_json::json!({
                "slot": "7",
                "proposer_index": "42",
                "parent_root": hex32("11"),
                "state_root": hex32("22"),
                "body": format!("0x{}", hex::encode(&body)),
            });
            let header = eth_types::HeaderFields {
                slot: 7,
                proposer_index: 42,
                parent_root: PARENT,
                state_root: [0x22; 32],
            };
            let root = eth_types::gloas_block_root(&header, &body).expect("block root");
            let data = match self.envelope {
                None => block,
                Some((index, parent)) => {
                    let envelope = eth_types::envelope_with_binding(
                        &spec(rvc_spec_vectors::gloas_spec_kat::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SSZ),
                        index,
                        self.envelope_root.unwrap_or(root),
                        parent,
                    )
                    .expect("spec envelope");
                    serde_json::json!({
                        "block": block,
                        "execution_payload_envelope": format!("0x{}", hex::encode(envelope)),
                        "kzg_proofs": ["0xaa"],
                        "blobs": ["0xbb"],
                    })
                }
            };
            let mut out = response(data, "gloas", false, None);
            out.payload_included = self.envelope.is_some();
            out.builder_url = self.builder_url;
            out
        }

        fn check(self, shape: ShapeConstraint) -> Result<Arc<Prepared>, PrepareReject> {
            check_preparable(&self.response(), ForkName::Gloas, shape)
        }
    }

    #[test]
    fn gloas_prepares_a_self_build_and_a_builder_win() {
        use ShapeConstraint::{Any, BlindedOnly, LocalOnly};
        for shape in [Any, LocalOnly] {
            let prepared = Gloas::self_build().check(shape).expect("self-build");
            let PreparedKind::Gloas(gloas) = &prepared.kind else { panic!("gloas kind") };
            assert_eq!((gloas.block.slot, gloas.block.parent_root), (7, PARENT));
            assert!(gloas.envelope.is_some(), "{shape:?}");
        }
        for shape in [Any, BlindedOnly] {
            let prepared = Gloas::builder_win().check(shape).expect("builder win");
            let PreparedKind::Gloas(gloas) = &prepared.kind else { panic!("gloas kind") };
            assert!(gloas.envelope.is_none(), "{shape:?}");
        }
        assert_eq!(Gloas::self_build().check(BlindedOnly).unwrap_err(), PrepareReject::Shape);
        assert_eq!(Gloas::builder_win().check(LocalOnly).unwrap_err(), PrepareReject::Shape);
    }

    #[test]
    fn gloas_rejects_a_bid_or_an_envelope_of_another_block() {
        let self_build = Gloas::self_build;
        let rows = [
            (Gloas { bid_slot: 8, ..self_build() }, "bid slot 8 does not match"),
            (Gloas { bid_parent: [9; 32], ..self_build() }, "bid parent_block_root"),
            (Gloas { envelope: None, ..self_build() }, "requires an execution payload envelope"),
            (Gloas { builder_index: 1, ..self_build() }, "requires a self-build bid"),
            (Gloas { envelope: Some((1, PARENT)), ..self_build() }, "envelope builder_index 1"),
            (
                Gloas { envelope: Some((u64::MAX, [9; 32])), ..self_build() },
                "envelope parent_beacon_block_root",
            ),
            (Gloas { envelope_root: Some([9; 32]), ..self_build() }, "envelope beacon_block_root"),
            (Gloas { builder_url: Some("https://b".into()), ..self_build() }, "Eth-Builder-Url"),
        ];
        for (gloas, reason) in rows {
            let err = gloas.check(ShapeConstraint::Any).expect_err(reason);
            assert!(err.to_string().contains(reason), "{reason}: {err}");
        }
    }
}
