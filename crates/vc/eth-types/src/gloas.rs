//! Gloas container roots and bid/envelope bindings on `consensus-types`.
//!
//! SSZ bytes are decoded with the pinned sigp `ssz` crate and hashed with
//! `tree_hash`. A decode failure is [`GloasError::InvalidBody`]. These
//! functions do not invent a root.

use consensus_types::common::BeaconBlockHeader;
use consensus_types::gloas::{
    AggregateAndProof, Attestation, BeaconBlockBody, ExecutionPayloadBid, ExecutionPayloadEnvelope,
    IndexedAttestation,
};
use consensus_types::preset::EthSpec;
use consensus_types::primitives::B256;
use consensus_types::{Mainnet, Minimal};
use ssz::Decode;
#[cfg(any(test, feature = "test-fixtures"))]
use ssz::Encode;
use thiserror::Error;
use tree_hash::TreeHash;

use crate::Root;

pub use consensus_types::signing::BUILDER_INDEX_SELF_BUILD;

/// Decode or binding failure. Never a zero, guessed, or fallback root.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GloasError {
    #[error("invalid SSZ: {reason}")]
    InvalidBody { reason: String },
    #[error("active_fields width: expected {expected}, actual {actual}")]
    ActiveFieldsWidth { expected: usize, actual: usize },
}

/// Gloas `BeaconBlock` header leaves. The body is supplied separately as SSZ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderFields {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: Root,
    pub state_root: Root,
}

/// Slot, parent, and `builder_index` of the bid embedded in a Gloas body.
///
/// `parent_block_root` is the beacon parent. `parent_block_hash` is the
/// execution parent and is not part of this binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BidBinding {
    pub builder_index: u64,
    pub slot: u64,
    pub parent_block_root: Root,
}

/// Fields of an `ExecutionPayloadEnvelope` that must match the block being signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeBinding {
    pub builder_index: u64,
    pub beacon_block_root: Root,
    pub parent_beacon_block_root: Root,
}

fn invalid(err: impl core::fmt::Debug) -> GloasError {
    GloasError::InvalidBody { reason: format!("{err:?}") }
}

fn decode<T: Decode>(ssz: &[u8]) -> Result<T, GloasError> {
    T::from_ssz_bytes(ssz).map_err(invalid)
}

fn as_root(hash: B256) -> Root {
    hash.0
}

fn hashed<T: Decode + TreeHash>(ssz: &[u8]) -> Result<Root, GloasError> {
    Ok(as_root(decode::<T>(ssz)?.tree_hash_root()))
}

fn hashed_either<A, B>(ssz: &[u8]) -> Result<Root, GloasError>
where
    A: Decode + TreeHash,
    B: Decode + TreeHash,
{
    hashed::<A>(ssz).or_else(|_| hashed::<B>(ssz))
}

/// Hash tree root of Gloas `Attestation` SSZ (minimal or mainnet preset).
pub fn gloas_attestation_root(ssz: &[u8]) -> Result<Root, GloasError> {
    hashed_either::<Attestation<Minimal>, Attestation<Mainnet>>(ssz)
}

/// Hash tree root of Gloas `IndexedAttestation` SSZ (minimal or mainnet preset).
pub fn gloas_indexed_attestation_root(ssz: &[u8]) -> Result<Root, GloasError> {
    hashed_either::<IndexedAttestation<Minimal>, IndexedAttestation<Mainnet>>(ssz)
}

/// Hash tree root of Gloas `AggregateAndProof` SSZ (minimal or mainnet preset).
pub fn gloas_aggregate_and_proof_root(ssz: &[u8]) -> Result<Root, GloasError> {
    hashed_either::<AggregateAndProof<Minimal>, AggregateAndProof<Mainnet>>(ssz)
}

/// Hash tree root of Gloas `BeaconBlockBody` SSZ (minimal or mainnet preset).
///
/// This is the `body_root` leaf. Decode failure is [`GloasError::InvalidBody`].
pub fn gloas_body_root(body_ssz: &[u8]) -> Result<Root, GloasError> {
    hashed_either::<BeaconBlockBody<Minimal>, BeaconBlockBody<Mainnet>>(body_ssz)
}

/// Hash tree root of a Gloas `BeaconBlock`: header leaves plus the body root.
///
/// Leaf order is `slot, proposer_index, parent_root, state_root, body_root`.
pub fn gloas_block_root(header: &HeaderFields, body_ssz: &[u8]) -> Result<Root, GloasError> {
    let body_root = gloas_body_root(body_ssz)?;
    let block = BeaconBlockHeader {
        slot: header.slot,
        proposer_index: header.proposer_index,
        parent_root: B256::from(header.parent_root),
        state_root: B256::from(header.state_root),
        body_root: B256::from(body_root),
    };
    Ok(as_root(block.tree_hash_root()))
}

fn bid_binding_of<E: EthSpec>(bid: &ExecutionPayloadBid<E>) -> BidBinding {
    BidBinding {
        builder_index: bid.builder_index,
        slot: bid.slot,
        parent_block_root: bid.parent_block_root.0,
    }
}

fn body_bid<E: EthSpec>(body_ssz: &[u8]) -> Result<BidBinding, GloasError> {
    let body = decode::<BeaconBlockBody<E>>(body_ssz)?;
    Ok(bid_binding_of(&body.signed_execution_payload_bid.message))
}

/// Bid fields that must match the block before it is signed.
///
/// Decode failure is [`GloasError::InvalidBody`]. A body that does not decode
/// is not treated as self-build or as an external bid.
pub fn gloas_bid_binding(body_ssz: &[u8]) -> Result<BidBinding, GloasError> {
    body_bid::<Minimal>(body_ssz).or_else(|_| body_bid::<Mainnet>(body_ssz))
}

/// `builder_index` of the signed execution-payload bid embedded in a Gloas body.
pub fn gloas_bid_builder_index(body_ssz: &[u8]) -> Result<u64, GloasError> {
    Ok(gloas_bid_binding(body_ssz)?.builder_index)
}

fn envelope_binding_of<E: EthSpec>(envelope: &ExecutionPayloadEnvelope<E>) -> EnvelopeBinding {
    EnvelopeBinding {
        builder_index: envelope.builder_index,
        beacon_block_root: envelope.beacon_block_root.0,
        parent_beacon_block_root: envelope.parent_beacon_block_root.0,
    }
}

fn envelope_at<E: EthSpec>(ssz: &[u8]) -> Result<EnvelopeBinding, GloasError> {
    Ok(envelope_binding_of(&decode::<ExecutionPayloadEnvelope<E>>(ssz)?))
}

/// Envelope fields that must match the block being signed.
pub fn gloas_envelope_binding(ssz: &[u8]) -> Result<EnvelopeBinding, GloasError> {
    envelope_at::<Minimal>(ssz).or_else(|_| envelope_at::<Mainnet>(ssz))
}

/// Hash tree root of unsigned Gloas `ExecutionPayloadEnvelope` SSZ.
pub fn gloas_execution_payload_envelope_root(ssz: &[u8]) -> Result<Root, GloasError> {
    hashed_either::<ExecutionPayloadEnvelope<Minimal>, ExecutionPayloadEnvelope<Mainnet>>(ssz)
}

#[cfg(any(test, feature = "test-fixtures"))]
fn rewrite_body<E: EthSpec>(
    body_ssz: &[u8],
    builder_index: u64,
    slot: u64,
    parent_block_root: Root,
) -> Result<Vec<u8>, GloasError> {
    let mut body = decode::<BeaconBlockBody<E>>(body_ssz)?;
    let bid = &mut body.signed_execution_payload_bid.message;
    bid.builder_index = builder_index;
    bid.slot = slot;
    bid.parent_block_root = B256::from(parent_block_root);
    Ok(body.as_ssz_bytes())
}

/// Copy `body_ssz` with the bid `builder_index` replaced. The rest of the body is unchanged.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn body_with_bid_builder_index(
    body_ssz: &[u8],
    builder_index: u64,
) -> Result<Vec<u8>, GloasError> {
    let binding = gloas_bid_binding(body_ssz)?;
    body_with_bid_binding(body_ssz, builder_index, binding.slot, binding.parent_block_root)
}

/// Copy `body_ssz` with the bid index, slot, and beacon parent replaced.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn body_with_bid_binding(
    body_ssz: &[u8],
    builder_index: u64,
    slot: u64,
    parent_block_root: Root,
) -> Result<Vec<u8>, GloasError> {
    rewrite_body::<Minimal>(body_ssz, builder_index, slot, parent_block_root)
        .or_else(|_| rewrite_body::<Mainnet>(body_ssz, builder_index, slot, parent_block_root))
}

/// Copy envelope SSZ with the three fields that bind it to the signed block.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn envelope_with_binding(
    ssz: &[u8],
    builder_index: u64,
    beacon_block_root: Root,
    parent_beacon_block_root: Root,
) -> Result<Vec<u8>, GloasError> {
    fn rewrite<E: EthSpec>(
        ssz: &[u8],
        builder_index: u64,
        beacon_block_root: Root,
        parent_beacon_block_root: Root,
    ) -> Result<Vec<u8>, GloasError> {
        let mut envelope = decode::<ExecutionPayloadEnvelope<E>>(ssz)?;
        envelope.builder_index = builder_index;
        envelope.beacon_block_root = B256::from(beacon_block_root);
        envelope.parent_beacon_block_root = B256::from(parent_beacon_block_root);
        Ok(envelope.as_ssz_bytes())
    }
    rewrite::<Minimal>(ssz, builder_index, beacon_block_root, parent_beacon_block_root).or_else(
        |_| rewrite::<Mainnet>(ssz, builder_index, beacon_block_root, parent_beacon_block_root),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        body_with_bid_binding, body_with_bid_builder_index, envelope_with_binding,
        gloas_aggregate_and_proof_root, gloas_attestation_root, gloas_bid_binding,
        gloas_bid_builder_index, gloas_block_root, gloas_body_root, gloas_envelope_binding,
        gloas_execution_payload_envelope_root, gloas_indexed_attestation_root, GloasError,
        HeaderFields, BUILDER_INDEX_SELF_BUILD,
    };
    use crate::Root;
    use rvc_spec_vectors::gloas_spec_kat::{mainnet, minimal};

    fn parse_hex(hex_str: &str) -> Vec<u8> {
        assert!(!hex_str.starts_with("0x"), "SPEC_* hex has no 0x prefix");
        hex::decode(hex_str).unwrap_or_else(|err| panic!("hex: {err}"))
    }

    fn parse_root(hex_str: &str) -> Root {
        assert_eq!(hex_str.len(), 64, "root hex length");
        parse_hex(hex_str).try_into().expect("32 bytes")
    }

    fn truncated(bytes: &[u8]) -> &[u8] {
        assert!(bytes.len() > 1, "vector payload must be truncatable");
        &bytes[..bytes.len() / 2]
    }

    fn assert_invalid(result: Result<Root, GloasError>) {
        match result {
            Err(GloasError::InvalidBody { .. }) => {}
            other => panic!("expected InvalidBody, got {other:?}"),
        }
    }

    fn assert_ssz_root(ssz_hex: &str, root_hex: &str, hash: fn(&[u8]) -> Result<Root, GloasError>) {
        let ssz = parse_hex(ssz_hex);
        let got = hash(&ssz).expect("spec SSZ");
        assert_eq!(got, parse_root(root_hex));
        assert_invalid(hash(truncated(&ssz)));
        assert_invalid(hash(&[]));
    }

    /// `BeaconBlock` SSZ: slot, proposer_index, parent_root, state_root, body offset.
    const BEACON_BLOCK_BODY_OFFSET: usize = 8 + 8 + 32 + 32 + 4;

    fn header_and_body(block_ssz: &[u8]) -> (HeaderFields, &[u8]) {
        assert!(
            block_ssz.len() >= BEACON_BLOCK_BODY_OFFSET,
            "BeaconBlock SSZ shorter than fixed part"
        );
        let offset =
            u32::from_le_bytes(block_ssz[80..84].try_into().expect("body offset")) as usize;
        assert_eq!(offset, BEACON_BLOCK_BODY_OFFSET, "BeaconBlock body offset");
        let header = HeaderFields {
            slot: u64::from_le_bytes(block_ssz[0..8].try_into().expect("slot")),
            proposer_index: u64::from_le_bytes(block_ssz[8..16].try_into().expect("proposer")),
            parent_root: block_ssz[16..48].try_into().expect("parent_root"),
            state_root: block_ssz[48..80].try_into().expect("state_root"),
        };
        (header, &block_ssz[offset..])
    }

    #[test]
    fn test_gloas_consensus_types_hash_tree_root() {
        assert_ssz_root(
            minimal::SPEC_GLOAS_ATTESTATION_SSZ,
            minimal::SPEC_GLOAS_ATTESTATION_ROOT,
            gloas_attestation_root,
        );
        assert_ssz_root(
            mainnet::SPEC_GLOAS_ATTESTATION_SSZ,
            mainnet::SPEC_GLOAS_ATTESTATION_ROOT,
            gloas_attestation_root,
        );
        assert_ssz_root(
            minimal::SPEC_GLOAS_INDEXED_ATTESTATION_SSZ,
            minimal::SPEC_GLOAS_INDEXED_ATTESTATION_ROOT,
            gloas_indexed_attestation_root,
        );
        assert_ssz_root(
            mainnet::SPEC_GLOAS_INDEXED_ATTESTATION_SSZ,
            mainnet::SPEC_GLOAS_INDEXED_ATTESTATION_ROOT,
            gloas_indexed_attestation_root,
        );
        assert_ssz_root(
            minimal::SPEC_GLOAS_AGGREGATE_AND_PROOF_SSZ,
            minimal::SPEC_GLOAS_AGGREGATE_AND_PROOF_ROOT,
            gloas_aggregate_and_proof_root,
        );
        assert_ssz_root(
            mainnet::SPEC_GLOAS_AGGREGATE_AND_PROOF_SSZ,
            mainnet::SPEC_GLOAS_AGGREGATE_AND_PROOF_ROOT,
            gloas_aggregate_and_proof_root,
        );
        assert_ssz_root(
            minimal::SPEC_GLOAS_BEACON_BLOCK_BODY_SSZ,
            minimal::SPEC_GLOAS_BEACON_BLOCK_BODY_ROOT,
            gloas_body_root,
        );
        assert_ssz_root(
            mainnet::SPEC_GLOAS_BEACON_BLOCK_BODY_SSZ,
            mainnet::SPEC_GLOAS_BEACON_BLOCK_BODY_ROOT,
            gloas_body_root,
        );
        assert_ssz_root(
            minimal::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SSZ,
            minimal::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_ROOT,
            gloas_execution_payload_envelope_root,
        );
        assert_ssz_root(
            mainnet::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SSZ,
            mainnet::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_ROOT,
            gloas_execution_payload_envelope_root,
        );
        for (block_ssz, block_root) in [
            (minimal::SPEC_GLOAS_BEACON_BLOCK_SSZ, minimal::SPEC_GLOAS_BEACON_BLOCK_ROOT),
            (mainnet::SPEC_GLOAS_BEACON_BLOCK_SSZ, mainnet::SPEC_GLOAS_BEACON_BLOCK_ROOT),
        ] {
            let ssz = parse_hex(block_ssz);
            let (header, body) = header_and_body(&ssz);
            let got = gloas_block_root(&header, body).expect("valid BeaconBlock SSZ");
            assert_eq!(got, parse_root(block_root));
            assert_invalid(gloas_block_root(&header, truncated(body)));
            assert_invalid(gloas_block_root(&header, &[]));
        }
    }

    #[test]
    fn test_gloas_bid_and_envelope_binding_round_trip() {
        assert_eq!(BUILDER_INDEX_SELF_BUILD, u64::MAX);
        let body = parse_hex(minimal::SPEC_GLOAS_BEACON_BLOCK_BODY_SSZ);
        let index = gloas_bid_builder_index(&body).expect("spec body");
        let bid = gloas_bid_binding(&body).expect("spec bid");
        assert_eq!(bid.builder_index, index);
        assert_eq!(index, 3_618_015_003_522_193_470, "spec minimal bid is an external builder");
        let rewritten = body_with_bid_builder_index(&body, 1).expect("rewrite to 1");
        assert_eq!(gloas_bid_builder_index(&rewritten).expect("external"), 1);
        let restored = body_with_bid_builder_index(&rewritten, index).expect("restore spec index");
        assert_eq!(restored, body);
        let moved = body_with_bid_binding(&body, 1, 2240, [0x11; 32]).expect("rewrite bid");
        let moved_binding = gloas_bid_binding(&moved).expect("moved bid");
        assert_eq!(moved_binding.builder_index, 1);
        assert_eq!(moved_binding.slot, 2240);
        assert_eq!(moved_binding.parent_block_root, [0x11; 32]);

        let envelope = parse_hex(minimal::SPEC_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SSZ);
        let binding = gloas_envelope_binding(&envelope).expect("spec envelope");
        assert_eq!(binding.builder_index, 3_344_796_263_416_987_794);
        assert_eq!(
            hex::encode(binding.beacon_block_root),
            "b737c1158f923acb223d148567091daf9bb38776404c4c95dadc269893b19ca3"
        );
        let moved_env =
            envelope_with_binding(&envelope, 1, [0xee; 32], [0xab; 32]).expect("rewrite envelope");
        let moved_env_binding = gloas_envelope_binding(&moved_env).expect("moved envelope");
        assert_eq!(moved_env_binding.builder_index, 1);
        assert_eq!(moved_env_binding.beacon_block_root, [0xee; 32]);
        assert_eq!(moved_env_binding.parent_beacon_block_root, [0xab; 32]);
        let back = envelope_with_binding(
            &moved_env,
            binding.builder_index,
            binding.beacon_block_root,
            binding.parent_beacon_block_root,
        )
        .expect("restore envelope");
        assert_eq!(back, envelope);
    }
}
