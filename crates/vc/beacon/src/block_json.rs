//! Beacon-API JSON for a signed block publish.
//!
//! [`SignedBeaconBlock`] serde writes the body as hex SSZ. A beacon node takes
//! the body as an object, so every publish path encodes it here.

use eth_types::signed_block_contents_json::SignedBeaconBlockJson;
use eth_types::{
    body_fork_layout, BodyForkLayout, SignedBeaconBlock, SignedBlindedBeaconBlock,
    SignedBlindedBeaconBlockJson,
};
use serde::Serialize;
use serde_json::Value;

use crate::BeaconError;

/// A signed block in publish JSON. Only [`signed_block_json`] makes one.
///
/// ```compile_fail,E0308
/// # async fn publish(client: beacon::BeaconClient, block: eth_types::SignedBeaconBlock) {
/// let hex_body = serde_json::to_value(&block).unwrap();
/// client.publish_block_json(&hex_body, "deneb", None).await.unwrap();
/// # }
/// ```
#[derive(Debug, Clone, Serialize)]
pub struct EncodedSignedBlock(Value);

/// A signed blinded block in publish JSON. Only [`signed_blinded_block_json`] makes one.
#[derive(Debug, Clone, Serialize)]
pub struct EncodedSignedBlindedBlock(Value);

/// Deneb, Electra, and Fulu encode `{message, signature}` with an object body.
///
/// Gloas and pre-Deneb keep [`SignedBeaconBlock`] serde. Gloas has no JSON
/// body encoder. A Deneb+ body that does not encode is an error, not hex.
pub fn signed_block_json(
    signed_block: &SignedBeaconBlock,
    consensus_version: &str,
) -> Result<EncodedSignedBlock, BeaconError> {
    match body_fork_layout(consensus_version) {
        Some(layout @ (BodyForkLayout::Deneb | BodyForkLayout::Electra)) => {
            let wire = SignedBeaconBlockJson::from_signed(signed_block, layout)
                .map_err(|err| invalid("block", err))?;
            serde_json::to_value(&wire)
        }
        Some(BodyForkLayout::Gloas) | None => serde_json::to_value(signed_block),
    }
    .map(EncodedSignedBlock)
    .map_err(|err| invalid("block", err))
}

/// A blinded block encodes `{message, signature}` with an object body.
///
/// A fork with no layout, and Gloas, are errors.
pub fn signed_blinded_block_json(
    signed_block: &SignedBlindedBeaconBlock,
    consensus_version: &str,
) -> Result<EncodedSignedBlindedBlock, BeaconError> {
    let layout = body_fork_layout(consensus_version).ok_or_else(|| {
        BeaconError::ParseError(format!(
            "JSON blinded block is unsupported for consensus version {consensus_version}"
        ))
    })?;
    let wire = SignedBlindedBeaconBlockJson::from_signed_blinded(signed_block, layout)
        .map_err(|err| invalid("blinded block", err))?;
    serde_json::to_value(&wire)
        .map(EncodedSignedBlindedBlock)
        .map_err(|err| invalid("blinded block", err))
}

fn invalid(what: &str, err: impl std::fmt::Display) -> BeaconError {
    BeaconError::ParseError(format!("invalid JSON {what} body: {err}"))
}
