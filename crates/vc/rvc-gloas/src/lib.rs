//! Gloas progressive SSZ merkleization island.
//!
//! #1445 moved every consumer off this crate. #1446 deletes the first container
//! group. `roots` and `containers::requests` still name types from that group.
//! #1447 deletes both files. They stay declared so the orphan walk sees them,
//! and `cfg(any())` keeps this build from type-checking them.
//!
//! ```compile_fail
//! let _: rvc_gloas::Root = [0u8; 32];
//! ```
//!
//! KAT constants live in `rvc-spec-vectors`. This name is not on the crate root.
//!
//! ```compile_fail
//! let _ = rvc_gloas::KAT_GLOAS_BLOCK_SIGNING_ROOT;
//! ```

/// Pinned `ethereum/consensus-specs` release this island is generated against.
pub const SPEC_TAG: &str = "v1.7.0-beta.2";

/// Gloas `Attestation` EIP-7495 `active_fields` at `SPEC_TAG` (width 4, all-ones).
pub const ACTIVE_FIELDS_ATTESTATION: &[bool] = &[true, true, true, true];

/// Gloas `IndexedAttestation` EIP-7495 `active_fields` at `SPEC_TAG` (width 3, all-ones).
pub const ACTIVE_FIELDS_INDEXED_ATTESTATION: &[bool] = &[true, true, true];

/// Gloas `ExecutionRequests` EIP-7495 `active_fields` at `SPEC_TAG` (width 5, all-ones).
pub const ACTIVE_FIELDS_EXECUTION_REQUESTS: &[bool] = &[true, true, true, true, true];

/// Gloas `PayloadAttestation` EIP-7495 `active_fields` at `SPEC_TAG` (width 3, all-ones).
pub const ACTIVE_FIELDS_PAYLOAD_ATTESTATION: &[bool] = &[true, true, true];

/// Gloas `BeaconBlockBody` EIP-7495 `active_fields` at `SPEC_TAG` (width 13, all-ones).
pub const ACTIVE_FIELDS_BEACON_BLOCK_BODY: &[bool] =
    &[true, true, true, true, true, true, true, true, true, true, true, true, true];

/// Gloas `ExecutionPayloadEnvelope` EIP-7495 `active_fields` at `SPEC_TAG` (width 5, all-ones).
pub const ACTIVE_FIELDS_EXECUTION_PAYLOAD_ENVELOPE: &[bool] = &[true, true, true, true, true];

const _: () = assert!(ACTIVE_FIELDS_ATTESTATION.len() == 4);
const _: () = assert!(ACTIVE_FIELDS_INDEXED_ATTESTATION.len() == 3);
const _: () = assert!(ACTIVE_FIELDS_EXECUTION_REQUESTS.len() == 5);
const _: () = assert!(ACTIVE_FIELDS_PAYLOAD_ATTESTATION.len() == 3);
const _: () = assert!(ACTIVE_FIELDS_BEACON_BLOCK_BODY.len() == 13);
const _: () = assert!(ACTIVE_FIELDS_EXECUTION_PAYLOAD_ENVELOPE.len() == 5);

mod containers;
mod error;
mod merkle;

// #1447 deletes `roots.rs`. The file still names the container group #1446 removed.
#[cfg(any())]
mod roots;

pub use error::GloasError;

#[cfg(test)]
#[allow(dead_code, unused_imports)]
mod spec_kat {
    #[allow(clippy::wildcard_imports)]
    pub use rvc_spec_vectors::gloas_spec_kat::*;
}
