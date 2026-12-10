pub mod basic;
#[cfg(feature = "dvt")]
pub mod dvt;
pub mod signer_adapter;

use std::sync::Arc;

use async_trait::async_trait;
use thiserror::Error;

use crate::proto::signer_v2::partial_sign_typed_duty_request::Duty as TypedDuty;
use crate::proto::signer_v2::{
    AttestationData, BeaconBlockHeader, ForkInfo, PayloadAttestationData,
};

#[derive(Error, Debug)]
pub enum SigningBackendError {
    #[error("key not found: 0x{}", hex::encode(.0))]
    KeyNotFound([u8; 48]),

    #[error("signing failed: {0}")]
    SigningFailed(String),

    #[error("keystore load failed: {0}")]
    KeystoreLoadFailed(String),
}

/// Typed duty payload for a DVT peer partial-sign request (v2 `PeerSignerService`).
///
/// The v2 peer RPCs compute the signing root server-side from the duty (same
/// C-2/C-3 fix as the main signing path). A raw 32-byte root must not cross the
/// DVT client API.
#[derive(Debug, Clone)]
pub enum PartialSignDuty {
    BeaconBlock {
        fork_info: ForkInfo,
        block_ssz: Vec<u8>,
        fork_id: u32,
    },
    AttestationData {
        fork_info: ForkInfo,
        data: AttestationData,
        fork_id: u32,
    },
    SyncCommittee {
        fork_info: ForkInfo,
        slot: u64,
        beacon_block_root: Vec<u8>,
        fork_id: u32,
    },
    PayloadAttestation {
        fork_info: ForkInfo,
        data: PayloadAttestationData,
        fork_id: u32,
        object_root: Vec<u8>,
    },
    /// Gloas-safe header (4.20c): `PartialSignBlockHeader`, never SSZ body bytes.
    BlockHeader {
        fork_info: ForkInfo,
        header: BeaconBlockHeader,
        fork_id: u32,
    },
    /// Gloas-safe root (4.20c): `PartialSignRoot` for aggregate / contribution /
    /// prefs / P6 envelope and request-auth. PTC stays on [`Self::PayloadAttestation`]
    /// so the 4.11c filter applies; a `Root` with `Duty::PayloadAttestation` is
    /// still treated as a PTC session.
    Root {
        fork_info: ForkInfo,
        object_root: Vec<u8>,
        duty: i32,
        fork_id: u32,
    },
    /// Non-slashable duties without an own peer RPC.
    Typed {
        fork_info: ForkInfo,
        duty: TypedDuty,
    },
}

/// A backend that needs other machines to sign. They accept a typed duty only.
pub trait PeerBackend: Send + Sync {
    fn duty_signer(self: Arc<Self>, duty: PartialSignDuty) -> Arc<dyn crypto::Signer>;
}

#[async_trait]
pub trait SigningBackend: Send + Sync {
    async fn sign(
        &self,
        signing_root: &[u8; 32],
        pubkey: &[u8; 48],
    ) -> Result<[u8; 96], SigningBackendError>;

    fn public_keys(&self) -> Vec<[u8; 48]>;

    /// `None` when this process signs alone.
    fn peer_backend(self: Arc<Self>) -> Option<Arc<dyn PeerBackend>> {
        None
    }
}
