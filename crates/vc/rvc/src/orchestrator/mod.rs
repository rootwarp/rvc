//! Duty orchestrator for coordinating the full validator workflow.
//!
//! This module provides the [`DutyOrchestrator`] service that coordinates
//! attestation duties, block proposals, and sync committee participation.

pub(crate) mod aggregation;
pub(crate) mod attestation;
pub(crate) mod block_proposal;
mod coordinator;
pub(crate) mod dispatch;
pub(crate) mod duty_management;
pub(crate) mod epoch_boundary;
mod error;
pub mod head_events;
pub(crate) mod payload_attestation;
pub(crate) mod selection_proofs;
pub(crate) mod slot_anchor;
pub(crate) mod slot_context;
pub(crate) mod sync_committee;
pub(crate) mod utils;
pub mod validation;

#[cfg(test)]
pub(crate) use coordinator::tests::m2_metric_lock;
pub use coordinator::{
    AttestationOutcome, AttestationResult, DutyOrchestrator, OrchestratorConfig, OrchestratorDeps,
    OrchestratorHandle, PubkeyMap, COLD_PROPOSER_FETCH_DEADLINE, DEFAULT_PRE_PROPOSAL_DEADLINE,
};
pub use error::OrchestratorError;
pub use head_events::{HeadEventGate, TriggerReason};
// Re-export so callers that already depend on `rvc::orchestrator` can reach the
// shared index registry without a second import path.
pub use crate::pubkey_index::{
    parse_pubkey_bytes, pubkey_bytes_to_0x, PubkeyIndexRegistry, SharedPubkeyIndexRegistry,
};
