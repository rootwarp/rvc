//! Beacon API JSON shared by `beacon`, `bn-manager`, and `cl-api`.
//!
//! Integers on the wire are quoted decimals ([`Quoted`]). Roots and hashes are
//! `0x` plus 32 bytes of hex ([`Hex32`]). The crate has no HTTP client or server.

mod openapi;
mod wire;

pub use openapi::{Spec, BEACON_APIS_COMMIT, EVENTSTREAM_FIXTURE};
pub use wire::{
    BlockEvent, ChainReorgEvent, DataResponse, FinalizedCheckpointEvent, HeadEvent, Hex32,
    NodeVersionData, Quoted, SyncingData,
};
