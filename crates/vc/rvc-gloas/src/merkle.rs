//! Progressive merkleization primitives (ADR-007).
//!
//! Sole island call site for `libssz-merkle`'s `merkleize_progressive` and
//! `mix_in_active_fields`. `gloas_stack_purity` requires both names in this
//! file until #1448 deletes the gate with the crate.

use libssz::BYTES_PER_CHUNK;
use libssz_merkle::Sha2Hasher;

const _: () = assert!(BYTES_PER_CHUNK == 32);

/// Progressive merkleization of `chunks` (EIP-7916). Empty input is `[0u8; 32]`.
#[allow(dead_code)]
pub(crate) fn merkleize_progressive(chunks: &[[u8; 32]]) -> [u8; 32] {
    libssz_merkle::merkleize_progressive(&Sha2Hasher, chunks)
}

/// Mix `active_fields` into `root` (EIP-7495).
#[allow(dead_code)]
pub(crate) fn mix_in_active_fields(root: [u8; 32], bits: &[bool]) -> [u8; 32] {
    libssz_merkle::mix_in_active_fields(&Sha2Hasher, &root, bits)
}
