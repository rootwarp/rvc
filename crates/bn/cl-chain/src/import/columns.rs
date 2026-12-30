//! Import of custody columns that `ImportBatch` hands over for blocks already in the store.

use crate::persist::budget::Branch;
use crate::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{BlockLink, Column, ColumnWriter};
use consensus_types::fulu;
use consensus_types::gloas;
use consensus_types::primitives::Root;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::verify::KzgCellProof;
use ssz::Decode;
use state_transition::Preset;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use store_schema::blocks;
use store_schema::env::WriterEnv;
use store_schema::{finalized, stamp};
use tree_hash::TreeHash;

const MAX_LINK_WALK: usize = 64;

/// Why a column batch is not stored.
#[derive(Debug)]
pub(crate) struct ColumnError {
    pub code: ErrorCode,
    pub at: Option<u32>,
    pub why: String,
}

impl ColumnError {
    fn of(code: ErrorCode, at: u32, why: impl Into<String>) -> Self {
        Self {
            code,
            at: Some(at),
            why: why.into(),
        }
    }

    fn batch(code: ErrorCode, why: impl Into<String>) -> Self {
        Self {
            code,
            at: None,
            why: why.into(),
        }
    }
}

pub struct ColumnImport<E, V> {
    env: Arc<WriterEnv>,
    columns: Arc<ColumnWriter>,
    kzg: Arc<V>,
    timeout: Duration,
    preset: PhantomData<E>,
}

impl<E, V> ColumnImport<E, V> {
    #[must_use]
    pub fn new(
        env: Arc<WriterEnv>,
        columns: Arc<ColumnWriter>,
        kzg: Arc<V>,
        timeout: Duration,
    ) -> Self {
        Self {
            env,
            columns,
            kzg,
            timeout,
            preset: PhantomData,
        }
    }
}

struct Ready {
    slot: u64,
    root: Root,
    index: u64,
    ssz: Vec<u8>,
}

impl<E: Preset, V: KzgVerifier> ColumnImport<E, V> {
    pub(crate) async fn import(&self, wires: Vec<Envelope>) -> Result<(), ColumnError> {
        let custody = self
            .columns
            .reader()
            .snapshot()
            .and_then(|snap| snap.custody_columns())
            .map_err(|e| ColumnError::batch(ErrorCode::ResourceUnavailable, e.to_string()))?;
        if custody.is_empty() {
            return Err(ColumnError::batch(
                ErrorCode::ResourceUnavailable,
                "the column store has no custody columns",
            ));
        }
        let mut ready = Vec::with_capacity(wires.len());
        for (at, wire) in (0u32..).zip(wires) {
            ready.push(self.check::<E>(at, wire, &custody).await?);
        }
        self.write(ready).await
    }

    async fn check<P: Preset>(
        &self,
        at: u32,
        wire: Envelope,
        custody: &[u64],
    ) -> Result<Ready, ColumnError> {
        let bad = |code, why: String| ColumnError::of(code, at, why);
        if wire.payload_type != PayloadType::DataColumnSidecar as i32 {
            return Err(bad(
                ErrorCode::ResourceUnavailable,
                "the envelope is not a data column".into(),
            ));
        }
        let sidecar =
            decode_sidecar::<P>(&wire.ssz).map_err(|why| bad(ErrorCode::SszDecode, why))?;
        if sidecar.slot != wire.slot {
            return Err(bad(
                ErrorCode::ResourceUnavailable,
                "the slot of the sidecar is not the slot of its envelope".into(),
            ));
        }
        if !custody.contains(&sidecar.index) {
            return Err(bad(
                ErrorCode::Invalid,
                format!("column {} is not a custody column", sidecar.index),
            ));
        }
        let stored = {
            let env = Arc::clone(&self.env);
            let root = sidecar.root;
            let slot = sidecar.slot;
            tokio::task::spawn_blocking(move || {
                let txn = env.begin_ro_txn().map_err(|e| e.to_string())?;
                let stored = blocks::stored(&txn, &root.0).map_err(|e| e.to_string())?;
                let canonical = on_finalized_chain(&txn, slot, root.0)?;
                Ok(stored.map(|b| (b.slot, b.ssz.into_owned(), canonical)))
            })
            .await
            .map_err(|e| ColumnError::batch(ErrorCode::ResourceUnavailable, e.to_string()))?
            .map_err(|why: String| ColumnError::batch(ErrorCode::ResourceUnavailable, why))?
        };
        let Some((slot, ssz, canonical)) = stored else {
            return Err(bad(
                ErrorCode::NotFound,
                "the block of the column is not stored".into(),
            ));
        };
        if !canonical {
            return Err(bad(
                ErrorCode::Invalid,
                "the block of the column is not on the finalized chain".into(),
            ));
        }
        if slot != sidecar.slot {
            return Err(bad(
                ErrorCode::Invalid,
                "the column names another slot than its block".into(),
            ));
        }
        let (root, commitments, signature) = block_commitments::<P>(&ssz).ok_or_else(|| {
            ColumnError::batch(
                ErrorCode::ResourceUnavailable,
                "the stored block is not a Fulu or Gloas block",
            )
        })?;
        if root != sidecar.root {
            return Err(bad(
                ErrorCode::Invalid,
                "the stored block does not have the root of the column".into(),
            ));
        }
        let n = commitments.len();
        if n == 0 || sidecar.cells.len() != n || sidecar.proofs.len() != n {
            return Err(bad(
                ErrorCode::Invalid,
                "the column does not match the blob commitments of its block".into(),
            ));
        }
        if sidecar
            .commitments
            .as_ref()
            .is_some_and(|sidecar| sidecar.as_slice() != commitments.as_slice())
        {
            return Err(bad(
                ErrorCode::Invalid,
                "the Fulu sidecar commitments are not the commitments of its block".into(),
            ));
        }
        if let (Some(sidecar_signature), Some(block_signature)) = (sidecar.signature, signature) {
            if sidecar_signature != block_signature {
                return Err(bad(
                    ErrorCode::Invalid,
                    "the Fulu header signature is not the signature of its block".into(),
                ));
            }
            if !fulu_proof_ok::<P>(
                &commitments,
                sidecar.body_root,
                sidecar.inclusion_proof.as_deref(),
            ) {
                return Err(bad(
                    ErrorCode::Invalid,
                    "the Fulu inclusion proof is not the branch of its block".into(),
                ));
            }
        }
        let rows = kzg_cells(&commitments, sidecar.index, &sidecar.cells, &sidecar.proofs);
        match self.kzg.verify_cells(rows, self.timeout).await {
            KzgOutcome::Valid => Ok(Ready {
                slot: sidecar.slot,
                root: sidecar.root,
                index: sidecar.index,
                ssz: wire.ssz,
            }),
            KzgOutcome::Invalid => Err(bad(
                ErrorCode::Invalid,
                "the KZG proofs of the column are not valid".into(),
            )),
            KzgOutcome::NoVerdict(why) => Err(bad(ErrorCode::ResourceUnavailable, why)),
        }
    }

    async fn write(&self, ready: Vec<Ready>) -> Result<(), ColumnError> {
        type Rows = Vec<(u64, Vec<u8>)>;
        let mut by_block: BTreeMap<(u64, Root), Rows> = BTreeMap::new();
        for column in ready {
            by_block
                .entry((column.slot, column.root))
                .or_default()
                .push((column.index, column.ssz));
        }
        let store = Arc::clone(&self.columns);
        let env = Arc::clone(&self.env);
        tokio::task::spawn_blocking(move || {
            for ((slot, root), columns) in by_block {
                let rows: Vec<_> = columns
                    .iter()
                    .map(|(index, ssz)| Column { index: *index, ssz })
                    .collect();
                let unavailable = |e: String| ColumnError::batch(ErrorCode::ResourceUnavailable, e);
                let txn = env.begin_ro_txn().map_err(|e| unavailable(e.to_string()))?;
                let snapshot = store.reader().snapshot();
                let snapshot = snapshot.map_err(|e| unavailable(e.to_string()))?;
                let link = link_of::<E>(&txn, &snapshot, root.0).map_err(unavailable)?;
                drop(snapshot);
                let canonical = on_finalized_chain(&txn, slot, root.0).map_err(unavailable)?;
                drop(txn);
                if !canonical {
                    return Err(ColumnError::batch(
                        ErrorCode::Invalid,
                        "the block of the column is not on the finalized chain",
                    ));
                }
                let finalized = store
                    .reader()
                    .finalized_slot()
                    .map_err(|e| unavailable(e.to_string()))?;
                let written = if finalized.is_some_and(|watermark| slot <= watermark) {
                    store.write_retained_block_columns(slot, &root.0, link, &rows)
                } else {
                    store.write_block_columns_on(slot, &root.0, link, Branch::Finalized, &rows)
                };
                written.map_err(|failed| unavailable(failed.error.to_string()))?;
            }
            store.note_backfill_floor().map_err(unavailable_floor)?;
            let txn = env
                .begin_ro_txn()
                .map_err(|e| unavailable_floor(e.to_string()))?;
            if let Some(floor) =
                verified_serving_slot::<E>(&txn, &store).map_err(unavailable_floor)?
            {
                drop(txn);
                store
                    .record_serving_floor(floor.slot, &floor.links)
                    .map_err(unavailable_floor)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| ColumnError::batch(ErrorCode::ResourceUnavailable, e.to_string()))?
    }
}

fn unavailable_floor(e: impl ToString) -> ColumnError {
    ColumnError::batch(ErrorCode::ResourceUnavailable, e.to_string())
}

fn on_finalized_chain(
    txn: &impl store_schema::txn::ReadTxn,
    slot: u64,
    root: [u8; 32],
) -> Result<bool, String> {
    let Some(stamp) = stamp::read(txn).map_err(|e| e.to_string())? else {
        return Ok(true);
    };
    if slot > stamp.finalized_slot {
        return Ok(true);
    }
    let covered = finalized::indexed_from(txn)
        .map_err(|e| e.to_string())?
        .is_some_and(|from| slot >= from);
    Ok(covered && finalized::root_at(txn, slot).map_err(|e| e.to_string())? == Some(root))
}

/// What a stored Fulu or Gloas block says of its blob columns.
struct BlobNeed {
    has_blobs: bool,
    /// `block_hash` and `parent_block_hash` of a Gloas bid. `None` for Fulu.
    bid: Option<([u8; 32], [u8; 32])>,
}

impl BlobNeed {
    /// `None` when the bytes are not a block of either fork.
    fn of<E: Preset>(ssz: &[u8]) -> Option<Self> {
        if let Ok(block) = gloas::SignedBeaconBlock::<E>::from_ssz_bytes(ssz) {
            let bid = &block.message.body.signed_execution_payload_bid.message;
            return Some(Self {
                has_blobs: !bid.blob_kzg_commitments.is_empty(),
                bid: Some((bid.block_hash.0, bid.parent_block_hash.0)),
            });
        }
        let block = fulu::SignedBeaconBlock::<E>::from_ssz_bytes(ssz).ok()?;
        Some(Self {
            has_blobs: !block.message.body.blob_kzg_commitments.is_empty(),
            bid: None,
        })
    }

    /// The payload that a Gloas block builds on.
    fn builds_on(&self) -> Option<[u8; 32]> {
        self.bid.map(|(_, parent)| parent)
    }

    /// Whether the chain must have columns of this block. `child` is the payload that the next block of
    /// the chain builds on. A Gloas block is EMPTY when that is not its own payload: its bid has
    /// commitments, but there are no columns. With no Gloas child, that is not known.
    fn needs_columns(&self, child: Option<[u8; 32]>) -> bool {
        let is_empty = matches!((self.bid, child), (Some((own, _)), Some(on)) if own != on);
        self.has_blobs && !is_empty
    }
}

/// A verified serving floor and the links of the blob blocks on that finalized walk.
struct VerifiedFloor {
    slot: u64,
    links: Vec<(cl_chain_columns::BlockRoot, BlockLink)>,
}

/// The lowest slot below the contiguous slot from which each block of the finalized chain that needs
/// columns holds the custody columns.
///
/// The walk goes down from the finalized block. A block with no blobs and an EMPTY Gloas block need no
/// columns, so the floor can be below the first stored slot. The walk ends above a block that lacks its
/// columns, a block that is not stored, and bytes that are not a Fulu or Gloas block. It does not go below
/// the retained slot. `None` when it verifies no block below the contiguous slot.
fn verified_serving_slot<E: Preset>(
    txn: &impl store_schema::txn::ReadTxn,
    store: &ColumnWriter,
) -> Result<Option<VerifiedFloor>, String> {
    let reader = store.reader();
    let snapshot = reader.snapshot().map_err(|e| e.to_string())?;
    let Some(contiguous) = snapshot.contiguous_from().map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let retained = snapshot
        .retained_from()
        .map_err(|e| e.to_string())?
        .unwrap_or(0);
    let required = snapshot.custody_columns().map_err(|e| e.to_string())?;
    if required.is_empty() || retained >= contiguous {
        return Ok(None);
    }
    let Some(stamp) = stamp::read(txn).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    if stamp.finalized_slot.saturating_add(1) < contiguous {
        return Ok(None);
    }
    let mut root = stamp.finalized_root;
    let mut above = None;
    let mut child = None;
    let mut floor = None;
    let mut blobs = Vec::new();
    while let Some(block) = blocks::stored(txn, &root).map_err(|e| e.to_string())? {
        if above.is_some_and(|above| block.slot >= above) {
            return Ok(None);
        }
        if block.slot < retained {
            // The chain has no block from the retained slot up to the last verified one.
            floor = floor.map(|_| retained);
            break;
        }
        let need = BlobNeed::of::<E>(&block.ssz);
        let held = need.as_ref().is_some_and(|need| need.has_blobs)
            && columns_held(&snapshot, &root, &required)?;
        if held {
            blobs.push((block.slot, root));
        }
        if block.slot < contiguous {
            let is_verified = need
                .as_ref()
                .is_some_and(|need| held || !need.needs_columns(child));
            if !is_verified {
                break;
            }
            floor = Some(block.slot);
        }
        if block.slot == retained {
            break;
        }
        above = Some(block.slot);
        child = need.and_then(|need| need.builds_on());
        root = block.parent;
    }
    let Some(slot) = floor else {
        return Ok(None);
    };
    blobs.reverse();
    let links = floor_links::<E>(txn, &snapshot, slot, &blobs, &required)?;
    Ok(Some(VerifiedFloor { slot, links }))
}

/// Parent links for every blob block on the walk except the lowest.
/// The lowest stays pending on its blob ancestor until that ancestor's columns are stored. When it waits for
/// a block of the verified walk, that block is EMPTY and its columns never come: it gets a gap.
fn floor_links<E: Preset>(
    txn: &impl store_schema::txn::ReadTxn,
    snapshot: &cl_chain_columns::Snapshot<'_>,
    floor: u64,
    blobs: &[(u64, [u8; 32])],
    required: &[u64],
) -> Result<Vec<(cl_chain_columns::BlockRoot, BlockLink)>, String> {
    let mut links = Vec::with_capacity(blobs.len());
    if let Some((_, lowest)) = blobs.first() {
        if let Some((ancestor, slot)) = nearest_blob::<E>(txn, snapshot, *lowest)? {
            let link = if columns_held(snapshot, &ancestor, required)? {
                BlockLink::Parent(ancestor)
            } else {
                BlockLink::Pending(ancestor, slot)
            };
            links.push((*lowest, link));
        } else if let Some(BlockLink::Pending(_, target)) =
            snapshot.link_of(lowest).map_err(|e| e.to_string())?
        {
            if target >= floor {
                links.push((*lowest, BlockLink::Gap));
            }
        }
    }
    for pair in blobs.windows(2) {
        links.push((pair[1].1, BlockLink::Parent(pair[0].1)));
    }
    Ok(links)
}

/// The nearest ancestor of `root` that needs columns or has one, when the block store has it.
fn nearest_blob<E: Preset>(
    txn: &impl store_schema::txn::ReadTxn,
    snapshot: &cl_chain_columns::Snapshot<'_>,
    root: [u8; 32],
) -> Result<Option<([u8; 32], u64)>, String> {
    let Some(block) = blocks::stored(txn, &root).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let mut parent = block.parent;
    let mut child = BlobNeed::of::<E>(&block.ssz).and_then(|need| need.builds_on());
    for _ in 0..MAX_LINK_WALK {
        let Some(block) = blocks::stored(txn, &parent).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        // Bytes of neither fork end the walk.
        let Some(need) = BlobNeed::of::<E>(&block.ssz) else {
            return Ok(None);
        };
        let has_column = || snapshot.slot_of(&parent).map_err(|e| e.to_string());
        if need.needs_columns(child) || has_column()?.is_some() {
            return Ok(Some((parent, block.slot)));
        }
        child = need.builds_on();
        parent = block.parent;
    }
    Ok(None)
}

fn columns_held(
    snapshot: &cl_chain_columns::Snapshot<'_>,
    root: &[u8; 32],
    required: &[u64],
) -> Result<bool, String> {
    for index in required {
        if snapshot
            .get(root, *index)
            .map_err(|e| e.to_string())?
            .is_none()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The link of the block `root` to its nearest blob ancestor. The writer resolves it.
fn link_of<E: Preset>(
    txn: &impl store_schema::txn::ReadTxn,
    snapshot: &cl_chain_columns::Snapshot<'_>,
    root: [u8; 32],
) -> Result<BlockLink, String> {
    let ancestor = nearest_blob::<E>(txn, snapshot, root)?;
    Ok(ancestor.map_or(BlockLink::Gap, |(root, slot)| {
        BlockLink::Pending(root, slot)
    }))
}

/// One decoded Fulu or Gloas sidecar.
struct Sidecar {
    slot: u64,
    root: Root,
    index: u64,
    cells: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
    /// Commitments on a Fulu sidecar. `None` for Gloas, whose commitments come from the block.
    commitments: Option<Vec<[u8; 48]>>,
    /// Header signature of a Fulu sidecar. `None` for Gloas.
    signature: Option<[u8; 96]>,
    /// Body root of a Fulu sidecar header. `None` for Gloas.
    body_root: Option<Root>,
    /// Inclusion proof of a Fulu sidecar. `None` for Gloas.
    inclusion_proof: Option<Vec<[u8; 32]>>,
}

fn copy48(bytes: &[u8]) -> Option<[u8; 48]> {
    bytes.try_into().ok()
}

fn decode_sidecar<E: Preset>(ssz: &[u8]) -> Result<Sidecar, String> {
    if let Ok(sidecar) = gloas::DataColumnSidecar::<E>::from_ssz_bytes(ssz) {
        return Ok(Sidecar {
            slot: sidecar.slot,
            root: sidecar.beacon_block_root,
            index: sidecar.index,
            cells: sidecar.column.iter().map(|cell| cell.to_vec()).collect(),
            proofs: sidecar
                .kzg_proofs
                .iter()
                .map(|proof| proof.to_vec())
                .collect(),
            commitments: None,
            signature: None,
            body_root: None,
            inclusion_proof: None,
        });
    }
    let sidecar =
        fulu::DataColumnSidecar::<E>::from_ssz_bytes(ssz).map_err(|e| format!("{e:?}"))?;
    let commitments = sidecar
        .kzg_commitments
        .iter()
        .map(|commitment| copy48(commitment.as_ref()))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| "a Fulu commitment is not 48 bytes".to_string())?;
    let inclusion_proof = sidecar
        .kzg_commitments_inclusion_proof
        .iter()
        .map(|node| {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(node.as_slice());
            bytes
        })
        .collect();
    Ok(Sidecar {
        slot: sidecar.signed_block_header.message.slot,
        root: sidecar.signed_block_header.message.tree_hash_root(),
        index: sidecar.index,
        cells: sidecar.column.iter().map(|cell| cell.to_vec()).collect(),
        proofs: sidecar
            .kzg_proofs
            .iter()
            .map(|proof| proof.to_vec())
            .collect(),
        commitments: Some(commitments),
        signature: Some(sidecar.signed_block_header.signature),
        body_root: Some(sidecar.signed_block_header.message.body_root),
        inclusion_proof: Some(inclusion_proof),
    })
}

/// Root, blob commitments, and the Fulu block signature when the block is Fulu.
type BlockBlobs = (Root, Vec<[u8; 48]>, Option<[u8; 96]>);

fn block_commitments<E: Preset>(ssz: &[u8]) -> Option<BlockBlobs> {
    if let Ok(block) = gloas::SignedBeaconBlock::<E>::from_ssz_bytes(ssz) {
        let commitments = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .iter()
            .map(|commitment| copy48(commitment.as_ref()))
            .collect::<Option<Vec<_>>>()?;
        return Some((block.message.tree_hash_root(), commitments, None));
    }
    let block = fulu::SignedBeaconBlock::<E>::from_ssz_bytes(ssz).ok()?;
    let commitments = block
        .message
        .body
        .blob_kzg_commitments
        .iter()
        .map(|commitment| copy48(commitment.as_ref()))
        .collect::<Option<Vec<_>>>()?;
    Some((
        block.message.tree_hash_root(),
        commitments,
        Some(block.signature),
    ))
}

fn fulu_proof_ok<E: Preset>(
    commitments: &[[u8; 48]],
    body_root: Option<Root>,
    proof: Option<&[[u8; 32]]>,
) -> bool {
    let (Some(body_root), Some(proof)) = (body_root, proof) else {
        return false;
    };
    let Ok(list) = commitments.to_vec().try_into() else {
        return false;
    };
    let Ok(branch) = proof
        .iter()
        .copied()
        .map(Root::from)
        .collect::<Vec<_>>()
        .try_into()
    else {
        return false;
    };
    fulu::verify_kzg_commitments_inclusion_proof::<E>(&list, &branch, body_root)
}

fn kzg_cells(
    commitments: &[[u8; 48]],
    index: u64,
    cells: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Vec<KzgCellProof> {
    commitments
        .iter()
        .zip(cells.iter().zip(proofs.iter()))
        .map(|(commitment, (cell, proof))| KzgCellProof {
            commitment: commitment.to_vec(),
            cell_index: index,
            cell: cell.clone(),
            proof: proof.clone(),
        })
        .collect()
}
