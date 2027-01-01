//! One post-state per epoch in the MDBX `states` table, which becomes valid in the import transaction.
//!
//! The caller owns the [`BeaconState`]. There is no queue. An import takes two steps (#1602):
//!
//! 1. [`prepare`], before the import transaction. It borrows the state to flush milhouse, hashes it, and
//!    looks for its row. If there is none, it compresses the SSZ in pieces of [`PART_LEN`]. When there
//!    are two or more, and the budget admits them, it commits each one in a transaction of its own.
//! 2. [`Prepared::put`], in the import transaction. It charges the budget and puts one small row, the
//!    record of the parts. A state of one piece has no parts: its value goes into the row.
//!
//! So the write lock is not held for the hash, the encode, the compression or a large put, and the block
//! and its snapshot are still atomic: a part that no record counts is no snapshot
//! ([`store_schema::states`]). A crash between the steps leaves such parts, and the next start deletes
//! them. The import store deletes the ones of an import that failed.
//!
//! [`write()`] does the same in one transaction of the caller, with the whole value in the row. Rows
//! of that form are also the ones of a store of schema 3, so each reader takes both.
//!
//! Peak memory on a new snapshot: the live state and the compressed pieces, which grow as the SSZ goes
//! through one block of 64 KiB (`raw_snappy`), and then the dirty pages of one part. A piece is dropped
//! after its commit. The whole SSZ is never in memory. The state is not cloned. An import whose key is
//! already stored does not compress again.
//!
//! The stamp of that transaction stays `Update::Carry`. Finality is whatever the caller passes
//! to [`prune`]. The import store runs [`prune`] in the same transaction when the fork-choice
//! finalized epoch moves, and also when this import stores a snapshot, so a stall still drops
//! snapshots past the newest 3 of each live leaf. The trusted checkpoint is a key [`prune`]
//! refuses to delete. The import passes the fork-choice anchor state, so a later finality does
//! not drop it. The durable anchor file is untouched.
//!
//! [`decode()`] reads a row back. The root of the decoded state must be the root in the key.
//! [`effective_balances()`] reads only the effective balances of a row. It builds no state, so it
//! checks no root.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::atomic::AtomicBool;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use libmdbx::WriteFlags;
use ssz::{Decode, Encode};
use store_schema::env::WriterEnv;
use store_schema::keys::epoch_state_key;
use store_schema::states::{self, Record};
use store_schema::tables::STATES;
use store_schema::txn::{self, RwTxn, Update};
use tree_hash::TreeHash;

use crate::persist::budget::{stored, Branch, Budget, Kind, Refusal};
use crate::persist::raw_snappy::Pieces;
use crate::persist::state_file::{validators_ssz, write_state};
use consensus_types::gloas::BeaconState;
use consensus_types::EthSpec;

/// How many snapshots a prune keeps on each live leaf, besides the finalized epoch itself.
///
/// Fixed: the `[chain.disk_budget]` table has no key for it. Restore rebuilds the newest 3
/// epochs, so a stall prune keeps those 3 snapshots. A snapshot stays when it is one of the
/// newest [`KEPT_EPOCHS`] snapshots on a kept leaf's chain.
pub const KEPT_EPOCHS: u64 = 3;

/// How many fork-choice leaves a prune keeps snapshots for.
///
/// Each kept leaf holds at most [`KEPT_EPOCHS`] charged snapshots. The bound stops many small
/// forks from filling the 8 GiB states cap. Leaves with the newest tip stay first.
pub const KEPT_LEAVES: usize = 16;

/// How many parts of pruned snapshots one transaction deletes, in a turn of the core of its own.
///
/// By count: a delete reads one page of a part, the first one, whatever its bytes are, and that page is
/// mostly not in memory. Four such reads and the commit stay under the time of one import, so an import,
/// an envelope or a gossip item that comes during the delete waits for less than that.
pub const MAX_PARTS_PER_DROP: usize = 4;

/// With more parts of pruned snapshots than this, their delete does not wait for a core with no other
/// work: it takes each second turn. It is some snapshots of a large network. So a core that imports
/// without a break (a sync) keeps the disk and the states counter within this many parts.
pub const MAX_WAITING_PARTS: usize = 64;

/// The SSZ in one part of a stored state, but the last \[est\]. A Hoodi state has 14 or 15 parts, each about
/// half of this once it is compressed.
///
/// A larger part holds the write lock for longer, and has more dirty pages. A smaller one adds a sync of
/// the disk for each part.
pub const PART_LEN: usize = 16 << 20;

/// Why a snapshot was not stored. A budget refusal is not an error: it is [`Outcome::Ignored`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `apply_updates` failed. The state was not stored.
    #[error("state: {0}")]
    State(String),
    /// Snappy could not compress the SSZ. The state was not stored.
    #[error("snappy: {0}")]
    Snappy(String),
    /// The env rejected a read or a write.
    #[error(transparent)]
    Store(#[from] store_schema::Error),
}

/// The most bytes one compressed byte can stand for, rounded up.
///
/// The densest snappy element is a 3-byte copy of 64 bytes.
const MAX_SNAPPY_RATIO: usize = 22;

/// The most bytes of SSZ that a stored state has \[est\]: four times a Hoodi state of 234,500,681
/// bytes. The cap of the type is 4 GiB, which one flipped byte of a large row can declare.
const MAX_STATE_BYTES: usize = 1 << 30;

/// The SSZ length of a `Validator`. Each of its fields has a fixed length.
const VALIDATOR_LEN: usize = 121;
/// `effective_balance` in that SSZ, after `pubkey` and `withdrawal_credentials`.
const EFFECTIVE_BALANCE_AT: usize = 48 + 32;

/// Why a stored state was refused. The row, or the file, is corrupt.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    /// The value is not one raw snappy block.
    #[error("snappy: {0}")]
    Snappy(String),
    /// The declared length is over the limit. Nothing of that length was allocated.
    #[error("declared length {declared} is over the limit {limit}")]
    TooLong {
        /// The length in the snappy header.
        declared: usize,
        /// The lower of the cap of a stored state and what the compressed length can hold.
        limit: usize,
    },
    /// There is no memory for the declared length.
    #[error("no memory for {0} bytes")]
    Memory(usize),
    /// The bytes are not the SSZ of a state.
    #[error("ssz: {0}")]
    Ssz(String),
    /// The decoded state could not be hashed.
    #[error("state: {0}")]
    State(String),
    /// The parts are not the ones that the row counts.
    #[error("a part of the state is missing or has another length")]
    Parts,
    /// The state has another root than the one it was stored under.
    #[error("state root {}, stored as {}", hex::encode(.computed), hex::encode(.stored))]
    Root {
        /// The root of the decoded state.
        computed: [u8; 32],
        /// The root in the key, or in the block.
        stored: [u8; 32],
    },
}

/// What [`write()`] did with the snapshot. The block import goes on in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The row is in this transaction.
    Stored {
        /// `tree_hash_root` after [`BeaconState::apply_updates`].
        state_root: [u8; 32],
        /// Compressed length, which is what the budget charges.
        bytes: u64,
        /// `false` for [`Branch::Finalized`] and for a key that was already there.
        charged: bool,
    },
    /// The budget refused it. This transaction gained no snapshot row and no charge.
    Ignored {
        /// The root that would have been stored.
        state_root: [u8; 32],
    },
}

/// Which rows [`prune`] keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retain<'a> {
    /// Epoch of the finalized checkpoint. Every row of this epoch stays.
    pub finalized_epoch: u64,
    /// Epoch of the block that checkpoint's root names.
    ///
    /// It is below [`Self::finalized_epoch`] when that epoch's boundary slot, or the whole
    /// epoch, is empty. [`prune`] keeps the newest stored epoch at or before this one, which is
    /// the snapshot at or before the finalized block.
    pub checkpoint_epoch: u64,
    /// How many snapshots strictly above [`Self::finalized_epoch`] stay on each kept leaf.
    pub keep_newest: u64,
    /// An older key that stays even when its epoch would be deleted. `(epoch, state_root)`.
    pub trusted: Option<(u64, [u8; 32])>,
    /// Snapshots on each fork-choice leaf, as `(epoch, state_root)`.
    ///
    /// The states key holds only the epoch and the state root. The caller matches each
    /// snapshot to a block by that pair: the block's `state_root` is the snapshot root.
    /// [`prune`] keeps the newest [`Self::keep_newest`] matching rows of each of the
    /// [`KEPT_LEAVES`] leaves with the newest tip.
    pub leaves: &'a [Vec<(u64, [u8; 32])>],
}

/// One block of the fork-choice tree: root, parent root, slot, and post-state root.
pub(crate) type ChainBlock = ([u8; 32], [u8; 32], u64, [u8; 32]);

/// Counts parent steps of [`leaf_chains`] in tests.
#[cfg(test)]
pub(crate) static LEAF_WALKS: AtomicUsize = AtomicUsize::new(0);

/// The snapshot chain of each kept leaf of `blocks`.
///
/// A leaf is a block that is not the parent of another block in `blocks`. Leaves rank by tip
/// epoch, then by root. Only the [`KEPT_LEAVES`] newest tips are walked. Each walk records
/// `(slot / slots_per_epoch, state_root)` and stops at `finalized_epoch` or after
/// `keep_newest` epoch-opening blocks. `slots_per_epoch` of 0 is treated as 1. A missing
/// parent ends the walk.
#[must_use]
pub(crate) fn leaf_chains(
    blocks: impl IntoIterator<Item = ChainBlock>,
    slots_per_epoch: u64,
    finalized_epoch: u64,
    keep_newest: u64,
) -> Vec<Vec<(u64, [u8; 32])>> {
    let spe = slots_per_epoch.max(1);
    let mut by_root = HashMap::new();
    let mut parents = HashSet::new();
    for (root, parent, slot, state_root) in blocks {
        parents.insert(parent);
        by_root.insert(root, (parent, slot, state_root));
    }
    let mut leaves: Vec<([u8; 32], u64)> = by_root
        .iter()
        .filter(|(root, _)| !parents.contains(*root))
        .map(|(root, (_, slot, _))| (*root, slot / spe))
        .collect();
    leaves.sort_unstable_by(|left, right| right.1.cmp(&left.1).then(right.0.cmp(&left.0)));
    leaves.truncate(KEPT_LEAVES);
    leaves
        .into_iter()
        .map(|(leaf, _)| {
            let mut chain = Vec::new();
            let mut at = leaf;
            let mut seen = HashSet::new();
            let mut openings = 0u64;
            while seen.insert(at) {
                let Some(&(parent, slot, state_root)) = by_root.get(&at) else {
                    break;
                };
                let epoch = slot / spe;
                if epoch <= finalized_epoch {
                    break;
                }
                #[cfg(test)]
                LEAF_WALKS.fetch_add(1, Ordering::Relaxed);
                chain.push((epoch, state_root));
                let opens = by_root
                    .get(&parent)
                    .is_none_or(|(_, parent_slot, _)| parent_slot / spe < epoch);
                if opens {
                    openings = openings.saturating_add(1);
                    if openings >= keep_newest {
                        break;
                    }
                }
                at = parent;
            }
            chain
        })
        .collect()
}

/// The epoch `block_slot` opens, or `None` when the parent is already in that epoch.
///
/// `parent_slot == None` opens the block's epoch. Skipped epochs get no row: only the epoch of
/// this block does. `slots_per_epoch` of 0 is treated as 1.
#[must_use]
pub fn opens_epoch(parent_slot: Option<u64>, block_slot: u64, slots_per_epoch: u64) -> Option<u64> {
    let spe = slots_per_epoch.max(1);
    let epoch = block_slot / spe;
    match parent_slot {
        Some(parent) if parent / spe >= epoch => None,
        _ => Some(epoch),
    }
}

/// Stores the post-state of `epoch` under `epoch ‖ state_root`, or refuses it at the budget.
///
/// `state` is borrowed mutably so [`BeaconState::apply_updates`] can run before
/// `tree_hash_root`. A clone would hold a second full state. `branch` is the caller's: the
/// budget does not choose the head. [`Branch::Side`] at the cap is [`Outcome::Ignored`] and
/// counts a refusal. [`Branch::Canonical`] may still be stored in the canonical headroom.
/// [`Branch::Finalized`] is stored and not charged.
///
/// # Errors
///
/// The state could not be hashed, snappy failed, or the env failed. A refusal is [`Ok`].
pub fn write<E: EthSpec>(
    txn: &RwTxn<'_>,
    epoch: u64,
    state: &mut BeaconState<E>,
    branch: Branch,
    budget: &Budget,
) -> Result<Outcome, Error> {
    let state_root = hashed(state)?;
    let (bytes, value) = match states::len(txn, epoch, &state_root)? {
        Some(bytes) => (bytes, Value::Stored),
        None => {
            let value = compress(state)?;
            (len_u64(value.len()), Value::Whole(value))
        }
    };
    let prepared = Prepared {
        epoch,
        state_root,
        branch,
        bytes,
        value,
    };
    prepared.put(txn, budget)
}

/// A snapshot that needs only [`Prepared::put`], in the import transaction.
#[derive(Debug)]
#[must_use]
pub struct Prepared {
    epoch: u64,
    state_root: [u8; 32],
    /// The one that the budget was asked for.
    branch: Branch,
    /// Compressed length.
    bytes: u64,
    value: Value,
}

#[derive(Debug)]
enum Value {
    /// The row is there already.
    Stored,
    /// The state has one piece, which goes into the row.
    Whole(Vec<u8>),
    /// The parts are committed. The row counts them.
    Parts(Record),
    /// The budget refused it. Nothing was written.
    Refused(Refusal),
}

/// The first step of a snapshot of an import: all that needs no import transaction. `committed` gets the
/// time of each transaction that stored a part of at most `part_len` bytes of SSZ.
///
/// No other write of a snapshot may run between this and [`Prepared::put`].
///
/// # Errors
///
/// Those of [`write()`]. Parts of the state can then be stored: [`states::drop_orphans`] deletes them.
pub fn prepare<E: EthSpec>(
    env: &WriterEnv,
    epoch: u64,
    state: &mut BeaconState<E>,
    branch: Branch,
    budget: &Budget,
    part_len: usize,
    mut committed: impl FnMut(Duration),
) -> Result<Prepared, Error> {
    let state_root = hashed(state)?;
    let prepared = |bytes, value| Prepared {
        epoch,
        state_root,
        branch,
        bytes,
        value,
    };
    if let Some(bytes) = states::len(&env.begin_ro_txn()?, epoch, &state_root)? {
        return Ok(prepared(bytes, Value::Stored));
    }
    let mut pieces = compress_in(state, part_len)?;
    let bytes = pieces.iter().map(|piece| len_u64(piece.len())).sum();
    if pieces.len() < 2 {
        let whole = pieces.pop().unwrap_or_default();
        return Ok(prepared(bytes, Value::Whole(whole)));
    }
    // Only this import moves the counters, and it charges its block first. So the budget cannot admit in
    // the import transaction what it refuses here.
    let refusal = budget.refusal(&env.begin_ro_txn()?, Kind::States, branch, bytes, 1)?;
    if let Some(refusal) = refusal {
        return Ok(prepared(bytes, Value::Refused(refusal)));
    }
    let mut parts = 0;
    for piece in pieces {
        let start = Instant::now();
        let txn = txn::begin(env)?;
        states::put_part(&txn, epoch, &state_root, parts, &piece)?;
        txn::commit(txn, Update::Carry)?;
        committed(start.elapsed());
        parts += 1;
    }
    Ok(prepared(bytes, Value::Parts(Record { parts, bytes })))
}

impl Prepared {
    /// Puts the row in `txn`, or refuses it at the budget as [`write()`] does.
    ///
    /// # Errors
    ///
    /// The env failed.
    pub fn put(self, txn: &RwTxn<'_>, budget: &Budget) -> Result<Outcome, Error> {
        let Self {
            epoch,
            state_root,
            branch,
            bytes,
            value,
        } = self;
        let admit = || budget.admit(txn, Kind::States, branch, bytes, 1);
        let (row, admitted) = match value {
            Value::Stored => {
                return Ok(Outcome::Stored {
                    state_root,
                    bytes,
                    charged: false,
                })
            }
            Value::Refused(refusal) => {
                budget.refuse(refusal);
                (Vec::new(), false)
            }
            Value::Whole(whole) => (whole, admit()?.admitted()),
            Value::Parts(record) => (record.encode().to_vec(), admit()?.admitted()),
        };
        if !admitted {
            tracing::warn!(
                epoch,
                branch = branch.name(),
                bytes,
                "state snapshot ignored: disk budget"
            );
            // The parts, if the block of this import took the last of the budget.
            states::delete(txn, epoch, &state_root)?;
            return Ok(Outcome::Ignored { state_root });
        }
        let table = txn.open_table(Some(STATES)).map_err(db)?;
        let key = epoch_state_key(epoch, &state_root);
        txn.put(&table, key, row, WriteFlags::UPSERT).map_err(db)?;
        Ok(Outcome::Stored {
            state_root,
            bytes,
            charged: branch != Branch::Finalized,
        })
    }
}

/// The state of one `states` row: `value` is stored under `state_root`.
///
/// The declared length is checked before the output is allocated, against 1 GiB and against what
/// `value` can decompress to.
///
/// # Errors
///
/// `value` is corrupt: see [`DecodeError`].
pub fn decode<E: EthSpec>(
    state_root: &[u8; 32],
    value: &[u8],
) -> Result<BeaconState<E>, DecodeError> {
    decode_on(state_root, &[value], None)
}

/// [`decode()`] of the values that [`states::read`] gives, for a state that shares its equal subtrees with
/// `base`.
pub(crate) fn decode_on<E: EthSpec>(
    state_root: &[u8; 32],
    pieces: &[impl AsRef<[u8]>],
    base: Option<&BeaconState<E>>,
) -> Result<BeaconState<E>, DecodeError> {
    decode_ssz_on(state_root, &inflate(pieces)?, base)
}

/// The `effective_balance` of each validator in one `states` row, by validator index.
///
/// Peak memory: the SSZ of the state and 8 bytes for each validator. The state is not decoded and its
/// root is not checked: only the snappy block, the offsets and the length of `validators` are.
///
/// # Errors
///
/// `value` is corrupt: see [`DecodeError`].
pub fn effective_balances<E: EthSpec>(value: &[u8]) -> Result<Vec<u64>, DecodeError> {
    effective_balances_in::<E>(&[value])
}

/// [`effective_balances()`] of the values that [`states::read`] gives.
pub(crate) fn effective_balances_in<E: EthSpec>(
    pieces: &[impl AsRef<[u8]>],
) -> Result<Vec<u64>, DecodeError> {
    effective_balances_ssz::<E>(&inflate(pieces)?)
}

/// [`effective_balances()`] of the SSZ of a state.
pub(crate) fn effective_balances_ssz<E: EthSpec>(ssz: &[u8]) -> Result<Vec<u64>, DecodeError> {
    let validators = validators_ssz::<E>(ssz).map_err(DecodeError::Ssz)?;
    let (validators, rest) = validators.as_chunks::<VALIDATOR_LEN>();
    if !rest.is_empty() {
        let why = format!("{} bytes after the last validator", rest.len());
        return Err(DecodeError::Ssz(why));
    }
    let balance = |validator: &[u8; VALIDATOR_LEN]| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&validator[EFFECTIVE_BALANCE_AT..EFFECTIVE_BALANCE_AT + 8]);
        u64::from_le_bytes(bytes)
    };
    Ok(validators.iter().map(balance).collect())
}

/// The SSZ in the values of one state. It holds no copy of a value.
fn inflate(pieces: &[impl AsRef<[u8]>]) -> Result<Vec<u8>, DecodeError> {
    let snappy = |err: snap::Error| DecodeError::Snappy(err.to_string());
    let mut declared = 0;
    for piece in pieces {
        let piece = piece.as_ref();
        let len = snap::raw::decompress_len(piece).map_err(snappy)?;
        let limit = (MAX_STATE_BYTES - declared).min(piece.len().saturating_mul(MAX_SNAPPY_RATIO));
        if len > limit {
            let declared = len;
            return Err(DecodeError::TooLong { declared, limit });
        }
        declared += len;
    }
    let mut ssz = Vec::new();
    ssz.try_reserve_exact(declared)
        .map_err(|_| DecodeError::Memory(declared))?;
    ssz.resize(declared, 0);
    let mut at = 0;
    for piece in pieces {
        at += snap::raw::Decoder::new()
            .decompress(piece.as_ref(), &mut ssz[at..])
            .map_err(snappy)?;
    }
    // A short output would leave zero bytes at the end of the state.
    if at != ssz.len() {
        return Err(DecodeError::Parts);
    }
    Ok(ssz)
}

/// The state in `ssz`, whose root must be `state_root`. It shares its equal subtrees with `base`.
pub(crate) fn decode_ssz_on<E: EthSpec>(
    state_root: &[u8; 32],
    ssz: &[u8],
    base: Option<&BeaconState<E>>,
) -> Result<BeaconState<E>, DecodeError> {
    let decoded = match base {
        Some(base) => BeaconState::<E>::from_ssz_bytes_on(ssz, base),
        None => BeaconState::<E>::from_ssz_bytes(ssz),
    };
    let mut state = decoded.map_err(|err| DecodeError::Ssz(format!("{err:?}")))?;
    let computed = hashed(&mut state).map_err(|err| DecodeError::State(err.to_string()))?;
    if computed != *state_root {
        return Err(DecodeError::Root {
            computed,
            stored: *state_root,
        });
    }
    Ok(state)
}

/// Deletes `states` rows outside [`Retain`], then sets the states counter to the compressed
/// bytes and the count of the kept rows that are still charged.
///
/// A charged row is one above `finalized_epoch` that is not the trusted key. Finalized rows, the
/// snapshot at or before the checkpoint block, and the trusted key stay stored and leave the
/// counter. Each kept leaf also keeps its newest [`Retain::keep_newest`] snapshots above
/// finality. The parts of a row go with it. Rows are not deleted while a cursor is open. Only the length
/// of a large value is read: a `Cow` would copy the one that this transaction wrote.
///
/// # Errors
///
/// A key is not an [`epoch_state_key`], or the env failed.
pub fn prune(txn: &RwTxn<'_>, budget: &Budget, retain: &Retain<'_>) -> Result<(), Error> {
    for pruned in prune_with(txn, budget, retain, None)? {
        states::delete(txn, pruned.epoch, &pruned.root)?;
    }
    Ok(())
}

/// A pruned snapshot whose parts are still stored ([`prune_rows`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pruned {
    epoch: u64,
    root: [u8; 32],
    /// The parts that are not deleted yet.
    parts: Range<u32>,
    /// The bytes that the states counter still has for them. 0 for a row that the counter did not have.
    charged: u64,
}

/// The pruned snapshots whose parts wait for their delete ([`drop_parts`]), oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrunedParts(VecDeque<Pruned>);

impl PrunedParts {
    /// How many parts wait.
    pub(crate) fn parts(&self) -> usize {
        self.0.iter().map(|pruned| pruned.parts.len()).sum()
    }

    /// The bytes that the states counter has for them when finality is at `finalized_epoch`. A snapshot
    /// at or below finality leaves the counter, as a row does.
    fn charged(&self, finalized_epoch: u64) -> u64 {
        let charged = self
            .0
            .iter()
            .filter(|pruned| pruned.epoch > finalized_epoch);
        charged.fold(0, |sum, pruned| sum.saturating_add(pruned.charged))
    }

    /// The snapshot is stored again in `txn`, so its parts are the ones of the new row, which has its
    /// own charge. Gives the queue without it, and takes its charge off the states counter of `budget`.
    /// `None`: it does not wait.
    pub(crate) fn stored_again(
        &self,
        txn: &RwTxn<'_>,
        budget: &Budget,
        (epoch, root): (u64, [u8; 32]),
    ) -> Result<Option<Self>, Error> {
        let is_it = |pruned: &Pruned| pruned.epoch == epoch && pruned.root == root;
        if !self.0.iter().any(is_it) {
            return Ok(None);
        }
        let held = self.0.iter().filter(|pruned| is_it(pruned));
        let held = held.fold(0u64, |sum, pruned| sum.saturating_add(pruned.charged));
        budget.release(txn, Kind::States, held, 0)?;
        let left = self.0.iter().filter(|pruned| !is_it(pruned));
        Ok(Some(Self(left.cloned().collect())))
    }

    /// Takes the snapshots that a prune gave, once it is committed, with its finalized epoch.
    pub(crate) fn add(&mut self, pruned: Vec<Pruned>, finalized_epoch: u64) {
        for waits in &mut self.0 {
            if waits.epoch <= finalized_epoch {
                waits.charged = 0;
            }
        }
        self.0.extend(pruned);
    }
}

/// [`prune`] that deletes the rows and leaves their parts. It returns each deleted row that has parts:
/// [`drop_parts`] deletes them after the commit of `txn`, some in each transaction. `waiting` has the
/// ones of the prunes before.
///
/// MDBX reads the first page of a part to delete it, and that page is mostly not in memory. A state
/// of a large network has many parts, so the import transaction does not delete them. If the process
/// stops before their delete, they are the parts of no snapshot, and the next start deletes them
/// ([`states::drop_orphans`]).
///
/// The states counter keeps the bytes of a charged row until its parts are deleted: they are on the
/// disk until then. The next prune sets the counter again, so the bytes that a stop left in it go.
///
/// # Errors
///
/// As [`prune`].
pub(crate) fn prune_rows(
    txn: &RwTxn<'_>,
    budget: &Budget,
    retain: &Retain<'_>,
    waiting: &PrunedParts,
) -> Result<Vec<Pruned>, Error> {
    prune_with(txn, budget, retain, Some(waiting))
}

/// [`prune_rows`]. Without `waiting` the caller deletes the parts in `txn`, and no charge stays for them.
fn prune_with(
    txn: &RwTxn<'_>,
    budget: &Budget,
    retain: &Retain<'_>,
    waiting: Option<&PrunedParts>,
) -> Result<Vec<Pruned>, Error> {
    let rows: Vec<Row> = states::rows(txn)?
        .into_iter()
        .map(|(epoch, root, len)| Row { epoch, root, len })
        .collect();
    let keep = kept_keys(&rows, retain);
    let floor = checkpoint_floor(&rows, retain);
    let mut in_parts = Vec::new();
    let mut target_bytes = waiting.map_or(0, |waiting| waiting.charged(retain.finalized_epoch));
    for row in &rows {
        if keep_row(row, retain, &keep, floor) {
            continue;
        }
        let parts = states::unlink(txn, row.epoch, &row.root)?.ok_or_else(corrupt)?;
        if parts == 0 {
            continue;
        }
        let holds = waiting.is_some() && charged_row(row, retain);
        let charged = if holds { row.len } else { 0 };
        target_bytes = target_bytes.saturating_add(charged);
        in_parts.push(Pruned {
            epoch: row.epoch,
            root: row.root,
            parts: 0..parts,
            charged,
        });
    }
    let mut target_items = 0u64;
    for row in &rows {
        if keep_row(row, retain, &keep, floor) && charged_row(row, retain) {
            target_bytes = target_bytes.saturating_add(row.len);
            target_items = target_items.saturating_add(1);
        }
    }
    settle(budget, txn, target_bytes, target_items)?;
    Ok(in_parts)
}

/// Sets the states counter of `budget` from the stored snapshots, with the rule of [`prune_rows`] for a
/// row above `finalized_epoch`, and with the charge of `waiting`. Whether it changed the counter.
///
/// A start calls it: the counter can have the bytes of parts that waited for their delete when the
/// process stopped, and the start deleted those parts. Without this the bytes stay until the next
/// prune, and a budget that refuses the next snapshot for them runs no prune.
///
/// # Errors
///
/// The env failed.
pub(crate) fn recount(
    txn: &RwTxn<'_>,
    budget: &Budget,
    (finalized_epoch, trusted): (u64, Option<(u64, [u8; 32])>),
    waiting: &PrunedParts,
) -> Result<bool, Error> {
    let retain = Retain {
        finalized_epoch,
        checkpoint_epoch: finalized_epoch,
        keep_newest: KEPT_EPOCHS,
        trusted,
        leaves: &[],
    };
    let (mut bytes, mut items) = (waiting.charged(finalized_epoch), 0u64);
    for (epoch, root, len) in states::rows(txn)? {
        if charged_row(&Row { epoch, root, len }, &retain) {
            bytes = bytes.saturating_add(len);
            items += 1;
        }
    }
    let before = stored(txn, Kind::States)?.unwrap_or_default();
    settle(budget, txn, bytes, items)?;
    Ok((before.bytes, before.items) != (bytes, items))
}

/// Deletes in `txn` at most `max` parts of the snapshots of `waiting`, oldest first, and gives the ones
/// that still wait. The states counter of `budget` loses the bytes of each deleted part that it has:
/// `budget` is the one of the prunes. A delete needs no room in a budget, so a full one does not stop it.
///
/// A snapshot that is stored again keeps its parts, and its new row has its charge. A part that is
/// already deleted (the delete of the parts of a failed import takes each part of no snapshot) is
/// passed over. In both cases the snapshot leaves `waiting` with the rest of its charge.
///
/// # Errors
///
/// The env failed. The caller then keeps `waiting`.
pub(crate) fn drop_parts(
    txn: &RwTxn<'_>,
    budget: Option<&Budget>,
    waiting: &PrunedParts,
    max: usize,
) -> Result<PrunedParts, Error> {
    let mut left = waiting.clone();
    let mut room = u32::try_from(max).unwrap_or(u32::MAX);
    while room > 0 {
        let Some(first) = left.0.front_mut() else {
            break;
        };
        let end = first.parts.start.saturating_add(room).min(first.parts.end);
        let range = first.parts.start..end;
        room -= end - first.parts.start;
        first.parts.start = end;
        let dropped = states::drop_parts(txn, first.epoch, &first.root, range)?;
        let release = match dropped {
            Some(bytes) if !first.parts.is_empty() => bytes.min(first.charged),
            _ => first.charged,
        };
        first.charged -= release;
        let done = dropped.is_none() || first.parts.is_empty();
        if done {
            left.0.pop_front();
        }
        if let Some(budget) = budget.filter(|_| release > 0) {
            budget.release(txn, Kind::States, release, 0)?;
        }
    }
    Ok(left)
}

/// One `states` row, without its value.
struct Row {
    epoch: u64,
    root: [u8; 32],
    len: u64,
}

fn hashed<E: EthSpec>(state: &mut BeaconState<E>) -> Result<[u8; 32], Error> {
    state
        .apply_updates()
        .map_err(|err| Error::State(err.to_string()))?;
    Ok(state.tree_hash_root().0)
}

/// The raw snappy of the SSZ of `state`, which is never whole in memory.
fn compress<E: EthSpec>(state: &BeaconState<E>) -> Result<Vec<u8>, Error> {
    let pieces = compress_in(state, usize::MAX)?;
    Ok(pieces.into_iter().next().unwrap_or_default())
}

/// The raw snappy of each piece of `part_len` bytes of the SSZ of `state`.
fn compress_in<E: EthSpec>(state: &BeaconState<E>, part_len: usize) -> Result<Vec<Vec<u8>>, Error> {
    let snappy = |err: std::io::Error| Error::Snappy(err.to_string());
    let mut out = Pieces::new(state.ssz_bytes_len(), part_len).map_err(snappy)?;
    write_state(state, &AtomicBool::new(false), &mut out).map_err(snappy)?;
    out.finish().map_err(snappy)
}

fn kept_keys(rows: &[Row], retain: &Retain<'_>) -> HashSet<(u64, [u8; 32])> {
    let mut keep = HashSet::new();
    let keep_n = usize::try_from(retain.keep_newest).unwrap_or(usize::MAX);
    for index in ranked_leaf_indices(retain).into_iter().take(KEPT_LEAVES) {
        let leaf = &retain.leaves[index];
        let on_chain: HashSet<(u64, [u8; 32])> = leaf.iter().copied().collect();
        let mut matched: Vec<&Row> = rows
            .iter()
            .filter(|row| {
                row.epoch > retain.finalized_epoch && on_chain.contains(&(row.epoch, row.root))
            })
            .collect();
        matched.sort_unstable_by(|a, b| b.epoch.cmp(&a.epoch).then(b.root.cmp(&a.root)));
        for row in matched.into_iter().take(keep_n) {
            keep.insert((row.epoch, row.root));
        }
    }
    keep
}

fn ranked_leaf_indices(retain: &Retain<'_>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..retain.leaves.len()).collect();
    order.sort_unstable_by(|&left, &right| {
        let tip = |index: usize| {
            retain.leaves[index]
                .iter()
                .map(|(epoch, _)| *epoch)
                .max()
                .unwrap_or(0)
        };
        tip(right).cmp(&tip(left)).then(left.cmp(&right))
    });
    order
}

/// Newest stored epoch at or before the checkpoint block, if any row is that old.
fn checkpoint_floor(rows: &[Row], retain: &Retain<'_>) -> Option<u64> {
    let at_or_before = retain.checkpoint_epoch.min(retain.finalized_epoch);
    rows.iter()
        .map(|row| row.epoch)
        .filter(|epoch| *epoch <= at_or_before)
        .max()
}

fn keep_row(
    row: &Row,
    retain: &Retain<'_>,
    keep: &HashSet<(u64, [u8; 32])>,
    floor: Option<u64>,
) -> bool {
    row.epoch == retain.finalized_epoch
        || floor.is_some_and(|epoch| row.epoch == epoch)
        || keep.contains(&(row.epoch, row.root))
        || is_trusted(row, retain)
}

fn charged_row(row: &Row, retain: &Retain<'_>) -> bool {
    row.epoch > retain.finalized_epoch && !is_trusted(row, retain)
}

fn is_trusted(row: &Row, retain: &Retain<'_>) -> bool {
    retain
        .trusted
        .is_some_and(|(epoch, root)| row.epoch == epoch && row.root == root)
}

fn settle(budget: &Budget, txn: &RwTxn<'_>, bytes: u64, items: u64) -> Result<(), Error> {
    let current = stored(txn, Kind::States)?.unwrap_or_default();
    move_count(budget, txn, current.bytes, bytes, true)?;
    let current = stored(txn, Kind::States)?.unwrap_or_default();
    move_count(budget, txn, current.items, items, false)
}

fn move_count(
    budget: &Budget,
    txn: &RwTxn<'_>,
    have: u64,
    want: u64,
    bytes: bool,
) -> Result<(), Error> {
    if have == want {
        return Ok(());
    }
    let delta = have.abs_diff(want);
    let (byte_delta, item_delta) = if bytes { (delta, 0) } else { (0, delta) };
    if have > want {
        budget.release(txn, Kind::States, byte_delta, item_delta)?;
    } else {
        budget.charge(txn, Kind::States, byte_delta, item_delta)?;
    }
    Ok(())
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).expect("a stored length fits in u64")
}

fn db(err: libmdbx::Error) -> Error {
    Error::Store(err.into())
}

fn corrupt() -> Error {
    Error::Store(store_schema::Error::Corrupt { table: STATES })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use libmdbx::WriteFlags;
    use network_config::ChainConfig;
    use ssz::Encode;
    use state_transition::testing::{genesis_state, registry_state, signed_block};
    use state_transition::Preset;
    use store_schema::budget::stored;
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::{
        decode_epoch_state_key, decode_state_part_key, epoch_state_key, state_part_key,
    };
    use store_schema::stamp::Stamp;
    use store_schema::tables::{STATES, STATE_PARTS};
    use store_schema::txn::{self, Update};
    use store_schema::{blocks, env::WriterEnv};
    use tree_hash::TreeHash;

    use super::*;
    use crate::core::{ChainCore, GossipMetrics};
    use crate::import::store::{EpochSnap, ImportStore, StoreError};
    use crate::persist::budget::{Branch, Budget, Caps, Kind, Usage};
    use crate::persist::durable::{BaseFiles, Checkpoint, FileSet};
    use crate::persist::verdict_frame::{
        apply_block, arm_at, bind_anchor_bid, chained, child, clock_at, clock_of, drive_and,
        gloas_at_genesis, produce, restart, Drive, Errors, BALANCE, GENESIS_TIME, PART, VALIDATORS,
    };
    use crate::testing::{self, Spec};
    use crate::verify::pubkey_feed::test_state::state_with_builders;
    use consensus_types::primitives::Root;
    use consensus_types::{EthSpec, Mainnet, Minimal};

    #[test]
    fn kept_epochs_match_the_disk_budget() {
        assert_eq!(KEPT_EPOCHS, 3);
    }

    #[test]
    fn first_block_of_an_epoch_is_the_one_that_crosses_it() {
        let spe = 8;
        assert_eq!(opens_epoch(Some(7), 8, spe), Some(1));
        assert_eq!(opens_epoch(Some(8), 9, spe), None);
        assert_eq!(opens_epoch(None, 8, spe), Some(1));
        assert_eq!(opens_epoch(Some(0), 24, spe), Some(3));
        assert_eq!(opens_epoch(Some(0), 0, spe), None);
    }

    #[test]
    fn atomic_with_import() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let schedule = testing::schedule();
        let (_, ssz, root) = testing::gloas_block(40, &[]);
        let mut state = state_at(5);

        let txn = txn::begin(&env).unwrap();
        blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        let _outcome = write(&txn, 5, &mut state, Branch::Canonical, &budget).unwrap();
        drop(txn);
        assert!(stored_block(&env, &root).is_none());
        assert!(state_rows(&env).is_empty());
        let seen = env.begin_ro_txn().unwrap();
        budget.load(&seen).unwrap();
        drop(seen);
        assert_eq!(budget.used(Kind::States), Usage::default());

        let mut state = state_at(5);
        let txn = txn::begin(&env).unwrap();
        let (slot, stored_root) = blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        assert_eq!(stored_root, root);
        let outcome = write(&txn, 5, &mut state, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root,
            bytes,
            charged: true,
        } = outcome
        else {
            panic!("unlimited budget ignored the snapshot");
        };
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(slot, 40);
        assert_eq!(stored_block(&env, &root).as_deref(), Some(ssz.as_slice()));
        let rows = state_rows(&env);
        assert_eq!(rows, vec![(5, state_root, bytes)]);
        let raw = snap::raw::Decoder::new()
            .decompress_vec(&value_at(&env, 5))
            .unwrap();
        assert_eq!(raw, state.as_ssz_bytes());

        let files = FileSet::open(dir.path()).unwrap().0;
        let mut store = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let (opening, _, _) = testing::gloas_block(16, &[]);
        let mut post = state_at(2);
        store
            .write_block_with(
                &opening,
                opening.message.tree_hash_root(),
                &[],
                Some(snap_of(&mut post, Some(8), &budget, 0)),
            )
            .unwrap();
        assert!(stored_block(&env, &opening.message.tree_hash_root().0).is_some());
        assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));

        let (later, _, _) = testing::gloas_block(17, &[]);
        let mut post = state_at(3);
        store
            .write_block_with(
                &later,
                later.message.tree_hash_root(),
                &[],
                Some(snap_of(&mut post, Some(16), &budget, 0)),
            )
            .unwrap();
        assert!(stored_block(&env, &later.message.tree_hash_root().0).is_some());
        assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));

        #[cfg(feature = "test-hooks")]
        {
            let files = FileSet::open(dir.path()).unwrap().0;
            let seen = Arc::clone(&env);
            let account = Arc::clone(&budget);
            let (blocked, _, _) = testing::gloas_block(48, &[]);
            let blocked_root = blocked.message.tree_hash_root().0;
            // The hook runs after the snapshot charge and before the block commit. The mirror
            // is ahead of a new read while that charge is still uncommitted, so a snapshot
            // written in a later transaction never gets here.
            let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule())
                .unwrap()
                .with_before_commit(move || {
                    let mirror = account.used(Kind::States);
                    let disk = counter(&seen);
                    assert!(
                        mirror.items > disk.items,
                        "snapshot charge is not in the block transaction"
                    );
                    assert!(stored_block(&seen, &blocked_root).is_none());
                    true
                });
            let mut post = state_at(6);
            let error = store
                .write_block_with(
                    &blocked,
                    blocked.message.tree_hash_root(),
                    &[],
                    Some(snap_of(&mut post, Some(8), &budget, 0)),
                )
                .unwrap_err();
            assert!(matches!(
                error.error,
                crate::import::store::StoreError::Stopped
            ));
            // The state is one piece: the import committed no part before.
            assert!(error.parts.is_none());
            assert!(stored_block(&env, &blocked_root).is_none());
            assert!(state_rows(&env).iter().all(|row| row.0 != 6));
            assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));
            assert_eq!(budget.used(Kind::States), counter(&env));
        }
    }

    /// A live branch whose newest snapshot is older than the newest 2 stored epochs
    /// keeps that snapshot when finality advances.
    #[test]
    fn a_minority_branch_below_the_top_two_epochs_keeps_its_snapshot() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=6, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut minority = state_at(40);
        let minority = write(&txn, 4, &mut minority, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: minority_root,
            charged: true,
            ..
        } = minority
        else {
            panic!("the minority snapshot was refused");
        };
        let canonical = chain_of(&written);
        let minority_chain = vec![(4, minority_root)];
        let leaves = [canonical, minority_chain];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 3,
                checkpoint_epoch: 3,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert!(
            rows.iter().any(|row| row.0 == 4 && row.1 == minority_root),
            "the minority snapshot of epoch 4 is gone: {rows:?}"
        );
        assert!(rows.iter().any(|row| row.0 == 3 && row.1 == written[3].1));
        assert!(rows.iter().any(|row| row.0 == 5 && row.1 == written[5].1));
        assert!(rows.iter().any(|row| row.0 == 6 && row.1 == written[6].1));
        assert!(rows.iter().any(|row| row.0 == 4 && row.1 == written[4].1));
        let charged: Vec<_> = rows.iter().filter(|row| row.0 > 3).copied().collect();
        let bytes = charged.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: charged.len() as u64
            }
        );
    }

    /// A branch that is not a fork-choice leaf loses its snapshots. The live leaf keeps its own.
    #[test]
    fn a_dead_branch_loses_its_snapshots() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut dead = state_at(41);
        let dead = write(&txn, 4, &mut dead, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: dead_root,
            charged: true,
            ..
        } = dead
        else {
            panic!("the dead-branch snapshot was refused");
        };
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert!(
            rows.iter().all(|row| row.1 != dead_root),
            "the dead branch snapshot stays: {rows:?}"
        );
        assert!(rows.iter().any(|row| row.0 == 4 && row.1 == written[4].1));
        assert!(rows.iter().any(|row| row.0 == 5 && row.1 == written[5].1));
        let charged: Vec<_> = rows.iter().filter(|row| row.0 > 2).copied().collect();
        let bytes = charged.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: charged.len() as u64
            }
        );
    }

    /// More leaves than [`KEPT_LEAVES`] keep snapshots only for the leaves with the newest tip.
    #[test]
    fn many_leaves_keep_only_the_newest_tips() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let txn = txn::begin(&env).unwrap();
        let mut leaves = Vec::new();
        let mut roots = Vec::new();
        for tip in 1..=(KEPT_LEAVES as u64 + 1) {
            let mut state = state_at(tip + 50);
            let outcome = write(&txn, tip, &mut state, Branch::Side, &budget).unwrap();
            let Outcome::Stored {
                state_root,
                charged: true,
                ..
            } = outcome
            else {
                panic!("leaf {tip} was refused");
            };
            leaves.push(vec![(tip, state_root)]);
            roots.push((tip, state_root));
        }
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 0,
                checkpoint_epoch: 0,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        let oldest = roots[0];
        assert!(
            rows.iter().all(|row| row.1 != oldest.1),
            "the oldest leaf stays: {rows:?}"
        );
        assert_eq!(rows.len(), KEPT_LEAVES);
        for (tip, root) in roots.iter().skip(1) {
            assert!(
                rows.iter().any(|row| row.0 == *tip && row.1 == *root),
                "leaf {tip} is gone"
            );
        }
        let bytes = rows.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: KEPT_LEAVES as u64
            }
        );
    }

    /// Two leaves share a parent. Each chain has the shared ancestor and its own tip.
    #[test]
    fn leaf_chains_walk_each_tip() {
        let parent = [1u8; 32];
        let left = [2u8; 32];
        let right = [3u8; 32];
        let chains = leaf_chains(
            [
                (parent, [0u8; 32], 8, [11u8; 32]),
                (left, parent, 16, [12u8; 32]),
                (right, parent, 16, [13u8; 32]),
            ],
            8,
            0,
            KEPT_EPOCHS,
        );
        assert_eq!(chains.len(), 2);
        assert!(chains
            .iter()
            .any(|chain| chain == &vec![(2, [12u8; 32]), (1, [11u8; 32])]));
        assert!(chains
            .iter()
            .any(|chain| chain == &vec![(2, [13u8; 32]), (1, [11u8; 32])]));
    }

    /// More leaves than [`KEPT_LEAVES`] produce at most [`KEPT_LEAVES`] chains.
    #[test]
    fn leaf_chains_return_at_most_the_kept_leaves() {
        let mut blocks = Vec::new();
        for tip in 1..=(KEPT_LEAVES as u64 + 3) {
            let root = [u8::try_from(tip).unwrap(); 32];
            blocks.push((root, [0u8; 32], tip * 8, root));
        }
        let chains = leaf_chains(blocks, 8, 0, KEPT_EPOCHS);
        assert_eq!(chains.len(), KEPT_LEAVES);
    }

    /// A walk records only the newest kept snapshots of the leaf.
    #[test]
    fn a_leaf_walk_stops_after_the_kept_snapshots() {
        let mut blocks = Vec::new();
        let mut parent = [0u8; 32];
        for epoch in 1..=6u64 {
            let root = [u8::try_from(epoch).unwrap(); 32];
            blocks.push((root, parent, epoch * 8, root));
            parent = root;
        }
        LEAF_WALKS.store(0, Ordering::Relaxed);
        let chains = leaf_chains(blocks, 8, 0, KEPT_EPOCHS);
        assert_eq!(chains.len(), 1);
        assert!(
            chains[0].len() <= 3,
            "the walk recorded {} blocks",
            chains[0].len()
        );
        assert!(
            LEAF_WALKS.load(Ordering::Relaxed) <= 3,
            "the walk took {} parent steps",
            LEAF_WALKS.load(Ordering::Relaxed)
        );
    }

    /// A walk stops when it reaches `finalized_epoch`.
    #[test]
    fn a_leaf_walk_stops_at_the_finalized_epoch() {
        let mut blocks = Vec::new();
        let mut parent = [0u8; 32];
        for epoch in 1..=6u64 {
            let root = [u8::try_from(epoch).unwrap(); 32];
            blocks.push((root, parent, epoch * 8, root));
            parent = root;
        }
        let chains = leaf_chains(blocks, 8, 4, KEPT_EPOCHS);
        assert_eq!(chains.len(), 1);
        assert!(
            chains[0].iter().all(|(epoch, _)| *epoch > 4),
            "the walk recorded a finalized epoch: {:?}",
            chains[0]
        );
        assert_eq!(chains[0].len(), 2);
    }

    #[test]
    fn retention() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        // The rows above were committed. Prune them in the transaction that records finality.
        for (epoch, root) in written.iter().map(|(epoch, root, _)| (*epoch, *root)) {
            let mut state = state_at(epoch);
            match write(&txn, epoch, &mut state, Branch::Canonical, &budget).unwrap() {
                Outcome::Stored {
                    state_root,
                    charged: false,
                    ..
                } => assert_eq!(state_root, root),
                other => panic!("re-write charged or ignored: {other:?}"),
            }
        }
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let kept: Vec<_> = written
            .iter()
            .filter(|row| row.0 >= 2)
            .map(|row| (row.0, row.1, row.2))
            .collect();
        assert_eq!(state_rows(&env), kept);
        assert_eq!(epochs_of(&kept), set_of(&[2, 3, 4]));
        assert_eq!(kept.len(), 3);
        // The finalized epoch stays stored and leaves the counter.
        let bytes = kept.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });

        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut side = state_at(11);
        let side = write(&txn, 1, &mut side, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: side_root,
            charged: true,
            ..
        } = side
        else {
            panic!("side snapshot was refused");
        };
        let mut extra = state_at(40);
        let extra = write(&txn, 4, &mut extra, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root: extra_root,
            bytes: extra_bytes,
            charged: true,
        } = extra
        else {
            panic!("second head of epoch 4 was refused");
        };
        let mut trusted_state = state_at(99);
        let trusted = write(&txn, 0, &mut trusted_state, Branch::Finalized, &budget).unwrap();
        let Outcome::Stored {
            state_root: trusted_root,
            charged: false,
            ..
        } = trusted
        else {
            panic!("trusted snapshot was refused");
        };
        assert_ne!(trusted_root, written[0].1);
        let canonical = chain_of(&written);
        let extra_chain = {
            let mut chain = chain_of(&written);
            chain.pop();
            chain.push((4, extra_root));
            chain
        };
        let leaves = [canonical, extra_chain];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: Some((0, trusted_root)),
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[0, 2, 3, 4]));
        assert_eq!(
            rows.iter()
                .filter(|row| row.0 == 0)
                .collect::<Vec<_>>()
                .len(),
            1
        );
        assert!(rows.iter().any(|row| row.0 == 0 && row.1 == trusted_root));
        assert!(rows.iter().all(|row| row.1 != written[0].1));
        assert!(rows.iter().all(|row| row.1 != side_root));
        assert_eq!(rows.iter().filter(|row| row.0 == 4).count(), 2);
        assert!(rows.iter().any(|row| row.1 == extra_root));
        // Epoch 2 stays stored and is no longer charged. Epochs 3 and 4 (two heads) are.
        let bytes = written
            .iter()
            .filter(|row| row.0 > 2)
            .map(|row| row.2)
            .sum::<u64>()
            + extra_bytes;
        assert_eq!(counter(&env), Usage { bytes, items: 3 });
    }

    /// Epoch 2 is finalized, but its boundary slot was missed: the checkpoint block is in epoch 1,
    /// and the epoch-2 row is a later unfinalized block. Prune keeps epoch 1.
    #[test]
    fn missed_boundary_keeps_the_checkpoint_block() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=4, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[1, 2, 3, 4]));
        assert!(rows.iter().any(|row| row.0 == 1 && row.1 == written[1].1));
        let bytes = rows.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });
    }

    /// Epoch 2 is finalized and has no imported block, so it has no snapshot. The checkpoint
    /// block is the last block of epoch 1, and that snapshot stays.
    #[test]
    fn empty_finalized_epoch_keeps_the_checkpoint_block() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, [0, 1, 3, 4].into_iter(), Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[1, 3, 4]));
        assert!(rows.iter().any(|row| row.0 == 1 && row.1 == written[1].1));
        let bytes = rows.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });
    }

    /// Finality stays at epoch 0. Each stored snapshot still prunes the leaf to its newest 3.
    #[test]
    fn a_stall_prunes_to_the_newest_two_snapshots_of_the_leaf() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let files = FileSet::open(dir.path()).unwrap().0;
        let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule()).unwrap();
        let mut chain = Vec::new();
        for epoch in 1..=4u64 {
            let slot = epoch * Spec::slots_per_epoch();
            let (block, _, _) = testing::gloas_block(slot, &[]);
            let mut post = state_at(epoch);
            let state_root = hashed(&mut post).unwrap();
            chain.push((epoch, state_root));
            store
                .write_block_with(
                    &block,
                    block.message.tree_hash_root(),
                    &[],
                    Some(EpochSnap {
                        state: &mut post,
                        parent_slot: Some(slot - Spec::slots_per_epoch()),
                        slots_per_epoch: Spec::slots_per_epoch(),
                        branch: Branch::Canonical,
                        budget: &budget,
                        finalized_epoch: 0,
                        checkpoint_epoch: 0,
                        fc: None,
                        trusted: None,
                        envelopes: None,
                        leaves: vec![chain.clone()],
                    }),
                )
                .unwrap();
        }
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[2, 3, 4]));
        let bytes = rows.iter().map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 3 });
    }

    #[test]
    fn budget_refuses_new_branch() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let mut canonical = state_at(1);
        let mut side = state_at(2);
        let mut later = state_at(3);
        super::hashed(&mut canonical).unwrap();
        super::hashed(&mut side).unwrap();
        super::hashed(&mut later).unwrap();
        let first_len = super::len_u64(super::compress(&canonical).unwrap().len());
        let later_len = super::len_u64(super::compress(&later).unwrap().len());
        assert!(first_len > 0 && later_len > 0);
        let mut caps = Caps::unlimited();
        caps.aggregate = first_len;
        caps.bytes[Kind::States as usize] = Some(first_len);
        let extra = later_len.saturating_mul(100).div_ceil(first_len);
        caps.headroom_percent = extra.max(100);
        assert!(first_len + later_len <= caps.canonical_limit());
        let budget = Budget::new(caps);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        budget.on_transition(Box::new(move |reached, kind, branch| {
            log.lock().unwrap().push((reached, kind, branch));
        }));

        let txn = txn::begin(&env).unwrap();
        let first = write(&txn, 1, &mut canonical, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            charged: true,
            bytes,
            ..
        } = first
        else {
            panic!("the first snapshot was refused");
        };
        assert_eq!(bytes, first_len);
        let again = write(&txn, 1, &mut canonical, Branch::Canonical, &budget).unwrap();
        assert!(matches!(again, Outcome::Stored { charged: false, .. }));
        assert_eq!(
            stored(&txn, Kind::States).unwrap(),
            Some(Usage {
                bytes: first_len,
                items: 1
            })
        );
        txn::commit(txn, Update::Carry).unwrap();
        assert!(!budget.reached());
        assert!(seen.lock().unwrap().is_empty());

        let schedule = testing::schedule();
        let (_, ssz, block_root) = testing::gloas_block(16, &[]);
        let txn = txn::begin(&env).unwrap();
        blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        let refused = write(&txn, 2, &mut side, Branch::Side, &budget).unwrap();
        assert!(matches!(refused, Outcome::Ignored { .. }));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(
            stored_block(&env, &block_root).as_deref(),
            Some(ssz.as_slice())
        );
        assert!(!state_rows(&env).iter().any(|row| row.0 == 2));
        assert_eq!(budget.refusals(Kind::States, Branch::Side), 1);
        assert_eq!(budget.refusals(Kind::States, Branch::Canonical), 0);
        assert!(budget.reached());
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[(true, Kind::States, Branch::Side)]
        );
        assert_eq!(
            counter(&env),
            Usage {
                bytes: first_len,
                items: 1
            }
        );

        let txn = txn::begin(&env).unwrap();
        let admitted = write(&txn, 3, &mut later, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            charged: true,
            bytes: later_bytes,
            ..
        } = admitted
        else {
            panic!("canonical snapshot was refused inside headroom");
        };
        assert_eq!(later_bytes, later_len);
        txn::commit(txn, Update::Carry).unwrap();
        assert!(state_rows(&env).iter().any(|row| row.0 == 3));
        assert_eq!(
            counter(&env),
            Usage {
                bytes: first_len + later_len,
                items: 2
            }
        );
        assert!(counter(&env).bytes > caps.aggregate);
        assert_eq!(budget.refusals(Kind::States, Branch::Canonical), 0);
    }

    #[test]
    fn a_stored_state_decodes_to_its_key() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let written = write_epochs(
            &env,
            &Budget::new(Caps::unlimited()),
            1..4,
            Branch::Canonical,
        );
        for (epoch, root, _) in written {
            let state = decode::<Spec>(&root, &value_at(&env, epoch)).unwrap();
            assert_eq!(state.genesis_time, epoch);
            let again = BeaconState::<Spec>::from_ssz_bytes(&state.as_ssz_bytes()).unwrap();
            assert_eq!(again.tree_hash_root().0, root);
        }
    }

    #[test]
    fn a_corrupt_row_is_refused() {
        let mut state = state_at(1);
        let root = hashed(&mut state).unwrap();
        let value = compress(&state).unwrap();
        assert!(decode::<Spec>(&root, &value).is_ok());

        let other = [7u8; 32];
        assert_eq!(
            decode::<Spec>(&other, &value).err(),
            Some(DecodeError::Root {
                computed: root,
                stored: other
            })
        );
        let ssz = state.as_ssz_bytes();
        let short = snap::raw::Encoder::new()
            .compress_vec(&ssz[..ssz.len() - 1])
            .unwrap();
        assert!(matches!(
            decode::<Spec>(&root, &short),
            Err(DecodeError::Ssz(_))
        ));
        assert!(matches!(
            decode::<Spec>(&root, &value[..value.len() - 1]),
            Err(DecodeError::Snappy(_))
        ));
        assert!(matches!(
            decode::<Spec>(&root, &[]),
            Err(DecodeError::Snappy(_))
        ));
    }

    /// The densest snappy block passes the length check. One byte more than a value can hold does
    /// not, and neither does the 4 GiB that 5 bytes can declare.
    #[test]
    fn the_declared_length_is_bounded_by_the_compressed_length() {
        let zeros = snap::raw::Encoder::new()
            .compress_vec(&vec![0u8; 1 << 20])
            .unwrap();
        assert!((1 << 20) / zeros.len() >= 20, "{}", zeros.len());
        assert!(matches!(
            decode::<Spec>(&[0; 32], &zeros),
            Err(DecodeError::Ssz(_) | DecodeError::Root { .. })
        ));

        let huge = [0xff, 0xff, 0xff, 0xff, 0x0f];
        assert_eq!(
            decode::<Spec>(&[0; 32], &huge).unwrap_err(),
            DecodeError::TooLong {
                declared: u32::MAX as usize,
                limit: 5 * MAX_SNAPPY_RATIO
            }
        );
        // One varint byte: 23 from one byte, then 22.
        assert_eq!(
            decode::<Spec>(&[0; 32], &[23]).unwrap_err(),
            DecodeError::TooLong {
                declared: 23,
                limit: 22
            }
        );
        assert!(matches!(
            decode::<Spec>(&[0; 32], &[22]),
            Err(DecodeError::Snappy(_))
        ));
    }

    #[test]
    fn stored_hash_follows_apply_updates() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut state = state_at(1);
        {
            let pending = state.clone();
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                let _ = pending.tree_hash_root();
            }))
            .is_err();
            assert!(panicked, "the fixture has no pending milhouse update");
        }
        let mut twin = state.clone();
        twin.apply_updates().unwrap();
        let expected = twin.tree_hash_root().0;
        let txn = txn::begin(&env).unwrap();
        let outcome = write(&txn, 1, &mut state, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root, bytes, ..
        } = outcome
        else {
            panic!("snapshot was refused");
        };
        assert_eq!(state_root, expected);
        assert_eq!(state.tree_hash_root().0, expected);
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(state_rows(&env), vec![(1, expected, bytes)]);
    }

    /// A kill at a random slot, before or after the commit of the next import, over random empty
    /// slots. The restart has the head, and the head state, of the last committed import.
    #[test]
    fn replay_to_head() {
        let (mut cuts, mut early, mut empty_boundaries) = (0, 0, 0);
        for seed in 1..=24u64 {
            let mut rng = Lcg(seed);
            let last = 1 + rng.below(26);
            let mut slots: Vec<u64> = (1..=last)
                .filter(|slot| *slot == last || rng.below(4) != 0)
                .collect();
            // The checkpoint block of epoch 1, and the first block of epoch 2 finalizes it. Half of
            // the time slot 8 is empty, so that block is of epoch 0.
            if rng.below(2) == 0 && last != 8 {
                slots.retain(|slot| *slot != 8);
            }
            let finalize = slots
                .iter()
                .find(|slot| **slot >= 16)
                .zip(slots.iter().rfind(|slot| **slot <= 8))
                .map(|(after, at)| (*after, *at));
            empty_boundaries += u64::from(finalize.is_some_and(|(_, at)| at < 8));
            early += u64::from(last < 8);
            let cut_next = cfg!(feature = "test-hooks") && rng.below(2) == 0;
            cuts += u64::from(cut_next);
            let mut at_kill = None;
            let chain = drive_and(
                Drive {
                    slots: &slots,
                    skip_last: !cut_next,
                    optimistic: false,
                    chain: true,
                    finalize,
                },
                |core, millis, _| {
                    at_kill = Some(head_state(core));
                    if cut_next {
                        let config = clock_at(millis, last + 1);
                        let (block, post) = child(core, last + 1, last, &config);
                        core.fail_before_commit(|| true);
                        core.import_prepared_for_test(&block, &post, last, None)
                            .unwrap_err();
                    }
                },
            );
            let restored = restart(&chain);
            assert_eq!(
                Some(head_state(&restored)),
                at_kill,
                "seed {seed}, slots {slots:?}, cut_next {cut_next}"
            );
            let stats = restored.restore_stats();
            let newest = (last / Spec::slots_per_epoch()).checked_sub(1);
            assert_eq!(stats.snapshot_epoch, newest, "seed {seed}");
            let state = restored.fork_choice_store().anchor_root();
            assert!(restored.fork_choice_store().block_state(state).is_some());
            assert_eq!(stats.replayed_to_slot, Some(last), "seed {seed}");
            assert_eq!(stats.fallbacks, 0, "seed {seed}");
        }
        assert!(
            !cfg!(feature = "test-hooks") || (1..24).contains(&cuts),
            "{cuts} of 24 kills cut an import"
        );
        assert!(
            early > 0 && empty_boundaries > 0,
            "{early} early, {empty_boundaries} empty"
        );
    }

    /// The flipped byte leaves a row that decompresses and decodes, so only its root shows it.
    #[test]
    fn corrupt_falls_back() {
        let slots: Vec<u64> = (1..=20).collect();
        let mut live = None;
        let chain = drive_and(chained(&slots, true, None), |core, _, _| {
            live = Some(head_state(core));
        });
        let intact = restart(&chain).restore_stats();
        assert_eq!(intact.snapshot_epoch, Some(1));
        assert_eq!((intact.fallbacks, intact.corrupt_states), (0, 0));
        flip_a_quiet_byte(&chain.env, 2);

        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!(stats.snapshot_epoch, Some(0));
        assert_eq!((stats.fallbacks, stats.corrupt_states), (1, 1));
        assert_eq!(stats.replayed_from_slot, Some(9));
        assert_eq!(stats.replayed_to_slot, Some(20));
        assert_eq!(Some(head_state(&restored)), live);
    }

    /// The start reads the state of slot 16 from its parts, and replays the blocks after it.
    #[test]
    fn a_replay_starts_on_a_state_in_parts() {
        let slots: Vec<u64> = (1..=20).collect();
        let mut live = None;
        let chain = drive_and(chained(&slots, true, None), |core, _, _| {
            live = Some(head_state(core));
        });
        assert!(parts_at(&chain.env, 2).1.len() > 1);
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!((stats.fallbacks, stats.corrupt_states), (0, 0));
        assert_eq!(stats.replayed_from_slot, Some(17));
        assert_eq!(stats.replayed_to_slot, Some(20));
        assert_eq!(Some(head_state(&restored)), live);
    }

    /// A row whose last part is not there is a corrupt state, as one with a flipped byte is.
    #[test]
    fn a_missing_part_falls_back() {
        let slots: Vec<u64> = (1..=20).collect();
        let chain = drive_and(chained(&slots, true, None), |_, _, _| ());
        let (root, parts) = parts_at(&chain.env, 2);
        let txn = txn::begin(&chain.env).unwrap();
        let table = txn.open_table(Some(STATE_PARTS)).unwrap();
        let last = state_part_key(2, &root, parts.len() as u32 - 1);
        assert!(txn.del(&table, last, None).unwrap());
        txn::commit(txn, Update::Carry).unwrap();

        let stats = restart(&chain).restore_stats();
        assert_eq!(stats.snapshot_epoch, Some(0));
        assert_eq!((stats.fallbacks, stats.corrupt_states), (1, 1));
        assert_eq!(stats.replayed_to_slot, Some(20));
    }

    /// A kill after some parts of the next snapshot, or after all of them, and before the transaction of
    /// their import. No reader sees a snapshot, the restart is the one of a store without the parts, and it
    /// deletes them. The import then runs again.
    #[test]
    fn a_kill_before_the_import_leaves_no_snapshot() {
        let slots: Vec<u64> = (1..=15).collect();
        for all in [false, true] {
            let mut next = None;
            let chain = drive_and(chained(&slots, false, None), |core, millis, _| {
                let config = clock_at(millis, 16);
                next = Some((child(core, 16, 15, &config), head_state(core)));
            });
            let ((block, mut post), live) = next.unwrap();
            let (rows, kept) = (state_rows(&chain.env), stored_parts(&chain.env));
            let budget = Budget::new(Caps::unlimited());
            let root = hashed(&mut post).unwrap();
            if all {
                let branch = Branch::Canonical;
                let ready = prepare(&chain.env, 2, &mut post, branch, &budget, PART, |_| ());
                assert!(matches!(ready.unwrap().value, Value::Parts(_)));
            } else {
                let parts = compress_in(&post, PART).unwrap();
                let txn = txn::begin(&chain.env).unwrap();
                states::put_part(&txn, 2, &root, 0, &parts[0]).unwrap();
                txn::commit(txn, Update::Carry).unwrap();
            }
            assert!(stored_parts(&chain.env) > kept);
            assert_eq!(state_rows(&chain.env), rows);
            let seen = states::len(&chain.env.begin_ro_txn().unwrap(), 2, &root);
            assert_eq!(seen.unwrap(), None);

            let mut restored = arm_at(&chain, 16).unwrap();
            assert_eq!(head_state(&restored), live);
            let stats = restored.restore_stats();
            assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(0), 0));
            assert_eq!(stored_parts(&chain.env), kept, "all parts: {all}");
            assert_eq!(state_rows(&chain.env), rows);

            restored
                .import_prepared_for_test(&block, &post, 15, None)
                .unwrap();
            let (stored, parts) = parts_at(&chain.env, 2);
            assert_eq!(stored, root.to_owned());
            assert_eq!(decode_on::<Spec>(&root, &parts, None).unwrap(), post);
        }
    }

    /// The parts are committed before the import transaction and are no snapshot there. When that
    /// transaction stops, they go.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_import_transaction_has_no_part_of_the_state() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let files = FileSet::open(dir.path()).unwrap().0;
        let (seen, stop) = (Arc::clone(&env), Arc::new(AtomicBool::new(true)));
        let stopped = Arc::clone(&stop);
        let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule())
            .unwrap()
            .with_state_part_len(PART)
            .with_before_commit(move || {
                assert!(stored_parts(&seen) > 1, "the parts wait for the import");
                assert!(state_rows(&seen).is_empty());
                stopped.load(Ordering::Relaxed)
            });
        let (block, _, root) = testing::gloas_block(16, &[]);
        let mut post = state_at(2);
        let mut write = || {
            let snap = snap_of(&mut post, Some(8), &budget, 0);
            store.write_block_with(&block, Root::from(root), &[], Some(snap))
        };
        let failed = write().unwrap_err();
        assert!(stored_block(&env, &root).is_none());
        assert_eq!((stored_parts(&env), state_rows(&env).len()), (0, 0));
        assert_eq!(budget.used(Kind::States), counter(&env));
        // The failure tells its part commits, and the time of their delete.
        let wasted = failed.parts.expect("the import committed parts");
        assert!(wasted.delete.is_some());

        stop.store(false, Ordering::Relaxed);
        let times = write().unwrap();
        assert_eq!(wasted.commits, times.state_parts.len());
        assert!(stored_block(&env, &root).is_some());
        assert_eq!(times.state_parts.len(), stored_parts(&env));
        let (state_root, parts) = parts_at(&env, 2);
        assert_eq!(times.state_parts.len(), parts.len());
        assert_eq!(decode_on::<Spec>(&state_root, &parts, None).unwrap(), post);
        // The bytes of the parts, and not the ones of the row, are charged.
        let bytes = parts.iter().map(|part| len_u64(part.len())).sum();
        assert_eq!(state_rows(&env), [(2, state_root, bytes)]);
        assert_eq!(counter(&env), Usage { bytes, items: 1 });
    }

    /// The core counts an import that fails after its parts: the import, its part commits, and one time of
    /// their delete. The imports that pass, with parts or without, count nothing there, and the failed one
    /// is no sample of a part commit.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_core_counts_an_import_that_fails_after_its_parts() {
        let slots: Vec<u64> = (1..=15).collect();
        let chain = drive_and(chained(&slots, false, None), |core, millis, _| {
            let metrics = core.gossip_metrics_for_test().clone();
            assert_eq!(metrics.failed_after_parts(), (0, 0, 0));
            let part_commits = |metrics: &GossipMetrics| {
                let mut registry = prometheus_client::registry::Registry::default();
                metrics.register_in(&mut registry);
                let mut text = String::new();
                prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
                let count = "chain_state_part_commit_seconds_count ";
                let line = text.lines().find_map(|line| line.strip_prefix(count));
                line.unwrap().parse::<u64>().unwrap()
            };
            let passed = part_commits(&metrics);
            assert!(passed > 1, "slot 8 opens an epoch with a state in parts");

            let config = clock_at(millis, 16);
            let (block, post) = child(core, 16, 15, &config);
            let commits = compress_in(&post, PART).unwrap().len() as u64;
            assert!(commits > 1);
            core.fail_before_commit(|| true);
            core.import_prepared_for_test(&block, &post, 15, None)
                .unwrap_err();
            assert_eq!(metrics.failed_after_parts(), (1, commits, 1));
            assert_eq!(part_commits(&metrics), passed);
        });
        // The parts of the failed import are gone: only the snapshot of epoch 1 has parts.
        assert_eq!(stored_parts(&chain.env), parts_at(&chain.env, 1).1.len());
    }

    /// A store in `dir` on `env` that keeps a state in parts of [`PART`], after a start.
    fn store_in_parts(dir: &Path, env: &Arc<WriterEnv>) -> ImportStore {
        let files = FileSet::open(dir).unwrap().0;
        ImportStore::new(Arc::clone(env), files, testing::schedule())
            .unwrap()
            .with_state_part_len(PART)
    }

    /// Whether `log` has the warning of the parts that a failed import leaves.
    fn warned_of_parts(log: &Errors) -> bool {
        let lines = log.0.lock().unwrap();
        lines
            .iter()
            .any(|line| line.contains("stay until the next start"))
    }

    /// The map is full for a part of the state, after the parts before it are stored. The failure tells
    /// the commits of those parts and the time of their delete, and no part stays. If the delete fails
    /// too, it has no time and a warning, and the parts stay until the next start.
    #[test]
    fn a_part_that_fails_tells_the_parts_before_it() {
        for (stored, deleted) in [(1, true), (2, true), (2, false)] {
            let (dir, env) = open_stamped(MIN_MAX_SIZE);
            let budget = Budget::new(Caps::unlimited());
            let mut store = store_in_parts(dir.path(), &env);
            let (block, _, root) = testing::gloas_block(16, &[]);
            let mut post = state_at(2);
            hashed(&mut post).unwrap();
            let all = compress_in(&post, PART).unwrap().len();
            assert!(all > stored, "{all} parts");
            let mut write = |store: &mut ImportStore| {
                let snap = snap_of(&mut post, Some(8), &budget, 0);
                store.write_block_with(&block, Root::from(root), &[], Some(snap))
            };
            // Part `stored` is refused, and then the delete too if it must fail.
            env.fail_write_txns(stored as u32, if deleted { 1 } else { 2 });
            let log = Errors::default();
            let failed = tracing::subscriber::with_default(log.clone(), || write(&mut store));
            let failed = failed.unwrap_err();
            let is_full =
                matches!(&failed.error, StoreError::Snapshot(Error::Store(e)) if e.is_full());
            assert!(is_full, "{:?}", failed.error);
            let wasted = failed.parts.expect("the import committed parts");
            assert_eq!((wasted.commits, wasted.delete.is_some()), (stored, deleted));
            assert_eq!(stored_parts(&env), if deleted { 0 } else { stored });
            assert_eq!(warned_of_parts(&log), !deleted);
            assert!(stored_block(&env, &root).is_none() && state_rows(&env).is_empty());
            assert_eq!(budget.used(Kind::States), counter(&env));

            // The next start deletes the parts that stayed. The import then stores each part.
            drop(store);
            let mut store = store_in_parts(dir.path(), &env);
            assert_eq!(stored_parts(&env), 0);
            let times = write(&mut store).unwrap();
            assert_eq!((times.state_parts.len(), stored_parts(&env)), (all, all));
        }
    }

    /// The map is full for the first part of the state, so the import stored no part. It runs no delete:
    /// a part that it did not store is still there, and no warning tells of parts that stay. The second
    /// refusal is for the write of a delete, with it and without.
    #[test]
    fn a_snapshot_that_stored_no_part_runs_no_delete() {
        for refusals in [1, 2] {
            let (dir, env) = open_stamped(MIN_MAX_SIZE);
            let budget = Budget::new(Caps::unlimited());
            let mut store = store_in_parts(dir.path(), &env);
            let txn = txn::begin(&env).unwrap();
            states::put_part(&txn, 9, &[9; 32], 0, b"of no import").unwrap();
            txn::commit(txn, Update::Carry).unwrap();
            let (block, _, root) = testing::gloas_block(16, &[]);
            let mut post = state_at(2);
            env.fail_write_txns(0, refusals);
            let log = Errors::default();
            let failed = tracing::subscriber::with_default(log.clone(), || {
                let snap = snap_of(&mut post, Some(8), &budget, 0);
                store.write_block_with(&block, Root::from(root), &[], Some(snap))
            });
            let failed = failed.unwrap_err();
            let is_full =
                matches!(&failed.error, StoreError::Snapshot(Error::Store(e)) if e.is_full());
            assert!(is_full, "{:?}", failed.error);
            assert!(failed.parts.is_none(), "{:?}", failed.parts);
            assert!(!warned_of_parts(&log), "{:?}", log.0.lock().unwrap());
            assert_eq!(stored_parts(&env), 1, "{refusals} refusals");
            // Only the first part began a write: a second refusal is still to come.
            assert_eq!(txn::begin(&env).is_err(), refusals == 2);
        }
    }

    /// Two forks open the same epoch. The import of the second stops before its commit. It takes its own
    /// parts with it, and the snapshot of the first stays.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_fork_that_fails_leaves_the_parts_of_the_other_fork() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let files = FileSet::open(dir.path()).unwrap().0;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule())
            .unwrap()
            .with_state_part_len(PART)
            .with_before_commit(move || stopped.load(Ordering::Relaxed));
        let mut import = |slot, post: &mut BeaconState<Spec>| {
            let (block, _, root) = testing::gloas_block(slot, &[]);
            let snap = snap_of(post, Some(8), &budget, 0);
            store.write_block_with(&block, Root::from(root), &[], Some(snap))
        };
        let (mut first, mut second) = (state_at(2), state_at(2));
        second.genesis_time += 1;
        let _ = import(16, &mut first).unwrap();
        let (rows, parts) = (state_rows(&env), stored_parts(&env));
        stop.store(true, Ordering::Relaxed);
        import(17, &mut second).unwrap_err();
        assert_eq!((state_rows(&env), stored_parts(&env)), (rows, parts));
        let (root, pieces) = parts_at(&env, 2);
        assert_eq!(decode_on::<Spec>(&root, &pieces, None).unwrap(), first);

        stop.store(false, Ordering::Relaxed);
        let _ = import(17, &mut second).unwrap();
        for state in [&mut first, &mut second] {
            let root = hashed(state).unwrap();
            let txn = env.begin_ro_txn().unwrap();
            let pieces = states::read(&txn, 2, &root).unwrap().unwrap();
            assert!(pieces.len() > 1);
            assert_eq!(decode_on::<Spec>(&root, &pieces, None).unwrap(), *state);
        }
    }

    /// A state over the budget writes no part. One that the block of its own import displaces loses its
    /// parts in the transaction of that import. Each is one refusal.
    #[test]
    fn a_refused_state_leaves_no_part() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let probe = Budget::new(Caps::unlimited());
        let bytes = prepare_in_parts(&env, 2, Branch::Side, &probe).bytes;
        assert!(states::drop_orphans(&env).unwrap() > 1);

        for (aggregate, early) in [(bytes - 1, true), (bytes, false)] {
            let budget = Budget::new(Caps {
                aggregate,
                ..Caps::unlimited()
            });
            let ready = prepare_in_parts(&env, 2, Branch::Side, &budget);
            assert_eq!(matches!(ready.value, Value::Refused(_)), early);
            assert_eq!(stored_parts(&env) == 0, early);
            assert_eq!(budget.refusals(Kind::States, Branch::Side), 0);
            let txn = txn::begin(&env).unwrap();
            budget.charge(&txn, Kind::Blocks, 1, 1).unwrap();
            let outcome = ready.put(&txn, &budget).unwrap();
            assert!(matches!(outcome, Outcome::Ignored { .. }), "{outcome:?}");
            budget.release(&txn, Kind::Blocks, 1, 1).unwrap();
            txn::commit(txn, Update::Carry).unwrap();
            assert_eq!(budget.refusals(Kind::States, Branch::Side), 1);
            assert_eq!((stored_parts(&env), state_rows(&env).len()), (0, 0));
            assert_eq!(counter(&env), Usage::default());
        }
    }

    /// A store has rows of schema 3, with the state in the value, next to rows with parts. A prune keeps
    /// and drops both, the parts too, and charges each for its compressed bytes.
    #[test]
    fn a_prune_takes_whole_rows_and_the_parts_of_a_row() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut written = write_epochs(&env, &budget, 1..=2, Branch::Canonical);
        for epoch in 3..=6 {
            let ready = prepare_in_parts(&env, epoch, Branch::Canonical, &budget);
            let txn = txn::begin(&env).unwrap();
            let outcome = ready.put(&txn, &budget).unwrap();
            let Outcome::Stored {
                state_root, bytes, ..
            } = outcome
            else {
                panic!("epoch {epoch} was refused");
            };
            txn::commit(txn, Update::Carry).unwrap();
            written.push((epoch, state_root, bytes));
            // The same state again is there already, whole or in parts.
            let kept = stored_parts(&env);
            let again = prepare_in_parts(&env, epoch, Branch::Canonical, &budget);
            assert!(matches!(again.value, Value::Stored) && again.bytes == bytes);
            assert_eq!(stored_parts(&env), kept);
        }
        assert_eq!(state_rows(&env), written);
        let leaves = [chain_of(&written)];
        for (finalized_epoch, kept) in [(2, vec![2, 4, 5, 6]), (5, vec![5, 6])] {
            let txn = txn::begin(&env).unwrap();
            let retain = Retain {
                finalized_epoch,
                checkpoint_epoch: finalized_epoch,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            };
            prune(&txn, &budget, &retain).unwrap();
            txn::commit(txn, Update::Carry).unwrap();
            written.retain(|row| kept.contains(&row.0));
            assert_eq!(state_rows(&env), written);
            let in_parts = kept.iter().filter(|epoch| **epoch > 2);
            let parts = in_parts.map(|epoch| parts_at(&env, *epoch).1.len());
            assert_eq!(stored_parts(&env), parts.sum::<usize>());
            let charged = written.iter().filter(|row| row.0 > finalized_epoch);
            let usage = charged.fold(Usage::default(), |sum, row| Usage {
                bytes: sum.bytes + row.2,
                items: sum.items + 1,
            });
            assert_eq!(counter(&env), usage);
        }
        assert_eq!(states::drop_orphans(&env).unwrap(), 0);
    }

    /// The import that prunes a snapshot in parts deletes its row and none of its parts: MDBX reads a
    /// page of each part to delete it. The delete of the parts comes after the import, in a transaction
    /// of its own. A store that starts before that delete does it at its start.
    #[test]
    fn an_import_leaves_the_parts_of_a_pruned_snapshot_for_a_later_delete() {
        for restart in [false, true] {
            let (dir, env) = open_stamped(MIN_MAX_SIZE);
            let budget = Budget::new(Caps::unlimited());
            let mut store = store_in_parts(dir.path(), &env);
            let import = |store: &mut ImportStore, slot: u64, finalized_epoch| {
                let (block, _, root) = testing::gloas_block(slot, &[]);
                let mut post = state_at(slot / 8);
                let snap = snap_of(&mut post, Some(slot - 8), &budget, finalized_epoch);
                let wrote = store.write_block_with(&block, Root::from(root), &[], Some(snap));
                wrote.map_err(|failed| failed.error).unwrap();
            };
            import(&mut store, 16, 0);
            let old = stored_parts(&env);
            assert!(old > 1);
            // Finality at the epoch 3: its snapshot stays, and the one of the epoch 2 goes.
            import(&mut store, 24, 3);
            let epochs: Vec<u64> = state_rows(&env).iter().map(|row| row.0).collect();
            assert_eq!(epochs, [3]);
            let new = parts_at(&env, 3).1.len();
            assert_eq!(
                stored_parts(&env),
                old + new,
                "the import transaction deleted a part"
            );
            assert_eq!(store.pruned_parts(), old);
            if restart {
                drop(store);
                store = store_in_parts(dir.path(), &env);
                assert_eq!(stored_parts(&env), new);
            } else {
                // Some parts in each transaction, the oldest first.
                let left = store.drop_pruned_parts(Some(&budget), 3).unwrap();
                assert_eq!((left, stored_parts(&env)), (old - 3, new + old - 3));
                assert_eq!(store.drop_pruned_parts(Some(&budget), old).unwrap(), 0);
            }
            assert_eq!(store.pruned_parts(), 0);
            assert_eq!(store.drop_pruned_parts(Some(&budget), 3).unwrap(), 0);
            assert_eq!(stored_parts(&env), new);
            assert_eq!(states::drop_orphans(&env).unwrap(), 0);
            let (root, parts) = parts_at(&env, 3);
            assert!(decode_on::<Spec>(&root, &parts, None).is_ok());
        }
    }

    /// Imports the block that opens `epoch` on a chain with no finality: each snapshot is above it, so
    /// each one has its charge. `chain` gets the snapshot.
    fn import_stalled(
        store: &mut ImportStore,
        budget: &Budget,
        chain: &mut Vec<(u64, [u8; 32])>,
        epoch: u64,
    ) {
        let slot = epoch * Spec::slots_per_epoch();
        let (block, _, root) = testing::gloas_block(slot, &[]);
        let mut post = state_at(epoch);
        chain.push((epoch, hashed(&mut post).unwrap()));
        let parent = Some(slot - Spec::slots_per_epoch());
        let mut snap = snap_of(&mut post, parent, budget, 0);
        snap.leaves = vec![chain.clone()];
        let wrote = store.write_block_with(&block, Root::from(root), &[], Some(snap));
        wrote.map_err(|failed| failed.error).unwrap();
    }

    /// The states counter has the bytes of a pruned snapshot until its parts are deleted: they are on
    /// the disk until then. A delete that fails changes nothing, and the same parts wait. A delete asks
    /// the budget for no room, so a budget with none does not stop it.
    #[test]
    fn the_charge_of_a_pruned_snapshot_goes_with_its_parts() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut store = store_in_parts(dir.path(), &env);
        let mut chain = Vec::new();
        for epoch in 1..=3 {
            import_stalled(&mut store, &budget, &mut chain, epoch);
        }
        let first = state_rows(&env)[0].2;
        assert_eq!(store.pruned_parts(), 0);
        import_stalled(&mut store, &budget, &mut chain, 4);
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[2, 3, 4]));
        let kept: u64 = rows.iter().map(|row| row.2).sum();
        let waiting = store.pruned_parts();
        assert!(waiting > 2, "{waiting}");
        let held = Usage {
            bytes: kept + first,
            items: 3,
        };
        assert_eq!(counter(&env), held, "the parts of the epoch 1 are stored");

        store.fail_part_drops(true);
        let parts = stored_parts(&env);
        let failed = store.drop_pruned_parts(Some(&budget), 2);
        assert!(matches!(failed, Err(StoreError::Stopped)), "{failed:?}");
        assert_eq!((stored_parts(&env), counter(&env)), (parts, held));
        assert_eq!(
            budget.used(Kind::States),
            held,
            "the memory is as the tables"
        );
        assert_eq!(
            store.pruned_parts(),
            waiting,
            "the failed delete forgot a part"
        );
        store.fail_part_drops(false);

        let mut caps = Caps::unlimited();
        caps.bytes[Kind::States as usize] = Some(0);
        let full = Budget::new(caps);
        full.load(&env.begin_ro_txn().unwrap()).unwrap();
        let mut left = waiting;
        while left > 0 {
            let (parts, bytes) = (stored_parts(&env), counter(&env).bytes);
            let now = store.drop_pruned_parts(Some(&full), 2).unwrap();
            let took = left.min(2);
            assert_eq!((now, stored_parts(&env)), (left - took, parts - took));
            assert!(
                counter(&env).bytes < bytes,
                "a delete that releases nothing"
            );
            left = now;
        }
        let settled = Usage {
            bytes: kept,
            items: 3,
        };
        assert_eq!(counter(&env), settled);
        assert_eq!(full.used(Kind::States), settled);
        assert_eq!(states::drop_orphans(&env).unwrap(), 0);
    }

    /// The process stops before the delete of the parts of a charged snapshot. The next start deletes
    /// them, and the next prune takes their bytes off the counter.
    #[test]
    fn a_stop_before_the_delete_leaves_a_charge_that_the_next_prune_takes() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut store = store_in_parts(dir.path(), &env);
        let mut chain = Vec::new();
        for epoch in 1..=4 {
            import_stalled(&mut store, &budget, &mut chain, epoch);
        }
        let kept = |env: &WriterEnv| state_rows(env).iter().map(|row| row.2).sum::<u64>();
        assert!(counter(&env).bytes > kept(&env));
        drop(store);
        let mut store = store_in_parts(dir.path(), &env);
        assert_eq!(
            states::drop_orphans(&env).unwrap(),
            0,
            "the start left a part"
        );
        assert!(counter(&env).bytes > kept(&env), "until the next prune");

        let second = state_rows(&env)[0].2;
        import_stalled(&mut store, &budget, &mut chain, 5);
        let held = Usage {
            bytes: kept(&env) + second,
            items: 3,
        };
        assert_eq!(counter(&env), held, "only the parts of the epoch 2 wait");
        assert_eq!(budget.used(Kind::States), held);
    }

    /// The parts of no snapshot: how many, and their bytes.
    fn orphans(env: &WriterEnv) -> (usize, u64) {
        let txn = env.begin_ro_txn().unwrap();
        let table = txn.open_table(Some(STATE_PARTS)).unwrap();
        let mut cursor = txn.cursor(&table).unwrap();
        let mut found = (0, 0);
        for row in cursor.iter::<Vec<u8>, Vec<u8>>() {
            let (key, value) = row.unwrap();
            let (epoch, root, _) = decode_state_part_key(&key).unwrap();
            if states::len(&txn, epoch, &root).unwrap().is_none() {
                found = (found.0 + 1, found.1 + value.len() as u64);
            }
        }
        found
    }

    /// A pruned snapshot is stored again while its parts wait. They are the parts of the new row, which
    /// has its charge: the snapshot leaves the queue, and the counter has its bytes one time.
    #[test]
    fn a_snapshot_that_is_stored_again_leaves_the_queue_with_its_charge() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut store = store_in_parts(dir.path(), &env);
        let mut chain = Vec::new();
        for epoch in [1, 2, 3, 4, 1] {
            import_stalled(&mut store, &budget, &mut chain, epoch);
        }
        // The chain keeps its newest 3 epochs, so the prune of that import takes the new row too.
        let (parts, bytes) = orphans(&env);
        assert_eq!(
            store.pruned_parts(),
            parts,
            "parts of a stored snapshot wait"
        );
        let rows = state_rows(&env);
        let kept = rows.iter().map(|row| row.2).sum::<u64>();
        let want = Usage {
            bytes: kept + bytes,
            items: rows.len() as u64,
        };
        assert_eq!(counter(&env), want);
        assert_eq!(budget.used(Kind::States), want);
    }

    /// A process stops before the delete of the parts of a pruned snapshot, and finality does not move.
    /// The next start deletes the parts and takes their bytes off the counter. So a budget that had
    /// room for the snapshots before the stop admits the next one: without that, no prune runs, and the
    /// bytes stay.
    #[test]
    fn a_start_takes_the_bytes_of_deleted_parts_off_the_counter() {
        let slots: Vec<u64> = (1..=33).collect();
        let chain = drive_and(chained(&slots, false, None), |core, _, _| {
            assert!(core.imports_for_test().pruned_parts() > 0);
        });
        let kept = |env: &WriterEnv| state_rows(env).iter().map(|row| row.2).sum::<u64>();
        assert_eq!(epochs_of(&state_rows(&chain.env)), set_of(&[2, 3, 4]));
        assert!(counter(&chain.env).bytes > kept(&chain.env));
        let total = |env: &WriterEnv| {
            let all = Budget::new(Caps::unlimited());
            all.load(&env.begin_ro_txn().unwrap()).unwrap();
            all.total()
        };
        let before = total(&chain.env);

        let mut core = arm_at(&chain, 40).unwrap();
        assert_eq!(orphans(&chain.env).0, 0);
        let settled = Usage {
            bytes: kept(&chain.env),
            items: 3,
        };
        assert_eq!(counter(&chain.env), settled, "the start left the bytes");
        assert_eq!(core.disk_budget_for_test().used(Kind::States), settled);
        // Room for what the store had before the stop, and for less than one snapshot more.
        let rows = state_rows(&chain.env);
        let mut caps = Caps::unlimited();
        caps.aggregate = before + rows[2].2 - rows[0].2 / 2;
        let capped = Arc::new(Budget::new(caps));
        capped.load(&chain.env.begin_ro_txn().unwrap()).unwrap();
        core.set_disk_budget_for_test(capped);
        let config = ChainConfig::load(network_config::Network::Sepolia).unwrap();
        let (block, post) = child(&core, 40, 33, &config);
        core.import_prepared_for_test(&block, &post, 33, None)
            .unwrap();
        let now = state_rows(&chain.env);
        assert!(epochs_of(&now).contains(&5), "refused: {rows:?} {now:?}");
    }

    /// The base of a decode does not hide a corrupt row: the values that it lends are the ones in the row, and
    /// the root covers all of them.
    #[test]
    fn a_base_hides_no_corrupt_row() {
        let mut base = genesis_state::<Spec>(&[BALANCE; VALIDATORS]);
        let held = hashed(&mut base).unwrap();
        let mut state = base.clone();
        *state.balances.get_mut(3).unwrap() += 1;
        let stored = hashed(&mut state).unwrap();

        let row = compress(&state).unwrap();
        assert_eq!(decode_on(&stored, &[&row], Some(&base)).unwrap(), state);
        // The row of another state, which is the one of the base.
        let computed = held;
        assert_eq!(
            decode_on(&stored, &[compress(&base).unwrap()], Some(&base)),
            Err(DecodeError::Root { computed, stored })
        );
        let ssz = state.as_ssz_bytes();
        for at in (0..ssz.len()).step_by(ssz.len() / 64) {
            let mut damaged = ssz.clone();
            damaged[at] ^= 1;
            let plain = decode_ssz_on::<Spec>(&stored, &damaged, None);
            assert!(plain.is_err(), "byte {at}");
            assert_eq!(decode_ssz_on(&stored, &damaged, Some(&base)), plain);
        }
    }

    /// A large row with a flipped header: the length is refused before any allocation.
    #[test]
    fn a_large_row_cannot_declare_gigabytes() {
        let mut row = vec![0; 200 << 20];
        row[..5].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(
            decode::<Spec>(&[0; 32], &row).unwrap_err(),
            DecodeError::TooLong {
                declared: u32::MAX as usize,
                limit: MAX_STATE_BYTES
            }
        );
    }

    /// One put of an incompressible buffer the size of a Hoodi state.
    ///
    /// A zero-filled buffer compresses to almost nothing and understates the write. Run once:
    /// `cargo nextest run --locked -p cl-chain --all-features --run-ignored ignored-only hoodi_size_value_put_time --no-capture`
    #[test]
    #[ignore = "allocates 234_500_681 bytes and writes the compressed value once"]
    fn hoodi_size_value_put_time() {
        const UNCOMPRESSED: usize = 234_500_681;
        let mut src = vec![0u8; UNCOMPRESSED];
        let mut x = 0x1234_5678_9abc_def0u64;
        for chunk in src.chunks_mut(8) {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
        }
        let compressed = snap::raw::Encoder::new().compress_vec(&src).unwrap();
        assert!(compressed.len() > UNCOMPRESSED / 2);
        let uncompressed = src.len();
        drop(src);
        let (_dir, env) = open_stamped(WriterOptions::default().max_size);
        let txn = txn::begin(&env).unwrap();
        let table = txn.open_table(Some(STATES)).unwrap();
        let key = epoch_state_key(1, &[0xab; 32]);
        let started = Instant::now();
        txn.put(&table, key, &compressed, WriteFlags::UPSERT)
            .unwrap();
        let put_us = started.elapsed().as_micros();
        let started = Instant::now();
        txn::commit(txn, Update::Carry).unwrap();
        let commit_us = started.elapsed().as_micros();
        println!(
            "hoodi_size_value_put_time uncompressed={uncompressed} compressed={} put_us={put_us} commit_us={commit_us}",
            compressed.len()
        );
    }

    /// Times 100 imports on the minimal preset with snapshot writes on.
    ///
    /// The [5.28] config uses this preset. A slot lasts 6 s. An epoch has 8 slots.
    /// The test builds each block before the timer starts.
    /// The timed window runs one state transition of that block and hashes the post-state.
    /// Then the import writes the block.
    /// The first block of an epoch also writes that epoch's post-state.
    /// Signature checks of cl-verify stay outside this path.
    /// Run once:
    /// `cargo nextest run --locked -p cl-chain --all-features --release --run-ignored ignored-only import_p99_with_snapshot_writes --no-capture`
    #[test]
    #[ignore = "times 100 imports with snapshot writes; records p99 for #1539"]
    fn import_p99_with_snapshot_writes() {
        const SLOTS: u64 = 100;
        let yaml = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testing/replay/config.yaml"),
        )
        .expect("the replay config file");
        let config = ChainConfig::from_devnet_yaml(&yaml).expect("the minimal 6 s config");
        assert_eq!(
            config.preset_base(),
            "minimal",
            "the preset must be minimal"
        );
        assert_eq!(
            config.slot_duration_ms(),
            6_000,
            "a slot must last 6 s, as on the [5.28] config"
        );
        assert_eq!(
            Spec::slots_per_epoch(),
            8,
            "an epoch must have 8 slots, as on the [5.28] config"
        );
        let schedule = gloas_at_genesis(&config);
        let mut state = genesis_state::<Spec>(&[BALANCE; VALIDATORS]);
        state.genesis_time = GENESIS_TIME;
        let mut anchor = signed_block::<Spec>(0, 0);
        bind_anchor_bid(&mut anchor, &mut state, true);
        anchor.message.state_root = state_transition::state_root(&mut state).expect("anchor root");
        let anchor_state = state.clone();
        let anchor_root = anchor.message.tree_hash_root();

        let dir = tempfile::tempdir().unwrap();
        let env = Arc::new(
            open_writer(
                &dir.path().join("env"),
                WriterOptions {
                    max_size: MIN_MAX_SIZE,
                },
            )
            .unwrap(),
        );
        let txn = txn::begin(&env).unwrap();
        let (slot, root) =
            store_schema::blocks::put::<Spec>(&txn, &schedule, &anchor.as_ssz_bytes()).unwrap();
        txn::commit(
            txn,
            Update::New(Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
        let mut files = FileSet::open(dir.path()).unwrap().0;
        files
            .install_anchor(
                Checkpoint {
                    root: anchor_root.0,
                    epoch: 0,
                },
                &BaseFiles {
                    block: &anchor.as_ssz_bytes(),
                    state: &anchor_state.as_ssz_bytes(),
                    envelope: None,
                },
            )
            .unwrap();
        let imports = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let genesis_ms = GENESIS_TIME.saturating_mul(1000);
        let slot_ms = config.slot_duration_ms();
        let millis = Arc::new(AtomicU64::new(genesis_ms));
        let clock = clock_of(Arc::clone(&millis));
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let mut core = ChainCore::from_anchor(anchor_state.clone(), anchor.clone(), config.clone())
            .expect("anchor")
            .with_clock(clock)
            .with_import_store(imports)
            .with_disk_budget(Arc::clone(&budget));
        core.mark_anchor_payload_for_test();

        let mut parent_slot = 0u64;
        let mut previous = anchor
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        let mut post = anchor_state;
        let mut all_us = Vec::with_capacity(SLOTS as usize);
        let mut epoch_us = Vec::new();
        for slot in 1..=SLOTS {
            millis.store(genesis_ms + slot * slot_ms, Ordering::Relaxed);
            let (block, _) = produce(&post, slot, &config, previous, false);
            let started = Instant::now();
            let next = apply_block(&post, &block, &config);
            assert_eq!(
                next.slot, slot,
                "the timed transition must advance the state to the block slot"
            );
            core.import_prepared_for_test(&block, &next, parent_slot, None)
                .unwrap_or_else(|err| panic!("slot {slot}: {err}"));
            let elapsed = started.elapsed().as_micros();
            all_us.push(elapsed);
            if opens_epoch(Some(parent_slot), slot, Spec::slots_per_epoch()).is_some() {
                epoch_us.push(elapsed);
            }
            core.note_payload_for_test(block.message.tree_hash_root(), false)
                .unwrap_or_else(|err| panic!("verdict {slot}: {err}"));
            previous = block
                .message
                .body
                .signed_execution_payload_bid
                .message
                .block_hash;
            parent_slot = slot;
            post = next;
        }

        let rows = state_rows(&env);
        assert!(
            !rows.is_empty(),
            "the import must store at least one states row"
        );
        let last_epoch = SLOTS / Spec::slots_per_epoch();
        assert!(
            rows.iter().any(|row| row.0 == last_epoch),
            "the last epoch snapshot must stay in the states table"
        );

        all_us.sort_unstable();
        epoch_us.sort_unstable();
        println!(
            "import_p99_with_snapshot_writes slots={SLOTS} samples={} p50_us={} p95_us={} p99_us={} max_us={} epoch_open_samples={} epoch_open_p99_us={} states_rows={}",
            all_us.len(),
            nearest_rank(&all_us, 50),
            nearest_rank(&all_us, 95),
            nearest_rank(&all_us, 99),
            all_us.last().copied().unwrap_or(0),
            epoch_us.len(),
            nearest_rank(&epoch_us, 99),
            rows.len()
        );
    }

    /// Nearest-rank percentile of a sorted sample. `p` is in 1..=100.
    fn nearest_rank(sorted: &[u128], p: u64) -> u128 {
        if sorted.is_empty() {
            return 0;
        }
        let rank = (p as usize * sorted.len()).div_ceil(100).max(1);
        sorted[rank.min(sorted.len()) - 1]
    }

    /// Knuth's 64-bit LCG: the runs of a seed are the same on each host.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % limit
        }
    }

    /// The head block and the root of its state, hashed from its SSZ so no cached hash counts.
    fn head_state(core: &ChainCore<Spec>) -> (Root, Root) {
        let store = core.fork_choice_store();
        let head = fork_choice::get_head(store).unwrap().root;
        let state = store.block_state(head).expect("the head has a state");
        let state = BeaconState::<Spec>::from_ssz_bytes(&state.as_ssz_bytes()).unwrap();
        assert_eq!(
            state.tree_hash_root(),
            store.block(head).unwrap().state_root
        );
        (head, state.tree_hash_root())
    }

    /// The root and the parts of the one snapshot of `epoch`, which has more than one.
    fn parts_at(env: &WriterEnv, epoch: u64) -> ([u8; 32], Vec<Vec<u8>>) {
        let rows = state_rows(env);
        let root = rows.iter().find(|row| row.0 == epoch).expect("a row").1;
        let txn = env.begin_ro_txn().unwrap();
        let parts = states::read(&txn, epoch, &root).unwrap().unwrap();
        assert!(parts.len() > 1, "epoch {epoch} is in one value");
        (
            root,
            parts.into_iter().map(|part| part.into_owned()).collect(),
        )
    }

    /// Flips the first byte of a part of the epoch that still decompresses to a state.
    fn flip_a_quiet_byte(env: &WriterEnv, epoch: u64) {
        let (root, mut parts) = parts_at(env, epoch);
        let places =
            (0..parts.len()).flat_map(|part| (8..parts[part].len()).map(move |at| (part, at)));
        let (part, at) = places
            .collect::<Vec<_>>()
            .into_iter()
            .find(|(part, at)| {
                parts[*part][*at] ^= 1;
                let decodes = inflate(&parts)
                    .is_ok_and(|raw| BeaconState::<Spec>::from_ssz_bytes(&raw).is_ok());
                parts[*part][*at] ^= 1;
                decodes
            })
            .expect("a byte that only the root covers");
        parts[part][at] ^= 1;
        let txn = txn::begin(env).unwrap();
        states::put_part(&txn, epoch, &root, part as u32, &parts[part]).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
    }

    /// How many parts are in the store, of a snapshot or not.
    fn stored_parts(env: &WriterEnv) -> usize {
        let txn = env.begin_ro_txn().unwrap();
        let table = txn.open_table(Some(STATE_PARTS)).unwrap();
        let count = txn.cursor(&table).unwrap().iter::<Vec<u8>, ()>().count();
        count
    }

    fn prepare_in_parts(env: &WriterEnv, epoch: u64, branch: Branch, budget: &Budget) -> Prepared {
        prepare(
            env,
            epoch,
            &mut state_at(epoch),
            branch,
            budget,
            PART,
            |_| (),
        )
        .unwrap()
    }

    /// A state with an own effective balance for each of `count` validators.
    fn state_of<E: Preset>(count: u64) -> BeaconState<E> {
        let balances: Vec<u64> = (0..count).map(|at| (at + 1) * 1_000_000_007).collect();
        registry_state::<E>(&balances, Root::ZERO)
    }

    fn balances_are_those_of_the_state<E: Preset>() {
        for count in [0, 1, 70] {
            let mut state = state_of::<E>(count);
            super::hashed(&mut state).unwrap();
            let want: Vec<u64> = state
                .validators
                .iter()
                .map(|validator| validator.effective_balance)
                .collect();
            assert_eq!(want.len() as u64, count);
            let row = super::compress(&state).unwrap();
            assert_eq!(effective_balances::<E>(&row).unwrap(), want);
        }
    }

    #[test]
    fn the_effective_balances_of_a_row_are_those_of_its_state() {
        balances_are_those_of_the_state::<Minimal>();
        balances_are_those_of_the_state::<Mainnet>();
    }

    /// The value of a state of more than 4 snappy blocks is the one that the encoder gives for the whole
    /// SSZ, so a row has the same bytes as before. It reads back as the same state.
    fn a_state_of_many_blocks_is_one_snappy_value<E: Preset>() {
        let mut state = state_of::<E>(3_000);
        let root = super::hashed(&mut state).unwrap();
        let ssz = state.as_ssz_bytes();
        assert!(ssz.len() > 5 << 16, "{} bytes", ssz.len());
        let row = super::compress(&state).unwrap();
        assert!(row == snap::raw::Encoder::new().compress_vec(&ssz).unwrap());
        assert!(snap::raw::Decoder::new().decompress_vec(&row).unwrap() == ssz);
        assert!(decode::<E>(&root, &row).unwrap() == state);
        let balances = state.validators.iter().map(|v| v.effective_balance);
        assert!(effective_balances::<E>(&row).unwrap() == balances.collect::<Vec<_>>());
    }

    #[test]
    fn the_row_of_a_state_of_many_blocks_is_one_snappy_value() {
        a_state_of_many_blocks_is_one_snappy_value::<Minimal>();
        a_state_of_many_blocks_is_one_snappy_value::<Mainnet>();
    }

    /// A cut state, a bad offset and a part of a validator are errors, as they are for a decode.
    #[test]
    fn a_malformed_state_gives_no_effective_balances() {
        let refused = |ssz: &[u8]| {
            assert!(BeaconState::<Minimal>::from_ssz_bytes(ssz).is_err());
            let got = super::effective_balances_ssz::<Minimal>(ssz);
            assert!(matches!(got, Err(DecodeError::Ssz(_))), "{got:?}");
        };
        let ssz = state_of::<Minimal>(3).as_ssz_bytes();
        for len in (0..ssz.len()).step_by(97).chain([ssz.len() - 1]) {
            refused(&ssz[..len]);
        }

        // `validators`, and `balances` after it.
        let at = 264 + 2 * 64 * 32;
        let offset = |at: usize| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap());
        let (start, end) = (offset(at), offset(at + 4));
        assert_eq!(end - start, 3 * 121);
        for (at, bad) in [
            (at, 0),
            (at, start - 1),
            (at, start + 1),
            (at, end + 1),
            (at, u32::MAX),
            (at + 4, start - 1),
            (at + 4, end - 1),
            (at + 4, u32::MAX),
        ] {
            let mut ssz = ssz.clone();
            ssz[at..at + 4].copy_from_slice(&bad.to_le_bytes());
            refused(&ssz);
        }

        assert!(matches!(
            effective_balances::<Minimal>(b"not-a-snapshot"),
            Err(DecodeError::Snappy(_) | DecodeError::TooLong { .. })
        ));
        // The SSZ of a state of the other preset.
        assert!(
            effective_balances::<Mainnet>(&super::compress(&state_of::<Minimal>(3)).unwrap())
                .is_err()
        );
    }

    fn state_at(mark: u64) -> BeaconState<Spec> {
        let mut state = state_with_builders::<Spec>(&[1]);
        state.genesis_time = mark;
        state.slot = mark.saturating_mul(8);
        let byte = u8::try_from(mark).unwrap_or(1).max(1);
        *state.block_roots.get_mut(0).unwrap() = Root::repeat_byte(byte);
        state
    }

    fn snap_of<'a>(
        state: &'a mut BeaconState<Spec>,
        parent_slot: Option<u64>,
        budget: &'a Budget,
        finalized_epoch: u64,
    ) -> EpochSnap<'a, Spec> {
        EpochSnap {
            state,
            parent_slot,
            slots_per_epoch: Spec::slots_per_epoch(),
            branch: Branch::Canonical,
            budget,
            finalized_epoch,
            checkpoint_epoch: finalized_epoch,
            fc: None,
            trusted: None,
            envelopes: None,
            leaves: Vec::new(),
        }
    }

    fn open_stamped(max_size: usize) -> (tempfile::TempDir, Arc<WriterEnv>) {
        let dir = tempfile::tempdir().unwrap();
        let env =
            Arc::new(open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap());
        let (_, ssz, _) = testing::gloas_block(8, &[]);
        let txn = txn::begin(&env).unwrap();
        let (slot, root) = blocks::put::<Spec>(&txn, &testing::schedule(), &ssz).unwrap();
        txn::commit(
            txn,
            Update::New(Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
        (dir, env)
    }

    fn write_epochs(
        env: &WriterEnv,
        budget: &Budget,
        epochs: impl Iterator<Item = u64>,
        branch: Branch,
    ) -> Vec<(u64, [u8; 32], u64)> {
        let mut written = Vec::new();
        let txn = txn::begin(env).unwrap();
        for epoch in epochs {
            let mut state = state_at(epoch);
            let outcome = write(&txn, epoch, &mut state, branch, budget).unwrap();
            let Outcome::Stored {
                state_root,
                bytes,
                charged: true,
            } = outcome
            else {
                panic!("epoch {epoch} was not stored");
            };
            written.push((epoch, state_root, bytes));
        }
        txn::commit(txn, Update::Carry).unwrap();
        written
    }

    fn stored_block(env: &WriterEnv, root: &[u8; 32]) -> Option<Vec<u8>> {
        let txn = env.begin_ro_txn().unwrap();
        blocks::stored(&txn, root)
            .unwrap()
            .map(|block| block.ssz.to_vec())
    }

    fn state_rows(env: &WriterEnv) -> Vec<(u64, [u8; 32], u64)> {
        let txn = env.begin_ro_txn().unwrap();
        states::rows(&txn).unwrap()
    }

    fn value_at(env: &WriterEnv, epoch: u64) -> Vec<u8> {
        let rows = {
            let txn = env.begin_ro_txn().unwrap();
            let table = txn.open_table(Some(STATES)).unwrap();
            let mut values = Vec::new();
            for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
                let (key, value) = row.unwrap();
                if decode_epoch_state_key(&key).unwrap().0 == epoch {
                    values.push(value);
                }
            }
            values
        };
        assert_eq!(rows.len(), 1);
        rows.into_iter().next().unwrap()
    }

    fn chain_of(written: &[(u64, [u8; 32], u64)]) -> Vec<(u64, [u8; 32])> {
        written.iter().map(|row| (row.0, row.1)).collect()
    }

    fn epochs_of(rows: &[(u64, [u8; 32], u64)]) -> BTreeSet<u64> {
        rows.iter().map(|row| row.0).collect()
    }

    fn set_of(epochs: &[u64]) -> BTreeSet<u64> {
        epochs.iter().copied().collect()
    }

    fn counter(env: &WriterEnv) -> Usage {
        let txn = env.begin_ro_txn().unwrap();
        stored(&txn, Kind::States).unwrap().unwrap_or_default()
    }
}
