//! Beacon state sub-resources from the `states` table cl-chain writes (#1539).
//!
//! A row is one snappy SSZ `BeaconState`, or the record of the parts of one, keyed by `epoch ‖ state_root`, written when a block
//! opens an epoch. It is read as the fork of its slot. A slot is answered only when its
//! canonical block is stored and that block's `state_root` is a row. A non-epoch slot has no
//! snapshot, and neither does an epoch whose row was not written: both are
//! [`ReadError::NotFound`]. This module does not build a state the table does not hold.
//! `justified` is the head snapshot's `current_justified_checkpoint`; with no head snapshot it
//! is not found either.
//!
//! No read decodes the state, and a state in parts is never in memory whole (#2147). The first read
//! transaction copies out the stamp, the finality proof and the length of each stored piece. Each piece is
//! then read in a transaction of its own, inflated, and passed to a [`Walk`], which hashes the state from
//! its SSZ and keeps the fixed part. A state whose hash is not the key of its row is not served, in any
//! view. The inflate, the hash and the JSON run with no transaction open, so a slow one pins no MVCC
//! page. They look at the call's [`Deadline`] for each piece and every [`DEADLINE_ROWS`] items, so a call
//! past it frees its place in the server's pool. A piece that is gone between two transactions is
//! [`ReadError::NotFound`]: cl-chain pruned the state.
//!
//! The validator list and the SSZ are a second pass over the pieces, after the first one proved the
//! state. The second pass is not hashed again. It compares a checksum of each stored piece with the one
//! of the first pass, and a piece that changed is an error. The checksum is not a cryptographic one: the
//! only writer of the store is cl-chain, and a row under the root of a state has that state.
//!
//! [`Budget`] bounds the memory of the state reads together. A read takes its share before its first
//! piece, and one with no share left is [`ReadError::Overloaded`], unread. [`cost`] has the numbers.
//! Two lookups read again after the walk, under the stamp of the first read: `justified`, for the block
//! that the head state names, and a state root, for the proof at the slot that only the state has.

mod walk;

use std::collections::{HashMap, HashSet};
use std::hash::Hasher as _;
use std::sync::Arc;

use consensus_types::gloas::{Checkpoint, Fork, Validator};
use consensus_types::ForkSchedule;
use ssz::Decode as _;
use store_schema::keys::Root;
use store_schema::stamp::Stamp;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use self::walk::{Taps, Walk};
use crate::reader::{Deadline, ReadError, Reader, Snapshot, Stamped};
use crate::stamp::{MAX_JSON_BYTES, MAX_SSZ_BYTES};

/// A beacon-API row is at most this many JSON bytes. The same ceiling cl-api budgets.
pub(crate) const ROW_JSON_CEILING: usize = 640;
/// Snappy must not claim more uncompressed bytes than the proto's 1 GiB state bound.
const MAX_STATE_SSZ: usize = 1 << 30;
/// The most bytes that one compressed byte can stand for, rounded up: the densest snappy element is
/// a 3-byte copy of 64 bytes. The same bound as cl-chain's `persist::state_snapshot`.
const MAX_SNAPPY_RATIO: usize = 22;
/// `SignedBeaconBlock` SSZ: message offset 100, then slot, proposer, parent, state root.
const STATE_ROOT_AT: usize = 148;
/// How many items a walk, a scan or a render takes between two looks at the deadline.
const DEADLINE_ROWS: usize = 4_096;
/// The end of a validator list.
const LIST_END: &[u8] = b"]}";
/// The SSZ of a `Validator`.
const VALIDATOR_LEN: usize = 121;

/// What each read takes next to its largest piece: the fixed part of the state (2.7 MB with the Mainnet
/// preset) and the hashers. That is 5 MiB for a state of the size of Hoodi \[measured:
/// `measures_each_view_of_a_hoodi_sized_state`\], and the rest is room.
const READ_BYTES: usize = 16 << 20;
/// One permit of a [`Budget`].
pub(crate) const BUDGET_UNIT: usize = 1 << 16;

/// Which stored state a `GetState` asks for.
#[derive(Clone, Copy)]
pub(crate) enum StateRef {
    Head,
    Finalized,
    Justified,
    Genesis,
    Slot(u64),
    /// A state root.
    StateRoot(Root),
    /// A block root. The block's `state_root` selects the row.
    BlockRoot(Root),
}

/// The sub-resource. An empty path is refused before the read: full SSZ is not unary.
#[derive(Clone, Copy)]
pub(crate) enum View {
    Root,
    Fork,
    Finality,
    Validators,
}

/// One validator id from `params_json`.
#[derive(Clone)]
pub(crate) enum ValId {
    Index(u64),
    Pubkey([u8; 48]),
}

/// Validator ids and statuses. Empty lists mean no filter.
pub(crate) struct Filter {
    pub ids: Vec<ValId>,
    pub statuses: Vec<String>,
}

/// One `GetState` read.
pub(crate) struct Ask {
    pub id: StateRef,
    pub view: View,
    pub filter: Filter,
    pub spe: u64,
    /// The link's fork schedule. The row is read as the fork of its slot.
    pub schedule: ForkSchedule,
}

/// JSON the beacon routes decode, and whether the state is proven finalized.
#[derive(Debug)]
pub(crate) struct StateBody {
    pub json: Vec<u8>,
    pub finalized: bool,
}

/// The bytes that the state reads of one server may hold at once (`STATE_READ_BYTES` of the server).
#[derive(Clone)]
pub(crate) struct Budget(Arc<Semaphore>);

impl Budget {
    pub(crate) fn new(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes / BUDGET_UNIT)))
    }

    /// A share of `bytes`, held until the permit drops. With less than that left it is
    /// [`ReadError::Overloaded`], and so is a share that is more than the whole budget.
    fn take(&self, bytes: usize) -> Result<OwnedSemaphorePermit, ReadError> {
        let units =
            u32::try_from(bytes.div_ceil(BUDGET_UNIT)).map_err(|_| ReadError::Overloaded)?;
        let share = Arc::clone(&self.0).try_acquire_many_owned(units);
        share.map_err(|_| ReadError::Overloaded)
    }

    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.0.available_permits() * BUDGET_UNIT
    }
}

/// What a read does with the state, for its share of the [`Budget`].
#[derive(Clone, Copy)]
enum Use {
    /// `root`, `fork`, `finality_checkpoints`, and the head state of `justified`.
    Fixed,
    /// `validators` with a filter: the rows that it keeps, the JSON, and the copy of it in the response.
    Rows,
    /// The whole validator list: 8 bytes of balance for each validator.
    List,
    /// The SSZ: the chunk that is built, and the ones on their way to the client.
    Ssz,
}

/// The bytes that a read of a state in `pieces` holds at most: the largest piece as it is stored and as
/// SSZ, [`READ_BYTES`], and what the view keeps. With the 1,738,190 validators of Hoodi in parts of
/// 16 MiB that is 40 MiB for the fixed views, 72 MiB with a filter, 56 MiB for the list and 90 MiB for the
/// SSZ. The heap of those reads is 27, 27, 40 and 34 MiB at most \[measured:
/// `measures_each_view_of_a_hoodi_sized_state`\], and the rest of the SSZ share is the chunks on their
/// way to the client \[est\]. A state that is one snappy value is in memory whole, so one of the size of
/// Hoodi is more than the budget and is refused.
fn cost(pieces: &[Piece], with: Use) -> usize {
    let largest = pieces.iter().map(|piece| piece.stored + piece.ssz).max();
    let ssz: usize = pieces.iter().map(|piece| piece.ssz).sum();
    let kept = match with {
        Use::Fixed => 0,
        Use::Rows => 2 * MAX_JSON_BYTES,
        Use::List => ssz / VALIDATOR_LEN * 8 + (1 << 20),
        Use::Ssz => 5 * MAX_SSZ_BYTES,
    };
    largest.unwrap_or(0) + READ_BYTES + kept
}

/// The stored and the inflated length of one snappy value of a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    stored: usize,
    ssz: usize,
}

/// One stored row, as its first read transaction found it.
struct Loaded {
    key: RowKey,
    pieces: Vec<Piece>,
}

/// What a row was found by, for the checks once the slot of its state is known.
struct RowKey {
    epoch: u64,
    root: Root,
    /// The block that names the row. `None` for a lookup by state root.
    block: Option<NamedBy>,
}

struct NamedBy {
    slot: u64,
    /// [`proven`] at `slot`.
    finalized: bool,
}

/// The pieces of one stored state, each read in a transaction of its own, with a share of the budget.
struct Source {
    epoch: u64,
    root: Root,
    pieces: Vec<Piece>,
    /// A checksum of each stored piece that was read, for a second pass. `None`: one pass only.
    seen: Option<Vec<u64>>,
    /// `None` once the last chunk of the SSZ took it.
    share: Option<OwnedSemaphorePermit>,
}

impl Source {
    fn open(row: &Loaded, budget: &Budget, with: Use) -> Result<Self, ReadError> {
        let share = budget.take(cost(&row.pieces, with))?;
        Ok(Self {
            epoch: row.key.epoch,
            root: row.key.root,
            pieces: row.pieces.clone(),
            seen: matches!(with, Use::List | Use::Ssz).then(Vec::new),
            share: Some(share),
        })
    }

    fn ssz_len(&self) -> usize {
        self.pieces.iter().map(|piece| piece.ssz).sum()
    }

    /// The SSZ of the piece `index` in `ssz`. The first pass takes the pieces in their order.
    fn inflate(
        &mut self,
        reader: &Reader,
        index: usize,
        deadline: &Deadline,
        ssz: &mut Vec<u8>,
    ) -> Result<(), ReadError> {
        let piece = *self.pieces.get(index).ok_or(ReadError::Internal)?;
        let (epoch, root) = (self.epoch, self.root);
        let stored = reader.view(deadline, |snap| {
            snap.state_values(epoch, &root, |values| {
                Ok(values.get(index).map(|value| value.to_vec()))
            })
        })?;
        // cl-chain pruned the state after the first transaction.
        let stored = stored.flatten().ok_or(ReadError::NotFound)?;
        if stored.len() != piece.stored || inflated_len(&stored)? != piece.ssz {
            return Err(ReadError::Internal);
        }
        if let Some(seen) = &mut self.seen {
            let mut sum = std::hash::DefaultHasher::new();
            sum.write(&stored);
            match seen.get(index) {
                Some(first) if *first != sum.finish() => return Err(ReadError::Internal),
                Some(_) => {}
                None if seen.len() == index => seen.push(sum.finish()),
                None => return Err(ReadError::Internal),
            }
        }
        ssz.clear();
        ssz.try_reserve_exact(piece.ssz)
            .map_err(|_| ReadError::Internal)?;
        ssz.resize(piece.ssz, 0);
        deadline.check()?;
        let inflated = snap::raw::Decoder::new().decompress(&stored, ssz);
        // A short output would leave zero bytes at the end of the piece.
        match inflated {
            Ok(len) if len == piece.ssz => Ok(()),
            _ => Err(ReadError::Internal),
        }
    }
}

/// One pass over the state of `source`. The walk is returned once the hash of the state is the key of
/// its row: bytes that are not a state of the fork of their slot, or of another state, are an error.
fn prove(
    reader: &Reader,
    source: &mut Source,
    ask: &Ask,
    taps: &mut dyn Taps,
    deadline: &Deadline,
) -> Result<Walk, ReadError> {
    let mut ssz = Vec::new();
    let mut walk = None;
    for index in 0..source.pieces.len() {
        source.inflate(reader, index, deadline, &mut ssz)?;
        let walk = match &mut walk {
            Some(walk) => walk,
            None => walk.insert(Walk::open(&ssz, source.ssz_len(), ask.spe, &ask.schedule)?),
        };
        walk.feed(&ssz, taps, deadline)?;
    }
    deadline.check()?;
    match walk {
        Some(walk) if walk.root()? == source.root => Ok(walk),
        _ => Err(ReadError::Internal),
    }
}

/// The hash that a read proves a state with, for the SSZ `ssz` fed in pieces of `piece` bytes, with the
/// preset of `spe` slots in an epoch. `tests/state_vectors.rs` compares it with the roots of the
/// `BeaconState` cases of consensus-specs.
///
/// # Errors
///
/// [`ReadError::Internal`] when `ssz` is not a state of the fork that `schedule` gives its slot.
#[cfg(any(test, feature = "test-hooks"))]
pub fn walked_state_root(
    ssz: &[u8],
    spe: u64,
    schedule: &ForkSchedule,
    piece: usize,
) -> Result<Root, ReadError> {
    let never = Deadline::after(crate::reader::system_clock(), std::time::Duration::MAX);
    let mut walk = Walk::open(ssz, ssz.len(), spe, schedule)?;
    for bytes in ssz.chunks(piece.max(1)) {
        walk.feed(bytes, &mut (), &never)?;
    }
    walk.root()
}

/// The sub-resource `ask` names, from the stamped snapshot.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::Overloaded`] when the
/// validator JSON would pass 16 MiB or `budget` has no share for the read,
/// [`ReadError::DeadlineExceeded`] once `deadline` has passed, and [`ReadError::Internal`] when a stored
/// row is corrupt.
pub(crate) fn read(
    reader: &Reader,
    ask: &Ask,
    budget: &Budget,
    deadline: &Deadline,
) -> Result<Stamped<StateBody>, ReadError> {
    let spe = preset_len(ask.spe)?;
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, budget, deadline)?;
    let rows = matches!(ask.view, View::Validators);
    let with = if rows { Use::Rows } else { Use::Fixed };
    let mut source = Source::open(&row, budget, with)?;
    let mut picked = Picked::new(rows.then_some(&ask.filter));
    let walk = prove(reader, &mut source, ask, &mut picked, deadline)?;
    let slot: u64 = walk.get("slot")?;
    let json = match ask.view {
        View::Root => root_json(row.key.root),
        View::Fork => fork_json(&walk.get("fork")?),
        View::Finality => finality_json(
            &walk.get("previous_justified_checkpoint")?,
            &walk.get("current_justified_checkpoint")?,
            &walk.get("finalized_checkpoint")?,
        ),
        View::Validators => picked.json(slot / spe, deadline)?,
    };
    let finalized = row.key.check(reader, &stamp, slot, spe, deadline)?;
    deadline.check()?;
    Ok(Stamped {
        stamp,
        value: StateBody { json, finalized },
    })
}

/// A stored snapshot whose state is proven, for its SSZ.
pub(crate) struct OpenedSsz {
    pub slot: u64,
    pub root: Root,
    pub finalized: bool,
    /// The bytes of the SSZ.
    pub len: usize,
    source: Source,
}

/// The snapshot `ask` names, once its state is proven, from one stamped read.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::Overloaded`] when `budget` has
/// no share for the read, [`ReadError::DeadlineExceeded`] once `deadline` has passed, and
/// [`ReadError::Internal`] when a stored row is corrupt or larger than [`MAX_STATE_SSZ`].
pub(crate) fn open_ssz(
    reader: &Reader,
    ask: &Ask,
    budget: &Budget,
    deadline: &Deadline,
) -> Result<Stamped<OpenedSsz>, ReadError> {
    let spe = preset_len(ask.spe)?;
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, budget, deadline)?;
    let mut source = Source::open(&row, budget, Use::Ssz)?;
    let slot = prove(reader, &mut source, ask, &mut (), deadline)?.get("slot")?;
    let finalized = row.key.check(reader, &stamp, slot, spe, deadline)?;
    let opened = OpenedSsz {
        slot,
        root: row.key.root,
        finalized,
        len: source.ssz_len(),
        source,
    };
    Ok(Stamped {
        stamp,
        value: opened,
    })
}

impl OpenedSsz {
    /// Emits the SSZ in chunks of [`MAX_SSZ_BYTES`], the last one with the rest. Each piece is read from
    /// the reader that `open` gives, under a deadline of its own from `by`. The read is over at the last
    /// chunk, which comes with the share of the budget: the receiver frees it before that chunk leaves.
    ///
    /// # Errors
    ///
    /// The error of a piece ([`ReadError::NotFound`] once the state is pruned), and the one of `emit`.
    pub(crate) fn write(
        &mut self,
        open: &dyn Fn() -> Result<Arc<Reader>, ReadError>,
        by: &dyn Fn() -> Deadline,
        mut emit: impl FnMut(Vec<u8>, Option<OwnedSemaphorePermit>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        let (mut ssz, mut chunk, mut left) = (Vec::new(), Vec::new(), self.len);
        for index in 0..self.source.pieces.len() {
            self.source.inflate(&*open()?, index, &by(), &mut ssz)?;
            let mut rest = ssz.as_slice();
            while !rest.is_empty() {
                let room = MAX_SSZ_BYTES.min(left) - chunk.len();
                if room == 0 {
                    return Err(ReadError::Internal);
                }
                chunk.reserve_exact(room);
                let (now, later) = rest.split_at(room.min(rest.len()));
                chunk.extend_from_slice(now);
                rest = later;
                if now.len() == room {
                    left -= chunk.len();
                    if left > 0 {
                        emit(std::mem::take(&mut chunk), None)?;
                        continue;
                    }
                    // The last chunk: the buffer of the read goes before the share does.
                    let whole = rest.is_empty() && index + 1 == self.source.pieces.len();
                    drop(ssz);
                    return match whole {
                        true => emit(chunk, self.source.share.take()),
                        false => Err(ReadError::Internal),
                    };
                }
            }
        }
        Err(ReadError::Internal)
    }
}

fn preset_len(spe: u64) -> Result<u64, ReadError> {
    match spe {
        8 | 32 => Ok(spe),
        // The link's preset is Minimal or Mainnet. Anything else is not a state we can read.
        _ => Err(ReadError::Internal),
    }
}

/// The row `ask` names, with the stamp of the transaction that it was found in. No transaction is
/// open once this returns.
fn fetch(
    reader: &Reader,
    ask: &Ask,
    spe: u64,
    budget: &Budget,
    deadline: &Deadline,
) -> Result<Stamped<Loaded>, ReadError> {
    let at_slot = |slot| {
        reader.read(deadline, |snap, stamp| {
            let block = snap.canonical_at(stamp, slot)?.ok_or(ReadError::NotFound)?;
            row_of_block(snap, stamp, block, spe)
        })
    };
    match ask.id {
        StateRef::StateRoot(root) => reader.read(deadline, |snap, _| row_of_state(snap, root)),
        StateRef::Justified => justified(reader, ask, spe, budget, deadline),
        StateRef::Head => reader.read(deadline, |snap, stamp| {
            row_of_block(snap, stamp, stamp.head_root, spe)
        }),
        StateRef::Finalized => reader.read(deadline, |snap, stamp| {
            row_of_block(snap, stamp, stamp.finalized_root, spe)
        }),
        StateRef::Genesis => at_slot(0),
        StateRef::Slot(slot) => at_slot(slot),
        StateRef::BlockRoot(root) => {
            reader.read(deadline, |snap, stamp| row_of_block(snap, stamp, root, spe))
        }
    }
}

impl RowKey {
    /// Whether the decoded state, whose slot is `slot`, is proven finalized. A row whose state is not
    /// at the slot of its block, or not in the epoch of its key, is an error.
    fn check(
        &self,
        reader: &Reader,
        stamp: &Stamp,
        slot: u64,
        spe: u64,
        deadline: &Deadline,
    ) -> Result<bool, ReadError> {
        if slot / spe != self.epoch {
            return Err(ReadError::Internal);
        }
        match &self.block {
            Some(block) if block.slot == slot => Ok(block.finalized),
            Some(_) => Err(ReadError::Internal),
            // What the index holds at or below the finalized slot of `stamp` is final.
            None => reader.view(deadline, |snap| proven(snap, stamp, slot, self.root)),
        }
    }
}

/// The head snapshot's justified checkpoint is a block root. No head row means the checkpoint
/// is not in the store, so justified is not found rather than guessed from another snapshot. The
/// head row has a transaction of its own, whose stamp is the one that the result has. The head state is
/// proven before its checkpoint is read, and its share of the budget is given back before the justified
/// state takes one.
fn justified(
    reader: &Reader,
    ask: &Ask,
    spe: u64,
    budget: &Budget,
    deadline: &Deadline,
) -> Result<Stamped<Loaded>, ReadError> {
    let Stamped { stamp, value: head } = reader.read(deadline, |snap, stamp| {
        row_of_block(snap, stamp, stamp.head_root, spe)
    })?;
    let mut source = Source::open(&head, budget, Use::Fixed)?;
    let walk = prove(reader, &mut source, ask, &mut (), deadline)?;
    drop(source);
    let block = walk.get::<Checkpoint>("current_justified_checkpoint")?;
    let value = reader.view(deadline, |snap| {
        row_of_block(snap, &stamp, block.root.0, spe)
    })?;
    Ok(Stamped { stamp, value })
}

/// The pieces of the state `(epoch, root)`, or none when it is absent. No value is copied.
fn pieces_of(
    snap: &Snapshot<'_>,
    epoch: u64,
    root: &Root,
) -> Result<Option<Vec<Piece>>, ReadError> {
    snap.state_values(epoch, root, |values| {
        let mut ssz = 0usize;
        let pieces = values.iter().map(|value| {
            let piece = Piece {
                stored: value.len(),
                ssz: inflated_len(value)?,
            };
            ssz = ssz.saturating_add(piece.ssz);
            Ok(piece)
        });
        let pieces = pieces.collect::<Result<Vec<_>, ReadError>>()?;
        if ssz > MAX_STATE_SSZ {
            return Err(ReadError::Internal);
        }
        Ok(pieces)
    })
}

fn row_of_state(snap: &Snapshot<'_>, root: Root) -> Result<Loaded, ReadError> {
    let epoch = snap.find_state_epoch(&root)?.ok_or(ReadError::NotFound)?;
    let pieces = pieces_of(snap, epoch, &root)?.ok_or(ReadError::Internal)?;
    Ok(Loaded {
        key: RowKey {
            epoch,
            root,
            block: None,
        },
        pieces,
    })
}

fn row_of_block(
    snap: &Snapshot<'_>,
    stamp: &Stamp,
    block_root: Root,
    spe: u64,
) -> Result<Loaded, ReadError> {
    let Some(block) = snap.stored(&block_root)? else {
        return Err(ReadError::NotFound);
    };
    let root = block_state_root(&block.ssz)?;
    let epoch = block.slot / spe;
    let Some(pieces) = pieces_of(snap, epoch, &root)? else {
        return Err(ReadError::NotFound);
    };
    Ok(Loaded {
        key: RowKey {
            epoch,
            root,
            block: Some(NamedBy {
                slot: block.slot,
                finalized: proven(snap, stamp, block.slot, root)?,
            }),
        },
        pieces,
    })
}

fn block_state_root(ssz: &[u8]) -> Result<Root, ReadError> {
    let offset = ssz.get(..4).ok_or(ReadError::Internal)?;
    let offset = u32::from_le_bytes(offset.try_into().map_err(|_| ReadError::Internal)?);
    if offset != 100 {
        return Err(ReadError::Internal);
    }
    let bytes = ssz
        .get(STATE_ROOT_AT..STATE_ROOT_AT + 32)
        .ok_or(ReadError::Internal)?;
    bytes.try_into().map_err(|_| ReadError::Internal)
}

/// The declared length of a stored piece, which is what its inflate allocates. A length that the piece
/// cannot hold is refused, so a short corrupt row does not allocate up to [`MAX_STATE_SSZ`].
fn inflated_len(compressed: &[u8]) -> Result<usize, ReadError> {
    let len = snap::raw::decompress_len(compressed).map_err(|_| ReadError::Internal)?;
    if len > MAX_STATE_SSZ.min(compressed.len().saturating_mul(MAX_SNAPPY_RATIO)) {
        return Err(ReadError::Internal);
    }
    Ok(len)
}

/// True only when the finalized slot index proves this state is the canonical post-state at
/// `slot`. Below the index floor nothing is proven and the flag is false: only a lookup by block root
/// or by state root comes here with such a slot, because one by slot is `Unavailable`.
fn proven(snap: &Snapshot<'_>, stamp: &Stamp, slot: u64, root: Root) -> Result<bool, ReadError> {
    if slot > stamp.finalized_slot || !snap.indexed(slot)? {
        return Ok(false);
    }
    let Some(block_root) = snap.indexed_root(slot)? else {
        return Ok(false);
    };
    let Some(block) = snap.stored(&block_root)? else {
        return Err(ReadError::Internal);
    };
    Ok(block_state_root(&block.ssz)? == root)
}

fn root_json(root: Root) -> Vec<u8> {
    format!(r#"{{"data":{{"root":"{}"}}}}"#, hex_bytes(&root)).into_bytes()
}

fn fork_json(fork: &Fork) -> Vec<u8> {
    format!(
        r#"{{"data":{{"previous_version":"{}","current_version":"{}","epoch":"{}"}}}}"#,
        hex_bytes(&fork.previous_version),
        hex_bytes(&fork.current_version),
        fork.epoch,
    )
    .into_bytes()
}

fn finality_json(previous: &Checkpoint, current: &Checkpoint, finalized: &Checkpoint) -> Vec<u8> {
    format!(
        r#"{{"data":{{"previous_justified":{},"current_justified":{},"finalized":{}}}}}"#,
        checkpoint_json(previous),
        checkpoint_json(current),
        checkpoint_json(finalized),
    )
    .into_bytes()
}

fn checkpoint_json(checkpoint: &Checkpoint) -> String {
    format!(
        r#"{{"epoch":"{}","root":"{}"}}"#,
        checkpoint.epoch,
        hex_bytes(&checkpoint.root.0)
    )
}

/// The validators that a `validators` read asks for, kept with their balances as the walk passes them.
struct Picked<'f> {
    /// `None` for another view: nothing is kept.
    filter: Option<&'f Filter>,
    /// The first validator with each pubkey of the filter.
    by_pubkey: HashMap<&'f [u8; 48], Option<usize>>,
    by_index: HashSet<usize>,
    /// The validators of the state.
    count: usize,
    rows: HashMap<usize, (Validator, Option<u64>)>,
}

impl<'f> Picked<'f> {
    fn new(filter: Option<&'f Filter>) -> Self {
        let ids = filter.map_or(&[][..], |filter| &filter.ids);
        let (mut by_pubkey, mut by_index) = (HashMap::new(), HashSet::new());
        for id in ids {
            match id {
                ValId::Pubkey(pubkey) => drop(by_pubkey.insert(pubkey, None)),
                ValId::Index(index) => by_index.extend(usize::try_from(*index).ok()),
            }
        }
        Self {
            filter,
            by_pubkey,
            by_index,
            count: 0,
            rows: HashMap::new(),
        }
    }

    /// The indexes that the ids name, each once, in the order of the ids: each validator when there is no
    /// id. An id that names no validator is left out.
    fn indexes(&self, ids: &[ValId]) -> Vec<usize> {
        if ids.is_empty() {
            return (0..self.count).collect();
        }
        let mut seen = HashSet::new();
        ids.iter()
            .filter_map(|id| match id {
                ValId::Index(index) => usize::try_from(*index).ok(),
                ValId::Pubkey(pubkey) => self.by_pubkey.get(pubkey).copied().flatten(),
            })
            .filter(|index| *index < self.count && seen.insert(*index))
            .collect()
    }

    fn json(&self, epoch: u64, deadline: &Deadline) -> Result<Vec<u8>, ReadError> {
        let filter = self.filter.ok_or(ReadError::Internal)?;
        validators_json(
            epoch,
            self.indexes(&filter.ids),
            |index| self.rows.get(&index).map(|row| &row.0),
            |index| self.rows.get(&index).and_then(|row| row.1),
            &filter.statuses,
            deadline,
        )
    }
}

impl Taps for Picked<'_> {
    fn begin(&mut self, validators: usize) -> Result<(), ReadError> {
        self.count = validators;
        match self.filter {
            // A status filter does not shrink the bound: a partial list is not a successful read.
            Some(filter) if filter.ids.is_empty() && unfiltered_exceeds(validators) => {
                Err(ReadError::Overloaded)
            }
            _ => Ok(()),
        }
    }

    fn validator(&mut self, index: usize, ssz: &[u8]) {
        let Some(filter) = self.filter else { return };
        let mut named = filter.ids.is_empty() || self.by_index.contains(&index);
        let pubkey = ssz.first_chunk::<48>();
        if let Some(first @ None) = pubkey.and_then(|pubkey| self.by_pubkey.get_mut(pubkey)) {
            *first = Some(index);
            named = true;
        }
        if let (true, Ok(validator)) = (named, Validator::from_ssz_bytes(ssz)) {
            self.rows.insert(index, (validator, None));
        }
    }

    fn balance(&mut self, index: usize, gwei: u64) -> Result<(), ReadError> {
        if let Some(row) = self.rows.get_mut(&index) {
            row.1 = Some(gwei);
        }
        Ok(())
    }
}

/// The rows of `indexes`, in that order, that `statuses` lets through.
fn validators_json<'v>(
    epoch: u64,
    indexes: Vec<usize>,
    validator_at: impl Fn(usize) -> Option<&'v Validator>,
    balance_at: impl Fn(usize) -> Option<u64>,
    statuses: &[String],
    deadline: &Deadline,
) -> Result<Vec<u8>, ReadError> {
    let mut out = Vec::from(&b"{\"data\":["[..]);
    let mut emitted = false;
    for (done, index) in indexes.into_iter().enumerate() {
        if done.is_multiple_of(DEADLINE_ROWS) {
            deadline.check()?;
        }
        let validator = validator_at(index).ok_or(ReadError::Internal)?;
        let balance = balance_at(index).ok_or(ReadError::Internal)?;
        let status = status_of(validator, balance, epoch);
        if !statuses.is_empty() && !statuses.iter().any(|item| status_in(status, item)) {
            continue;
        }
        if emitted {
            out.push(b',');
        }
        emitted = true;
        push_row(&mut out, index, balance, status, validator);
        if out.len() + LIST_END.len() > MAX_JSON_BYTES {
            return Err(ReadError::Overloaded);
        }
    }
    out.extend_from_slice(LIST_END);
    Ok(out)
}

fn unfiltered_exceeds(count: usize) -> bool {
    count.saturating_mul(ROW_JSON_CEILING) > MAX_JSON_BYTES
}

/// One JSON chunk of an unfiltered validator list. 32 rows at the 640-byte ceiling is 20480.
pub(crate) const VALIDATOR_CHUNK_ROWS: usize = 32;
/// `GetValidatorsResponseBody.chunk` max. A chunk past this is an internal error, not a split.
pub(crate) const VALIDATOR_CHUNK_MAX: usize = 65_536;

/// The stamp and the state a validator stream was opened from.
#[derive(Clone, Copy)]
pub(crate) struct ValidatorHead {
    pub stamp: Stamp,
    pub finalized: bool,
    pub slot: u64,
    pub root: Root,
}

/// A stored snapshot whose state is proven, for its validator list: the balances, and where the
/// registry is in the SSZ. The registry is read again from the pieces as the list is written.
pub(crate) struct OpenedValidators {
    head: ValidatorHead,
    epoch: u64,
    source: Source,
    balances: Vec<u64>,
    registry: (usize, usize),
}

/// The balances of a state, in the order of the validators, and the number of the validators.
#[derive(Default)]
struct Balances {
    validators: usize,
    gwei: Vec<u64>,
}

impl Taps for Balances {
    fn begin(&mut self, validators: usize) -> Result<(), ReadError> {
        self.validators = validators;
        let room = self.gwei.try_reserve_exact(validators);
        room.map_err(|_| ReadError::Internal)
    }

    /// A state has one balance for each validator. A row with more is refused at the first one, before
    /// its root is checked: only the balances of the validators are in the share of the read.
    fn balance(&mut self, index: usize, gwei: u64) -> Result<(), ReadError> {
        if index >= self.validators {
            return Err(ReadError::Internal);
        }
        self.gwei.push(gwei);
        Ok(())
    }
}

/// The snapshot `ask` names, once its state is proven, with no read transaction open.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::Overloaded`] when `budget` has
/// no share for the read, [`ReadError::DeadlineExceeded`] once `deadline` has passed, and
/// [`ReadError::Internal`] when a stored row is corrupt.
pub(crate) fn open_validators(
    reader: &Reader,
    ask: &Ask,
    budget: &Budget,
    deadline: &Deadline,
) -> Result<OpenedValidators, ReadError> {
    let spe = preset_len(ask.spe)?;
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, budget, deadline)?;
    let mut source = Source::open(&row, budget, Use::List)?;
    let mut balances = Balances::default();
    let walk = prove(reader, &mut source, ask, &mut balances, deadline)?;
    let slot: u64 = walk.get("slot")?;
    let finalized = row.key.check(reader, &stamp, slot, spe, deadline)?;
    Ok(OpenedValidators {
        head: ValidatorHead {
            stamp,
            finalized,
            slot,
            root: row.key.root,
        },
        epoch: slot / spe,
        source,
        balances: balances.gwei,
        registry: walk.span("validators")?,
    })
}

impl OpenedValidators {
    pub(crate) fn head(&self) -> ValidatorHead {
        self.head
    }

    /// Emits the list, one chunk at a time. `stop_after` of `Some(0)` fails before a chunk.
    /// `Some(n)` fails once `n` chunks have been emitted and validators remain. Each piece of the
    /// registry is read from the reader that `open` gives.
    ///
    /// # Errors
    ///
    /// [`ReadError::Overloaded`] at the stop, [`ReadError::DeadlineExceeded`] before a chunk
    /// (the stream bound, not the 2 s open), [`ReadError::NotFound`] once the state is pruned, and
    /// [`ReadError::Internal`] when a chunk would pass [`VALIDATOR_CHUNK_MAX`].
    pub(crate) fn write(
        &mut self,
        open: &dyn Fn() -> Result<Arc<Reader>, ReadError>,
        deadline: &Deadline,
        stop_after: Option<usize>,
        mut emit: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        if stop_after == Some(0) {
            return Err(ReadError::Overloaded);
        }
        let (start, end) = self.registry;
        let count = (end - start) / VALIDATOR_LEN;
        if count == 0 {
            // One empty chunk so the body still carries ReadMeta. A stream of only hello is not
            // an empty list.
            deadline.check()?;
            return emit(Vec::new());
        }
        let (mut ssz, mut carry, mut chunk) = (Vec::new(), Vec::new(), Vec::new());
        let (mut index, mut sent, mut at) = (0usize, 0usize, 0usize);
        for piece in 0..self.source.pieces.len() {
            let piece_end = at + self.source.pieces[piece].ssz;
            if piece_end > start && at < end {
                self.source.inflate(&*open()?, piece, deadline, &mut ssz)?;
                let rows = &ssz[start.max(at) - at..end.min(piece_end) - at];
                walk::each_item(&mut carry, rows, VALIDATOR_LEN, |row| {
                    if index.is_multiple_of(VALIDATOR_CHUNK_ROWS) {
                        deadline.check()?;
                        if stop_after.is_some_and(|stop| sent >= stop) {
                            return Err(ReadError::Overloaded);
                        }
                        chunk.reserve_exact(VALIDATOR_CHUNK_ROWS * ROW_JSON_CEILING);
                    }
                    if index > 0 {
                        chunk.push(b',');
                    }
                    let validator =
                        Validator::from_ssz_bytes(row).map_err(|_| ReadError::Internal)?;
                    let balance = *self.balances.get(index).ok_or(ReadError::Internal)?;
                    let status = status_of(&validator, balance, self.epoch);
                    push_row(&mut chunk, index, balance, status, &validator);
                    index += 1;
                    if index.is_multiple_of(VALIDATOR_CHUNK_ROWS) || index == count {
                        if chunk.len() > VALIDATOR_CHUNK_MAX {
                            return Err(ReadError::Internal);
                        }
                        emit(std::mem::take(&mut chunk))?;
                        sent += 1;
                    }
                    Ok(())
                })?;
            }
            at = piece_end;
        }
        Ok(())
    }
}

/// Beacon-API status, in the order lighthouse uses.
fn status_of(validator: &Validator, balance: u64, epoch: u64) -> &'static str {
    let far = consensus_types::primitives::FAR_FUTURE_EPOCH;
    if validator.activation_epoch > epoch {
        if validator.activation_eligibility_epoch == far {
            "pending_initialized"
        } else {
            "pending_queued"
        }
    } else if validator.exit_epoch > epoch {
        if validator.slashed {
            "active_slashed"
        } else if validator.exit_epoch == far {
            "active_ongoing"
        } else {
            "active_exiting"
        }
    } else if validator.withdrawable_epoch > epoch {
        if validator.slashed {
            "exited_slashed"
        } else {
            "exited_unslashed"
        }
    } else if balance > 0 {
        "withdrawal_possible"
    } else {
        "withdrawal_done"
    }
}

fn status_in(status: &str, filter: &str) -> bool {
    status == filter
        || match filter {
            "pending" => status.starts_with("pending_"),
            "active" => status.starts_with("active_"),
            "exited" => status.starts_with("exited_"),
            "withdrawal" => status.starts_with("withdrawal_"),
            _ => false,
        }
}

fn push_row(out: &mut Vec<u8>, index: usize, balance: u64, status: &str, validator: &Validator) {
    let index = u64::try_from(index).expect("validator index fits in u64");
    let row = format!(
        r#"{{"index":"{index}","balance":"{balance}","status":"{status}","validator":{{"pubkey":"{pubkey}","withdrawal_credentials":"{creds}","effective_balance":"{effective}","slashed":{slashed},"activation_eligibility_epoch":"{elig}","activation_epoch":"{act}","exit_epoch":"{exit}","withdrawable_epoch":"{with}"}}}}"#,
        pubkey = hex_bytes(&validator.pubkey),
        creds = hex_bytes(&validator.withdrawal_credentials.0),
        effective = validator.effective_balance,
        slashed = validator.slashed,
        elig = validator.activation_eligibility_epoch,
        act = validator.activation_epoch,
        exit = validator.exit_epoch,
        with = validator.withdrawable_epoch,
    );
    out.extend_from_slice(row.as_bytes());
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::fixture::{Chain, VALIDATORS_PAST_JSON_CAP};
    use crate::reader::{BlockRef, Clock};
    use crate::server::STATE_READ_BYTES;
    use crate::testkit::deadline;
    use consensus_types::{Mainnet, Minimal};
    use store_schema::states;
    use store_schema::txn::{self, Update};
    use tree_hash::TreeHash as _;

    fn budget() -> Budget {
        Budget::new(STATE_READ_BYTES)
    }

    fn ask(id: StateRef, view: View) -> Ask {
        Ask {
            id,
            view,
            filter: Filter {
                ids: Vec::new(),
                statuses: Vec::new(),
            },
            spe: 8,
            schedule: *crate::fixture::minimal_link().schedule(),
        }
    }

    #[test]
    fn a_fulu_slot_state_is_served() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = fetch_view(&chain, StateRef::Slot(8), View::Root).expect("fulu slot");
        assert_eq!(json_root(&root), hex_bytes(&chain.epoch_state));
    }

    #[test]
    fn a_gloas_state_at_a_fulu_slot_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = chain.store_gloas_at_fulu_slot();
        assert_eq!(
            fetch_view(&chain, StateRef::StateRoot(root), View::Root).unwrap_err(),
            ReadError::Internal
        );
    }

    #[test]
    fn a_length_that_the_row_cannot_hold_is_refused_before_the_allocation() {
        // One varint byte of length: 22 bytes is the most that a one-byte row can declare.
        assert_eq!(inflated_len(&[22]), Ok(22));
        assert_eq!(inflated_len(&[23]), Err(ReadError::Internal));
        // 1 GiB, the bound of the type, from a 5-byte row.
        let one_gib = [0x80, 0x80, 0x80, 0x80, 0x04];
        assert_eq!(snap::raw::decompress_len(&one_gib), Ok(MAX_STATE_SSZ));
        assert_eq!(inflated_len(&one_gib), Err(ReadError::Internal));
        // The densest row that the encoder makes is still under the bound.
        let zeros = vec![0; 1 << 20];
        let dense = snap::raw::Encoder::new()
            .compress_vec(&zeros)
            .expect("snappy");
        assert_eq!(inflated_len(&dense), Ok(zeros.len()));
    }

    fn fetch_view(chain: &Chain, id: StateRef, view: View) -> Result<StateBody, ReadError> {
        Ok(read(&chain.reader(), &ask(id, view), &budget(), &deadline())?.value)
    }

    fn json_root(body: &StateBody) -> String {
        serde_json::from_slice::<serde_json::Value>(&body.json).expect("json")["data"]["root"]
            .as_str()
            .expect("root")
            .to_owned()
    }

    #[test]
    fn an_unfiltered_validator_list_past_16_mib_is_refused() {
        let over = (MAX_JSON_BYTES / ROW_JSON_CEILING) + 1;
        assert!(unfiltered_exceeds(over));
        assert!(!unfiltered_exceeds(1));
    }

    #[test]
    fn stored_snapshot_is_served_and_a_missing_one_is_not_found() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), false);
        let root = fetch_view(&chain, StateRef::Slot(8), View::Root).expect("slot 8");
        assert!(root.finalized);
        assert_eq!(json_root(&root), hex_bytes(&chain.epoch_state));
        let stamped = read(
            &chain.reader(),
            &ask(StateRef::Finalized, View::Fork),
            &budget(),
            &deadline(),
        )
        .expect("finalized fork");
        assert_eq!(stamped.stamp.head_slot, chain.head_slot);
        assert_eq!(stamped.stamp.head_root, chain.head_block);
        assert_eq!(stamped.stamp.head_seq, chain.seq);
        let fork: serde_json::Value = serde_json::from_slice(&stamped.value.json).expect("fork");
        assert_eq!(
            fork["data"]["previous_version"],
            hex_bytes(&chain.fork_previous)
        );
        assert_eq!(
            fork["data"]["current_version"],
            hex_bytes(&chain.fork_current)
        );
        assert_eq!(fork["data"]["epoch"], chain.fork_epoch.to_string());
        let finality = fetch_view(
            &chain,
            StateRef::StateRoot(chain.epoch_state),
            View::Finality,
        )
        .expect("by state");
        let finality: serde_json::Value = serde_json::from_slice(&finality.json).expect("finality");
        assert_eq!(
            finality["data"]["current_justified"]["root"],
            hex_bytes(&chain.current_justified_root)
        );
        assert_eq!(finality["data"]["current_justified"]["epoch"], "2");
        assert_eq!(
            finality["data"]["previous_justified"]["root"],
            hex_bytes(&chain.previous_justified_root)
        );
        assert_eq!(
            finality["data"]["finalized"]["root"],
            hex_bytes(&chain.finalized_checkpoint_root)
        );
        let rows = fetch_view(
            &chain,
            StateRef::BlockRoot(chain.epoch_block),
            View::Validators,
        )
        .expect("by block");
        let rows: serde_json::Value = serde_json::from_slice(&rows.json).expect("rows");
        assert_eq!(rows["data"][0]["balance"], chain.epoch_balance.to_string());
        assert_eq!(rows["data"][0]["status"], "active_ongoing");
        assert_eq!(
            rows["data"][0]["validator"]["pubkey"],
            hex_bytes(&chain.epoch_pubkey)
        );
        assert_eq!(
            rows["data"][0]["validator"]["withdrawal_credentials"],
            hex_bytes(&chain.epoch_credentials)
        );
        let genesis = fetch_view(&chain, StateRef::Genesis, View::Root).expect("genesis");
        assert!(genesis.finalized);
        assert_eq!(json_root(&genesis), hex_bytes(&chain.genesis_state));
        assert_ne!(chain.genesis_state, chain.epoch_state);
        let block = chain
            .reader()
            .block(BlockRef::Slot(chain.head_slot), &deadline())
            .expect("tail");
        assert_eq!(block.value.slot, chain.head_slot);
        assert_eq!(
            fetch_view(&chain, StateRef::Head, View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch_view(&chain, StateRef::Slot(chain.head_slot), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch_view(&chain, StateRef::Slot(4), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch_view(&chain, StateRef::StateRoot([0xee; 32]), View::Root).unwrap_err(),
            ReadError::NotFound
        );
        assert_eq!(
            fetch_view(&chain, StateRef::Justified, View::Root).unwrap_err(),
            ReadError::NotFound
        );
        let mut wrong = ask(StateRef::StateRoot(chain.epoch_state), View::Root);
        wrong.spe = 32;
        assert_eq!(
            read(&chain.reader(), &wrong, &budget(), &deadline()).unwrap_err(),
            ReadError::Internal
        );
    }

    #[test]
    fn justified_follows_the_stored_head_snapshot() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        let justified = fetch_view(&chain, StateRef::Justified, View::Root).expect("justified");
        assert_eq!(json_root(&justified), hex_bytes(&chain.genesis_state));
        let head = fetch_view(&chain, StateRef::Head, View::Root).expect("head");
        assert_eq!(json_root(&head), hex_bytes(&chain.epoch_state));
    }

    /// `count` active validators. The pubkey of each one is its index.
    fn registry(count: usize) -> Vec<Validator> {
        (0..count)
            .map(|index| Validator {
                pubkey: pubkey(index),
                withdrawal_credentials: [0xab; 32].into(),
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: 0,
                activation_epoch: 0,
                exit_epoch: u64::MAX,
                withdrawable_epoch: u64::MAX,
            })
            .collect()
    }

    fn pubkey(index: usize) -> [u8; 48] {
        let mut key = [0; 48];
        key[..8].copy_from_slice(&u64::try_from(index).expect("index").to_be_bytes());
        key
    }

    /// The result of a `validators` read over a registry, and the rows that it kept and rendered.
    struct Listed {
        json: Result<Vec<u8>, ReadError>,
        kept: usize,
        rendered: usize,
    }

    fn list(registry: &[Validator], ids: Vec<ValId>, deadline: &Deadline) -> Listed {
        let filter = Filter {
            ids,
            statuses: Vec::new(),
        };
        let mut picked = Picked::new(Some(&filter));
        picked
            .begin(registry.len())
            .expect("the ids bound the list");
        for (index, validator) in registry.iter().enumerate() {
            picked.validator(index, &ssz::Encode::as_ssz_bytes(validator));
        }
        for index in 0..registry.len() {
            picked.balance(index, 32_000_000_000).expect("a balance");
        }
        let rendered = Cell::new(0);
        let json = validators_json(
            1,
            picked.indexes(&filter.ids),
            |index| {
                rendered.set(rendered.get() + 1);
                picked.rows.get(&index).map(|row| &row.0)
            },
            |index| picked.rows.get(&index).and_then(|row| row.1),
            &filter.statuses,
            deadline,
        );
        Listed {
            json,
            kept: picked.rows.len(),
            rendered: rendered.get(),
        }
    }

    /// A deadline that passes after `looks` looks at it.
    fn passes_after(looks: usize) -> Deadline {
        let start = Instant::now();
        // The first look is the one of `Deadline::after`.
        let looked = AtomicUsize::new(0);
        let clock: Clock = Arc::new(move || {
            let past = looked.fetch_add(1, Ordering::SeqCst) > looks;
            start + Duration::from_secs(if past { 3600 } else { 0 })
        });
        Deadline::after(clock, Duration::from_secs(1))
    }

    #[test]
    fn a_passed_deadline_ends_the_render() {
        let registry = registry(3 * DEADLINE_ROWS);
        let all = || (0..3 * DEADLINE_ROWS as u64).map(ValId::Index).collect();
        let listed = list(&registry, all(), &passes_after(1));
        assert_eq!(listed.json, Err(ReadError::DeadlineExceeded));
        assert_eq!(listed.rendered, DEADLINE_ROWS);
        let listed = list(&registry, all(), &deadline());
        assert!(listed.json.is_ok());
        assert_eq!(listed.rendered, registry.len());
    }

    #[test]
    fn each_validator_of_many_ids_is_kept_and_listed_once() {
        let mut registry = registry(1_000);
        // The first validator with a pubkey is the one that it names.
        registry[900].pubkey = pubkey(700);
        let mut ids = vec![
            ValId::Index(5),
            ValId::Pubkey(pubkey(700)),
            ValId::Pubkey([0xff; 48]),
            ValId::Pubkey(pubkey(5)),
            ValId::Index(1_000),
            ValId::Index(700),
            ValId::Pubkey(pubkey(700)),
        ];
        ids.extend((0..500).rev().map(|index| ValId::Pubkey(pubkey(index))));
        let listed = list(&registry, ids, &deadline());
        let rows: serde_json::Value =
            serde_json::from_slice(&listed.json.expect("rows")).expect("json");
        let indexes: Vec<usize> = rows["data"]
            .as_array()
            .expect("list")
            .iter()
            .map(|row| row["index"].as_str().expect("index").parse().expect("u64"))
            .collect();
        // The order of the request, without the unknown ids and the repeats.
        let expected: Vec<usize> = [5, 700]
            .into_iter()
            .chain((0..500).rev().filter(|index| *index != 5))
            .collect();
        assert_eq!(indexes, expected);
        // The walk keeps the validators that the ids name, and no other one of the registry.
        assert_eq!(listed.kept, expected.len());
        assert_eq!(listed.rendered, expected.len());
        // With no id the list is the registry, and one past 16 MiB is refused before its first row.
        let all = Filter {
            ids: Vec::new(),
            statuses: vec!["active".to_owned()],
        };
        let mut picked = Picked::new(Some(&all));
        assert_eq!(picked.begin(VALIDATORS_PAST_JSON_CAP - 1), Ok(()));
        assert_eq!(
            picked.begin(VALIDATORS_PAST_JSON_CAP),
            Err(ReadError::Overloaded)
        );
    }

    #[test]
    fn a_list_past_16_mib_ends_at_the_row_that_passes_it() {
        let registry = registry(60_000);
        let ids = |count: u64| (0..count).map(ValId::Index).collect::<Vec<_>>();
        let listed = list(&registry, ids(60_000), &deadline());
        assert_eq!(listed.json, Err(ReadError::Overloaded));
        let past = listed.rendered;
        assert!(past < registry.len(), "all {past} rows were rendered");
        // One row less fits, and that list is at the bound to within one row.
        let fits = u64::try_from(past - 1).expect("rows");
        let json = list(&registry, ids(fits), &deadline()).json.expect("fits");
        assert!(json.len() <= MAX_JSON_BYTES);
        assert!(json.len() + ROW_JSON_CEILING > MAX_JSON_BYTES);
    }

    /// The read transactions that are open now on the env of `reader`, from MDBX's reader table.
    #[allow(unsafe_code)]
    fn open_reads(reader: &Reader) -> usize {
        unsafe extern "C" fn count(
            ctx: *mut std::ffi::c_void,
            _num: std::ffi::c_int,
            _slot: std::ffi::c_int,
            _pid: mdbx_sys::mdbx_pid_t,
            _thread: mdbx_sys::mdbx_tid_t,
            txnid: u64,
            _lag: u64,
            _used: usize,
            _retained: usize,
        ) -> std::ffi::c_int {
            if txnid != 0 {
                // SAFETY: `ctx` is the `usize` that `open_reads` passes, alive for the whole call.
                unsafe { *ctx.cast::<usize>() += 1 };
            }
            0
        }
        let mut open = 0usize;
        // SAFETY: the env is open while `reader` lives, and `open` outlives the call.
        let code = unsafe {
            mdbx_sys::mdbx_reader_list(
                reader.env().ptr().0,
                Some(count),
                std::ptr::from_mut(&mut open).cast(),
            )
        };
        assert!(
            matches!(code, mdbx_sys::MDBX_SUCCESS | mdbx_sys::MDBX_RESULT_TRUE),
            "reader list: {code}"
        );
        open
    }

    /// What `read` found at each look at its deadline: `R` with a read transaction open, `-` with
    /// none.
    fn looks<T>(
        chain: &Chain,
        read: impl FnOnce(&Reader, &Deadline) -> Result<T, ReadError>,
    ) -> String {
        let reader = Arc::new(chain.reader());
        let seen = Arc::new(Mutex::new(String::new()));
        let clock: Clock = {
            let (reader, seen) = (Arc::clone(&reader), Arc::clone(&seen));
            Arc::new(move || {
                let look = if open_reads(&reader) == 0 { '-' } else { 'R' };
                seen.lock().expect("looks").push(look);
                Instant::now()
            })
        };
        let deadline = Deadline::after(clock, Duration::from_secs(600));
        seen.lock().expect("looks").clear();
        assert!(read(&reader, &deadline).is_ok());
        let looks = seen.lock().expect("looks").clone();
        looks
    }

    /// A read transaction looks at the deadline as it opens and before it ends (`RR`), and no other look
    /// finds one open: the inflate, the hash and the render of a state run with none.
    #[test]
    fn no_read_transaction_is_open_while_a_state_is_hashed_or_rendered() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        // How many transactions a read took, once it is sure that each one has only its two looks.
        let transactions = |looks: String| {
            let outside = looks.replace("RR", "");
            assert!(outside.len() > 3, "{looks}: the walk looks at the deadline");
            assert!(!outside.contains('R'), "{looks}: a look in a transaction");
            (looks.len() - outside.len()) / 2
        };
        let get = |id, view| {
            transactions(looks(&chain, |reader, by| {
                read(reader, &ask(id, view), &budget(), by)
            }))
        };
        // The row, then each of the three parts.
        assert_eq!(get(StateRef::Slot(8), View::Root), 4);
        assert_eq!(get(StateRef::Head, View::Validators), 4);
        // The justified block is in the head state, which has a transaction of its own. Its state, the one of
        // the genesis block, is whole in its row.
        assert_eq!(get(StateRef::Justified, View::Root), 4 + 2);
        // Only the state has the slot, so the proof is read after the walk.
        assert_eq!(get(StateRef::StateRoot(chain.epoch_state), View::Root), 5);
        let slot = || ask(StateRef::Slot(8), View::Validators);
        let opened = looks(&chain, |reader, by| {
            open_ssz(reader, &slot(), &budget(), by)
        });
        assert_eq!(transactions(opened), 4);
        let opened = looks(&chain, |reader, by| {
            open_validators(reader, &slot(), &budget(), by)
        });
        assert_eq!(transactions(opened), 4);
    }

    #[test]
    fn a_deadline_that_passes_after_the_read_ends_the_walk() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        let ask = || ask(StateRef::Slot(8), View::Validators);
        let all = looks(&chain, |reader, by| read(reader, &ask(), &budget(), by)).len();
        // The two looks of the first transaction, then each one of the pieces, the walk and the render.
        for passed in 2..all {
            assert_eq!(
                read(&chain.reader(), &ask(), &budget(), &passes_after(passed)).unwrap_err(),
                ReadError::DeadlineExceeded,
                "after {passed} looks"
            );
        }
        assert!(read(&chain.reader(), &ask(), &budget(), &passes_after(all)).is_ok());
    }

    #[test]
    fn a_state_root_is_proven_finalized_after_its_walk() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        for root in [chain.genesis_state, chain.epoch_state] {
            let body = fetch_view(&chain, StateRef::StateRoot(root), View::Root).expect("state");
            assert!(body.finalized);
            assert_eq!(json_root(&body), hex_bytes(&root));
        }
    }

    fn whole_list(
        opened: &mut OpenedValidators,
        reader: &Arc<Reader>,
    ) -> Result<Vec<u8>, ReadError> {
        let mut list = Vec::new();
        let keep = |chunk: Vec<u8>| {
            list.extend_from_slice(&chunk);
            Ok(())
        };
        opened.write(&|| Ok(Arc::clone(reader)), &deadline(), None, keep)?;
        Ok(list)
    }

    fn whole_ssz(opened: &mut OpenedSsz, reader: &Arc<Reader>) -> Result<Vec<Vec<u8>>, ReadError> {
        let (mut chunks, mut shares) = (Vec::new(), Vec::new());
        opened.write(&|| Ok(Arc::clone(reader)), &deadline, |chunk, share| {
            chunks.push(chunk);
            shares.push(share.is_some());
            Ok(())
        })?;
        // Only the last chunk comes with the share of the read.
        assert!(shares.iter().rev().skip(1).all(|share| !share));
        Ok(chunks)
    }

    /// cl-chain prunes the snapshot after a list was opened. The second pass reads each piece in a
    /// transaction of its own, so the list ends with an error and is not a short one.
    #[test]
    fn a_prune_after_the_open_ends_the_second_pass_as_not_found() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open_with(dir.path(), true, 40);
        let reader = Arc::new(chain.reader());
        let slot = ask(StateRef::Slot(8), View::Validators);
        let mut opened = open_validators(&reader, &slot, &budget(), &deadline()).unwrap();
        let list = whole_list(&mut opened, &reader).expect("the state is stored");
        assert_eq!(list.iter().filter(|byte| **byte == b'{').count(), 2 * 40);
        let txn = txn::begin(chain.writer()).unwrap();
        assert!(states::delete(&txn, 1, &chain.epoch_state).unwrap());
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(whole_list(&mut opened, &reader), Err(ReadError::NotFound));
    }

    /// The second pass is not hashed. A piece whose bytes are not the ones that the first pass proved is
    /// refused by its checksum, with the lengths the same.
    #[test]
    fn a_piece_that_changed_after_the_proof_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open_with(dir.path(), true, 40);
        let reader = Arc::new(chain.reader());
        let (root, slot) = (chain.epoch_state, ask(StateRef::Slot(8), View::Root));
        let mut opened = open_ssz(&reader, &slot, &budget(), &deadline())
            .unwrap()
            .value;
        let ssz = whole_ssz(&mut opened, &reader)
            .expect("the state is stored")
            .concat();
        assert_eq!(ssz.len(), opened.len);
        assert_eq!(ssz[walk::SLOT_AT..][..8], 8u64.to_le_bytes());
        let last =
            |snap: &Snapshot<'_>| snap.state_values(1, &root, |values| Ok(values[2].to_vec()));
        let mut part = reader.view(&deadline(), last).unwrap().expect("a state");
        // The last byte of a part is a byte of a literal: the length that the part declares stays.
        *part.last_mut().unwrap() ^= 1;
        let txn = txn::begin(chain.writer()).unwrap();
        states::put_part(&txn, 1, &root, 2, &part).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(whole_ssz(&mut opened, &reader), Err(ReadError::Internal));
    }

    /// A Fulu state of the Mainnet preset with `count` validators, as SSZ, with its root and the pubkey of
    /// its last validator.
    fn state_of(count: u64) -> (Vec<u8>, Root, [u8; 48]) {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut state = consensus_types::fulu::BeaconState::<Mainnet>::default();
        let mut validators = Vec::new();
        let mut pubkey = [0; 48];
        for index in 0..count {
            for word in pubkey.as_chunks_mut::<8>().0 {
                *word = random().to_le_bytes();
            }
            let mut credentials = [0; 32];
            credentials[0] = 1;
            credentials[12..20].copy_from_slice(&(index / 100).to_le_bytes());
            validators.push(Validator {
                pubkey,
                withdrawal_credentials: credentials.into(),
                effective_balance: 32_000_000_000,
                slashed: false,
                activation_eligibility_epoch: index / 1_000,
                activation_epoch: index / 1_000 + 5,
                exit_epoch: u64::MAX,
                withdrawable_epoch: u64::MAX,
            });
        }
        state.validators = milhouse::List::new(validators).unwrap();
        let balances = (0..count).map(|_| 32_000_000_000 + random() % 20_000_000);
        state.balances = milhouse::List::try_from_iter(balances).unwrap();
        state.previous_epoch_participation =
            milhouse::List::try_from_iter((0..count).map(|_| 7)).unwrap();
        state.current_epoch_participation =
            milhouse::List::try_from_iter((0..count).map(|_| 7)).unwrap();
        state.inactivity_scores =
            milhouse::List::try_from_iter((0..count).map(|index| index % 3)).unwrap();
        let root = state.tree_hash_root().0;
        (ssz::Encode::as_ssz_bytes(&state), root, pubkey)
    }

    /// A store whose only state is `ssz`, in parts of `part_len` bytes of SSZ, as cl-chain stores a large
    /// one. With one part the row is the snappy value itself, as in a store of schema 3.
    fn stored(ssz: &[u8], root: Root, part_len: usize) -> crate::testkit::Store {
        let store = crate::testkit::Store::new();
        let (block, head) = crate::testkit::block(1, [0; 32], 0);
        store.import(&[&block], crate::testkit::stamp(1, (1, head), (1, head)));
        let parts = ssz.chunks(part_len);
        let mut values = parts.map(|piece| snap::raw::Encoder::new().compress_vec(piece).unwrap());
        let mut record = states::Record { parts: 0, bytes: 0 };
        let row = if ssz.len() <= part_len {
            values.next().unwrap()
        } else {
            for value in values {
                // cl-chain commits each part in a transaction of its own.
                let txn = txn::begin(store.writer()).unwrap();
                states::put_part(&txn, 0, &root, record.parts, &value).unwrap();
                txn::commit(txn, Update::Carry).unwrap();
                record.parts += 1;
                record.bytes += value.len() as u64;
            }
            record.encode().to_vec()
        };
        let txn = txn::begin(store.writer()).unwrap();
        let table = txn.open_table(Some(store_schema::tables::STATES)).unwrap();
        let key = store_schema::keys::epoch_state_key(0, &root);
        txn.put(&table, key, row, libmdbx::WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        store
    }

    fn mainnet(root: Root, view: View, ids: Vec<ValId>) -> Ask {
        let mut ask = ask(StateRef::StateRoot(root), view);
        (ask.spe, ask.filter.ids) = (32, ids);
        ask
    }

    fn pieces(reader: &Reader, root: Root) -> Vec<Piece> {
        let row = reader.read(&deadline(), |snap, _| row_of_state(snap, root));
        row.unwrap().value.pieces
    }

    /// Each view of the stored state `root` with `count` validators: the peak of the heap of the read and
    /// its share of the budget.
    fn peaks(
        store: &crate::testkit::Store,
        root: Root,
        count: usize,
        last: [u8; 48],
    ) -> Vec<(&'static str, usize, usize)> {
        use crate::testkit::heap::peak_of;
        let reader = Arc::new(store.reader());
        let pieces = pieces(&reader, root);
        let mut peaks = Vec::new();
        let mut measure = |view, with, run: &dyn Fn()| {
            let start = Instant::now();
            let ((), peak) = peak_of(run);
            println!("{view}: peak {} KiB in {:?}", peak >> 10, start.elapsed());
            peaks.push((view, peak, cost(&pieces, with)));
        };
        for (name, view) in [
            ("root", View::Root),
            ("fork", View::Fork),
            ("finality", View::Finality),
        ] {
            measure(name, Use::Fixed, &|| {
                let ask = mainnet(root, view, Vec::new());
                let body = read(&reader, &ask, &budget(), &deadline()).unwrap().value;
                assert!(body.json.starts_with(b"{\"data\":{"));
            });
        }
        measure("validators with ids", Use::Rows, &|| {
            let spread = (0..63).map(|id| ValId::Index(id * (count as u64 / 64)));
            let ids = spread.chain([ValId::Pubkey(last)]).collect();
            let ask = mainnet(root, View::Validators, ids);
            let body = read(&reader, &ask, &budget(), &deadline()).unwrap().value;
            let rows: serde_json::Value = serde_json::from_slice(&body.json).unwrap();
            assert_eq!(rows["data"].as_array().unwrap().len(), 64);
            assert_eq!(rows["data"][63]["index"], (count - 1).to_string());
            assert_eq!(rows["data"][63]["validator"]["pubkey"], hex_bytes(&last));
        });
        measure("the validator list", Use::List, &|| {
            let ask = mainnet(root, View::Validators, Vec::new());
            let mut opened = open_validators(&reader, &ask, &budget(), &deadline()).unwrap();
            let (rows, mut chunks) = (Cell::new(0), 0);
            let sum = |chunk: Vec<u8>| {
                rows.set(rows.get() + chunk.iter().filter(|byte| **byte == b'{').count() / 2);
                chunks += 1;
                Ok(())
            };
            let reader = || Ok(Arc::clone(&reader));
            opened.write(&reader, &deadline(), None, sum).unwrap();
            assert_eq!(
                (rows.get(), chunks),
                (count, count.div_ceil(VALIDATOR_CHUNK_ROWS))
            );
        });
        measure("ssz", Use::Ssz, &|| {
            let ask = mainnet(root, View::Root, Vec::new());
            let opened = open_ssz(&reader, &ask, &budget(), &deadline());
            let mut opened = opened.unwrap().value;
            let chunks = Cell::new(0);
            let sum = |chunk: Vec<u8>, _| {
                assert!(chunk.len() <= MAX_SSZ_BYTES);
                chunks.set(chunks.get() + chunk.len());
                Ok(())
            };
            let reader = || Ok(Arc::clone(&reader));
            opened.write(&reader, &deadline, sum).unwrap();
            assert_eq!(chunks.get(), opened.len);
        });
        peaks
    }

    /// The acceptance test of #2147 at a scale of 1 to 16: 150,000 validators (24 MB of SSZ) in parts of
    /// 1 MiB, where Hoodi has 1.74 million in parts of 16 MiB. A read took the decoded state before,
    /// which is 70 MB of heap for 100,000 validators. Now each view takes less than a third of the SSZ,
    /// and no more than its share of the budget. The SSZ view has one chunk of 10 MiB next to that.
    #[test]
    fn each_view_of_a_large_state_takes_a_fraction_of_its_ssz() {
        const COUNT: usize = 150_000;
        let (ssz, root, last) = state_of(COUNT as u64);
        let store = stored(&ssz, root, 1 << 20);
        let limit = ssz.len() / 3;
        drop(ssz);
        for (view, peak, share) in peaks(&store, root, COUNT, last) {
            let chunk = if view == "ssz" { MAX_SSZ_BYTES } else { 0 };
            assert!(
                peak < limit + chunk,
                "{view} took {peak} bytes, the limit is {limit}"
            );
            assert!(
                peak <= share,
                "{view} took {peak} bytes, its share is {share}"
            );
        }
    }

    /// The peak of the heap and the time of each view, for a state of the size of the Hoodi one:
    /// 1,738,190 validators, about 244 MB of SSZ, in parts of 16 MiB.
    #[test]
    #[ignore = "reads a 244 MB state in each view; run it by name, optimized"]
    fn measures_each_view_of_a_hoodi_sized_state() {
        const COUNT: usize = 1_738_190;
        let (ssz, root, last) = state_of(COUNT as u64);
        let store = stored(&ssz, root, 16 << 20);
        println!("ssz {} bytes", ssz.len());
        drop(ssz);
        for (view, peak, share) in peaks(&store, root, COUNT, last) {
            println!("{view}: peak {} MiB, share {} MiB", peak >> 20, share >> 20);
            assert!(
                peak <= share,
                "{view} took {peak} bytes, its share is {share}"
            );
        }
    }

    /// The reads that the server runs at once hold no more than the budget, and the budget is half of
    /// the memory of the service. A state of the size of the Hoodi one that is one snappy value is more
    /// than the budget.
    #[test]
    fn the_largest_reads_at_once_fit_the_budget() {
        // The longest output of snappy for 16 MiB: 32 bytes and 7/6 of the input.
        let part = Piece {
            stored: 32 + (16 << 20) / 6 * 7,
            ssz: 16 << 20,
        };
        // 2.5 million validators, which is more than any network has.
        let parts = vec![part; (2_500_000 * 139usize).div_ceil(16 << 20)];
        let largest = [Use::Fixed, Use::Rows, Use::List, Use::Ssz].map(|with| cost(&parts, with));
        let at_once = crate::server::MAX_STATE_READS * largest.into_iter().max().unwrap();
        assert!(at_once <= STATE_READ_BYTES, "{at_once} bytes at once");
        assert_eq!(STATE_READ_BYTES, 512 << 19);
        let whole = Piece {
            stored: 106 << 20,
            ssz: 244 << 20,
        };
        assert!(cost(&[whole], Use::Fixed) > STATE_READ_BYTES);
    }

    /// A read takes its share before its first piece. One with no share left is refused and holds
    /// nothing, and the next one is served once the share is given back.
    #[test]
    fn a_read_with_no_share_of_the_budget_is_refused_unread() {
        use crate::testkit::heap::peak_of;
        let (ssz, root, _) = state_of(2_000);
        // One snappy value: the read holds it whole, so its share grows with the state.
        let store = stored(&ssz, root, usize::MAX);
        let reader = Arc::new(store.reader());
        let pieces = pieces(&reader, root);
        assert_eq!(pieces.len(), 1);
        assert_eq!(
            cost(&pieces, Use::Fixed),
            pieces[0].stored + ssz.len() + READ_BYTES
        );
        let (root_view, list) = (
            mainnet(root, View::Root, Vec::new()),
            mainnet(root, View::Validators, Vec::new()),
        );
        let small = Budget::new(cost(&pieces, Use::Fixed) - BUDGET_UNIT);
        let (refused, peak) = peak_of(|| read(&reader, &root_view, &small, &deadline()));
        assert_eq!(refused.unwrap_err(), ReadError::Overloaded);
        assert!(peak < ssz.len() / 8, "a refused read took {peak} bytes");
        // Room for one list, and not for a second read next to it.
        let one = Budget::new(cost(&pieces, Use::List) + BUDGET_UNIT);
        let mut held = open_validators(&reader, &list, &one, &deadline()).expect("the first");
        let second = open_validators(&reader, &list, &one, &deadline());
        assert_eq!(second.err(), Some(ReadError::Overloaded));
        let unary = read(&reader, &root_view, &one, &deadline());
        assert_eq!(unary.unwrap_err(), ReadError::Overloaded);
        assert!(whole_list(&mut held, &reader).is_ok());
        drop(held);
        assert!(read(&reader, &root_view, &one, &deadline()).is_ok());
    }

    /// A row with more balances than validators is not a state, and a list keeps the balances before the
    /// root is checked. The first balance past the validators is refused, so the balances stay in the share
    /// of the read.
    #[test]
    fn a_row_with_more_balances_than_validators_is_refused_at_the_first_one() {
        let balances = (0..4_000_000u64).map(|gwei| gwei + 1);
        let state = consensus_types::fulu::BeaconState::<Mainnet> {
            validators: milhouse::List::new(registry(3)).unwrap(),
            balances: milhouse::List::try_from_iter(balances).unwrap(),
            ..Default::default()
        };
        let (ssz, root) = (ssz::Encode::as_ssz_bytes(&state), state.tree_hash_root().0);
        drop(state);
        let store = stored(&ssz, root, 1 << 20);
        drop(ssz);
        let reader = store.reader();
        let share = cost(&pieces(&reader, root), Use::List);
        let ask = mainnet(root, View::Validators, Vec::new());
        let open = || open_validators(&reader, &ask, &budget(), &deadline());
        let (opened, peak) = crate::testkit::heap::peak_of(open);
        assert_eq!(opened.err(), Some(ReadError::Internal));
        assert!(
            peak <= share,
            "the open took {peak} bytes, its share is {share}"
        );
    }

    /// A state of the Minimal preset at `slot` with `count` validators and items in other lists, as SSZ,
    /// with the hash of the decoded state.
    macro_rules! filled {
        ($fork:ident, $slot:expr, $count:expr) => {{
            let mut state = consensus_types::$fork::BeaconState::<Minimal>::default();
            state.slot = $slot;
            state.finalized_checkpoint.epoch = 3;
            for index in 0..$count {
                let mut validator = registry(1).remove(0);
                (validator.pubkey, validator.exit_epoch) = (pubkey(index), index as u64);
                state.validators.push(validator).unwrap();
                state.balances.push(index as u64 * 3 + 1).unwrap();
                state
                    .previous_epoch_participation
                    .push((index % 8) as u8)
                    .unwrap();
                state.inactivity_scores.push(index as u64).unwrap();
                state
                    .historical_roots
                    .push([index as u8; 32].into())
                    .unwrap();
            }
            *state.randao_mixes.get_mut(5).unwrap() = [9; 32].into();
            *state.slashings.get_mut(7).unwrap() = 11;
            state.validators.apply_updates().unwrap();
            state.balances.apply_updates().unwrap();
            state.previous_epoch_participation.apply_updates().unwrap();
            state.inactivity_scores.apply_updates().unwrap();
            state.historical_roots.apply_updates().unwrap();
            state.randao_mixes.apply_updates().unwrap();
            state.slashings.apply_updates().unwrap();
            (ssz::Encode::as_ssz_bytes(&state), state.tree_hash_root().0)
        }};
    }

    /// Fulu at epoch 0 and Gloas from epoch 1, which is slot 8.
    fn both_forks() -> ForkSchedule {
        let fork = |major, epoch| network_config::ScheduledFork {
            version: [major, 0, 0, 1],
            epoch,
        };
        ForkSchedule::new(fork(6, 0), fork(7, 1)).unwrap()
    }

    /// The hash of a walk over `ssz` in pieces of `piece` bytes, with the balances that it showed.
    fn walked(ssz: &[u8], spe: u64, piece: usize) -> Result<(Root, Vec<u64>), ReadError> {
        let mut walk = Walk::open(ssz, ssz.len(), spe, &both_forks())?;
        let mut balances = Balances::default();
        for bytes in ssz.chunks(piece) {
            walk.feed(bytes, &mut balances, &deadline())?;
        }
        Ok((walk.root()?, balances.gwei))
    }

    /// The walk hashes a state as the decoded state does: a list container with lists of a limit (Fulu),
    /// a progressive container with progressive lists (Gloas), and the Mainnet preset. The pieces end
    /// in each place of an item. The known answers are the `BeaconState` cases of consensus-specs, which
    /// `tests/state_vectors.rs` gives to the walk.
    #[test]
    fn a_walk_hashes_a_state_of_each_fork_as_the_decoded_state_does() {
        for count in [0, 1, 37] {
            for (ssz, root) in [filled!(fulu, 0, count), filled!(gloas, 8, count)] {
                let balances: Vec<u64> = (0..count).map(|index| index as u64 * 3 + 1).collect();
                for piece in [1, 31, 121, 1_000, ssz.len()] {
                    let walked = walked(&ssz, 8, piece);
                    assert_eq!(walked, Ok((root, balances.clone())), "{count}, {piece}");
                }
            }
        }
        let (ssz, root, _) = state_of(300);
        assert_eq!(walked(&ssz, 32, 65_521).map(|walked| walked.0), Ok(root));
    }

    /// Bytes that are not the state of the root are refused, with no panic: a byte that changed, bytes
    /// of the other fork, and a state with bytes cut or added.
    #[test]
    fn a_walk_refuses_bytes_that_are_not_the_state() {
        let (fulu, root): (Vec<u8>, Root) = filled!(fulu, 0, 5);
        let (gloas, _): (Vec<u8>, Root) = filled!(gloas, 0, 5);
        let hash = |ssz: &[u8]| walked(ssz, 8, 997).map(|walked| walked.0);
        assert_eq!(hash(&fulu), Ok(root));
        // The slot of this Gloas state is one of Fulu.
        assert_ne!(hash(&gloas), Ok(root));
        assert!(hash(&gloas).is_err());
        assert_eq!(hash(&fulu[..fulu.len() - 1]), Err(ReadError::Internal));
        assert_eq!(hash(&[&fulu[..], &[0]].concat()), Err(ReadError::Internal));
        assert_eq!(hash(&fulu[..40]), Err(ReadError::Internal));
        for at in (0..fulu.len()).step_by(7) {
            let mut other = fulu.clone();
            other[at] ^= 0x40;
            assert_ne!(hash(&other), Ok(root), "the byte {at}");
        }
    }

    /// The largest valid fields that a walk decodes whole: the bid of Gloas with each blob commitment that a
    /// block has room for (196,832 bytes), and the payload header of Fulu with 32 bytes of extra data.
    #[test]
    fn a_walk_takes_the_largest_bid_and_the_largest_header() {
        let mut gloas = consensus_types::gloas::BeaconState::<Mainnet> {
            slot: 32,
            ..Default::default()
        };
        let commitments = vec![[7u8; 48]; 4_096];
        gloas.latest_execution_payload_bid.blob_kzg_commitments = commitments.try_into().unwrap();
        let bid = ssz::Encode::ssz_bytes_len(&gloas.latest_execution_payload_bid);
        assert_eq!(bid, 224 + 4_096 * 48);
        // The bound of each field is the length of its largest value, from the type.
        type Bid = consensus_types::gloas::ExecutionPayloadBid<Mainnet>;
        assert_eq!(<Bid as walk::Bounded>::max_len(), bid);
        let ssz = ssz::Encode::as_ssz_bytes(&gloas);
        let root = walked(&ssz, 32, 65_521).map(|walked| walked.0);
        assert_eq!(root, Ok(gloas.tree_hash_root().0));

        let mut fulu = consensus_types::fulu::BeaconState::<Mainnet>::default();
        fulu.latest_execution_payload_header.extra_data = vec![9u8; 32].try_into().unwrap();
        let header = ssz::Encode::ssz_bytes_len(&fulu.latest_execution_payload_header);
        type Header = consensus_types::fulu::ExecutionPayloadHeader<Mainnet>;
        assert_eq!(<Header as walk::Bounded>::max_len(), header);
        let ssz = ssz::Encode::as_ssz_bytes(&fulu);
        let root = walked(&ssz, 32, 65_521).map(|walked| walked.0);
        assert_eq!(root, Ok(fulu.tree_hash_root().0));
    }
}
