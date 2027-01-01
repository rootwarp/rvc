//! Beacon state sub-resources from the `states` table cl-chain writes (#1539).
//!
//! A row is one snappy SSZ `BeaconState`, or the record of the parts of one, keyed by `epoch ‖ state_root`, written when a block
//! opens an epoch. It is decoded as the fork of its slot. A slot is answered only when its
//! canonical block is stored and that block's `state_root` is a row. A non-epoch slot has no
//! snapshot, and neither does an epoch whose row was not written: both are
//! [`ReadError::NotFound`]. This module does not build a state the table does not hold.
//! `justified` is the head snapshot's `current_justified_checkpoint`; with no head snapshot it
//! is not found either.
//!
//! A read transaction ends once the compressed row, the stamp and the finality proof are copied out.
//! The inflate, the decode, the hash and the JSON run with none open, so a slow one pins no MVCC
//! page. They look at the call's [`Deadline`] between the steps and every [`DEADLINE_ROWS`]
//! validators, so a call past it frees its place in the server's pool. Two lookups read again after
//! a decode, under the stamp of the first read: `justified`, for the block that the head state
//! names, and a state root, for the proof at the slot that only the state has.
//!
//! `root`, `fork`, `finality_checkpoints` and the head state of `justified` do not decode the state
//! (#2147). Their first transaction copies out only the length of each stored piece. Each piece is then
//! read in a transaction of its own, inflated, and passed to a [`Walk`], which hashes the state from its
//! SSZ and keeps the fixed part. A piece that is gone between two transactions is
//! [`ReadError::NotFound`]: cl-chain pruned the state. The validator views and the SSZ still decode the
//! whole state, which they read in a second transaction.

mod walk;

use std::collections::{HashMap, HashSet};

use consensus_types::forked::BeaconState;
use consensus_types::gloas::{Checkpoint, Fork, Validator};
use consensus_types::{EthSpec, ForkSchedule, Mainnet, Minimal};
use store_schema::keys::Root;
use store_schema::stamp::Stamp;
use tree_hash::TreeHash;

use self::walk::Walk;
use crate::reader::{Deadline, ReadError, Reader, Snapshot, Stamped};
use crate::stamp::MAX_JSON_BYTES;

/// A beacon-API row is at most this many JSON bytes. The same ceiling cl-api budgets.
pub(crate) const ROW_JSON_CEILING: usize = 640;
/// Snappy must not claim more uncompressed bytes than the proto's 1 GiB state bound.
const MAX_STATE_SSZ: usize = 1 << 30;
/// The most bytes that one compressed byte can stand for, rounded up: the densest snappy element is
/// a 3-byte copy of 64 bytes. The same bound as cl-chain's `persist::state_snapshot`.
const MAX_SNAPPY_RATIO: usize = 22;
/// `SignedBeaconBlock` SSZ: message offset 100, then slot, proposer, parent, state root.
const STATE_ROOT_AT: usize = 148;
/// How many validators a scan or a render takes between two looks at the deadline.
const DEADLINE_ROWS: usize = 4_096;
/// The end of a validator list.
const LIST_END: &[u8] = b"]}";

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
    /// The link's fork schedule. The row is decoded as the fork of its slot.
    pub schedule: ForkSchedule,
}

/// JSON the beacon routes decode, and whether the state is proven finalized.
#[derive(Debug)]
pub(crate) struct StateBody {
    pub json: Vec<u8>,
    pub finalized: bool,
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

/// The pieces of one stored state, each read in a transaction of its own.
struct Source {
    epoch: u64,
    root: Root,
    pieces: Vec<Piece>,
}

impl Source {
    fn open(row: &Loaded) -> Self {
        Self {
            epoch: row.key.epoch,
            root: row.key.root,
            pieces: row.pieces.clone(),
        }
    }

    fn ssz_len(&self) -> usize {
        self.pieces.iter().map(|piece| piece.ssz).sum()
    }

    /// The SSZ of the piece `index` in `ssz`. The first pass takes the pieces in their order.
    fn inflate(
        &self,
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
    source: &Source,
    ask: &Ask,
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
        walk.feed(&ssz, &mut (), deadline)?;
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
/// validator JSON would pass 16 MiB, [`ReadError::DeadlineExceeded`] once `deadline` has passed, and
/// [`ReadError::Internal`] when a stored row is corrupt.
pub(crate) fn read(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<Stamped<StateBody>, ReadError> {
    let spe = preset_len(ask.spe)?;
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, deadline)?;
    let key = &row.key;
    let fixed = |json: fn(&Walk, Root) -> Result<Vec<u8>, ReadError>| {
        let walk = prove(reader, &Source::open(&row), ask, deadline)?;
        Ok::<_, ReadError>((json(&walk, key.root)?, walk.get("slot")?))
    };
    let (json, slot) = match ask.view {
        View::Root => fixed(|_, root| Ok(root_json(root)))?,
        View::Fork => fixed(|walk, _| Ok(fork_json(&walk.get("fork")?)))?,
        View::Finality => fixed(|walk, _| {
            Ok(finality_json(
                &walk.get("previous_justified_checkpoint")?,
                &walk.get("current_justified_checkpoint")?,
                &walk.get("finalized_checkpoint")?,
            ))
        })?,
        View::Validators => render(whole(reader, key, deadline)?, key.root, ask, deadline)?,
    };
    let finalized = key.check(reader, &stamp, slot, spe, deadline)?;
    deadline.check()?;
    Ok(Stamped {
        stamp,
        value: StateBody { json, finalized },
    })
}

/// The stored SSZ of `ask`, from one stamped read. The row is inflated and checked, then the
/// bytes are returned. A snapshot the table does not hold is [`ReadError::NotFound`].
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::DeadlineExceeded`] once
/// `deadline` has passed, and [`ReadError::Internal`] when a stored row is corrupt or larger than
/// [`MAX_STATE_SSZ`].
pub(crate) fn read_ssz(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<Stamped<SszBody>, ReadError> {
    let spe = preset_len(ask.spe)?;
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, deadline)?;
    let key = row.key;
    let ssz = whole(reader, &key, deadline)?;
    let slot = check_raw(&ssz, key.root, spe, &ask.schedule, deadline)?;
    let finalized = key.check(reader, &stamp, slot, spe, deadline)?;
    Ok(Stamped {
        stamp,
        value: SszBody {
            ssz,
            slot,
            root: key.root,
            finalized,
        },
    })
}

/// Inflated SSZ of one stored snapshot.
pub(crate) struct SszBody {
    pub ssz: Vec<u8>,
    pub slot: u64,
    pub root: Root,
    pub finalized: bool,
}

fn check_raw(
    raw: &[u8],
    expect: Root,
    spe: u64,
    schedule: &ForkSchedule,
    deadline: &Deadline,
) -> Result<u64, ReadError> {
    match spe {
        8 => check_preset::<Minimal>(raw, expect, schedule, deadline),
        _ => check_preset::<Mainnet>(raw, expect, schedule, deadline),
    }
}

fn check_preset<E: EthSpec>(
    raw: &[u8],
    expect: Root,
    schedule: &ForkSchedule,
    deadline: &Deadline,
) -> Result<u64, ReadError> {
    let state =
        BeaconState::<E>::from_ssz_bytes_by_slot(raw, schedule).map_err(|_| ReadError::Internal)?;
    Ok(verified(state, expect, deadline)?.slot())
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
        StateRef::Justified => justified(reader, ask, spe, deadline),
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

/// Both forks expose the fields a beacon sub-resource reads.
macro_rules! on_state {
    ($state:expr, |$s:ident| $body:expr) => {
        match $state {
            BeaconState::Fulu($s) => $body,
            BeaconState::Gloas($s) => $body,
        }
    };
}

/// The head snapshot's justified checkpoint is a block root. No head row means the checkpoint
/// is not in the store, so justified is not found rather than guessed from another snapshot. The
/// head row has a transaction of its own, whose stamp is the one that the result has. The head state is
/// proven before its checkpoint is read.
fn justified(
    reader: &Reader,
    ask: &Ask,
    spe: u64,
    deadline: &Deadline,
) -> Result<Stamped<Loaded>, ReadError> {
    let Stamped { stamp, value: head } = reader.read(deadline, |snap, stamp| {
        row_of_block(snap, stamp, stamp.head_root, spe)
    })?;
    let walk = prove(reader, &Source::open(&head), ask, deadline)?;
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

/// The declared length of a row, which is what [`inflate`] allocates. A length that the row cannot
/// hold is refused, so a short corrupt row does not allocate up to [`MAX_STATE_SSZ`].
fn inflated_len(compressed: &[u8]) -> Result<usize, ReadError> {
    let len = snap::raw::decompress_len(compressed).map_err(|_| ReadError::Internal)?;
    if len > MAX_STATE_SSZ.min(compressed.len().saturating_mul(MAX_SNAPPY_RATIO)) {
        return Err(ReadError::Internal);
    }
    Ok(len)
}

/// The whole SSZ of the state of `key`, for the views that decode it: each stored value is copied out of
/// one transaction. No row there means that cl-chain pruned the state after the first transaction.
fn whole(reader: &Reader, key: &RowKey, deadline: &Deadline) -> Result<Vec<u8>, ReadError> {
    let (epoch, root) = (key.epoch, key.root);
    let copy = |values: &[std::borrow::Cow<'_, [u8]>]| {
        Ok(values.iter().map(|value| value.to_vec()).collect())
    };
    let compressed: Option<Vec<Vec<u8>>> =
        reader.view(deadline, |snap| snap.state_values(epoch, &root, copy))?;
    inflate(&compressed.ok_or(ReadError::NotFound)?, deadline)
}

/// The SSZ whose pieces are in the values `compressed`.
fn inflate(compressed: &[Vec<u8>], deadline: &Deadline) -> Result<Vec<u8>, ReadError> {
    let mut len = 0;
    for piece in compressed {
        len += inflated_len(piece)?;
        if len > MAX_STATE_SSZ {
            return Err(ReadError::Internal);
        }
    }
    let mut ssz = zeroed(len)?;
    let mut at = 0;
    for piece in compressed {
        deadline.check()?;
        at += snap::raw::Decoder::new()
            .decompress(piece, &mut ssz[at..])
            .map_err(|_| ReadError::Internal)?;
    }
    // A short output would leave zero bytes at the end of the state.
    if at != ssz.len() {
        return Err(ReadError::Internal);
    }
    Ok(ssz)
}

/// `len` zero bytes. With no memory for them it is an error, not an abort of the process.
fn zeroed(len: usize) -> Result<Vec<u8>, ReadError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| ReadError::Internal)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// The `validators` view of the state whose SSZ is `raw`, and the slot of the state.
fn render(
    raw: Vec<u8>,
    root: Root,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<(Vec<u8>, u64), ReadError> {
    match ask.spe {
        8 => render_preset::<Minimal>(raw, root, ask, deadline),
        _ => render_preset::<Mainnet>(raw, root, ask, deadline),
    }
}

fn render_preset<E: EthSpec>(
    raw: Vec<u8>,
    root: Root,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<(Vec<u8>, u64), ReadError> {
    let state = open_state::<E>(raw, root, &ask.schedule, deadline)?;
    let slot = state.slot();
    let json = on_state!(&state, |s| {
        validators_json(
            s.slot / E::slots_per_epoch(),
            s.validators.iter(),
            |index| s.validators.get(index),
            |index| s.balances.get(index).copied(),
            &ask.filter,
            deadline,
        )
    })?;
    Ok((json, slot))
}

/// A row that does not decode as the fork of its slot, or whose hash is not the key, is an
/// error. It is not served as a state. `raw` is dropped once the state exists.
fn open_state<E: EthSpec>(
    raw: Vec<u8>,
    expect: Root,
    schedule: &ForkSchedule,
    deadline: &Deadline,
) -> Result<BeaconState<E>, ReadError> {
    let state = BeaconState::<E>::from_ssz_bytes_by_slot(&raw, schedule)
        .map_err(|_| ReadError::Internal)?;
    drop(raw);
    verified(state, expect, deadline)
}

/// `state`, once its hash is `expect`.
fn verified<E: EthSpec>(
    mut state: BeaconState<E>,
    expect: Root,
    deadline: &Deadline,
) -> Result<BeaconState<E>, ReadError> {
    deadline.check()?;
    if let BeaconState::Gloas(state) = &mut state {
        state.apply_updates().map_err(|_| ReadError::Internal)?;
    }
    if state.tree_hash_root().0 != expect {
        return Err(ReadError::Internal);
    }
    deadline.check()?;
    Ok(state)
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

/// `scan` is each validator in index order. It is taken once at most, and only for a filter with a
/// pubkey.
fn validators_json<'v>(
    epoch: u64,
    scan: impl ExactSizeIterator<Item = &'v Validator>,
    validator_at: impl Fn(usize) -> Option<&'v Validator>,
    balance_at: impl Fn(usize) -> Option<u64>,
    filter: &Filter,
    deadline: &Deadline,
) -> Result<Vec<u8>, ReadError> {
    let count = scan.len();
    // A status filter does not shrink the bound: a partial list is not a successful read.
    if filter.ids.is_empty() && unfiltered_exceeds(count) {
        return Err(ReadError::Overloaded);
    }
    let indexes: Vec<usize> = if filter.ids.is_empty() {
        (0..count).collect()
    } else {
        indexes_of(&filter.ids, scan, deadline)?
    };
    let mut out = Vec::from(&b"{\"data\":["[..]);
    let mut emitted = false;
    for (done, index) in indexes.into_iter().enumerate() {
        if done.is_multiple_of(DEADLINE_ROWS) {
            deadline.check()?;
        }
        let validator = validator_at(index).ok_or(ReadError::Internal)?;
        let balance = balance_at(index).ok_or(ReadError::Internal)?;
        let status = status_of(validator, balance, epoch);
        if !filter.statuses.is_empty()
            && !filter.statuses.iter().any(|item| status_in(status, item))
        {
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

/// The indexes that `ids` name, each once, in the order of `ids`. An id that names no validator is
/// left out. All pubkeys are looked up in one pass over `scan`, which ends at the last one found.
fn indexes_of<'v>(
    ids: &[ValId],
    scan: impl ExactSizeIterator<Item = &'v Validator>,
    deadline: &Deadline,
) -> Result<Vec<usize>, ReadError> {
    let count = scan.len();
    let mut by_pubkey: HashMap<&[u8; 48], Option<usize>> = ids
        .iter()
        .filter_map(|id| match id {
            ValId::Pubkey(pubkey) => Some((pubkey, None)),
            ValId::Index(_) => None,
        })
        .collect();
    let mut missing = by_pubkey.len();
    if missing > 0 {
        for (index, validator) in scan.enumerate() {
            if index.is_multiple_of(DEADLINE_ROWS) {
                deadline.check()?;
            }
            if let Some(found @ None) = by_pubkey.get_mut(&validator.pubkey) {
                *found = Some(index);
                missing -= 1;
                if missing == 0 {
                    break;
                }
            }
        }
    }
    let mut seen = HashSet::new();
    Ok(ids
        .iter()
        .filter_map(|id| match id {
            ValId::Index(index) => usize::try_from(*index).ok().filter(|index| *index < count),
            ValId::Pubkey(pubkey) => by_pubkey.get(pubkey).copied().flatten(),
        })
        .filter(|index| seen.insert(*index))
        .collect())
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

enum Held {
    Minimal(Box<BeaconState<Minimal>>),
    Mainnet(Box<BeaconState<Mainnet>>),
}

/// A decoded snapshot, after the compressed bytes and the raw SSZ are dropped.
pub(crate) struct OpenedValidators {
    head: ValidatorHead,
    state: Held,
}

impl OpenedValidators {
    pub(crate) fn head(&self) -> ValidatorHead {
        self.head
    }

    /// Emits the list, one chunk at a time. `stop_after` of `Some(0)` fails before a chunk.
    /// `Some(n)` fails once `n` chunks have been emitted and validators remain.
    ///
    /// # Errors
    ///
    /// [`ReadError::Overloaded`] at the stop, [`ReadError::DeadlineExceeded`] before a chunk
    /// (the stream bound, not the 2 s open), [`ReadError::Internal`] when a chunk would pass
    /// [`VALIDATOR_CHUNK_MAX`].
    pub(crate) fn write(
        &self,
        deadline: &Deadline,
        stop_after: Option<usize>,
        emit: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        if stop_after == Some(0) {
            return Err(ReadError::Overloaded);
        }
        match &self.state {
            Held::Minimal(state) => emit_rows(
                state,
                self.head.slot,
                Minimal::slots_per_epoch(),
                deadline,
                stop_after,
                emit,
            ),
            Held::Mainnet(state) => emit_rows(
                state,
                self.head.slot,
                Mainnet::slots_per_epoch(),
                deadline,
                stop_after,
                emit,
            ),
        }
    }
}

/// The snapshot `ask` names, decoded once, with no read transaction open.
///
/// # Errors
///
/// [`ReadError::NotFound`] when the snapshot is not stored, [`ReadError::DeadlineExceeded`] once
/// `deadline` has passed, and [`ReadError::Internal`] when a stored row is corrupt.
pub(crate) fn open_validators(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<OpenedValidators, ReadError> {
    match preset_len(ask.spe)? {
        8 => Ok(pack(
            load_validators::<Minimal>(reader, ask, deadline)?,
            |state| Held::Minimal(Box::new(state)),
        )),
        _ => Ok(pack(
            load_validators::<Mainnet>(reader, ask, deadline)?,
            |state| Held::Mainnet(Box::new(state)),
        )),
    }
}

type LoadedValidators<E> = Stamped<(BeaconState<E>, Root, u64, bool)>;

fn pack<E: EthSpec>(
    loaded: LoadedValidators<E>,
    hold: impl FnOnce(BeaconState<E>) -> Held,
) -> OpenedValidators {
    let (state, root, slot, finalized) = loaded.value;
    OpenedValidators {
        head: ValidatorHead {
            stamp: loaded.stamp,
            finalized,
            slot,
            root,
        },
        state: hold(state),
    }
}

fn load_validators<E: EthSpec>(
    reader: &Reader,
    ask: &Ask,
    deadline: &Deadline,
) -> Result<LoadedValidators<E>, ReadError> {
    let spe = E::slots_per_epoch();
    let Stamped { stamp, value: row } = fetch(reader, ask, spe, deadline)?;
    let key = row.key;
    let raw = whole(reader, &key, deadline)?;
    let state = open_state::<E>(raw, key.root, &ask.schedule, deadline)?;
    let slot = state.slot();
    let finalized = key.check(reader, &stamp, slot, spe, deadline)?;
    Ok(Stamped {
        stamp,
        value: (state, key.root, slot, finalized),
    })
}

fn emit_rows<E: EthSpec>(
    state: &BeaconState<E>,
    slot: u64,
    spe: u64,
    deadline: &Deadline,
    stop_after: Option<usize>,
    mut emit: impl FnMut(Vec<u8>) -> Result<(), ReadError>,
) -> Result<(), ReadError> {
    let count = on_state!(state, |inner| inner.validators.len());
    if count == 0 {
        // One empty chunk so the body still carries ReadMeta. A stream of only hello is not
        // an empty list.
        deadline.check()?;
        return emit(Vec::new());
    }
    let epoch = slot / spe.max(1);
    let mut index = 0;
    let mut sent = 0usize;
    let mut lead = false;
    while index < count {
        deadline.check()?;
        if stop_after.is_some_and(|stop| sent >= stop) {
            return Err(ReadError::Overloaded);
        }
        let end = (index + VALIDATOR_CHUNK_ROWS).min(count);
        let bytes = validator_chunk(state, index, end, epoch, lead)?;
        if bytes.len() > VALIDATOR_CHUNK_MAX {
            return Err(ReadError::Internal);
        }
        emit(bytes)?;
        sent += 1;
        lead = true;
        index = end;
    }
    Ok(())
}

/// Rows `[start, end)` as one JSON fragment. `lead` puts a comma before the first row.
fn validator_chunk<E: EthSpec>(
    state: &BeaconState<E>,
    start: usize,
    end: usize,
    epoch: u64,
    lead: bool,
) -> Result<Vec<u8>, ReadError> {
    on_state!(state, |inner| {
        let mut out = Vec::with_capacity((end - start) * ROW_JSON_CEILING);
        for index in start..end {
            if lead || index > start {
                out.push(b',');
            }
            let validator = inner.validators.get(index).ok_or(ReadError::Internal)?;
            let balance = inner
                .balances
                .get(index)
                .copied()
                .ok_or(ReadError::Internal)?;
            let status = status_of(validator, balance, epoch);
            push_row(&mut out, index, balance, status, validator);
        }
        Ok(out)
    })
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
    use crate::fixture::Chain;
    use crate::reader::{BlockRef, Clock};
    use crate::testkit::deadline;
    use store_schema::states;
    use store_schema::txn::{self, Update};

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
    fn a_state_with_no_memory_for_it_is_an_error() {
        assert_eq!(zeroed(3), Ok(vec![0; 3]));
        // More than an allocation can have, so it fails on each host.
        assert_eq!(zeroed(usize::MAX), Err(ReadError::Internal));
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
        assert_eq!(inflate(&[dense], &deadline()), Ok(zeros));
    }

    fn fetch_view(chain: &Chain, id: StateRef, view: View) -> Result<StateBody, ReadError> {
        Ok(read(&chain.reader(), &ask(id, view), &deadline())?.value)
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
            read(&chain.reader(), &wrong, &deadline()).unwrap_err(),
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

    /// The result of [`validators_json`] over a registry, and the work that it took.
    struct Listed {
        json: Result<Vec<u8>, ReadError>,
        scanned: usize,
        rendered: usize,
    }

    fn list(registry: &[Validator], ids: Vec<ValId>, deadline: &Deadline) -> Listed {
        let (scanned, rendered) = (Cell::new(0), Cell::new(0));
        let filter = Filter {
            ids,
            statuses: Vec::new(),
        };
        let json = validators_json(
            1,
            registry.iter().inspect(|_| scanned.set(scanned.get() + 1)),
            |index| {
                rendered.set(rendered.get() + 1);
                registry.get(index)
            },
            |_| Some(32_000_000_000),
            &filter,
            deadline,
        );
        Listed {
            json,
            scanned: scanned.get(),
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
    fn a_passed_deadline_ends_the_pubkey_scan() {
        let registry = registry(3 * DEADLINE_ROWS);
        let unknown = || vec![ValId::Pubkey([0xff; 48])];
        let listed = list(&registry, unknown(), &passes_after(1));
        assert_eq!(listed.json, Err(ReadError::DeadlineExceeded));
        assert!(listed.scanned <= DEADLINE_ROWS + 1, "{}", listed.scanned);
        assert_eq!(listed.rendered, 0);
        let listed = list(&registry, unknown(), &deadline());
        assert_eq!(listed.json, Ok(br#"{"data":[]}"#.to_vec()));
        assert_eq!(listed.scanned, registry.len());
    }

    #[test]
    fn a_passed_deadline_ends_the_render() {
        let registry = registry(3 * DEADLINE_ROWS);
        let listed = list(&registry, Vec::new(), &passes_after(1));
        assert_eq!(listed.json, Err(ReadError::DeadlineExceeded));
        assert_eq!(listed.rendered, DEADLINE_ROWS);
        let listed = list(&registry, Vec::new(), &deadline());
        assert!(listed.json.is_ok());
        assert_eq!(listed.rendered, registry.len());
    }

    #[test]
    fn many_pubkeys_take_one_pass_and_each_validator_is_listed_once() {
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
        assert_eq!(listed.scanned, registry.len(), "one pass");
        assert_eq!(listed.rendered, expected.len());

        let first = list(&registry, vec![ValId::Pubkey(pubkey(9))], &deadline());
        assert_eq!(first.scanned, 10, "the pass ends at the last one found");
        let none = list(&registry, vec![ValId::Index(9)], &deadline());
        assert_eq!(none.scanned, 0, "an index needs no pass");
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

    /// A read transaction looks at the deadline as it opens and before it ends (`RR`): one for the row, then
    /// one for each of the three parts of a walk, or one for the parts of a state that is decoded. The looks
    /// of the inflate, the walk, the decode, the hash and the render find none open.
    #[test]
    fn no_read_transaction_is_open_while_a_state_is_decoded_or_rendered() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        let get = |id, view| looks(&chain, |reader, by| read(reader, &ask(id, view), by));
        assert_eq!(get(StateRef::Slot(8), View::Root), "RRRR-RR-RR--------");
        assert_eq!(get(StateRef::Head, View::Validators), "RRRR-------");
        // The justified block is in the head state, which has a transaction of its own. Its state, the one of
        // the genesis block, is whole in its row.
        let justified = get(StateRef::Justified, View::Root);
        assert_eq!(justified, "RRRR-RR-RR-------RRRR--------");
        // Only the state has the slot, so the proof is read after the decode.
        let by_state = StateRef::StateRoot(chain.epoch_state);
        assert_eq!(get(by_state, View::Root), "RRRR-RR-RR-------RR-");
        let slot = || ask(StateRef::Slot(8), View::Validators);
        assert_eq!(
            looks(&chain, |reader, by| read_ssz(reader, &slot(), by)),
            "RRRR-----"
        );
        assert_eq!(
            looks(&chain, |reader, by| open_validators(reader, &slot(), by)),
            "RRRR-----"
        );
    }

    #[test]
    fn a_deadline_that_passes_after_the_read_ends_the_decode() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        // The two looks of each of the two read transactions, then each one of the decode and the render.
        for passed in 2..11 {
            let by = passes_after(passed);
            let ask = ask(StateRef::Slot(8), View::Validators);
            assert_eq!(
                read(&chain.reader(), &ask, &by).unwrap_err(),
                ReadError::DeadlineExceeded,
                "after {passed} looks"
            );
        }
        let ask = ask(StateRef::Slot(8), View::Validators);
        assert!(read(&chain.reader(), &ask, &passes_after(11)).is_ok());
    }

    #[test]
    fn a_state_root_is_proven_finalized_after_its_decode() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        for root in [chain.genesis_state, chain.epoch_state] {
            let body = fetch_view(&chain, StateRef::StateRoot(root), View::Root).expect("state");
            assert!(body.finalized);
            assert_eq!(json_root(&body), hex_bytes(&root));
        }
    }

    /// cl-chain prunes the snapshot while a read transaction is open. That read still has each part.
    #[test]
    fn a_prune_during_a_read_leaves_the_parts_of_that_read() {
        let dir = tempfile::tempdir().expect("dir");
        let chain = Chain::open(dir.path(), true);
        let root = chain.epoch_state;
        let reader = chain.reader();
        let by = deadline();
        let copy = |values: &[std::borrow::Cow<'_, [u8]>]| {
            Ok(values
                .iter()
                .map(|value| value.to_vec())
                .collect::<Vec<_>>())
        };
        let parts = |snap: &Snapshot<'_>| Ok(snap.state_values(1, &root, copy)?.expect("a state"));
        let before = reader.read(&by, |snap, _| parts(snap)).unwrap().value;
        assert_eq!(before.len(), 3);
        let during = reader.read(&by, |snap, _| {
            let txn = txn::begin(chain.writer()).unwrap();
            assert!(states::delete(&txn, 1, &root).unwrap());
            txn::commit(txn, Update::Carry).unwrap();
            // This write must not take the pages of the parts.
            let txn = txn::begin(chain.writer()).unwrap();
            for part in 0..8 {
                states::put_part(&txn, 9, &root, part, &[0xff; 9_000]).unwrap();
            }
            txn::commit(txn, Update::Carry).unwrap();
            parts(snap)
        });
        assert!(during.unwrap().value == before);
        let after = fetch_view(&chain, StateRef::StateRoot(root), View::Root);
        assert_eq!(after.unwrap_err(), ReadError::NotFound);
    }

    /// Where the time of an open goes, for a state of the size of the Hoodi one: 1,664,885 validators,
    /// about 234 MB of SSZ, in parts of 16 MiB.
    #[test]
    #[ignore = "measures the open of a 234 MB state; run it by name, optimized"]
    fn measures_the_open_of_a_hoodi_sized_state() {
        const COUNT: u64 = 1_664_885;
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut state = consensus_types::fulu::BeaconState::<Mainnet>::default();
        let mut validators = Vec::new();
        for index in 0..COUNT {
            let mut pubkey = [0; 48];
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
        let balances = (0..COUNT).map(|_| 32_000_000_000 + random() % 20_000_000);
        state.balances = milhouse::List::try_from_iter(balances).unwrap();
        state.previous_epoch_participation =
            milhouse::List::try_from_iter((0..COUNT).map(|_| 7)).unwrap();
        state.current_epoch_participation =
            milhouse::List::try_from_iter((0..COUNT).map(|_| 7)).unwrap();
        state.inactivity_scores =
            milhouse::List::try_from_iter((0..COUNT).map(|index| index % 3)).unwrap();
        let root = state.tree_hash_root().0;
        let ssz = ssz::Encode::as_ssz_bytes(&state);
        drop(state);
        let parts: Vec<Vec<u8>> = ssz
            .chunks(16 << 20)
            .map(|piece| snap::raw::Encoder::new().compress_vec(piece).unwrap())
            .collect();
        let stored: usize = parts.iter().map(Vec::len).sum();
        println!("ssz {} parts {} stored {stored}", ssz.len(), parts.len());
        drop(ssz);
        let schedule = *crate::fixture::minimal_link().schedule();
        for _ in 0..5 {
            let start = Instant::now();
            let copied = parts.clone();
            let copy = start.elapsed();
            let raw = inflate(&copied, &deadline()).unwrap();
            let inflated = start.elapsed();
            drop(copied);
            let state = BeaconState::<Mainnet>::from_ssz_bytes_by_slot(&raw, &schedule).unwrap();
            let decoded = start.elapsed();
            drop(raw);
            let state = verified(state, root, &deadline()).unwrap();
            let hashed = start.elapsed();
            println!(
                "copy {copy:?} inflate {:?} decode {:?} hash {:?} all {hashed:?}",
                inflated - copy,
                decoded - inflated,
                hashed - decoded
            );
            drop(state);
        }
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

    /// #2147 at a scale of 1 to 16: 150,000 validators (24 MB of SSZ) in parts of 1 MiB, where Hoodi has
    /// 1.74 million in parts of 16 MiB. `root`, `fork` and `finality_checkpoints` took the decoded state
    /// before, which is 70 MB of heap for 100,000 validators. Now each takes less than a third of the SSZ.
    #[test]
    fn a_fixed_view_of_a_large_state_takes_a_fraction_of_its_ssz() {
        let (ssz, root, _) = state_of(150_000);
        let store = stored(&ssz, root, 1 << 20);
        let reader = store.reader();
        let limit = ssz.len() / 3;
        drop(ssz);
        for view in [View::Root, View::Fork, View::Finality] {
            let ask = mainnet(root, view, Vec::new());
            let (body, peak) = crate::testkit::heap::peak_of(|| read(&reader, &ask, &deadline()));
            assert!(body.unwrap().value.json.starts_with(b"{\"data\":{"));
            assert!(
                peak < limit,
                "a view took {peak} bytes, the limit is {limit}"
            );
        }
    }

    /// The balances that a walk shows.
    struct Balances(Vec<u64>);

    impl walk::Taps for Balances {
        fn balance(&mut self, _: usize, gwei: u64) -> Result<(), ReadError> {
            self.0.push(gwei);
            Ok(())
        }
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
        let mut balances = Balances(Vec::new());
        for bytes in ssz.chunks(piece) {
            walk.feed(bytes, &mut balances, &deadline())?;
        }
        Ok((walk.root()?, balances.0))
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
