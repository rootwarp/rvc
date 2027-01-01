//! The hash of a stored state, from its SSZ as the pieces come.
//!
//! The SSZ of a `BeaconState` is its fixed part, then each field of a variable size in the order of the
//! fields. A [`Walk`] keeps the fixed part and hashes the rest as it passes. A list or a vector is
//! hashed item by item, and every other field is decoded alone. So a walk holds the fixed part (2.7 MB
//! with the Mainnet preset) and no tree of the validators, for a registry of any size.
//!
//! The hash is the one that `tree_hash_root` of the decoded state gives: the tests compare the two for
//! both forks. [`Taps`] sees each validator and each balance as the walk passes it.

use consensus_types::forked::fork_at_slot;
use consensus_types::primitives::KZGCommitment;
use consensus_types::{fulu, gloas, EthSpec, ForkName, ForkSchedule, Mainnet, Minimal};
use milhouse::{List, ProgressiveList, UpdateMap, Value, Vector};
use ssz::{Decode, Encode};
use store_schema::keys::Root;
use tree_hash::{
    mix_in_active_fields, mix_in_length, Hash256, MerkleHasher, ProgressiveMerkleHasher, TreeHash,
    TreeHashType,
};
use typenum::Unsigned;

use super::DEADLINE_ROWS;
use crate::reader::{Deadline, ReadError};

/// `genesis_time` (8) and `genesis_validators_root` (32), then `slot`.
pub(super) const SLOT_AT: usize = 40;

/// What a walk shows of the registry as it passes.
pub(crate) trait Taps {
    /// The registry starts. An error ends the walk.
    fn begin(&mut self, _validators: usize) -> Result<(), ReadError> {
        Ok(())
    }
    /// The SSZ of the validator `index`.
    fn validator(&mut self, _index: usize, _ssz: &[u8]) {}
    /// The balance `index`. An error ends the walk.
    fn balance(&mut self, _index: usize, _gwei: u64) -> Result<(), ReadError> {
        Ok(())
    }
}

impl Taps for () {}

type RootOf = fn(&[u8]) -> Option<Hash256>;
type Layout = Vec<(&'static str, Kind)>;

fn root_of<T: Decode + TreeHash>(ssz: &[u8]) -> Option<Hash256> {
    T::from_ssz_bytes(ssz)
        .ok()
        .map(|value| value.tree_hash_root())
}

/// How a field is hashed.
#[derive(Clone, Copy)]
enum Kind {
    /// Decoded alone. `len` is its size in the fixed part. It is `None` for a variable size, which has
    /// `max` bytes at most.
    Whole {
        len: Option<usize>,
        max: usize,
        root: RootOf,
    },
    Items(Items),
}

/// Items of `item` bytes each. `root` is `None` for a basic type, whose bytes are the leaves.
#[derive(Clone, Copy)]
struct Items {
    item: usize,
    root: Option<RootOf>,
    shape: Shape,
}

#[derive(Clone, Copy)]
enum Shape {
    /// `Vector[T, N]`, in the fixed part.
    Vector(usize),
    /// `List[T, N]`.
    List(usize),
    /// `ProgressiveList[T]`.
    Progressive,
}

/// A list or a vector that a walk hashes item by item.
trait ItemWise {
    fn kind() -> Kind;
}

fn items<T: Decode + TreeHash>(shape: Shape) -> Kind {
    let basic = T::tree_hash_type() == TreeHashType::Basic;
    Kind::Items(Items {
        // 0 is refused when the field opens: an item of a variable size has no place here.
        item: if T::is_ssz_fixed_len() {
            T::ssz_fixed_len()
        } else {
            0
        },
        root: (!basic).then_some(root_of::<T> as RootOf),
        shape,
    })
}

impl<T: Value + Send + Sync, N: Unsigned, U: UpdateMap<T>> ItemWise for Vector<T, N, U> {
    fn kind() -> Kind {
        items::<T>(Shape::Vector(N::to_usize()))
    }
}

impl<T: Value + Send + Sync, N: Unsigned, U: UpdateMap<T>> ItemWise for List<T, N, U> {
    fn kind() -> Kind {
        items::<T>(Shape::List(N::to_usize()))
    }
}

impl<T: Value + Send + Sync, U: UpdateMap<T>> ItemWise for ProgressiveList<T, U> {
    fn kind() -> Kind {
        items::<T>(Shape::Progressive)
    }
}

/// A field of a fixed size that is decoded alone. The type is the one of the field that `_of` names.
fn whole<S, T: Decode + TreeHash>(_of: fn(&S) -> &T) -> Kind {
    Kind::Whole {
        len: T::is_ssz_fixed_len().then(T::ssz_fixed_len),
        // A field of a variable size has no room here: `held` names it, with its bound.
        max: 0,
        root: root_of::<T>,
    }
}

/// A field of a variable size that is decoded alone: its bytes are held until its end.
fn held<S, T: Decode + TreeHash + Bounded>(_of: fn(&S) -> &T) -> Kind {
    Kind::Whole {
        len: None,
        max: T::max_len(),
        root: root_of::<T>,
    }
}

/// A container of a variable size, for the bytes of its largest valid value: the ones of the empty
/// value, and each item that its list has room for. Each field is named, so a new one does not compile
/// until it is counted.
pub(super) trait Bounded {
    fn max_len() -> usize;
}

impl<E: EthSpec> Bounded for fulu::ExecutionPayloadHeader<E> {
    fn max_len() -> usize {
        let empty = Self::default();
        #[rustfmt::skip]
        let Self {
            parent_hash: _, fee_recipient: _, state_root: _, receipts_root: _, logs_bloom: _,
            prev_randao: _, block_number: _, gas_limit: _, gas_used: _, timestamp: _, extra_data: _,
            base_fee_per_gas: _, block_hash: _, transactions_root: _, withdrawals_root: _,
            blob_gas_used: _, excess_blob_gas: _,
        } = &empty;
        // `extra_data` is its only list, and a list of bytes.
        empty.ssz_bytes_len() + E::MaxExtraDataBytes::to_usize()
    }
}

impl<E: EthSpec> Bounded for gloas::ExecutionPayloadBid<E> {
    fn max_len() -> usize {
        let empty = Self::default();
        #[rustfmt::skip]
        let Self {
            parent_block_hash: _, parent_block_root: _, block_hash: _, prev_randao: _,
            fee_recipient: _, gas_limit: _, builder_index: _, slot: _, value: _, execution_payment: _,
            blob_kzg_commitments: _, execution_requests_root: _,
        } = &empty;
        // `blob_kzg_commitments` is its only list.
        let commitment = <KZGCommitment as Decode>::ssz_fixed_len();
        empty.ssz_bytes_len() + E::MaxBlobCommitmentsPerBlock::to_usize() * commitment
    }
}

fn each<S, L: ItemWise>(_of: fn(&S) -> &L) -> Kind {
    L::kind()
}

/// The fields of a state in their order. `named` names each one, so a new field of the container does not
/// compile until it is in the list.
macro_rules! fields {
    ($fork:ident, $spec:ident: $($how:ident $name:ident,)*) => {{
        #[allow(dead_code)]
        fn named<E: EthSpec>(state: $fork::BeaconState<E>) {
            let $fork::BeaconState { $($name: _),* } = state;
        }
        vec![$((stringify!($name), $how(|state: &$fork::BeaconState<$spec>| &state.$name))),*]
    }};
}

/// The fork of a state at `slot`, and its fields.
fn layout<E: EthSpec>(schedule: &ForkSchedule, slot: u64) -> Result<(ForkName, Layout), ReadError> {
    let fork = fork_at_slot::<E>(schedule, slot).map_err(|_| ReadError::Internal)?;
    let fields = match fork {
        ForkName::Fulu => fields!(fulu, E:
            whole genesis_time, whole genesis_validators_root, whole slot, whole fork,
            whole latest_block_header, each block_roots, each state_roots, each historical_roots,
            whole eth1_data, each eth1_data_votes, whole eth1_deposit_index, each validators,
            each balances, each randao_mixes, each slashings, each previous_epoch_participation,
            each current_epoch_participation, whole justification_bits,
            whole previous_justified_checkpoint, whole current_justified_checkpoint,
            whole finalized_checkpoint, each inactivity_scores, whole current_sync_committee,
            whole next_sync_committee, held latest_execution_payload_header,
            whole next_withdrawal_index, whole next_withdrawal_validator_index,
            each historical_summaries, whole deposit_requests_start_index,
            whole deposit_balance_to_consume, whole exit_balance_to_consume,
            whole earliest_exit_epoch, whole consolidation_balance_to_consume,
            whole earliest_consolidation_epoch, each pending_deposits,
            each pending_partial_withdrawals, each pending_consolidations, each proposer_lookahead,
        ),
        ForkName::Gloas => fields!(gloas, E:
            whole genesis_time, whole genesis_validators_root, whole slot, whole fork,
            whole latest_block_header, each block_roots, each state_roots, each historical_roots,
            whole eth1_data, each eth1_data_votes, whole eth1_deposit_index, each validators,
            each balances, each randao_mixes, each slashings, each previous_epoch_participation,
            each current_epoch_participation, whole justification_bits,
            whole previous_justified_checkpoint, whole current_justified_checkpoint,
            whole finalized_checkpoint, each inactivity_scores, whole current_sync_committee,
            whole next_sync_committee, whole latest_block_hash, whole next_withdrawal_index,
            whole next_withdrawal_validator_index, each historical_summaries,
            whole deposit_requests_start_index, whole deposit_balance_to_consume,
            whole exit_balance_to_consume, whole earliest_exit_epoch,
            whole consolidation_balance_to_consume, whole earliest_consolidation_epoch,
            each pending_deposits, each pending_partial_withdrawals, each pending_consolidations,
            each proposer_lookahead, each builders, whole next_withdrawal_builder_index,
            whole execution_payload_availability, each builder_pending_payments,
            each builder_pending_withdrawals, held latest_execution_payload_bid,
            each payload_expected_withdrawals, each ptc_window,
        ),
    };
    Ok((fork, fields))
}

enum Merkle {
    Binary(MerkleHasher),
    Progressive(ProgressiveMerkleHasher),
}

impl Merkle {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ReadError> {
        match self {
            Self::Binary(hasher) => hasher.write(bytes).map_err(|_| ReadError::Internal),
            Self::Progressive(hasher) => hasher.write(bytes).map_err(|_| ReadError::Internal),
        }
    }

    fn finish(self) -> Result<Hash256, ReadError> {
        match self {
            Self::Binary(hasher) => hasher.finish().map_err(|_| ReadError::Internal),
            Self::Progressive(hasher) => hasher.finish().map_err(|_| ReadError::Internal),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tap {
    None,
    Validators,
    Balances,
}

/// `visit` for each item of `len` bytes in `carry` and then `bytes`. The start of an item whose end is
/// in later bytes stays in `carry`.
pub(super) fn each_item(
    carry: &mut Vec<u8>,
    mut bytes: &[u8],
    len: usize,
    mut visit: impl FnMut(&[u8]) -> Result<(), ReadError>,
) -> Result<(), ReadError> {
    if !carry.is_empty() {
        let (now, later) = bytes.split_at((len - carry.len()).min(bytes.len()));
        carry.extend_from_slice(now);
        bytes = later;
        if carry.len() < len {
            return Ok(());
        }
        visit(carry)?;
        carry.clear();
    }
    let mut items = bytes.chunks_exact(len);
    items.by_ref().try_for_each(&mut visit)?;
    carry.extend_from_slice(items.remainder());
    Ok(())
}

/// The hash of one list or vector, as its bytes come.
struct ItemRun {
    items: Items,
    merkle: Merkle,
    /// The start of an item whose end is in the next bytes.
    carry: Vec<u8>,
    count: usize,
    done: usize,
    tap: Tap,
}

impl ItemRun {
    /// A run over `len` bytes. A length that is not whole items, or more items than the type has room
    /// for, is refused.
    fn new(items: Items, len: usize, tap: Tap) -> Result<Self, ReadError> {
        if items.item == 0 || !len.is_multiple_of(items.item) {
            return Err(ReadError::Internal);
        }
        let count = len / items.item;
        let leaves = |limit: usize| match items.root {
            Some(_) => limit,
            None => limit.saturating_mul(items.item).div_ceil(32),
        };
        let merkle = match items.shape {
            Shape::Vector(exact) if count != exact => return Err(ReadError::Internal),
            Shape::List(limit) if count > limit => return Err(ReadError::Internal),
            Shape::Vector(limit) | Shape::List(limit) => {
                Merkle::Binary(MerkleHasher::with_leaves(leaves(limit)))
            }
            Shape::Progressive => Merkle::Progressive(ProgressiveMerkleHasher::new()),
        };
        Ok(Self {
            items,
            merkle,
            carry: Vec::new(),
            count,
            done: 0,
            tap,
        })
    }

    fn feed(
        &mut self,
        bytes: &[u8],
        taps: &mut dyn Taps,
        deadline: &Deadline,
    ) -> Result<(), ReadError> {
        if self.items.root.is_none() && self.tap == Tap::None {
            return self.merkle.write(bytes);
        }
        let mut carry = std::mem::take(&mut self.carry);
        let fed = each_item(&mut carry, bytes, self.items.item, |ssz| {
            if self.done.is_multiple_of(DEADLINE_ROWS) {
                deadline.check()?;
            }
            self.one(ssz, taps)
        });
        self.carry = carry;
        fed
    }

    fn one(&mut self, ssz: &[u8], taps: &mut dyn Taps) -> Result<(), ReadError> {
        match self.items.root {
            Some(root) => {
                let root = root(ssz).ok_or(ReadError::Internal)?;
                self.merkle.write(root.as_slice())?;
            }
            None => self.merkle.write(ssz)?,
        }
        match self.tap {
            Tap::Validators => taps.validator(self.done, ssz),
            Tap::Balances => {
                let gwei = ssz.try_into().map_err(|_| ReadError::Internal)?;
                taps.balance(self.done, u64::from_le_bytes(gwei))?;
            }
            Tap::None => {}
        }
        self.done += 1;
        Ok(())
    }

    fn finish(self) -> Result<Hash256, ReadError> {
        if !self.carry.is_empty() {
            return Err(ReadError::Internal);
        }
        let root = self.merkle.finish()?;
        Ok(match self.items.shape {
            Shape::Vector(_) => root,
            Shape::List(_) | Shape::Progressive => mix_in_length(&root, self.count),
        })
    }
}

struct Field {
    name: &'static str,
    kind: Kind,
    /// Where the field, or its offset, is in the fixed part.
    at: usize,
    /// The end of its bytes, for a field of a variable size.
    end: usize,
    root: Option<Hash256>,
}

impl Field {
    /// Its bytes in the fixed part: its value, or the 4 of its offset.
    fn fixed_len(&self) -> usize {
        match self.kind {
            Kind::Whole { len, .. } => len.unwrap_or(4),
            Kind::Items(Items {
                item,
                shape: Shape::Vector(count),
                ..
            }) => item.saturating_mul(count),
            Kind::Items(_) => 4,
        }
    }

    fn is_fixed(&self) -> bool {
        match self.kind {
            Kind::Whole { len, .. } => len.is_some(),
            Kind::Items(items) => matches!(items.shape, Shape::Vector(_)),
        }
    }
}

/// The bytes of the open field of a variable size.
enum Run {
    Closed,
    Whole(Vec<u8>),
    Items(Box<ItemRun>),
}

/// One pass over the SSZ of a state.
pub(crate) struct Walk {
    fields: Vec<Field>,
    /// The container is a progressive one (Gloas).
    progressive: bool,
    /// The fixed part, whole once [`Self::feed`] passed it.
    head: Vec<u8>,
    head_len: usize,
    total: usize,
    /// The bytes fed.
    at: usize,
    /// The field that the bytes at `at` are of: an index of `fields`, their number after the last one.
    open: usize,
    run: Run,
}

impl Walk {
    /// A walk over `total` bytes of SSZ that start with `first`, as the fork of the slot of the state.
    ///
    /// # Errors
    ///
    /// [`ReadError::Internal`] when `first` has no slot, or the schedule has no fork for it.
    pub(crate) fn open(
        first: &[u8],
        total: usize,
        spe: u64,
        schedule: &ForkSchedule,
    ) -> Result<Self, ReadError> {
        let slot = first.get(SLOT_AT..SLOT_AT + 8).ok_or(ReadError::Internal)?;
        let slot = u64::from_le_bytes(slot.try_into().map_err(|_| ReadError::Internal)?);
        let (fork, layout) = match spe {
            8 => layout::<Minimal>(schedule, slot)?,
            _ => layout::<Mainnet>(schedule, slot)?,
        };
        let mut at = 0usize;
        let mut fields = Vec::with_capacity(layout.len());
        for (name, kind) in layout {
            let field = Field {
                name,
                kind,
                at,
                end: 0,
                root: None,
            };
            at = at.saturating_add(field.fixed_len());
            fields.push(field);
        }
        if total < at {
            return Err(ReadError::Internal);
        }
        Ok(Self {
            open: fields.len(),
            fields,
            progressive: fork == ForkName::Gloas,
            // The length is the one of the types, not one that the bytes declare.
            head: Vec::with_capacity(at),
            head_len: at,
            total,
            at: 0,
            run: Run::Closed,
        })
    }

    /// The next bytes of the SSZ.
    ///
    /// # Errors
    ///
    /// [`ReadError::Internal`] for bytes that are not the SSZ of a state of this fork, the error of
    /// [`Taps::begin`], and [`ReadError::DeadlineExceeded`].
    pub(crate) fn feed(
        &mut self,
        mut bytes: &[u8],
        taps: &mut dyn Taps,
        deadline: &Deadline,
    ) -> Result<(), ReadError> {
        if bytes.len() > self.total - self.at {
            return Err(ReadError::Internal);
        }
        if self.head.len() < self.head_len {
            let take = (self.head_len - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..take]);
            self.at += take;
            bytes = &bytes[take..];
            if self.head.len() < self.head_len {
                return Ok(());
            }
            self.pass_head(deadline)?;
            self.next_field(0, taps)?;
        }
        while !bytes.is_empty() {
            let end = self.fields.get(self.open).ok_or(ReadError::Internal)?.end;
            let take = (end - self.at).min(bytes.len());
            match &mut self.run {
                Run::Whole(held) => held.extend_from_slice(&bytes[..take]),
                Run::Items(run) => run.feed(&bytes[..take], taps, deadline)?,
                Run::Closed => return Err(ReadError::Internal),
            }
            self.at += take;
            bytes = &bytes[take..];
            if self.at == end {
                self.close()?;
                self.next_field(self.open + 1, taps)?;
            }
        }
        Ok(())
    }

    /// The fixed part is whole: the root of each field in it, and the bytes of each other field from the
    /// offsets.
    fn pass_head(&mut self, deadline: &Deadline) -> Result<(), ReadError> {
        let mut end = self.total;
        for field in self.fields.iter_mut().rev() {
            let bytes = self
                .head
                .get(field.at..field.at + field.fixed_len())
                .ok_or(ReadError::Internal)?;
            if field.is_fixed() {
                field.root = Some(match field.kind {
                    Kind::Whole { root, .. } => root(bytes).ok_or(ReadError::Internal)?,
                    Kind::Items(items) => {
                        let mut run = ItemRun::new(items, bytes.len(), Tap::None)?;
                        run.feed(bytes, &mut (), deadline)?;
                        run.finish()?
                    }
                });
                continue;
            }
            let offset = u32::from_le_bytes(bytes.try_into().map_err(|_| ReadError::Internal)?);
            let start = usize::try_from(offset).map_err(|_| ReadError::Internal)?;
            if start < self.head_len || start > end {
                return Err(ReadError::Internal);
            }
            // The bytes of this field end where the next one starts.
            field.end = end;
            end = start;
        }
        // The first field of a variable size starts where the fixed part ends.
        if end != self.head_len && self.fields.iter().any(|field| !field.is_fixed()) {
            return Err(ReadError::Internal);
        }
        Ok(())
    }

    /// Opens the first field of a variable size from `from` that has bytes. One with none is closed at
    /// once.
    fn next_field(&mut self, from: usize, taps: &mut dyn Taps) -> Result<(), ReadError> {
        self.open = from;
        while let Some(field) = self.fields.get(self.open) {
            if !field.is_fixed() {
                let len = field.end - self.at;
                self.run = match field.kind {
                    Kind::Whole { max, .. } if len > max => return Err(ReadError::Internal),
                    Kind::Whole { .. } => Run::Whole(Vec::with_capacity(len)),
                    Kind::Items(items) => {
                        let tap = match field.name {
                            "validators" => Tap::Validators,
                            "balances" => Tap::Balances,
                            _ => Tap::None,
                        };
                        let run = ItemRun::new(items, len, tap)?;
                        if tap == Tap::Validators {
                            taps.begin(run.count)?;
                        }
                        Run::Items(Box::new(run))
                    }
                };
                if len > 0 {
                    return Ok(());
                }
                self.close()?;
            }
            self.open += 1;
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), ReadError> {
        let field = self.fields.get_mut(self.open).ok_or(ReadError::Internal)?;
        field.root = Some(
            match (std::mem::replace(&mut self.run, Run::Closed), field.kind) {
                (Run::Whole(held), Kind::Whole { root, .. }) => {
                    root(&held).ok_or(ReadError::Internal)?
                }
                (Run::Items(run), _) => run.finish()?,
                _ => return Err(ReadError::Internal),
            },
        );
        Ok(())
    }

    /// The hash of the state, once each byte was fed.
    ///
    /// # Errors
    ///
    /// [`ReadError::Internal`] before the last byte.
    pub(crate) fn root(&self) -> Result<Root, ReadError> {
        if self.at != self.total || self.head.len() != self.head_len {
            return Err(ReadError::Internal);
        }
        let mut merkle = if self.progressive {
            Merkle::Progressive(ProgressiveMerkleHasher::new())
        } else {
            Merkle::Binary(MerkleHasher::with_leaves(self.fields.len()))
        };
        let mut active = [0u8; 32];
        for (index, field) in self.fields.iter().enumerate() {
            merkle.write(field.root.ok_or(ReadError::Internal)?.as_slice())?;
            *active.get_mut(index / 8).ok_or(ReadError::Internal)? |= 1 << (index % 8);
        }
        let root = merkle.finish()?;
        Ok(if self.progressive {
            mix_in_active_fields(&root, active).0
        } else {
            root.0
        })
    }

    fn field(&self, name: &str) -> Result<&Field, ReadError> {
        if self.head.len() != self.head_len {
            return Err(ReadError::Internal);
        }
        let mut fields = self.fields.iter();
        fields
            .find(|field| field.name == name)
            .ok_or(ReadError::Internal)
    }

    /// The field `name` of the fixed part.
    ///
    /// # Errors
    ///
    /// [`ReadError::Internal`] before the fixed part is whole, and for a field that is not in it.
    pub(crate) fn get<T: Decode>(&self, name: &str) -> Result<T, ReadError> {
        let field = self.field(name)?;
        let bytes = self.head.get(field.at..field.at + field.fixed_len());
        match bytes {
            Some(bytes) if field.is_fixed() => {
                T::from_ssz_bytes(bytes).map_err(|_| ReadError::Internal)
            }
            _ => Err(ReadError::Internal),
        }
    }

    /// Where the bytes of the list `name` start and end in the SSZ.
    ///
    /// # Errors
    ///
    /// [`ReadError::Internal`] before the fixed part is whole, and for a field that is in it.
    pub(crate) fn span(&self, name: &str) -> Result<(usize, usize), ReadError> {
        let field = self.field(name)?;
        let offset = self
            .head
            .get(field.at..field.at + 4)
            .ok_or(ReadError::Internal)?;
        let offset = u32::from_le_bytes(offset.try_into().map_err(|_| ReadError::Internal)?);
        match usize::try_from(offset) {
            Ok(start) if !field.is_fixed() => Ok((start, field.end)),
            _ => Err(ReadError::Internal),
        }
    }
}
