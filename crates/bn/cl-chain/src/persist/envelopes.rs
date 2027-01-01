//! The execution payload envelopes of the imports, in the MDBX `envelopes` table.
//!
//! [`write()`] stores one after the EL's verdict, before the payload counts for the head and before
//! its frame in `import.log`. So a row with no frame is a payload that the core did not import: the
//! envelope comes again and the same row is written over itself.
//!
//! **The budget.** A row above finality is charged to [`Kind::Envelopes`]. The budget can refuse it.
//! The payload is then imported without its row, as a block is without its state snapshot: the node
//! must follow the chain. What serves the envelopes of a chain must stop there. A refusal deletes
//! nothing: other bytes that the budget refuses leave the row that the block has, and its charge.
//! The budget has the length of each charged row ([`Budget::fill_rows`]): a row has a charge while the budget
//! has it, and a row that is deleted gives that charge back.
//!
//! **A full map.** The caller treats it as a refusal of the budget, and counts it in
//! [`EnvelopeMetrics`]: the node must not lose its payloads because an old row has no room.
//!
//! **The prune** ([`prune`]). Each import transaction deletes some of the rows that the finalized
//! chain does not use: the ones of blocks off that chain, and the ones whose next block builds on the
//! EMPTY node. It goes up from where the last one stopped ([`ENVELOPES_SETTLED_KEY`]). Finality of a
//! block does not settle its own payload, so the row of the finalized block waits for the next
//! finality. A finalized row stays while [`keep_envelope`] says so.
//!
//! **No read of a row that stays** ([`Known`]). MDBX reads the first page of a large value to give its
//! key, and that page is mostly not in memory for a row that is some epochs old. So the prune takes the
//! hashes of the bids and the keys of the envelopes from memory, for each row that this process wrote.
//! It reads the page of a row only to delete it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::ControlFlow;
use std::sync::{Mutex, MutexGuard, PoisonError};

use consensus_types::forked::fork_at_slot;
use consensus_types::{EthSpec, ForkName, ForkSchedule};
use libmdbx::WriteFlags;
use network_config::ChainConfig;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use store_schema::keys::{decode_slot_root_key, slot_root_key, Root, ENVELOPES_SETTLED_KEY};
use store_schema::tables::{BLOCKS, ENVELOPES, META};
use store_schema::txn::{ReadTxn, RwTxn};
use store_schema::{blocks, envelopes, finalized, stamp, Error};

use crate::persist::budget::{
    each_key, fill_rows, keep_envelope, recount, Branch, Budget, EnvelopeWindow, Kind,
};

/// The most blocks whose payloads one prune settles \[est\]. It reads the bid of each, on the core
/// thread. A finality that comes back after two weeks has 100,800 blocks, which take 394 imports. A
/// chain makes at most 32 blocks in each epoch, so also one prune in each epoch keeps up.
pub const MAX_SETTLED_PER_PRUNE: usize = 256;

/// The most rows that one prune deletes because they are older than the serve window. Finality moves
/// by one epoch at a time, so 32 rows are normal. After a long stop there can be many more, and the
/// next prunes take the rest: the core thread does not stall on them.
pub const MAX_EXPIRED_PER_PRUNE: usize = 1024;

/// What [`write()`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The row is in the transaction.
    Stored,
    /// The transaction is as it was: the budget refused the row, or the finalized chain does not use
    /// the payload. An older row of the block stays.
    Ignored,
}

/// The metrics of the rows that the core writes.
#[derive(Clone, Debug)]
pub struct EnvelopeMetrics {
    /// `chain_envelope_write_seconds`: one write of a row, with its durable commit.
    pub(crate) write_seconds: Histogram,
    /// `chain_envelope_map_full_total`: payloads imported with no row, because the map of the store is
    /// full.
    pub(crate) map_full: Counter,
}

impl Default for EnvelopeMetrics {
    fn default() -> Self {
        Self {
            // 1 ms to 8 s.
            write_seconds: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
            map_full: Counter::default(),
        }
    }
}

impl EnvelopeMetrics {
    /// Registers them in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_envelope_write_seconds",
            "Time to write one payload envelope to the store, on the core thread",
            metrics.write_seconds.clone(),
        );
        registry.register(
            "chain_envelope_map_full",
            "Payloads imported without their envelope: the map of the store is full",
            metrics.map_full.clone(),
        );
        metrics
    }
}

/// What [`prune`] keeps.
#[derive(Clone, Copy, Debug)]
pub struct Retain<'a> {
    /// The slot of the block of the finalized checkpoint.
    pub finalized_slot: u64,
    /// The epoch of the wall clock.
    pub current_epoch: u64,
    /// The serve window.
    pub window: &'a EnvelopeWindow,
}

/// What the writer knows of the rows that it wrote, with no read of a table: the hashes of the bid of
/// each block, and the key of each envelope row, from the slot [`Known::above`] up.
///
/// [`prune`] and [`drop_unverified`] take them from here. The tables still give the rows below that
/// slot, which are the ones of before the start of the process, until finality passes them.
///
/// A transaction that does not commit takes its changes of the envelope keys back (`undo`).
/// The hashes of a bid follow from the root of its block, so the ones of a block that did not commit
/// are not wrong.
#[derive(Debug, Default)]
pub struct Known(Mutex<Rows>);

#[derive(Debug, Default)]
struct Rows {
    /// The slot from which each row of `blocks` and of `envelopes` is here. `None`: no row is.
    from: Option<u64>,
    /// The `block_hash` and the `parent_block_hash` of the bid of each Gloas block.
    bids: BTreeMap<(u64, Root), (Root, Root)>,
    /// The key of each envelope row.
    envelopes: BTreeSet<(u64, Root)>,
    /// Each change of `envelopes` since the last [`Known::keep`], oldest first: the key, and whether
    /// it was there.
    undo: Vec<((u64, Root), bool)>,
    /// The slot that [`settle`] came to in this transaction. [`Known::keep`] drops the rows below it.
    settled: Option<u64>,
    /// The last look for expired rows that found each one ([`expired`]).
    looked: Option<Looked>,
}

/// What a look for expired rows saw. While the window keeps the slot of `first_kept`, it keeps each
/// later row too. So the next look finds no row, unless a new row came below `first_kept`.
#[derive(Debug)]
struct Looked {
    window: EnvelopeWindow,
    /// The first row, not of the anchor, that the window kept. `None`: the table had no such row.
    first_kept: Option<(u64, Root)>,
    /// Whether the transaction of the look committed, and with it the delete of the rows that the look
    /// found.
    committed: bool,
}

impl Known {
    /// Knows each row that is stored after this call. `txn` sees each row that is stored now: a read
    /// transaction before the first write of the process. It reads the key of the last block.
    ///
    /// # Errors
    ///
    /// The env's, or [`Error::Corrupt`] for a key that does not decode.
    pub fn above(txn: &impl ReadTxn) -> Result<Self, Error> {
        let table = txn.open_table(Some(BLOCKS))?;
        let from = match txn.cursor(&table)?.last::<Vec<u8>, ()>()? {
            Some((key, ())) => {
                let last = decode_slot_root_key(&key).ok_or(Error::Corrupt { table: BLOCKS })?;
                last.0.saturating_add(1)
            }
            None => 0,
        };
        let rows = Rows {
            from: Some(from),
            ..Rows::default()
        };
        Ok(Self(Mutex::new(rows)))
    }

    fn rows(&self) -> MutexGuard<'_, Rows> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The slot from which the rows are here. `u64::MAX` if none is.
    fn from(&self) -> u64 {
        self.rows().from.unwrap_or(u64::MAX)
    }

    /// Notes the block `root` at `slot`, whose SSZ is `ssz`, in the transaction that stores it.
    pub(crate) fn block<E: EthSpec>(
        &self,
        schedule: &ForkSchedule,
        slot: u64,
        root: &Root,
        ssz: &[u8],
    ) {
        let gloas = fork_at_slot::<E>(schedule, slot).is_ok_and(|fork| fork == ForkName::Gloas);
        if let Some(hashes) = gloas.then(|| blocks::bid_hashes(ssz)).flatten() {
            self.rows().bids.insert((slot, *root), hashes);
        }
    }

    /// The hashes of the bid of the block `root` at `slot`, if the block is here.
    fn bid(&self, slot: u64, root: &Root) -> Option<(Root, Root)> {
        self.rows().bids.get(&(slot, *root)).copied()
    }

    /// Notes that the transaction stored (`there`) or deleted the envelope row of the block `root` at
    /// `slot`.
    pub(crate) fn set(&self, slot: u64, root: &Root, there: bool) {
        let key = (slot, *root);
        let mut rows = self.rows();
        // The window can be above a new row that is below the first row that it kept.
        let below = |looked: &Looked| looked.first_kept.is_none_or(|first| key < first);
        if there && rows.looked.as_ref().is_some_and(below) {
            rows.looked = None;
        }
        if rows.from.is_none_or(|from| slot < from) {
            return;
        }
        let was = if there {
            !rows.envelopes.insert(key)
        } else {
            rows.envelopes.remove(&key)
        };
        if was != there {
            rows.undo.push((key, was));
        }
    }

    /// The keys of the envelope rows from the slot `start` to the one before `end`. `start` is at or
    /// above [`Self::from`].
    fn envelopes(&self, start: u64, end: u64) -> Vec<(u64, Root)> {
        if start >= end {
            return Vec::new();
        }
        let range = (start, [0; 32])..(end, [0; 32]);
        self.rows().envelopes.range(range).copied().collect()
    }

    /// Keeps each change so far. Call it when the write transaction of the changes has committed, and
    /// only then.
    pub(crate) fn keep(&self) {
        let mut rows = self.rows();
        rows.undo.clear();
        if let Some(looked) = &mut rows.looked {
            looked.committed = true;
        }
        if let Some(to) = rows.settled.take() {
            // The next [`settle`] starts at `to`, and the table has the rows below it.
            rows.bids = rows.bids.split_off(&(to, [0; 32]));
            rows.envelopes = rows.envelopes.split_off(&(to, [0; 32]));
            rows.from = rows.from.map(|from| from.max(to));
        }
    }

    /// Takes back each change since [`Self::keep`]. Call it for a write transaction that did not
    /// commit.
    pub(crate) fn undo(&self) {
        let mut rows = self.rows();
        while let Some((key, was)) = rows.undo.pop() {
            if was {
                rows.envelopes.insert(key);
            } else {
                rows.envelopes.remove(&key);
            }
        }
        rows.settled = None;
        // The rows that the look of this transaction found are still there.
        if rows.looked.as_ref().is_some_and(|looked| !looked.committed) {
            rows.looked = None;
        }
    }
}

/// The serve window of `config` for a chain whose anchor is at `anchor_slot`. A config without the
/// values of the window gets one that keeps each row: nothing then says that a row is too old. Node
/// mode does not start on such a config.
#[must_use]
pub fn window(config: &ChainConfig, slots_per_epoch: u64, anchor_slot: u64) -> EnvelopeWindow {
    EnvelopeWindow::new(config, slots_per_epoch, anchor_slot).unwrap_or_else(|error| {
        tracing::warn!(%error, "no serve window: each finalized payload envelope is kept");
        EnvelopeWindow {
            gloas_fork_epoch: 0,
            min_epochs: u64::MAX,
            slots_per_epoch,
            anchor_slot,
        }
    })
}

/// Stores the envelope `ssz` in `txn` on `branch`, and charges it to `budget`, if there is one. A row
/// that it replaces gives its charge back, so the budget decides on the growth only. `known` gets the
/// key of the row.
///
/// # Errors
///
/// The env's, or [`Error::Envelope`] if `ssz` is no envelope of a stored block.
pub fn write(
    txn: &RwTxn<'_>,
    ssz: &[u8],
    branch: Branch,
    budget: Option<&Budget>,
    known: &Known,
) -> Result<Outcome, Error> {
    let (slot, root) =
        envelopes::slot_and_root(ssz).ok_or(Error::Envelope("not the SSZ of an envelope"))?;
    if envelopes::stored(txn, &root)?.is_some_and(|row| *row.ssz == *ssz) {
        return Ok(Outcome::Stored);
    }
    // A row below it would never be pruned as unused. The FULL blocks there had their payloads
    // verified before the next block came.
    if settled(txn)?.is_some_and(|settled| slot < settled) {
        tracing::debug!(
            slot,
            "payload envelope not stored: the finalized chain has no use for it"
        );
        return Ok(Outcome::Ignored);
    }
    let new = ssz.len() as u64;
    if let Some(budget) = budget {
        fill_rows(txn, budget, Kind::Envelopes, ENVELOPES)?;
        let charged = budget.row(Kind::Envelopes, slot, &root);
        if !replace_charge(txn, budget, branch, charged, new)? {
            tracing::warn!(
                slot,
                branch = branch.name(),
                bytes = ssz.len(),
                "payload envelope not stored: disk budget"
            );
            return Ok(Outcome::Ignored);
        }
    }
    envelopes::put(txn, ssz)?;
    known.set(slot, &root, true);
    if let Some(budget) = budget {
        // A finalized row has no charge ([`replace_charge`]).
        let charge = (branch != Branch::Finalized).then_some(new);
        budget.set_row(Kind::Envelopes, slot, &root, charge);
    }
    Ok(Outcome::Stored)
}

/// Charges a row of `new` bytes on `branch` in place of one with a charge of `old` bytes, if there is
/// one. `false` if the budget refuses it, and then `txn` and the rows of the budget are as they were.
fn replace_charge(
    txn: &RwTxn<'_>,
    budget: &Budget,
    branch: Branch,
    old: Option<u64>,
    new: u64,
) -> Result<bool, Error> {
    let kind = Kind::Envelopes;
    match old {
        Some(old) if branch == Branch::Finalized => budget.release(txn, kind, old, 1)?,
        // It asks for no room.
        Some(old) if new <= old => budget.release(txn, kind, old - new, 0)?,
        _ => {
            let (bytes, items) = old.map_or((new, 1), |old| (new - old, 0));
            return Ok(budget.admit(txn, kind, branch, bytes, items)?.admitted());
        }
    };
    Ok(true)
}

/// Deletes rows that the node does not keep (see the module docs): a limited number in each call, so
/// call it in each import. `finality_moved` says that the finalized slot of `retain` is a new one:
/// then the counter of the budget is set to the rows above it. It reads the first page of a row of
/// `blocks` or of `envelopes` only if `known` does not have the row, or to delete it.
///
/// # Errors
///
/// The env's, or [`Error::Corrupt`] for a row that does not decode.
pub fn prune<E: EthSpec>(
    txn: &RwTxn<'_>,
    schedule: &ForkSchedule,
    budget: &Budget,
    retain: &Retain<'_>,
    finality_moved: bool,
    known: &Known,
) -> Result<(), Error> {
    if finality_moved {
        recount(
            txn,
            budget,
            Kind::Envelopes,
            ENVELOPES,
            retain.finalized_slot,
        )?;
    }
    settle::<E>(txn, schedule, budget, known)?;
    delete(txn, Some(budget), known, &expired(txn, retain, known)?)
}

/// Deletes the rows above the slot `finalized` whose payload is not `verified` any more, and releases
/// their charge: the EL found the payload INVALID after its import. By-root answers serve each row
/// above finality. Returns how many rows went. `known` gives the keys of the rows that it has, and the
/// table gives the other ones.
///
/// # Errors
///
/// The env's.
pub fn drop_unverified(
    txn: &RwTxn<'_>,
    finalized: u64,
    budget: Option<&Budget>,
    known: &Known,
    verified: impl Fn(&Root) -> bool,
) -> Result<u64, Error> {
    let mut rows = Vec::new();
    let above = finalized.saturating_add(1);
    each_envelope(txn, known, above, u64::MAX, |slot, root| {
        if !verified(&root) {
            rows.push((slot, root));
        }
    })?;
    delete(txn, budget, known, &rows)?;
    Ok(rows.len() as u64)
}

/// Shows `visit` the key of each envelope row from the slot `start` to the one before `end`. `known`
/// gives the rows from [`Known::from`] up. The table gives the ones below it, and MDBX reads the first
/// page of each of them, and of the one after them.
fn each_envelope(
    txn: &impl ReadTxn,
    known: &Known,
    start: u64,
    end: u64,
    mut visit: impl FnMut(u64, Root),
) -> Result<(), Error> {
    let split = known.from().min(end);
    if start < split {
        each_key(txn, ENVELOPES, start, |slot, root| {
            if slot >= split {
                return ControlFlow::Break(());
            }
            visit(slot, root);
            ControlFlow::Continue(())
        })?;
    }
    for (slot, root) in known.envelopes(start.max(split), end) {
        visit(slot, root);
    }
    Ok(())
}

/// The `block_hash` and the `parent_block_hash` of the bid of the stored Gloas block `root` at `slot`,
/// from the table: MDBX reads the pages of the block that have them.
fn stored_bid(txn: &RwTxn<'_>, slot: u64, root: &Root) -> Result<(Root, Root), Error> {
    #[cfg(test)]
    crate::persist::budget::scan::saw(slot);
    let corrupt = Error::Corrupt { table: BLOCKS };
    let table = txn.open_table(Some(BLOCKS))?;
    let ssz = txn.get::<Cow<'_, [u8]>>(&table, &slot_root_key(slot, root))?;
    ssz.as_deref().and_then(blocks::bid_hashes).ok_or(corrupt)
}

/// The slot that [`settle`] goes on from.
fn settled(txn: &RwTxn<'_>) -> Result<Option<u64>, Error> {
    let meta = txn.open_table(Some(META))?;
    Ok(txn
        .get::<[u8; 8]>(&meta, ENVELOPES_SETTLED_KEY)?
        .map(u64::from_be_bytes))
}

/// Settles the payloads of the next [`MAX_SETTLED_PER_PRUNE`] blocks of the finalized slot index: the
/// row of a block that the index does not have is deleted, and so is the one of a block whose next
/// block builds on its EMPTY node.
///
/// The stamp moves that index, after the record of the import that moved finality. So no row is
/// settled on a finality that a restart does not have.
///
/// The index gives the roots of the chain. The hashes of a bid come from `known`, and from the stored
/// block only if `known` does not have it.
fn settle<E: EthSpec>(
    txn: &RwTxn<'_>,
    schedule: &ForkSchedule,
    budget: &Budget,
    known: &Known,
) -> Result<(), Error> {
    let (Some(stamp), Some(floor)) = (stamp::read(txn)?, finalized::indexed_from(txn)?) else {
        return Ok(());
    };
    let from = settled(txn)?.unwrap_or(0).max(floor);
    // The first call records its slot also if it is the finalized one, as for an anchor: [`write`] refuses
    // the envelopes below it.
    let recorded = settled(txn)?.is_some();
    if from > stamp.finalized_slot || (from == stamp.finalized_slot && recorded) {
        return Ok(());
    }
    let mut full = HashSet::new();
    // The block before, and the `block_hash` of its bid.
    let mut before: Option<(Root, Option<Root>)> = None;
    let (mut to, mut read) = (from, 0);
    let end = stamp.finalized_slot.saturating_add(1);
    finalized::roots(txn, from, end, |slot, root| {
        // An older block has no envelope.
        let hashes = if fork_at_slot::<E>(schedule, slot).map_err(Error::Block)? == ForkName::Gloas
        {
            Some(match known.bid(slot, &root) {
                Some(hashes) => hashes,
                None => stored_bid(txn, slot, &root)?,
            })
        } else {
            None
        };
        if let (Some((block, Some(payload))), Some((_, builds_on))) = (before, hashes) {
            if payload == builds_on {
                full.insert(block);
            }
        }
        before = Some((root, hashes.map(|(payload, _)| payload)));
        to = slot;
        read += 1;
        Ok::<_, Error>(if read > MAX_SETTLED_PER_PRUNE {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    })?;
    let mut unused = Vec::new();
    each_envelope(txn, known, from, to, |slot, root| {
        if !full.contains(&root) {
            unused.push((slot, root));
        }
    })?;
    delete(txn, Some(budget), known, &unused)?;
    let meta = txn.open_table(Some(META))?;
    txn.put(
        &meta,
        ENVELOPES_SETTLED_KEY,
        to.to_be_bytes(),
        WriteFlags::UPSERT,
    )?;
    known.rows().settled = Some(to);
    Ok(())
}

/// The oldest rows that are out of the serve window, at most [`MAX_EXPIRED_PER_PRUNE`].
///
/// The table gives them: they are older than the rows of `known`. MDBX reads the first page of each
/// row up to the first one that the window keeps. So a look that found each expired row is not made
/// again while the window keeps that first one, and no row came below it ([`Looked`]).
fn expired(txn: &RwTxn<'_>, retain: &Retain<'_>, known: &Known) -> Result<Vec<(u64, Root)>, Error> {
    let keeps = |slot| {
        keep_envelope(
            slot,
            retain.finalized_slot,
            retain.current_epoch,
            retain.window,
        )
    };
    let nothing = |looked: &Looked| {
        looked.window == *retain.window && looked.first_kept.is_none_or(|(slot, _)| keeps(slot))
    };
    if known.rows().looked.as_ref().is_some_and(nothing) {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    let mut first_kept = None;
    each_key(txn, ENVELOPES, 0, |slot, root| {
        if !keeps(slot) {
            rows.push((slot, root));
        } else if slot != retain.window.anchor_slot {
            // Each later one is in the window too.
            first_kept = Some((slot, root));
            return ControlFlow::Break(());
        }
        if rows.len() == MAX_EXPIRED_PER_PRUNE {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    if rows.len() < MAX_EXPIRED_PER_PRUNE {
        known.rows().looked = Some(Looked {
            window: *retain.window,
            first_kept,
            committed: false,
        });
    }
    Ok(rows)
}

/// Deletes `rows`, and gives back the charge of each one that `budget` counts. MDBX reads the first
/// page of a large value to delete it.
fn delete(
    txn: &RwTxn<'_>,
    budget: Option<&Budget>,
    known: &Known,
    rows: &[(u64, Root)],
) -> Result<(), Error> {
    if rows.is_empty() {
        return Ok(());
    }
    let kind = Kind::Envelopes;
    if let Some(budget) = budget {
        fill_rows(txn, budget, kind, ENVELOPES)?;
    }
    let table = txn.open_table(Some(ENVELOPES))?;
    for (slot, root) in rows {
        txn.del(&table, slot_root_key(*slot, root), None)?;
        known.set(*slot, root, false);
        let charged = budget.and_then(|budget| Some((budget, budget.row(kind, *slot, root)?)));
        if let Some((budget, bytes)) = charged {
            budget.release(txn, kind, bytes, 1)?;
            budget.set_row(kind, *slot, root, None);
        }
    }
    Ok(())
}

/// An envelope of `block`, whose root is `root`, with the payload of its bid and `transactions`
/// empty transactions. No check of the import passes on it.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn envelope_of<E: EthSpec>(
    block: &consensus_types::gloas::BeaconBlock<E>,
    root: consensus_types::primitives::Root,
    transactions: usize,
) -> consensus_types::gloas::SignedExecutionPayloadEnvelope<E> {
    use consensus_types::gloas::{ExecutionPayload, ExecutionPayloadEnvelope};
    use consensus_types::primitives::{Address, B256, U256};
    use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};

    let bid = &block.body.signed_execution_payload_bid.message;
    let transaction = ProgressiveVariableList::new(vec![]).unwrap();
    consensus_types::gloas::SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: bid.parent_block_hash,
                fee_recipient: Address::ZERO,
                state_root: B256::ZERO,
                receipts_root: B256::ZERO,
                logs_bloom: FixedVector::from_elem(0),
                prev_randao: bid.prev_randao,
                block_number: block.slot,
                gas_limit: bid.gas_limit,
                gas_used: 0,
                timestamp: 0,
                extra_data: VariableList::empty(),
                base_fee_per_gas: U256::ZERO,
                block_hash: bid.block_hash,
                transactions: ProgressiveVariableList::new(vec![transaction; transactions])
                    .unwrap(),
                withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveVariableList::new(vec![]).unwrap(),
                slot_number: block.slot,
            },
            execution_requests: block.body.parent_execution_requests.clone(),
            builder_index: bid.builder_index,
            beacon_block_root: root,
            parent_beacon_block_root: block.parent_root,
        },
        signature: [0x33; 96],
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::core::{ChainCore, Outcome as CoreOutcome};
    use crate::persist::budget::{scan, stored, Caps, Usage, KINDS};
    use crate::persist::verdict_frame::{
        chained, child, clock_at, drive_and, produce, restart, root_at, tip_root, Drive, Driven,
    };
    use crate::testing::{gloas_block_on, schedule, Spec};
    use consensus_types::forked::SignedBeaconBlock;
    use consensus_types::primitives::Hash32;
    use ssz::Encode;
    use std::sync::Arc;
    use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
    use store_schema::stamp::Stamp;
    use store_schema::txn;
    use tree_hash::TreeHash;

    /// A window that keeps each row.
    const OPEN: EnvelopeWindow = EnvelopeWindow {
        gloas_fork_epoch: 0,
        min_epochs: u64::MAX,
        slots_per_epoch: 8,
        anchor_slot: 8,
    };

    /// [`super::write`] of a store that knows no row: the tables give each key, as after a start.
    fn write(
        txn: &RwTxn<'_>,
        ssz: &[u8],
        branch: Branch,
        budget: Option<&Budget>,
    ) -> Result<Outcome, Error> {
        super::write(txn, ssz, branch, budget, &Known::default())
    }

    /// [`super::prune`] of a store that knows no row.
    fn prune<E: EthSpec>(
        txn: &RwTxn<'_>,
        schedule: &ForkSchedule,
        budget: &Budget,
        retain: &Retain<'_>,
        finality_moved: bool,
    ) -> Result<(), Error> {
        let known = Known::default();
        super::prune::<E>(txn, schedule, budget, retain, finality_moved, &known)
    }

    /// [`super::drop_unverified`] of a store that knows no row.
    fn drop_unverified(
        txn: &RwTxn<'_>,
        finalized: u64,
        budget: Option<&Budget>,
        verified: impl Fn(&Root) -> bool,
    ) -> Result<u64, Error> {
        super::drop_unverified(txn, finalized, budget, &Known::default(), verified)
    }

    fn env() -> (tempfile::TempDir, WriterEnv) {
        let dir = tempfile::tempdir().unwrap();
        let options = WriterOptions {
            max_size: MIN_MAX_SIZE,
        };
        let env = open_writer(dir.path(), options).unwrap();
        (dir, env)
    }

    fn hash(slot: u64, salt: u8) -> Hash32 {
        let mut hash = [salt; 32];
        hash[..8].copy_from_slice(&slot.to_be_bytes());
        Hash32::from(hash)
    }

    /// Stores a block at `slot` on `parent`. Its bid has the payload `hash(slot, salt)` and builds on
    /// `builds_on`. Returns its root and the SSZ of its envelope.
    fn block(
        txn: &RwTxn<'_>,
        slot: u64,
        salt: u8,
        parent: Root,
        builds_on: Hash32,
    ) -> (Root, Vec<u8>) {
        let (mut block, _, _) = gloas_block_on(slot, &[], parent);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.block_hash = hash(slot, salt);
        bid.parent_block_hash = builds_on;
        let ssz = block.as_ssz_bytes();
        let (_, root) = blocks::put::<Spec>(txn, &schedule(), &ssz).unwrap();
        (
            root,
            envelope_of(&block.message, root.into(), 0).as_ssz_bytes(),
        )
    }

    /// A chain with one block at each slot of `slots`, each on the FULL payload of the one before, and
    /// an envelope of each. Returns the roots.
    fn full(txn: &RwTxn<'_>, budget: &Budget, slots: std::ops::RangeInclusive<u64>) -> Vec<Root> {
        let (mut parent, mut builds_on) = ([7; 32], Hash32::ZERO);
        slots
            .map(|slot| {
                let (root, ssz) = block(txn, slot, 1, parent, builds_on);
                let wrote = write(txn, &ssz, Branch::Canonical, Some(budget)).unwrap();
                assert_eq!(wrote, Outcome::Stored);
                (parent, builds_on) = (root, hash(slot, 1));
                root
            })
            .collect()
    }

    fn rows(txn: &RwTxn<'_>) -> Vec<(u64, Root)> {
        let mut rows = Vec::new();
        each_key(txn, ENVELOPES, 0, |slot, root| {
            rows.push((slot, root));
            ControlFlow::Continue(())
        })
        .unwrap();
        rows
    }

    fn slots(txn: &RwTxn<'_>) -> Vec<u64> {
        rows(txn).into_iter().map(|(slot, _)| slot).collect()
    }

    /// Commits `txn` with a stamp whose head and finalized block are `at`. Returns the next
    /// transaction.
    fn stamped<'e>(env: &'e WriterEnv, txn: RwTxn<'_>, seq: u64, at: (u64, Root)) -> RwTxn<'e> {
        let stamp = Stamp {
            head_seq: seq,
            head_root: at.1,
            head_slot: at.0,
            finalized_root: at.1,
            finalized_slot: at.0,
        };
        txn::commit(txn, txn::Update::New(stamp)).unwrap();
        txn::begin(env).unwrap()
    }

    fn pruned(txn: &RwTxn<'_>, budget: &Budget, finalized_slot: u64) {
        let retain = Retain {
            finalized_slot,
            current_epoch: 10,
            window: &OPEN,
        };
        prune::<Spec>(txn, &schedule(), budget, &retain, true).unwrap();
    }

    fn unlimited() -> Budget {
        Budget::new(Caps::unlimited())
    }

    fn capped(envelopes: u64, aggregate: u64) -> Budget {
        let mut bytes = [None; KINDS];
        bytes[Kind::Envelopes as usize] = Some(envelopes);
        Budget::new(Caps {
            aggregate,
            bytes,
            ..Caps::unlimited()
        })
    }

    #[test]
    fn a_row_above_finality_is_charged_once() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (root, ssz) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let one = Usage {
            bytes: ssz.len() as u64,
            items: 1,
        };
        for _ in 0..2 {
            let wrote = write(&txn, &ssz, Branch::Side, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Stored);
            assert_eq!(budget.used(Kind::Envelopes), one);
            assert_eq!(stored(&txn, Kind::Envelopes).unwrap(), Some(one));
        }
        let read = envelopes::stored(&txn, &root).unwrap().unwrap();
        assert_eq!((read.slot, &*read.ssz), (9, &ssz[..]));

        let (_, finalized) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        write(&txn, &finalized, Branch::Finalized, Some(&budget)).unwrap();
        assert_eq!(budget.used(Kind::Envelopes), one, "finalized: not charged");
        assert_eq!(slots(&txn), [8, 9]);
    }

    /// An envelope of the stored block `root` with `transactions` empty transactions: other bytes than
    /// the one of [`block`].
    fn another(txn: &RwTxn<'_>, root: Root, transactions: usize) -> Vec<u8> {
        let stored = blocks::stored(txn, &root).unwrap().unwrap();
        let SignedBeaconBlock::Gloas(decoded) =
            SignedBeaconBlock::<Spec>::from_ssz_bytes_by_slot(&stored.ssz, &schedule()).unwrap()
        else {
            panic!("a Gloas block");
        };
        envelope_of(&decoded.message, root.into(), transactions).as_ssz_bytes()
    }

    /// Other bytes for the same block replace the row and its charge.
    #[test]
    fn another_envelope_of_the_block_replaces_the_row_and_its_charge() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let (root, first) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let longer = another(&txn, root, 5);
        assert!(longer.len() > first.len());
        // Room for one of them, not for both.
        let budget = capped(longer.len() as u64, u64::MAX);
        for ssz in [&first, &longer] {
            let wrote = write(&txn, ssz, Branch::Side, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Stored);
            let want = Usage {
                bytes: ssz.len() as u64,
                items: 1,
            };
            assert_eq!(budget.used(Kind::Envelopes), want);
            assert_eq!(*envelopes::stored(&txn, &root).unwrap().unwrap().ssz, **ssz);
        }
    }

    /// The budget never deletes: a refused write leaves the row that is there, and its charge, on each
    /// branch that can be refused. A shorter envelope asks for no room, so it is not refused.
    #[test]
    fn a_refused_overwrite_keeps_the_stored_envelope_and_its_charge() {
        let (_dir, env) = env();
        for branch in [Branch::Side, Branch::Canonical] {
            let txn = txn::begin(&env).unwrap();
            let (root, first) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
            let longer = another(&txn, root, 5);
            let len = first.len() as u64;
            let budget = capped(len, len);
            let one = Usage {
                bytes: len,
                items: 1,
            };
            assert_eq!(
                write(&txn, &first, branch, Some(&budget)).unwrap(),
                Outcome::Stored
            );
            let wrote = write(&txn, &longer, branch, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Ignored, "{branch:?}");
            let kept = envelopes::stored(&txn, &root).unwrap();
            let kept = kept.map(|row| row.ssz.into_owned());
            assert!(kept == Some(first), "{branch:?}: the stored row is gone");
            assert_eq!(budget.used(Kind::Envelopes), one, "{branch:?}");
            assert_eq!(stored(&txn, Kind::Envelopes).unwrap(), Some(one));
            assert_eq!(budget.refusals(Kind::Envelopes, branch), 1);

            let shorter = another(&txn, root, 0);
            write(&txn, &longer, branch, None).unwrap();
            let over = Budget::new(Caps {
                aggregate: 0,
                ..Caps::unlimited()
            });
            over.release(&txn, Kind::Envelopes, len, 1).unwrap();
            over.charge(&txn, Kind::Envelopes, longer.len() as u64, 1)
                .unwrap();
            let wrote = write(&txn, &shorter, branch, Some(&over)).unwrap();
            assert_eq!(wrote, Outcome::Stored, "{branch:?}");
            assert_eq!(over.used(Kind::Envelopes), one, "{branch:?}");
        }
    }

    /// Finality can pass a charged row before the next import counts the rows again. Its overwrite as
    /// finalized takes the charge of the old row off. A row that was finalized when it was stored has
    /// no charge, and its overwrite releases none of the others.
    #[test]
    fn a_finalized_overwrite_releases_the_charge_of_the_row() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (finalized, uncharged) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        let txn = stamped(&env, txn, 1, (8, finalized));
        write(&txn, &uncharged, Branch::Finalized, Some(&budget)).unwrap();
        let (root, charged) = block(&txn, 9, 1, finalized, hash(8, 1));
        write(&txn, &charged, Branch::Canonical, Some(&budget)).unwrap();
        let one = Usage {
            bytes: charged.len() as u64,
            items: 1,
        };
        assert_eq!(budget.used(Kind::Envelopes), one);

        for (root, left) in [(finalized, one), (root, Usage::default())] {
            let longer = another(&txn, root, 5);
            let wrote = write(&txn, &longer, Branch::Finalized, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Stored);
            assert_eq!(budget.used(Kind::Envelopes), left);
            assert_eq!(stored(&txn, Kind::Envelopes).unwrap(), Some(left));
            let row = envelopes::stored(&txn, &root).unwrap().unwrap();
            assert_eq!(*row.ssz, *longer);
        }
    }

    /// Over the cap of its kind a side row is refused and a canonical one takes the headroom. Over
    /// the aggregate a canonical one is refused too. A refused row is not there.
    #[test]
    fn the_budget_refuses_a_side_row_before_a_canonical_one() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let (_, a) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let (b_root, b) = block(&txn, 10, 1, [7; 32], Hash32::ZERO);
        let (c_root, c) = block(&txn, 11, 1, [7; 32], Hash32::ZERO);
        let len = a.len() as u64;
        let budget = capped(len, 2 * len);
        let put = |ssz: &[u8], branch| write(&txn, ssz, branch, Some(&budget)).unwrap();
        assert_eq!(put(&a, Branch::Side), Outcome::Stored);
        assert_eq!(put(&b, Branch::Side), Outcome::Ignored);
        assert!(envelopes::stored(&txn, &b_root).unwrap().is_none());
        assert_eq!(put(&b, Branch::Canonical), Outcome::Stored);
        // The same bytes ask for no room, so no branch is refused and the row stays.
        assert_eq!(put(&b, Branch::Side), Outcome::Stored);
        assert!(envelopes::stored(&txn, &b_root).unwrap().is_some());
        assert_eq!(put(&c, Branch::Canonical), Outcome::Ignored);
        assert!(envelopes::stored(&txn, &c_root).unwrap().is_none());
        assert_eq!(budget.used(Kind::Envelopes).items, 2);
        assert_eq!(budget.refusals(Kind::Envelopes, Branch::Side), 1);
        assert_eq!(budget.refusals(Kind::Envelopes, Branch::Canonical), 1);
    }

    /// Finality keeps the FULL nodes of its chain. It deletes a row of a side block, and the one of a
    /// block whose next block builds on the EMPTY node. The row of the finalized block waits for the
    /// next prune, which knows the next block.
    #[test]
    fn finality_keeps_the_full_nodes_of_its_chain() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let store = |slot, salt, parent, builds_on| {
            let (root, ssz) = block(&txn, slot, salt, parent, builds_on);
            write(&txn, &ssz, Branch::Canonical, Some(&budget)).unwrap();
            (root, ssz.len() as u64)
        };
        let (full, _) = store(8, 1, [7; 32], Hash32::ZERO);
        let (empty, _) = store(9, 1, full, hash(8, 1));
        // The payload of slot 9 is not in the chain: this one builds on the payload of slot 8.
        let (on_empty, _) = store(10, 1, empty, hash(8, 1));
        let (side, _) = store(10, 2, empty, hash(9, 1));
        let (finalized, _) = store(11, 1, on_empty, hash(10, 1));
        let (beside, _) = store(11, 2, on_empty, hash(10, 1));
        let (above, len) = store(12, 1, finalized, hash(10, 1));

        let txn = stamped(&env, txn, 1, (11, finalized));
        pruned(&txn, &budget, 11);
        let kept = rows(&txn);
        for (what, root) in [("EMPTY", empty), ("side", side)] {
            assert!(!kept.iter().any(|(_, r)| *r == root), "{what}");
        }
        assert!(kept.contains(&(11, finalized)));
        assert_eq!(kept.len(), 5, "8, 10, both of 11, and 12");
        let unfinalized = Usage {
            bytes: len,
            items: 1,
        };
        assert_eq!(budget.used(Kind::Envelopes), unfinalized);

        // The block at slot 12 builds on the EMPTY node of slot 11.
        let txn = stamped(&env, txn, 2, (12, above));
        pruned(&txn, &budget, 12);
        assert_eq!(rows(&txn), [(8, full), (10, on_empty), (12, above)]);
        assert!(!rows(&txn).contains(&(11, beside)));
        assert_eq!(budget.used(Kind::Envelopes), Usage::default());

        // An envelope that comes late for the EMPTY block gets no row.
        let (_, late) = block(&txn, 9, 1, full, hash(8, 1));
        let wrote = write(&txn, &late, Branch::Finalized, Some(&budget)).unwrap();
        assert_eq!(wrote, Outcome::Ignored);
        assert_eq!(rows(&txn).len(), 3);
    }

    /// A prune that deletes a charged row gives its charge back, also when finality did not move and no
    /// count runs. The budget has the length of the row, so the prune reads it from no table.
    #[test]
    fn a_deleted_row_gives_its_charge_back() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let store = |slot, parent, builds_on| {
            let (root, ssz) = block(&txn, slot, 1, parent, builds_on);
            write(&txn, &ssz, Branch::Canonical, Some(&budget)).unwrap();
            (root, ssz.len() as u64)
        };
        let (full, kept) = store(8, [7; 32], Hash32::ZERO);
        let (empty, _) = store(9, full, hash(8, 1));
        // It builds on the payload of slot 8, so the payload of slot 9 is not in the chain.
        let (finalized, top) = store(10, empty, hash(8, 1));
        assert_eq!(budget.used(Kind::Envelopes).items, 3);

        let txn = stamped(&env, txn, 1, (10, finalized));
        let retain = Retain {
            finalized_slot: 10,
            current_epoch: 10,
            window: &OPEN,
        };
        prune::<Spec>(&txn, &schedule(), &budget, &retain, false).unwrap();
        assert_eq!(rows(&txn), [(8, full), (10, finalized)]);
        let left = Usage {
            bytes: kept + top,
            items: 2,
        };
        assert_eq!(budget.used(Kind::Envelopes), left);
        assert_eq!(stored(&txn, Kind::Envelopes).unwrap(), Some(left));
    }

    /// Stores a block as [`block`] does, and its envelope on `branch`. `known` gets both, as the import
    /// store gives it each row that it writes. Without `known` the tables alone have them.
    fn stored_with(
        txn: &RwTxn<'_>,
        (budget, known): (&Budget, Option<&Known>),
        (slot, salt): (u64, u8),
        parent: Root,
        builds_on: Hash32,
        branch: Branch,
    ) -> Root {
        let (root, ssz) = block(txn, slot, salt, parent, builds_on);
        let none = Known::default();
        if let Some(known) = known {
            let stored = blocks::stored(txn, &root).unwrap().unwrap();
            known.block::<Spec>(&schedule(), slot, &root, &stored.ssz);
        }
        let known = known.unwrap_or(&none);
        let wrote = super::write(txn, &ssz, branch, Some(budget), known).unwrap();
        assert_eq!(wrote, Outcome::Stored);
        root
    }

    /// The shape of a chain for [`settle_chain`]. A side block is on the first block of the chain.
    struct Shape<'a> {
        /// The slot of each block of the chain.
        slots: &'a [u64],
        /// The blocks that build on the EMPTY node of their parent.
        empty: &'a [u64],
        sides: &'a [u64],
        /// The slots that finality comes to, one after the other.
        stamps: &'a [u64],
        /// How many prunes run for each of them.
        prunes: usize,
    }

    /// What the prunes of a [`Shape`] leave: the rows, where the settle came to after each prune, the
    /// charge of the envelopes, and how many rows above the first slot the prunes read.
    type Settled = ((Vec<(u64, Root)>, Vec<Option<u64>>, Usage), u64);

    /// Stores the chain of `shape` and prunes it. With `knows` the store knows each row, as the import
    /// store does for the rows that it wrote. Without it the tables give them.
    fn settle_chain(knows: bool, shape: &Shape<'_>) -> Settled {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let known = if knows {
            Known::above(&txn).unwrap()
        } else {
            Known::default()
        };
        let to = (&budget, knows.then_some(&known));
        let mut chain: Vec<(u64, Root)> = Vec::new();
        // The payload that the last block builds on.
        let mut under = Hash32::ZERO;
        for &slot in shape.slots {
            let (parent, builds_on) = match chain.last() {
                None => ([7; 32], Hash32::ZERO),
                Some(&(_, root)) if shape.empty.contains(&slot) => (root, under),
                Some(&(at, root)) => (root, hash(at, 1)),
            };
            let root = stored_with(&txn, to, (slot, 1), parent, builds_on, Branch::Canonical);
            chain.push((slot, root));
            under = builds_on;
        }
        let first = chain[0];
        for &slot in shape.sides {
            stored_with(&txn, to, (slot, 2), first.1, hash(first.0, 1), Branch::Side);
        }
        let last = *shape.stamps.last().unwrap();
        let retain = Retain {
            finalized_slot: last,
            current_epoch: last,
            window: &OPEN,
        };
        let go = |txn: &RwTxn<'_>| {
            super::prune::<Spec>(txn, &schedule(), &budget, &retain, false, &known).unwrap();
            known.keep();
            settled(txn).unwrap()
        };
        // The first prune records where the next one starts, and looks for the expired rows.
        let mut txn = stamped(&env, txn, 1, first);
        known.keep();
        go(&txn);
        scan::watch_above(first.0);
        let mut marks = Vec::new();
        for (seq, slot) in (2..).zip(shape.stamps) {
            let at = *chain.iter().find(|(at, _)| at == slot).unwrap();
            txn = stamped(&env, txn, seq, at);
            known.keep();
            marks.extend((0..shape.prunes).map(|_| go(&txn)));
        }
        let read = scan::rows();
        ((rows(&txn), marks, budget.used(Kind::Envelopes)), read)
    }

    /// A store that knows its rows settles them as the tables do, and reads no block and no envelope
    /// for that: it has the hashes of the bids and the keys of the envelopes. It reads a row only to
    /// delete it.
    ///
    /// The chain has the slots 8 to 14 with a side block at the slots 10 and 13. The block at the slot
    /// 10 builds on the EMPTY node of the slot 9. Finality comes to the slot 11 and then to the slot 13.
    #[test]
    fn a_store_that_knows_its_rows_settles_them_with_no_read_of_a_row() {
        let slots: Vec<u64> = (8..=14).collect();
        let shape = Shape {
            slots: &slots,
            empty: &[10],
            sides: &[10, 13],
            stamps: &[11, 13],
            prunes: 1,
        };
        let (from_tables, read) = settle_chain(false, &shape);
        let left: Vec<u64> = from_tables.0.iter().map(|(slot, _)| *slot).collect();
        assert_eq!(
            left,
            [8, 10, 11, 12, 13, 13, 14],
            "the EMPTY 9 and the side 10"
        );
        assert_eq!(from_tables.1, [Some(11), Some(13)]);
        // The bids of the blocks 9 to 13, and the keys of the envelopes up to the slot 13.
        assert!(read >= 10, "{read}");
        let (from_memory, read) = settle_chain(true, &shape);
        assert_eq!(from_memory, from_tables);
        assert_eq!(read, 0, "rows that the prunes read");
    }

    /// The same for a chain with slots that have no block, with side blocks at such slots too, and
    /// with a finality that jumps over more blocks than one prune settles: the settle goes on in the
    /// next prunes, and each one comes to the same slot from memory as from the tables.
    #[test]
    fn a_settle_from_memory_is_the_one_of_the_tables_over_gaps_and_steps() {
        let step = MAX_SETTLED_PER_PRUNE as u64;
        let end = 8 + 3 * step;
        let slots: Vec<u64> = (8..=end).filter(|slot| slot % 5 != 0).collect();
        let empty: Vec<u64> = slots.iter().copied().filter(|slot| slot % 7 == 0).collect();
        let (middle, last) = (slots[slots.len() / 2], *slots.last().unwrap());
        let shape = Shape {
            slots: &slots,
            empty: &empty,
            // At slots with no block of the chain, at slots with one, and at the two finalized slots.
            sides: &[10, 11, 8 + step, 9 + step, middle, end - 10, last - 1, last],
            stamps: &[middle, last],
            prunes: 3,
        };
        let (from_tables, read) = settle_chain(false, &shape);
        let (rows, marks, used) = &from_tables;
        assert_eq!(marks[2], Some(middle));
        assert_eq!(marks[5], Some(last));
        assert!(marks[0] < marks[1] || marks[3] < marks[4], "{marks:?}");
        // A block of the chain whose payload the next block does not build on has no row, and no side
        // block below the last finalized slot has one.
        let gone = empty.iter().filter(|slot| **slot <= last).count();
        assert_eq!(rows.len(), slots.len() - gone + 1, "{marks:?}");
        assert!(used.items > 0);
        assert!(read > step, "{read}");
        let (from_memory, read) = settle_chain(true, &shape);
        assert_eq!(from_memory, from_tables);
        assert_eq!(read, 0, "rows that the prunes read");
    }

    /// The store has the rows that it wrote, and the tables have the ones of before its start. A
    /// prune takes each row from where it is, and the tables give no row again once finality has passed
    /// the first row of the store.
    #[test]
    fn the_tables_give_only_the_rows_of_before_the_start() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let on = Branch::Canonical;
        let old = (&budget, None);
        let mut chain = vec![stored_with(&txn, old, (8, 1), [7; 32], Hash32::ZERO, on)];
        for slot in 9..=11 {
            let parent = *chain.last().unwrap();
            chain.push(stored_with(
                &txn,
                old,
                (slot, 1),
                parent,
                hash(slot - 1, 1),
                on,
            ));
        }
        stored_with(&txn, old, (9, 2), chain[0], hash(8, 1), Branch::Side);
        let txn = stamped(&env, txn, 1, (8, chain[0]));
        // A start: the store knows each row from the slot 12 up.
        let known = Known::above(&txn).unwrap();
        let new = (&budget, Some(&known));
        for slot in 12..=16 {
            let parent = *chain.last().unwrap();
            chain.push(stored_with(
                &txn,
                new,
                (slot, 1),
                parent,
                hash(slot - 1, 1),
                on,
            ));
        }
        stored_with(&txn, new, (13, 2), chain[4], hash(12, 1), Branch::Side);
        let retain = Retain {
            finalized_slot: 16,
            current_epoch: 10,
            window: &OPEN,
        };
        let go = |txn: &RwTxn<'_>| {
            super::prune::<Spec>(txn, &schedule(), &budget, &retain, false, &known).unwrap();
        };
        go(&txn);
        let txn = stamped(&env, txn, 2, (14, chain[6]));
        known.keep();
        scan::watch_above(11);
        go(&txn);
        assert_eq!(
            scan::rows(),
            1,
            "the walk of the table stops at the first row of the store"
        );
        let want: Vec<u64> = (8..=16).collect();
        assert_eq!(
            slots(&txn),
            want,
            "the side rows of the slots 9 and 13 went"
        );

        let txn = stamped(&env, txn, 3, (15, chain[7]));
        known.keep();
        scan::watch_above(0);
        go(&txn);
        assert_eq!(scan::rows(), 0);
    }

    /// The look for the expired rows reads the first page of the oldest rows. It comes again only
    /// when its result can be another one: the window leaves the first row that it kept, a row comes
    /// below that one, or the transaction of the look did not commit.
    #[test]
    fn a_look_for_expired_rows_comes_again_only_when_its_result_can_change() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let known = Known::above(&txn).unwrap();
        let (to, on) = ((&budget, Some(&known)), Branch::Canonical);
        let window = EnvelopeWindow {
            min_epochs: 2,
            ..OPEN
        };
        // In the epochs 2 and 3.
        let first = stored_with(&txn, to, (20, 1), [7; 32], Hash32::ZERO, on);
        stored_with(&txn, to, (30, 1), first, hash(20, 1), on);
        let look = |current_epoch| {
            let retain = Retain {
                finalized_slot: 40,
                current_epoch,
                window: &window,
            };
            scan::watch_above(0);
            super::prune::<Spec>(&txn, &schedule(), &budget, &retain, false, &known).unwrap();
            (scan::rows(), slots(&txn))
        };
        assert_eq!(
            look(3),
            (1, vec![20, 30]),
            "the first row that the window keeps"
        );
        assert_eq!(look(3).0, 0);
        assert_eq!(look(4).0, 0, "another epoch, and the window keeps that row");
        assert_eq!(look(5), (2, vec![30]), "the window left the row");
        assert_eq!(look(5).0, 0);
        stored_with(&txn, to, (31, 1), first, hash(20, 1), on);
        assert_eq!(
            look(5).0,
            0,
            "a row above the first one that the window kept"
        );
        stored_with(&txn, to, (26, 1), first, hash(20, 1), on);
        assert_eq!(look(5), (1, vec![26, 30, 31]), "a row below it");
        assert_eq!(look(5).0, 0);
        known.undo();
        assert_eq!(
            look(5).0,
            1,
            "the transaction of the last look did not commit"
        );
        known.keep();
        known.undo();
        assert_eq!(look(5).0, 0, "another transaction did not commit");
    }

    /// The rows above finality come from the store. A transaction that does not commit takes its
    /// changes back: a row that it deleted is known again, and a row that it stored is not.
    #[test]
    fn a_transaction_that_does_not_commit_leaves_the_known_rows_as_the_table() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let (budget, known) = (unlimited(), Known::above(&txn).unwrap());
        let (to, on) = ((&budget, Some(&known)), Branch::Canonical);
        let mut chain = vec![stored_with(&txn, to, (9, 1), [7; 32], Hash32::ZERO, on)];
        for slot in 10..=12 {
            let parent = *chain.last().unwrap();
            chain.push(stored_with(
                &txn,
                to,
                (slot, 1),
                parent,
                hash(slot - 1, 1),
                on,
            ));
        }
        let txn = stamped(&env, txn, 1, (9, chain[0]));
        known.keep();
        let verified = |root: &Root| *root != chain[2];
        let drop_above_10 =
            |txn: &RwTxn<'_>| super::drop_unverified(txn, 10, None, &known, verified).unwrap();

        scan::watch_above(0);
        assert_eq!(drop_above_10(&txn), 1);
        assert_eq!(scan::rows(), 0, "rows that the drop read");
        drop(txn);
        known.undo();
        let txn = txn::begin(&env).unwrap();
        assert_eq!(
            drop_above_10(&txn),
            1,
            "the row is there, and the store knows it"
        );
        let txn = stamped(&env, txn, 1, (9, chain[0]));
        known.keep();
        assert_eq!(drop_above_10(&txn), 0);
        assert_eq!(slots(&txn), [9, 10, 12]);

        stored_with(&txn, to, (13, 1), chain[3], hash(12, 1), on);
        drop(txn);
        known.undo();
        let txn = txn::begin(&env).unwrap();
        let none = |_: &Root| false;
        let dropped = super::drop_unverified(&txn, 10, None, &known, none).unwrap();
        assert_eq!(dropped, 1, "only the row of the slot 12 is there");
    }

    /// The side block is at a slot where the finalized chain has no block, below its lowest row.
    #[test]
    fn a_side_row_below_the_chain_rows_is_deleted() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (bottom, _) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        let (_, side) = block(&txn, 9, 2, bottom, hash(8, 1));
        write(&txn, &side, Branch::Side, Some(&budget)).unwrap();
        let (finalized, _) = block(&txn, 10, 1, bottom, hash(8, 1));
        let txn = stamped(&env, txn, 1, (10, finalized));
        pruned(&txn, &budget, 10);
        assert_eq!(slots(&txn), Vec::<u64>::new());
    }

    /// The finalized slot index does not go down to the row, so nothing says that it is off the chain.
    #[test]
    fn a_row_below_the_finalized_index_stays() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (first, _) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        let (old, row) = block(&txn, 11, 1, first, hash(8, 1));
        write(&txn, &row, Branch::Canonical, Some(&budget)).unwrap();
        // The finalized chain goes past the finalized block before it.
        let (other, _) = block(&txn, 12, 1, first, hash(8, 1));
        let txn = stamped(&env, txn, 1, (11, old));
        let txn = stamped(&env, txn, 2, (12, other));
        assert_eq!(finalized::indexed_from(&txn).unwrap(), Some(12));
        pruned(&txn, &budget, 12);
        assert_eq!(slots(&txn), [11]);
    }

    /// One prune settles a limited number of blocks, and the next ones go on with no new finality.
    /// The finality of fork choice alone settles nothing: a restart can be without it.
    #[test]
    fn the_prunes_settle_a_long_chain_in_steps() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let step = MAX_SETTLED_PER_PRUNE as u64;
        let last = 8 + 2 * step + 5;
        let roots = full(&txn, &budget, 8..=last);
        let sides = [9, 8 + step, 8 + 2 * step, last - 1];
        for slot in sides {
            let (_, side) = block(&txn, slot, 2, roots[0], Hash32::ZERO);
            write(&txn, &side, Branch::Side, Some(&budget)).unwrap();
        }
        let chain = roots.len();
        let txn = stamped(&env, txn, 1, (8, roots[0]));
        let retain = Retain {
            finalized_slot: last,
            current_epoch: last,
            window: &OPEN,
        };
        let go = |txn: &RwTxn<'_>| {
            prune::<Spec>(txn, &schedule(), &budget, &retain, false).unwrap();
            (settled(txn).unwrap(), rows(txn).len() - chain)
        };
        assert_eq!(go(&txn), (Some(8), 4), "the stamp is at the first block");
        let txn = stamped(&env, txn, 2, (last, *roots.last().unwrap()));
        assert_eq!(go(&txn), (Some(8 + step), 3));
        assert_eq!(go(&txn), (Some(8 + 2 * step), 2));
        assert_eq!(go(&txn), (Some(last), 0));
        assert_eq!(go(&txn), (Some(last), 0));
        assert_eq!(slots(&txn), (8..=last).collect::<Vec<_>>());
    }

    /// Finalized rows go once they are below the window, the oldest first and a limited number at a
    /// time. The one of the anchor stays, and so does each one above finality.
    #[test]
    fn rows_below_the_window_are_deleted_but_the_one_of_the_anchor() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let roots = full(&txn, &budget, 8..=40);
        let window = EnvelopeWindow {
            min_epochs: 2,
            ..OPEN
        };
        let txn = stamped(&env, txn, 1, (24, roots[24 - 8]));
        let at = |current_epoch, finalized_slot| {
            let retain = Retain {
                finalized_slot,
                current_epoch,
                window: &window,
            };
            prune::<Spec>(&txn, &schedule(), &budget, &retain, true).unwrap();
            slots(&txn)
        };
        let anchor_and = |from| std::iter::once(8).chain(from..=40).collect::<Vec<u64>>();
        // Epochs 2 to 4.
        assert_eq!(at(4, 24), anchor_and(16));
        assert_eq!(budget.used(Kind::Envelopes).items, 16);
        // The same finality, later: the wall clock moves the window.
        assert_eq!(at(5, 24), anchor_and(24));
        // No finalized epoch is in the window.
        assert_eq!(at(9, 24), anchor_and(25));
    }

    #[test]
    fn one_prune_deletes_a_limited_number_of_expired_rows() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let last = 9 + MAX_EXPIRED_PER_PRUNE as u64 + 2;
        full(&txn, &budget, 9..=last);
        let window = EnvelopeWindow {
            min_epochs: 0,
            ..OPEN
        };
        let retain = Retain {
            finalized_slot: last,
            current_epoch: last,
            window: &window,
        };
        for left in [3, 0] {
            prune::<Spec>(&txn, &schedule(), &budget, &retain, false).unwrap();
            assert_eq!(rows(&txn).len(), left);
        }
    }

    /// The size of the sync aggregate before the bid is another one in each preset.
    #[test]
    fn the_hashes_of_a_bid_come_from_the_bytes_in_each_preset() {
        fn check<P: EthSpec>() {
            let mut block = p2p_wire::testkit::gloas_block::<P>(9);
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            (bid.block_hash, bid.parent_block_hash) = (hash(9, 1), hash(8, 2));
            let ssz = block.as_ssz_bytes();
            let want = (hash(9, 1).0, hash(8, 2).0);
            assert_eq!(blocks::bid_hashes(&ssz), Some(want));
            assert_eq!(blocks::bid_hashes(&ssz[..400]), None);
            for commitments in [0, 1, 3] {
                let bid = &mut block.message.body.signed_execution_payload_bid.message;
                bid.blob_kzg_commitments = vec![[7; 48]; commitments].try_into().unwrap();
                let ssz = block.as_ssz_bytes();
                assert_eq!(blocks::bid_has_blobs(&ssz), Some(commitments > 0));
            }
            assert_eq!(blocks::bid_has_blobs(&ssz[..400]), None);
        }
        check::<consensus_types::Minimal>();
        check::<consensus_types::Mainnet>();
    }

    // --- the chain core ---------------------------------------------------------------------

    fn envelope_at(chain: &Driven, root: Root) -> Option<Vec<u8>> {
        let txn = chain.env.begin_ro_txn().unwrap();
        let row = envelopes::stored(&txn, &root).unwrap();
        row.map(|row| row.ssz.into_owned())
    }

    /// The envelope of a payload that the EL permits is on disk with its charge, and a new process
    /// reads both back and has the payload verified.
    #[test]
    fn an_imported_envelope_is_there_after_a_restart() {
        let mut want = Vec::new();
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            let outcome = core.apply_verdict_for_test(root);
            assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
            let block = core.fork_choice_store().block(root).unwrap();
            want = envelope_of(block, root, 0).as_ssz_bytes();
        });
        let root = root_at(&chain.live, 9);
        let core = restart(&chain);
        assert!(fork_choice::is_payload_verified(core.fork_choice(), root));
        assert_eq!(envelope_at(&chain, root.0), Some(want));
        let used = core.disk_budget_for_test().used(Kind::Envelopes);
        assert_eq!(used.items, 2);
    }

    /// A commit that fails leaves no row, no charge, no verdict frame and no verified payload. The
    /// envelope can come again.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_envelope_commit_does_not_import_the_payload() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            let before = core.disk_budget_for_test().used(Kind::Envelopes);
            let fail = Arc::new(AtomicBool::new(true));
            let failing = Arc::clone(&fail);
            core.fail_before_commit(move || failing.load(Ordering::Relaxed));
            let outcome = core.apply_verdict_for_test(root);
            assert!(matches!(outcome, CoreOutcome::Ignored(_)), "{outcome:?}");
            let store = core.fork_choice_store();
            assert!(!fork_choice::is_payload_verified(store, root));
            assert_eq!(
                core.disk_budget_for_test().used(Kind::Envelopes),
                before,
                "the charge of the row that is not there"
            );
            fail.store(false, Ordering::Relaxed);
        });
        let root = root_at(&chain.live, 9);
        assert_eq!(envelope_at(&chain, root.0), None);
        let core = restart(&chain);
        assert!(!fork_choice::is_payload_verified(core.fork_choice(), root));
    }

    /// The budget has no room: the payload is imported all the same, with no row.
    #[test]
    fn a_payload_is_imported_when_the_budget_refuses_its_envelope() {
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            core.set_disk_budget_for_test(Arc::new(capped(0, 0)));
            let outcome = core.apply_verdict_for_test(root);
            assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
        });
        let root = root_at(&chain.live, 9);
        assert_eq!(envelope_at(&chain, root.0), None);
        let core = restart(&chain);
        assert!(fork_choice::is_payload_verified(core.fork_choice(), root));
    }

    /// The budget refuses other bytes for a stored envelope: the first ones and their charge are still
    /// on disk after the write.
    #[test]
    fn a_refused_envelope_does_not_delete_the_one_on_disk() {
        drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            core.note_payload_for_test(root, false).unwrap();
            let env = core.writer_env_for_test();
            let on_disk = || {
                let txn = env.begin_ro_txn().unwrap();
                let row = envelopes::stored(&txn, &root.0).unwrap();
                let row = row.map(|row| row.ssz.into_owned());
                (row, stored(&txn, Kind::Envelopes).unwrap())
            };
            let before = on_disk();
            assert!(before.0.is_some());
            core.set_disk_budget_for_test(Arc::new(capped(0, 0)));
            let block = core.fork_choice_store().block(root).unwrap();
            let other = envelope_of(block, root, 5);
            assert_eq!(core.store_envelope_for_test(&other), Ok(()));
            let refused = core.disk_budget_for_test();
            assert_eq!(refused.refusals(Kind::Envelopes, Branch::Canonical), 1);
            assert!(on_disk() == before, "the refused write changed the store");
        });
    }

    /// The payload of the chain of the head is canonical: over the cap of its kind it gets the
    /// headroom. One beside that chain, or one that the chain does not use, is of a side branch.
    #[test]
    fn only_a_payload_of_the_chain_of_the_head_gets_the_headroom() {
        drive_and(chained(&[8, 9], true, None), |core, millis, _| {
            core.set_disk_budget_for_test(Arc::new(capped(0, 1 << 30)));
            let config = clock_at(millis, 10);
            let (beside, post) = child(core, 10, 8, &config);
            core.import_prepared_for_test(&beside, &post, 8, None)
                .unwrap();
            let leaves = [
                root_at(core.fork_choice_store(), 9),
                beside.message.tree_hash_root(),
            ];
            let head = core.head().block_root;
            assert!(leaves.contains(&head));
            for root in leaves {
                core.note_payload_for_test(root, false).unwrap();
                let txn = core.writer_env_for_test();
                let txn = txn.begin_ro_txn().unwrap();
                let row = envelopes::stored(&txn, &root.0).unwrap();
                assert_eq!(row.is_some(), root == head);
            }
        });
        drive_and(chained(&[8, 9], true, None), |core, millis, _| {
            core.set_disk_budget_for_test(Arc::new(capped(0, 1 << 30)));
            let unused = root_at(core.fork_choice_store(), 9);
            let config = clock_at(millis, 10);
            let (mut next, post) = child(core, 10, 9, &config);
            let bid = &mut next.message.body.signed_execution_payload_bid.message;
            bid.parent_block_hash = hash(10, 9);
            core.import_prepared_for_test(&next, &post, 9, None)
                .unwrap();
            assert_eq!(core.head().block_root, next.message.tree_hash_root());
            core.note_payload_for_test(unused, false).unwrap();
            let env = core.writer_env_for_test();
            let txn = env.begin_ro_txn().unwrap();
            assert!(envelopes::stored(&txn, &unused.0).unwrap().is_none());
        });
    }

    /// The row is on disk and its frame is not: the payload is not imported, now and after a restart.
    /// The envelope comes again, takes no second charge, and is imported.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_row_without_its_frame_is_written_again_with_no_second_charge() {
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            core.fail_next_verdict_for_test();
            let outcome = core.apply_verdict_for_test(root);
            assert!(matches!(outcome, CoreOutcome::Ignored(_)), "{outcome:?}");
            let store = core.fork_choice_store();
            assert!(!fork_choice::is_payload_verified(store, root));
            assert_eq!(core.disk_budget_for_test().used(Kind::Envelopes).items, 2);
        });
        let root = root_at(&chain.live, 9);
        assert!(envelope_at(&chain, root.0).is_some());
        let mut core = restart(&chain);
        assert!(!fork_choice::is_payload_verified(core.fork_choice(), root));
        let outcome = core.apply_verdict_for_test(root);
        assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
        assert_eq!(core.disk_budget_for_test().used(Kind::Envelopes).items, 2);
    }

    /// Writes rows until the map has no room for 1 MiB. Then an envelope of 2 MiB does not fit: the
    /// write is no error, as for a refusal of the budget, and the metrics count it.
    #[test]
    fn a_full_map_is_a_refusal_and_is_counted() {
        let mut want = None;
        drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let env = core.writer_env_for_test();
            for size in [8 << 20, 1 << 20] {
                for n in 0u64.. {
                    let txn = txn::begin(&env).unwrap();
                    let key = [size, n].map(u64::to_be_bytes).concat();
                    let row = vec![0u8; usize::try_from(size).unwrap()];
                    let put = {
                        let table = txn.open_table(Some(BLOCKS)).unwrap();
                        txn.put(&table, key, row, WriteFlags::UPSERT)
                    };
                    if put.is_err() || txn::commit(txn, txn::Update::Carry).is_err() {
                        break;
                    }
                }
            }
            let mut registry = Registry::default();
            let metrics = EnvelopeMetrics::register(&mut registry);
            core.set_envelope_metrics_for_test(metrics);
            let root = tip_root(core.fork_choice_store());
            let block = core.fork_choice_store().block(root).unwrap();
            let large = envelope_of(block, root, 500_000);
            let before = core.disk_budget_for_test().used(Kind::Envelopes);
            assert_eq!(core.store_envelope_for_test(&large), Ok(()));
            let mut text = String::new();
            prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
            for line in [
                "chain_envelope_map_full_total 1",
                "chain_envelope_write_seconds_count 1",
            ] {
                assert!(text.lines().any(|l| l == line), "{line}: {text}");
            }
            assert_eq!(
                core.disk_budget_for_test().used(Kind::Envelopes),
                before,
                "no charge for a row that is not there"
            );
            let txn = env.begin_ro_txn().unwrap();
            want = envelopes::stored(&txn, &root.0)
                .unwrap()
                .map(|row| row.slot);
        });
        assert_eq!(want, None);
    }

    /// Commits a stamp whose head and finalized block are `root`, as the publisher of the core does.
    fn finalize_stamp(core: &mut ChainCore<Spec>, seq: u64, slot: u64, root: Root) {
        let env = core.writer_env_for_test();
        drop(stamped(&env, txn::begin(&env).unwrap(), seq, (slot, root)));
    }

    /// Imports a block at `slot` on the FULL or the EMPTY node of the one at `parent`. A block that
    /// `finalizes` gives the store the checkpoint of epoch 2, which is the block at slot 16.
    fn import(
        core: &mut ChainCore<Spec>,
        millis: &std::sync::atomic::AtomicU64,
        (slot, parent): (u64, u64),
        on_full: bool,
        finalizes: bool,
    ) -> Result<Root, String> {
        let config = clock_at(millis, slot);
        let store = core.fork_choice_store();
        let state = store.block_state(root_at(store, parent)).unwrap();
        let builds_on = if on_full {
            state.latest_execution_payload_bid.block_hash
        } else {
            state.latest_block_hash
        };
        let (next, post) = produce(state, slot, &config, builds_on, false);
        let finalized = finalizes.then(|| consensus_types::gloas::Checkpoint {
            epoch: 2,
            root: root_at(store, 16),
        });
        core.import_prepared_for_test(&next, &post, parent, finalized)?;
        Ok(next.message.tree_hash_root().0)
    }

    /// The imports prune the rows once the stamp has the finality. The payload of the side block is
    /// verified too, and only its row goes. The payload of the finalized block comes after that, with
    /// no charge.
    #[test]
    fn the_imports_prune_the_envelopes_behind_finality() {
        let mut side = Root::default();
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            core.set_envelope_window_for_test(OPEN);
            side = import(core, millis, (10, 8), true, false).unwrap();
            core.note_payload_for_test(side.into(), false).unwrap();
            let finalized = import(core, millis, (16, 9), true, false).unwrap();
            // On the EMPTY node of slot 16, whose payload is late.
            import(core, millis, (17, 16), false, true).unwrap();
            finalize_stamp(core, 2, 16, finalized);
            import(core, millis, (18, 17), false, true).unwrap();
            core.note_payload_for_test(finalized.into(), false).unwrap();
            let used = core.disk_budget_for_test().used(Kind::Envelopes);
            assert_eq!(used, Usage::default());
        });
        let txn = txn::begin(&chain.env).unwrap();
        assert_eq!(slots(&txn), [7, 8, 9, 16]);
        drop(txn);
        assert_eq!(envelope_at(&chain, side), None);
    }

    /// The import after a move of finality settles the payloads with no read of a block or of an
    /// envelope that stays: the store has the hashes of the bids and the keys of the rows that it wrote.
    /// The tables give only the rows of before the start, so the first settle reads the block of the
    /// anchor and the first envelope after it. The look for the expired rows is not made again in the
    /// same epoch.
    #[test]
    fn the_import_that_settles_reads_no_row_that_the_store_wrote() {
        let mut side = Root::default();
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            core.set_envelope_window_for_test(OPEN);
            side = import(core, millis, (10, 8), true, false).unwrap();
            core.note_payload_for_test(side.into(), false).unwrap();
            let finalized = import(core, millis, (16, 9), true, false).unwrap();
            core.note_payload_for_test(finalized.into(), false).unwrap();
            // On the EMPTY node of slot 16.
            let next = import(core, millis, (17, 16), false, true).unwrap();
            finalize_stamp(core, 2, 16, finalized);
            scan::watch_above(7);
            import(core, millis, (18, 17), false, true).unwrap();
            assert_eq!(
                scan::rows(),
                0,
                "rows above the slot 7 that the settle read"
            );

            finalize_stamp(core, 3, 17, next);
            scan::watch_above(0);
            import(core, millis, (19, 18), false, true).unwrap();
            assert_eq!(scan::rows(), 0, "rows that the second settle read");
        });
        let txn = txn::begin(&chain.env).unwrap();
        assert_eq!(
            slots(&txn),
            [7, 8, 9],
            "the side row, and the one of the EMPTY slot 16"
        );
        drop(txn);
        assert_eq!(envelope_at(&chain, side), None);
    }

    /// An import that fails before its commit deleted rows in its transaction. The store knows them
    /// again after it, as the tables have them: the next delete, which takes the keys from the store,
    /// finds them.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_import_leaves_the_rows_that_the_store_knows() {
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            core.set_envelope_window_for_test(OPEN);
            let side = import(core, millis, (10, 8), true, false).unwrap();
            core.note_payload_for_test(side.into(), false).unwrap();
            let finalized = import(core, millis, (16, 9), true, false).unwrap();
            core.note_payload_for_test(finalized.into(), false).unwrap();
            // On the EMPTY node of slot 16: the settle deletes the row of that payload, and the side one.
            import(core, millis, (17, 16), false, true).unwrap();
            finalize_stamp(core, 2, 16, finalized);
            core.fail_before_commit(|| true);
            import(core, millis, (18, 17), false, true).unwrap_err();
            let env = core.writer_env_for_test();
            let txn = txn::begin(&env).unwrap();
            assert_eq!(
                slots(&txn),
                [7, 8, 9, 10, 16],
                "the import committed a delete"
            );
            drop(txn);

            scan::watch_above(0);
            let imports = core.imports_for_test();
            imports.drop_envelopes(9, None, |_| false).unwrap();
            assert_eq!(scan::rows(), 0, "the keys come from the store");
        });
        let txn = txn::begin(&chain.env).unwrap();
        assert_eq!(
            slots(&txn),
            [7, 8, 9],
            "the store forgot a row of the failed import"
        );
    }

    /// A backfill stores the envelope of a block below the first row that the window kept at the last
    /// look for expired rows. The next look is made: that row leaves the window before the other one.
    #[test]
    fn a_row_of_a_backfill_below_the_last_look_is_looked_at() {
        let chain = drive_and(chained(&[7], true, None), |core, millis, _| {
            core.set_envelope_window_for_test(EnvelopeWindow {
                min_epochs: 2,
                ..OPEN
            });
            let root = root_at(core.fork_choice_store(), 7);
            let block = core.fork_choice_store().block(root).unwrap();
            let late = envelope_of(block, root, 0).as_ssz_bytes();
            // The payload of the slot 7 did not come: the chain goes on on its EMPTY node.
            let mut parent = 7;
            for (slot, on_full) in [(8, false), (9, true), (16, true)] {
                let root = import(core, millis, (slot, parent), on_full, false).unwrap();
                core.note_payload_for_test(root.into(), false).unwrap();
                parent = slot;
            }
            let finalized = root_at(core.fork_choice_store(), 16);
            import(core, millis, (17, 16), true, true).unwrap();
            finalize_stamp(core, 2, 16, finalized.0);
            // The look of the epoch 2: the window keeps each row, and the one of the slot 8 is the first.
            import(core, millis, (18, 17), false, true).unwrap();
            let env = core.writer_env_for_test();
            assert_eq!(slots(&txn::begin(&env).unwrap()), [8, 9, 16]);

            core.imports_for_test()
                .write_backfill(&[], &[late], 0)
                .unwrap();
            assert_eq!(slots(&txn::begin(&env).unwrap()), [7, 8, 9, 16]);
            // The epoch 3: the window leaves the epoch 0, and keeps the row of the slot 8.
            import(core, millis, (24, 18), false, true).unwrap();
        });
        let txn = txn::begin(&chain.env).unwrap();
        assert_eq!(slots(&txn), [8, 9, 16], "no look after the backfill");
    }

    /// A payload that the EL finds INVALID after its import loses its row and its charge, and so does
    /// each one that builds on it. The others keep theirs.
    #[test]
    fn a_payload_that_turns_invalid_loses_its_envelope() {
        for by_head in [false, true] {
            let drive = Drive {
                optimistic: true,
                ..chained(&[7, 8, 9], false, None)
            };
            let chain = drive_and(drive, |core, millis, _| {
                // Later, the FULL node of the last block is the head.
                clock_at(millis, 11);
                core.refresh_for_test();
                let roots = [7, 8, 9].map(|slot| root_at(core.fork_choice_store(), slot));
                let before = core.disk_budget_for_test().used(Kind::Envelopes);
                assert_eq!(before.items, 3);
                let store = core.fork_choice_store();
                let valid = store
                    .block(roots[1])
                    .unwrap()
                    .body
                    .signed_execution_payload_bid
                    .message
                    .parent_block_hash;
                if by_head {
                    core.refute_for_test(roots[2], None);
                } else {
                    core.refute_for_test(roots[1], Some(valid));
                }
                let left = if by_head { 2 } else { 1 };
                let used = core.disk_budget_for_test().used(Kind::Envelopes);
                assert_eq!(used.items, left);
                assert_eq!(used.bytes, before.bytes / 3 * left);
            });
            let txn = txn::begin(&chain.env).unwrap();
            let want: &[u64] = if by_head { &[7, 8] } else { &[7] };
            assert_eq!(slots(&txn), want);
        }
    }

    /// Only the rows above the slot of finality can go.
    #[test]
    fn a_finalized_envelope_is_not_dropped() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let roots = full(&txn, &budget, 9..=12);
        let verified = |root: &Root| *root == roots[3];
        assert_eq!(
            drop_unverified(&txn, 10, Some(&budget), verified).unwrap(),
            1
        );
        assert_eq!(slots(&txn), [9, 10, 12]);
        assert_eq!(budget.used(Kind::Envelopes).items, 3);
        assert_eq!(
            drop_unverified(&txn, 10, Some(&budget), verified).unwrap(),
            0
        );
    }

    /// The process dies after the commit of the import that moves finality, and before its record. The
    /// restart has the old finality, and an envelope of a side block comes. Its row goes once the
    /// finality is there again: nothing was settled before the stamp had it.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_lost_finality_settles_no_envelope() {
        let mut side = Root::default();
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            side = import(core, millis, (10, 8), true, false).unwrap();
            import(core, millis, (16, 9), true, false).unwrap();
            core.fail_next_verdict_for_test();
            import(core, millis, (17, 16), false, true).unwrap_err();
        });
        let millis = Arc::new(std::sync::atomic::AtomicU64::new(0));
        clock_at(&millis, 17);
        let now = Arc::clone(&millis);
        let mut core = restart(&chain).with_clock(Arc::new(move || {
            u128::from(now.load(std::sync::atomic::Ordering::Relaxed))
        }));
        core.set_envelope_window_for_test(OPEN);
        assert_eq!(core.fork_choice_store().finalized_checkpoint().epoch, 0);
        core.note_payload_for_test(side.into(), false).unwrap();
        assert!(envelope_at(&chain, side).is_some());

        import(&mut core, &millis, (17, 16), false, true).unwrap();
        let finalized = root_at(core.fork_choice_store(), 16);
        finalize_stamp(&mut core, 2, 16, finalized.0);
        import(&mut core, &millis, (18, 17), false, true).unwrap();
        assert_eq!(envelope_at(&chain, side), None);
    }
}
