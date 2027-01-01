//! State snapshots: a row of `states`, and the parts of a large one in `state_parts`.
//!
//! A `states` row ([`epoch_state_key`]) has one of two values:
//!
//! - The raw snappy of the SSZ of the state. A store of schema 3 has only these.
//! - A [`Record`]. The SSZ is then cut into pieces. Each piece is a raw snappy value of its own, in
//!   `state_parts` ([`state_part_key`]). The first byte of a record is 0. In a raw snappy value that
//!   byte says that the input is empty, and no state is.
//!
//! cl-chain commits the parts first, in transactions of their own, and then puts the record in the
//! import transaction. So the record makes the parts valid. A part that no record counts belongs to no
//! snapshot: a crash or a failed import left it, or a prune deleted its record ([`unlink`]). No reader sees
//! it. [`drop_parts`] deletes the parts of a pruned snapshot, and [`drop_orphans`] deletes each one.

use std::borrow::Cow;
use std::ops::Range;

use libmdbx::{ObjectLength, WriteFlags};

use crate::{
    env::WriterEnv,
    keys::{
        decode_epoch_state_key, decode_state_part_key, epoch_state_key, state_part_key, Root,
        STATE_PART_KEY_LEN,
    },
    tables::{STATES, STATE_PARTS},
    txn::{self, ReadTxn, RwTxn, Update},
    Error, Result,
};

/// Length of an encoded [`Record`].
pub const RECORD_LEN: usize = 1 + 4 + 8;

/// The value of a `states` row whose state is in `state_parts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// How many parts the state has, from part 0.
    pub parts: u32,
    /// The bytes of their values together.
    pub bytes: u64,
}

impl Record {
    /// 0, then `parts` (`u32 BE`), then `bytes` (`u64 BE`).
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut row = [0; RECORD_LEN];
        row[1..5].copy_from_slice(&self.parts.to_be_bytes());
        row[5..].copy_from_slice(&self.bytes.to_be_bytes());
        row
    }

    /// The record in the value of a `states` row; `None` for a value that is the state itself.
    #[must_use]
    pub fn decode(value: &[u8]) -> Option<Self> {
        let value: &[u8; RECORD_LEN] = value.try_into().ok()?;
        let (parts, bytes) = value.strip_prefix(&[0])?.split_at(4);
        Some(Self {
            parts: u32::from_be_bytes(parts.try_into().ok()?),
            bytes: u64::from_be_bytes(bytes.try_into().ok()?),
        })
    }
}

/// The raw snappy values whose inputs, one after the other, are the SSZ of a stored state; `None` if
/// there is no row. In a read transaction they are borrowed from the map.
///
/// # Errors
///
/// [`Error::Corrupt`] of `state_parts` if the parts are not the ones that the record counts, or if it
/// counts none.
pub fn read<'t, T: ReadTxn>(
    txn: &'t T,
    epoch: u64,
    state_root: &Root,
) -> Result<Option<Vec<Cow<'t, [u8]>>>> {
    let states = txn.open_table(Some(STATES))?;
    let key = epoch_state_key(epoch, state_root);
    let Some(value) = txn.get::<Cow<'t, [u8]>>(&states, &key)? else {
        return Ok(None);
    };
    let Some(record) = Record::decode(&value) else {
        return Ok(Some(vec![value]));
    };
    let corrupt = || Error::Corrupt { table: STATE_PARTS };
    let table = txn.open_table(Some(STATE_PARTS))?;
    let (mut parts, mut bytes) = (Vec::new(), 0u64);
    for part in 0..record.parts {
        let key = state_part_key(epoch, state_root, part);
        let value = txn.get::<Cow<'t, [u8]>>(&table, &key)?.ok_or_else(corrupt)?;
        bytes = bytes.saturating_add(value.len() as u64);
        parts.push(value);
    }
    if parts.is_empty() || bytes != record.bytes {
        return Err(corrupt());
    }
    Ok(Some(parts))
}

/// The compressed bytes of the state in a row, whose value has `len` bytes. It reads no large value.
fn stored_len(txn: &impl ReadTxn, key: &[u8], len: usize) -> Result<u64> {
    if len == RECORD_LEN {
        let table = txn.open_table(Some(STATES))?;
        let value = txn.get::<[u8; RECORD_LEN]>(&table, key)?;
        if let Some(record) = value.and_then(|value| Record::decode(&value)) {
            return Ok(record.bytes);
        }
    }
    Ok(len as u64)
}

/// `(epoch, state root, compressed bytes)` of each snapshot, in key order. The bytes of a state in parts
/// are the ones of its parts.
///
/// # Errors
///
/// [`Error::Corrupt`] for a key that is not an [`epoch_state_key`].
pub fn rows(txn: &impl ReadTxn) -> Result<Vec<(u64, Root, u64)>> {
    let table = txn.open_table(Some(STATES))?;
    let mut rows = Vec::new();
    for row in txn.cursor(&table)?.iter::<Cow<'_, [u8]>, ObjectLength>() {
        let (key, len) = row?;
        let (epoch, root) = decode_epoch_state_key(&key).ok_or(Error::Corrupt { table: STATES })?;
        rows.push((epoch, root, stored_len(txn, &key, *len)?));
    }
    Ok(rows)
}

/// The compressed bytes of one snapshot, or `None` if it is not stored.
///
/// # Errors
///
/// An MDBX error.
pub fn len(txn: &impl ReadTxn, epoch: u64, state_root: &Root) -> Result<Option<u64>> {
    let key = epoch_state_key(epoch, state_root);
    let table = txn.open_table(Some(STATES))?;
    let len = txn.get::<ObjectLength>(&table, &key)?;
    len.map(|len| stored_len(txn, &key, *len)).transpose()
}

/// Puts part `part` of a state, which is of no snapshot before its [`Record`] is stored.
///
/// # Errors
///
/// An MDBX error.
pub fn put_part(
    txn: &RwTxn<'_>,
    epoch: u64,
    state_root: &Root,
    part: u32,
    value: &[u8],
) -> Result<()> {
    let table = txn.open_table(Some(STATE_PARTS))?;
    let key = state_part_key(epoch, state_root, part);
    Ok(txn.put(&table, key, value, WriteFlags::UPSERT)?)
}

/// Deletes the snapshot and each part of it. Whether there was a `states` row.
///
/// # Errors
///
/// An MDBX error.
pub fn delete(txn: &RwTxn<'_>, epoch: u64, state_root: &Root) -> Result<bool> {
    let key = epoch_state_key(epoch, state_root);
    let mut parts = Vec::new();
    {
        let table = txn.open_table(Some(STATE_PARTS))?;
        for row in txn.cursor(&table)?.iter_from::<Vec<u8>, ()>(&key) {
            let (part, ()) = row?;
            if !part.starts_with(&key) {
                break;
            }
            parts.push(part);
        }
    }
    delete_parts(txn, &parts)?;
    let table = txn.open_table(Some(STATES))?;
    Ok(txn.del(&table, key, None)?)
}

/// Deletes the `states` row of the snapshot and leaves its parts: they are then the parts of no
/// snapshot, as after a failed import. Returns how many parts the row counted, 0 for a state that is
/// in the row itself, and `None` without a row. [`drop_parts`] deletes those parts later, and
/// [`drop_orphans`] does it at the next start if the process stops first.
///
/// MDBX reads the first page of a large value to delete it, and that page is mostly not in memory. So
/// the import transaction deletes only this small row.
///
/// # Errors
///
/// An MDBX error.
pub fn unlink(txn: &RwTxn<'_>, epoch: u64, state_root: &Root) -> Result<Option<u32>> {
    let key = epoch_state_key(epoch, state_root);
    let table = txn.open_table(Some(STATES))?;
    let parts = match txn.get::<ObjectLength>(&table, &key)? {
        None => return Ok(None),
        Some(len) if *len == RECORD_LEN => {
            let record = txn.get::<[u8; RECORD_LEN]>(&table, &key)?;
            record.and_then(|value| Record::decode(&value)).map_or(0, |record| record.parts)
        }
        Some(_) => 0,
    };
    txn.del(&table, key, None)?;
    Ok(Some(parts))
}

/// Deletes in `txn` the parts `parts` of a snapshot whose row [`unlink`] deleted, and gives the bytes
/// of the ones that were stored. `None`, and no delete, for a snapshot that has a row again: the parts
/// are then the ones of the new row. Call it while no snapshot is being written.
///
/// The length and the delete of a part read the same page, its first one.
///
/// # Errors
///
/// An MDBX error.
pub fn drop_parts(
    txn: &RwTxn<'_>,
    epoch: u64,
    state_root: &Root,
    parts: Range<u32>,
) -> Result<Option<u64>> {
    let states = txn.open_table(Some(STATES))?;
    if txn.get::<ObjectLength>(&states, &epoch_state_key(epoch, state_root))?.is_some() {
        return Ok(None);
    }
    let table = txn.open_table(Some(STATE_PARTS))?;
    let mut bytes = 0u64;
    for part in parts {
        let key = state_part_key(epoch, state_root, part);
        if let Some(len) = txn.get::<ObjectLength>(&table, &key)? {
            txn.del(&table, key, None)?;
            bytes = bytes.saturating_add(u64::try_from(*len).unwrap_or(u64::MAX));
        }
    }
    Ok(Some(bytes))
}

fn delete_parts(txn: &RwTxn<'_>, keys: &[impl AsRef<[u8]>]) -> Result<()> {
    let table = txn.open_table(Some(STATE_PARTS))?;
    for key in keys {
        txn.del(&table, key, None)?;
    }
    Ok(())
}

/// The keys of the parts that no record counts.
fn orphans(txn: &impl ReadTxn) -> Result<Vec<[u8; STATE_PART_KEY_LEN]>> {
    let states = txn.open_table(Some(STATES))?;
    let table = txn.open_table(Some(STATE_PARTS))?;
    let mut found = Vec::new();
    for row in txn.cursor(&table)?.iter::<Vec<u8>, ()>() {
        let (key, ()) = row?;
        let corrupt = || Error::Corrupt { table: STATE_PARTS };
        let (epoch, root, part) = decode_state_part_key(&key).ok_or_else(corrupt)?;
        let row = epoch_state_key(epoch, &root);
        let record = match txn.get::<ObjectLength>(&states, &row)? {
            Some(len) if *len == RECORD_LEN => txn.get::<[u8; RECORD_LEN]>(&states, &row)?,
            _ => None,
        };
        let record = record.and_then(|value| Record::decode(&value));
        if record.is_none_or(|record| part >= record.parts) {
            found.push(state_part_key(epoch, &root, part));
        }
    }
    Ok(found)
}

/// Deletes the parts of no snapshot in a transaction of its own, and gives their number. Without one it
/// only reads keys. Call it while no snapshot is being written.
///
/// # Errors
///
/// [`Error::Corrupt`] for a key that is not a [`state_part_key`], or an MDBX error.
pub fn drop_orphans(writer: &WriterEnv) -> Result<usize> {
    let keys = orphans(&writer.begin_ro_txn()?)?;
    if !keys.is_empty() {
        let txn = txn::begin(writer)?;
        delete_parts(&txn, &keys)?;
        txn::commit(txn, Update::Carry)?;
    }
    Ok(keys.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocks,
        env::{self, WriterOptions, MIN_MAX_SIZE},
        stamp::Stamp,
        testkit::{fulu_block_ssz, schedule, E},
    };

    const ROOT: Root = [7; 32];

    fn stamped() -> (tempfile::TempDir, WriterEnv) {
        let dir = tempfile::tempdir().unwrap();
        let options = WriterOptions { max_size: MIN_MAX_SIZE };
        let writer = env::open_writer(dir.path(), options).unwrap();
        let (ssz, _) = fulu_block_ssz(1, [0; 32], 1);
        let txn = txn::begin(&writer).unwrap();
        let (slot, root) = blocks::put::<E>(&txn, &schedule(), &ssz).unwrap();
        let stamp = Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();
        (dir, writer)
    }

    fn put(writer: &WriterEnv, epoch: u64, parts: &[(u32, &[u8])], row: Option<&[u8]>) {
        let txn = txn::begin(writer).unwrap();
        for (part, value) in parts {
            put_part(&txn, epoch, &ROOT, *part, value).unwrap();
        }
        if let Some(row) = row {
            let table = txn.open_table(Some(STATES)).unwrap();
            txn.put(&table, epoch_state_key(epoch, &ROOT), row, WriteFlags::UPSERT).unwrap();
        }
        txn::commit(txn, Update::Carry).unwrap();
    }

    fn pieces(writer: &WriterEnv, epoch: u64) -> Result<Option<Vec<Vec<u8>>>> {
        let txn = writer.begin_ro_txn().unwrap();
        let pieces = read(&txn, epoch, &ROOT)?;
        Ok(pieces.map(|pieces| pieces.into_iter().map(Cow::into_owned).collect()))
    }

    /// A write that a test refuses is a full map. The delete of the orphans then deletes nothing, and the
    /// next one deletes them.
    #[test]
    fn a_refused_delete_leaves_the_orphans() {
        let (_dir, writer) = stamped();
        writer.fail_write_txns(1, 1);
        put(&writer, 2, &[(0, b"a"), (1, b"b")], None);
        let refused = drop_orphans(&writer).unwrap_err();
        assert!(refused.is_full(), "{refused:?}");
        assert_eq!(drop_orphans(&writer).unwrap(), 2);
        assert_eq!(drop_orphans(&writer).unwrap(), 0);
    }

    #[test]
    fn a_record_is_no_snappy_value_of_a_state() {
        let record = Record { parts: 0x0102_0304, bytes: 0x05_0607_0809 };
        let row = record.encode();
        assert_eq!(row, [0, 1, 2, 3, 4, 0, 0, 0, 5, 6, 7, 8, 9]);
        assert_eq!(Record::decode(&row), Some(record));
        assert_eq!(Record::decode(&row[..12]), None);
        assert_eq!(Record::decode(&[row.as_slice(), &[0]].concat()), None);
        assert_eq!(Record::decode(&[1; RECORD_LEN]), None, "a value whose input has a byte");
    }

    #[test]
    fn a_state_reads_back_whole_or_in_parts() {
        let (_dir, writer) = stamped();
        assert_eq!(pieces(&writer, 3).unwrap(), None);
        put(&writer, 3, &[], Some(b"a whole state"));
        assert_eq!(pieces(&writer, 3).unwrap(), Some(vec![b"a whole state".to_vec()]));

        let record = Record { parts: 2, bytes: 7 };
        put(&writer, 4, &[(0, b"four"), (1, b"two")], None);
        assert_eq!(pieces(&writer, 4).unwrap(), None, "parts alone are no snapshot");
        put(&writer, 4, &[], Some(&record.encode()));
        assert_eq!(pieces(&writer, 4).unwrap(), Some(vec![b"four".to_vec(), b"two".to_vec()]));
        {
            let txn = writer.begin_ro_txn().unwrap();
            assert_eq!(rows(&txn).unwrap(), [(3, ROOT, 13), (4, ROOT, 7)]);
            assert_eq!(len(&txn, 3, &ROOT).unwrap(), Some(13));
            assert_eq!(len(&txn, 4, &ROOT).unwrap(), Some(7));
            assert_eq!(len(&txn, 5, &ROOT).unwrap(), None);
        }

        for (parts, bytes) in [(3, 7), (2, 8), (0, 0), (0, 7)] {
            let record = Record { parts, bytes };
            put(&writer, 4, &[], Some(&record.encode()));
            let refused = pieces(&writer, 4);
            assert!(matches!(refused, Err(Error::Corrupt { table: STATE_PARTS })), "{refused:?}");
        }
    }

    #[test]
    fn only_the_parts_of_no_snapshot_are_orphans() {
        let (_dir, writer) = stamped();
        assert_eq!(drop_orphans(&writer).unwrap(), 0);
        let kept = Record { parts: 2, bytes: 2 }.encode();
        put(&writer, 3, &[(0, b"a"), (1, b"b")], Some(&kept));
        // More parts than the record has, a state in one value, and no row.
        put(&writer, 4, &[(0, b"a"), (1, b"b"), (2, b"c"), (9, b"d")], Some(&kept));
        put(&writer, 5, &[(0, b"a")], Some(b"a whole state"));
        put(&writer, 6, &[(0, b"a"), (1, b"b")], None);
        assert_eq!(drop_orphans(&writer).unwrap(), 5);
        assert_eq!(drop_orphans(&writer).unwrap(), 0);
        for epoch in [3, 4] {
            let want = vec![b"a".to_vec(), b"b".to_vec()];
            assert_eq!(pieces(&writer, epoch).unwrap(), Some(want));
        }
        assert_eq!(pieces(&writer, 5).unwrap(), Some(vec![b"a whole state".to_vec()]));

        // A delete takes the parts of its own key only.
        let txn = txn::begin(&writer).unwrap();
        assert!(delete(&txn, 3, &ROOT).unwrap());
        assert!(!delete(&txn, 3, &ROOT).unwrap());
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(drop_orphans(&writer).unwrap(), 0);
        assert_eq!(pieces(&writer, 3).unwrap(), None);
        assert_eq!(pieces(&writer, 4).unwrap().map(|pieces| pieces.len()), Some(2));
    }

    /// How many parts the store has, of a snapshot or not.
    fn parts(writer: &WriterEnv) -> usize {
        let txn = writer.begin_ro_txn().unwrap();
        let table = txn.open_table(Some(STATE_PARTS)).unwrap();
        let count = txn.cursor(&table).unwrap().iter::<Vec<u8>, ()>().count();
        count
    }

    /// The delete of the row alone leaves the parts, which no reader sees. The delete of the parts
    /// comes in a later transaction, some parts at a time, and takes the parts of that snapshot only.
    #[test]
    fn an_unlinked_snapshot_keeps_its_parts_until_they_are_dropped() {
        let (_dir, writer) = stamped();
        let record = Record { parts: 2, bytes: 2 }.encode();
        put(&writer, 3, &[(0, b"a"), (1, b"b")], Some(&record));
        put(&writer, 4, &[(0, b"c"), (1, b"d")], Some(&record));
        put(&writer, 5, &[], Some(b"a whole state"));

        let txn = txn::begin(&writer).unwrap();
        assert_eq!(unlink(&txn, 3, &ROOT).unwrap(), Some(2));
        assert_eq!(unlink(&txn, 3, &ROOT).unwrap(), None);
        assert_eq!(unlink(&txn, 5, &ROOT).unwrap(), Some(0));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(pieces(&writer, 3).unwrap(), None);
        assert_eq!(parts(&writer), 4, "the import transaction deleted no part");

        let txn = txn::begin(&writer).unwrap();
        assert_eq!(drop_parts(&txn, 3, &ROOT, 0..1).unwrap(), Some(1));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(parts(&writer), 3, "one part for each call");
        let txn = txn::begin(&writer).unwrap();
        assert_eq!(drop_parts(&txn, 3, &ROOT, 0..2).unwrap(), Some(1), "the bytes of part 1");
        assert_eq!(drop_parts(&txn, 3, &ROOT, 0..2).unwrap(), Some(0));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(pieces(&writer, 4).unwrap().map(|pieces| pieces.len()), Some(2));
        assert_eq!(drop_orphans(&writer).unwrap(), 0);
    }

    /// The process stops between the delete of the row and the one of the parts: the next start
    /// deletes them, as the parts of an import that did not commit.
    #[test]
    fn the_parts_of_an_unlinked_snapshot_are_orphans() {
        let (_dir, writer) = stamped();
        let record = Record { parts: 2, bytes: 2 }.encode();
        put(&writer, 3, &[(0, b"a"), (1, b"b")], Some(&record));
        let txn = txn::begin(&writer).unwrap();
        assert_eq!(unlink(&txn, 3, &ROOT).unwrap(), Some(2));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(drop_orphans(&writer).unwrap(), 2);
        assert_eq!(parts(&writer), 0);
    }

    /// The same snapshot is stored again before the delete of its parts: they are the parts of the new
    /// row, and they stay.
    #[test]
    fn a_snapshot_that_is_stored_again_keeps_its_parts() {
        let (_dir, writer) = stamped();
        let record = Record { parts: 2, bytes: 2 }.encode();
        put(&writer, 3, &[(0, b"a"), (1, b"b")], Some(&record));
        let txn = txn::begin(&writer).unwrap();
        assert_eq!(unlink(&txn, 3, &ROOT).unwrap(), Some(2));
        txn::commit(txn, Update::Carry).unwrap();
        put(&writer, 3, &[(0, b"a"), (1, b"b")], Some(&record));
        let txn = txn::begin(&writer).unwrap();
        assert_eq!(drop_parts(&txn, 3, &ROOT, 0..2).unwrap(), None);
        txn::commit(txn, Update::Carry).unwrap();
        let want = vec![b"a".to_vec(), b"b".to_vec()];
        assert_eq!(pieces(&writer, 3).unwrap(), Some(want));
    }
}
