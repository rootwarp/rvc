//! A slice of a chain: the sealed segments that `pins.txt` names, in order.
//!
//! A line of `pins.txt` is `<first slot> <last slot> <segment directory> <archive_sha256>`.
//! `scripts/storage_gate_export.py` writes it after it has checked that the objects of each slot
//! belong together. A line can come while a replay runs. [`Chain`] checks that no block and no
//! payload that a block builds on is missing.

use consensus_types::forked::SignedBeaconBlock;
use consensus_types::primitives::{Hash32, Root, Slot};
use consensus_types::EthSpec;
use network_config::{ChainConfig, Genesis};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use testkit::archive::{open_verified_pinned, TopicKind};

type Network = (ChainConfig, Genesis);

/// The file of the pins, in the directory of the slice.
pub const PINS: &str = "pins.txt";

/// A segment, and the slots that it covers.
#[derive(Clone, Debug)]
pub struct Pin {
    pub first: Slot,
    pub last: Slot,
    pub dir: PathBuf,
    pub sha256: String,
}

/// The SSZ of the objects of one block.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub slot: Slot,
    pub root: Root,
    pub parent_root: Root,
    pub parent_block_hash: Hash32,
    /// The block hash of the bid.
    pub block_hash: Hash32,
    pub block: Vec<u8>,
    pub envelope: Option<Vec<u8>>,
    /// The sidecars by column index.
    pub columns: BTreeMap<u64, Vec<u8>>,
}

/// The chain of the slice, over the borders of the segments, from the block `anchor` on.
pub struct Chain {
    pub anchor: Root,
    /// The last block so far.
    pub tip: Option<Entry>,
}

impl Chain {
    /// Goes on with the blocks of the next segment. The first segment is the anchor alone. Each other
    /// block must be on the one before it, and an envelope that it builds on must be there.
    pub fn add(&mut self, entries: &[Entry]) -> Result<(), String> {
        let alone = entries.len() == 1 && entries[0].root == self.anchor;
        if self.tip.is_none() && !alone {
            return Err("the first segment is not the anchor alone".into());
        }
        let parents = self.tip.iter().chain(entries);
        let children = entries.iter().skip(usize::from(self.tip.is_none()));
        for (parent, child) in parents.zip(children) {
            let (at, slot) = (parent.slot, child.slot);
            if child.parent_root != parent.root {
                return Err(format!("slot {slot}: not on the block before it, at {at}"));
            }
            if child.parent_block_hash == parent.block_hash && parent.envelope.is_none() {
                return Err(format!("slot {slot}: no envelope of slot {at}"));
            }
        }
        self.tip = entries.last().cloned().or(self.tip.take());
        Ok(())
    }
}

/// Checks each segment that has a pin in `dir` now, without a replay. It gives the last block.
pub fn check<E: EthSpec>(dir: &Path, network: &Network, anchor: Root) -> Result<Entry, String> {
    let mut chain = Chain { anchor, tip: None };
    for pin in read_pins(dir)? {
        chain.add(&load::<E>(&pin, network)?)?;
    }
    chain.tip.ok_or_else(|| "no segment has a pin".into())
}

/// The pins in `dir`. Each one starts at the slot after the one before it. A last line without its
/// end is still being written.
pub fn read_pins(dir: &Path) -> Result<Vec<Pin>, String> {
    let text = std::fs::read_to_string(dir.join(PINS)).map_err(|e| format!("{PINS}: {e}"))?;
    let mut pins: Vec<Pin> = Vec::new();
    let lines = text.split_inclusive('\n');
    for line in lines.filter(|line| line.ends_with('\n')) {
        let bad = || format!("{PINS}: {line:?} is not a pin, or not the next one");
        let [first, last, segment, sha256] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(bad());
        };
        let pin = Pin {
            first: first.parse().map_err(|_| bad())?,
            last: last.parse().map_err(|_| bad())?,
            dir: dir.join(segment),
            sha256: sha256.into(),
        };
        let gap = |before: &Pin| before.last + 1 != pin.first;
        if pins.last().is_some_and(gap) || pin.last < pin.first {
            return Err(bad());
        }
        pins.push(pin);
    }
    Ok(pins)
}

/// The blocks of the segment `pin` with their objects, by slot. It refuses a segment whose
/// `archive_sha256` is not the one of the pin, one of another network, and one with an object outside
/// the slots of the pin or of no block.
pub fn load<E: EthSpec>(pin: &Pin, network: &Network) -> Result<Vec<Entry>, String> {
    let (config, genesis) = network;
    let mut sha256 = [0; 32];
    hex::decode_to_slice(&pin.sha256, &mut sha256).map_err(|e| format!("{PINS}: {e}"))?;
    let archive = open_verified_pinned(&pin.dir, &sha256).map_err(|e| e.to_string())?;
    let validators = genesis.genesis_validators_root.into();
    let network = archive.check_fork_digests(config, &validators);
    network.map_err(|e| e.to_string())?;

    let mut blocks: BTreeMap<(Slot, Root), Entry> = BTreeMap::new();
    for file in archive.files() {
        let ssz = archive.read_ssz(file).map_err(|e| e.to_string())?;
        if !(pin.first..=pin.last).contains(&file.slot) {
            return Err(format!("slot {}: outside the slots of {pin:?}", file.slot));
        }
        let entry = blocks.entry((file.slot, file.root)).or_default();
        (entry.slot, entry.root) = (file.slot, file.root);
        match TopicKind::of(&file.topic).map_err(|e| e.to_string())? {
            TopicKind::BeaconBlock => {
                let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot;
                let block = block(&ssz, config.fork_schedule()).map_err(|e| e.to_string())?;
                let SignedBeaconBlock::Gloas(block) = block else {
                    return Err(format!("slot {}: not a Gloas block", file.slot));
                };
                let bid = &block.message.body.signed_execution_payload_bid.message;
                entry.parent_root = block.message.parent_root;
                (entry.parent_block_hash, entry.block_hash) =
                    (bid.parent_block_hash, bid.block_hash);
                entry.block = ssz;
            }
            TopicKind::ExecutionPayload => entry.envelope = Some(ssz),
            TopicKind::DataColumnSidecar { subnet } => {
                entry.columns.insert(subnet, ssz);
            }
        }
    }
    if let Some(entry) = blocks.values().find(|entry| entry.block.is_empty()) {
        return Err(format!("slot {}: objects with no block", entry.slot));
    }
    Ok(blocks.into_values().collect())
}
