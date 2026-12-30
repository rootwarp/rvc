//! Replay of archived live blocks from a checked anchor.
//!
//! The input is an `anchor-fetch` output directory and one or more archive segments, each with
//! the `archive_sha256` of its capture record. [`replay_live`] checks, in this order:
//!
//! 1. every segment, through [`open_verified_pinned`], before it reads the anchor;
//! 2. the anchor, through [`load_anchor`];
//! 3. each segment's fork-digest schedule, against the config and the anchor's
//!    `genesis_validators_root` ([`Archive::check_fork_digests`]);
//! 4. the window: the `beacon_block` files after the anchor slot, in slot order over all
//!    segments. Each block hashes to its listed root, and its parent is the block before it. The
//!    first parent is the anchor block. A missing block or a second branch breaks that chain.
//!
//! An error in these steps stops the run before the first block. Then each block goes through
//! the same transition as the genesis replay, and the first mismatch writes the same files. The
//! blocks are read one at a time, once for the window check and [`Prescan`] and once to apply.

use super::prescan::{Prescan, Scanner};
use super::{apply_block, ReplayError, Report};
use crate::anchor::{load_anchor, LoadedAnchor, ProviderRecord};
use crate::archive::{open_verified_pinned, Archive, ArchiveError, ArchiveFile, Sha256Digest};
use crate::export_blocks::BLOCK_TOPIC;
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::primitives::{Epoch, Root, Slot};
use consensus_types::{EthSpec, Mainnet, Minimal};
use network_config::ChainConfig;
use ssz::Decode;
use state_transition::Preset;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use tree_hash::TreeHash;

/// A segment directory and the `archive_sha256` its capture record gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedArchive {
    /// The segment directory, `<network>/<slot_start>-<slot_end>`.
    pub dir: PathBuf,
    /// The expected digest.
    pub archive_sha256: Sha256Digest,
}

/// What [`replay_live`] reads.
pub struct LiveOptions<'a> {
    /// The `anchor-fetch` output directory.
    pub anchor_dir: &'a Path,
    /// The segments. Their order does not matter: the blocks are replayed in slot order.
    pub archives: &'a [PinnedArchive],
    /// The network's `config.yaml`. Its `PRESET_BASE` selects the preset.
    pub config: &'a ChainConfig,
    /// Where the three SSZ files go on the first mismatch.
    pub out: &'a Path,
}

/// What one live replay checked. [`fmt::Display`] is the run report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveReport {
    /// The providers of the anchor, from `anchor.json`.
    pub providers: Vec<ProviderRecord>,
    /// The root of the anchor block.
    pub anchor_block_root: Root,
    /// The root of the anchor state.
    pub anchor_state_root: Root,
    /// The slot of the anchor.
    pub anchor_slot: Slot,
    /// The epoch of the anchor slot.
    pub anchor_epoch: Epoch,
    /// The slot of the first replayed block.
    pub first_slot: Slot,
    /// The slot of the last replayed block.
    pub last_slot: Slot,
    /// The counts over the replayed blocks. The anchor block is not one of them.
    pub counts: Report,
    /// The late-rule events in the window.
    pub prescan: Prescan,
    /// The peak resident set of the process in KiB. Without `/proc` (macOS) it is the resident
    /// set at the end of the run. `None` if the host does not give it.
    pub peak_rss_kib: Option<u64>,
    /// The run time, the archive checks included.
    pub elapsed_ms: u64,
}

impl fmt::Display for LiveReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for p in &self.providers {
            // Quoted: the strings come from a file, and a line break must not add a report line.
            writeln!(
                f,
                "provider: role={:?} name={:?} operator={:?} url={:?}",
                p.role, p.name, p.operator, p.url
            )?;
        }
        writeln!(f, "anchor_block_root: {}", self.anchor_block_root)?;
        writeln!(f, "anchor_state_root: {}", self.anchor_state_root)?;
        writeln!(f, "anchor_slot: {}", self.anchor_slot)?;
        writeln!(f, "anchor_epoch: {}", self.anchor_epoch)?;
        writeln!(f, "window: {}..={}", self.first_slot, self.last_slot)?;
        self.counts.fmt_counts(f)?;
        write!(f, "{}", self.prescan)?;
        match self.peak_rss_kib {
            Some(kib) => writeln!(f, "peak_rss_kib: {kib}")?,
            None => writeln!(f, "peak_rss_kib: unavailable")?,
        }
        writeln!(f, "elapsed_ms: {}", self.elapsed_ms)
    }
}

/// Replays the archived blocks after the anchor. See the module docs for the checks.
pub fn replay_live(opts: &LiveOptions<'_>) -> Result<LiveReport, ReplayError> {
    let started = Instant::now();
    let archives = open_archives(opts)?;
    match opts.config.preset_base() {
        Minimal::NAME => replay_preset::<Minimal>(opts, &archives, started),
        Mainnet::NAME => replay_preset::<Mainnet>(opts, &archives, started),
        other => Err(ReplayError::Preset(other.to_owned())),
    }
}

/// Opens every segment with its pin. It does not read the anchor.
fn open_archives(opts: &LiveOptions<'_>) -> Result<Vec<Archive>, ReplayError> {
    if opts.archives.is_empty() {
        return Err(ReplayError::Pin("no archive segment is given".into()));
    }
    opts.archives
        .iter()
        .map(|pin| open_verified_pinned(&pin.dir, &pin.archive_sha256))
        .collect::<Result<_, _>>()
        .map_err(ReplayError::Archive)
}

fn replay_preset<E: Preset>(
    opts: &LiveOptions<'_>,
    archives: &[Archive],
    started: Instant,
) -> Result<LiveReport, ReplayError> {
    let anchor = load_anchor::<E>(opts.anchor_dir)?;
    for archive in archives {
        archive
            .check_fork_digests(opts.config, &anchor.state().genesis_validators_root)
            .map_err(|e| ReplayError::Config(e.to_string()))?;
    }
    let (window, prescan) = check_window(&anchor, archives)?;
    let (Some(first), Some(last)) = (window.first(), window.last()) else {
        return Err(ReplayError::Window(format!(
            "no archived block is after the anchor slot {}",
            anchor.slot()
        )));
    };
    let mut report = LiveReport {
        providers: anchor.record().providers.clone(),
        anchor_block_root: anchor.block_root(),
        anchor_state_root: anchor.state_root(),
        anchor_slot: anchor.slot(),
        anchor_epoch: E::epoch_at_slot(anchor.slot()),
        first_slot: first.file.slot,
        last_slot: last.file.slot,
        counts: Report::default(),
        prescan,
        peak_rss_kib: None,
        elapsed_ms: 0,
    };
    let (mut state, _) = anchor.into_parts();
    for entry in &window {
        let slot = entry.file.slot;
        let block = entry
            .read()
            .and_then(|ssz| decode::<E>(&ssz))
            .map_err(|detail| ReplayError::Decode { slot, detail })?;
        apply_block(
            &mut state,
            &block,
            entry.file.root,
            opts.config,
            opts.out,
            &mut report.counts,
        )
        .map_err(|e| with_prescan(e, &report.prescan))?;
    }
    report.peak_rss_kib = peak_rss_kib();
    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

/// A mismatch in a flagged window can come from the network's rules, so its error says so.
fn with_prescan(mut error: ReplayError, prescan: &Prescan) -> ReplayError {
    if let ReplayError::Mismatch { detail, .. } = &mut error {
        for flag in &prescan.flags {
            detail.push_str(&format!("; prescan slot {}: {}", flag.slot, flag.detail));
        }
    }
    error
}

/// A block file of the window and the segment that holds it.
struct Entry<'a> {
    archive: &'a Archive,
    file: &'a ArchiveFile,
}

impl Entry<'_> {
    fn read(&self) -> Result<Vec<u8>, String> {
        self.archive
            .read_ssz(self.file)
            .map_err(|e: ArchiveError| e.to_string())
    }
}

fn decode<E: EthSpec>(ssz: &[u8]) -> Result<SignedBeaconBlock<E>, String> {
    SignedBeaconBlock::from_ssz_bytes(ssz).map_err(|e| format!("block: {e:?}"))
}

/// The blocks after the anchor slot, checked to be one chain from the anchor block, and the
/// scan of them.
fn check_window<'a, E: EthSpec>(
    anchor: &LoadedAnchor<E>,
    archives: &'a [Archive],
) -> Result<(Vec<Entry<'a>>, Prescan), ReplayError> {
    let mut entries: Vec<Entry<'a>> = archives
        .iter()
        .flat_map(|archive| {
            archive
                .files()
                .iter()
                .map(move |file| Entry { archive, file })
        })
        .filter(|e| e.file.topic == BLOCK_TOPIC && e.file.slot > anchor.slot())
        .collect();
    entries.sort_by_key(|e| (e.file.slot, e.file.root));
    let mut scanner = Scanner::new(anchor.state());
    let mut window: Vec<Entry<'a>> = Vec::with_capacity(entries.len());
    let mut parent = anchor.block_root();
    for entry in entries {
        let slot = entry.file.slot;
        let refused = |detail: String| ReplayError::Window(format!("slot {slot}: {detail}"));
        let ssz = entry.read().map_err(refused)?;
        // Two segments of one network can hold the same block.
        if let Some(kept) = window
            .last()
            .filter(|kept| kept.file.root == entry.file.root)
        {
            if kept.read().map_err(refused)? != ssz {
                return Err(refused(format!(
                    "two segments hold block {} with different signatures",
                    entry.file.root
                )));
            }
            continue;
        }
        let block = decode::<E>(&ssz).map_err(refused)?;
        let root = block.message.tree_hash_root();
        if block.message.slot != slot || root != entry.file.root {
            return Err(refused(format!(
                "the file holds block {root} of slot {}, the manifest lists {}",
                block.message.slot, entry.file.root
            )));
        }
        if block.message.parent_root != parent {
            return Err(refused(format!(
                "block {root} has parent {}, the block before it is {parent}: a block is \
                 missing, or the archive holds a second branch",
                block.message.parent_root
            )));
        }
        scanner.block(&block);
        parent = root;
        window.push(entry);
    }
    Ok((window, scanner.finish()))
}

/// The resident set of this process in KiB: the peak (`VmHWM`) on Linux. A host without
/// `/proc/self/status`, such as macOS, gives only the current one, through `ps`.
fn peak_rss_kib() -> Option<u64> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        return status_kib(&status, "VmHWM:").or_else(|| status_kib(&status, "VmRSS:"));
    }
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

/// The value of a `<key> <n> kB` line of `/proc/<pid>/status`.
fn status_kib(status: &str, key: &str) -> Option<u64> {
    let value = status.lines().find_map(|line| line.strip_prefix(key))?;
    value.trim().strip_suffix("kB")?.trim_end().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_kib_reads_one_line() {
        let status = "Name:\treplay\nVmHWM:\t  240124 kB\nVmRSS:\t   98304 kB\n";
        assert_eq!(status_kib(status, "VmHWM:"), Some(240_124));
        assert_eq!(status_kib(status, "VmRSS:"), Some(98_304));
        assert_eq!(status_kib(status, "VmSwap:"), None);
        assert_eq!(status_kib("VmHWM:\tmany kB\n", "VmHWM:"), None);
    }
}
