//! The AC7 per-topic caps of a capture: [`caps_from_capture`].
//!
//! The input is the archive segments of one steady-state Hoodi capture after its Gloas fork, each
//! with the `archive_sha256` that the capture report quotes. A segment opens only through
//! [`open_verified`], so a changed file or manifest is refused, and then its archive digest must be
//! the pinned one. For each topic, the caps are the observed maxima times a headroom:
//!
//! - `max_msgs_per_slot`: the most messages that name one slot. The archive stores the slot of the
//!   object, not the time of its arrival. A message counts once, also when segments overlap.
//! - `max_bytes`: the largest message, in uncompressed SSZ bytes, the unit of the decode caps.
//!
//! The subnets of one kind share a cap, so the busiest subnet sets it.
//!
//! The archive holds `beacon_block`, `execution_payload` and `data_column_sidecar_<subnet>` only
//! ([`TopicKind`]). Every other topic has no bound here and keeps its spec-derived caps.
//!
//! [`TopicKind`]: crate::archive::TopicKind

use crate::archive::{open_verified, ArchiveError, ClosedBy, Manifest, Sha256Digest};
use consensus_types::caps::{CaptureCaps, CaptureCapsError, ObjectKind, TopicBound, AC7_NETWORK};
use consensus_types::primitives::{Root, Slot};
use consensus_types::ForkName;
use network_config::{ChainConfig, Network};
use p2p_wire::gossip::GossipKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

/// An archive segment and the digest that it must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSegment {
    /// The segment directory.
    pub dir: PathBuf,
    /// The `archive_sha256` of the capture report.
    pub archive_sha256: Sha256Digest,
}

/// Why a capture gives no caps.
#[derive(Debug, thiserror::Error)]
pub enum CapsError {
    /// A segment fails its verification: a digest mismatch, a missing or an extra file.
    #[error("{}: {source}", dir.display())]
    Archive {
        /// The segment directory.
        dir: PathBuf,
        /// The cause.
        source: ArchiveError,
    },
    /// The segment holds together, but it is not the pinned one.
    #[error(
        "{}: archive_sha256 is {}, want {}",
        dir.display(),
        hex::encode(got),
        hex::encode(want)
    )]
    Pin {
        /// The segment directory.
        dir: PathBuf,
        /// The digest of the segment.
        got: Sha256Digest,
        /// The pinned digest.
        want: Sha256Digest,
    },
    /// A capture of another network, or a headroom below 100 %.
    #[error(transparent)]
    Record(#[from] CaptureCapsError),
    /// The segments are not one steady-state Gloas capture.
    #[error("{0}")]
    Capture(String),
}

/// The caps of the capture in `segments`: for each topic the observed maxima times
/// `headroom_percent / 100`, rounded up.
///
/// # Errors
///
/// [`CapsError`] when a segment is not verified or not the pinned one, is not of
/// [`AC7_NETWORK`], starts before the Gloas fork or was stopped by an error, when the segments
/// leave a gap, and for a headroom below 100 %.
pub fn caps_from_capture(
    segments: &[PinnedSegment],
    headroom_percent: u32,
) -> Result<CaptureCaps, CapsError> {
    if headroom_percent < 100 {
        return Err(CaptureCapsError::Headroom(headroom_percent).into());
    }
    let gloas_epoch = gloas_epoch()?;
    let mut opened: Vec<(Manifest, Sha256Digest)> = Vec::with_capacity(segments.len());
    let mut seen: BTreeMap<(String, Slot), BTreeSet<Root>> = BTreeMap::new();
    let mut largest: BTreeMap<String, usize> = BTreeMap::new();
    for segment in segments {
        let refused = |source| CapsError::Archive {
            dir: segment.dir.clone(),
            source,
        };
        let archive = open_verified(&segment.dir).map_err(refused)?;
        if archive.archive_sha256() != segment.archive_sha256 {
            return Err(CapsError::Pin {
                dir: segment.dir.clone(),
                got: archive.archive_sha256(),
                want: segment.archive_sha256,
            });
        }
        let manifest = archive.manifest();
        if manifest.network != AC7_NETWORK {
            return Err(CaptureCapsError::Network(manifest.network.clone()).into());
        }
        let name = segment.dir.display();
        if manifest.epoch_at(manifest.slot_start) < Some(gloas_epoch) {
            return Err(CapsError::Capture(format!(
                "{name}: slot {} is before the Gloas fork",
                manifest.slot_start
            )));
        }
        if manifest.closed_by == ClosedBy::Error {
            return Err(CapsError::Capture(format!(
                "{name}: an error stopped the capture"
            )));
        }
        for file in archive.files() {
            let bytes = archive.read_ssz(file).map_err(refused)?.len();
            let max = largest.entry(file.topic.clone()).or_default();
            *max = bytes.max(*max);
            seen.entry((file.topic.clone(), file.slot))
                .or_default()
                .insert(file.root);
        }
        opened.push((manifest.clone(), archive.archive_sha256()));
    }
    opened.sort_by_key(|(m, _)| (m.slot_start, m.slot_end));
    let (slot_start, slot_end) = covered(&opened)?;

    let mut observed: Vec<(ObjectKind, u64, usize)> = Vec::new();
    for (topic, bytes) in &largest {
        let kind = GossipKind::from_name(topic)
            .map_err(|e| CapsError::Capture(e.to_string()))?
            .object_kind();
        let msgs = (seen.iter())
            .filter(|((t, _), _)| t == topic)
            .map(|(_, roots)| roots.len() as u64)
            .max()
            .unwrap_or(0);
        match observed.iter_mut().find(|(k, _, _)| *k == kind) {
            Some((_, m, b)) => (*m, *b) = (msgs.max(*m), (*bytes).max(*b)),
            None => observed.push((kind, msgs, *bytes)),
        }
    }
    let bounds: Vec<TopicBound> = (observed.into_iter())
        .map(|(kind, msgs, bytes)| TopicBound {
            kind,
            max_msgs_per_slot: with_headroom(msgs, headroom_percent)
                .try_into()
                .unwrap_or(u32::MAX),
            max_bytes: with_headroom(bytes as u64, headroom_percent)
                .try_into()
                .unwrap_or(usize::MAX),
        })
        .collect();
    Ok(CaptureCaps {
        network: AC7_NETWORK.into(),
        archive_sha256: opened.iter().map(|(_, sha)| *sha).collect(),
        slot_start,
        slot_end,
        headroom_percent,
        bounds: bounds.into(),
    })
}

/// `GLOAS_FORK_EPOCH` of [`AC7_NETWORK`].
fn gloas_epoch() -> Result<u64, CapsError> {
    let refused = |why: String| CapsError::Capture(format!("{AC7_NETWORK} config: {why}"));
    let network = Network::ALL.into_iter().find(|n| n.name() == AC7_NETWORK);
    let network = network.ok_or_else(|| refused("not embedded".into()))?;
    ChainConfig::load(network)
        .map_err(|e| refused(e.to_string()))?
        .fork_schedule()
        .fork_epoch(ForkName::Gloas)
        .ok_or_else(|| refused("no Gloas fork".into()))
}

/// The first and the last slot of `opened`, which is in slot order and must have no gap.
fn covered(opened: &[(Manifest, Sha256Digest)]) -> Result<(Slot, Slot), CapsError> {
    let mut manifests = opened.iter().map(|(m, _)| m);
    let first = manifests
        .next()
        .ok_or_else(|| CapsError::Capture("no segment".into()))?;
    let mut end = first.slot_end;
    for m in manifests {
        if m.slot_start > end.saturating_add(1) {
            return Err(CapsError::Capture(format!(
                "no segment covers slots {} to {}",
                end + 1,
                m.slot_start - 1
            )));
        }
        end = end.max(m.slot_end);
    }
    Ok((first.slot_start, end))
}

/// `observed * percent / 100`, rounded up.
fn with_headroom(observed: u64, percent: u32) -> u64 {
    observed.saturating_mul(u64::from(percent)).div_ceil(100)
}

/// `caps` as the Rust value of `consensus_types::caps::AC7_CAPTURE`.
pub fn render_config(caps: &CaptureCaps) -> String {
    let mut out = String::from("Some(CaptureCaps {\n");
    let _ = writeln!(out, "    network: Cow::Borrowed({:?}),", caps.network);
    out.push_str("    archive_sha256: Cow::Borrowed(&[\n");
    for sha in caps.archive_sha256.iter() {
        let _ = writeln!(out, "        // {}\n        {sha:?},", hex::encode(sha));
    }
    let _ = writeln!(
        out,
        "    ]),\n    slot_start: {},\n    slot_end: {},\n    headroom_percent: {},",
        caps.slot_start, caps.slot_end, caps.headroom_percent
    );
    out.push_str("    // A topic that is not in this list has no capture data. It keeps its\n");
    out.push_str("    // spec-derived caps.\n    bounds: Cow::Borrowed(&[\n");
    for b in caps.bounds.iter() {
        let _ = writeln!(
            out,
            "        TopicBound {{ kind: ObjectKind::{:?}, max_msgs_per_slot: {}, max_bytes: {} }},",
            b.kind, b.max_msgs_per_slot, b.max_bytes
        );
    }
    out.push_str("    ]),\n})\n");
    out
}
