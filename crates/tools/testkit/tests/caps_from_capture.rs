//! `caps_from_capture` over a 50-slot synthetic excerpt in the archive format, with its own
//! manifest. The Hoodi steady-state capture (#1494) does not exist yet.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use consensus_types::caps::{CaptureCaps, CaptureCapsError, NetworkCaps, ObjectKind, TopicBound};
use consensus_types::primitives::Root;
use consensus_types::{gloas, ForkName, Mainnet};
use network_config::digest::digest_schedule;
use network_config::{ChainConfig, Network};
use ssz::Encode as _;
use std::fs;
use std::path::Path;
use testkit::archive::{
    fixtures, open_verified, ArchiveError, Capture, CaptureConfig, ChainParams, ManifestError,
    Writer, MANIFEST_FILE,
};
use testkit::caps::{caps_from_capture, render_config, CapsError, PinnedSegment};

const SLOTS: u64 = 50;

fn config(network: Network) -> ChainConfig {
    ChainConfig::load(network).unwrap()
}

/// The first Gloas slot of `network`, which starts a segment window.
fn gloas_slot(network: Network) -> u64 {
    let epoch = config(network).fork_schedule().fork_epoch(ForkName::Gloas);
    epoch.unwrap() * 32
}

/// A Gloas column of `cells` cells: its SSZ, and the payload that gossip carries.
fn column(slot: u64, index: u64, root: Root, cells: usize) -> (Vec<u8>, Vec<u8>) {
    let sidecar = gloas::DataColumnSidecar::<Mainnet> {
        index,
        column: vec![Default::default(); cells].try_into().unwrap(),
        kzg_proofs: vec![[0x22; 48]; cells].try_into().unwrap(),
        slot,
        beacon_block_root: root,
    };
    let ssz = sidecar.as_ssz_bytes();
    let payload = snap::raw::Encoder::new().compress_vec(&ssz).unwrap();
    (ssz, payload)
}

/// Archives `(topic, payload, slot)` messages of `network` and pins each sealed segment.
fn archive(
    out: &Path,
    network: Network,
    slots_per_segment: u64,
    messages: &[(String, Vec<u8>, u64)],
    stop: bool,
) -> Vec<PinnedSegment> {
    let chain = config(network);
    let gvr = network.genesis().unwrap().genesis_validators_root;
    let digests: Vec<_> = digest_schedule(&chain, &gvr)
        .into_iter()
        .map(|d| (d.epoch, d.fork_digest))
        .collect();
    let mut topics: Vec<String> = messages.iter().map(|(t, _, _)| t.clone()).collect();
    // Subscribed, and never seen.
    topics.push("data_column_sidecar_99".into());
    let mut writer = Writer::<Mainnet>::create(
        out,
        CaptureConfig {
            network: network.name().into(),
            topics,
            capture_host: "hoodi-ref-1".into(),
            clock_source: "chrony".into(),
            slots_per_segment,
            max_bytes: 1 << 30,
            fork_digests: digests.clone(),
        },
        ChainParams {
            schedule: *chain.fork_schedule(),
            caps: NetworkCaps::from_config(&chain),
        },
    )
    .unwrap();
    for (topic, payload, slot) in messages {
        let in_force = digests.iter().rev().find(|(epoch, _)| *epoch <= slot / 32);
        let fork_digest = in_force.unwrap().1;
        writer
            .put(Capture {
                topic,
                fork_digest,
                payload,
            })
            .unwrap();
    }
    if stop {
        writer.stop("the source failed".into());
    }
    let sealed = writer.close().unwrap();
    sealed
        .into_iter()
        .map(|dir| PinnedSegment {
            archive_sha256: open_verified(&dir).unwrap().archive_sha256(),
            dir,
        })
        .collect()
}

/// `slots` slots from `start`: a block and one column on each of two subnets in each slot. The
/// eleventh slot has a second and a third block, and a column of three cells on subnet 4.
fn traffic(network: Network, start: u64, slots: u64) -> Vec<(String, Vec<u8>, u64)> {
    let schedule = *config(network).fork_schedule();
    let mut messages = Vec::new();
    for slot in start..start + slots {
        let busy = slot == start + 10;
        for tag in 0..if busy { 3 } else { 1 } {
            let (payload, root) = fixtures::block_on::<Mainnet>(&schedule, slot, tag);
            messages.push(("beacon_block".into(), payload, slot));
            if tag == 0 {
                for index in [3, 4] {
                    let cells = if busy && index == 4 { 3 } else { 1 };
                    let (_, payload) = column(slot, index, root, cells);
                    messages.push((format!("data_column_sidecar_{index}"), payload, slot));
                }
            }
        }
    }
    messages
}

fn excerpt(out: &Path, slots_per_segment: u64) -> Vec<PinnedSegment> {
    let start = gloas_slot(Network::Hoodi);
    let messages = traffic(Network::Hoodi, start, SLOTS);
    archive(out, Network::Hoodi, slots_per_segment, &messages, false)
}

fn bound(caps: &CaptureCaps, kind: ObjectKind) -> TopicBound {
    *caps.bound(kind).unwrap()
}

/// Each cap is the observed maximum times the headroom, rounded up. The subnets of a kind share
/// one cap, and a subscribed topic without a message has none.
#[test]
fn the_caps_are_the_observed_maxima_times_the_headroom() {
    let out = tempfile::tempdir().unwrap();
    let start = gloas_slot(Network::Hoodi);
    let segments = excerpt(out.path(), 64);
    assert_eq!(segments.len(), 1);
    let schedule = *config(Network::Hoodi).fork_schedule();
    let (block, root) = fixtures::block_on::<Mainnet>(&schedule, start, 0);
    let block_len = fixtures::decompressed(&block).len();
    let column_len = column(start, 4, root, 3).0.len();

    let caps = caps_from_capture(&segments, 150).unwrap();
    let block = bound(&caps, ObjectKind::SignedBeaconBlock);
    assert_eq!(block.max_msgs_per_slot, 5, "3 blocks * 1.5, rounded up");
    assert_eq!(block.max_bytes, (block_len * 3).div_ceil(2));
    let columns = bound(&caps, ObjectKind::DataColumnSidecar);
    assert_eq!(columns.max_msgs_per_slot, 2, "1 column a subnet * 1.5");
    assert_eq!(columns.max_bytes, (column_len * 3).div_ceil(2));
    assert_eq!(caps.bounds.len(), 2);

    assert_eq!(caps.network, "hoodi");
    assert_eq!(*caps.archive_sha256, [segments[0].archive_sha256]);
    assert_eq!((caps.slot_start, caps.slots()), (start, SLOTS));
    assert_eq!(caps.headroom_percent, 150);
    // An excerpt gives caps, but it cannot set the AC7 caps.
    assert_eq!(caps.check(), Err(CaptureCapsError::Slots(SLOTS)));
}

/// Segments in any order give the caps of the whole capture, and a message that is in two
/// segments counts once.
#[test]
fn split_and_overlapping_segments_give_the_same_caps() {
    let (one, split) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let whole = excerpt(one.path(), 64);
    let mut parts = excerpt(split.path(), 16);
    assert_eq!(parts.len(), 4);
    let want = caps_from_capture(&whole, 200).unwrap();
    parts.reverse();
    let got = caps_from_capture(&parts, 200).unwrap();
    assert_eq!(got.bounds, want.bounds);
    assert_eq!((got.slot_start, got.slots()), (want.slot_start, SLOTS));
    parts.reverse();
    let shas: Vec<_> = parts.iter().map(|p| p.archive_sha256).collect();
    assert_eq!(*got.archive_sha256, shas);

    parts.extend(whole);
    assert_eq!(caps_from_capture(&parts, 200).unwrap().bounds, want.bounds);

    parts.pop();
    parts.remove(1);
    let gap = caps_from_capture(&parts, 200).unwrap_err();
    let (from, to) = (want.slot_start + 16, want.slot_start + 31);
    assert_eq!(
        gap.to_string(),
        format!("no segment covers slots {from} to {to}")
    );
}

/// Any digest mismatch refuses the capture: a payload, the manifest, and a segment that holds
/// together but is not the pinned one.
#[test]
fn a_digest_mismatch_is_refused() {
    let out = tempfile::tempdir().unwrap();
    let segments = excerpt(out.path(), 64);
    let dir = &segments[0].dir;
    let archive = open_verified(dir).unwrap();

    let other_pin = PinnedSegment {
        archive_sha256: [7; 32],
        ..segments[0].clone()
    };
    let e = caps_from_capture(&[other_pin], 200).unwrap_err();
    assert!(
        matches!(&e, CapsError::Pin { want, .. } if *want == [7; 32]),
        "{e}"
    );

    let flip = |name: &str| {
        let path = dir.join(name);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        fs::write(&path, bad).unwrap();
        let e = caps_from_capture(&segments, 200).unwrap_err();
        fs::write(&path, good).unwrap();
        e
    };
    let e = flip(&archive.files()[0].path);
    assert!(
        matches!(
            &e,
            CapsError::Archive {
                source: ArchiveError::Sha256Mismatch { .. },
                ..
            }
        ),
        "{e}"
    );
    let e = flip(MANIFEST_FILE);
    let CapsError::Archive {
        source: ArchiveError::Manifest { source, .. },
        ..
    } = &e
    else {
        panic!("{e}");
    };
    assert!(
        matches!(source, ManifestError::DigestMismatch { .. }),
        "{e}"
    );
    caps_from_capture(&segments, 200).unwrap();
}

/// Only a steady-state Hoodi capture after the Gloas fork gives caps.
#[test]
fn a_capture_that_is_not_steady_state_hoodi_is_refused() {
    let refused = |network, start, stop, headroom| {
        let out = tempfile::tempdir().unwrap();
        let schedule = *config(network).fork_schedule();
        let (payload, _) = fixtures::block_on::<Mainnet>(&schedule, start, 0);
        let messages = [("beacon_block".into(), payload, start)];
        let segments = archive(out.path(), network, 32, &messages, stop);
        caps_from_capture(&segments, headroom).map_err(|e| e.to_string())
    };
    let (hoodi, sepolia) = (gloas_slot(Network::Hoodi), gloas_slot(Network::Sepolia));
    assert!(refused(Network::Hoodi, hoodi, false, 100).is_ok());
    for (got, why) in [
        (
            refused(Network::Sepolia, sepolia, false, 200),
            "a capture of \"sepolia\"",
        ),
        (
            refused(Network::Hoodi, hoodi - 1, false, 200),
            "is before the Gloas fork",
        ),
        (
            refused(Network::Hoodi, hoodi, true, 200),
            "an error stopped the capture",
        ),
        (
            refused(Network::Hoodi, hoodi, false, 99),
            "headroom of 99 %",
        ),
    ] {
        let e = got.unwrap_err();
        assert!(e.contains(why), "{e} (want {why})");
    }
    let e = caps_from_capture(&[], 200).unwrap_err();
    assert_eq!(e.to_string(), "no segment");
}

/// The rendered value names each archive digest, the headroom and each bound.
#[test]
fn the_config_value_records_the_provenance() {
    let out = tempfile::tempdir().unwrap();
    let segments = excerpt(out.path(), 64);
    let caps = caps_from_capture(&segments, 200).unwrap();
    let text = render_config(&caps);
    let block = bound(&caps, ObjectKind::SignedBeaconBlock);
    for want in [
        format!("// {}\n", hex::encode(segments[0].archive_sha256)),
        format!("{:?},\n", segments[0].archive_sha256),
        "headroom_percent: 200,".into(),
        format!(
            "TopicBound {{ kind: ObjectKind::SignedBeaconBlock, max_msgs_per_slot: 6, max_bytes: {} }},",
            block.max_bytes
        ),
    ] {
        assert!(text.contains(&want), "{want}\n{text}");
    }
}
