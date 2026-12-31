//! The driver of the storage gate (`benches/storage_gate`) on a small slice of a minimal network, with
//! a cl-chain process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../benches/storage_gate/driver.rs"]
mod driver;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/node.rs"]
mod node;
#[path = "../benches/storage_gate/report.rs"]
mod report;
#[path = "../benches/storage_gate/slice.rs"]
mod slice;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/mod.rs"]
mod support;

use cl_chain::da::sampling::sampling_columns;
use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::U256;
use consensus_types::Minimal;
use driver::{Anchor, Plan};
use network_config::digest::digest_schedule;
use network_config::Network;
use node::Net;
use report::{Samples, WRITE};
use serde_json::{json, Value};
use slice::{check, read_pins, PINS};
use ssz::{Decode, Encode};
use std::path::Path;
use std::time::Duration;
use testkit::archive::{open_verified, Capture, CaptureConfig, ChainParams, Writer};

/// The program of a [`host::Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-chain");

/// The slot of the anchor, which starts epoch 1.
const ANCHOR: u64 = 8;
/// The last slot of the fixture: the second one of epoch 2.
const LAST: u64 = 17;
const NODE_ID: U256 = U256::from_limbs([7, 0, 0, 0]);

/// The objects of one slot: a topic and the SSZ of each.
type Slot = Vec<(String, Vec<u8>)>;

/// The anchor, and its slot with the slots up to [`LAST`] without 13. The anchor and slot 10 have a
/// blob and an envelope, and the block after each one is on that payload.
fn fixture(network: &Net) -> (Anchor, Vec<Slot>) {
    let object = |topic: &str, ssz: Vec<u8>| (topic.to_owned(), ssz);
    let block = |block: &el::Block| object("beacon_block", block.as_ssz_bytes());
    let full = |full: &el::Block, post: &el::State| {
        let envelope = network.signed_envelope(full, post).as_ssz_bytes();
        let mut slot = vec![block(full), object("execution_payload", envelope)];
        let sampling = sampling_columns(NODE_ID, 4).unwrap();
        slot.extend(sampling.into_iter().map(|index| {
            let column = node::zero_column(full, index).as_ssz_bytes();
            object(&format!("data_column_sidecar_{index}"), column)
        }));
        slot
    };
    let first = network.signed_child(11);
    let (anchor, state) = network.signed_on_with_blob(&first.0, &first.1, ANCHOR, 12);
    let mut slots = vec![full(&anchor, &state)];
    let at_9 = network.signed_on_payload_at(&anchor, &state, 9, 13);
    slots.push(vec![block(&at_9.0)]);
    let at_10 = network.signed_on_with_blob(&at_9.0, &at_9.1, 10, 14);
    slots.push(full(&at_10.0, &at_10.1));
    let mut tip = network.signed_on_payload_at(&at_10.0, &at_10.1, 11, 15);
    slots.push(vec![block(&tip.0)]);
    for slot in (12..=LAST).filter(|slot| *slot != 13) {
        tip = network.signed_on(&tip.0, &tip.1, slot, 10 + u8::try_from(slot).unwrap());
        slots.push(vec![block(&tip.0)]);
    }
    let anchor = Anchor {
        slot: ANCHOR,
        root: el::root(&anchor),
        block: anchor.as_ssz_bytes(),
        state: state.as_ssz_bytes(),
        validators: state.validators.len() as u64,
    };
    (anchor, slots)
}

/// Seals `slots` as one segment in `dir`, and adds its pin for the slots `first..=last`.
fn seal(dir: &Path, network: &Net, slots: &[Slot], first: u64, last: u64) {
    let (config, genesis) = (network.config(), network.times());
    let digests = digest_schedule(&config, &genesis.genesis_validators_root);
    let digests: Vec<_> = digests.iter().map(|d| (d.epoch, d.fork_digest)).collect();
    let objects = slots.iter().flatten();
    let capture = CaptureConfig {
        network: "devnet".into(),
        topics: objects.clone().map(|(topic, _)| topic.clone()).collect(),
        capture_host: "test".into(),
        clock_source: "none".into(),
        slots_per_segment: 1 << 40,
        max_bytes: 1 << 30,
        fork_digests: digests.clone(),
    };
    let chain = ChainParams {
        schedule: *config.fork_schedule(),
        caps: NetworkCaps::from_config(&config),
    };
    let mut writer = Writer::<Minimal>::create(dir, capture, chain).unwrap();
    for (topic, ssz) in objects {
        let payload = testkit::archive::fixtures::snappy(ssz);
        let (fork_digest, payload) = (digests[0].1, &payload);
        #[rustfmt::skip]
        writer.put(Capture { topic, fork_digest, payload }).unwrap();
    }
    let sealed = writer.close().unwrap().remove(0);
    let sha256 = hex::encode(open_verified(&sealed).unwrap().archive_sha256());
    let segment = sealed.strip_prefix(dir).unwrap().display();
    let pins = std::fs::read_to_string(dir.join(PINS)).unwrap_or_default();
    let pins = format!("{pins}{first} {last} {segment} {sha256}\n");
    std::fs::write(dir.join(PINS), pins).unwrap();
}

/// A directory that cl-chain takes as the parent of its `data_dir`.
fn directory() -> tempfile::TempDir {
    let root = svc_runtime::owned::testkit::config_root();
    tempfile::Builder::new().tempdir_in(root).unwrap()
}

/// The replay goes over the anchor and two segments, a slot with no block and the start of an epoch.
/// The report has one sample of the import and of the write transaction for each block, the counts of
/// the slice, and what the tables have at the end. The last slots are not there yet at the start, so
/// their blocks first get no verdict.
#[tokio::test(flavor = "multi_thread")]
async fn a_replay_reports_each_write_of_the_slice() {
    let network = Net::begun(LAST - 2);
    let (slice, out) = (directory(), directory());
    let (anchor, slots) = fixture(&network);
    seal(slice.path(), &network, &slots[..1], ANCHOR, ANCHOR);
    seal(slice.path(), &network, &slots[1..5], 9, 13);
    seal(slice.path(), &network, &slots[5..], 14, LAST);

    let plan = Plan {
        network: (network.config(), network.times()),
        link: network.link(),
        files: (network.yaml.clone(), network.genesis.clone()),
        edit: |text| text + "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n",
        anchor,
        slice: slice.path().into(),
        until: LAST,
        out: out.path().into(),
        node_id: NODE_ID,
        column_load: Some(Duration::from_millis(5)),
    };
    let report = driver::run::<Minimal>(plan).await;
    let report = report.unwrap_or_else(|why| {
        let log = std::fs::read_to_string(out.path().join("cl-chain.log"));
        panic!("{why}\n{}", log.unwrap_or_default())
    });
    // One slot has no block.
    let blocks = LAST - ANCHOR - 1;
    assert_eq!(report["complete"], true);
    assert_eq!(report["slots"], LAST - ANCHOR);
    assert_eq!(report["blocks"], blocks);
    assert_eq!(report["envelopes"], 1);
    assert_eq!(report["columns"], 8, "the sampling columns");
    let samples = |family: &str| report[family]["samples"].as_u64().unwrap();
    let max = |family: &str| report[family]["max_ms"].as_f64().unwrap();
    let (whole, write) = ("whole_import", "import_write_transaction");
    assert_eq!([samples(whole), samples(write)], [blocks; 2]);
    assert!(0.0 < max(write) && max(write) < max(whole), "{report:#}");
    assert_eq!(report["last_block"]["slot"], LAST);
    assert_eq!(report["last_block"]["has_envelope"], false);
    // A state of this network has one piece, so it goes into the transaction of its import.
    assert_eq!(samples("state_part_commit"), 0);
    // The chunks of the anchor and of slot 10. Those of the column load are not in them.
    assert_eq!(samples("column_chunk_commit"), 2);
    assert!(samples("column_load_chunk_commit") > 0, "{report:#}");
    // The block at slot 16 opens epoch 2.
    assert_eq!(report["state_snapshots"], 1);
    assert_eq!(report["fork_choice_snapshots"], 1);
    // The rows of the anchor too.
    let rows = json!({ "blocks": blocks + 1, "envelopes": 2, "columns": 16 });
    assert_eq!(report["rows_on_disk_at_the_end"], rows);
    let last = &read_pins(slice.path()).unwrap()[2];
    assert_eq!(report["archives"][2]["archive_sha256"], last.sha256);
    let on_disk = std::fs::read_to_string(out.path().join("report.json")).unwrap();
    assert_eq!(on_disk.parse::<Value>().unwrap(), report);
}

/// A segment is the pinned one, of this network, with the slots of its pin only. Each object has its
/// block, the anchor is alone, and the chain has no hole at a border of two segments.
#[test]
fn a_slice_with_a_hole_or_another_segment_is_refused() {
    let network = Net::new();
    let (anchor, mut slots) = fixture(&network);
    // Without the columns, to be fast.
    slots.iter_mut().for_each(|slot| slot.truncate(2));
    let sealed = |edit: &dyn Fn(&mut Vec<Slot>)| {
        let (dir, mut slots) = (tempfile::tempdir().unwrap(), slots.clone());
        edit(&mut slots);
        seal(dir.path(), &network, &slots[..1], ANCHOR, ANCHOR);
        seal(dir.path(), &network, &slots[1..3], 9, 10);
        seal(dir.path(), &network, &slots[3..], 11, LAST);
        dir
    };
    let checked = |dir: &Path, genesis| {
        let last = check::<Minimal>(dir, &(network.config(), genesis), anchor.root);
        last.map(|last| last.slot)
    };
    let (dir, genesis) = (sealed(&|_| ()), network.times());
    assert_eq!(checked(dir.path(), genesis), Ok(LAST));
    assert!(checked(dir.path(), Network::Hoodi.genesis().unwrap()).is_err());
    let pins = std::fs::read_to_string(dir.path().join(PINS)).unwrap();
    let pinned = &read_pins(dir.path()).unwrap()[2].sha256;
    let pins = pins.replace(pinned, &"00".repeat(32));
    std::fs::write(dir.path().join(PINS), pins).unwrap();
    let refused = checked(dir.path(), genesis).unwrap_err();
    assert!(refused.contains("archive_sha256"), "{refused}");

    let refused = |why: &str, edit: &dyn Fn(&mut Vec<Slot>)| {
        let got = checked(sealed(edit).path(), genesis).unwrap_err();
        assert!(got.contains(why), "{why:?}, got {got:?}");
    };
    let mut other = el::Block::from_ssz_bytes(&anchor.block).unwrap();
    other.message.proposer_index += 1;
    let other = ("beacon_block".to_owned(), other.as_ssz_bytes());
    refused("not the anchor alone", &|s| s[0].push(other.clone()));
    refused("slot 9: no envelope of slot 8", &|s| drop(s[0].remove(1)));
    refused("slot 11: no envelope of slot 10", &|s| drop(s[2].remove(1)));
    refused("slot 12: not on the block before it", &|s| s[3].clear());
    refused("slot 10: objects with no block", &|s| drop(s[2].remove(0)));
    // The segment of the anchor comes again.
    refused("slot 8: outside the slots", &|s| s[1] = s[0].clone());
}

/// The pins must follow each other. A line that the exporter still writes is not there yet.
#[test]
fn pins_follow_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let pins = |text: &str| {
        std::fs::write(dir.path().join(PINS), text).unwrap();
        read_pins(dir.path()).map(|pins| pins.len())
    };
    assert_eq!(pins("1 4 a 00\n5 8 b 00\n"), Ok(2));
    assert_eq!(pins("1 4 a 00\n5 8 b 0"), Ok(1));
    assert!(pins("1 4 a 00\n6 8 b 00\n").is_err());
    assert!(pins("1 4 a\n").is_err());
}

/// A percentile is the nearest rank, and a scrape that came too late is an error.
#[test]
fn samples_are_merged_by_their_index() {
    let line = |n: u64| format!("{WRITE}{{n=\"{n}\"}} {}\n", n * 1_000_000);
    let mut samples = Samples::new(WRITE);
    for scraped in [0..60, 50..100] {
        samples
            .collect(&scraped.map(line).collect::<String>())
            .unwrap();
    }
    let summary = json!({ "samples": 100, "p50_ms": 49.0, "p99_ms": 98.0, "max_ms": 99.0 });
    assert_eq!(samples.summary(), summary);
    let lost = samples.collect(&line(101)).unwrap_err();
    assert!(lost.contains("the sample 100 was lost"), "{lost}");

    // The import of the next block got no verdict two times. Its last sample stays.
    samples.collect(&[line(100), line(101)].concat()).unwrap();
    assert!(samples.one_for_each(100).is_err());
    samples.keep(100);
    assert_eq!((samples.one_for_each(100), samples.seen - 100), (Ok(()), 2));
    samples.collect(&line(102)).unwrap();
    assert_eq!(samples.nanos[99..], [99_000_000, 102_000_000]);
    assert!(samples.one_for_each(102).is_err());
}
