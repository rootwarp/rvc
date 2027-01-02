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
#[path = "../benches/storage_gate/load.rs"]
mod load;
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
use cl_chain_columns::ColumnWriter;
use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::U256;
use consensus_types::Minimal;
use driver::{Anchor, Plan};
use load::ColumnLoad;
use network_config::digest::digest_schedule;
use network_config::Network;
use node::Net;
use report::{Samples, WRITE};
use serde_json::{json, Value};
use slice::{check, read_pins, Entry, PINS};
use ssz::{Decode, Encode};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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

/// The plan of a replay of the slice in `slice`, up to [`LAST`].
fn plan(network: &Net, anchor: Anchor, slice: &Path, out: &Path) -> Plan {
    Plan {
        network: (network.config(), network.times()),
        link: network.link(),
        files: (network.yaml.clone(), network.genesis.clone()),
        edit: |text| text + "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n",
        anchor,
        slice: slice.into(),
        until: LAST,
        out: out.into(),
        node_id: NODE_ID,
        column_load: Some(Duration::from_millis(5)),
        after_block: |_, _| (),
    }
}

/// The report of `plan`, which must end well.
async fn replayed(plan: Plan) -> Value {
    let out = plan.out.clone();
    let report = driver::run::<Minimal>(plan).await;
    report.unwrap_or_else(|why| {
        let log = std::fs::read_to_string(out.join("cl-chain.log"));
        panic!("{why}\n{}", log.unwrap_or_default())
    })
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

    let report = replayed(plan(&network, anchor, slice.path(), out.path())).await;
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
    assert_eq!(report["clock_behind_s"], 0, "the slice ends now");
}

/// The slice is older than the serve window of the columns. The clock of cl-chain starts at its end, so
/// cl-chain still stores them.
#[tokio::test(flavor = "multi_thread")]
async fn a_slice_below_the_serve_window_replays() {
    const EPOCHS: u64 = 100;
    let mut network = Net::begun(LAST + EPOCHS * 8);
    let window = "MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: ";
    let of_net = format!("{window}1000000000000");
    assert!(network.yaml.contains(&of_net));
    network.yaml = network.yaml.replace(&of_net, &format!("{window}4"));
    let (slice, out) = (directory(), directory());
    let (anchor, slots) = fixture(&network);
    seal(slice.path(), &network, &slots[..1], ANCHOR, ANCHOR);
    seal(slice.path(), &network, &slots[1..], 9, LAST);

    let report = replayed(plan(&network, anchor, slice.path(), out.path())).await;
    assert_eq!(report["complete"], true);
    assert_eq!(report["columns"], 8);
    assert_eq!(report["rows_on_disk_at_the_end"]["columns"], 16);
    // From one epoch after the last slot to now, in slots of 6 s. The test itself takes time.
    let behind = report["clock_behind_s"].as_u64().unwrap();
    let least = (EPOCHS - 1) * 8 * 6;
    assert!((least - 6..least + 600).contains(&behind), "{behind}");
}

thread_local! {
    /// The `out` of the replay of [`failed`] on this thread, for its `after_block`.
    static OUT: std::cell::RefCell<std::path::PathBuf> = std::cell::RefCell::default();
}

/// Replays the fixture after `edit`, which must fail. It gives the error and the `report.json` of the
/// last epoch, if there is one. The log of cl-chain is there, and the column load has stopped.
async fn failed(
    edit: fn(&mut Vec<Slot>),
    after_block: fn(u64, &mut host::Owned),
) -> (String, Value) {
    let network = Net::begun(LAST + 1);
    let (slice, out) = (directory(), directory());
    let (anchor, mut slots) = fixture(&network);
    edit(&mut slots);
    seal(slice.path(), &network, &slots[..1], ANCHOR, ANCHOR);
    seal(slice.path(), &network, &slots[1..], 9, LAST);
    let mut plan = plan(&network, anchor, slice.path(), out.path());
    plan.after_block = after_block;
    OUT.set(out.path().into());
    let why = driver::run::<Minimal>(plan).await.unwrap_err();
    let log = std::fs::read_to_string(out.path().join("cl-chain.log")).unwrap();
    assert!(log.contains("\"metrics\":"), "{why}\n{log}");
    // MDBX refuses a second writer of one process.
    ColumnWriter::open(out.path().join("load")).expect("the column load has stopped");
    let report = std::fs::read_to_string(out.path().join("report.json"));
    let report = report.map_or(Value::Null, |text| text.parse().unwrap());
    assert_ne!(report["complete"], true, "{why}");
    (why, report)
}

/// The envelope of slot 10 has the signature of the one of the anchor.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_envelope_ends_the_replay() {
    let of_other = |slots: &mut Vec<Slot>| {
        let signed = |slot: &Slot| el::Envelope::from_ssz_bytes(&slot[1].1).unwrap();
        let (other, mut wrong) = (signed(&slots[0]), signed(&slots[2]));
        wrong.signature = other.signature;
        slots[2][1].1 = wrong.as_ssz_bytes();
    };
    let (why, report) = failed(of_other, |_, _| ()).await;
    assert!(why.starts_with("slot 10: "), "{why}");
    assert_eq!(report, Value::Null, "no epoch began");
}

/// cl-chain dies after the block of slot 12, so the next stream fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_fails_ends_the_replay() {
    let kill = |slot: u64, child: &mut host::Owned| {
        if slot == 12 {
            child.kill();
        }
    };
    failed(|_| (), kill).await;
}

/// cl-chain dies after the block of slot 16, which begins an epoch, so the scrape of `/metrics` fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_scrape_that_fails_ends_the_replay() {
    let at_16 = |slot: u64, child: &mut host::Owned| {
        if slot == 16 {
            child.kill();
        }
    };
    assert_eq!(failed(|_| (), at_16).await.1, Value::Null);
}

/// The snapshots are counted after the first block of each epoch, and not only at the end.
/// cl-chain stores the one of the fork choice after that import: the replay waits for its row.
#[tokio::test(flavor = "multi_thread")]
async fn the_snapshots_are_counted_at_each_epoch() {
    let at_17 = |slot: u64, child: &mut host::Owned| {
        let store = OUT.with_borrow(|out| out.join("data/store"));
        let rows = || driver::keys(&store, store_schema::tables::FC_SNAPSHOT).unwrap();
        let by = Instant::now() + host::WAIT;
        while slot == 16 && !rows().contains(&store_schema::keys::epoch_key(1)[..]) {
            assert!(Instant::now() < by, "no fork-choice snapshot of epoch 1");
            std::thread::sleep(Duration::from_millis(20));
        }
        if slot == 17 {
            child.kill();
        }
    };
    let (_, report) = failed(|_| (), at_17).await;
    assert_eq!(report["complete"], false);
    assert_eq!(report["blocks"], 7, "to slot 16");
    assert_eq!(report["state_snapshots"], 1);
    assert_eq!(report["fork_choice_snapshots"], 1);
}

/// While the blocks have no blobs, the load goes on with the last columns.
#[test]
fn the_column_load_goes_on_without_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let samples = Arc::new(Mutex::new(Samples::new("the column load")));
    let every = Duration::from_millis(1);
    let mut load = ColumnLoad::start(dir.path().into(), every, Arc::clone(&samples)).unwrap();
    let written = || samples.lock().unwrap().nanos.len();
    let columns = [(3, vec![7; 100])].into();
    load.see(&Entry {
        columns,
        ..Entry::default()
    });
    load.see(&Entry::default());
    let by = Instant::now() + Duration::from_secs(20);
    while written() < 3 {
        load.check().unwrap();
        assert!(Instant::now() < by, "{} writes", written());
        std::thread::sleep(every);
    }
    load.end().unwrap();
    let last = written();
    assert!(load.check().is_ok() && load.end().is_ok());
    assert_eq!(written(), last);
}

/// A load with no time between two writes would fill the disk. A time below 1 ms is no time for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_column_load_with_no_pause_is_refused() {
    let network = Net::new();
    for every in [Duration::ZERO, Duration::from_micros(999)] {
        let (slice, out) = (directory(), directory());
        let anchor = Anchor {
            slot: 0,
            root: network.anchor_root(),
            block: Vec::new(),
            state: Vec::new(),
            validators: 0,
        };
        let mut plan = plan(&network, anchor, slice.path(), out.path());
        plan.column_load = Some(every);
        let why = driver::run::<Minimal>(plan).await.unwrap_err();
        assert!(why.contains("want 1 ms or more"), "{every:?}: {why}");
        assert!(!out.path().join("cl-chain.log").exists(), "{every:?}");
    }
}

/// A child that goes on until a signal ends it.
fn sleeper() -> host::Owned {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exec sleep 600"]);
    host::Owned::spawn(command)
}

/// `kill` gives the control back only after the end of the child, so the child answers nothing after
/// it. The helper has taken the exit of the child then: the system has no status of it any more.
#[test]
fn a_killed_child_has_ended() {
    use rustix::process::{waitpid, WaitOptions};
    let mut child = sleeper();
    let pid = child.pid();
    child.kill();
    let status = waitpid(Some(pid), WaitOptions::NOHANG);
    assert_eq!(status.unwrap_err(), rustix::io::Errno::CHILD);
    // The pid can be the one of another process now, so `terminate` sends no signal.
    child.terminate();
    assert_eq!(child.wait(), None, "ended by a signal");
}

/// `terminate` accepts a child that ended without a signal and whose exit `wait` took.
#[test]
fn terminate_accepts_a_child_that_has_ended() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exit 3"]);
    let mut child = host::Owned::spawn(command);
    assert_eq!(child.wait(), Some(3));
    child.terminate();
    assert_eq!(child.wait(), Some(3));

    // One that has not ended gets the signal.
    let mut child = sleeper();
    child.terminate();
    assert_eq!(child.wait(), None, "ended by a signal");
}

/// Each start of a host mocks the 16 cores of a supernode, with the variables of a replay too. A core
/// count of the caller replaces that one.
#[test]
fn each_start_mocks_the_cores_of_a_supernode() {
    let network = Net::new();
    let host = node::host(&network, "");
    let cores = |command: Command| {
        let mut set = command.get_envs();
        let cores = set.find(|(name, _)| *name == "CL_CHAIN_TEST_CORES");
        cores.and_then(|(_, value)| value.map(|value| value.to_str().unwrap().to_owned()))
    };
    let replay = [(cl_chain::service::TEST_RAW_SAMPLES_ENV, "1".to_owned())];
    assert_eq!(cores(host.command(replay)).as_deref(), Some("16"));
    assert_eq!(cores(host.command([])).as_deref(), Some("16"));
    let eight = [("CL_CHAIN_TEST_CORES", "8".to_owned())];
    assert_eq!(cores(host.command(eight)).as_deref(), Some("8"));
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
