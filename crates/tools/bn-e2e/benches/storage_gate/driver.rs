//! Replays a slice through a cl-chain process in node mode, and measures its writes.
//!
//! cl-chain, cl-verify and cl-engine are the real ones. The execution layer is `testkit::mock_el`,
//! which permits each payload, and `node::OnePeer` gives the columns of the slice.
//!
//! One block goes at a time: the block, then its columns, which cl-chain fetches after the import,
//! then its envelope, then the next block. A block on the FULL payload of its parent needs that
//! envelope, and the envelope needs the columns. So the columns of a block are never written at the
//! same time as a block. [`load_columns`] adds writes that are.

use crate::el::El;
use crate::host::{connect, stop, Host, Owned, WAIT};
use crate::node::{bootstrap_on, import_batch_on, metrics, wire, ClVerify, OnePeer};
use crate::report::{commit, host, Samples, CHUNK, IMPORT, PART, WRITE};
use crate::slice::{load, read_pins, Chain, Entry, Pin};
use cl_chain::da::sampling::sampling_columns;
use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::primitives::{Root, Slot, U256};
use consensus_types::EthSpec;
use ethswarm_proto::chain::ImportBatchRequestBody;
use ethswarm_proto::common::{ErrorCode, PayloadType};
use ipc::Link;
use network_config::{ChainConfig, Genesis};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store_schema::env::{begin_reader_txn, open_reader};
use store_schema::tables::{BLOCKS, COLUMNS, ENVELOPES, FC_SNAPSHOT, STATES};
use tokio::task::{spawn_blocking, JoinHandle};
use tokio::time::{sleep, Instant};
use tonic::transport::Channel;

/// The custody group count of the node, the least one.
const CUSTODY_GROUPS: u64 = 4;

/// The number of blocks between two reports. A log of cl-chain keeps 4,096 samples.
const BLOCKS_PER_REPORT: u64 = 32;
/// How long the exporter can take for the next segment.
const NEXT_PIN: Duration = Duration::from_secs(3 * 3600);
/// How long cl-verify can take to load the keys of the anchor state.
const KEYS: Duration = Duration::from_secs(1800);

/// The state that a replay starts from.
pub struct Anchor {
    pub slot: Slot,
    pub root: Root,
    /// The SSZ of the signed block.
    pub block: Vec<u8>,
    /// The SSZ of the post-state.
    pub state: Vec<u8>,
    pub validators: u64,
}

/// What to replay, and where to.
pub struct Plan {
    pub network: (ChainConfig, Genesis),
    pub link: Link,
    /// `config.yaml` and `genesis.ssz` for [`Host::on`].
    pub files: (String, Vec<u8>),
    /// The last change to the config of cl-chain.
    pub edit: fn(String) -> String,
    pub anchor: Anchor,
    /// The directory with `pins.txt`.
    pub slice: PathBuf,
    /// The last slot.
    pub until: Slot,
    /// The data directory, the samples and the report go here.
    pub out: PathBuf,
    pub node_id: U256,
    /// The time between two writes of [`load_columns`], over all the replay.
    pub column_load: Option<Duration>,
}

impl Plan {
    fn write(&self, name: &str, text: &str) -> Result<(), String> {
        std::fs::write(self.out.join(name), text).map_err(|e| format!("{name}: {e}"))
    }
}

/// Replays `plan`, writes `report.json` into its `out`, and gives the report.
pub async fn run<E: EthSpec>(plan: Plan) -> Result<Value, String> {
    let data = plan.out.join("data");
    if data.exists() {
        return Err(format!("{}: a replay starts with no data", data.display()));
    }
    let el = El::start_on(plan.link.clone()).await;
    let config = |text: String| {
        let mut lines = text.lines();
        let default = lines.find(|line| line.starts_with("data_dir")).unwrap();
        let engine = "[chain.engine]\n";
        let text = text
            .replace(default, &format!("data_dir = \"{}\"", data.display()))
            .replace("log_level = \"debug\"", "log_level = \"info\"")
            .replace(engine, &format!("verify_timeout_ms = 60000\n\n{engine}"));
        (plan.edit)(format!("{text}socket = \"{}\"\n", el.socket().display()))
    };
    let node = Host::on(plan.files.clone(), plan.node_id, config);
    let verify = ClVerify::start_on(&node.verify, &plan.link);
    // The block that cl-chain can ask columns of.
    let current = Arc::new(Mutex::new(Entry::default()));
    let served = Arc::clone(&current);
    let columns = Box::new(move |id: &ethswarm_proto::p2p::ColumnsIdentifier| {
        let entry = served.lock().unwrap();
        let ours = id.block_root == entry.root.to_vec();
        let found = id.columns.iter().filter_map(|c| entry.columns.get(c));
        let found = found.filter(|_| ours);
        found
            .map(|ssz| (entry.slot, entry.root, ssz.clone()))
            .collect()
    });
    let confirmed = OnePeer::of_columns(&node, plan.link.clone(), columns);
    let child = node.start();
    let channel = connect(&node.socket, &child).await;
    let anchor = plan.anchor.root;
    let mut replay = Replay {
        plan: &plan,
        el: &el,
        child: &child,
        channel,
        current,
        confirmed,
        blocks: 0,
        envelopes: 0,
        columns: 0,
        retries: 0,
        samples: [IMPORT, WRITE, PART, CHUNK].map(Samples::new),
        load: Arc::new(Mutex::new(Samples::new("the column load"))),
        snapshots: Default::default(),
        of_anchor: [0; 2],
        archives: Vec::new(),
        chain: Chain { anchor, tip: None },
        started: Instant::now(),
    };
    let replayed = replay.run::<E>(&verify).await;
    let mut report = replay.report();
    let (code, log) = stop(child).await;
    plan.write("cl-chain.log", &log)?;
    replayed?;
    if code != Some(0) {
        return Err(format!("cl-chain ended with {code:?}: see cl-chain.log"));
    }
    report["rows_on_disk_at_the_end"] = json!({
        "blocks": keys(&data.join("store"), BLOCKS)?.len(),
        "envelopes": keys(&data.join("store"), ENVELOPES)?.len(),
        "columns": keys(&data.join("columns/env"), COLUMNS)?.len(),
    });
    report["complete"] = json!(true);
    plan.write("report.json", &format!("{report:#}\n"))?;
    Ok(report)
}

/// How many columns of a block cl-chain will store, and the envelope of the block.
type Served = (usize, Option<Vec<u8>>);

struct Replay<'a> {
    plan: &'a Plan,
    el: &'a El,
    child: &'a Owned,
    channel: Channel,
    current: Arc<Mutex<Entry>>,
    /// The columns that cl-chain stored since the last block.
    confirmed: Arc<Mutex<Vec<u64>>>,
    blocks: u64,
    envelopes: u64,
    columns: u64,
    /// The answers with no verdict, after which the object went again.
    retries: u64,
    samples: [Samples; 4],
    load: Arc<Mutex<Samples>>,
    /// The keys seen in the tables of the states and of the fork choice, and how many the anchor has.
    snapshots: [BTreeSet<Vec<u8>>; 2],
    of_anchor: [usize; 2],
    archives: Vec<Pin>,
    chain: Chain,
    started: Instant,
}

impl Replay<'_> {
    async fn run<E: EthSpec>(&mut self, verify: &ClVerify) -> Result<(), String> {
        let plan = self.plan;
        let (anchor, link) = (&plan.anchor, &plan.link);
        // cl-chain asks for the columns of the anchor when it installs it.
        let of_anchor = self.next::<E>(anchor.slot).await?.remove(0);
        let served = self.serve(of_anchor)?;
        let block = anchor.block.clone();
        let status = bootstrap_on(&self.channel, link, anchor.slot, block, &anchor.state).await;
        let status = status.map_err(|e| format!("the anchor: {e}"))?;
        status.map_err(|e| format!("the anchor: {e:?}"))?;
        let by = Instant::now() + KEYS;
        while verify.validators() < anchor.validators {
            if Instant::now() > by {
                return Err("cl-verify did not get the keys of the anchor state".into());
            }
            sleep(Duration::from_millis(100)).await;
        }
        self.data(anchor.slot, served).await?;
        self.see_snapshots()?;
        self.of_anchor = self.snapshots.each_ref().map(BTreeSet::len);
        println!("the anchor is in after {:?}", self.started.elapsed());

        self.started = Instant::now();
        let loading = plan.column_load.map(|every| {
            let (current, load) = (Arc::clone(&self.current), Arc::clone(&self.load));
            tokio::spawn(load_columns(plan.out.join("load"), every, current, load))
        });
        let mut next = anchor.slot + 1;
        while next <= plan.until {
            let entries = self.next::<E>(next).await?;
            next = self.archives.last().map_or(next, |pin| pin.last) + 1;
            for entry in entries {
                self.import(entry).await?;
                if loading.as_ref().is_some_and(JoinHandle::is_finished) {
                    return Err("the column load failed".into());
                }
                if self.blocks.is_multiple_of(BLOCKS_PER_REPORT) {
                    self.collect().await?;
                }
            }
        }
        loading.inspect(JoinHandle::abort);
        self.collect().await
    }

    /// The blocks of the segment that starts at `slot`, up to the last slot of the replay, after the
    /// checks of [`Chain`]. It waits for the exporter.
    async fn next<E: EthSpec>(&mut self, slot: Slot) -> Result<Vec<Entry>, String> {
        let by = Instant::now() + NEXT_PIN;
        let pin = loop {
            let pins = read_pins(&self.plan.slice)?;
            if let Some(pin) = pins.iter().find(|pin| pin.first == slot) {
                break pin.clone();
            }
            if pins.last().is_some_and(|last| last.last >= slot) || Instant::now() > by {
                return Err(format!("no segment starts at slot {slot}"));
            }
            sleep(Duration::from_secs(10)).await;
        };
        let network = self.plan.network.clone();
        self.archives.push(pin.clone());
        let entries = spawn_blocking(move || load::<E>(&pin, &network));
        let mut entries = entries.await.map_err(|e| e.to_string())??;
        entries.retain(|entry| entry.slot <= self.plan.until);
        self.chain.add(&entries)?;
        Ok(entries)
    }

    /// The block, its columns and its envelope, each one stored before the next.
    async fn import(&mut self, entry: Entry) -> Result<(), String> {
        let slot = entry.slot;
        let kind = PayloadType::SignedBeaconBlock;
        let block = wire(&self.plan.link, kind, slot, 1, entry.block.clone());
        let served = self.serve(entry)?;
        let mut batch = ImportBatchRequestBody::default();
        batch.blocks.push(block);
        self.send(slot, batch).await?;
        self.blocks += 1;
        self.columns += served.0 as u64;
        self.envelopes += u64::from(served.1.is_some());
        self.data(slot, served).await
    }

    /// Lets cl-chain ask columns of `entry`.
    fn serve(&self, entry: Entry) -> Result<Served, String> {
        let mut wanted = 0;
        if !entry.columns.is_empty() {
            let sampling = sampling_columns(self.plan.node_id, CUSTODY_GROUPS);
            let sampling = sampling.map_err(|e| format!("{e:?}"))?;
            if !sampling.iter().all(|c| entry.columns.contains_key(c)) {
                return Err(format!("the slice does not have the columns {sampling:?}"));
            }
            wanted = sampling.len();
        }
        let envelope = entry.envelope.clone();
        self.confirmed.lock().unwrap().clear();
        *self.current.lock().unwrap() = entry;
        Ok((wanted, envelope))
    }

    /// Waits for `wanted` columns of the block at `slot`, and sends its envelope.
    async fn data(&mut self, slot: Slot, (wanted, envelope): Served) -> Result<(), String> {
        let by = Instant::now() + WAIT;
        while self.confirmed.lock().unwrap().len() < wanted {
            if Instant::now() > by {
                return Err(format!("slot {slot}: cl-chain did not store the columns"));
            }
            sleep(Duration::from_millis(2)).await;
        }
        let Some(ssz) = envelope else { return Ok(()) };
        let kind = PayloadType::SignedExecutionPayloadEnvelope;
        let envelope = wire(&self.plan.link, kind, slot, 1, ssz);
        let mut batch = ImportBatchRequestBody::default();
        batch.payload_envelopes.push(envelope);
        self.send(slot, batch).await
    }

    /// Sends `batch` until cl-chain takes it. An answer with no verdict comes again, and the time of
    /// such a block import is not a sample.
    async fn send(&mut self, slot: Slot, batch: ImportBatchRequestBody) -> Result<(), String> {
        let by = Instant::now() + WAIT;
        loop {
            let answer = import_batch_on(&self.channel, &self.plan.link, batch.clone()).await;
            let Some(why) = answer.error else {
                return Ok(());
            };
            let again = [ErrorCode::ResourceUnavailable, ErrorCode::Overloaded];
            if !again.contains(&why.code()) || Instant::now() > by {
                return Err(format!("slot {slot}: {why:?}"));
            }
            self.retries += 1;
            if !batch.blocks.is_empty() {
                self.scrape().await?;
                self.samples[0].keep(self.blocks);
                self.samples[1].one_for_each(self.blocks)?;
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn scrape(&mut self) -> Result<(), String> {
        let body = metrics(&self.child.log()).await;
        let mut samples = self.samples.iter_mut();
        samples.try_for_each(|samples| samples.collect(&body))
    }

    /// Reads the new samples and snapshots, and writes them and the report so far. Each block must
    /// have one sample of its import, and one of the write transaction.
    async fn collect(&mut self) -> Result<(), String> {
        self.el.mock.forget_requests();
        self.scrape().await?;
        self.samples[0].one_for_each(self.blocks)?;
        self.samples[1].one_for_each(self.blocks)?;
        let raw = self.samples.each_ref().map(|s| format!("{s:?}\n")).concat();
        self.see_snapshots()?;
        self.plan.write("samples.txt", &raw)?;
        let report = self.report();
        self.plan.write("report.json", &format!("{report:#}\n"))?;
        println!(
            "{} blocks, whole import {}",
            self.blocks, report["whole_import"]
        );
        Ok(())
    }

    /// Adds the epoch snapshots that are in the store now. Finality removes them later.
    fn see_snapshots(&mut self) -> Result<(), String> {
        let store = self.plan.out.join("data/store");
        for (seen, table) in self.snapshots.iter_mut().zip([STATES, FC_SNAPSHOT]) {
            seen.extend(keys(&store, table)?);
        }
        Ok(())
    }

    fn report(&self) -> Value {
        let plan = self.plan;
        let [import, write, part, chunk] = self.samples.each_ref().map(Samples::summary);
        let archives = self.archives.iter().map(
            |pin| json!({ "first": pin.first, "last": pin.last, "archive_sha256": pin.sha256 }),
        );
        // No block is on the last one, so nothing proves that it has no envelope.
        let tip = self.chain.tip.as_ref();
        let tip = tip.map(|t| json!({ "slot": t.slot, "has_envelope": t.envelope.is_some() }));
        json!({
            "complete": false,
            "last_block": tip,
            "whole_import": import,
            "whole_import_samples_taken_out": self.samples[0].seen - self.samples[0].nanos.len(),
            "import_write_transaction": write,
            "state_part_commit": part,
            "column_chunk_commit": chunk,
            "until_slot": plan.until,
            "slots": self.current.lock().unwrap().slot.saturating_sub(plan.anchor.slot),
            "blocks": self.blocks,
            "envelopes": self.envelopes,
            "columns": self.columns,
            "answers_with_no_verdict": self.retries,
            "state_snapshots": self.snapshots[0].len() - self.of_anchor[0],
            "fork_choice_snapshots": self.snapshots[1].len() - self.of_anchor[1],
            "column_load_chunk_commit": self.load.lock().unwrap().summary(),
            "column_load_every_ms": plan.column_load.map(|every| every.as_millis() as u64),
            "elapsed_s": self.started.elapsed().as_secs(),
            "anchor": { "slot": plan.anchor.slot, "root": plan.anchor.root.to_string() },
            "archives": archives.collect::<Vec<_>>(),
            "commit": commit(),
            "host": host(&plan.out),
            "sync_mode": "Durable",
            // libmdbx calls F_FULLFSYNC on macOS in no commit of this mode.
            "a_commit_flushes_the_drive": !cfg!(target_os = "macos"),
            "signatures": "BLS and KZG verified by cl-verify",
        })
    }
}

/// Writes the columns of the current block each `every` into a column store of its own in `dir`, so
/// that real commits of columns share the disk with the imports. Each write has a new key, because
/// MDBX does not write a value that it has. The time of each chunk goes into `load`.
async fn load_columns(
    dir: PathBuf,
    every: Duration,
    current: Arc<Mutex<Entry>>,
    load: Arc<Mutex<Samples>>,
) {
    let observe = move |took: Duration| load.lock().unwrap().nanos.push(took.as_nanos() as u64);
    let writer = ColumnWriter::open_seeded(dir).unwrap().on_chunk(observe);
    let mut n = 0u64;
    loop {
        n += 1;
        sleep(every).await;
        let columns = current.lock().unwrap().columns.clone();
        let columns = columns.iter().map(|(&index, ssz)| Column { index, ssz });
        let root = U256::from(n).to_be_bytes();
        let written = writer.write_columns(n, &root, &columns.collect::<Vec<_>>());
        written.unwrap();
        if n.is_multiple_of(256) {
            writer.prune_before(n - 128).unwrap();
        }
    }
}

/// The keys of `table` in the env at `path`, as a reader beside its writer sees it.
fn keys(path: &Path, table: &str) -> Result<BTreeSet<Vec<u8>>, String> {
    let read = || -> Result<_, store_schema::Error> {
        let env = open_reader(path)?;
        let txn = begin_reader_txn(&env)?;
        let table = txn.open_table(Some(table))?;
        let mut cursor = txn.cursor(&table)?;
        let rows = cursor.iter_start::<Vec<u8>, ()>();
        rows.map(|row| Ok(row?.0)).collect()
    };
    read().map_err(|e| format!("{}: {e}", path.display()))
}
