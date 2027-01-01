//! The soak tool `root-diff` of testkit against the `QueryService` that cl-chain serves, over a
//! Unix socket. The reference is a fixture Beacon API node. The stub of the tool answers each
//! state id, and this server answers for the head state only.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::publish::{ChainView, Publisher};
use cl_chain::events::ChainEvents;
use cl_chain::persist::durable::PayloadStatus as Recorded;
use cl_chain::query::QueryServer;
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::Root;
use ipc::testkit::fixture::v1_link;
use serde_json::{json, Value};
use std::time::Duration;
use support::anchored;
use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
use testkit::collector::{Clock, Pause};
use testkit::head_lag::SlotSchedule;
use testkit::root_diff::{run, run_head, HeadStream, QuerySource, Reference, RunConfig, Schedule};
use tokio::sync::{oneshot, watch};

const TIMEOUT: Duration = Duration::from_secs(5);

/// The query server of cl-chain on a Unix socket, and the view that it serves.
struct Chain {
    source: QuerySource,
    view: ChainView,
    tell: watch::Sender<Option<ChainView>>,
    _dir: tempfile::TempDir,
    _stop: oneshot::Sender<()>,
}

async fn chain() -> Chain {
    let link = v1_link();
    let (publisher, views) = Publisher::new(ChainEvents::new(link.slots_per_epoch()));
    anchored().core.with_publisher(publisher).unwrap();
    let mut view = views.borrow().clone().expect("an anchored core has a view");
    // Not the zero root of the genesis checkpoints, and not equal to each other.
    view.state_justified = checkpoint(3, 0x22);
    view.state_finalized = checkpoint(2, 0x11);
    let (tell, seen) = watch::channel(Some(view.clone()));
    let routes = cl_chain::ChainStub::new(link.clone())
        .serving_queries(QueryServer::new(link, seen))
        .routes();
    let dir = ipc::uds::socket_tempdir("r");
    let path = dir.path().join("chain.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(ipc::stub::serve_uds(listener, routes, async {
        let _ = stopped.await;
    }));
    Chain {
        source: QuerySource::new(path, ipc::peercred::effective_uid(), TIMEOUT),
        view,
        tell,
        _dir: dir,
        _stop: stop,
    }
}

fn checkpoint(epoch: u64, byte: u8) -> Checkpoint {
    Checkpoint {
        epoch,
        root: Root::from([byte; 32]),
    }
}

fn hex_root(root: &Root) -> String {
    format!("0x{}", hex::encode(root))
}

/// A Beacon API node with the head `head` at `slot`, the checkpoints `finalized` and `justified`
/// in its head state, and `events` as the body of its `head_v2` stream.
async fn beacon_node(
    slot: u64,
    head: Root,
    finalized: &Checkpoint,
    justified: &Checkpoint,
    events: String,
) -> FixtureServer {
    let api = |c: &Checkpoint| json!({"epoch": c.epoch.to_string(), "root": hex_root(&c.root)});
    let header = json!({"data": {"root": hex_root(&head), "header": {"message": {
        "slot": slot.to_string(), "state_root": hex_root(&Root::from([0x5a; 32]))}}}})
    .to_string();
    let finality = json!({"data": {"previous_justified": api(justified),
        "current_justified": api(justified), "finalized": api(finalized)}})
    .to_string();
    FixtureServer::start(move |_, path| match path {
        "/eth/v1/beacon/headers/head" => Reply::json(&header),
        "/eth/v1/beacon/states/head/finality_checkpoints" => Reply::json(&finality),
        "/eth/v1/events" => Reply::stream(vec![&events], true),
        _ => Reply::status(404),
    })
    .await
}

fn head_v2(slot: u64, head: &Root, status: &str) -> String {
    let data = json!({"version": "gloas", "data": {
        "slot": slot.to_string(), "block": hex_root(head), "payload_status": status}});
    format!("event: head_v2\ndata: {data}\n\n")
}

/// One epoch of `run` against `node`, with at most three reads: the summary and the record.
async fn epoch_run(chain: &Chain, node: &FixtureServer) -> (Value, Value) {
    let schedule = Schedule::new(0, 12, 8).unwrap();
    let due = schedule.due(5).unwrap();
    let clock = ManualClock::at(due.as_nanos().try_into().unwrap());
    let mut output = Vec::new();
    let config = RunConfig {
        schedule,
        first_epoch: 5,
        epochs: 1,
        attempts: 3,
        retry: Duration::from_secs(2),
    };
    let reference = Reference::new(node.url(""), TIMEOUT);
    let pause = ManualPause(clock.clone());
    let report = run(
        config,
        &chain.source,
        &reference,
        &*clock,
        &pause,
        &mut output,
    )
    .await
    .unwrap();
    let mut summary = serde_json::to_value(report).unwrap();
    summary["exit"] = report.exit_code().into();
    (summary, serde_json::from_slice(&output).unwrap())
}

#[tokio::test]
async fn run_compares_the_checkpoints_of_the_head_state_of_the_real_query_server() {
    let chain = chain().await;
    let head = &chain.view.head;
    let (finalized, justified) = (&chain.view.state_finalized, &chain.view.state_justified);
    let none = String::new();

    let same = beacon_node(
        head.slot,
        head.block_root,
        finalized,
        justified,
        none.clone(),
    )
    .await;
    let (summary, record) = epoch_run(&chain, &same).await;
    assert_eq!(record["match"], true, "{record}");
    assert_eq!(record["gap"], Value::Null);
    assert_eq!(record["attempts"], 1);
    assert_eq!(record["ours_head"]["root"], hex_root(&head.block_root));
    assert_eq!(record["ours_head"], record["reference_head"]);
    assert_eq!(record["ours"]["finalized"]["epoch"], 2);
    assert_eq!(
        record["ours"]["justified"]["root"],
        hex_root(&justified.root)
    );
    assert_eq!(
        (&summary["compared"], &summary["exit"]),
        (&1.into(), &0.into())
    );
    assert_eq!(summary["nothing_compared"], false);

    let other = checkpoint(2, 0x33);
    let differs = beacon_node(head.slot, head.block_root, &other, justified, none.clone()).await;
    let (summary, record) = epoch_run(&chain, &differs).await;
    assert_eq!(record["match"], false, "{record}");
    assert_eq!(
        (&summary["mismatches"], &summary["exit"]),
        (&1.into(), &1.into())
    );

    // Another head for each read: its state is not our state, so its checkpoints are no mismatch.
    let forked = beacon_node(head.slot, Root::from([0x44; 32]), &other, justified, none).await;
    let (summary, record) = epoch_run(&chain, &forked).await;
    assert_eq!(record["match"], Value::Null, "{record}");
    assert_eq!(
        (&record["gap"], &record["attempts"]),
        (&"head".into(), &3.into())
    );
    assert_eq!(
        (&summary["compared"], &summary["exit"]),
        (&0.into(), &2.into())
    );
    assert_eq!(summary["nothing_compared"], true);
}

/// `ManualPause` for a run that reads real sockets. The pause that bounds the second read of a
/// status ends at the end of the slot, a multiple of 12 s. A manual pause returns at once, before
/// a socket can answer. Thus this one does not end, and the read always ends first. The tests of
/// testkit cover a read that is slower than its slot.
struct SocketPause(std::sync::Arc<ManualClock>);

impl Pause for SocketPause {
    async fn pause(&self, d: Duration) {
        let end = Duration::from_nanos(self.0.now().wall_ns) + d;
        if end.as_nanos().is_multiple_of(12_000_000_000) {
            return std::future::pending().await;
        }
        self.0.advance(d);
        tokio::task::yield_now().await;
    }
}

/// Two slots of `run_head` against `node`: the summary and the records. `wait` waits for the first
/// `head_v2` event of the node.
async fn head_run(chain: &Chain, node: &FixtureServer, wait: bool) -> (Value, Vec<Value>) {
    let events = HeadStream::start(node.url(""), TIMEOUT, Duration::from_secs(24)).unwrap();
    if wait {
        let mut updates = events.updates();
        updates.wait_for(|event| event.is_some()).await.unwrap();
    }
    let schedule = SlotSchedule::new(0, 12, Duration::from_secs(4)).unwrap();
    let due = schedule.due(100).unwrap();
    let clock = ManualClock::at(due.as_nanos().try_into().unwrap());
    let config = testkit::head_lag::RunConfig {
        schedule,
        first_slot: 100,
        slots: 2,
        slots_per_epoch: 8,
    };
    let reference = Reference::new(node.url(""), TIMEOUT);
    let pause = SocketPause(clock.clone());
    let (mut lag_log, mut head_log) = (Vec::new(), Vec::new());
    let summary = run_head(
        config,
        &chain.source,
        &reference,
        &events,
        &*clock,
        &pause,
        (&mut lag_log, &mut head_log),
    )
    .await
    .unwrap();
    let records = String::from_utf8(head_log).unwrap();
    let records = records.lines().map(|l| serde_json::from_str(l).unwrap());
    let exit = summary.exit_code();
    let mut summary = serde_json::to_value(&summary).unwrap();
    summary["exit"] = exit.into();
    (summary, records.collect())
}

#[tokio::test]
async fn head_run_compares_the_head_root_of_the_real_query_server() {
    let chain = chain().await;
    let head = chain.view.head;
    let (finalized, justified) = (&chain.view.state_finalized, &chain.view.state_justified);
    assert_eq!(head.payload_status, Recorded::Empty);
    let node =
        |root: Root, events: String| beacon_node(head.slot, root, finalized, justified, events);

    // A Beacon API header has no payload status, and this node sends no event: the roots are
    // compared, and the summary says that the status is not.
    let quiet = node(head.block_root, String::new()).await;
    let (summary, records) = head_run(&chain, &quiet, false).await;
    assert_eq!(
        (&summary["compared"], &summary["mismatches"]),
        (&2.into(), &0.into()),
        "{summary}"
    );
    assert_eq!(
        (&summary["status_compared"], &summary["status_gaps"]),
        (&0.into(), &2.into())
    );
    assert_eq!(summary["nothing_compared"], false);
    assert_eq!(
        (&summary["status_not_compared"], &summary["exit"]),
        (&true.into(), &2.into())
    );
    for record in &records {
        assert_eq!(record["match"], true, "{record}");
        assert_eq!(record["head_ours"], hex_root(&head.block_root));
        assert_eq!(record["status_ours"], "empty");
        assert_eq!(
            record["status_match"],
            Value::Null,
            "a missing status is never a match"
        );
        assert_eq!(record["status_gap"], "reference");
    }

    // Another root at the same slot is a mismatch with no status at all.
    let forked = node(Root::from([0x44; 32]), String::new()).await;
    let (summary, records) = head_run(&chain, &forked, false).await;
    assert_eq!(
        (&summary["mismatches"], &summary["exit"]),
        (&2.into(), &1.into()),
        "{summary}"
    );
    assert_eq!(
        (&records[0]["match"], &records[0]["status_gap"]),
        (&false.into(), &"head".into())
    );

    // The head_v2 event of the reference gives the status of that head.
    let empty = node(
        head.block_root,
        head_v2(head.slot, &head.block_root, "empty"),
    )
    .await;
    let (summary, records) = head_run(&chain, &empty, true).await;
    assert_eq!(
        (&summary["status_compared"], &summary["exit"]),
        (&2.into(), &0.into()),
        "{summary}"
    );
    assert_eq!(
        (&records[0]["status_ref"], &records[0]["status_match"]),
        (&"empty".into(), &true.into())
    );

    let full =
        |view: &mut Option<ChainView>| view.as_mut().unwrap().head.payload_status = Recorded::Full;
    chain.tell.send_modify(full);
    let (summary, records) = head_run(&chain, &empty, true).await;
    assert_eq!(
        (&summary["mismatches"], &summary["status_mismatches"]),
        (&0.into(), &2.into())
    );
    assert_eq!(
        (&records[0]["match"], &records[0]["status_match"]),
        (&true.into(), &false.into())
    );
    assert_eq!(
        (&summary["exit"], &records[0]["status_confirmed"]),
        (&1.into(), &true.into())
    );

    // A pending payload is no status on our side: a status gap, and the roots still match.
    let pending = |view: &mut Option<ChainView>| {
        view.as_mut().unwrap().head.payload_status = Recorded::Pending
    };
    chain.tell.send_modify(pending);
    let (summary, records) = head_run(&chain, &empty, true).await;
    assert_eq!(
        (&summary["compared"], &summary["status_compared"]),
        (&2.into(), &0.into())
    );
    assert_eq!(
        (&records[0]["match"], &records[0]["status_gap"]),
        (&true.into(), &"ours".into())
    );
}
