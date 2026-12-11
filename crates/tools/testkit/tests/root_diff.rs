#![cfg(feature = "soak")]

use testkit::root_diff::{compare, parse_finality, Record};
const MATCHING: &[u8] = include_bytes!("fixtures/root_diff/matching.json");
const FINALIZED_MISMATCH: &[u8] = include_bytes!("fixtures/root_diff/finalized-mismatch.json");
const JUSTIFIED_MISMATCH: &[u8] = include_bytes!("fixtures/root_diff/justified-mismatch.json");

fn record(reference: Option<&[u8]>) -> Record {
    compare(
        10,
        Some(parse_finality(MATCHING).unwrap()),
        reference.map(|body| parse_finality(body).unwrap()),
    )
}

#[test]
fn match_no_flag() {
    let record = record(Some(MATCHING));
    assert_eq!(record.r#match, Some(true));
    assert!(!record.is_mismatch());
    assert!(record.gap.is_none());
    let value = serde_json::to_value(record).unwrap();
    assert_eq!(value["epoch"], 10);
    assert_eq!(value["match"], true);
    assert_eq!(value["ours"], value["reference"]);
}

#[test]
fn finalized_mismatch_flags() {
    let record = record(Some(FINALIZED_MISMATCH));
    assert!(record.is_mismatch());
    assert_eq!(record.r#match, Some(false));
    assert!(record.gap.is_none());
}

#[test]
fn justified_mismatch_flags() {
    assert!(record(Some(JUSTIFIED_MISMATCH)).is_mismatch());
    let ours = parse_finality(MATCHING).unwrap();
    let mut reference = ours.clone();
    reference.justified.epoch += 1; // Equal roots with unequal checkpoint epochs still diverge.
    assert!(compare(10, Some(ours), Some(reference)).is_mismatch());
}

#[test]
fn reference_down_is_gap() {
    let record = record(None);
    assert_eq!(record.r#match, None);
    assert_eq!(record.gap, Some(testkit::root_diff::Gap::Reference));
    assert!(!record.is_mismatch());
    let json = serde_json::to_value(record).unwrap();
    assert!(json["match"].is_null());
    assert_eq!(json["gap"], "reference");
    assert_eq!(
        compare(10, None, None).gap,
        Some(testkit::root_diff::Gap::Both)
    );
    assert_eq!(
        compare(10, None, Some(parse_finality(MATCHING).unwrap())).gap,
        Some(testkit::root_diff::Gap::Ours)
    );
}

#[tokio::test]
async fn http_failure_is_gap() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::root_diff::{sample, Reference};
    let good =
        FixtureServer::start(|_, _| Reply::json(std::str::from_utf8(MATCHING).unwrap())).await;
    let down = FixtureServer::start(|_, _| Reply::status(503)).await;
    let ours = Reference::new(good.url(""), Duration::from_secs(2));
    let reference = Reference::new(down.url(""), Duration::from_secs(2));
    let record = sample(10, 321, &ours, &reference).await;
    assert_eq!(record.gap, Some(testkit::root_diff::Gap::Reference));
    assert_eq!(record.r#match, None);
    assert_eq!(
        down.seen()[0].0,
        "/eth/v1/beacon/states/321/finality_checkpoints"
    );
}

#[tokio::test]
async fn query_stub_roundtrip_over_peer_checked_uds() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::{sample, QuerySource, Reference};
    let api = FixtureServer::start(|_, path| {
        if path == "/eth/v1/beacon/headers/321" {
            Reply::json(&serde_json::json!({"execution_optimistic":false,"finalized":false,"data":{"root":format!("0x{}", "aa".repeat(32)),"header":{"message":{"slot":"321","state_root":format!("0x{}", "bb".repeat(32))}}}}).to_string())
        } else if path.ends_with("/finality_checkpoints") {
            Reply::json(std::str::from_utf8(MATCHING).unwrap())
        } else { Reply::status(404) }
    }).await;
    // macOS sun_path holds 104 bytes. The private bind directory repeats the
    // service name under target/ipc-tmp, so the fixture names stay short.
    let dir = ipc::uds::socket_tempdir("q");
    let socket = ipc::uds::SocketDir::under(dir.path(), "stub").unwrap();
    let timeout = Duration::from_secs(2);
    let server = QueryStub::start(&socket, api.url(""), timeout).unwrap();
    let ours = QuerySource::new(
        socket.socket_path(),
        ipc::peercred::effective_uid(),
        timeout,
    );
    let reference = Reference::new(api.url(""), timeout);
    let record = sample(10, 321, &ours, &reference).await;
    assert_eq!(record.r#match, Some(true), "{record:?}");
    assert!(
        api.seen().iter().any(|(path, _)| path
            == &format!(
                "/eth/v1/beacon/states/0x{}/finality_checkpoints",
                "bb".repeat(32)
            )),
        "stub must pin checkpoints to the header's state root"
    );
    let wrong_uid = QuerySource::new(
        socket.socket_path(),
        ipc::peercred::effective_uid() + 1,
        timeout,
    );
    assert_eq!(
        sample(10, 321, &wrong_uid, &reference).await.gap,
        Some(testkit::root_diff::Gap::Ours)
    );
    server.shutdown().await.unwrap();
    assert!(!socket.socket_path().exists());
}

#[test]
fn epoch_boundary_plus_one_slot_and_checked_arithmetic() {
    use std::time::Duration;
    use testkit::root_diff::Schedule;
    let schedule = Schedule::new(1000, 12, 32).unwrap();
    assert_eq!(schedule.sample_slot(10).unwrap(), 320);
    let due = Duration::from_secs(4852);
    assert_eq!(schedule.due(10).unwrap(), due);
    assert_eq!(schedule.next_epoch(due).unwrap(), 10);
    assert_eq!(
        schedule.next_epoch(due + Duration::from_nanos(1)).unwrap(),
        11
    );
    assert_eq!(schedule.next_epoch(Duration::ZERO).unwrap(), 0);
    assert!(Schedule::new(1000, 0, 32).is_err());
    assert!(Schedule::new(1000, 12, 1).is_err());
    assert!(schedule.due(u64::MAX).is_err());
}

struct Timeline {
    calls: std::sync::Mutex<Vec<u64>>,
    mismatch: Option<u64>,
    down: Option<u64>,
}
impl Timeline {
    fn matching() -> Self {
        Self {
            calls: Default::default(),
            mismatch: None,
            down: None,
        }
    }
}
impl testkit::root_diff::CheckpointSource for Timeline {
    async fn read(
        &self,
        slot: u64,
    ) -> Result<testkit::root_diff::Checkpoints, testkit::root_diff::Error> {
        self.calls.lock().unwrap().push(slot);
        if self.down == Some(slot) {
            return Err(testkit::root_diff::Error::Reference);
        }
        let mut value = parse_finality(MATCHING).unwrap();
        if self.mismatch == Some(slot) {
            value.finalized.epoch += 1;
        }
        Ok(value)
    }
}

#[tokio::test]
async fn scheduled_jsonl_keeps_mismatches_and_gaps() {
    use std::time::Duration;
    use testkit::collector::testing::{ManualClock, ManualPause};
    use testkit::collector::Clock;
    use testkit::root_diff::{run, RunConfig, Schedule};
    let schedule = Schedule::new(1000, 12, 32).unwrap();
    let clock = ManualClock::at(1_000_000_000_000);
    let ours = Timeline::matching();
    let reference = Timeline {
        mismatch: Some(352),
        down: Some(384),
        ..Timeline::matching()
    };
    let mut output = Vec::new();
    let report = run(
        RunConfig {
            schedule,
            first_epoch: 10,
            epochs: 3,
        },
        &ours,
        &reference,
        &*clock,
        &ManualPause(clock.clone()),
        &mut output,
    )
    .await
    .unwrap();
    assert_eq!((report.samples, report.mismatches, report.gaps), (3, 1, 1));
    assert_eq!(
        report.exit_code(),
        1,
        "a later gap must not erase an earlier mismatch"
    );
    let records: Vec<Record> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        records.iter().map(|r| r.epoch).collect::<Vec<_>>(),
        [10, 11, 12]
    );
    assert_eq!(records[0].r#match, Some(true));
    assert_eq!(records[1].r#match, Some(false));
    assert_eq!(records[2].r#match, None);
    assert_eq!(*ours.calls.lock().unwrap(), [320, 352, 384]);
    assert_eq!(
        Duration::from_nanos(clock.now().wall_ns),
        schedule.due(12).unwrap()
    );
}

#[tokio::test]
async fn missed_poll_slot_is_gap_without_late_reads() {
    use testkit::collector::testing::{ManualClock, ManualPause};
    use testkit::root_diff::{run, Gap, RunConfig, Schedule};
    let schedule = Schedule::new(1000, 12, 32).unwrap();
    let late = schedule.due(10).unwrap() + std::time::Duration::from_secs(12);
    let clock = ManualClock::at(late.as_nanos().try_into().unwrap());
    let source = Timeline::matching();
    let mut output = Vec::new();
    let report = run(
        RunConfig {
            schedule,
            first_epoch: 10,
            epochs: 1,
        },
        &source,
        &source,
        &*clock,
        &ManualPause(clock.clone()),
        &mut output,
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code(), 2);
    assert!(source.calls.lock().unwrap().is_empty());
    let record: Record = serde_json::from_slice(&output).unwrap();
    assert_eq!(record.gap, Some(Gap::MissedSample));
    assert_eq!(record.r#match, None);
}

#[test]
fn sampling_waits_one_slot_after_the_state_being_compared() {
    let schedule = testkit::root_diff::Schedule::new(1000, 12, 32).unwrap();
    assert_eq!(
        schedule.sample_slot(10).unwrap(),
        320,
        "at the +1-slot poll, compare the completed boundary slot, not a block not produced yet"
    );
    assert_eq!(schedule.due(10).unwrap().as_secs(), 1000 + (320 + 1) * 12);
    assert!(
        testkit::root_diff::Schedule::new(u64::MAX / 1_000_000_000, 12, 32).is_err(),
        "schedule must fit the injected clock's nanosecond range"
    );
}

#[test]
fn malformed_finality_is_rejected_without_echoing_response_data() {
    let original: serde_json::Value = serde_json::from_slice(MATCHING).unwrap();
    for field in ["finalized", "current_justified"] {
        for (key, bad) in [
            ("epoch", serde_json::json!(9)),
            ("epoch", serde_json::json!("+9")),
            ("epoch", serde_json::json!("18446744073709551616")),
            ("root", serde_json::json!("private-response-data")),
            ("root", serde_json::json!(format!("0x{}", "AG".repeat(32)))),
            ("root", serde_json::json!(format!("0x{}", "ab".repeat(31)))),
            ("root", serde_json::json!(format!("0x{}", "ab".repeat(33)))),
            ("root", serde_json::json!(format!("0X{}", "ab".repeat(32)))),
        ] {
            let mut value = original.clone();
            value["data"][field][key] = bad;
            let error = parse_finality(&serde_json::to_vec(&value).unwrap()).unwrap_err();
            assert_eq!(error.to_string(), "invalid finality checkpoint response");
        }
    }
    let parsed = parse_finality(MATCHING).unwrap();
    assert_eq!(parsed.justified.epoch, 9);
    assert_eq!(hex::encode(parsed.justified.root), "22".repeat(32));
}

#[tokio::test]
async fn simulated_hour_two_fixture_cls_one_record_per_epoch() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::{run, QuerySource, Reference, RunConfig, Schedule};
    let first = FixtureServer::start(|_,path| {
        if let Some(slot) = path.strip_prefix("/eth/v1/beacon/headers/") {
            Reply::json(&serde_json::json!({"data":{"root":format!("0x{}", "aa".repeat(32)),"header":{"message":{"slot":slot,"state_root":format!("0x{}", "bb".repeat(32))}}}}).to_string())
        } else if path.ends_with("/finality_checkpoints") { Reply::json(std::str::from_utf8(MATCHING).unwrap()) }
        else { Reply::status(404) }
    }).await;
    let second =
        FixtureServer::start(|_, _| Reply::json(std::str::from_utf8(MATCHING).unwrap())).await;
    let dir = ipc::uds::socket_tempdir("q");
    let socket = ipc::uds::SocketDir::under(dir.path(), "stub").unwrap();
    let timeout = Duration::from_secs(2);
    let server = QueryStub::start(&socket, first.url(""), timeout).unwrap();
    let ours = QuerySource::new(
        socket.socket_path(),
        ipc::peercred::effective_uid(),
        timeout,
    );
    let reference = Reference::new(second.url(""), timeout);
    let clock = ManualClock::at(1_000_000_000_000);
    let mut output = Vec::new();
    let report = run(
        RunConfig {
            schedule: Schedule::new(1000, 12, 32).unwrap(),
            first_epoch: 10,
            epochs: 10,
        },
        &ours,
        &reference,
        &*clock,
        &ManualPause(clock.clone()),
        &mut output,
    )
    .await
    .unwrap();
    assert_eq!(
        (
            report.samples,
            report.mismatches,
            report.gaps,
            report.exit_code()
        ),
        (10, 0, 0, 0)
    );
    let records: Vec<Record> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        records
            .iter()
            .map(|record| record.epoch)
            .collect::<Vec<_>>(),
        (10..20).collect::<Vec<_>>()
    );
    assert!(records.iter().all(|record| record.r#match == Some(true)));
    assert_eq!(second.seen().len(), 10);
    server.shutdown().await.unwrap();
}

fn lag_sample(lag: i64) -> testkit::head_lag::Sample {
    use consensus_types::primitives::Root;
    use testkit::head_lag::{Head, Sample};
    Sample::observed(
        101,
        Head {
            payload_status: None,
            slot: (100 - lag) as u64,
            root: Root::from([1; 32]),
        },
        Head {
            payload_status: None,
            slot: 100,
            root: Root::from([1; 32]),
        },
    )
    .unwrap()
}

#[test]
fn head_compared_only_when_lag_le_2() {
    use testkit::root_diff::{compare_head, HeadSnapshot, PayloadStatus};
    for lag in [-1, 0, 1, 2, 3] {
        let sample = lag_sample(lag);
        let ours = HeadSnapshot {
            slot: sample.ours.as_ref().unwrap().slot,
            root: sample.ours.as_ref().unwrap().root,
            status: PayloadStatus::Full,
        };
        let reference = HeadSnapshot {
            slot: 100,
            root: ours.root,
            status: PayloadStatus::Full,
        };
        let result = compare_head(&sample, Some(ours), Some(reference));
        assert_eq!(result.compared, lag <= 2);
        assert_eq!(result.r#match, if lag <= 2 { Some(true) } else { None });
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["slot"], 101);
        assert_eq!(value["lag"], lag);
    }
}

#[test]
fn payload_status_mismatch_flags() {
    use testkit::root_diff::{compare_head, HeadSnapshot, PayloadStatus};
    let sample = lag_sample(0);
    let ours = HeadSnapshot {
        slot: 100,
        root: sample.ours.as_ref().unwrap().root,
        status: PayloadStatus::Full,
    };
    let mut reference = ours.clone();
    reference.status = PayloadStatus::Empty;
    let record = compare_head(&sample, Some(ours), Some(reference));
    assert!(record.compared);
    assert!(
        record.is_mismatch(),
        "equal roots with FULL/EMPTY disagreement still mismatch"
    );
}

#[test]
fn head_root_mismatch_flags() {
    use testkit::root_diff::{compare_head, HeadSnapshot, PayloadStatus};
    let mut sample = lag_sample(0);
    sample.reference.as_mut().unwrap().root = consensus_types::primitives::Root::from([2; 32]);
    let ours = HeadSnapshot {
        slot: 100,
        root: sample.ours.as_ref().unwrap().root,
        status: PayloadStatus::Full,
    };
    let reference = HeadSnapshot {
        root: sample.reference.as_ref().unwrap().root,
        ..ours.clone()
    };
    let record = compare_head(&sample, Some(ours), Some(reference));
    assert!(record.compared);
    assert!(record.is_mismatch());
}

#[test]
fn sse_reconnect_no_false_match() {
    use testkit::root_diff::{compare_head, HeadEvents, HeadSnapshot, PayloadStatus};
    let sample = lag_sample(0);
    let ours = HeadSnapshot {
        slot: 100,
        root: sample.ours.as_ref().unwrap().root,
        status: PayloadStatus::Full,
    };
    let mut events = HeadEvents::default();
    let fixture = include_bytes!("fixtures/root_diff/head-v2.sse");
    events.reconnected();
    for byte in fixture {
        events.feed(&[*byte]).unwrap();
    }
    assert_eq!(
        compare_head(&sample, Some(ours.clone()), None).r#match,
        None
    );
    assert_eq!(events.snapshot().unwrap().status, PayloadStatus::Full);
    events.disconnected();
    assert!(events.snapshot().is_none());
    let gap = compare_head(&sample, Some(ours.clone()), None);
    assert!(!gap.compared);
    assert_eq!(gap.r#match, None);
    events.reconnected();
    assert!(
        events.snapshot().is_none(),
        "old events must not survive reconnect"
    );
    events.feed(&fixture[..20]).unwrap();
    events.disconnected();
    events.reconnected();
    events.feed(&fixture[20..]).unwrap();
    assert!(
        events.snapshot().is_none(),
        "partial events cannot cross connections"
    );
    events.feed(fixture).unwrap();
    assert_eq!(events.snapshot().unwrap().slot, 100);
    assert_eq!(compare_head(&sample, Some(ours), None).r#match, None);
    let malformed = String::from_utf8(fixture.to_vec())
        .unwrap()
        .replace("full", "pending");
    assert!(events.feed(malformed.as_bytes()).is_err());
    assert!(
        events.snapshot().is_none(),
        "unknown statuses invalidate prior evidence"
    );
}

#[test]
fn stale_heads_and_forged_lag_are_gaps() {
    use testkit::root_diff::{compare_head, HeadSnapshot, PayloadStatus};
    let mut sample = lag_sample(0);
    let ours = HeadSnapshot {
        slot: 100,
        root: sample.ours.as_ref().unwrap().root,
        status: PayloadStatus::Full,
    };
    let stale = HeadSnapshot {
        slot: 99,
        ..ours.clone()
    };
    for (a, b) in [
        (Some(stale.clone()), Some(ours.clone())),
        (Some(ours.clone()), Some(stale)),
        (None, Some(ours.clone())),
    ] {
        let record = compare_head(&sample, a, b);
        assert!(!record.compared);
        assert_eq!(record.r#match, None);
    }
    sample.lag = Some(-1);
    assert!(!compare_head(&sample, Some(ours.clone()), Some(ours)).compared);
}

#[tokio::test]
async fn live_sse_idle_gap_never_reuses_the_previous_connection() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::root_diff::HeadStream;
    let server = FixtureServer::start_with_query(|n, path| {
        assert_eq!(path, "/eth/v1/events?topics=head_v2");
        if n == 0 {
            Reply::stream(vec![include_str!("fixtures/root_diff/head-v2.sse")], true)
        } else {
            Reply::stream(vec![], true)
        }
    })
    .await;
    let stream = HeadStream::start(
        server.url(""),
        Duration::from_secs(2),
        Duration::from_secs(24),
    )
    .unwrap();
    let mut updates = stream.updates();
    updates.wait_for(|value| value.is_some()).await.unwrap();
    assert_eq!(stream.snapshot().unwrap().slot, 100);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(25)).await;
    updates.wait_for(|value| value.is_none()).await.unwrap();
    assert!(stream.snapshot().is_none());
    drop(stream);
    assert!(updates.borrow().is_none());
}

#[tokio::test]
async fn query_stub_without_current_status_cannot_export_sse_as_atomic() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::head_lag::HeadSource;
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::QuerySource;
    let api=FixtureServer::start(|_,path|match path {
        "/eth/v1/events"=>Reply::stream(vec![include_str!("fixtures/root_diff/head-v2.sse")],true),
        "/eth/v1/beacon/headers/head"=>Reply::json(&serde_json::json!({"data":{"root":format!("0x{}","01".repeat(32)),"header":{"message":{"slot":"100","state_root":format!("0x{}","02".repeat(32))}}}}).to_string()),
        path if path.ends_with("/finality_checkpoints")=>Reply::json(std::str::from_utf8(MATCHING).unwrap()),
        _=>Reply::status(404),
    }).await;
    let dir = ipc::uds::socket_tempdir("q");
    let socket = ipc::uds::SocketDir::under(dir.path(), "stub").unwrap();
    let server = QueryStub::start(&socket, api.url(""), Duration::from_secs(2)).unwrap();
    server
        .head_updates()
        .wait_for(|head| head.is_some())
        .await
        .unwrap();
    let ours = QuerySource::new(
        socket.socket_path(),
        ipc::peercred::effective_uid(),
        Duration::from_secs(2),
    );
    let head = ours.read_head().await.unwrap();
    assert_eq!(
        head.payload_status, None,
        "an optional SSE transition cannot certify current status"
    );
    assert_eq!(head.slot, 100);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn head_run_uses_shared_sampling_schedule_and_writes_both_logs() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
    use testkit::head_lag::{Head, HeadSource, RunConfig, SlotSchedule};
    use testkit::root_diff::{run_head, HeadStream, PayloadStatus};
    struct Source;
    impl HeadSource for Source {
        async fn read_head(&self) -> Result<Head, testkit::head_lag::Error> {
            Ok(Head {
                slot: 100,
                root: consensus_types::primitives::Root::from([1; 32]),
                payload_status: Some(PayloadStatus::Full),
            })
        }
    }
    let api = FixtureServer::start(|_, _| {
        Reply::stream(vec![include_str!("fixtures/root_diff/head-v2.sse")], true)
    })
    .await;
    let events =
        HeadStream::start(api.url(""), Duration::from_secs(2), Duration::from_secs(24)).unwrap();
    events
        .updates()
        .wait_for(|head| head.is_some())
        .await
        .unwrap();
    let clock = ManualClock::at(1_200_000_000_000);
    let mut lag_log = Vec::new();
    let mut head_log = Vec::new();
    let report = run_head(
        RunConfig {
            schedule: SlotSchedule::new(0, 12, Duration::from_secs(4)).unwrap(),
            first_slot: 100,
            slots: 3,
            slots_per_epoch: 32,
        },
        &Source,
        &Source,
        &events,
        &*clock,
        &ManualPause(clock.clone()),
        (&mut lag_log, &mut head_log),
    )
    .await
    .unwrap();
    assert_eq!(
        (
            report.samples,
            report.compared,
            report.mismatches,
            report.gaps,
            report.exit_code()
        ),
        (3, 3, 0, 0, 0)
    );
    assert_eq!(String::from_utf8(lag_log).unwrap().lines().count(), 3);
    let text = String::from_utf8(head_log).unwrap();
    for (i, line) in text.lines().enumerate() {
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["slot"], 100 + i as u64);
        assert_eq!(value["match"], true);
        assert_eq!(value["status_ours"], "full");
    }
}

#[test]
fn unexpected_sse_event_invalidates_prior_status() {
    use testkit::root_diff::HeadEvents;
    let mut events = HeadEvents::default();
    events.reconnected();
    events
        .feed(include_bytes!("fixtures/root_diff/head-v2.sse"))
        .unwrap();
    assert!(events.snapshot().is_some());
    assert!(events.feed(b"event: head\ndata: {}\n\n").is_err());
    assert!(events.snapshot().is_none());
}

#[tokio::test]
async fn live_sse_eof_is_a_gap_before_reconnect_backoff() {
    use std::time::Duration;
    use testkit::root_diff::{compare_head, HeadSnapshot, HeadStream, PayloadStatus};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release, closed) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 8192];
        let mut size = 0;
        loop {
            let n = socket.read(&mut request[size..]).await.unwrap();
            assert!(n > 0);
            size += n;
            if request[..size].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                break;
            }
            assert!(size < request.len());
        }
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        socket
            .write_all(include_bytes!("fixtures/root_diff/head-v2.sse"))
            .await
            .unwrap();
        closed.await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let stream = HeadStream::start(
        testkit::collector::ReferenceApiUrl::parse(&format!("http://{addr}")).unwrap(),
        Duration::from_secs(2),
        Duration::from_secs(24),
    )
    .unwrap();
    let mut updates = stream.updates();
    updates.wait_for(|value| value.is_some()).await.unwrap();
    release.send(()).unwrap();
    updates.wait_for(|value| value.is_none()).await.unwrap();
    let sample = lag_sample(0);
    let ours = HeadSnapshot {
        slot: 100,
        root: sample.ours.as_ref().unwrap().root,
        status: PayloadStatus::Full,
    };
    let record = compare_head(&sample, Some(ours), None);
    assert!(!record.compared);
    assert_eq!(record.r#match, None);
    server.await.unwrap();
}

#[test]
fn mixed_case_finality_roots_are_equivalent() {
    let mixed = include_bytes!("fixtures/root_diff/mixed-case-finality.json");
    let canonical = String::from_utf8(mixed.to_vec())
        .unwrap()
        .to_ascii_lowercase();
    assert_eq!(
        parse_finality(mixed).unwrap(),
        parse_finality(canonical.as_bytes()).unwrap()
    );
}

#[tokio::test]
async fn mixed_case_headers_roundtrip_through_query_stub() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::{sample, QuerySource, Reference};
    let api = FixtureServer::start(|_, path| {
        if path == "/eth/v1/beacon/headers/321" {
            Reply::json(include_str!("fixtures/root_diff/mixed-case-header.json"))
        } else if path.ends_with("/finality_checkpoints") {
            Reply::json(include_str!("fixtures/root_diff/mixed-case-finality.json"))
        } else {
            Reply::status(404)
        }
    })
    .await;
    let dir = ipc::uds::socket_tempdir("m");
    let socket = ipc::uds::SocketDir::under(dir.path(), "mix").unwrap();
    let timeout = Duration::from_secs(2);
    let server = QueryStub::start(&socket, api.url(""), timeout).unwrap();
    let ours = QuerySource::new(
        socket.socket_path(),
        ipc::peercred::effective_uid(),
        timeout,
    );
    let reference = Reference::new(api.url(""), timeout);
    let record = sample(10, 321, &ours, &reference).await;
    server.shutdown().await.unwrap();
    assert_eq!(record.r#match, Some(true), "{record:?}");
    assert!(api.seen().iter().any(|(path, _)| path
        == &format!(
            "/eth/v1/beacon/states/0x{}/finality_checkpoints",
            "cd".repeat(32)
        )));
}

#[tokio::test]
async fn current_status_is_required_even_with_a_live_cached_event() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
    use testkit::head_lag::{Head, HeadSource, RunConfig, SlotSchedule};
    use testkit::root_diff::{run_head, HeadStream, PayloadStatus};
    struct CurrentRead(Option<PayloadStatus>);
    impl HeadSource for CurrentRead {
        async fn read_head(&self) -> Result<Head, testkit::head_lag::Error> {
            Ok(Head {
                slot: 100,
                root: consensus_types::primitives::Root::from([1; 32]),
                payload_status: self.0,
            })
        }
    }
    let api = FixtureServer::start(|_, _| {
        Reply::stream(
            vec![
                include_str!("fixtures/root_diff/head-v2.sse"),
                ": heartbeat; FULL to EMPTY transitions need not emit head_v2\n\n",
            ],
            true,
        )
    })
    .await;
    let events =
        HeadStream::start(api.url(""), Duration::from_secs(2), Duration::from_secs(24)).unwrap();
    events
        .updates()
        .wait_for(|head| head.is_some())
        .await
        .unwrap();
    for (status, compared, mismatches, gaps, exit) in [
        (None, 0, 0, 1, 2),
        (Some(PayloadStatus::Empty), 1, 1, 0, 1),
        (Some(PayloadStatus::Full), 1, 0, 0, 0),
    ] {
        let clock = ManualClock::at(1_200_000_000_000);
        let mut lag_log = Vec::new();
        let mut head_log = Vec::new();
        let report = run_head(
            RunConfig {
                schedule: SlotSchedule::new(0, 12, Duration::from_secs(4)).unwrap(),
                first_slot: 100,
                slots: 1,
                slots_per_epoch: 32,
            },
            &CurrentRead(Some(PayloadStatus::Full)),
            &CurrentRead(status),
            &events,
            &*clock,
            &ManualPause(clock.clone()),
            (&mut lag_log, &mut head_log),
        )
        .await
        .unwrap();
        assert_eq!(
            (
                report.compared,
                report.mismatches,
                report.gaps,
                report.exit_code()
            ),
            (compared, mismatches, gaps, exit)
        );
        assert_eq!(
            events.snapshot().unwrap().status,
            PayloadStatus::Full,
            "the stale live event must not be used as proof"
        );
        let value: serde_json::Value = serde_json::from_slice(&head_log).unwrap();
        assert_eq!(value["compared"], compared == 1);
        if status.is_none() {
            assert!(value["match"].is_null());
        }
    }
}

#[test]
fn head_events_accept_uppercase_and_mixed_case_roots() {
    use testkit::root_diff::{HeadEvents, PayloadStatus};
    let fixture = include_str!("fixtures/root_diff/mixed-case-head-v2.sse");
    for input in [fixture.to_owned(), fixture.replace("aB", "AB")] {
        let mut events = HeadEvents::default();
        events.reconnected();
        events.feed(input.as_bytes()).unwrap();
        let event = events.snapshot().unwrap();
        assert_eq!(event.slot, 321);
        assert_eq!(
            event.root,
            consensus_types::primitives::Root::from([0xab; 32])
        );
        assert_eq!(event.status, PayloadStatus::Full);
    }
}
