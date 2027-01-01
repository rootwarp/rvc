#![cfg(feature = "soak")]

use testkit::root_diff::{compare, parse_finality, Record};
const MATCHING: &[u8] = include_bytes!("fixtures/root_diff/matching.json");
const FINALIZED_MISMATCH: &[u8] = include_bytes!("fixtures/root_diff/finalized-mismatch.json");
const JUSTIFIED_MISMATCH: &[u8] = include_bytes!("fixtures/root_diff/justified-mismatch.json");

/// A Beacon API head header: the block root is `root` 32 times.
fn header(slot: u64, root: &str) -> String {
    serde_json::json!({"data": {"root": format!("0x{}", root.repeat(32)), "header": {"message": {
        "slot": slot.to_string(), "state_root": format!("0x{}", "bb".repeat(32))}}}})
    .to_string()
}

/// A Beacon API node: that head header, and the checkpoints of `MATCHING` for each state.
async fn beacon_node(slot: u64, root: &'static str) -> testkit::collector::testing::FixtureServer {
    use testkit::collector::testing::{FixtureServer, Reply};
    FixtureServer::start(move |_, path| {
        if path == "/eth/v1/beacon/headers/head" {
            Reply::json(&header(slot, root))
        } else if path.ends_with("/finality_checkpoints") {
            Reply::json(std::str::from_utf8(MATCHING).unwrap())
        } else {
            Reply::status(404)
        }
    })
    .await
}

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
    let good = beacon_node(321, "aa").await;
    let down = FixtureServer::start(|_, _| Reply::status(503)).await;
    let ours = Reference::new(good.url(""), Duration::from_secs(2));
    let reference = Reference::new(down.url(""), Duration::from_secs(2));
    let record = sample(10, &ours, &reference).await;
    assert_eq!(record.gap, Some(testkit::root_diff::Gap::Reference));
    assert_eq!(record.r#match, None);
    assert_eq!(down.seen()[0].0, "/eth/v1/beacon/headers/head");
}

#[tokio::test]
async fn a_reference_head_that_moves_during_the_read_is_no_answer() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, Reply};
    use testkit::root_diff::{CheckpointSource, Reference};
    let moving = FixtureServer::start(|n, path| {
        if path.ends_with("/finality_checkpoints") {
            Reply::json(std::str::from_utf8(MATCHING).unwrap())
        } else {
            Reply::json(&header(321, if n == 0 { "aa" } else { "ab" }))
        }
    })
    .await;
    let reference = Reference::new(moving.url(""), Duration::from_secs(2));
    assert!(reference.head_checkpoints().await.is_err());
    let paths: Vec<_> = moving.seen().into_iter().map(|(path, _)| path).collect();
    assert_eq!(
        paths,
        [
            "/eth/v1/beacon/headers/head",
            "/eth/v1/beacon/states/head/finality_checkpoints",
            "/eth/v1/beacon/headers/head"
        ],
        "the head is read before and after the checkpoints of the head state"
    );
    let steady = beacon_node(321, "aa").await;
    let read = Reference::new(steady.url(""), Duration::from_secs(2))
        .head_checkpoints()
        .await
        .unwrap();
    assert_eq!((read.head.slot, read.head.root.0), (321, [0xaa; 32]));
    assert_eq!(read.checkpoints, parse_finality(MATCHING).unwrap());
}

#[tokio::test]
async fn query_stub_roundtrip_over_peer_checked_uds() {
    use std::time::Duration;
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::{sample, QuerySource, Reference};
    let api = beacon_node(321, "aa").await;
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
    let record = sample(10, &ours, &reference).await;
    assert_eq!(record.r#match, Some(true), "{record:?}");
    assert_eq!(record.ours_head, record.reference_head);
    assert_eq!(record.ours_head.as_ref().unwrap().slot, 321);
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
        sample(10, &wrong_uid, &reference).await.gap,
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

/// A head source with one answer for each read, and the last answer for each later read. An
/// answer is the byte of the head root and a shift of the finalized epoch. `None` is a failed read.
struct Script {
    calls: std::sync::Mutex<usize>,
    answers: Vec<Option<(u8, u64)>>,
}
fn script(answers: &[Option<(u8, u64)>]) -> Script {
    Script {
        calls: Default::default(),
        answers: answers.to_vec(),
    }
}
impl testkit::root_diff::CheckpointSource for Script {
    async fn head_checkpoints(
        &self,
    ) -> Result<testkit::root_diff::HeadCheckpoints, testkit::root_diff::Error> {
        let mut calls = self.calls.lock().unwrap();
        let answer = self.answers[(*calls).min(self.answers.len() - 1)];
        *calls += 1;
        let (root, shift) = answer.ok_or(testkit::root_diff::Error::Reference)?;
        let mut checkpoints = parse_finality(MATCHING).unwrap();
        checkpoints.finalized.epoch += shift;
        Ok(testkit::root_diff::HeadCheckpoints {
            head: testkit::head_lag::Head {
                slot: 320,
                root: consensus_types::primitives::Root::from([root; 32]),
                payload_status: None,
            },
            checkpoints,
        })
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
    let ours = script(&[Some((1, 0))]);
    let reference = script(&[Some((1, 0)), Some((1, 1)), None]);
    let mut output = Vec::new();
    let report = run(
        RunConfig {
            schedule,
            first_epoch: 10,
            epochs: 3,
            attempts: 1,
            retry: Duration::ZERO,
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
    assert_eq!((report.compared, report.nothing_compared), (2, false));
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
    assert_eq!(*ours.calls.lock().unwrap(), 3);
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
    let source = script(&[Some((1, 0))]);
    let mut output = Vec::new();
    let report = run(
        RunConfig {
            schedule,
            first_epoch: 10,
            epochs: 1,
            attempts: 4,
            retry: std::time::Duration::from_secs(2),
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
    assert_eq!(*source.calls.lock().unwrap(), 0);
    let record: Record = serde_json::from_slice(&output).unwrap();
    assert_eq!(record.gap, Some(Gap::MissedSample));
    assert_eq!(record.r#match, None);
}

/// Two epochs of `run` with at most `attempts` reads, `retry` seconds apart, in a 12 s slot.
async fn retried(
    ours: &Script,
    reference: &Script,
    attempts: u32,
    retry: u64,
) -> (testkit::root_diff::RunReport, Vec<Record>) {
    use testkit::collector::testing::{ManualClock, ManualPause};
    use testkit::root_diff::{run, RunConfig, Schedule};
    let clock = ManualClock::at(1_000_000_000_000);
    let mut output = Vec::new();
    let config = RunConfig {
        schedule: Schedule::new(1000, 12, 32).unwrap(),
        first_epoch: 10,
        epochs: 2,
        attempts,
        retry: std::time::Duration::from_secs(retry),
    };
    let pause = ManualPause(clock.clone());
    let report = run(config, ours, reference, &*clock, &pause, &mut output)
        .await
        .unwrap();
    let records = String::from_utf8(output).unwrap();
    let records = records.lines().map(|l| serde_json::from_str(l).unwrap());
    (report, records.collect())
}

#[tokio::test]
async fn a_head_that_differs_is_read_again_and_is_a_gap_when_it_stays() {
    use testkit::root_diff::Gap;
    // Epoch 10: our head is behind for two reads. Epoch 11: our head is another block for each
    // read, and the finalized checkpoint of that state differs.
    let ours = script(&[Some((1, 0)), Some((1, 0)), Some((2, 0)), Some((3, 1))]);
    let reference = script(&[Some((2, 0))]);
    let (report, records) = retried(&ours, &reference, 4, 2).await;
    assert_eq!(
        (
            report.samples,
            report.compared,
            report.mismatches,
            report.gaps
        ),
        (2, 1, 0, 1),
        "states of two heads are no mismatch"
    );
    assert_eq!((report.nothing_compared, report.exit_code()), (false, 2));
    assert_eq!(
        (records[0].r#match, records[0].attempts),
        (Some(true), Some(3))
    );
    assert_eq!(records[0].ours_head, records[0].reference_head);
    assert_eq!((records[1].r#match, records[1].attempts), (None, Some(4)));
    assert_eq!(records[1].gap, Some(Gap::Head));
    assert_ne!(
        records[1].ours, records[1].reference,
        "both reads stay in the record"
    );
    assert_ne!(records[1].ours_head, records[1].reference_head);
    assert_eq!(*ours.calls.lock().unwrap(), 7);
    let json = serde_json::to_value(&records[1]).unwrap();
    assert_eq!(json["gap"], "head");
    assert_eq!(json["ours_head"]["root"], format!("0x{}", "03".repeat(32)));
}

#[tokio::test]
async fn no_read_starts_after_the_sample_slot_and_nothing_compared_is_in_the_summary() {
    let (ours, reference) = (script(&[Some((1, 0))]), script(&[Some((2, 0))]));
    // Reads at 0 s, 5 s and 10 s of the slot. A read at 15 s is in the next slot.
    let (report, records) = retried(&ours, &reference, 10, 5).await;
    assert_eq!(records[0].attempts, Some(3));
    assert_eq!((report.samples, report.compared, report.gaps), (2, 0, 2));
    assert!(report.nothing_compared);
    assert_eq!(report.exit_code(), 2);
    let summary = serde_json::to_value(report).unwrap();
    assert_eq!(summary["nothing_compared"], true);
    assert_eq!(summary["compared"], 0);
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
    use testkit::collector::testing::{ManualClock, ManualPause};
    use testkit::query_stub::QueryStub;
    use testkit::root_diff::{run, QuerySource, Reference, RunConfig, Schedule};
    let first = beacon_node(320, "aa").await;
    let second = beacon_node(320, "aa").await;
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
            attempts: 1,
            retry: Duration::ZERO,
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
    assert_eq!(second.seen().len(), 30, "head, checkpoints and head again");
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
fn head_roots_are_compared_without_a_status_when_both_heads_are_at_one_slot() {
    use testkit::root_diff::{compare_head, HeadGap};
    for lag in [-1, 0, 1, 2, 3] {
        let sample = lag_sample(lag);
        let result = compare_head(&sample, None, None);
        let gap = match lag {
            0 => None,
            3 => Some(HeadGap::Lag),
            _ => Some(HeadGap::Slot),
        };
        assert_eq!(result.compared, lag == 0);
        assert_eq!(result.r#match, (lag == 0).then_some(true));
        assert_eq!(result.gap, gap);
        assert!(!result.status_compared, "a missing status is never a match");
        assert_eq!(result.status_match, None);
        assert_eq!(result.status_gap, Some(gap.unwrap_or(HeadGap::Both)));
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
    assert!(record.compared && record.status_compared);
    assert_eq!(record.r#match, Some(true), "the roots are equal");
    assert!(
        record.is_status_mismatch() && !record.is_mismatch(),
        "equal roots with FULL/EMPTY disagreement are a status mismatch"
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
    assert_eq!(record.status_gap, Some(testkit::root_diff::HeadGap::Head));
    assert!(
        compare_head(&sample, None, None).is_mismatch(),
        "a missing status does not hide a root that differs"
    );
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
        compare_head(&sample, Some(ours.clone()), None).status_match,
        None
    );
    assert_eq!(events.snapshot().unwrap().status, PayloadStatus::Full);
    events.disconnected();
    assert!(events.snapshot().is_none());
    let gap = compare_head(&sample, Some(ours.clone()), None);
    assert!(!gap.status_compared);
    assert_eq!(gap.status_match, None);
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
    assert_eq!(compare_head(&sample, Some(ours), None).status_match, None);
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
        assert!(
            !record.status_compared,
            "a status of another head is no status"
        );
        assert_eq!(record.status_match, None);
        assert_eq!(record.r#match, Some(true), "the sampled roots are equal");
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
    assert!(!record.status_compared);
    assert_eq!(record.status_match, None);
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
        if path == "/eth/v1/beacon/headers/head" {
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
    let record = sample(10, &ours, &reference).await;
    server.shutdown().await.unwrap();
    assert_eq!(record.r#match, Some(true), "{record:?}");
    assert!(api.seen().iter().any(|(path, _)| path
        == &format!(
            "/eth/v1/beacon/states/0x{}/finality_checkpoints",
            "cd".repeat(32)
        )));
}

#[tokio::test]
async fn status_is_compared_with_the_head_v2_event_of_the_same_head() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
    use testkit::head_lag::{Head, HeadSource, RunConfig, SlotSchedule};
    use testkit::root_diff::{run_head, HeadStream, PayloadStatus};
    /// The head at slot 100: the byte of its root, and the status that the read gives.
    struct Node(u8, Option<PayloadStatus>);
    impl HeadSource for Node {
        async fn read_head(&self) -> Result<Head, testkit::head_lag::Error> {
            Ok(Head {
                slot: 100,
                root: consensus_types::primitives::Root::from([self.0; 32]),
                payload_status: self.1,
            })
        }
    }
    // The event is FULL for the root 0x01.. at slot 100.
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
    let (full, empty) = (Some(PayloadStatus::Full), Some(PayloadStatus::Empty));
    for (ours, reference, compared, mismatches, gap, exit) in [
        // The read of the reference has no status. The event of that head gives it.
        (Node(1, full), Node(1, None), 1, 0, None, 0),
        (Node(1, empty), Node(1, None), 1, 1, None, 1),
        // No status on our side (the payload is pending) is never a match.
        (Node(1, None), Node(1, None), 0, 0, Some("ours"), 2),
        // The event is for another head than the sampled one.
        (Node(2, full), Node(2, None), 0, 0, Some("reference"), 2),
        (Node(2, None), Node(2, None), 0, 0, Some("both"), 2),
        // A status of the read itself comes before the event.
        (Node(1, empty), Node(1, empty), 1, 0, None, 0),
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
            &ours,
            &reference,
            &events,
            &*clock,
            &ManualPause(clock.clone()),
            (&mut lag_log, &mut head_log),
        )
        .await
        .unwrap();
        assert_eq!((report.compared, report.mismatches, report.gaps), (1, 0, 0));
        assert_eq!(
            (
                report.status_compared,
                report.status_mismatches,
                report.status_gaps,
                report.exit_code()
            ),
            (compared, mismatches, 1 - compared, exit)
        );
        assert_eq!(report.status_not_compared, compared == 0);
        assert!(!report.nothing_compared);
        let value: serde_json::Value = serde_json::from_slice(&head_log).unwrap();
        assert_eq!(value["match"], true, "the roots have their own result");
        assert_eq!(value["status_compared"], compared == 1);
        assert_eq!(value["status_gap"], serde_json::json!(gap));
        if compared == 1 {
            assert_eq!(value["status_match"], mismatches == 0);
        } else {
            assert!(value["status_match"].is_null());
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

#[tokio::test]
async fn a_status_difference_counts_only_when_a_second_read_confirms_it() {
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, ManualPause, Reply};
    use testkit::head_lag::{Head, HeadSource, RunConfig, SlotSchedule};
    use testkit::root_diff::{run_head, HeadStream, PayloadStatus};
    use PayloadStatus::{Empty, Full};
    /// The head at slot 100 for each read: the byte of its root and its status. The last one
    /// repeats.
    struct Reads(std::sync::Mutex<usize>, Vec<(u8, PayloadStatus)>);
    impl HeadSource for Reads {
        async fn read_head(&self) -> Result<Head, testkit::head_lag::Error> {
            let mut calls = self.0.lock().unwrap();
            let (root, status) = self.1[(*calls).min(self.1.len() - 1)];
            *calls += 1;
            Ok(Head {
                slot: 100,
                root: consensus_types::primitives::Root::from([root; 32]),
                payload_status: Some(status),
            })
        }
    }
    let api = FixtureServer::start(|_, _| Reply::stream(vec![], true)).await;
    let events =
        HeadStream::start(api.url(""), Duration::from_secs(2), Duration::from_secs(24)).unwrap();
    // The sample of slot 100 is at 1,204 s and the slot ends at 1,212 s.
    let full = vec![(1, Full)];
    for (ours, reference, start_ms, mismatches, unconfirmed, exit, reads) in [
        // We import the payload some milliseconds later: the second read agrees.
        (
            vec![(1, Empty), (1, Full)],
            full.clone(),
            1_204_000,
            0,
            1,
            2,
            2,
        ),
        // The status still differs at the second read of the same head.
        (vec![(1, Empty)], full.clone(), 1_204_000, 1, 0, 1, 2),
        // The second read is for another head on one side, or on both: it confirms nothing.
        (
            vec![(1, Empty), (2, Empty)],
            full.clone(),
            1_204_000,
            0,
            1,
            2,
            2,
        ),
        (
            vec![(1, Empty), (2, Empty)],
            vec![(1, Full), (2, Full)],
            1_204_000,
            0,
            1,
            2,
            2,
        ),
        // No second read starts after the slot.
        (vec![(1, Empty)], full.clone(), 1_211_500, 0, 1, 2, 1),
    ] {
        let (ours, reference) = (Reads(0.into(), ours), Reads(0.into(), reference));
        let clock = ManualClock::at(start_ms * 1_000_000);
        let (mut lag_log, mut head_log) = (Vec::new(), Vec::new());
        let report = run_head(
            RunConfig {
                schedule: SlotSchedule::new(0, 12, Duration::from_secs(4)).unwrap(),
                first_slot: 100,
                slots: 1,
                slots_per_epoch: 32,
            },
            &ours,
            &reference,
            &events,
            &*clock,
            &ManualPause(clock.clone()),
            (&mut lag_log, &mut head_log),
        )
        .await
        .unwrap();
        let summary = serde_json::to_value(&report).unwrap();
        assert_eq!(report.exit_code(), exit, "{summary}");
        assert_eq!(summary["status_mismatches"], mismatches, "{summary}");
        assert_eq!(summary["status_unconfirmed"], unconfirmed, "{summary}");
        assert_eq!(
            (&summary["mismatches"], &summary["compared"]),
            (&0.into(), &1.into())
        );
        let record: serde_json::Value = serde_json::from_slice(&head_log).unwrap();
        assert_eq!(
            (&record["match"], &record["status_match"]),
            (&true.into(), &false.into())
        );
        assert_eq!(record["status_confirmed"], mismatches == 1, "{record}");
        assert_eq!(*ours.0.lock().unwrap(), reads);
    }
}

#[tokio::test]
async fn a_slow_second_read_ends_with_the_slot_and_confirms_nothing() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use testkit::collector::testing::{FixtureServer, ManualClock, Reply};
    use testkit::collector::{Clock, Pause};
    use testkit::head_lag::{Head, HeadSource, RunConfig, SlotSchedule};
    use testkit::root_diff::{run_head, HeadStream, PayloadStatus};
    /// A head at slot 100 with a status. `reads` has the second of each read. With `slow`, the
    /// second read takes 20 s after that number of turns of the runtime, and the status is
    /// EMPTY for the first two reads only.
    struct Node {
        clock: Arc<ManualClock>,
        slow: Option<usize>,
        reads: Mutex<Vec<u64>>,
    }
    impl HeadSource for Node {
        async fn read_head(&self) -> Result<Head, testkit::head_lag::Error> {
            let read = {
                let mut reads = self.reads.lock().unwrap();
                reads.push(self.clock.now().wall_ns / 1_000_000_000);
                reads.len()
            };
            if let Some(turns) = self.slow.filter(|_| read == 2) {
                for _ in 0..turns {
                    tokio::task::yield_now().await;
                }
                self.clock.advance(Duration::from_secs(20));
            }
            let empty = self.slow.is_some() && read <= 2;
            Ok(Head {
                slot: 100,
                root: consensus_types::primitives::Root::from([1; 32]),
                payload_status: Some(if empty {
                    PayloadStatus::Empty
                } else {
                    PayloadStatus::Full
                }),
            })
        }
    }
    /// A pause that ends this number of seconds late.
    struct Late(Arc<ManualClock>, u64);
    impl Pause for Late {
        async fn pause(&self, d: Duration) {
            self.0.advance(d + Duration::from_secs(self.1));
            tokio::task::yield_now().await;
        }
    }
    let api = FixtureServer::start(|_, _| Reply::stream(vec![], true)).await;
    let events =
        HeadStream::start(api.url(""), Duration::from_secs(2), Duration::from_secs(24)).unwrap();
    // The sample of slot 100 is at 1,204 s, its second read starts at 1,205 s, and the slot ends
    // at 1,212 s. The sample of slot 101 is at 1,216 s.
    for (turns, late, slots, reads) in [
        // The read is cancelled at the end of the slot: the next sample is at its due time.
        (3, 0, 2, vec![1204, 1205, 1216]),
        // An answer that comes after the end of the slot is not taken.
        (0, 0, 1, vec![1204, 1205]),
        // The pause ends after the slot: no read starts.
        (0, 8, 1, vec![1204]),
    ] {
        let clock = ManualClock::at(1_204_000_000_000);
        let node = |slow| Node {
            clock: clock.clone(),
            slow,
            reads: Mutex::default(),
        };
        let (ours, reference) = (node(Some(turns)), node(None));
        let (mut lag_log, mut head_log) = (Vec::new(), Vec::new());
        let report = run_head(
            RunConfig {
                schedule: SlotSchedule::new(0, 12, Duration::from_secs(4)).unwrap(),
                first_slot: 100,
                slots,
                slots_per_epoch: 32,
            },
            &ours,
            &reference,
            &events,
            &*clock,
            &Late(clock.clone(), late),
            (&mut lag_log, &mut head_log),
        )
        .await
        .unwrap();
        let summary = serde_json::to_value(&report).unwrap();
        assert_eq!(summary["status_mismatches"], 0, "{summary}");
        assert_eq!(summary["status_unconfirmed"], 1, "{summary}");
        assert_eq!(report.exit_code(), 2);
        assert_eq!(*ours.reads.lock().unwrap(), reads, "{summary}");
        let records = String::from_utf8(head_log).unwrap();
        let first: serde_json::Value =
            serde_json::from_str(records.lines().next().unwrap()).unwrap();
        assert_eq!(first["status_confirmed"], false, "{first}");
        assert_eq!(
            summary["status_compared"], slots,
            "no sample of a later slot is lost"
        );
    }
}
