//! The heap lines of the test binary `bn-e2e-cl-chain` (#2125): a thread of it writes them only with
//! `$CL_CHAIN_TEST_HEAP_LINE_SECS`, and each line is an event of the log.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/node.rs"]
mod node;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/mod.rs"]
mod support;

use bn_e2e::heap::HEAP_LINE_SECS;
use consensus_types::primitives::U256;
use host::{Host, Owned, VERIFY_WAIT, WAIT};
use serde_json::Value;
use std::time::{Duration, Instant};

const CL_CHAIN: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-chain");

/// The message of a heap line.
const LINE: &str = "census: the heap now";

/// The whole lines of `log`, each one as JSON.
fn events(log: &str) -> Vec<Value> {
    let whole = log.rfind('\n').map_or("", |end| &log[..end]);
    let events = whole.lines().map(serde_json::from_str);
    events.collect::<Result<_, _>>().expect("JSON lines")
}

/// The first event of `child` that is `wanted`, within [`WAIT`].
fn event_of(child: &Owned, wanted: impl Fn(&Value) -> bool) -> Value {
    let by = Instant::now() + WAIT;
    loop {
        if let Some(event) = events(&child.log()).into_iter().find(&wanted) {
            return event;
        }
        assert!(Instant::now() < by, "no such event:\n{}", child.log());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Two nodes wait for a cl-verify that does not come, for longer than the test runs. Only the node
/// with the variable writes its heap.
#[test]
fn the_heap_lines_come_only_with_the_variable() {
    let network = node::Net::new();
    let host = || {
        let files = (network.yaml.clone(), network.genesis.clone());
        Host::on(files, U256::from(7), |text| {
            assert!(text.contains(VERIFY_WAIT), "{text}");
            text.replace(VERIFY_WAIT, "verify_wait_ms = 600000\n")
        })
    };
    let (quiet, lines) = (host(), host());
    // The quiet node does not get the variable of the caller. The other node starts after the first
    // event of the quiet one. So the quiet node runs for the whole time of the heap lines.
    let mut command = quiet.command([]);
    command.env_remove(HEAP_LINE_SECS);
    let quiet = Owned::spawn(command);
    event_of(&quiet, |_| true);
    let lines = lines.start_with([(HEAP_LINE_SECS, "1".to_string())]);

    let is_line = |event: &Value| event["fields"]["message"] == LINE;
    let line = event_of(&lines, is_line);
    let fields = &line["fields"];
    assert!(fields["recent_peak"].as_u64().unwrap() > 0, "{line}");
    assert!(
        fields["heap"].as_str().unwrap().starts_with("asked "),
        "{line}"
    );

    let log = events(&quiet.log());
    assert!(!log.iter().any(is_line), "{}", quiet.log());
}
