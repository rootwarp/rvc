//! The metrics of the gossip queues of the core, and of the time of a block import and of its writes.
//!
//! `chain_gossip_ignored_total{topic, reason}` counts the gossip messages with the verdict IGNORE. The
//! reason is the kind of the cause, from a fixed set in the code: the variant of the rule
//! (`unknown_block`, `parent_payload_not_verified`), or what gave no verdict (`core_busy`,
//! `no_bls_verdict`). It names no root, no slot and no peer, so the number of its series does not grow.
//!
//! Each time is a histogram, so the number of its series does not grow:
//!
//! - `chain_block_import_seconds`: one block import. It has eight buckets for each factor of 2. A
//!   bucket is 9.05% wide, so a 10% change of import p99 always leaves its bucket.
//! - `chain_block_import_write_seconds`: the write transaction of an import.
//! - `chain_state_part_commit_seconds`: one part of a state snapshot, which an import commits before
//!   that.
//! - `chain_column_chunk_commit_seconds`: one chunk of columns.
//! - `chain_fc_snapshot_write_seconds`: the write transactions of one fork-choice snapshot. The core
//!   stores it after the import that opens an epoch, so this time is in no import (#2148).
//! - `chain_fc_snapshot_seconds`: the whole of that work: the encoding of the store, its hash and those
//!   transactions. No other work of the core runs in this time. `chain_fc_snapshot_failures_total`
//!   counts the writes that failed.
//!
//! All but the first have two buckets for each factor of 2. A write goes from the call to the return
//! of the commit.
//!
//! An import that fails after it committed parts of its state has no sample in two of them,
//! `chain_block_import_write_seconds` and `chain_state_part_commit_seconds`: its parts are no snapshot,
//! and the core deletes them. `chain_block_import_seconds` has its time, as for each import that gets an
//! answer. Only such an import moves these three metrics:
//!
//! - `chain_block_import_failed_after_state_parts_total`: these imports.
//! - `chain_state_part_wasted_commits_total`: the part commits of them.
//! - `chain_state_part_delete_seconds`: the delete of the parts of one of them, from the read of their
//!   keys to the return of the commit. Its buckets are the ones of a write. A delete that fails has no
//!   sample.
//!
//! A bench needs the exact percentiles. For it, [`GossipMetrics::keep_raw_samples`] adds one series
//! for each of the newest 4,096 raw durations of each time ([`RAW`]). `n` counts the durations from 0,
//! so a reader sees a gap. A deployed cl-chain never calls it.

use crate::import::store::{WastedParts, WriteTimes};
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// How many raw durations of one time are kept. Older ones leave first.
const MAX_RAW_SAMPLES: usize = 4_096;

/// The families of the raw durations, in nanoseconds, by [`Time`].
const RAW: [(&str, &str); 4] = [
    (
        "chain_block_import_duration_nanoseconds",
        "Duration of one block import, from the queue of the chain core to its answer",
    ),
    (
        "chain_block_import_write_nanoseconds",
        "Duration of the write transaction of one block import, the wait for its lock included",
    ),
    (
        "chain_state_part_commit_nanoseconds",
        "Duration of the write transaction of one part of a state snapshot, the wait for its lock included",
    ),
    (
        "chain_column_chunk_commit_nanoseconds",
        "Duration of the write transaction of one chunk of columns, the wait for its lock included",
    ),
];

/// A time that these metrics have: its place in [`RAW`].
#[derive(Clone, Copy, Debug)]
enum Time {
    Import,
    Write,
    StatePart,
    ColumnChunk,
}

/// The upper bounds of a histogram, in seconds: `first`, then `per_doubling` for each of `doublings`
/// factors of 2. Each bound comes from its index, not from the bound before it, so no rounding error
/// collects and 0.064 is not 0.06400000000000006.
fn buckets(first: f64, doublings: u16, per_doubling: u16) -> impl Iterator<Item = f64> {
    (0..=doublings * per_doubling)
        .map(move |i| first * (f64::from(i) / f64::from(per_doubling)).exp2())
}

/// From 1 ms to 8.192 s.
fn import_histogram() -> Histogram {
    Histogram::new(buckets(0.001, 13, 8))
}

/// From 0.125 ms to 8.192 s.
fn write_histogram() -> Histogram {
    Histogram::new(buckets(0.000_125, 16, 2))
}

/// The metrics of gossip queue depth, deadline drops, and import latency. A clone counts in the
/// same ones, so node mode registers them before it has a core.
#[derive(Clone, Debug)]
pub struct GossipMetrics {
    /// Items in the gossip queues of the core.
    depth: Gauge<u64, AtomicU64>,
    /// Deadline drops, by topic.
    drops: Family<[(&'static str, &'static str); 1], Counter>,
    /// Messages with the verdict IGNORE, by topic and by the kind of the reason.
    ignored: Family<[(&'static str, String); 2], Counter>,
    /// Time of one block import, from the queue to the answer.
    import: Histogram,
    /// Time of the write transaction of an import.
    write: Histogram,
    /// Time of the commit of a state part.
    state_part: Histogram,
    /// Time of the commit of a column chunk.
    column_chunk: Histogram,
    /// Imports that failed after they committed parts of a state.
    failed_after_parts: Counter,
    /// The part commits of those imports.
    wasted_parts: Counter,
    /// Time of the delete of the parts of one of those imports.
    part_delete: Histogram,
    /// Time of the encoding, the hash and the write of a fork-choice snapshot.
    fc_snapshot: Histogram,
    /// Time of the write transactions of a fork-choice snapshot.
    fc_snapshot_write: Histogram,
    /// Writes of a fork-choice snapshot that failed.
    fc_snapshot_failures: Counter,
    /// The raw durations by [`Time`], if a bench asked for them.
    raw: Arc<OnceLock<RawLogs>>,
}

type RawLogs = [Mutex<RawLog>; RAW.len()];

/// The newest raw durations of one time.
#[derive(Debug, Default)]
struct RawLog {
    /// The index of the next one.
    next: u64,
    /// `(n, nanoseconds)`, oldest first.
    values: VecDeque<(u64, u64)>,
}

impl Default for GossipMetrics {
    fn default() -> Self {
        Self {
            depth: Gauge::default(),
            drops: Family::default(),
            ignored: Family::default(),
            import: import_histogram(),
            write: write_histogram(),
            state_part: write_histogram(),
            column_chunk: write_histogram(),
            failed_after_parts: Counter::default(),
            wasted_parts: Counter::default(),
            part_delete: write_histogram(),
            fc_snapshot: write_histogram(),
            fc_snapshot_write: write_histogram(),
            fc_snapshot_failures: Counter::default(),
            raw: Arc::default(),
        }
    }
}

impl GossipMetrics {
    /// Registers `chain_gossip_queue_depth`, `chain_gossip_deadline_drops_total{topic}`,
    /// `chain_gossip_ignored_total{topic, reason}` and the histograms of the module docs in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        metrics.register_in(registry);
        metrics
    }

    /// Registers these metrics in `registry`.
    pub fn register_in(&self, registry: &mut Registry) {
        registry.register(
            "chain_gossip_queue_depth",
            "Gossip items in the queues of the chain core",
            self.depth.clone(),
        );
        registry.register(
            "chain_gossip_deadline_drops",
            "Gossip items IGNOREd because they waited 500 ms, or because their deadline passed, by topic",
            self.drops.clone(),
        );
        registry.register(
            "chain_gossip_ignored",
            "Gossip messages with the verdict IGNORE, by topic and by the kind of the reason",
            self.ignored.clone(),
        );
        registry.register(
            "chain_block_import_seconds",
            "Time of one block import, from the queue of the chain core to its answer",
            self.import.clone(),
        );
        registry.register(
            "chain_block_import_write_seconds",
            "Time of the write transaction of one block import, the wait for its lock included",
            self.write.clone(),
        );
        registry.register(
            "chain_state_part_commit_seconds",
            "Time of the write transaction of one part of a state snapshot, the wait for its lock included",
            self.state_part.clone(),
        );
        registry.register(
            "chain_column_chunk_commit_seconds",
            "Time of the write transaction of one chunk of columns, the wait for its lock included",
            self.column_chunk.clone(),
        );
        registry.register(
            "chain_block_import_failed_after_state_parts",
            "Block imports that failed after they committed parts of a state snapshot",
            self.failed_after_parts.clone(),
        );
        registry.register(
            "chain_state_part_wasted_commits",
            "Commits of one part of a state snapshot whose block import then failed",
            self.wasted_parts.clone(),
        );
        registry.register(
            "chain_state_part_delete_seconds",
            "Time to delete the state parts of a block import that failed: the read of their keys and the write transaction, the wait for its lock included",
            self.part_delete.clone(),
        );
        registry.register(
            "chain_fc_snapshot_seconds",
            "Time to store one fork-choice snapshot after the import that opens an epoch: the encoding, the hash and the write transaction",
            self.fc_snapshot.clone(),
        );
        registry.register(
            "chain_fc_snapshot_write_seconds",
            "Time of the write transactions of one fork-choice snapshot, the wait for their lock included",
            self.fc_snapshot_write.clone(),
        );
        registry.register(
            "chain_fc_snapshot_failures",
            "Writes of a fork-choice snapshot that failed: the core tries again in the next slot, and halts two epochs after the first one",
            self.fc_snapshot_failures.clone(),
        );
        registry.register_collector(Box::new(RawDurations(Arc::clone(&self.raw))));
    }

    /// From now on, `/metrics` has the raw durations too, with a new series for each one. Only for a
    /// bench.
    pub fn keep_raw_samples(&self) {
        self.raw.get_or_init(RawLogs::default);
    }

    /// One more item is in a gossip queue.
    pub(crate) fn queued(&self) {
        self.depth.inc();
    }

    /// One item left a gossip queue.
    pub(crate) fn dequeued(&self) {
        self.depth.dec();
    }

    /// An item of `topic` is IGNORE because it is late.
    pub(crate) fn dropped(&self, topic: &'static str) {
        self.drops.get_or_create(&[("topic", topic)]).inc();
    }

    /// A message of `topic` is IGNORE for a reason of the kind `reason`. Both are from the code.
    pub(crate) fn ignored(&self, topic: &str, reason: &str) {
        let labels = [("topic", topic.to_owned()), ("reason", reason.to_owned())];
        self.ignored.get_or_create(&labels).inc();
    }

    /// One block import took `elapsed`.
    pub(crate) fn imported(&self, elapsed: Duration) {
        self.observe(&self.import, Time::Import, elapsed);
    }

    /// The write transactions of one import took `times`.
    pub(crate) fn import_written(&self, times: &WriteTimes) {
        self.observe(&self.write, Time::Write, times.import);
        for part in &times.state_parts {
            self.observe(&self.state_part, Time::StatePart, *part);
        }
    }

    /// The commit of one chunk of columns took `elapsed`.
    pub(crate) fn column_chunk_written(&self, elapsed: Duration) {
        self.observe(&self.column_chunk, Time::ColumnChunk, elapsed);
    }

    /// The core stored one fork-choice snapshot in `whole`, and `write` of it was the transactions. A
    /// snapshot that the budget refused, or whose write failed, has no sample.
    pub(crate) fn fc_snapshot_stored(&self, whole: Duration, write: Duration) {
        self.fc_snapshot.observe(whole.as_secs_f64());
        self.fc_snapshot_write.observe(write.as_secs_f64());
    }

    /// A write of a fork-choice snapshot failed.
    pub(crate) fn fc_snapshot_failed(&self) {
        self.fc_snapshot_failures.inc();
    }

    /// The writes of a fork-choice snapshot that failed.
    #[cfg(test)]
    pub(crate) fn fc_snapshot_failures(&self) -> u64 {
        self.fc_snapshot_failures.get()
    }

    /// An import failed after it committed `parts`.
    pub(crate) fn import_failed_after_parts(&self, parts: &WastedParts) {
        self.failed_after_parts.inc();
        self.wasted_parts.inc_by(parts.commits as u64);
        if let Some(delete) = parts.delete {
            self.part_delete.observe(delete.as_secs_f64());
        }
    }

    fn observe(&self, histogram: &Histogram, time: Time, elapsed: Duration) {
        histogram.observe(elapsed.as_secs_f64());
        let Some(raw) = self.raw.get() else { return };
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let mut log = raw[time as usize]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if log.values.len() == MAX_RAW_SAMPLES {
            log.values.pop_front();
        }
        let n = log.next;
        log.next = n.saturating_add(1);
        log.values.push_back((n, nanos));
    }

    /// The queue depth, for a test.
    #[cfg(test)]
    pub(crate) fn depth(&self) -> u64 {
        self.depth.get()
    }

    /// The drops of `topic`, for a test.
    #[cfg(test)]
    pub(crate) fn drops(&self, topic: &'static str) -> u64 {
        self.drops.get_or_create(&[("topic", topic)]).get()
    }

    /// The imports that failed after their parts, the part commits of them, and the deletes that have a
    /// time, for a test.
    #[cfg(test)]
    pub(crate) fn failed_after_parts(&self) -> (u64, u64, u64) {
        let mut registry = Registry::default();
        registry.register("deletes", "", self.part_delete.clone());
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &registry).expect("metrics encode");
        let count = text
            .lines()
            .find_map(|line| line.strip_prefix("deletes_count "));
        let deletes = count.and_then(|count| count.parse().ok()).expect("a count");
        (
            self.failed_after_parts.get(),
            self.wasted_parts.get(),
            deletes,
        )
    }
}

/// The raw durations, read at each scrape.
#[derive(Debug)]
struct RawDurations(Arc<OnceLock<RawLogs>>);

impl Collector for RawDurations {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        let logs = self.0.get().into_iter().flatten();
        for ((name, help), log) in RAW.into_iter().zip(logs) {
            let log = log.lock().unwrap_or_else(PoisonError::into_inner);
            let values = log.values.clone();
            drop(log);
            let mut metric = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
            for (n, nanos) in values {
                ConstGauge::new(nanos).encode(metric.encode_family(&[("n", n)])?)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus_client::encoding::text::encode;

    /// Raw durations of each import, in observation order, from a `/metrics` body.
    fn raw_import_durations_ns(text: &str) -> Vec<u64> {
        let mut samples: Vec<(u64, u64)> = text
            .lines()
            .filter(|line| line.starts_with("chain_block_import_duration_nanoseconds{"))
            .map(|line| {
                let n = line
                    .split("n=\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .and_then(|n| n.parse().ok())
                    .expect("each sample has an n label");
                let nanos = line
                    .rsplit_once(' ')
                    .and_then(|(_, value)| value.parse().ok())
                    .expect("each sample has a nanosecond value");
                (n, nanos)
            })
            .collect();
        samples.sort_unstable_by_key(|(n, _)| *n);
        samples.into_iter().map(|(_, nanos)| nanos).collect()
    }

    /// Nearest-rank p99 of `samples`. Empty input has no p99.
    fn p99_ns(samples: &[u64]) -> u64 {
        assert!(!samples.is_empty(), "p99 needs at least one sample");
        let mut ordered = samples.to_vec();
        ordered.sort_unstable();
        let rank = ((ordered.len() as f64) * 0.99).ceil() as usize;
        ordered[rank.saturating_sub(1).min(ordered.len() - 1)]
    }

    /// The `le` of the histogram bucket that holds the nearest-rank p99, from a `/metrics` body.
    fn histogram_p99_le(text: &str) -> f64 {
        let mut buckets: Vec<(f64, f64)> = Vec::new();
        let mut count = 0.0;
        for line in text.lines() {
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("chain_block_import_seconds_bucket") {
                let le = rest
                    .split("le=\"")
                    .nth(1)
                    .and_then(|value| value.split('"').next())
                    .expect("a bucket has le");
                if le == "+Inf" {
                    continue;
                }
                let seen = rest
                    .rsplit_once(' ')
                    .and_then(|(_, value)| value.parse().ok())
                    .expect("a bucket has a count");
                buckets.push((le.parse().expect("le is a number"), seen));
            } else if let Some(rest) = line.strip_prefix("chain_block_import_seconds_count ") {
                count = rest.parse().expect("count is a number");
            }
        }
        assert!(
            count > 0.0 && !buckets.is_empty(),
            "histogram is empty:\n{text}"
        );
        buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        let want = count * 0.99;
        for (bound, seen) in buckets {
            if seen >= want {
                return bound;
            }
        }
        panic!("no bucket holds p99:\n{text}");
    }

    fn encode_metrics(metrics: &GossipMetrics) -> String {
        let mut registry = Registry::default();
        metrics.register_in(&mut registry);
        let mut text = String::new();
        encode(&mut text, &registry).expect("metrics encode");
        text
    }

    /// Metrics that keep the raw durations.
    fn raw_metrics() -> GossipMetrics {
        let metrics = GossipMetrics::default();
        metrics.keep_raw_samples();
        metrics
    }

    /// One of each time.
    fn observe_each(metrics: &GossipMetrics) {
        metrics.imported(Duration::from_millis(50));
        metrics.import_written(&WriteTimes {
            import: Duration::from_millis(5),
            state_parts: vec![Duration::from_millis(2); 3],
        });
        metrics.column_chunk_written(Duration::from_micros(200));
        metrics.fc_snapshot_stored(Duration::from_millis(90), Duration::from_millis(30));
    }

    /// An import that failed after `commits` part commits. Their delete took 3 ms, or failed.
    fn fail_after(metrics: &GossipMetrics, commits: usize, deleted: bool) {
        metrics.import_failed_after_parts(&WastedParts {
            commits,
            delete: deleted.then_some(Duration::from_millis(3)),
        });
    }

    /// Each import that fails after its parts counts itself and its part commits, and the delete of its
    /// parts is one sample. A delete that failed has no time. The histograms of the imports that pass
    /// get nothing.
    #[test]
    fn a_failed_import_counts_its_parts_and_their_delete() {
        let metrics = raw_metrics();
        assert_eq!(metrics.failed_after_parts(), (0, 0, 0));
        fail_after(&metrics, 3, true);
        fail_after(&metrics, 2, false);
        assert_eq!(metrics.failed_after_parts(), (2, 5, 1));
        let text = encode_metrics(&metrics);
        for line in [
            "chain_block_import_failed_after_state_parts_total 2\n",
            "chain_state_part_wasted_commits_total 5\n",
            "chain_state_part_delete_seconds_count 1\n",
            "chain_state_part_delete_seconds_bucket{le=\"0.002\"} 0\n",
            "chain_state_part_delete_seconds_bucket{le=\"0.004\"} 1\n",
            "chain_block_import_seconds_count 0\n",
            "chain_block_import_write_seconds_count 0\n",
            "chain_state_part_commit_seconds_count 0\n",
        ] {
            assert!(text.contains(line), "{line} is missing:\n{text}");
        }
        assert!(!text.contains("_nanoseconds{"), "{text}");
    }

    /// Without a bench, the series are the same ones after each import and each write.
    #[test]
    fn the_number_of_series_does_not_grow() {
        let metrics = GossipMetrics::default();
        let names = |text: &str| -> Vec<String> {
            let series = text.lines().filter(|line| !line.starts_with('#'));
            series
                .map(|line| line.rsplit_once(' ').unwrap().0.to_owned())
                .collect()
        };
        let before = names(&encode_metrics(&metrics));
        (0..100).for_each(|_| observe_each(&metrics));
        // The imports that pass leave the metrics of a failed import at 0.
        assert_eq!(metrics.failed_after_parts(), (0, 0, 0));
        (0..100).for_each(|_| fail_after(&metrics, 3, true));
        let text = encode_metrics(&metrics);
        assert_eq!(names(&text), before);
        assert!(!text.contains("_nanoseconds"), "{text}");
        for (name, count) in [
            ("chain_block_import_seconds", 100),
            ("chain_block_import_write_seconds", 100),
            ("chain_state_part_commit_seconds", 300),
            ("chain_column_chunk_commit_seconds", 100),
            ("chain_state_part_delete_seconds", 100),
            ("chain_fc_snapshot_seconds", 100),
            ("chain_fc_snapshot_write_seconds", 100),
        ] {
            let line = format!("{name}_count {count}\n");
            assert!(text.contains(&line), "{line} is missing:\n{text}");
        }
        // A commit of 0.2 ms is not in the first bucket. Each second limit is a whole factor of 2
        // above the first one, and only the `le` of such a limit is a short number.
        let chunk = "chain_column_chunk_commit_seconds_bucket";
        for bucket in ["0.000125\"} 0", "0.00025\"} 100", "8.192\"} 100"] {
            let line = format!("{chunk}{{le=\"{bucket}\n");
            assert!(text.contains(&line), "{line} is missing:\n{text}");
        }
    }

    /// Each import keeps its raw duration, so a later scrape can compute p99. A clone keeps it in the
    /// same log, also if it is older than the request of the bench.
    #[test]
    fn a_bench_gets_the_raw_durations() {
        let metrics = GossipMetrics::default();
        let clone = metrics.clone();
        metrics.keep_raw_samples();
        metrics.imported(Duration::from_millis(50));
        clone.keep_raw_samples();
        clone.imported(Duration::from_millis(55));
        let text = encode_metrics(&metrics);
        assert_eq!(raw_import_durations_ns(&text), [50_000_000, 55_000_000]);
    }

    /// The `/metrics` body after 100 imports that each took `elapsed`.
    fn hundred_imports(elapsed: Duration) -> String {
        let metrics = raw_metrics();
        for _ in 0..100 {
            metrics.imported(elapsed);
        }
        encode_metrics(&metrics)
    }

    /// The raw samples give the exact size of a 10% p99 rise.
    #[test]
    fn raw_samples_resolve_a_ten_percent_p99_rise() {
        let baseline = hundred_imports(Duration::from_millis(50));
        let risen = hundred_imports(Duration::from_millis(55));
        assert_eq!(p99_ns(&raw_import_durations_ns(&baseline)), 50_000_000);
        assert_eq!(p99_ns(&raw_import_durations_ns(&risen)), 55_000_000);
    }

    /// A 10% p99 rise moves the histogram p99 to a later bucket, for each p99 from 1 ms to 7.4 s.
    #[test]
    fn histogram_resolves_a_ten_percent_p99_rise() {
        let mut micros = 1_000;
        while micros <= 7_400_000 {
            let baseline = histogram_p99_le(&hundred_imports(Duration::from_micros(micros)));
            let risen = histogram_p99_le(&hundred_imports(Duration::from_micros(
                micros + micros / 10,
            )));
            assert!(
                risen > baseline,
                "a 10% rise from {micros} us must leave the bucket le={baseline}"
            );
            // A step of 3% puts samples at many places in each bucket.
            micros += micros * 3 / 100;
        }
    }

    /// The bounds of the earlier factor 2 buckets, 1 ms to 8.192 s, stay with the same `le` text,
    /// so a query that names one still has its series.
    #[test]
    fn histogram_keeps_the_factor_two_bounds() {
        let text = encode_metrics(&GossipMetrics::default());
        for power in 0..14 {
            let bound = 0.001 * f64::from(1 << power);
            let series = format!("chain_block_import_seconds_bucket{{le=\"{bound}\"}} 0");
            assert!(
                text.lines().any(|line| line == series),
                "{series} is missing:\n{text}"
            );
        }
    }

    /// The whole import, its write transaction, a state part and a column chunk are four logs. A full
    /// log keeps the index of each sample, so a reader sees the gap.
    #[test]
    fn each_time_has_a_raw_log_that_drops_the_oldest() {
        let metrics = raw_metrics();
        for i in 0..=MAX_RAW_SAMPLES {
            metrics.import_written(&WriteTimes {
                import: Duration::from_nanos(i as u64),
                state_parts: vec![Duration::from_millis(2); usize::from(i < 2)],
            });
        }
        metrics.column_chunk_written(Duration::from_millis(3));
        let text = encode_metrics(&metrics);
        assert!(raw_import_durations_ns(&text).is_empty());
        let writes = text
            .matches("chain_block_import_write_nanoseconds{")
            .count();
        assert_eq!(writes, MAX_RAW_SAMPLES);
        assert!(!text.contains("chain_block_import_write_nanoseconds{n=\"0\"}"));
        assert!(text.contains("chain_block_import_write_nanoseconds{n=\"4096\"} 4096\n"));
        assert!(text.contains("chain_state_part_commit_nanoseconds{n=\"1\"} 2000000\n"));
        assert!(!text.contains("chain_state_part_commit_nanoseconds{n=\"2\"}"));
        assert!(text.contains("chain_column_chunk_commit_nanoseconds{n=\"0\"} 3000000\n"));
    }
}
