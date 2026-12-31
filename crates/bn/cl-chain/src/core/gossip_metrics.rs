//! The metrics of the gossip queues of the core, and of the time of a block import.
//!
//! `chain_block_import_seconds` is a histogram with eight buckets for each factor of 2. A
//! bucket is 9.05% wide, so a 10% change of import p99 always leaves its bucket. The histogram
//! does not give the size of the change. For that, each import also keeps its raw duration in
//! nanoseconds as `chain_block_import_duration_nanoseconds{n}`. A later scrape of `/metrics`
//! can sort those samples and take nearest-rank p99. The log keeps the newest
//! 65,536 durations. `chain_block_import_samples_dropped_total` counts the durations that
//! left the log.
//!
//! Three more logs keep the newest 4,096 raw durations of a write transaction, from the call to the
//! return of the commit: `chain_block_import_write_nanoseconds{n}` of an import,
//! `chain_state_part_commit_nanoseconds{n}` of one part of a state snapshot, which an import commits
//! before that, and `chain_column_chunk_commit_nanoseconds{n}` of a chunk of columns.

use crate::import::store::WriteTimes;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::{ConstCounter, Counter};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How many raw import durations the log keeps. One import per 12 s fills this in about
/// nine days. Older samples leave first.
const MAX_IMPORT_SAMPLES: usize = 65_536;

/// How many durations of the import transaction, of the state parts, and of the column chunks, their
/// logs keep.
const MAX_WRITE_SAMPLES: usize = 4_096;

/// Buckets of the import histogram for each factor of 2.
const IMPORT_BUCKETS_PER_DOUBLING: u16 = 8;

/// Factors of 2 from the first bound of the import histogram, 1 ms, to its last, 8.192 s.
const IMPORT_DOUBLINGS: u16 = 13;

/// The upper bounds of the import histogram, in seconds. Each bound comes from its index, not from
/// the bound before it, so no rounding error collects and 0.064 is not 0.06400000000000006.
fn import_buckets() -> impl Iterator<Item = f64> {
    (0..=IMPORT_DOUBLINGS * IMPORT_BUCKETS_PER_DOUBLING)
        .map(|i| 0.001 * (f64::from(i) / f64::from(IMPORT_BUCKETS_PER_DOUBLING)).exp2())
}

/// The metrics of gossip queue depth, deadline drops, and import latency. A clone counts in the
/// same ones, so node mode registers them before it has a core.
#[derive(Clone, Debug)]
pub struct GossipMetrics {
    /// Items in the gossip queues of the core.
    depth: Gauge<u64, AtomicU64>,
    /// Deadline drops, by topic.
    drops: Family<[(&'static str, &'static str); 1], Counter>,
    /// Time of one block import, from the queue to the answer.
    import: Histogram,
    /// Raw import durations, newest last. The mutex holds only this log.
    samples: Arc<Mutex<ImportSampleLog>>,
    /// Raw durations of the import write transaction.
    writes: Arc<Mutex<ImportSampleLog>>,
    /// Raw durations of the commits of state parts.
    state_parts: Arc<Mutex<ImportSampleLog>>,
    /// Raw durations of the commits of column chunks.
    chunks: Arc<Mutex<ImportSampleLog>>,
}

/// Raw durations of block import, and how many left the log.
#[derive(Debug, Default)]
struct ImportSampleLog {
    /// Observation index of the next sample.
    next: u64,
    /// Kept samples as `(n, nanoseconds)`, oldest first.
    values: VecDeque<(u64, u64)>,
    /// Samples that left the log because it was full.
    dropped: u64,
}

impl Default for GossipMetrics {
    fn default() -> Self {
        Self {
            depth: Gauge::default(),
            drops: Family::default(),
            import: Histogram::new(import_buckets()),
            samples: Arc::new(Mutex::new(ImportSampleLog::default())),
            writes: Arc::default(),
            state_parts: Arc::default(),
            chunks: Arc::default(),
        }
    }
}

impl GossipMetrics {
    /// Registers `chain_gossip_queue_depth`, `chain_gossip_deadline_drops_total{topic}`,
    /// `chain_block_import_seconds` and the raw import durations in `registry`.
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
            "chain_block_import_seconds",
            "Time of one block import, from the queue of the chain core to its answer",
            self.import.clone(),
        );
        registry.register_collector(Box::new(ImportDurations {
            samples: Arc::clone(&self.samples),
            writes: Arc::clone(&self.writes),
            state_parts: Arc::clone(&self.state_parts),
            chunks: Arc::clone(&self.chunks),
        }));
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

    /// One block import took `elapsed`.
    pub(crate) fn imported(&self, elapsed: Duration) {
        self.import.observe(elapsed.as_secs_f64());
        Self::record(&self.samples, MAX_IMPORT_SAMPLES, elapsed);
    }

    /// The write transactions of one import took `times`.
    pub(crate) fn import_written(&self, times: &WriteTimes) {
        Self::record(&self.writes, MAX_WRITE_SAMPLES, times.import);
        for part in &times.state_parts {
            Self::record(&self.state_parts, MAX_WRITE_SAMPLES, *part);
        }
    }

    /// The commit of one chunk of columns took `elapsed`.
    pub(crate) fn column_chunk_written(&self, elapsed: Duration) {
        Self::record(&self.chunks, MAX_WRITE_SAMPLES, elapsed);
    }

    /// Keep a raw duration in `log`, which holds `max` of them.
    fn record(log: &Mutex<ImportSampleLog>, max: usize, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
        if log.values.len() == max {
            log.values.pop_front();
            log.dropped = log.dropped.saturating_add(1);
        }
        let n = log.next;
        log.next = log.next.saturating_add(1);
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
}

/// Raw import durations, read at each scrape.
#[derive(Debug)]
struct ImportDurations {
    samples: Arc<Mutex<ImportSampleLog>>,
    writes: Arc<Mutex<ImportSampleLog>>,
    state_parts: Arc<Mutex<ImportSampleLog>>,
    chunks: Arc<Mutex<ImportSampleLog>>,
}

impl Collector for ImportDurations {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        let (values, dropped) = {
            let log = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
            (log.values.iter().copied().collect::<Vec<_>>(), log.dropped)
        };
        ConstGauge::new(values.len() as u64).encode(encoder.encode_descriptor(
            "chain_block_import_samples",
            "Raw block-import durations kept for a p99 measurement",
            None,
            MetricType::Gauge,
        )?)?;
        ConstCounter::new(dropped).encode(encoder.encode_descriptor(
            "chain_block_import_samples_dropped",
            "Raw block-import durations that left the log because it was full",
            None,
            MetricType::Counter,
        )?)?;
        let mut metric = encoder.encode_descriptor(
            "chain_block_import_duration_nanoseconds",
            "Duration of one block import, in nanoseconds, from the queue of the chain core to its answer",
            None,
            MetricType::Gauge,
        )?;
        for (n, nanos) in values {
            let label = n.to_string();
            ConstGauge::new(nanos).encode(metric.encode_family(&[("n", label.as_str())])?)?;
        }
        for (name, help, log) in [
            (
                "chain_block_import_write_nanoseconds",
                "Duration of the write transaction of one block import, the wait for its lock included",
                &self.writes,
            ),
            (
                "chain_state_part_commit_nanoseconds",
                "Duration of the write transaction of one part of a state snapshot, the wait for its lock included",
                &self.state_parts,
            ),
            (
                "chain_column_chunk_commit_nanoseconds",
                "Duration of the write transaction of one chunk of columns, the wait for its lock included",
                &self.chunks,
            ),
        ] {
            let values = log.lock().unwrap_or_else(PoisonError::into_inner).values.clone();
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

    fn metric_u64(text: &str, name: &str) -> u64 {
        text.lines()
            .find_map(|line| {
                let rest = line.strip_prefix(name)?;
                let value = rest.strip_prefix(' ').or_else(|| {
                    rest.strip_prefix('{')
                        .and_then(|labeled| labeled.rsplit_once(' ').map(|(_, value)| value))
                })?;
                value.parse().ok()
            })
            .unwrap_or_else(|| panic!("{name} is missing:\n{text}"))
    }

    /// Each import keeps its raw duration, so a later scrape can compute p99.
    #[test]
    fn import_keeps_raw_duration_nanoseconds() {
        let metrics = GossipMetrics::default();
        metrics.imported(Duration::from_millis(50));
        metrics.imported(Duration::from_millis(55));
        let text = encode_metrics(&metrics);
        assert_eq!(
            raw_import_durations_ns(&text),
            vec![50_000_000, 55_000_000],
            "metrics must keep each raw import duration:\n{text}"
        );
        assert_eq!(metric_u64(&text, "chain_block_import_samples"), 2);
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples_dropped_total"),
            0
        );
    }

    /// The `/metrics` body after 100 imports that each took `elapsed`.
    fn hundred_imports(elapsed: Duration) -> String {
        let metrics = GossipMetrics::default();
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

    /// The whole import, its write transaction, a state part and a column chunk are four logs. A full log keeps
    /// the index of each sample, so a reader sees the gap.
    #[test]
    fn write_and_chunk_durations_have_their_own_logs() {
        let metrics = GossipMetrics::default();
        for i in 0..=MAX_WRITE_SAMPLES {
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
        assert_eq!(writes, MAX_WRITE_SAMPLES);
        assert!(!text.contains("chain_block_import_write_nanoseconds{n=\"0\"}"));
        assert!(text.contains("chain_block_import_write_nanoseconds{n=\"4096\"} 4096\n"));
        assert!(text.contains("chain_state_part_commit_nanoseconds{n=\"1\"} 2000000\n"));
        assert!(!text.contains("chain_state_part_commit_nanoseconds{n=\"2\"}"));
        assert!(text.contains("chain_column_chunk_commit_nanoseconds{n=\"0\"} 3000000\n"));
    }

    /// A clone records in the same log, so the sender and the core share the samples.
    #[test]
    fn clone_shares_raw_import_durations() {
        let metrics = GossipMetrics::default();
        let clone = metrics.clone();
        metrics.imported(Duration::from_millis(50));
        clone.imported(Duration::from_millis(55));
        let text = encode_metrics(&metrics);
        assert_eq!(
            raw_import_durations_ns(&text),
            vec![50_000_000, 55_000_000],
            "a clone must keep the same raw durations:\n{text}"
        );
    }

    /// When the log is full, the oldest duration leaves and the drop counter rises.
    #[test]
    fn full_sample_log_drops_the_oldest_duration() {
        let metrics = GossipMetrics::default();
        for i in 0..=MAX_IMPORT_SAMPLES {
            metrics.imported(Duration::from_nanos(i as u64));
        }
        let text = encode_metrics(&metrics);
        let samples = raw_import_durations_ns(&text);
        assert_eq!(samples.len(), MAX_IMPORT_SAMPLES);
        assert_eq!(samples[0], 1, "the first kept sample is the second import");
        assert_eq!(
            samples[MAX_IMPORT_SAMPLES - 1],
            MAX_IMPORT_SAMPLES as u64,
            "the last kept sample is the newest import"
        );
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples"),
            MAX_IMPORT_SAMPLES as u64
        );
        assert_eq!(
            metric_u64(&text, "chain_block_import_samples_dropped_total"),
            1
        );
        assert!(
            text.contains("chain_block_import_duration_nanoseconds{n=\"1\"} 1"),
            "the observation index of a kept sample stays with it:\n{text}"
        );
    }
}
