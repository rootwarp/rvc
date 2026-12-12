//! OpenMetrics registry wrapper and sample inspection helpers.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, RwLock};

use prometheus_client::encoding::text;
use prometheus_client::registry::Registry as PcRegistry;

use crate::{MetricDesc, MetricType, MetricsError};

pub(crate) trait SealedMetric: Send + Sync + fmt::Debug + 'static {
    fn desc(&self) -> &MetricDesc;
    fn register_on(&self, registry: &mut PcRegistry);
    fn gather_samples(&self) -> Vec<MetricSample>;
}

impl<T: SealedMetric> SealedMetric for Box<T> {
    fn desc(&self) -> &MetricDesc {
        (**self).desc()
    }
    fn register_on(&self, registry: &mut PcRegistry) {
        (**self).register_on(registry);
    }
    fn gather_samples(&self) -> Vec<MetricSample> {
        (**self).gather_samples()
    }
}

/// Trait implemented by every typed metric handle registerable on a [`Registry`].
#[allow(private_bounds)]
pub trait Metric: SealedMetric {
    fn desc(&self) -> &MetricDesc {
        SealedMetric::desc(self)
    }
}

impl<T: SealedMetric> Metric for T {}

fn reserved_names(desc: &MetricDesc, prefix: Option<&str>) -> Vec<String> {
    let (openmetrics_name, sample_name) = desc.prefixed_names(prefix);
    match desc.metric_type() {
        MetricType::Counter => vec![openmetrics_name, sample_name],
        MetricType::Gauge => vec![openmetrics_name],
        MetricType::Histogram => vec![
            openmetrics_name.clone(),
            format!("{openmetrics_name}_sum"),
            format!("{openmetrics_name}_count"),
            format!("{openmetrics_name}_bucket"),
        ],
    }
}

struct RegistryState {
    prefix: Option<String>,
    inner: PcRegistry,
    registered_names: HashSet<String>,
    handles: Vec<Box<dyn SealedMetric>>,
}

impl fmt::Debug for RegistryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryState")
            .field("prefix", &self.prefix)
            .field("registered_names", &self.registered_names)
            .finish()
    }
}

/// Thread-safe, cloneable OpenMetrics registry wrapping `prometheus_client::registry::Registry`.
#[derive(Debug, Clone)]
pub struct Registry {
    state: Arc<RwLock<RegistryState>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::with_prefix("")
    }

    #[must_use]
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        let prefix = prefix.into();
        let (prefix, inner) = if prefix.is_empty() {
            (None, PcRegistry::default())
        } else {
            (Some(prefix.clone()), PcRegistry::with_prefix(prefix))
        };
        Self {
            state: Arc::new(RwLock::new(RegistryState {
                prefix,
                inner,
                registered_names: HashSet::new(),
                handles: Vec::new(),
            })),
        }
    }

    /// Registers `metric` (or `Box<M>`), stripping at most one trailing `_total` on counters.
    pub fn register<M: Metric>(&self, metric: M) -> Result<(), MetricsError> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let desc = SealedMetric::desc(&metric);
        let reserved = reserved_names(desc, state.prefix.as_deref());
        if !crate::is_valid_metric_name(&reserved[0]) {
            return Err(MetricsError::InvalidMetricName { name: reserved[0].clone() });
        }
        if let Some(collision) = reserved.iter().find(|name| state.registered_names.contains(*name))
        {
            return Err(MetricsError::DuplicateMetric { name: collision.clone() });
        }
        let const_labels = desc.const_labels();
        if const_labels.is_empty() {
            metric.register_on(&mut state.inner);
        } else {
            let pairs =
                const_labels.iter().map(|(k, v)| (Cow::Owned(k.clone()), Cow::Owned(v.clone())));
            metric.register_on(state.inner.sub_registry_with_labels(pairs));
        }
        state.registered_names.extend(reserved);
        state.handles.push(Box::new(metric));
        Ok(())
    }

    /// Encodes a complete OpenMetrics 1.0.0 text exposition ending with `# EOF\n`.
    pub fn encode(&self) -> Result<String, MetricsError> {
        let mut buf = String::new();
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    pub fn encode_into(&self, writer: &mut impl fmt::Write) -> Result<(), MetricsError> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        text::encode(writer, &state.inner)?;
        Ok(())
    }

    pub fn encode_registry_into(&self, writer: &mut impl fmt::Write) -> Result<(), MetricsError> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        text::encode_registry(writer, &state.inner)?;
        Ok(())
    }

    pub fn encode_eof(writer: &mut impl fmt::Write) -> Result<(), MetricsError> {
        text::encode_eof(writer)?;
        Ok(())
    }

    pub fn with_inner<R>(&self, f: impl FnOnce(&PcRegistry) -> R) -> R {
        f(&self.state.read().unwrap_or_else(|e| e.into_inner()).inner)
    }

    pub fn with_inner_mut<R>(&self, f: impl FnOnce(&mut PcRegistry) -> R) -> R {
        f(&mut self.state.write().unwrap_or_else(|e| e.into_inner()).inner)
    }

    /// Gathers a snapshot of every non-empty registered metric family.
    #[must_use]
    pub fn gather(&self) -> Vec<MetricFamily> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let prefix = state.prefix.as_deref();
        state
            .handles
            .iter()
            .filter_map(|handle| {
                let samples = handle.gather_samples();
                if samples.is_empty() {
                    return None;
                }
                let desc = handle.desc();
                let (openmetrics_name, sample_name) = desc.prefixed_names(prefix);
                Some(MetricFamily {
                    openmetrics_name,
                    sample_name,
                    help: desc.help().to_string(),
                    metric_type: desc.metric_type(),
                    samples,
                })
            })
            .collect()
    }
}

/// A `(name, value)` label pair on a gathered metric sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelPair {
    name: String,
    value: String,
}

impl LabelPair {
    pub(crate) fn new(name: String, value: String) -> Self {
        Self { name, value }
    }
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Snapshot of a counter sample value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CounterSample(u64);

impl CounterSample {
    #[must_use]
    pub fn get_value(&self) -> f64 {
        self.0 as f64
    }
    #[must_use]
    pub fn value_u64(&self) -> u64 {
        self.0
    }
}

/// Snapshot of a gauge sample value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GaugeSample(f64);

impl GaugeSample {
    #[must_use]
    pub fn get_value(&self) -> f64 {
        self.0
    }
}

/// Snapshot of one cumulative histogram bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HistogramBucket {
    upper_bound: f64,
    cumulative_count: u64,
}

impl HistogramBucket {
    pub(crate) fn new(upper_bound: f64, cumulative_count: u64) -> Self {
        Self { upper_bound, cumulative_count }
    }
    #[must_use]
    pub fn upper_bound(&self) -> f64 {
        self.upper_bound
    }
    #[must_use]
    pub fn cumulative_count(&self) -> u64 {
        self.cumulative_count
    }
}

/// Snapshot of a histogram sample.
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSample {
    sample_count: u64,
    sample_sum: f64,
    buckets: Vec<HistogramBucket>,
}

impl HistogramSample {
    pub(crate) fn new(sample_count: u64, sample_sum: f64, buckets: Vec<HistogramBucket>) -> Self {
        Self { sample_count, sample_sum, buckets }
    }
    #[must_use]
    pub fn get_sample_count(&self) -> u64 {
        self.sample_count
    }
    #[must_use]
    pub fn get_sample_sum(&self) -> f64 {
        self.sample_sum
    }
    #[must_use]
    pub fn get_bucket(&self) -> &[HistogramBucket] {
        &self.buckets
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SampleValue {
    Counter(u64),
    Gauge(f64),
    Histogram(HistogramSample),
}

static EMPTY_HISTOGRAM: HistogramSample =
    HistogramSample { sample_count: 0, sample_sum: 0.0, buckets: Vec::new() };

/// Snapshot of one metric series within a [`MetricFamily`].
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSample {
    labels: Vec<LabelPair>,
    value: SampleValue,
}

impl MetricSample {
    pub(crate) fn new(labels: Vec<LabelPair>, value: SampleValue) -> Self {
        Self { labels, value }
    }
    #[must_use]
    pub fn get_label(&self) -> &[LabelPair] {
        &self.labels
    }
    #[must_use]
    pub fn get_counter(&self) -> CounterSample {
        match self.value {
            SampleValue::Counter(v) => CounterSample(v),
            _ => CounterSample(0),
        }
    }
    #[must_use]
    pub fn get_gauge(&self) -> GaugeSample {
        match self.value {
            SampleValue::Gauge(v) => GaugeSample(v),
            _ => GaugeSample(0.0),
        }
    }
    #[must_use]
    pub fn get_histogram(&self) -> &HistogramSample {
        match &self.value {
            SampleValue::Histogram(h) => h,
            _ => &EMPTY_HISTOGRAM,
        }
    }
}

/// Snapshot of one registered metric family returned by [`Registry::gather`].
#[derive(Debug, Clone, PartialEq)]
pub struct MetricFamily {
    openmetrics_name: String,
    sample_name: String,
    help: String,
    metric_type: MetricType,
    samples: Vec<MetricSample>,
}

impl MetricFamily {
    /// Sample-line name (`*_total` for counters; exact name for gauges and histograms).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.sample_name
    }
    /// OpenMetrics descriptor name emitted on `# HELP` and `# TYPE` lines.
    #[must_use]
    pub fn openmetrics_name(&self) -> &str {
        &self.openmetrics_name
    }
    #[must_use]
    pub fn help(&self) -> &str {
        &self.help
    }
    #[must_use]
    pub fn metric_type(&self) -> MetricType {
        self.metric_type
    }
    #[must_use]
    pub fn get_metric(&self) -> &[MetricSample] {
        &self.samples
    }
}
