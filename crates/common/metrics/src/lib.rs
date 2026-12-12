//! Shared OpenMetrics registry, encoder, and typed metric handles over `prometheus-client`.
//!
//! Implements the monorepo's single metrics layer (`docs/decisions/metrics-library.md`):
//! - [`Registry`]: thread-safe, per-instance wrapper over `prometheus_client::registry::Registry`
//!   with OpenMetrics 1.0.0 encoding ([`Registry::encode`]) and inspection ([`Registry::gather`]).
//! - [`OPENMETRICS_CONTENT_TYPE`]: OpenMetrics 1.0.0 text `Content-Type` value.
//! - [`strip_counter_total_suffix`]: strips at most one trailing `_total` on counter registration
//!   so `# HELP`/`# TYPE` use the base name while sample lines keep `<base>_total`.
//! - Typed handles: [`IntCounter`]/[`Counter`], [`IntCounterVec`]/[`CounterVec`], [`IntGauge`],
//!   [`IntGaugeVec`], [`Gauge`], [`GaugeVec`], [`Histogram`], [`HistogramVec`].
//!
//! ```
//! use common_metrics::{IntCounter, Registry, OPENMETRICS_CONTENT_TYPE};
//!
//! let registry = Registry::new();
//! let counter = IntCounter::new("rvc_attestations_total", "Attestations submitted").unwrap();
//! registry.register(counter.clone()).unwrap();
//! counter.inc();
//!
//! let body = registry.encode().unwrap();
//! assert!(body.contains("# TYPE rvc_attestations counter\n"));
//! assert!(body.contains("rvc_attestations_total 1\n"));
//! assert!(body.ends_with("# EOF\n"));
//! assert_eq!(OPENMETRICS_CONTENT_TYPE, "application/openmetrics-text; version=1.0.0; charset=utf-8");
//! ```

mod handles;
mod registry;

use std::collections::HashSet;
use std::fmt;

pub use handles::{
    Counter, CounterVec, Gauge, GaugeVec, GenericGauge, Histogram, HistogramTimer, HistogramVec,
    IntCounter, IntCounterVec, IntGauge, IntGaugeVec, MetricVec,
};
pub use registry::{
    CounterSample, GaugeSample, HistogramBucket, HistogramSample, LabelPair, Metric, MetricFamily,
    MetricSample, Registry,
};

/// OpenMetrics 1.0.0 text exposition `Content-Type` header value.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Default classic histogram bucket boundaries (seconds).
pub const DEFAULT_BUCKETS: &[f64] =
    &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Strips at most one trailing `_total` suffix from a counter name (unless literally `"_total"`).
///
/// ```
/// use common_metrics::strip_counter_total_suffix;
/// assert_eq!(strip_counter_total_suffix("rvc_attestations_total"), "rvc_attestations");
/// assert_eq!(strip_counter_total_suffix("rvc_attestations"), "rvc_attestations");
/// assert_eq!(strip_counter_total_suffix("rvc_foo_total_total"), "rvc_foo_total");
/// ```
#[must_use]
pub fn strip_counter_total_suffix(name: &str) -> &str {
    name.strip_suffix("_total").filter(|base| !base.is_empty()).unwrap_or(name)
}

/// Errors returned by metric construction, registration, lookup, or encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsError {
    EmptyName,
    InvalidMetricName { name: String },
    InvalidHelp { metric: String },
    DuplicateMetric { name: String },
    LabelArityMismatch { metric: String, expected: usize, actual: usize },
    DuplicateLabelName { metric: String, label: String },
    InvalidLabelName { metric: String, label: String },
    InvalidBuckets { reason: String },
    Encode(fmt::Error),
}

impl fmt::Display for MetricsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("metric name must not be empty"),
            Self::InvalidMetricName { name } => {
                write!(f, "metric name `{name}` must match [a-zA-Z_:][a-zA-Z0-9_:]*")
            }
            Self::InvalidHelp { metric } => {
                write!(f, "metric `{metric}` help text must not contain newlines")
            }
            Self::DuplicateMetric { name } => write!(f, "metric `{name}` is already registered"),
            Self::LabelArityMismatch { metric, expected, actual } => {
                write!(f, "metric `{metric}` expects {expected} label value(s), got {actual}")
            }
            Self::DuplicateLabelName { metric, label } => {
                write!(f, "metric `{metric}` declares duplicate label `{label}`")
            }
            Self::InvalidLabelName { metric, label } => {
                write!(f, "metric `{metric}` has invalid label name `{label}`")
            }
            Self::InvalidBuckets { reason } => write!(f, "invalid histogram buckets: {reason}"),
            Self::Encode(err) => write!(f, "failed to encode OpenMetrics text: {err}"),
        }
    }
}

impl std::error::Error for MetricsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(err) => Some(err),
            _ => None,
        }
    }
}

impl From<fmt::Error> for MetricsError {
    fn from(err: fmt::Error) -> Self {
        Self::Encode(err)
    }
}

/// OpenMetrics metric kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricType {
    Counter,
    Gauge,
    Histogram,
}

/// Static descriptor metadata for a metric family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricDesc {
    openmetrics_name: String,
    sample_name: String,
    help: String,
    metric_type: MetricType,
    variable_labels: Vec<String>,
    const_labels: Vec<(String, String)>,
}

impl MetricDesc {
    pub(crate) fn new(
        name: &str,
        help: &str,
        metric_type: MetricType,
        variable_labels: &[&str],
        const_labels: &[(String, String)],
    ) -> Result<Self, MetricsError> {
        if name.is_empty() {
            return Err(MetricsError::EmptyName);
        }
        if !is_valid_metric_name(name) {
            return Err(MetricsError::InvalidMetricName { name: name.to_string() });
        }
        if help.contains(['\n', '\r']) {
            return Err(MetricsError::InvalidHelp { metric: name.to_string() });
        }
        validate_labels(name, const_labels, variable_labels, metric_type == MetricType::Histogram)?;
        let (openmetrics_name, sample_name) = match metric_type {
            MetricType::Counter => {
                let base = strip_counter_total_suffix(name);
                (base.to_string(), format!("{base}_total"))
            }
            MetricType::Gauge | MetricType::Histogram => (name.to_string(), name.to_string()),
        };
        Ok(Self {
            openmetrics_name,
            sample_name,
            help: help.to_string(),
            metric_type,
            variable_labels: variable_labels.iter().map(|s| (*s).to_string()).collect(),
            const_labels: const_labels.to_vec(),
        })
    }

    #[must_use]
    pub fn openmetrics_name(&self) -> &str {
        &self.openmetrics_name
    }
    #[must_use]
    pub fn sample_name(&self) -> &str {
        &self.sample_name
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
    pub fn variable_labels(&self) -> &[String] {
        &self.variable_labels
    }
    #[must_use]
    pub fn const_labels(&self) -> &[(String, String)] {
        &self.const_labels
    }

    pub(crate) fn prefixed_names(&self, prefix: Option<&str>) -> (String, String) {
        match prefix {
            Some(p) if !p.is_empty() => {
                (format!("{p}_{}", self.openmetrics_name), format!("{p}_{}", self.sample_name))
            }
            _ => (self.openmetrics_name.clone(), self.sample_name.clone()),
        }
    }
}

/// Options for constructing counters and gauges.
#[derive(Debug, Clone)]
pub struct Opts {
    name: String,
    help: String,
    const_labels: Vec<(String, String)>,
}

impl Opts {
    #[must_use]
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self { name: name.into(), help: help.into(), const_labels: Vec::new() }
    }
    #[must_use]
    pub fn const_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.const_labels.push((key.into(), value.into()));
        self
    }
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    #[must_use]
    pub fn help(&self) -> &str {
        &self.help
    }
    #[must_use]
    pub fn const_labels(&self) -> &[(String, String)] {
        &self.const_labels
    }
}

/// Options for constructing histograms.
#[derive(Debug, Clone)]
pub struct HistogramOpts {
    opts: Opts,
    buckets: Vec<f64>,
}

impl HistogramOpts {
    #[must_use]
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Self {
        Self { opts: Opts::new(name, help), buckets: DEFAULT_BUCKETS.to_vec() }
    }
    #[must_use]
    pub fn buckets(mut self, buckets: Vec<f64>) -> Self {
        self.buckets = buckets;
        self
    }
    #[must_use]
    pub fn const_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.opts = self.opts.const_label(key, value);
        self
    }
    #[must_use]
    pub fn name(&self) -> &str {
        self.opts.name()
    }
    #[must_use]
    pub fn help(&self) -> &str {
        self.opts.help()
    }
    #[must_use]
    pub fn get_buckets(&self) -> &[f64] {
        &self.buckets
    }
    #[must_use]
    pub fn const_labels(&self) -> &[(String, String)] {
        self.opts.const_labels()
    }
}

pub(crate) fn is_valid_metric_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_valid_label_name(label: &str) -> bool {
    let mut bytes = label.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if label.starts_with("__") {
        return false;
    }
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_labels(
    metric: &str,
    const_labels: &[(String, String)],
    variable_labels: &[&str],
    forbid_le: bool,
) -> Result<(), MetricsError> {
    let mut seen = HashSet::with_capacity(const_labels.len() + variable_labels.len());
    for label in const_labels.iter().map(|(k, _)| k.as_str()).chain(variable_labels.iter().copied())
    {
        if !is_valid_label_name(label) || (forbid_le && label == "le") {
            return Err(MetricsError::InvalidLabelName {
                metric: metric.to_string(),
                label: label.to_string(),
            });
        }
        if !seen.insert(label) {
            return Err(MetricsError::DuplicateLabelName {
                metric: metric.to_string(),
                label: label.to_string(),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_buckets(buckets: &[f64]) -> Result<Vec<f64>, MetricsError> {
    let mut finite = Vec::with_capacity(buckets.len());
    let mut prev: Option<f64> = None;
    for &bound in buckets {
        if bound.is_nan() || bound == f64::NEG_INFINITY {
            return Err(MetricsError::InvalidBuckets {
                reason: "bucket bound must not be NaN or -Inf".to_string(),
            });
        }
        if bound == f64::INFINITY {
            continue;
        }
        if prev.is_some_and(|p| bound <= p) {
            return Err(MetricsError::InvalidBuckets {
                reason: format!("bucket bounds must be strictly increasing at {bound}"),
            });
        }
        prev = Some(bound);
        finite.push(bound);
    }
    Ok(finite)
}
