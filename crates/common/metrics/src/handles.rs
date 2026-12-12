//! Typed metric handles and labelled family wrappers backed by `prometheus-client`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use prometheus_client::encoding::{
    EncodeGaugeValue, EncodeLabelKey, EncodeLabelSet, EncodeLabelValue, EncodeMetric,
    LabelSetEncoder, MetricEncoder, NoLabelSet,
};
use prometheus_client::metrics::counter::Counter as PcCounter;
use prometheus_client::metrics::gauge::{Atomic as PcGaugeAtomic, Gauge as PcGauge};
use prometheus_client::metrics::MetricType as PcMetricType;

use crate::registry::{
    HistogramBucket, HistogramSample, LabelPair, MetricSample, SampleValue, SealedMetric,
};
use crate::{validate_buckets, HistogramOpts, MetricDesc, MetricType, MetricsError, Opts};

struct LabelPairs<'a> {
    names: &'a [String],
    values: &'a [String],
}

impl EncodeLabelSet for LabelPairs<'_> {
    fn encode(&self, encoder: &mut LabelSetEncoder) -> Result<(), fmt::Error> {
        for (name, value) in self.names.iter().zip(self.values.iter()) {
            let mut label_encoder = encoder.encode_label();
            let mut key_encoder = label_encoder.encode_label_key()?;
            EncodeLabelKey::encode(&name.as_str(), &mut key_encoder)?;
            let mut value_encoder = key_encoder.encode_label_value()?;
            EncodeLabelValue::encode(&value.as_str(), &mut value_encoder)?;
            value_encoder.finish()?;
        }
        Ok(())
    }
}

fn const_label_pairs(desc: &MetricDesc) -> Vec<LabelPair> {
    desc.const_labels().iter().map(|(k, v)| LabelPair::new(k.clone(), v.clone())).collect()
}

pub(crate) trait ChildSample:
    EncodeMetric + Send + Sync + fmt::Debug + Clone + 'static
{
    fn desc_ref(&self) -> &MetricDesc;
    fn sample_value(&self) -> SampleValue;
    fn pc_metric_type() -> PcMetricType;
}

macro_rules! impl_single_sealed {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SealedMetric for $ty {
                fn desc(&self) -> &MetricDesc {
                    self.desc_ref()
                }
                fn register_on(&self, registry: &mut prometheus_client::registry::Registry) {
                    registry.register(
                        self.desc_ref().openmetrics_name(),
                        self.desc_ref().help(),
                        self.clone(),
                    );
                }
                fn gather_samples(&self) -> Vec<MetricSample> {
                    vec![MetricSample::new(const_label_pairs(self.desc_ref()), self.sample_value())]
                }
            }
        )+
    };
}

impl_single_sealed!(IntCounter, Histogram);

impl<N, A> SealedMetric for GenericGauge<N, A>
where
    N: GaugeNumber,
    A: PcGaugeAtomic<N> + Send + Sync + fmt::Debug + 'static,
{
    fn desc(&self) -> &MetricDesc {
        self.desc_ref()
    }
    fn register_on(&self, registry: &mut prometheus_client::registry::Registry) {
        registry.register(self.desc_ref().openmetrics_name(), self.desc_ref().help(), self.clone());
    }
    fn gather_samples(&self) -> Vec<MetricSample> {
        vec![MetricSample::new(const_label_pairs(self.desc_ref()), self.sample_value())]
    }
}

/// Labelled metric family mapping ordered label value slices to child handles `M`.
///
/// Entries are stored in a `BTreeMap` for deterministic encoding order, and zero-label families
/// encode directly without emitting empty `{}` braces.
pub struct MetricVec<M> {
    desc: MetricDesc,
    entries: Arc<RwLock<BTreeMap<Vec<String>, M>>>,
    make_child: Arc<dyn Fn() -> M + Send + Sync>,
}

impl<M: fmt::Debug> fmt::Debug for MetricVec<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricVec")
            .field("desc", &self.desc)
            .field("entries", &self.entries)
            .finish()
    }
}

impl<M> Clone for MetricVec<M> {
    fn clone(&self) -> Self {
        Self {
            desc: self.desc.clone(),
            entries: Arc::clone(&self.entries),
            make_child: Arc::clone(&self.make_child),
        }
    }
}

impl<M: Clone> MetricVec<M> {
    fn from_factory<F: Fn() -> M + Send + Sync + 'static>(desc: MetricDesc, make_child: F) -> Self {
        Self {
            desc,
            entries: Arc::new(RwLock::new(BTreeMap::new())),
            make_child: Arc::new(make_child),
        }
    }

    fn check_arity(&self, vals: &[&str]) -> Result<(), MetricsError> {
        let expected = self.desc.variable_labels().len();
        if vals.len() != expected {
            return Err(MetricsError::LabelArityMismatch {
                metric: self.desc.sample_name().to_string(),
                expected,
                actual: vals.len(),
            });
        }
        Ok(())
    }

    /// Returns the child handle for `vals`, creating it if absent.
    ///
    /// # Panics
    /// Panics if `vals.len()` does not match the family's declared label count.
    #[must_use]
    pub fn with_label_values(&self, vals: &[&str]) -> M {
        self.get_metric_with_label_values(vals).expect("label value count must match label names")
    }

    /// Fallible version of [`Self::with_label_values`].
    pub fn get_metric_with_label_values(&self, vals: &[&str]) -> Result<M, MetricsError> {
        self.check_arity(vals)?;
        let key: Vec<String> = vals.iter().map(|s| (*s).to_string()).collect();
        if let Some(existing) = self.entries.read().unwrap_or_else(|e| e.into_inner()).get(&key) {
            return Ok(existing.clone());
        }
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        Ok(guard.entry(key).or_insert_with(&*self.make_child).clone())
    }

    /// Removes the child series for `vals`, if present.
    pub fn remove_label_values(&self, vals: &[&str]) -> Result<(), MetricsError> {
        self.check_arity(vals)?;
        let key: Vec<String> = vals.iter().map(|s| (*s).to_string()).collect();
        self.entries.write().unwrap_or_else(|e| e.into_inner()).remove(&key);
        Ok(())
    }

    /// Removes all child series from this family.
    pub fn reset(&self) {
        self.entries.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl<M: ChildSample> EncodeMetric for MetricVec<M> {
    fn encode(&self, mut encoder: MetricEncoder) -> Result<(), fmt::Error> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        let label_names = self.desc.variable_labels();
        if label_names.is_empty() {
            return guard.values().next().map_or(Ok(()), |m| m.encode(encoder));
        }
        for (vals, metric) in guard.iter() {
            let pairs = LabelPairs { names: label_names, values: vals };
            let child_encoder = encoder.encode_family(&pairs)?;
            metric.encode(child_encoder)?;
        }
        Ok(())
    }
    fn metric_type(&self) -> PcMetricType {
        M::pc_metric_type()
    }
    fn is_empty(&self) -> bool {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).is_empty()
    }
}

impl<M: ChildSample> SealedMetric for MetricVec<M> {
    fn desc(&self) -> &MetricDesc {
        &self.desc
    }
    fn register_on(&self, registry: &mut prometheus_client::registry::Registry) {
        registry.register(self.desc.openmetrics_name(), self.desc.help(), self.clone());
    }
    fn gather_samples(&self) -> Vec<MetricSample> {
        let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .map(|(vals, metric)| {
                let mut labels = const_label_pairs(&self.desc);
                for (k, v) in self.desc.variable_labels().iter().zip(vals.iter()) {
                    labels.push(LabelPair::new(k.clone(), v.clone()));
                }
                MetricSample::new(labels, metric.sample_value())
            })
            .collect()
    }
}

/// Integer (`u64`) counter handle.
#[derive(Debug, Clone)]
pub struct IntCounter {
    desc: MetricDesc,
    inner: PcCounter<u64, AtomicU64>,
}

/// Alias for [`IntCounter`].
pub type Counter = IntCounter;
/// Labelled family of [`IntCounter`] handles.
pub type IntCounterVec = MetricVec<IntCounter>;
/// Alias for [`IntCounterVec`].
pub type CounterVec = IntCounterVec;

impl IntCounter {
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Result<Self, MetricsError> {
        Self::with_opts(Opts::new(name, help))
    }
    pub fn with_opts(opts: Opts) -> Result<Self, MetricsError> {
        let desc = MetricDesc::new(
            opts.name(),
            opts.help(),
            MetricType::Counter,
            &[],
            opts.const_labels(),
        )?;
        Ok(Self { desc, inner: PcCounter::default() })
    }
    pub fn inc(&self) {
        self.inner.inc();
    }
    pub fn inc_by(&self, v: u64) {
        self.inner.inc_by(v);
    }
    #[must_use]
    pub fn get(&self) -> u64 {
        self.inner.get()
    }
}

impl IntCounterVec {
    pub fn new(opts: Opts, label_names: &[&str]) -> Result<Self, MetricsError> {
        let desc = MetricDesc::new(
            opts.name(),
            opts.help(),
            MetricType::Counter,
            label_names,
            opts.const_labels(),
        )?;
        let child_desc = desc.clone();
        Ok(Self::from_factory(desc, move || IntCounter {
            desc: child_desc.clone(),
            inner: PcCounter::default(),
        }))
    }
}

impl EncodeMetric for IntCounter {
    fn encode(&self, encoder: MetricEncoder) -> Result<(), fmt::Error> {
        self.inner.encode(encoder)
    }
    fn metric_type(&self) -> PcMetricType {
        PcMetricType::Counter
    }
}

impl ChildSample for IntCounter {
    fn desc_ref(&self) -> &MetricDesc {
        &self.desc
    }
    fn sample_value(&self) -> SampleValue {
        SampleValue::Counter(self.get())
    }
    fn pc_metric_type() -> PcMetricType {
        PcMetricType::Counter
    }
}

#[doc(hidden)]
pub trait GaugeNumber: Copy + EncodeGaugeValue + Send + Sync + fmt::Debug + 'static {
    fn as_f64(self) -> f64;
}
impl GaugeNumber for i64 {
    fn as_f64(self) -> f64 {
        self as f64
    }
}
impl GaugeNumber for f64 {
    fn as_f64(self) -> f64 {
        self
    }
}

/// Atomic gauge handle generic over its value type `N` and atomic storage `A`.
#[derive(Debug)]
pub struct GenericGauge<N, A> {
    desc: MetricDesc,
    inner: PcGauge<N, A>,
}

impl<N, A> Clone for GenericGauge<N, A> {
    fn clone(&self) -> Self {
        Self { desc: self.desc.clone(), inner: self.inner.clone() }
    }
}

/// Signed integer (`i64`) gauge handle.
pub type IntGauge = GenericGauge<i64, AtomicI64>;
/// Labelled family of [`IntGauge`] handles.
pub type IntGaugeVec = MetricVec<IntGauge>;
/// Floating-point (`f64`) gauge handle.
pub type Gauge = GenericGauge<f64, AtomicU64>;
/// Labelled family of [`Gauge`] handles.
pub type GaugeVec = MetricVec<Gauge>;

impl<N, A> GenericGauge<N, A>
where
    N: GaugeNumber,
    A: PcGaugeAtomic<N> + Default + Send + Sync + fmt::Debug + 'static,
{
    pub fn new(name: impl Into<String>, help: impl Into<String>) -> Result<Self, MetricsError> {
        Self::with_opts(Opts::new(name, help))
    }
    pub fn with_opts(opts: Opts) -> Result<Self, MetricsError> {
        let desc =
            MetricDesc::new(opts.name(), opts.help(), MetricType::Gauge, &[], opts.const_labels())?;
        Ok(Self { desc, inner: PcGauge::default() })
    }
    pub fn inc(&self) {
        self.inner.inc();
    }
    pub fn dec(&self) {
        self.inner.dec();
    }
    pub fn add(&self, v: N) {
        self.inner.inc_by(v);
    }
    pub fn inc_by(&self, v: N) {
        self.inner.inc_by(v);
    }
    pub fn sub(&self, v: N) {
        self.inner.dec_by(v);
    }
    pub fn dec_by(&self, v: N) {
        self.inner.dec_by(v);
    }
    pub fn set(&self, v: N) {
        self.inner.set(v);
    }
    #[must_use]
    pub fn get(&self) -> N {
        self.inner.get()
    }
}

impl<N, A> MetricVec<GenericGauge<N, A>>
where
    N: GaugeNumber,
    A: PcGaugeAtomic<N> + Default + Send + Sync + fmt::Debug + 'static,
{
    pub fn new(opts: Opts, label_names: &[&str]) -> Result<Self, MetricsError> {
        let desc = MetricDesc::new(
            opts.name(),
            opts.help(),
            MetricType::Gauge,
            label_names,
            opts.const_labels(),
        )?;
        let child_desc = desc.clone();
        Ok(Self::from_factory(desc, move || GenericGauge {
            desc: child_desc.clone(),
            inner: PcGauge::default(),
        }))
    }
}

impl<N, A> EncodeMetric for GenericGauge<N, A>
where
    N: GaugeNumber,
    A: PcGaugeAtomic<N> + Send + Sync + fmt::Debug + 'static,
{
    fn encode(&self, encoder: MetricEncoder) -> Result<(), fmt::Error> {
        self.inner.encode(encoder)
    }
    fn metric_type(&self) -> PcMetricType {
        PcMetricType::Gauge
    }
}

impl<N, A> ChildSample for GenericGauge<N, A>
where
    N: GaugeNumber,
    A: PcGaugeAtomic<N> + Send + Sync + fmt::Debug + 'static,
{
    fn desc_ref(&self) -> &MetricDesc {
        &self.desc
    }
    fn sample_value(&self) -> SampleValue {
        SampleValue::Gauge(self.inner.get().as_f64())
    }
    fn pc_metric_type() -> PcMetricType {
        PcMetricType::Gauge
    }
}

#[derive(Debug)]
struct HistogramState {
    sum: f64,
    count: u64,
    buckets: Vec<(f64, u64)>,
}

impl HistogramState {
    fn new(finite_buckets: &[f64]) -> Self {
        let mut buckets: Vec<(f64, u64)> = finite_buckets.iter().map(|&b| (b, 0)).collect();
        buckets.push((f64::INFINITY, 0));
        Self { sum: 0.0, count: 0, buckets }
    }

    fn observe(&mut self, v: f64) {
        self.sum += v;
        self.count += 1;
        let bucket = if v.is_nan() {
            self.buckets.last_mut()
        } else {
            self.buckets.iter_mut().find(|(upper, _)| *upper >= v)
        };
        if let Some((_, count)) = bucket {
            *count += 1;
        }
    }

    fn snapshot(&self) -> HistogramSample {
        let mut cumulative = 0u64;
        let buckets = self
            .buckets
            .iter()
            .map(|&(upper, count)| {
                cumulative += count;
                HistogramBucket::new(upper, cumulative)
            })
            .collect();
        HistogramSample::new(self.count, self.sum, buckets)
    }
}

/// Classic bucketed histogram handle.
#[derive(Debug, Clone)]
pub struct Histogram {
    desc: MetricDesc,
    state: Arc<Mutex<HistogramState>>,
}

/// Labelled family of [`Histogram`] handles.
pub type HistogramVec = MetricVec<Histogram>;

impl Histogram {
    pub fn with_opts(opts: HistogramOpts) -> Result<Self, MetricsError> {
        let desc = MetricDesc::new(
            opts.name(),
            opts.help(),
            MetricType::Histogram,
            &[],
            opts.const_labels(),
        )?;
        let finite = validate_buckets(opts.get_buckets())?;
        Ok(Self { desc, state: Arc::new(Mutex::new(HistogramState::new(&finite))) })
    }
    pub fn observe(&self, v: f64) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).observe(v);
    }
    #[must_use]
    pub fn start_timer(&self) -> HistogramTimer {
        HistogramTimer { histogram: self.clone(), start: Instant::now(), recorded: false }
    }
    #[must_use]
    pub fn get_sample_count(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).count
    }
    #[must_use]
    pub fn get_sample_sum(&self) -> f64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).sum
    }
}

impl HistogramVec {
    pub fn new(opts: HistogramOpts, label_names: &[&str]) -> Result<Self, MetricsError> {
        let desc = MetricDesc::new(
            opts.name(),
            opts.help(),
            MetricType::Histogram,
            label_names,
            opts.const_labels(),
        )?;
        let finite = validate_buckets(opts.get_buckets())?;
        let child_desc = desc.clone();
        Ok(Self::from_factory(desc, move || Histogram {
            desc: child_desc.clone(),
            state: Arc::new(Mutex::new(HistogramState::new(&finite))),
        }))
    }
}

impl EncodeMetric for Histogram {
    fn encode(&self, mut encoder: MetricEncoder) -> Result<(), fmt::Error> {
        let (sum, count, buckets) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.sum, guard.count, guard.buckets.clone())
        };
        encoder.encode_histogram::<NoLabelSet>(sum, count, &buckets, None)
    }
    fn metric_type(&self) -> PcMetricType {
        PcMetricType::Histogram
    }
}

impl ChildSample for Histogram {
    fn desc_ref(&self) -> &MetricDesc {
        &self.desc
    }
    fn sample_value(&self) -> SampleValue {
        SampleValue::Histogram(self.state.lock().unwrap_or_else(|e| e.into_inner()).snapshot())
    }
    fn pc_metric_type() -> PcMetricType {
        PcMetricType::Histogram
    }
}

/// Guard returned by [`Histogram::start_timer`] that observes elapsed seconds on drop.
#[derive(Debug)]
pub struct HistogramTimer {
    histogram: Histogram,
    start: Instant,
    recorded: bool,
}

impl HistogramTimer {
    pub fn observe_duration(self) {
        let _ = self.stop_and_record();
    }
    pub fn stop_and_record(mut self) -> f64 {
        let elapsed = self.start.elapsed().as_secs_f64();
        self.histogram.observe(elapsed);
        self.recorded = true;
        elapsed
    }
    pub fn stop_and_discard(mut self) -> f64 {
        let elapsed = self.start.elapsed().as_secs_f64();
        self.recorded = true;
        elapsed
    }
}

impl Drop for HistogramTimer {
    fn drop(&mut self) {
        if !self.recorded {
            self.histogram.observe(self.start.elapsed().as_secs_f64());
        }
    }
}
