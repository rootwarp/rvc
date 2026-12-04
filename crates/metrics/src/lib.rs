//! Prometheus metrics for the validator client.
//!
//! [`REGISTRY`] is the global registry. An owner crate declares a family with a
//! `define_*` function, or with [`register_metric`]. [`serve_metrics_on`] serves
//! the registry and the health endpoints.

pub mod definitions;
pub mod server;

pub use server::{new_health_status, serve_metrics_on, HealthStatus, SharedHealthStatus};

use std::any::Any;
use std::collections::HashMap;
use std::sync::Mutex;

use lazy_static::lazy_static;
use prometheus::core::{Collector, Desc};
pub use prometheus::{
    Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry,
};

lazy_static! {
    /// Global prometheus metrics registry.
    pub static ref REGISTRY: Registry = Registry::new();
    static ref HANDLES: Mutex<HashMap<String, Box<dyn Any + Send + Sync>>> =
        Mutex::new(HashMap::new());
}

fn handles() -> std::sync::MutexGuard<'static, HashMap<String, Box<dyn Any + Send + Sync>>> {
    HANDLES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Register `metric` under `name`, or return the previously registered handle.
///
/// Owner crates declare domain metrics against [`REGISTRY`] through this helper
/// so a second declaration of the same family (or a second `init`) does not panic.
///
/// # Panics
/// When the stored metric has a different type, help text, label names or
/// constant labels. The check does not compare histogram buckets.
pub fn register_metric<M>(name: &str, metric: M) -> M
where
    M: Clone + Collector + Any + Send + Sync + 'static,
{
    let mut map = handles();
    if let Some(existing) = map.get(name) {
        let stored = existing
            .downcast_ref::<M>()
            .unwrap_or_else(|| panic!("metric {name} already registered with a different type"));
        let (old, new) = (describe(stored), describe(&metric));
        assert!(
            old == new,
            "metric {name} already registered with a different description: stored {old}, new {new}"
        );
        return stored.clone();
    }
    if let Err(e) = REGISTRY.register(Box::new(metric.clone())) {
        panic!("Failed to register {name}: {e}");
    }
    map.insert(name.to_string(), Box::new(metric.clone()));
    metric
}

/// The help text, the label names and the constant labels of `metric`.
fn describe(metric: &impl Collector) -> String {
    let render = |desc: &Desc| {
        let consts: Vec<_> =
            desc.const_label_pairs.iter().map(|pair| (pair.name(), pair.value())).collect();
        format!("(help {:?}, labels {:?}, constants {consts:?})", desc.help, desc.variable_labels)
    };
    metric.desc().into_iter().map(render).collect()
}

fn opts_with_consts(name: &str, help: &str, const_labels: &[(&str, &str)]) -> Opts {
    let mut opts = Opts::new(name, help);
    for (k, v) in const_labels {
        opts = opts.const_label((*k).to_string(), (*v).to_string());
    }
    opts
}

/// Idempotent `IntCounter` constructor bound to [`REGISTRY`].
pub fn define_int_counter(name: &str, help: &str) -> IntCounter {
    let counter = IntCounter::with_opts(Opts::new(name, help))
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, counter)
}

/// Idempotent `IntCounter` with constant labels.
pub fn define_int_counter_with_const_labels(
    name: &str,
    help: &str,
    const_labels: &[(&str, &str)],
) -> IntCounter {
    let counter = IntCounter::with_opts(opts_with_consts(name, help, const_labels))
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, counter)
}

/// Idempotent `IntCounterVec` constructor bound to [`REGISTRY`].
pub fn define_int_counter_vec(name: &str, help: &str, labels: &[&str]) -> IntCounterVec {
    let counter = IntCounterVec::new(Opts::new(name, help), labels)
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, counter)
}

/// Idempotent `IntGauge` constructor bound to [`REGISTRY`].
pub fn define_int_gauge(name: &str, help: &str) -> IntGauge {
    let gauge =
        IntGauge::new(name, help).unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, gauge)
}

/// Idempotent `IntGaugeVec` constructor bound to [`REGISTRY`].
pub fn define_int_gauge_vec(name: &str, help: &str, labels: &[&str]) -> IntGaugeVec {
    let gauge = IntGaugeVec::new(Opts::new(name, help), labels)
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, gauge)
}

/// Idempotent `Gauge` constructor bound to [`REGISTRY`].
pub fn define_gauge(name: &str, help: &str) -> Gauge {
    let gauge = Gauge::with_opts(Opts::new(name, help))
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, gauge)
}

/// Idempotent `GaugeVec` constructor bound to [`REGISTRY`].
pub fn define_gauge_vec(
    name: &str,
    help: &str,
    labels: &[&str],
    const_labels: &[(&str, &str)],
) -> GaugeVec {
    let gauge = GaugeVec::new(opts_with_consts(name, help, const_labels), labels)
        .unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, gauge)
}

/// Idempotent `HistogramVec` constructor bound to [`REGISTRY`].
pub fn define_histogram_vec(
    name: &str,
    help: &str,
    labels: &[&str],
    buckets: &[f64],
    const_labels: &[(&str, &str)],
) -> HistogramVec {
    let mut hopts = HistogramOpts::new(name, help).buckets(buckets.to_vec());
    for (k, v) in const_labels {
        hopts = hopts.const_label((*k).to_string(), (*v).to_string());
    }
    let histogram =
        HistogramVec::new(hopts, labels).unwrap_or_else(|e| panic!("Failed to create {name}: {e}"));
    register_metric(name, histogram)
}

#[cfg(test)]
mod tests {
    use std::panic::catch_unwind;

    use super::*;

    /// The panic message of `register_again`, or an empty string when it does not panic.
    fn panic_message(register_again: fn()) -> String {
        catch_unwind(register_again)
            .err()
            .and_then(|payload| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default()
    }

    #[test]
    fn register_metric_panics_on_a_different_help_string() {
        define_int_counter("conflict_help_total", "stored help");
        let message = panic_message(|| {
            define_int_counter("conflict_help_total", "new help");
        });
        assert!(
            ["conflict_help_total", "stored help", "new help"].iter().all(|s| message.contains(s)),
            "The panic must name the family and both help strings, got {message:?}"
        );
    }

    #[test]
    fn register_metric_panics_on_a_different_label_set() {
        define_int_counter_vec("conflict_label_total", "help", &["status"]);
        let message = panic_message(|| {
            define_int_counter_vec("conflict_label_total", "help", &["reason"]);
        });
        assert!(
            ["conflict_label_total", "status", "reason"].iter().all(|s| message.contains(s)),
            "The panic must name the family and both label sets, got {message:?}"
        );
    }

    #[test]
    fn register_metric_panics_on_a_different_constant_label() {
        define_gauge_vec("conflict_const_label", "help", &["endpoint"], &[("pool", "main")]);
        let message = panic_message(|| {
            define_gauge_vec("conflict_const_label", "help", &["endpoint"], &[("pool", "other")]);
        });
        assert!(
            ["conflict_const_label", "main", "other"].iter().all(|s| message.contains(s)),
            "The panic must name the family and both constant labels, got {message:?}"
        );
    }

    #[test]
    fn register_metric_returns_the_stored_handle_for_the_same_description() {
        let first = define_int_counter_vec("same_description_total", "help", &["status"]);
        let second = define_int_counter_vec("same_description_total", "help", &["status"]);
        first.with_label_values(&["success"]).inc();
        assert_eq!(second.with_label_values(&["success"]).get(), 1);
    }
}
