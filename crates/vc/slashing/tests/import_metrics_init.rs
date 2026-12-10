//! The import histograms before any import.
//!
//! The histograms are process-global, and a "zero samples" check is true only
//! in a process that did not import. This binary has no other test, so the
//! check has its own process under `cargo test` and under nextest. Do not add
//! a test that imports here: `tests/metric_lock_gate.rs` fails on it.

const IMPORT_MS_BUCKETS: [f64; 10] =
    [10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0];

/// RR2-12: both import histograms exist at init, with the stated buckets, and
/// a scrape before any import sees zero samples.
#[test]
fn import_histograms_are_registered_at_init_with_stated_buckets() {
    rvc_slashing::metrics::init();
    let gathered = metrics::REGISTRY.gather();
    for name in ["rvc_slashing_import_duration_ms", "rvc_slashing_import_conn_hold_ms"] {
        let family = gathered.iter().find(|metric| metric.name() == name).unwrap_or_else(|| {
            panic!("{name} must be registered at init");
        });
        assert_eq!(family.get_metric().len(), 1, "{name} has no labels");
        let histogram = family.get_metric()[0].get_histogram();
        assert_eq!(histogram.get_sample_count(), 0, "{name} scrape sees zero before any import");
        let bounds: Vec<f64> = histogram
            .get_bucket()
            .iter()
            .map(|bucket| bucket.upper_bound())
            .filter(|bound| bound.is_finite())
            .collect();
        assert_eq!(bounds, IMPORT_MS_BUCKETS, "{name} buckets");
    }
}
