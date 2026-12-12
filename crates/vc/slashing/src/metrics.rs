//! Slashing-protection metric families, registered on the registry of the caller.

use common_metrics::{
    Histogram, HistogramOpts, IntCounter, IntCounterVec, MetricsError, Opts, Registry,
};

/// `type` label values for `rvc_slashing_db_prune_total`.
pub mod prune_type {
    pub const ATTESTATION: &str = "attestation";
    pub const BLOCK: &str = "block";
}

/// `kind` label values for `rvc_slashing_reconcile_total`.
pub mod reconcile_kind {
    pub const ATTESTATION: &str = "attestation";
    pub const BLOCK: &str = "block";
}

/// `outcome` label values for `rvc_slashing_reconcile_total`.
pub mod reconcile_outcome {
    pub const DELETED: &str = "deleted";
    pub const NOT_APPLICABLE: &str = "not_applicable";
    pub const FAILED: &str = "failed";
}

/// Buckets for interchange-import timing, in milliseconds.
const IMPORT_TIMING_BUCKETS_MS: [f64; 10] =
    [10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0];

/// Handles to the slashing-protection families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`SlashingDb`](crate::SlashingDb) that reports there. A clone shares the
/// same series.
///
/// ```
/// use common_metrics::Registry;
/// use rvc_slashing::SlashingMetrics;
///
/// let registry = Registry::new();
/// let metrics = SlashingMetrics::register(&registry)?;
/// assert!(SlashingMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct SlashingMetrics {
    /// Rows that prune deleted. Label `type` is a [`prune_type`] value.
    pub db_prune: IntCounterVec,
    /// Attestation source watermarks prune actually raised.
    ///
    /// One increment per pubkey whose stored source floor strictly increased
    /// (including a floor that was absent). An equal or higher existing floor is
    /// not a raise and does not increment.
    pub prune_source_bound_raised: IntCounter,
    /// Compensating-delete outcomes for a reserved slashing history row.
    ///
    /// Labels: `kind` is a [`reconcile_kind`] value, `outcome` is a
    /// [`reconcile_outcome`] value.
    pub reconcile: IntCounterVec,
    /// Interchange rows dropped on import (`WHERE NOT EXISTS` changed 0 rows).
    ///
    /// One increment per dropped attestation or block. The parsed maxima still
    /// raise the watermark; there is no audit table.
    pub import_conflicts: IntCounter,
    /// Synthetic floors written by interchange export.
    ///
    /// One increment per synthesised attestation or block record. A failed export
    /// (unrepresentable floor) increments nothing.
    pub export_synthetic_records: IntCounter,
    /// Members drained by one group-commit batch.
    ///
    /// `drain_batch` observes the drained length once per non-empty drain.
    /// Mean batch size is `sample_sum / sample_count`. Empty drains are not
    /// observed. This does not change reserve, commit, watermark, or PRAGMA
    /// behaviour.
    pub group_commit_batch_size: Histogram,
    /// Whole `SlashingDb::import` call, in milliseconds.
    ///
    /// One sample per call, including a rejection before the connection is taken.
    /// The format-version check and the genesis-validators-root check are included.
    pub import_duration_ms: Histogram,
    /// Time an interchange import waited before it was admitted, in milliseconds.
    ///
    /// One sample per deferred import. The sample is the single-flight mutex queue
    /// plus the sleep until the free window, and it is not the connection hold.
    /// An import that is admitted without waiting records nothing here. The
    /// keymanager adapter of `rvc` writes it, not this crate.
    pub import_deferred_ms: Histogram,
    /// `conn.lock()` through `COMMIT` inside `SlashingDb::import`, in milliseconds.
    ///
    /// The format-version check, the genesis-validators-root check, and numeric
    /// field parsing are not included. A rollback after the lock is taken still
    /// records one sample. An import rejected before the lock records nothing here.
    pub import_conn_hold_ms: Histogram,
}

impl SlashingMetrics {
    /// Registers the slashing-protection families on `registry`.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let counter = |opts: Opts| {
            let family = IntCounter::with_opts(opts)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let counter_vec = |opts: Opts, labels: &[&str]| {
            let family = IntCounterVec::new(opts, labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        let histogram = |opts: HistogramOpts, buckets: &[f64]| {
            let family = Histogram::with_opts(opts.buckets(buckets.to_vec()))?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        Ok(Self {
            db_prune: counter_vec(
                Opts::new(
                    "rvc_slashing_db_prune_total",
                    "Total number of slashing DB records pruned",
                ),
                &["type"],
            )?,
            prune_source_bound_raised: counter(Opts::new(
                "rvc_slashing_prune_source_bound_raised_total",
                "Total attestation source watermarks raised by slashing DB prune",
            ))?,
            reconcile: counter_vec(
                Opts::new(
                    "rvc_slashing_reconcile_total",
                    "Total slashing reserve compensating-delete outcomes",
                ),
                &["kind", "outcome"],
            )?,
            import_conflicts: counter(Opts::new(
                "rvc_slashing_import_conflicts_total",
                "Total interchange import rows dropped because a conflicting record already existed",
            ))?,
            export_synthetic_records: counter(Opts::new(
                "rvc_slashing_export_synthetic_records_total",
                "Total synthetic attestation and block floors written by slashing interchange export",
            ))?,
            group_commit_batch_size: histogram(
                HistogramOpts::new(
                    "rvc_slashing_group_commit_batch_size",
                    "Number of reserves drained into one slashing group-commit batch",
                ),
                &[1.0, 2.0, 4.0, 8.0, 16.0, 25.0, 32.0, 50.0, 64.0, 128.0],
            )?,
            import_duration_ms: histogram(
                HistogramOpts::new(
                    "rvc_slashing_import_duration_ms",
                    "Milliseconds spent in one slashing interchange import call",
                ),
                &IMPORT_TIMING_BUCKETS_MS,
            )?,
            import_deferred_ms: histogram(
                HistogramOpts::new(
                    "rvc_slashing_import_deferred_ms",
                    "Milliseconds an interchange import waited for the single-flight mutex and a free slot window",
                ),
                &[
                    10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
                    12000.0, 24000.0,
                ],
            )?,
            import_conn_hold_ms: histogram(
                HistogramOpts::new(
                    "rvc_slashing_import_conn_hold_ms",
                    "Milliseconds from taking the slashing DB connection through COMMIT during an interchange import",
                ),
                &IMPORT_TIMING_BUCKETS_MS,
            )?,
        })
    }

    /// Handles on a registry of their own, for a test.
    ///
    /// No scrape reaches that registry, so a library build does not have this
    /// constructor.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_test() -> Self {
        Self::register(&Registry::new())
            .unwrap_or_else(|e| panic!("a new registry refused a slashing family: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(sample name, help, labels)` of each counter, then `(name, help,
    /// buckets)` of each histogram, as the process-global statics declared them.
    const COUNTERS: [(&str, &str, &[&str]); 5] = [
        ("rvc_slashing_db_prune_total", "Total number of slashing DB records pruned", &["type"]),
        (
            "rvc_slashing_prune_source_bound_raised_total",
            "Total attestation source watermarks raised by slashing DB prune",
            &[],
        ),
        (
            "rvc_slashing_reconcile_total",
            "Total slashing reserve compensating-delete outcomes",
            &["kind", "outcome"],
        ),
        (
            "rvc_slashing_import_conflicts_total",
            "Total interchange import rows dropped because a conflicting record already existed",
            &[],
        ),
        (
            "rvc_slashing_export_synthetic_records_total",
            "Total synthetic attestation and block floors written by slashing interchange export",
            &[],
        ),
    ];
    const HISTOGRAMS: [(&str, &str, &[f64]); 4] = [
        (
            "rvc_slashing_group_commit_batch_size",
            "Number of reserves drained into one slashing group-commit batch",
            &[1.0, 2.0, 4.0, 8.0, 16.0, 25.0, 32.0, 50.0, 64.0, 128.0],
        ),
        (
            "rvc_slashing_import_duration_ms",
            "Milliseconds spent in one slashing interchange import call",
            &[10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0],
        ),
        (
            "rvc_slashing_import_deferred_ms",
            "Milliseconds an interchange import waited for the single-flight mutex and a free slot window",
            &[
                10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 12000.0,
                24000.0,
            ],
        ),
        (
            "rvc_slashing_import_conn_hold_ms",
            "Milliseconds from taking the slashing DB connection through COMMIT during an interchange import",
            &[10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0],
        ),
    ];

    /// The histograms and the counters without a label exist before the first
    /// write, with zero samples (RR2-12).
    #[test]
    fn register_exposes_the_pinned_names_help_labels_and_buckets() {
        let registry = Registry::new();
        let metrics = SlashingMetrics::register(&registry).expect("register");
        metrics.db_prune.with_label_values(&[prune_type::BLOCK]).inc();
        metrics
            .reconcile
            .with_label_values(&[reconcile_kind::BLOCK, reconcile_outcome::DELETED])
            .inc();

        let families = registry.gather();
        assert_eq!(families.len(), COUNTERS.len() + HISTOGRAMS.len());
        let family = |name: &str| {
            families.iter().find(|f| f.name() == name).unwrap_or_else(|| panic!("{name} missing"))
        };
        for (name, help, labels) in COUNTERS {
            let family = family(name);
            assert_eq!(family.help(), help, "{name} help");
            let sample = &family.get_metric()[0];
            let names: Vec<&str> = sample.get_label().iter().map(|label| label.name()).collect();
            assert_eq!(names, labels, "{name} labels");
            let expected = u64::from(!labels.is_empty());
            assert_eq!(sample.get_counter().value_u64(), expected, "{name} value");
        }
        for (name, help, buckets) in HISTOGRAMS {
            let family = family(name);
            assert_eq!(family.help(), help, "{name} help");
            assert_eq!(family.get_metric().len(), 1, "{name} has no labels");
            let histogram = family.get_metric()[0].get_histogram();
            assert_eq!(histogram.get_sample_count(), 0, "{name} starts with no sample");
            let bounds: Vec<f64> = histogram
                .get_bucket()
                .iter()
                .map(|bucket| bucket.upper_bound())
                .filter(|bound| bound.is_finite())
                .collect();
            assert_eq!(bounds, buckets, "{name} buckets");
        }
    }

    /// Prune, import, export, reserve and reconcile on one database move each
    /// family of its registry, and no family of another registry.
    #[test]
    fn a_database_reports_only_on_its_own_registry() {
        const PUBKEY: &str = "0x93247f2209abcacf57b75a51dafae777f9dd38bc7053d1af526f220a7489a6d3a2753e5f3e8b1cfe39b56f43611df74a";
        let gvr = [0x22; 32];
        let (own, other) = (Registry::new(), Registry::new());
        let idle = SlashingMetrics::register(&other).expect("register");
        let untouched = other.encode().expect("encode");
        let dir = tempfile::tempdir().expect("tempdir");
        let metrics = SlashingMetrics::register(&own).expect("register");
        let open = |name: &str, metrics| {
            crate::SlashingDb::open_with_create_info(dir.path().join(name), metrics)
                .expect("open")
                .0
        };
        let (db, _idle_db) = (open("own.db", metrics.clone()), open("other.db", idle));

        db.seed_attestation(PUBKEY, 5, 10, None, &gvr).expect("seed");
        db.seed_block(PUBKEY, 3, None, &gvr).expect("seed");
        db.set_attestation_watermark(PUBKEY, 1, 11).expect("watermark");
        db.set_block_watermark(PUBKEY, 4).expect("watermark");
        db.prune_below_watermarks().expect("prune");
        let file = db.export(&gvr).expect("export");
        db.import(&file, &gvr).expect("import");
        db.import(&file, &gvr).expect("the second import drops both rows");
        let reservation = db.reserve_block(PUBKEY, 9, None, &gvr).expect("reserve");
        assert!(matches!(db.reconcile_unsigned(&reservation), crate::ReconcileOutcome::Deleted));

        let pruned = |kind| metrics.db_prune.with_label_values(&[kind]).get();
        assert_eq!((pruned(prune_type::BLOCK), pruned(prune_type::ATTESTATION)), (1, 1));
        assert_eq!(metrics.prune_source_bound_raised.get(), 1);
        assert_eq!(metrics.export_synthetic_records.get(), 2);
        assert_eq!(metrics.import_conflicts.get(), 2);
        assert_eq!(metrics.import_duration_ms.get_sample_count(), 2);
        assert_eq!(metrics.import_conn_hold_ms.get_sample_count(), 2);
        assert_eq!(metrics.group_commit_batch_size.get_sample_count(), 1);
        let deleted = [reconcile_kind::BLOCK, reconcile_outcome::DELETED];
        assert_eq!(metrics.reconcile.with_label_values(&deleted).get(), 1);
        assert_eq!(other.encode().expect("encode"), untouched);
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        SlashingMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            SlashingMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_slashing_db_prune"
        ));
    }
}
