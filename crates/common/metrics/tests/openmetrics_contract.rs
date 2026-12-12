use std::thread;

use common_metrics::{
    strip_counter_total_suffix, Counter, CounterVec, Gauge, GaugeVec, Histogram, HistogramOpts,
    HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Metric, MetricType,
    MetricsError, Opts, Registry, OPENMETRICS_CONTENT_TYPE,
};

#[test]
fn openmetrics_content_type_and_empty_eof() {
    assert_eq!(
        OPENMETRICS_CONTENT_TYPE,
        "application/openmetrics-text; version=1.0.0; charset=utf-8"
    );
    assert_eq!(Registry::new().encode().unwrap(), "# EOF\n");
}

#[test]
fn strip_counter_total_suffix_rules() {
    assert_eq!(strip_counter_total_suffix("rvc_attestations_total"), "rvc_attestations");
    assert_eq!(strip_counter_total_suffix("rvc_attestations"), "rvc_attestations");
    assert_eq!(strip_counter_total_suffix("rvc_foo_total_total"), "rvc_foo_total");
    assert_eq!(strip_counter_total_suffix("total_events"), "total_events");
    assert_eq!(strip_counter_total_suffix("_total"), "_total");
}

#[test]
fn counter_total_stripping_idempotency_and_double_suffix() {
    let reg = Registry::new();
    let c1: Counter = IntCounter::new("rvc_attestations_total", "Attestations submitted").unwrap();
    let c2 = IntCounter::new("rvc_slot_ticks", "Slot ticks").unwrap();
    let c3 = IntCounter::new("rvc_double_total_total", "Double suffix").unwrap();
    reg.register(c1.clone()).unwrap();
    reg.register(c2.clone()).unwrap();
    reg.register(c3.clone()).unwrap();

    c1.inc();
    c1.inc_by(4);
    assert_eq!(c1.get(), 5);
    c2.inc_by(3);
    c3.inc();

    let text = reg.encode().unwrap();
    assert!(text.contains("# HELP rvc_attestations Attestations submitted.\n"), "{text}");
    assert!(text.contains("# TYPE rvc_attestations counter\n"), "{text}");
    assert!(text.contains("rvc_attestations_total 5\n"), "{text}");
    assert!(!text.contains("rvc_attestations_total_total"), "{text}");
    assert!(text.contains("# HELP rvc_slot_ticks Slot ticks.\n"), "{text}");
    assert!(text.contains("# TYPE rvc_slot_ticks counter\n"), "{text}");
    assert!(text.contains("rvc_slot_ticks_total 3\n"), "{text}");
    assert!(text.contains("# TYPE rvc_double_total counter\n"), "{text}");
    assert!(text.contains("rvc_double_total_total 1\n"), "{text}");
    assert!(text.ends_with("# EOF\n"), "{text}");
}

#[test]
fn duplicate_counter_collision_across_stripped_and_unstripped_names() {
    let reg = Registry::new();
    reg.register(IntCounter::new("rvc_events_total", "Events").unwrap()).unwrap();
    let err = reg.register(IntCounter::new("rvc_events", "Events again").unwrap()).unwrap_err();
    assert_eq!(err, MetricsError::DuplicateMetric { name: "rvc_events".to_string() });
}

#[test]
fn gauges_keep_exact_names_and_support_all_operations() {
    let reg = Registry::new();
    let ig = IntGauge::new("rvc_builder_consecutive_misses", "Consecutive misses").unwrap();
    let fg = Gauge::new("rvc_attesting_enabled_total", "Gauge ending in total").unwrap();
    reg.register(ig.clone()).unwrap();
    reg.register(Box::new(fg.clone())).unwrap();

    ig.set(3);
    ig.inc();
    ig.add(2);
    ig.dec();
    ig.sub(7);
    assert_eq!(ig.get(), -2);

    fg.set(1.5);
    fg.inc();
    fg.add(0.5);
    fg.dec();
    fg.sub(0.25);
    assert!((fg.get() - 1.75).abs() < 1e-12);

    let text = reg.encode().unwrap();
    assert!(text.contains("# TYPE rvc_builder_consecutive_misses gauge\n"), "{text}");
    assert!(text.contains("rvc_builder_consecutive_misses -2\n"), "{text}");
    assert!(text.contains("# TYPE rvc_attesting_enabled_total gauge\n"), "{text}");
    assert!(text.contains("rvc_attesting_enabled_total 1.75\n"), "{text}");
    assert!(text.ends_with("# EOF\n"), "{text}");
}

#[test]
fn histogram_custom_buckets_inf_dedup_and_timer() {
    let reg = Registry::new();
    let hist = Histogram::with_opts(
        HistogramOpts::new("rvc_slashing_import_duration_ms", "Import duration").buckets(vec![
            10.0,
            50.0,
            100.0,
            f64::INFINITY,
        ]),
    )
    .unwrap();
    reg.register(hist.clone()).unwrap();

    assert_eq!(hist.get_sample_count(), 0);
    assert_eq!(hist.get_sample_sum(), 0.0);
    hist.observe(5.0);
    hist.observe(50.0);
    hist.observe(250.0);
    assert_eq!(hist.get_sample_count(), 3);
    assert!((hist.get_sample_sum() - 305.0).abs() < 1e-12);

    let text = reg.encode().unwrap();
    assert!(text.contains("# TYPE rvc_slashing_import_duration_ms histogram\n"), "{text}");
    assert!(text.contains("rvc_slashing_import_duration_ms_sum 305.0\n"), "{text}");
    assert!(text.contains("rvc_slashing_import_duration_ms_count 3\n"), "{text}");
    assert!(text.contains("rvc_slashing_import_duration_ms_bucket{le=\"10.0\"} 1\n"), "{text}");
    assert!(text.contains("rvc_slashing_import_duration_ms_bucket{le=\"50.0\"} 2\n"), "{text}");
    assert!(text.contains("rvc_slashing_import_duration_ms_bucket{le=\"100.0\"} 2\n"), "{text}");
    assert_eq!(text.matches("rvc_slashing_import_duration_ms_bucket{le=\"+Inf\"} 3\n").count(), 1);
    assert!(text.ends_with("# EOF\n"), "{text}");

    let timer_hist = Histogram::with_opts(
        HistogramOpts::new("rvc_timer_seconds", "Timer").buckets(vec![0.01, 1.0]),
    )
    .unwrap();
    {
        let _guard = timer_hist.start_timer();
    }
    assert_eq!(timer_hist.get_sample_count(), 1);
    assert!(timer_hist.start_timer().stop_and_discard() >= 0.0);
    assert_eq!(timer_hist.get_sample_count(), 1);
    assert!(timer_hist.start_timer().stop_and_record() >= 0.0);
    assert_eq!(timer_hist.get_sample_count(), 2);
}

#[test]
fn labelled_families_with_const_labels_remove_reset_and_zero_labels() {
    let reg = Registry::new();
    let cv: CounterVec =
        IntCounterVec::new(Opts::new("rvc_attestations_total", "Attestations"), &["status"])
            .unwrap();
    let igv =
        IntGaugeVec::new(Opts::new("rvc_bn_health_tier", "Tier"), &["endpoint", "pool"]).unwrap();
    let gv = GaugeVec::new(
        Opts::new("rvc_proposer_bn_health_score", "Score").const_label("pool", "proposer"),
        &["endpoint"],
    )
    .unwrap();
    let hv = HistogramVec::new(
        HistogramOpts::new("rvc_proposer_bn_latency_ms", "Latency")
            .buckets(vec![5.0, 25.0])
            .const_label("pool", "proposer"),
        &["endpoint"],
    )
    .unwrap();
    let zero_vec =
        IntCounterVec::new(Opts::new("rvc_orchestrator_missed_slots_total", "Missed"), &[])
            .unwrap();
    let const_unlabelled = IntCounter::with_opts(
        Opts::new("rvc_sse_events_dropped_total", "Dropped").const_label("expected", "true"),
    )
    .unwrap();

    reg.register(cv.clone()).unwrap();
    reg.register(igv.clone()).unwrap();
    reg.register(gv.clone()).unwrap();
    reg.register(hv.clone()).unwrap();
    reg.register(zero_vec.clone()).unwrap();
    assert!(reg.gather().is_empty());
    assert_eq!(reg.encode().unwrap(), "# EOF\n");

    reg.register(const_unlabelled.clone()).unwrap();
    cv.with_label_values(&["success"]).inc();
    cv.with_label_values(&["success"]).inc_by(2);
    cv.with_label_values(&["failed"]).inc();
    assert_eq!(cv.with_label_values(&["success"]).get(), 3);

    igv.with_label_values(&["http://bn1:5052", "main"]).set(1);
    igv.with_label_values(&["http://bn2:5052", "main"]).set(4);
    igv.remove_label_values(&["http://bn2:5052", "main"]).unwrap();

    gv.with_label_values(&["http://bn1:5052"]).set(0.95);
    hv.with_label_values(&["http://bn1:5052"]).observe(12.0);
    assert_eq!(hv.with_label_values(&["http://bn1:5052"]).get_sample_count(), 1);
    zero_vec.with_label_values(&[]).inc();
    const_unlabelled.inc_by(2);

    let text = reg.encode().unwrap();
    assert!(text.contains("# TYPE rvc_attestations counter\n"), "{text}");
    assert!(text.contains("rvc_attestations_total{status=\"success\"} 3\n"), "{text}");
    assert!(text.contains("rvc_attestations_total{status=\"failed\"} 1\n"), "{text}");
    assert!(
        text.contains("rvc_bn_health_tier{endpoint=\"http://bn1:5052\",pool=\"main\"} 1\n"),
        "{text}"
    );
    assert!(!text.contains("http://bn2:5052"), "{text}");
    assert!(
        text.contains(
            "rvc_proposer_bn_health_score{pool=\"proposer\",endpoint=\"http://bn1:5052\"} 0.95\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "rvc_proposer_bn_latency_ms_bucket{pool=\"proposer\",le=\"25.0\",endpoint=\"http://bn1:5052\"} 1\n"
        ),
        "{text}"
    );
    assert!(text.contains("rvc_orchestrator_missed_slots_total 1\n"), "{text}");
    assert!(!text.contains("rvc_orchestrator_missed_slots_total{}"), "{text}");
    assert!(text.contains("rvc_sse_events_dropped_total{expected=\"true\"} 2\n"), "{text}");

    cv.reset();
    assert!(!reg.encode().unwrap().contains("rvc_attestations"));
}

#[test]
fn isolated_registries_prefix_and_multi_registry_composition() {
    let reg_a = Registry::new();
    let reg_b = Registry::with_prefix("ethswarm");

    let ca = IntCounter::new("rvc_requests_total", "Requests A").unwrap();
    let cb = IntCounter::new("rpc_requests_total", "Requests B").unwrap();
    reg_a.register(ca.clone()).unwrap();
    reg_b.register(cb.clone()).unwrap();
    ca.inc_by(7);
    cb.inc_by(2);

    let text_a = reg_a.encode().unwrap();
    let text_b = reg_b.encode().unwrap();
    assert!(text_a.contains("rvc_requests_total 7\n") && !text_a.contains("ethswarm_"));
    assert!(text_b.contains("# TYPE ethswarm_rpc_requests counter\n"));
    assert!(text_b.contains("ethswarm_rpc_requests_total 2\n") && !text_b.contains("rvc_requests"));

    let mut combined = String::new();
    reg_b.encode_registry_into(&mut combined).unwrap();
    reg_a.encode_registry_into(&mut combined).unwrap();
    Registry::encode_eof(&mut combined).unwrap();
    assert!(combined.contains("ethswarm_rpc_requests_total 2\n"));
    assert!(combined.contains("rvc_requests_total 7\n"));
    assert_eq!(combined.matches("# EOF\n").count(), 1);
    assert!(combined.ends_with("# EOF\n"));

    let gathered_b = reg_b.gather();
    assert_eq!(gathered_b.len(), 1);
    assert_eq!(gathered_b[0].openmetrics_name(), "ethswarm_rpc_requests");
    assert_eq!(gathered_b[0].name(), "ethswarm_rpc_requests_total");
}

#[test]
fn gather_exposes_sample_names_labels_values_buckets_and_desc() {
    let reg = Registry::new();
    let counter = IntCounterVec::new(
        Opts::new("rvc_task_exits_total", "Task exits").const_label("svc", "vc"),
        &["task", "outcome"],
    )
    .unwrap();
    let hist = HistogramVec::new(
        HistogramOpts::new("rvc_slot_phase_offset_ms", "Slot phase offset")
            .buckets(vec![5.0, 10.0, 25.0])
            .const_label("unit", "ms"),
        &["phase"],
    )
    .unwrap();

    let desc = counter.desc();
    assert_eq!(desc.openmetrics_name(), "rvc_task_exits");
    assert_eq!(desc.sample_name(), "rvc_task_exits_total");
    assert_eq!(desc.variable_labels(), &["task", "outcome"]);
    assert_eq!(desc.const_labels(), &[("svc".to_string(), "vc".to_string())]);

    reg.register(counter.clone()).unwrap();
    reg.register(hist.clone()).unwrap();
    counter.with_label_values(&["metrics_server", "ok"]).inc_by(2);
    hist.with_label_values(&["block"]).observe(8.0);

    let gathered = reg.gather();
    let c_fam = gathered.iter().find(|f| f.name() == "rvc_task_exits_total").unwrap();
    assert_eq!(c_fam.openmetrics_name(), "rvc_task_exits");
    assert_eq!(c_fam.help(), "Task exits");
    assert_eq!(c_fam.metric_type(), MetricType::Counter);
    assert_eq!(c_fam.get_metric()[0].get_counter().value_u64(), 2);
    assert_eq!(c_fam.get_metric()[0].get_counter().get_value(), 2.0);
    let c_labels: Vec<(&str, &str)> =
        c_fam.get_metric()[0].get_label().iter().map(|l| (l.name(), l.value())).collect();
    assert_eq!(c_labels, vec![("svc", "vc"), ("task", "metrics_server"), ("outcome", "ok")]);

    let h_fam = gathered.iter().find(|f| f.name() == "rvc_slot_phase_offset_ms").unwrap();
    assert_eq!(h_fam.openmetrics_name(), "rvc_slot_phase_offset_ms");
    assert_eq!(h_fam.metric_type(), MetricType::Histogram);
    let sample = &h_fam.get_metric()[0];
    let h_labels: Vec<(&str, &str)> =
        sample.get_label().iter().map(|l| (l.name(), l.value())).collect();
    assert_eq!(h_labels, vec![("unit", "ms"), ("phase", "block")]);
    let h = sample.get_histogram();
    assert_eq!(h.get_sample_count(), 1);
    assert!((h.get_sample_sum() - 8.0).abs() < 1e-12);
    let finite: Vec<f64> =
        h.get_bucket().iter().map(|b| b.upper_bound()).filter(|b| b.is_finite()).collect();
    assert_eq!(finite, vec![5.0, 10.0, 25.0]);
    let cum: Vec<u64> = h.get_bucket().iter().map(|b| b.cumulative_count()).collect();
    assert_eq!(cum, vec![0, 1, 1, 1]);
}

#[test]
fn validation_errors_and_arity_panic() {
    assert_eq!(IntCounter::new("", "empty").unwrap_err(), MetricsError::EmptyName);
    assert!(matches!(
        IntCounterVec::new(Opts::new("dup", "h"), &["a", "a"]).unwrap_err(),
        MetricsError::DuplicateLabelName { .. }
    ));
    assert!(matches!(
        IntCounterVec::new(Opts::new("dup_c", "h").const_label("pool", "m"), &["pool"])
            .unwrap_err(),
        MetricsError::DuplicateLabelName { .. }
    ));
    assert!(matches!(
        HistogramVec::new(HistogramOpts::new("le_bad", "h"), &["le"]).unwrap_err(),
        MetricsError::InvalidLabelName { .. }
    ));
    assert!(matches!(
        Histogram::with_opts(HistogramOpts::new("b_bad", "h").buckets(vec![10.0, 5.0]))
            .unwrap_err(),
        MetricsError::InvalidBuckets { .. }
    ));
    assert!(matches!(
        Histogram::with_opts(HistogramOpts::new("b_nan", "h").buckets(vec![f64::NAN])).unwrap_err(),
        MetricsError::InvalidBuckets { .. }
    ));

    let vec = IntCounterVec::new(Opts::new("arity_total", "h"), &["a", "b"]).unwrap();
    assert_eq!(
        vec.get_metric_with_label_values(&["only_one"]).unwrap_err(),
        MetricsError::LabelArityMismatch {
            metric: "arity_total".to_string(),
            expected: 2,
            actual: 1,
        }
    );
}

#[test]
#[should_panic(expected = "label value count must match label names")]
fn with_label_values_panics_on_arity_mismatch() {
    let vec = IntCounterVec::new(Opts::new("panic_arity_total", "h"), &["a", "b"]).unwrap();
    let _ = vec.with_label_values(&["only_one"]);
}

#[test]
fn concurrent_updates_across_cloned_handles_and_registries() {
    let reg = Registry::new();
    let counter =
        IntCounterVec::new(Opts::new("concurrent_ops_total", "Concurrent"), &["worker"]).unwrap();
    reg.register(counter.clone()).unwrap();

    let handles: Vec<_> = (0..4)
        .map(|id| {
            let counter = counter.clone();
            thread::spawn(move || {
                let label = format!("w{id}");
                for _ in 0..250 {
                    counter.with_label_values(&[label.as_str()]).inc();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let gathered = reg.clone().gather();
    let total: u64 = gathered[0].get_metric().iter().map(|s| s.get_counter().value_u64()).sum();
    assert_eq!(total, 1_000);
}

#[test]
fn duplicate_sample_name_and_histogram_suffix_collisions_rejected() {
    let reg = Registry::new();
    reg.register(IntCounter::new("rvc_jobs_total", "Jobs").unwrap()).unwrap();
    assert_eq!(
        reg.register(IntGauge::new("rvc_jobs_total", "Colliding gauge").unwrap()).unwrap_err(),
        MetricsError::DuplicateMetric { name: "rvc_jobs_total".to_string() }
    );

    let reg2 = Registry::new();
    reg2.register(IntGauge::new("rvc_items_total", "Items gauge").unwrap()).unwrap();
    assert_eq!(
        reg2.register(IntCounter::new("rvc_items", "Colliding counter").unwrap()).unwrap_err(),
        MetricsError::DuplicateMetric { name: "rvc_items_total".to_string() }
    );
    assert_eq!(
        reg2.register(IntCounter::new("rvc_items_total", "Colliding counter").unwrap())
            .unwrap_err(),
        MetricsError::DuplicateMetric { name: "rvc_items_total".to_string() }
    );

    let reg3 = Registry::new();
    reg3.register(Histogram::with_opts(HistogramOpts::new("rvc_lat", "Latency")).unwrap()).unwrap();
    for suffix in ["rvc_lat_sum", "rvc_lat_count", "rvc_lat_bucket"] {
        assert_eq!(
            reg3.register(IntGauge::new(suffix, "Colliding gauge").unwrap()).unwrap_err(),
            MetricsError::DuplicateMetric { name: suffix.to_string() },
            "gauge {suffix} must collide with histogram rvc_lat"
        );
        assert_eq!(
            reg3.register(IntCounter::new(suffix, "Colliding counter").unwrap()).unwrap_err(),
            MetricsError::DuplicateMetric { name: suffix.to_string() },
            "counter {suffix} must collide with histogram rvc_lat"
        );
    }

    let reg4 = Registry::new();
    reg4.register(IntGauge::new("rvc_dur_count", "Pre-existing count gauge").unwrap()).unwrap();
    assert_eq!(
        reg4.register(Histogram::with_opts(HistogramOpts::new("rvc_dur", "Duration")).unwrap())
            .unwrap_err(),
        MetricsError::DuplicateMetric { name: "rvc_dur_count".to_string() }
    );
    // Failed registration must not pollute reserved names: rvc_dur_sum stays free.
    reg4.register(IntGauge::new("rvc_dur_sum", "Still free").unwrap()).unwrap();

    let reg5 = Registry::with_prefix("svc");
    reg5.register(Histogram::with_opts(HistogramOpts::new("rpc", "RPC")).unwrap()).unwrap();
    assert_eq!(
        reg5.register(IntGauge::new("rpc_bucket", "Colliding prefixed gauge").unwrap())
            .unwrap_err(),
        MetricsError::DuplicateMetric { name: "svc_rpc_bucket".to_string() }
    );
}

#[test]
fn metric_and_label_name_validation_and_help_newline_rejection() {
    for valid_metric in ["a", "_leading", ":colon:name_0", "rvc_ok_total"] {
        assert!(
            IntGauge::new(valid_metric, "ok").is_ok(),
            "metric name {valid_metric:?} should be valid"
        );
    }
    for invalid_metric in ["1starts_with_digit", "has-dash", "has space", "has.dot", "a\nb", "λ_m"]
    {
        assert_eq!(
            IntGauge::new(invalid_metric, "bad").unwrap_err(),
            MetricsError::InvalidMetricName { name: invalid_metric.to_string() },
            "metric name {invalid_metric:?} must be rejected"
        );
    }
    let bad_prefix_reg = Registry::with_prefix("bad-prefix");
    assert_eq!(
        bad_prefix_reg.register(IntGauge::new("ok_metric", "ok").unwrap()).unwrap_err(),
        MetricsError::InvalidMetricName { name: "bad-prefix_ok_metric".to_string() }
    );

    for valid_label in ["_single", "status_2", "le"] {
        assert!(
            IntCounterVec::new(Opts::new("valid_lbl_total", "ok"), &[valid_label]).is_ok(),
            "label name {valid_label:?} should be valid on counter"
        );
    }
    for invalid_label in ["", "__", "__name__", "1digit", "has:colon", "has-dash", "has space", "λ"]
    {
        assert_eq!(
            IntCounterVec::new(Opts::new("bad_lbl_total", "ok"), &[invalid_label]).unwrap_err(),
            MetricsError::InvalidLabelName {
                metric: "bad_lbl_total".to_string(),
                label: invalid_label.to_string(),
            },
            "variable label {invalid_label:?} must be rejected"
        );
        assert_eq!(
            IntCounter::with_opts(
                Opts::new("bad_clbl_total", "ok").const_label(invalid_label, "v")
            )
            .unwrap_err(),
            MetricsError::InvalidLabelName {
                metric: "bad_clbl_total".to_string(),
                label: invalid_label.to_string(),
            },
            "const label {invalid_label:?} must be rejected"
        );
    }

    // HELP text must never allow raw newlines (\n or \r) to inject OpenMetrics lines.
    for bad_help in ["line1\n# TYPE spoof gauge", "line1\r# TYPE spoof gauge", "a\r\nb"] {
        assert_eq!(
            IntCounter::new("help_newline_total", bad_help).unwrap_err(),
            MetricsError::InvalidHelp { metric: "help_newline_total".to_string() },
            "HELP {bad_help:?} must be rejected"
        );
        assert_eq!(
            IntGauge::new("help_newline_gauge", bad_help).unwrap_err(),
            MetricsError::InvalidHelp { metric: "help_newline_gauge".to_string() },
            "HELP {bad_help:?} must be rejected"
        );
        assert_eq!(
            Histogram::with_opts(HistogramOpts::new("help_newline_hist", bad_help)).unwrap_err(),
            MetricsError::InvalidHelp { metric: "help_newline_hist".to_string() },
            "HELP {bad_help:?} must be rejected"
        );
    }
}
