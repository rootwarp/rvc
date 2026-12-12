//! Duty-tracker metric families, registered on the registry of the caller.

use common_metrics::{IntCounterVec, MetricsError, Opts, Registry};

/// Handles to the duty-tracker families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`DutyTracker`](crate::DutyTracker) that reports there. A clone shares the
/// same counters.
///
/// ```
/// use common_metrics::Registry;
/// use rvc_duty_tracker::DutyTrackerMetrics;
///
/// let registry = Registry::new();
/// let metrics = DutyTrackerMetrics::register(&registry)?;
/// assert!(DutyTrackerMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct DutyTrackerMetrics {
    /// Attester duty fetches.
    pub(crate) duties_fetched: IntCounterVec,
    /// PTC duty fetches (issue 4.6).
    pub(crate) ptc_duties_fetched: IntCounterVec,
    /// Duties dropped at the cache because a numeric field did not parse or is
    /// out of range (`committee_length` outside `1..=MAX_VALIDATORS_PER_COMMITTEE`).
    ///
    /// Label `field` is the wire name (`slot`, `committee_index`, `validator_index`,
    /// `committee_length`, `validator_committee_index`). One increment is one duty.
    /// The rest of that epoch stays cached.
    pub(crate) duty_rejected: IntCounterVec,
}

impl DutyTrackerMetrics {
    /// Registers the duty-tracker families on `registry`.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let counter_vec = |opts: Opts, labels: &[&str]| {
            let family = IntCounterVec::new(opts, labels)?;
            registry.register(family.clone())?;
            Ok::<_, MetricsError>(family)
        };
        Ok(Self {
            duties_fetched: counter_vec(
                Opts::new("rvc_duties_fetched_total", "Total number of duty fetch operations"),
                &[],
            )?,
            ptc_duties_fetched: counter_vec(
                Opts::new(
                    "rvc_ptc_duties_fetched_total",
                    "Total number of PTC duty fetch operations",
                ),
                &[],
            )?,
            duty_rejected: counter_vec(
                Opts::new(
                    "rvc_duty_rejected_total",
                    "Duties rejected at the cache because a numeric field did not parse or is out of range",
                ),
                &["field"],
            )?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_exposes_the_pinned_names_help_and_labels() {
        let registry = Registry::new();
        let metrics = DutyTrackerMetrics::register(&registry).expect("register");
        metrics.duties_fetched.with_label_values(&[] as &[&str]).inc();
        metrics.ptc_duties_fetched.with_label_values(&[] as &[&str]).inc();
        metrics.duty_rejected.with_label_values(&["slot"]).inc();

        assert_eq!(
            registry.encode().expect("encode"),
            "# HELP rvc_duties_fetched Total number of duty fetch operations.\n\
             # TYPE rvc_duties_fetched counter\n\
             rvc_duties_fetched_total 1\n\
             # HELP rvc_ptc_duties_fetched Total number of PTC duty fetch operations.\n\
             # TYPE rvc_ptc_duties_fetched counter\n\
             rvc_ptc_duties_fetched_total 1\n\
             # HELP rvc_duty_rejected Duties rejected at the cache because a numeric field did \
             not parse or is out of range.\n\
             # TYPE rvc_duty_rejected counter\n\
             rvc_duty_rejected_total{field=\"slot\"} 1\n\
             # EOF\n"
        );
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        DutyTrackerMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            DutyTrackerMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_duties_fetched"
        ));
    }
}
