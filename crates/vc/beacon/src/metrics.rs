//! Beacon-client metric families, registered on the registry of the caller.

use common_metrics::{IntGaugeVec, MetricsError, Opts, Registry};

/// Handles to the beacon-client families of one [`Registry`].
///
/// The crate holds no process-global metric state. The owner of a registry
/// calls [`Self::register`] once and gives the handles to each
/// [`BeaconClient`](crate::BeaconClient) that reports there. A clone shares the
/// same gauges.
///
/// ```
/// use beacon::BeaconMetrics;
/// use common_metrics::Registry;
///
/// let registry = Registry::new();
/// let metrics = BeaconMetrics::register(&registry)?;
/// assert!(BeaconMetrics::register(&registry).is_err(), "one registration per registry");
/// # drop(metrics);
/// # Ok::<(), common_metrics::MetricsError>(())
/// ```
#[derive(Debug, Clone)]
pub struct BeaconMetrics {
    bn_capability_state: IntGaugeVec,
}

impl BeaconMetrics {
    /// Registers the beacon-client families on `registry`.
    ///
    /// # Errors
    /// [`MetricsError::DuplicateMetric`] when `registry` already holds one of
    /// the families. Clone the first handles to share them.
    pub fn register(registry: &Registry) -> Result<Self, MetricsError> {
        let bn_capability_state = IntGaugeVec::new(
            Opts::new(
                "rvc_bn_capability_state",
                "Whether a beacon node can serve a capability (1=capable, 0=incapable)",
            ),
            &["endpoint", "capability"],
        )?;
        registry.register(bn_capability_state.clone())?;
        Ok(Self { bn_capability_state })
    }

    /// Per-node capability state (1=capable, 0=incapable).
    ///
    /// Labels: `endpoint` ([`endpoint_label`](crate::endpoint_label)) and
    /// `capability`. The beacon-node manager also writes this family, and a
    /// registry accepts a family once, thus the manager takes this handle.
    pub fn bn_capability_state(&self) -> &IntGaugeVec {
        &self.bn_capability_state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_exposes_the_pinned_names_help_and_labels() {
        let registry = Registry::new();
        let metrics = BeaconMetrics::register(&registry).expect("register");
        metrics
            .bn_capability_state()
            .with_label_values(&["http://bn:5052", "aggregate_attestation_v2"])
            .set(1);

        assert_eq!(
            registry.encode().expect("encode"),
            "# HELP rvc_bn_capability_state Whether a beacon node can serve a capability \
             (1=capable, 0=incapable).\n\
             # TYPE rvc_bn_capability_state gauge\n\
             rvc_bn_capability_state{endpoint=\"http://bn:5052\",\
             capability=\"aggregate_attestation_v2\"} 1\n\
             # EOF\n"
        );
    }

    #[test]
    fn register_rejects_a_second_registration_on_one_registry() {
        let registry = Registry::new();
        BeaconMetrics::register(&registry).expect("first registration");
        assert!(matches!(
            BeaconMetrics::register(&registry),
            Err(MetricsError::DuplicateMetric { name }) if name == "rvc_bn_capability_state"
        ));
    }
}
