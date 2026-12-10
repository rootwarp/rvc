//! Block-proposal Prometheus families (ARCH-6h).

use std::sync::LazyLock;

use metrics::{define_int_counter, define_int_counter_vec, IntCounter, IntCounterVec};

/// `outcome` label values for [`RVC_PROPOSALS_TOTAL`].
pub mod proposal_outcome {
    /// Self-build envelope finished after the injected payload deadline.
    pub const ENVELOPE_LATE: &str = "envelope_late";
    /// Propose+publish completed without error.
    pub const SUCCESS: &str = "success";
    /// Propose+publish returned an error or the outer timeout fired.
    pub const FAILED: &str = "failed";
    /// Children force-registered at process init so scrapes see them at zero.
    pub const ALL: &[&str] = &[ENVELOPE_LATE, SUCCESS, FAILED];
}

/// Proposal outcomes (`success`, `failed`, and self-build `envelope_late`).
pub static RVC_PROPOSALS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_proposals_total",
        "Block proposal outcomes by result (success, failed, envelope_late)",
        &["outcome"],
    )
});

/// Pre-Gloas proposals published as `SignedBlockContents`.
///
/// Label `fork` is the consensus version (`deneb`, `electra`, `fulu`). One
/// increment per successful JSON or SSZ publish. Blinded blocks and Gloas do not increment.
pub static RVC_BLOB_SIDECARS_PUBLISHED_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_blob_sidecars_published_total",
        "Pre-Gloas block proposals published as SignedBlockContents with kzg_proofs and blobs",
        &["fork"],
    )
});

/// Produced blocks skipped because the selection mode does not allow that shape.
///
/// `mode` is the mode the proposal used (`builder-only`, `execution-only`,
/// `max-profit`, `builder-always`). `configured_mode` is the validator's mode.
/// They differ when a tripped breaker or `builder_proposals = false` makes
/// max-profit or builder-always execution-only. `shape` is `unblinded`,
/// `blinded`, `self-build`, or `external-bid`. One increment per rejected
/// candidate, before signing.
pub static RVC_BLOCK_SHAPE_REJECTIONS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    define_int_counter_vec(
        "rvc_block_shape_rejections_total",
        "Produced blocks rejected because the selection mode does not allow that shape",
        &["mode", "configured_mode", "shape"],
    )
});

/// `(mode, configured_mode)` pairs a proposal can use. Each mode as itself,
/// and max-profit or builder-always made execution-only.
const SHAPE_REJECTION_MODES: [(&str, &str); 6] = [
    ("builder-only", "builder-only"),
    ("execution-only", "execution-only"),
    ("max-profit", "max-profit"),
    ("builder-always", "builder-always"),
    ("execution-only", "max-profit"),
    ("execution-only", "builder-always"),
];

/// Blocks signed even though the readable fee recipient did not match.
///
/// The same name is defined in `bn-manager`. Registration is idempotent, so
/// whichever crate initializes first owns the help text. Both use this wording.
pub static RVC_PRODUCE_FEE_RECIPIENT_PENALTY_TOTAL: LazyLock<IntCounter> = LazyLock::new(|| {
    define_int_counter(
        "rvc_produce_block_fee_recipient_penalty_total",
        "Blocks signed despite a readable fee-recipient mismatch",
    )
});

/// Force-register the family and labeled children so scrapes see them before any attempt.
pub fn init() {
    LazyLock::force(&RVC_PROPOSALS_TOTAL);
    for outcome in proposal_outcome::ALL {
        let _ = RVC_PROPOSALS_TOTAL.with_label_values(&[*outcome]);
    }
    LazyLock::force(&RVC_BLOB_SIDECARS_PUBLISHED_TOTAL);
    LazyLock::force(&RVC_PRODUCE_FEE_RECIPIENT_PENALTY_TOTAL);
    LazyLock::force(&RVC_BLOCK_SHAPE_REJECTIONS_TOTAL);
    for (mode, configured) in SHAPE_REJECTION_MODES {
        for shape in ["unblinded", "blinded", "self-build", "external-bid"] {
            let _ = RVC_BLOCK_SHAPE_REJECTIONS_TOTAL.with_label_values(&[mode, configured, shape]);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    #[test]
    fn init_twice_does_not_panic() {
        super::init();
        super::init();
    }

    #[test]
    fn init_registers_success_failed_and_envelope_late_children() {
        super::init();
        let gathered = metrics::REGISTRY.gather();
        let family = gathered
            .iter()
            .find(|m| m.name() == "rvc_proposals_total")
            .expect("rvc_proposals_total must be gatherable after init");
        let outcomes: BTreeSet<&str> = family
            .get_metric()
            .iter()
            .filter_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == "outcome")
                    .map(|label| label.value())
            })
            .collect();
        assert!(
            outcomes.contains(super::proposal_outcome::SUCCESS),
            "success child must be force-registered at init, got {outcomes:?}"
        );
        assert!(
            outcomes.contains(super::proposal_outcome::FAILED),
            "failed child must be force-registered at init, got {outcomes:?}"
        );
        assert!(
            outcomes.contains(super::proposal_outcome::ENVELOPE_LATE),
            "envelope_late child must be force-registered at init, got {outcomes:?}"
        );
    }

    #[test]
    fn init_registers_every_mode_and_shape_rejection_child() {
        super::init();
        let gathered = metrics::REGISTRY.gather();
        let family = gathered
            .iter()
            .find(|m| m.name() == "rvc_block_shape_rejections_total")
            .expect("rvc_block_shape_rejections_total must be gatherable after init");
        let mut children = BTreeSet::new();
        for metric in family.get_metric() {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == name)
                    .map(|label| label.value())
                    .unwrap_or_else(|| panic!("{name} label"))
            };
            children.insert((label("mode"), label("configured_mode"), label("shape")));
        }
        assert_eq!(children.len(), 24, "{children:?}");
        assert!(children.contains(&("builder-only", "builder-only", "unblinded")), "{children:?}");
        assert!(
            children.contains(&("execution-only", "execution-only", "external-bid")),
            "{children:?}"
        );
        assert!(children.contains(&("max-profit", "max-profit", "self-build")), "{children:?}");
        assert!(
            children.contains(&("builder-always", "builder-always", "blinded")),
            "{children:?}"
        );
        assert!(children.contains(&("execution-only", "max-profit", "blinded")), "{children:?}");
        assert!(
            children.contains(&("execution-only", "builder-always", "external-bid")),
            "{children:?}"
        );
    }
}
