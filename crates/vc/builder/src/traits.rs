//! Narrow traits for the builder registration / prepare-proposer path.
//!
//! `BuilderService` depends only on these surfaces so unit tests can stub the
//! beacon methods and sign methods instead of the full BN / signer traits.

use std::sync::Arc;

use async_trait::async_trait;
use bn_manager::{
    BeaconError, BeaconNodeClient, BuilderPreferencesEntry, ProposerPreparation,
    SignedValidatorRegistration, SubmitBuilderPreferencesResult,
};
use crypto::{PublicKey, Signature};
use eth_types::{
    BuilderRequestAuth, ForkSchedule, ProposerPreferences, Root, SignedProposerPreferences,
    ValidatorRegistrationV1,
};
use signer::{BeaconAdmission, SignerError, ValidatorSigner};

/// Beacon methods used by [`crate::BuilderService`].
#[async_trait]
pub trait BuilderBeaconClient: Send + Sync {
    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError>;

    async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError>;

    async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError>;

    async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError>;

    /// Admission scope for preferences and builder-request auth.
    ///
    /// No admitted node is [`BeaconError::NoAdmittedNode`]. A test double that
    /// should still sign overrides this with [`BeaconAdmission::unbound`].
    fn beacon_admission(&self) -> Result<BeaconAdmission, BeaconError> {
        Err(BeaconError::NoAdmittedNode)
    }
}

/// Production bridge: full BN trait object satisfies the narrow builder surface.
///
/// Targets the narrow trait only (no other impls), so this is coherence-safe.
#[async_trait]
impl BuilderBeaconClient for Arc<dyn BeaconNodeClient> {
    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError> {
        (**self).register_validators(registrations).await
    }

    async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError> {
        (**self).prepare_beacon_proposer(preparations).await
    }

    async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError> {
        (**self).submit_proposer_preferences(preferences).await
    }

    async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
        (**self).submit_builder_preferences(entries).await
    }

    fn beacon_admission(&self) -> Result<BeaconAdmission, BeaconError> {
        let fence = BeaconNodeClient::duty_fence(&**self)?;
        BeaconAdmission::from_generations(fence.generations()).ok_or(BeaconError::NoAdmittedNode)
    }
}

/// Signer methods used by [`crate::BuilderService`] for builder registrations
/// and Gloas proposer-preferences broadcasts.
///
/// Returns [`crypto::Signature`]; convert with [`Signature::to_bytes`] at the
/// eth_types / beacon wire boundary only (RF4-12).
///
/// `Send + Sync` so `Arc<dyn RegistrationSigner>` / production bridges work
/// with Send futures (matches [`ValidatorSigner`]).
#[async_trait]
pub trait RegistrationSigner: Send + Sync {
    async fn sign_builder_registration(
        &self,
        registration: &ValidatorRegistrationV1,
        pubkey: &PublicKey,
        fork_version: [u8; 4],
    ) -> Result<Signature, SignerError>;

    async fn sign_proposer_preferences(
        &self,
        prefs: &ProposerPreferences,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError>;

    async fn sign_builder_request_auth(
        &self,
        auth: &BuilderRequestAuth,
        pubkey: &PublicKey,
        genesis_fork_version: [u8; 4],
    ) -> Result<Signature, SignerError>;
}

/// Production bridge: full signer trait object satisfies the registration surface.
#[async_trait]
impl RegistrationSigner for Arc<dyn ValidatorSigner> {
    async fn sign_builder_registration(
        &self,
        registration: &ValidatorRegistrationV1,
        pubkey: &PublicKey,
        fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        (**self).sign_builder_registration(registration, pubkey, fork_version).await
    }

    async fn sign_proposer_preferences(
        &self,
        prefs: &ProposerPreferences,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        (**self)
            .sign_proposer_preferences(prefs, pubkey, fork_schedule, genesis_validators_root)
            .await
    }

    async fn sign_builder_request_auth(
        &self,
        auth: &BuilderRequestAuth,
        pubkey: &PublicKey,
        genesis_fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        (**self).sign_builder_request_auth(auth, pubkey, genesis_fork_version).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use bn_manager::MockBeaconNodeClient;

    use super::*;

    fn bridge(mock: MockBeaconNodeClient) -> Arc<dyn BeaconNodeClient> {
        Arc::new(mock)
    }

    /// A beacon client that keeps the trait default of `beacon_admission`.
    struct DefaultAdmission;

    #[async_trait]
    impl BuilderBeaconClient for DefaultAdmission {
        async fn register_validators(
            &self,
            _registrations: &[SignedValidatorRegistration],
        ) -> Result<(), BeaconError> {
            Ok(())
        }

        async fn prepare_beacon_proposer(
            &self,
            _preparations: &[ProposerPreparation],
        ) -> Result<(), BeaconError> {
            Ok(())
        }

        async fn submit_proposer_preferences(
            &self,
            _preferences: &[SignedProposerPreferences],
        ) -> Result<(), BeaconError> {
            Ok(())
        }

        async fn submit_builder_preferences(
            &self,
            _entries: &[BuilderPreferencesEntry],
        ) -> Result<SubmitBuilderPreferencesResult, BeaconError> {
            Err(BeaconError::NoAdmittedNode)
        }
    }

    /// #751 (mutant R2): a beacon client that does not override
    /// `beacon_admission` gets no admission. An unbound default would sign
    /// preferences with no admitted node.
    #[test]
    fn the_default_beacon_admission_is_no_admitted_node() {
        let admission = DefaultAdmission.beacon_admission();
        assert!(
            matches!(admission, Err(BeaconError::NoAdmittedNode)),
            "The trait default must be NoAdmittedNode: {admission:?}"
        );
    }

    /// #751 (mutant R3): an open duty fence has no generation to watch. The
    /// bridge must give `NoAdmittedNode`, not an admission that never
    /// revokes.
    #[test]
    fn the_bridge_maps_an_open_fence_to_no_admitted_node() {
        let open = bridge(MockBeaconNodeClient::new());
        assert!(
            BeaconNodeClient::duty_fence(&*open).is_ok_and(|fence| fence.generation().is_none()),
            "The untracked mock must give an open fence."
        );

        let admission = BuilderBeaconClient::beacon_admission(&open);

        assert!(
            matches!(admission, Err(BeaconError::NoAdmittedNode)),
            "An open fence must give NoAdmittedNode: {admission:?}"
        );
    }

    /// #751 (mutant N15): the bridge admission watches the generation of the
    /// duty fence. It holds until a revocation moves that generation.
    #[test]
    fn the_bridge_admission_stops_holding_after_a_revocation() {
        let mock = MockBeaconNodeClient::new();
        let generation = mock.track_admission();
        let tracked = bridge(mock);

        let admission =
            BuilderBeaconClient::beacon_admission(&tracked).expect("A tracked fence must admit.");
        assert!(admission.holds(), "The admission must hold before the revocation.");
        generation.fetch_add(1, Ordering::Release);

        assert!(!admission.holds(), "The admission must not hold after the revocation.");
        let later = BuilderBeaconClient::beacon_admission(&tracked).expect("still tracked");
        assert!(later.holds(), "A new admission takes the new generation.");
    }

    /// #765 (P3-6): the bridge admission watches every generation of the duty
    /// fence, not only the first one.
    #[test]
    fn the_bridge_admission_watches_every_generation_of_the_fence() {
        let (main, proposer) = (MockBeaconNodeClient::new(), MockBeaconNodeClient::new());
        let _first = main.track_admission();
        let second = proposer.track_admission();
        let fence = BeaconNodeClient::duty_fence(&main)
            .expect("main fence")
            .and_fence(BeaconNodeClient::duty_fence(&proposer).expect("proposer fence"));
        let mock = MockBeaconNodeClient::new();
        mock.serve_duty_fence(fence);
        let bridged = bridge(mock);

        let admission =
            BuilderBeaconClient::beacon_admission(&bridged).expect("a fenced admission");
        assert!(admission.holds());
        second.fetch_add(1, Ordering::Release);

        assert!(!admission.holds(), "a move of the second generation must drop the admission");
    }

    /// #751: a duty fence error goes to the caller unchanged.
    #[test]
    fn the_bridge_passes_a_duty_fence_error_through() {
        let mock = MockBeaconNodeClient::new();
        let _generation = mock.track_admission();
        mock.fail_duty_fence("fence read failed");
        let failing = bridge(mock);

        let admission = BuilderBeaconClient::beacon_admission(&failing);

        assert!(
            matches!(&admission, Err(BeaconError::HttpError(message)) if message == "fence read failed"),
            "A fence error must reach the caller unchanged: {admission:?}"
        );
    }
}
