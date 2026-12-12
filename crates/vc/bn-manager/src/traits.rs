use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

pub use beacon::ShapeConstraint;
use beacon::{
    AttestationDataResponse, AttesterDutiesResponse, BeaconCommitteeSubscription, BeaconError,
    BlockHeaderSummary, BlockRootResponse, BuilderConfig, BuilderPreferencesEntry,
    ConfigSpecResponse, GenesisResponse, PayloadAttestationDataResponse, ProduceBlockResponse,
    ProposerDutiesResponse, ProposerPreparation, PtcDutiesResponse, RankedBlock,
    SignedContributionAndProof, StateForkResponse, SubmitAttestationResult,
    SubmitBuilderPreferencesResult, SyncCommitteeContributionResponse, SyncCommitteeDutiesResponse,
    SyncCommitteeMessage, SyncCommitteeSubscription, SyncingResponse, ValidatorLivenessResponse,
    ValidatorsResponse, VersionedAggregateAttestation, VersionedAttestation,
    VersionedSignedAggregateAndProof, WireBody,
};

use eth_types::{
    ForkName, ForkSchedule, PayloadAttestationMessage, SignedBeaconBlock, SignedBlindedBeaconBlock,
    SignedBlockContentsJson, SignedProposerPreferences, SignedValidatorRegistration, Slot,
};

use crate::header_quorum::CheckedHeader;

// ---------------------------------------------------------------------------
// Role traits (domain splits of the former monolithic BeaconNodeClient)
// ---------------------------------------------------------------------------

/// Duty discovery: attester, proposer, sync-committee, and PTC duty endpoints.
#[async_trait]
pub trait DutiesProvider: Send + Sync {
    async fn get_attester_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<AttesterDutiesResponse, BeaconError>;

    async fn get_proposer_duties(
        &self,
        epoch: u64,
        schedule: &ForkSchedule,
    ) -> Result<ProposerDutiesResponse, BeaconError>;

    async fn post_sync_committee_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<SyncCommitteeDutiesResponse, BeaconError>;

    /// Fetch PTC duties for the given epoch (`POST /eth/v1/validator/duties/ptc/{epoch}`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn post_ptc_duties(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<PtcDutiesResponse, BeaconError>;

    /// Revocation generation that duty caches stamp their entries with.
    ///
    /// It moves when an admitted node is revoked. `None` (the default) means
    /// no generation: cached duties are never dropped on revocation.
    fn revocation_generation(&self) -> Option<Arc<AtomicU64>> {
        None
    }
}

/// Duty fields applied before a produced block is ranked or returned.
#[derive(Debug, Clone, Copy)]
pub struct ProduceDuty {
    pub expected_proposer_index: u64,
    pub expected_parent_root: Option<[u8; 32]>,
    /// Parent of [`Self::expected_parent_root`] when that header is at N-1.
    ///
    /// A block on this root is accepted, but it does not close the soft
    /// deadline and the unsynced fallback does not use it. `None` when the
    /// captured header is below N-1, or when the primary parent is unknown.
    pub alternate_parent_root: Option<[u8; 32]>,
    /// The parent walk cannot name an ancestor. Every parent is rejected.
    /// [`Self::expected_parent_root`] stays `None`.
    pub parent_closed: bool,
    pub expected_fee_recipient: Option<[u8; 20]>,
    /// Slot fork. A candidate whose `consensus_version` is not this fork is
    /// not ranked and does not close the soft deadline.
    pub expected_consensus_version: ForkName,
    /// Shapes that may be ranked. A mismatch is a hard reject: it does not
    /// close the soft deadline, and the fallback does not return it.
    pub shape: ShapeConstraint,
}

/// Block production, publication, proposer preparation, and builder registration.
///
/// The duty-carrying methods have no body. A wrapper that leaves them out does
/// not compile, so a missed override cannot drop the fee and fork checks.
///
/// ```compile_fail
/// struct Wrapper;
/// impl rvc_bn_manager::BlockProducer for Wrapper {}
/// ```
///
/// ```compile_fail
/// use async_trait::async_trait;
///
/// struct Wrapper;
///
/// #[async_trait]
/// impl rvc_bn_manager::BlockProducer for Wrapper {
///     async fn produce_block_v3(
///         &self,
///         _: u64,
///         _: &str,
///         _: Option<&str>,
///         _: Option<u64>,
///     ) -> Result<beacon::ProduceBlockResponse, beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn produce_block_v4(
///         &self,
///         _: u64,
///         _: &str,
///         _: Option<&str>,
///         _: &beacon::BuilderConfig,
///     ) -> Result<beacon::ProduceBlockResponse, beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn publish_block(
///         &self,
///         _: &eth_types::SignedBeaconBlock,
///         _: &str,
///         _: Option<&str>,
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn publish_block_contents(
///         &self,
///         _: &eth_types::SignedBlockContentsJson,
///         _: &str,
///         _: Option<&str>,
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn publish_blinded_block(
///         &self,
///         _: &eth_types::SignedBlindedBeaconBlock,
///         _: &str,
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn publish_block_ssz(
///         &self,
///         _: &[u8],
///         _: &str,
///         _: bool,
///         _: Option<&str>,
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn publish_execution_payload_envelope(
///         &self,
///         _: &beacon::WireBody,
///         _: &beacon::WireBody,
///         _: &beacon::WireBody,
///         _: &str,
///         _: Option<&str>,
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn prepare_beacon_proposer(
///         &self,
///         _: &[rvc_bn_manager::ProposerPreparation],
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn register_validators(
///         &self,
///         _: &[eth_types::SignedValidatorRegistration],
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn submit_proposer_preferences(
///         &self,
///         _: &[eth_types::SignedProposerPreferences],
///     ) -> Result<(), beacon::BeaconError> {
///         unimplemented!()
///     }
///     async fn submit_builder_preferences(
///         &self,
///         _: &[beacon::BuilderPreferencesEntry],
///     ) -> Result<beacon::SubmitBuilderPreferencesResult, beacon::BeaconError> {
///         unimplemented!()
///     }
/// }
/// ```
#[async_trait]
pub trait BlockProducer: Send + Sync {
    async fn produce_block_v3(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BeaconError>;

    /// Every arrived produce-block candidate, best first.
    ///
    /// No default body. `BnManager` returns the value-ranked list and applies
    /// `duty` before a candidate can be signed. A raw client returns one
    /// candidate from [`Self::produce_block_v3`] only when `duty` is `None`.
    async fn produce_block_v3_ranked(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
    ) -> Result<Vec<RankedBlock>, BeaconError>;

    /// [`Self::produce_block_v3_ranked`] capped at `deadline` when it is set.
    ///
    /// No default body. [`crate::BnManager`] uses `deadline` only for this
    /// produce call. Other pool operations are not capped by it.
    async fn produce_block_v3_ranked_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<RankedBlock>, BeaconError>;

    /// [`Self::produce_block_v3`] with the duty's slot, proposer, parent,
    /// and consensus version applied before a block is ranked or returned.
    /// Those checks, plus the [`ProduceDuty::shape`] constraint and an
    /// unreadable or missing fee on a full
    /// Bellatrix-or-later block, are hard rejects. A readable fee that does
    /// not match is a soft penalty under [`FeeRecipientPolicy::Sign`]: it
    /// ranks below a matching candidate and does not close the soft window.
    /// It is returned only after every beacon node has answered or the hard
    /// deadline passes, and only when no matching block is available.
    /// [`FeeRecipientPolicy::Reject`] drops that mismatch. Those fee checks
    /// run only when [`ProduceDuty::expected_fee_recipient`] is `Some`.
    /// `None` does not fee-reject a missing, invalid, or different fee.
    /// Production always passes `Some`: the block service copies the
    /// validator's effective fee recipient onto the duty. A blinded block
    /// keeps its builder-header fee recipient and is not penalized.
    ///
    /// Fallback runs only for untried proposal-role beacon nodes above the
    /// health floor, and only when [`ProduceDuty::expected_parent_root`] is
    /// `Some` and [`ProduceDuty::parent_closed`] is false. A fallback block
    /// must use that primary parent; the re-org parent is not accepted there.
    ///
    /// No default body. The argument is a duty, so a client that cannot apply
    /// it must return an error rather than call [`Self::produce_block_v3`].
    async fn produce_block_v3_for_duty(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: ProduceDuty,
    ) -> Result<ProduceBlockResponse, BeaconError>;

    /// Produce a block via `POST /eth/v4/validator/blocks/{slot}`.
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn produce_block_v4(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BeaconError>;

    /// [`Self::produce_block_v4`] with the duty checks, capped at `deadline`.
    ///
    /// No default body. [`crate::BnManager`] drops a block that fails `duty` and
    /// asks the next node. It applies `deadline` only to this produce call. A raw
    /// client has one node: it refuses a duty and ignores `deadline`.
    async fn produce_block_v4_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &BuilderConfig,
        duty: Option<ProduceDuty>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ProduceBlockResponse, BeaconError>;

    /// `builder_url` is the produce-time `Eth-Builder-Url` echo; omit the header when `None`.
    async fn publish_block(
        &self,
        signed_block: &SignedBeaconBlock,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError>;

    /// Publish `{signed_block, kzg_proofs, blobs}` as JSON.
    ///
    /// Same policy as [`Self::publish_block`]: `Submission` role, `LargeLag`
    /// tier, the `block_publication` timeout, and the blocks broadcast topic.
    /// Broadcast when that topic is enabled; `query_first` failover otherwise,
    /// with an absolute deadline on the failover arm.
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn publish_block_contents(
        &self,
        contents: &SignedBlockContentsJson,
        consensus_version: &str,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError>;

    async fn publish_blinded_block(
        &self,
        signed_blinded_block: &SignedBlindedBeaconBlock,
        consensus_version: &str,
    ) -> Result<(), BeaconError>;

    /// Publish a block as raw SSZ bytes (`Content-Type: application/octet-stream`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure (same policy as [`LivenessApi::post_validator_liveness`]).
    /// `builder_url` is the produce-time `Eth-Builder-Url` echo; omit the header when `None`.
    async fn publish_block_ssz(
        &self,
        ssz_bytes: &[u8],
        consensus_version: &str,
        is_blinded: bool,
        builder_url: Option<&str>,
    ) -> Result<(), BeaconError>;

    /// Publish a signed execution payload envelope with blobs and proofs.
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn publish_execution_payload_envelope(
        &self,
        signed_envelope: &WireBody,
        blobs: &WireBody,
        kzg_proofs: &WireBody,
        consensus_version: &str,
        broadcast_validation: Option<&str>,
    ) -> Result<(), BeaconError>;

    async fn prepare_beacon_proposer(
        &self,
        preparations: &[ProposerPreparation],
    ) -> Result<(), BeaconError>;

    async fn register_validators(
        &self,
        registrations: &[SignedValidatorRegistration],
    ) -> Result<(), BeaconError>;

    /// Submit signed proposer preferences
    /// (`POST /eth/v1/validator/proposer_preferences`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn submit_proposer_preferences(
        &self,
        preferences: &[SignedProposerPreferences],
    ) -> Result<(), BeaconError>;

    /// Submit builder preferences (`POST /eth/v1/validator/builder_preferences`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn submit_builder_preferences(
        &self,
        entries: &[BuilderPreferencesEntry],
    ) -> Result<SubmitBuilderPreferencesResult, BeaconError>;
}

/// Attestation data, submission, aggregation, and committee subscriptions.
#[async_trait]
pub trait AttestationApi: Send + Sync {
    /// Admission fence for selection proofs.
    ///
    /// Named apart from [`BeaconNodeClient::duty_fence`] so a full client is not ambiguous.
    ///
    /// No default body: an open default would let a client that does not
    /// track admission sign selection proofs. A test double that should
    /// sign returns [`beacon::DutyFence::open`] itself.
    fn admission_duty_fence(&self) -> Result<beacon::DutyFence, BeaconError>;

    async fn get_attestation_data(
        &self,
        slot: u64,
        committee_index: u64,
    ) -> Result<AttestationDataResponse, BeaconError>;

    async fn submit_attestation(
        &self,
        attestations: &VersionedAttestation,
    ) -> Result<SubmitAttestationResult, BeaconError>;

    /// Submit attestations and name the beacon node that produced the result.
    ///
    /// The default delegates to [`Self::submit_attestation`] and returns
    /// `None`: this implementation does not know an endpoint. `BnManager`
    /// overrides it with the first successful broadcast (or query) endpoint.
    /// Partial failure stays `Ok`; nothing here merges across nodes or retries.
    async fn submit_attestation_attributed(
        &self,
        attestations: &VersionedAttestation,
    ) -> Result<(Option<String>, SubmitAttestationResult), BeaconError> {
        self.submit_attestation(attestations).await.map(|result| (None, result))
    }

    /// Fetch an aggregate attestation.
    ///
    /// The caller supplies the resolved fork for the slot, not the configured
    /// head fork.
    async fn get_aggregate_attestation(
        &self,
        slot: u64,
        attestation_data_root: &str,
        committee_index: Option<u64>,
        fork: ForkName,
    ) -> Result<VersionedAggregateAttestation, BeaconError>;

    async fn submit_aggregate_and_proofs(
        &self,
        proofs: &VersionedSignedAggregateAndProof,
    ) -> Result<(), BeaconError>;

    async fn submit_beacon_committee_subscriptions(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<(), BeaconError>;

    /// [`Self::submit_beacon_committee_subscriptions`] for duties read while
    /// `duties_watch` held. After a move, no POST may start, and the result is
    /// [`BeaconError::RevokedInFlight`]. An error after a move is also
    /// `RevokedInFlight`. The default checks the watch before the POST and
    /// after an error. A client that can wait before an HTTP attempt (for a
    /// permit, an earlier node or a retry) must check the watch at the start
    /// of each attempt.
    async fn submit_beacon_committee_subscriptions_fenced(
        &self,
        subscriptions: &[BeaconCommitteeSubscription],
        duties_watch: &beacon::DutyFence,
    ) -> Result<(), BeaconError> {
        if !duties_watch.holds() {
            return Err(BeaconError::RevokedInFlight);
        }
        self.submit_beacon_committee_subscriptions(subscriptions).await.map_err(|err| {
            if duties_watch.holds() {
                err
            } else {
                BeaconError::RevokedInFlight
            }
        })
    }

    /// Subscribe validators to sync-committee subnets
    /// (`POST /eth/v1/validator/sync_committee_subscriptions`).
    ///
    /// An empty slice is a no-op at the caller, which skips the call instead
    /// of sending `[]`.
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent `Ok`.
    async fn submit_sync_committee_subscriptions(
        &self,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<(), BeaconError>;
}

/// Payload attestation data fetch and pool submission.
#[async_trait]
pub trait PayloadAttestationApi: Send + Sync {
    /// Fetch payload attestation data for `slot`
    /// (`GET /eth/v1/validator/payload_attestation_data?slot=`).
    ///
    /// HTTP 204 from the BN is `Ok(None)` (skip the duty).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn get_payload_attestation_data(
        &self,
        slot: u64,
    ) -> Result<Option<PayloadAttestationDataResponse>, BeaconError>;

    /// Submit payload attestation messages
    /// (`POST /eth/v1/beacon/pool/payload_attestations`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn submit_payload_attestations(
        &self,
        messages: &[PayloadAttestationMessage],
    ) -> Result<(), BeaconError>;
}

/// Sync committee messages, contributions, and contribution-and-proofs.
#[async_trait]
pub trait SyncCommitteeApi: Send + Sync {
    async fn submit_sync_committee_messages(
        &self,
        messages: &[SyncCommitteeMessage],
    ) -> Result<(), BeaconError>;

    async fn get_sync_committee_contribution(
        &self,
        slot: u64,
        subcommittee_index: u64,
        beacon_block_root: &str,
    ) -> Result<SyncCommitteeContributionResponse, BeaconError>;

    async fn submit_contribution_and_proofs(
        &self,
        proofs: &[SignedContributionAndProof],
    ) -> Result<(), BeaconError>;
}

/// Doppelganger / validator liveness queries.
#[async_trait]
pub trait LivenessApi: Send + Sync {
    /// Query validator liveness for the given epoch
    /// (`POST /eth/v1/validator/liveness/{epoch}`).
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure.
    async fn post_validator_liveness(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError>;

    /// Query liveness and OR-merge `is_live` per index.
    ///
    /// Any admitted success reporting live wins (fail-safe). A not-live answer
    /// counts only under the witness rule, and that rule is enforced in
    /// [`crate::BnManager`]: it asks every admitted node, whatever its role,
    /// and reads each node's sync sample after a not-live answer. Only a node
    /// whose sample is in the Synced tier, not syncing, not optimistic, and not
    /// execution-offline, and whose admission still holds at the merge, can
    /// contribute `is_live = false`. Errors and non-responses contribute
    /// nothing. Returns `Err` only when every BN fails, so callers can stay
    /// fail-closed.
    ///
    /// No default body: an unimplemented method is a compile error, not a
    /// silent runtime failure. Single-BN clients (`BeaconClient`) self-delegate
    /// to [`Self::post_validator_liveness`] and do not apply the witness rule.
    async fn post_validator_liveness_merged(
        &self,
        epoch: u64,
        validator_indices: &[String],
    ) -> Result<ValidatorLivenessResponse, BeaconError>;
}

/// Chain state, config, block roots, and node health/version.
#[async_trait]
pub trait NodeStatusApi: Send + Sync {
    async fn get_genesis(&self) -> Result<GenesisResponse, BeaconError>;

    /// [`Self::get_genesis`], but a body whose `genesis_validators_root` is not
    /// `expected_root_hex` is not success. Pooled clients try the next node.
    async fn get_genesis_matching_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<GenesisResponse, BeaconError>;

    /// Every responder must be checked against `expected_root_hex`.
    ///
    /// A pooled client does not stop at the first success. A responder whose
    /// root differs is rejected. One match is enough; none is an error.
    async fn confirm_genesis_validators_root(
        &self,
        expected_root_hex: &str,
    ) -> Result<(), BeaconError>;

    async fn get_config_spec(&self) -> Result<ConfigSpecResponse, BeaconError>;

    async fn get_fork_schedule(&self) -> Result<ForkSchedule, BeaconError>;

    async fn get_fork(&self, state_id: &str) -> Result<StateForkResponse, BeaconError>;

    async fn get_validators(&self, pubkeys: &[String]) -> Result<ValidatorsResponse, BeaconError>;

    async fn get_block_root(&self, block_id: &str) -> Result<BlockRootResponse, BeaconError>;

    /// `GET /eth/v1/beacon/headers/{block_id}`: root, slot, proposer index, parent root.
    async fn get_block_header(&self, block_id: &str) -> Result<BlockHeaderSummary, BeaconError>;

    /// [`Self::get_block_header`] for a parent of a block at `proposal_slot`.
    ///
    /// Each answer is checked with [`CheckedHeader::check`]. No answer is
    /// used after `deadline`. The default body is for one beacon node: its
    /// answer decides. A pooled client must override it, ask two or more
    /// nodes, and require two agreeing headers. A wrapper must forward it.
    async fn get_block_header_checked(
        &self,
        block_id: &str,
        proposal_slot: Slot,
        deadline: tokio::time::Instant,
    ) -> Result<CheckedHeader, BeaconError> {
        let limit = deadline.saturating_duration_since(tokio::time::Instant::now());
        let answer = tokio::time::timeout_at(deadline, self.get_block_header(block_id))
            .await
            .unwrap_or_else(|_| {
                Err(BeaconError::OperationTimeout {
                    operation: "get_block_header".to_string(),
                    timeout: limit,
                })
            });
        CheckedHeader::from_single(block_id, proposal_slot, answer)
    }

    async fn get_node_syncing(&self) -> Result<SyncingResponse, BeaconError>;

    async fn get_node_version(&self) -> Result<String, BeaconError>;
}

/// Full beacon-node surface: composition of the seven role traits.
///
/// Supertrait composition (not a blanket impl) keeps `dyn BeaconNodeClient`
/// object-safe and lets callers that only need one role depend on that role
/// alone. Implementors provide the seven role traits, then an
/// `impl BeaconNodeClient for T` with at least `duty_fence` and
/// `revocation_watch`.
pub trait BeaconNodeClient:
    DutiesProvider
    + BlockProducer
    + AttestationApi
    + PayloadAttestationApi
    + SyncCommitteeApi
    + LivenessApi
    + NodeStatusApi
    + Send
    + Sync
{
    /// Admission fence of a duty. [`BeaconError::NoAdmittedNode`] when no
    /// node is admitted.
    ///
    /// No default body: an open default would let a client that does not
    /// track admission sign a duty. A client without the method does not
    /// compile.
    fn duty_fence(&self) -> Result<beacon::DutyFence, BeaconError>;

    /// Revocation generation, including when no node is admitted.
    ///
    /// [`Self::duty_fence`] returns [`BeaconError::NoAdmittedNode`] for an
    /// empty pool and drops the generation it loaded. This watch keeps that
    /// generation so a later grant and revoke still drops a fence taken
    /// while the pool was empty.
    ///
    /// No default body: an open default would let a proposer pool that does
    /// not track revocations fail open. A client without the method does not
    /// compile.
    fn revocation_watch(&self) -> beacon::DutyFence;

    /// The commit lock this client holds around each revocation-generation
    /// bump, or `None` when it does not track revocations. See
    /// [`crate::RevocationCommit`] for who else holds it and in what order.
    fn revocation_commit(&self) -> Option<Arc<crate::RevocationCommit>> {
        None
    }
}

/// Per-operation timeout configuration for beacon node API calls.
#[derive(Debug, Clone)]
pub struct OperationTimeouts {
    pub block_production: Duration,
    pub block_publication: Duration,
    pub attestation_fetch: Duration,
    pub attestation_submit: Duration,
    pub aggregate_fetch: Duration,
    pub aggregate_submit: Duration,
    pub sync_message: Duration,
    pub sync_contribution: Duration,
    pub duty_fetch: Duration,
    pub preparation: Duration,
}

impl Default for OperationTimeouts {
    fn default() -> Self {
        Self {
            block_production: Duration::from_secs(3),
            block_publication: Duration::from_secs(2),
            attestation_fetch: Duration::from_secs(4),
            attestation_submit: Duration::from_secs(2),
            aggregate_fetch: Duration::from_secs(2),
            aggregate_submit: Duration::from_secs(2),
            sync_message: Duration::from_secs(2),
            sync_contribution: Duration::from_secs(2),
            duty_fetch: Duration::from_secs(10),
            preparation: Duration::from_secs(3),
        }
    }
}

/// Controls which message types are broadcast to role-matching BNs vs sent to the first healthy BN.
///
/// When a topic is `true`, the corresponding submission is broadcast to BNs whose
/// `BnRole` matches the message (plus the `All`-role fallback). Health tier and
/// health-score are **not** applied. An empty role+All set is
/// [`crate::BeaconError::NoEligibleBn`] — never off-role fan-out. When `false`,
/// only the first healthy BN receives the message (query_first strategy).
/// Default: all topics enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastTopics {
    pub attestations: bool,
    pub blocks: bool,
    pub sync_committee: bool,
    pub subscriptions: bool,
}

impl Default for BroadcastTopics {
    fn default() -> Self {
        Self { attestations: true, blocks: true, sync_committee: true, subscriptions: true }
    }
}

/// What to do with a produced block whose fee recipient is readable and wrong.
///
/// The fee recipient belongs to the beacon node and the execution layer. A
/// missed proposal is worse than signing the wrong recipient, so the default
/// is [`Self::Sign`]. [`Self::Reject`] restores a hard drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FeeRecipientPolicy {
    /// Sign the best remaining block and log a warning.
    #[default]
    Sign,
    /// Drop the block. Slot, proposer, parent, and fork stay hard checks either way.
    Reject,
}

impl FeeRecipientPolicy {
    /// `true` for the default, so a config snapshot can omit the field.
    pub fn is_default(policy: &Self) -> bool {
        *policy == Self::Sign
    }
}

/// Configuration for the beacon node manager.
///
/// BN selection is not configurable: strategy is fixed per operation on
/// [`crate::BnManager`] (query-first for reads, broadcast for submissions,
/// best-of for `produce_block_v3`, sequential failover for `produce_block_v4`).
/// See that type's docs.
#[derive(Debug, Clone)]
pub struct BnManagerConfig {
    /// Beacon node endpoint URLs.
    pub endpoints: Vec<String>,
    /// Per-BN request timeout.
    pub timeout: Duration,
    /// Which submission types are broadcast to role-matching BNs
    /// (fail-closed if none).
    pub broadcast_topics: BroadcastTopics,
    /// Per-BN role assignments (parallel to endpoints). Honoured by query and
    /// broadcast selection. Default: {All} for each.
    pub roles: Vec<std::collections::HashSet<crate::types::BnRole>>,
    /// Health tier thresholds for sync distance classification.
    pub tier_thresholds: crate::types::TierThresholds,
    /// Maximum bytes allowed in a JSON response body (H-12).
    ///
    /// Applied to every `BeaconClient` created by `BnManager::new`.
    /// Default: 32 MiB (`ResponseCaps::DEFAULT_MAX_BODY_BYTES`).
    pub max_body_bytes: usize,
    /// Readable fee-recipient mismatch. Default: sign the block.
    pub fee_recipient_policy: FeeRecipientPolicy,
}

impl BnManagerConfig {
    pub fn new(endpoints: Vec<String>) -> Self {
        let count = endpoints.len();
        Self {
            endpoints,
            timeout: Duration::from_secs(30),
            broadcast_topics: BroadcastTopics::default(),
            roles: vec![
                {
                    let mut s = std::collections::HashSet::new();
                    s.insert(crate::types::BnRole::All);
                    s
                };
                count
            ],
            tier_thresholds: crate::types::TierThresholds::default(),
            max_body_bytes: beacon::ResponseCaps::DEFAULT_MAX_BODY_BYTES,
            fee_recipient_policy: FeeRecipientPolicy::Sign,
        }
    }

    /// Set the maximum JSON response body size for all per-BN clients.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }
}

/// Health score for a beacon node, used for selection and failover decisions.
#[derive(Debug, Clone, PartialEq)]
pub struct BnHealthScore {
    /// Endpoint URL of the beacon node.
    pub endpoint: String,
    /// Whether the node is currently reachable.
    pub is_reachable: bool,
    /// Whether the node is fully synced.
    pub is_synced: bool,
    /// Whether the node's execution layer is offline.
    pub is_el_offline: bool,
    /// Latest observed head slot from the node.
    pub head_slot: Option<u64>,
    /// Response latency for the most recent health check.
    pub latency: Option<Duration>,
    /// Exponential moving average latency in milliseconds.
    pub latency_ms: f64,
    /// Error rate as a fraction (0.0 = no errors, 1.0 = all errors).
    pub error_rate: f64,
    /// Composite health score (0.0 = worst, 1.0 = best).
    pub score: f64,
    /// Whether the node is admitted for duties. Unadmitted nodes stay in this
    /// report so operators can see them, and they do not publish a health tier.
    pub admitted: bool,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    // -- Trait object safety --

    #[test]
    fn test_trait_is_object_safe() {
        // This test verifies that BeaconNodeClient can be used as a trait object.
        // If the trait is not object-safe, this will fail to compile.
        fn _assert_object_safe(_: &dyn BeaconNodeClient) {}
    }

    #[test]
    fn test_dyn_beacon_node_client_still_object_safe() {
        fn _assert(_: &dyn BeaconNodeClient) {}
        fn _assert_role_duties(_: &dyn DutiesProvider) {}
        fn _assert_role_block(_: &dyn BlockProducer) {}
        fn _assert_role_attestation(_: &dyn AttestationApi) {}
        fn _assert_role_payload_attestation(_: &dyn PayloadAttestationApi) {}
        fn _assert_role_sync(_: &dyn SyncCommitteeApi) {}
        fn _assert_role_liveness(_: &dyn LivenessApi) {}
        fn _assert_role_status(_: &dyn NodeStatusApi) {}
    }

    #[test]
    fn test_trait_can_be_arc_wrapped() {
        // Verifies Arc<dyn BeaconNodeClient> compiles (Send + Sync required).
        fn _assert_arc_dyn(_: Arc<dyn BeaconNodeClient>) {}
    }

    // -- Narrow role: only DutiesProvider --

    struct OnlyDuties;

    #[async_trait]
    impl DutiesProvider for OnlyDuties {
        async fn get_attester_duties(
            &self,
            _epoch: u64,
            _validator_indices: &[String],
        ) -> Result<AttesterDutiesResponse, BeaconError> {
            Ok(AttesterDutiesResponse {
                dependent_root: "0x00".into(),
                execution_optimistic: false,
                data: vec![],
            })
        }

        async fn get_proposer_duties(
            &self,
            _epoch: u64,
            _schedule: &ForkSchedule,
        ) -> Result<ProposerDutiesResponse, BeaconError> {
            Ok(ProposerDutiesResponse {
                dependent_root: "0x00".into(),
                execution_optimistic: false,
                data: vec![],
            })
        }

        async fn post_sync_committee_duties(
            &self,
            _epoch: u64,
            _validator_indices: &[String],
        ) -> Result<SyncCommitteeDutiesResponse, BeaconError> {
            Ok(SyncCommitteeDutiesResponse { execution_optimistic: false, data: vec![] })
        }

        async fn post_ptc_duties(
            &self,
            _epoch: u64,
            _validator_indices: &[String],
        ) -> Result<PtcDutiesResponse, BeaconError> {
            Ok(PtcDutiesResponse {
                dependent_root: "0x00".into(),
                execution_optimistic: false,
                data: vec![],
            })
        }
    }

    #[tokio::test]
    async fn test_mock_with_only_duties_role_compiles_and_serves_duties() {
        let only = OnlyDuties;
        let attester = only.get_attester_duties(1, &["0".into()]).await.unwrap();
        assert!(attester.data.is_empty());
        let proposer =
            only.get_proposer_duties(1, &ForkSchedule::unscheduled_gloas()).await.unwrap();
        assert!(proposer.data.is_empty());
        let sync = only.post_sync_committee_duties(1, &["0".into()]).await.unwrap();
        assert!(sync.data.is_empty());
        let ptc = only.post_ptc_duties(1, &["0".into()]).await.unwrap();
        assert!(ptc.data.is_empty());
        // OnlyDuties is *not* a BeaconNodeClient — that is the point of role traits.
        fn _takes_duties(_: &dyn DutiesProvider) {}
        _takes_duties(&only);
    }

    // -- BnManagerConfig --

    #[test]
    fn test_config_new_defaults() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        assert_eq!(config.endpoints.len(), 1);
        assert_eq!(config.endpoints[0], "http://localhost:5052");
        assert_eq!(config.timeout, Duration::from_secs(30));
    }

    #[test]
    fn test_config_multiple_endpoints() {
        let config = BnManagerConfig::new(vec![
            "http://bn1:5052".to_string(),
            "http://bn2:5052".to_string(),
            "http://bn3:5052".to_string(),
        ]);
        assert_eq!(config.endpoints.len(), 3);
    }

    #[test]
    fn test_config_empty_endpoints() {
        let config = BnManagerConfig::new(vec![]);
        assert!(config.endpoints.is_empty());
    }

    #[test]
    fn test_config_clone() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        let cloned = config.clone();
        assert_eq!(cloned.endpoints, config.endpoints);
        assert_eq!(cloned.timeout, config.timeout);
    }

    #[test]
    fn test_config_debug() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        let debug = format!("{:?}", config);
        assert!(debug.contains("BnManagerConfig"));
    }

    // -- BnHealthScore --

    #[test]
    fn test_health_score_fields() {
        let score = BnHealthScore {
            endpoint: "http://localhost:5052".to_string(),
            is_reachable: true,
            is_synced: true,
            is_el_offline: false,
            head_slot: Some(100),
            latency: Some(Duration::from_millis(50)),
            latency_ms: 50.0,
            error_rate: 0.0,
            score: 1.0,
            admitted: true,
        };
        assert_eq!(score.endpoint, "http://localhost:5052");
        assert!(score.is_reachable);
        assert!(score.is_synced);
        assert!(!score.is_el_offline);
        assert_eq!(score.head_slot, Some(100));
        assert_eq!(score.latency, Some(Duration::from_millis(50)));
        assert_eq!(score.score, 1.0);
    }

    #[test]
    fn test_health_score_clone() {
        let score = BnHealthScore {
            endpoint: "http://bn:5052".to_string(),
            is_reachable: false,
            is_synced: false,
            is_el_offline: true,
            head_slot: None,
            latency: None,
            latency_ms: 0.0,
            error_rate: 1.0,
            score: 0.0,
            admitted: false,
        };
        let cloned = score.clone();
        assert_eq!(cloned, score);
    }

    #[test]
    fn test_health_score_partial_eq() {
        let a = BnHealthScore {
            endpoint: "http://a".to_string(),
            is_reachable: true,
            is_synced: true,
            is_el_offline: false,
            head_slot: Some(1),
            latency: None,
            latency_ms: 10.0,
            error_rate: 0.0,
            score: 0.9,
            admitted: true,
        };
        let b = a.clone();
        assert_eq!(a, b);
        let mut c = a.clone();
        c.score = 0.5;
        assert_ne!(a, c);
    }

    // -- OperationTimeouts --

    #[test]
    fn test_operation_timeouts_default_values() {
        let t = OperationTimeouts::default();
        assert_eq!(t.block_production, Duration::from_secs(3));
        assert_eq!(t.block_publication, Duration::from_secs(2));
        assert_eq!(t.attestation_fetch, Duration::from_secs(4));
        assert_eq!(t.attestation_submit, Duration::from_secs(2));
        assert_eq!(t.aggregate_fetch, Duration::from_secs(2));
        assert_eq!(t.aggregate_submit, Duration::from_secs(2));
        assert_eq!(t.sync_message, Duration::from_secs(2));
        assert_eq!(t.sync_contribution, Duration::from_secs(2));
        assert_eq!(t.duty_fetch, Duration::from_secs(10));
        assert_eq!(t.preparation, Duration::from_secs(3));
    }

    #[test]
    fn test_operation_timeouts_clone() {
        let t = OperationTimeouts::default();
        let cloned = t.clone();
        assert_eq!(t.block_production, cloned.block_production);
        assert_eq!(t.duty_fetch, cloned.duty_fetch);
    }

    #[test]
    fn test_operation_timeouts_debug() {
        let t = OperationTimeouts::default();
        let debug = format!("{:?}", t);
        assert!(debug.contains("OperationTimeouts"));
    }

    // -- BroadcastTopics --

    #[test]
    fn test_broadcast_topics_default_all_enabled() {
        let topics = BroadcastTopics::default();
        assert!(topics.attestations);
        assert!(topics.blocks);
        assert!(topics.sync_committee);
        assert!(topics.subscriptions);
    }

    #[test]
    fn test_broadcast_topics_all_disabled() {
        let topics = BroadcastTopics {
            attestations: false,
            blocks: false,
            sync_committee: false,
            subscriptions: false,
        };
        assert!(!topics.attestations);
        assert!(!topics.blocks);
    }

    #[test]
    fn test_broadcast_topics_partial() {
        let topics = BroadcastTopics {
            attestations: false,
            blocks: true,
            sync_committee: false,
            subscriptions: true,
        };
        assert!(!topics.attestations);
        assert!(topics.blocks);
        assert!(!topics.sync_committee);
        assert!(topics.subscriptions);
    }

    #[test]
    fn test_broadcast_topics_clone() {
        let topics = BroadcastTopics {
            attestations: true,
            blocks: false,
            sync_committee: true,
            subscriptions: false,
        };
        let cloned = topics.clone();
        assert_eq!(topics, cloned);
    }

    #[test]
    fn test_broadcast_topics_debug() {
        let topics = BroadcastTopics::default();
        let debug = format!("{:?}", topics);
        assert!(debug.contains("BroadcastTopics"));
    }

    #[test]
    fn test_bn_manager_config_includes_broadcast_topics() {
        let config = BnManagerConfig::new(vec!["http://localhost:5052".to_string()]);
        assert_eq!(config.broadcast_topics, BroadcastTopics::default());
    }

    fn sample_duty() -> ProduceDuty {
        ProduceDuty {
            expected_proposer_index: 7,
            expected_parent_root: Some([0xab; 32]),
            alternate_parent_root: None,
            parent_closed: false,
            expected_fee_recipient: Some([0x11; 20]),
            expected_consensus_version: eth_types::ForkName::Deneb,
            shape: ShapeConstraint::Any,
        }
    }

    fn raw_client(uri: &str) -> beacon::BeaconClient {
        beacon::BeaconClient::for_test(beacon::BeaconClientConfig::new(uri).with_max_retries(0))
            .expect("client")
    }

    async fn mount_one_block(server: &wiremock::MockServer) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/eth/v3/validator/blocks/1"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("Eth-Consensus-Version", "deneb")
                    .insert_header("Eth-Execution-Payload-Blinded", "false")
                    .insert_header("Eth-Execution-Payload-Value", "1000")
                    .set_body_string(
                        r#"{"data":{"slot":"1","proposer_index":"0","parent_root":"0x00","state_root":"0x00","body":{}}}"#,
                    ),
            )
            .mount(server)
            .await;
    }

    fn assert_duty_unsupported(err: beacon::BeaconError) {
        let message = err.to_string();
        assert!(message.contains("duty-aware production requires BnManager"), "{message}");
        assert!(format!("{err:?}").contains("Unsupported"), "{err:?}");
    }

    fn assert_no_http(server: &wiremock::MockServer, hits: &[wiremock::Request]) {
        assert!(hits.is_empty(), "{} request(s) left {}", hits.len(), server.uri());
    }

    /// A raw client asked to rank with a duty must not return that node's block.
    #[tokio::test]
    async fn default_ranked_with_a_duty_fails_closed() {
        let server = wiremock::MockServer::start().await;
        mount_one_block(&server).await;
        let client = raw_client(&server.uri());
        let result =
            client.produce_block_v3_ranked(1, "0xrandao", None, None, Some(sample_duty())).await;
        let err = match result {
            Ok(blocks) => panic!("duty was dropped; got {} candidate(s)", blocks.len()),
            Err(err) => err,
        };
        assert_duty_unsupported(err);
        let hits = server.received_requests().await.expect("requests");
        assert_no_http(&server, &hits);
    }

    /// The deadline form is the same gate. A duty still does not reach the node.
    #[tokio::test]
    async fn default_ranked_by_with_a_duty_fails_closed() {
        let server = wiremock::MockServer::start().await;
        mount_one_block(&server).await;
        let client = raw_client(&server.uri());
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("past");
        let result = client
            .produce_block_v3_ranked_by(
                1,
                "0xrandao",
                None,
                None,
                Some(sample_duty()),
                Some(deadline),
            )
            .await;
        let err = match result {
            Ok(blocks) => panic!("duty was dropped; got {} candidate(s)", blocks.len()),
            Err(err) => err,
        };
        assert_duty_unsupported(err);
        let hits = server.received_requests().await.expect("requests");
        assert_no_http(&server, &hits);
    }

    /// `for_duty` always carries a duty, so the raw client always refuses.
    #[tokio::test]
    async fn default_for_duty_fails_closed() {
        let server = wiremock::MockServer::start().await;
        mount_one_block(&server).await;
        let client = raw_client(&server.uri());
        let result =
            client.produce_block_v3_for_duty(1, "0xrandao", None, None, sample_duty()).await;
        let err = match result {
            Ok(_) => panic!("duty was dropped; got a block"),
            Err(err) => err,
        };
        assert_duty_unsupported(err);
        let hits = server.received_requests().await.expect("requests");
        assert_no_http(&server, &hits);
    }

    /// No duty keeps today's one-candidate produce.
    #[tokio::test]
    async fn ranked_without_a_duty_returns_one_candidate() {
        let server = wiremock::MockServer::start().await;
        mount_one_block(&server).await;
        let client = raw_client(&server.uri());
        let blocks = client
            .produce_block_v3_ranked(1, "0xrandao", None, None, None)
            .await
            .expect("single candidate");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].bn_index, 0);
        assert_eq!(blocks[0].response.execution_payload_value.as_deref(), Some("1000"));
    }

    /// A past deadline is not applied when no duty was supplied.
    #[tokio::test]
    async fn ranked_by_without_a_duty_ignores_a_past_deadline() {
        let server = wiremock::MockServer::start().await;
        mount_one_block(&server).await;
        let client = raw_client(&server.uri());
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("past");
        let blocks = client
            .produce_block_v3_ranked_by(1, "0xrandao", None, None, None, Some(deadline))
            .await
            .expect("deadline ignored");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].response.execution_payload_value.as_deref(), Some("1000"));
    }

    #[tokio::test]
    async fn produce_block_v4_by_refuses_a_duty() {
        let server = wiremock::MockServer::start().await;
        let config = beacon::BuilderConfig::default();
        let err = raw_client(&server.uri())
            .produce_block_v4_by(1, "0xrandao", None, &config, Some(sample_duty()), None)
            .await
            .expect_err("a raw client cannot apply the duty");
        assert_duty_unsupported(err);
        assert_no_http(&server, &server.received_requests().await.expect("requests"));
    }

    /// Without a duty, the raw client calls the node.
    #[tokio::test]
    async fn produce_block_v4_by_calls_the_node() {
        let server = wiremock::MockServer::start().await;
        let client = raw_client(&server.uri());
        let deadline = tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("past");
        let err = client
            .produce_block_v4_by(
                1,
                "0xrandao",
                None,
                &beacon::BuilderConfig::default(),
                None,
                Some(deadline),
            )
            .await
            .expect_err("unmocked v4");
        assert!(!err.to_string().contains("duty-aware production requires BnManager"), "{err}");
        let hits = server.received_requests().await.expect("requests");
        assert!(!hits.is_empty(), "v4_by must reach the node");
    }

    // -- The default subscription POST with a duty watch --

    /// Counts the subscription POSTs. With a generation, each POST adds its
    /// step to the generation and fails with 503. The tests do not use the
    /// other methods.
    #[derive(Default)]
    struct SubscriptionCounter(std::sync::atomic::AtomicUsize, Option<(Arc<AtomicU64>, u64)>);

    #[async_trait]
    impl AttestationApi for SubscriptionCounter {
        fn admission_duty_fence(&self) -> Result<beacon::DutyFence, BeaconError> {
            Ok(beacon::DutyFence::open())
        }

        async fn get_attestation_data(
            &self,
            _slot: u64,
            _committee_index: u64,
        ) -> Result<AttestationDataResponse, BeaconError> {
            Err(BeaconError::Unsupported("get_attestation_data"))
        }

        async fn submit_attestation(
            &self,
            _attestations: &VersionedAttestation,
        ) -> Result<SubmitAttestationResult, BeaconError> {
            Err(BeaconError::Unsupported("submit_attestation"))
        }

        async fn get_aggregate_attestation(
            &self,
            _slot: u64,
            _attestation_data_root: &str,
            _committee_index: Option<u64>,
            _fork: ForkName,
        ) -> Result<VersionedAggregateAttestation, BeaconError> {
            Err(BeaconError::Unsupported("get_aggregate_attestation"))
        }

        async fn submit_aggregate_and_proofs(
            &self,
            _proofs: &VersionedSignedAggregateAndProof,
        ) -> Result<(), BeaconError> {
            Err(BeaconError::Unsupported("submit_aggregate_and_proofs"))
        }

        async fn submit_beacon_committee_subscriptions(
            &self,
            _subscriptions: &[BeaconCommitteeSubscription],
        ) -> Result<(), BeaconError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match &self.1 {
                Some((generation, step)) => {
                    generation.fetch_add(*step, std::sync::atomic::Ordering::SeqCst);
                    Err(BeaconError::ApiError { status: 503, message: String::new() })
                }
                None => Ok(()),
            }
        }

        async fn submit_sync_committee_subscriptions(
            &self,
            _subscriptions: &[SyncCommitteeSubscription],
        ) -> Result<(), BeaconError> {
            Err(BeaconError::Unsupported("submit_sync_committee_subscriptions"))
        }
    }

    /// Harper B2 (#1043 R1): while the duty watch holds, the default sends
    /// the POST. After the watch moves, the default must send no POST, and it
    /// must return `RevokedInFlight`.
    #[tokio::test]
    async fn the_default_subscription_post_checks_the_duty_watch() {
        use std::sync::atomic::Ordering;
        let counter = SubscriptionCounter::default();
        let generation = Arc::new(AtomicU64::new(0));
        let watch = beacon::DutyFence::at(0, Arc::clone(&generation));

        let sent = counter.submit_beacon_committee_subscriptions_fenced(&[], &watch).await;

        assert!(
            matches!(sent, Ok(())),
            "While the watch holds, the default must send the POST: {sent:?}"
        );
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            1,
            "While the watch holds, the default must send one POST."
        );

        generation.fetch_add(1, Ordering::SeqCst);
        let refused = counter.submit_beacon_committee_subscriptions_fenced(&[], &watch).await;

        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            1,
            "After the move, the default must send no POST."
        );
        assert!(
            matches!(refused, Err(BeaconError::RevokedInFlight)),
            "After the move, the default must return RevokedInFlight: {refused:?}"
        );
    }

    /// Self-check A1 (PR-A): the POST fails. While the duty watch holds, the
    /// default returns the error of the node. When the POST moves the watch,
    /// the default must return `RevokedInFlight`, not that error.
    #[tokio::test]
    async fn the_default_subscription_error_after_a_move_is_revoked_in_flight() {
        let generation = Arc::new(AtomicU64::new(0));
        let watch = beacon::DutyFence::at(0, Arc::clone(&generation));
        let failing =
            |step| SubscriptionCounter(Default::default(), Some((Arc::clone(&generation), step)));

        let held = failing(0).submit_beacon_committee_subscriptions_fenced(&[], &watch).await;
        let moved = failing(1).submit_beacon_committee_subscriptions_fenced(&[], &watch).await;

        assert!(
            matches!(held, Err(BeaconError::ApiError { status: 503, .. })),
            "While the watch holds, the default must return the error of the node: {held:?}"
        );
        assert!(
            matches!(moved, Err(BeaconError::RevokedInFlight)),
            "When the POST moves the watch, the default must return RevokedInFlight: {moved:?}"
        );
    }
}
