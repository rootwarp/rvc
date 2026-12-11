//! DVT `PeerSignerService` v2 implementation.
//!
//! This module provides the gRPC server implementation for the typed
//! `PeerSignerService` RPCs defined in `proto/signer.v2.proto`.
//!
//! # Security: `requester_index ↔ peer_cn` enforcement (C-3)
//!
//! Each `Partial*` request carries a `requester_index` field (field 1). The
//! server enforces that this value matches the `share_index` in the DVT
//! allow-list entry keyed by the peer's mTLS CN. Without this check, any
//! peer with a valid client certificate could claim any share index,
//! bypassing the cryptographic binding between identity and share position.
//!
//! # Pubkey-scoped slashing (Issue 2.5)
//!
//! The `PubkeyScopedDb` is scoped by `(pubkey, genesis_validators_root)` only.
//! A second request from any peer for `(pubkey-X, slot=42)` with a different root
//! is rejected (cross-CN double-sign protection).  The peer CN is passed to
//! `PubkeyScopedDb::new` for audit-log emission only — it does not affect the
//! slashing check.
//!
//! # spawn_blocking + block_on
//!
//! `StagedBlock<'_>` and `StagedAttestation<'_>` hold a
//! `parking_lot::MutexGuard` (`!Send`).  Holding them across an `.await` is
//! a compile error.  The same `spawn_blocking + Handle::block_on` pattern
//! used in `service.rs` is applied here.

use std::sync::Arc;

use observability::logging::{fields, record_display, TruncatedPubkey};
use tonic::{Request, Response, Status};
use tracing::Span;
use tree_hash::TreeHash;

use crate::audit;
use crate::config::DvtAllowedDuties;
use crate::dvt::allow_list::AllowedPeers;
use crate::dvt::types::ShareInfo;
use slashing::PubkeyScopedDb;

// V2 proto imports
use crate::proto::signer_v2::peer_signer_service_server::PeerSignerService;
use crate::proto::signer_v2::{
    PartialSignAttestationDataRequest, PartialSignBeaconBlockRequest,
    PartialSignBlockHeaderRequest, PartialSignPayloadAttestationRequest, PartialSignResponse,
    PartialSignRootRequest, PartialSignSyncCommitteeRequest, PartialSignTypedDutyRequest,
};

use slashing::SlashingDb;

use crate::grpc_common::{
    block_body_layout, decode_attestation_data, decode_beacon_block, decode_beacon_block_header,
    decode_block_fork_info, decode_fork_info, decode_payload_attestation_data,
    decode_proposer_preferences, root_duty_plan, validate_pubkey, validate_root32,
    validate_transport_fork_id,
};
use crate::proto::signer_v2::partial_sign_typed_duty_request::Duty as TypedDuty;
use crate::sign_plan::{
    plan_builder_registration, plan_sign, plan_voluntary_exit, PlanInput, SignPlan,
};
use eth_types::{SyncAggregatorSelectionData, ValidatorRegistrationV1, VoluntaryExit};

// ─────────────────────────────────────────────────────────────────────────────
// PeerSignerServiceImpl (v2)
// ─────────────────────────────────────────────────────────────────────────────

/// DVT `PeerSignerService` implementation for the v2 typed RPCs.
///
/// Enforces:
/// 1. The peer's mTLS CN is on the allow-list.
/// 2. The request's `requester_index` matches the CN's `share_index` in the
///    allow-list (closes C-3).
/// 3. EIP-3076 slashing protection for block and attestation RPCs, scoped
///    per peer CN (each peer has its own watermark namespace).
pub struct PeerSignerServiceImpl {
    /// Loaded share info, keyed by aggregate public key.
    shares: Arc<std::collections::HashMap<[u8; 48], ShareInfo>>,
    /// DVT allow-list loaded at startup from `dvt-allowed-peers.toml`.
    allow_list: Arc<AllowedPeers>,
    /// Slashing DB — `None` when slashing protection is disabled.
    slashing_db: Option<Arc<SlashingDb>>,
    /// Network genesis fork for builder-registration-idiom duties
    /// (`BUILDER_REQUEST_AUTH`). Must match HTTP/gRPC full-sign.
    genesis_fork_version: [u8; 4],
    allowed_duties: DvtAllowedDuties,
}

impl PeerSignerServiceImpl {
    /// Create a new service.
    ///
    /// `slashing_db` must be `Some` in production; pass `None` only when both
    /// `--disable-slashing-protection` and `RVC_ALLOW_INSECURE=true` are set.
    pub fn new(
        shares: Arc<std::collections::HashMap<[u8; 48], ShareInfo>>,
        allow_list: Arc<AllowedPeers>,
        slashing_db: Option<Arc<SlashingDb>>,
    ) -> Self {
        Self {
            shares,
            allow_list,
            slashing_db,
            genesis_fork_version: crate::sign_plan::builder_fork_version_mainnet(),
            allowed_duties: DvtAllowedDuties::default(),
        }
    }

    /// Each non-slashable handler calls this. The staging does it for the slashable ones.
    #[allow(clippy::result_large_err)]
    fn check_chain(&self, plan: &SignPlan) -> Result<(), Status> {
        match (&self.slashing_db, plan.gvr) {
            (Some(db), Some(gvr)) => db.check_chain(&gvr).map_err(slashing_err),
            _ => Ok(()),
        }
    }

    /// Set the duties that the operator of this node allows. Default: none.
    pub fn with_allowed_duties(mut self, allowed_duties: DvtAllowedDuties) -> Self {
        self.allowed_duties = allowed_duties;
        self
    }

    /// Set the network genesis fork used for `BUILDER_REQUEST_AUTH` plans.
    pub fn with_genesis_fork_version(mut self, genesis_fork_version: [u8; 4]) -> Self {
        self.genesis_fork_version = genesis_fork_version;
        self
    }

    #[allow(clippy::result_large_err)]
    fn require_db(&self) -> Result<&Arc<SlashingDb>, Status> {
        self.slashing_db.as_ref().ok_or_else(|| {
            Status::internal(
                "slashing protection database is not configured; \
                 restart with a valid --data-dir or --disable-slashing-protection + \
                 RVC_ALLOW_INSECURE=true",
            )
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

// Field validators + proto decode live in `crate::grpc_common` (shared with SignerService).

fn slashing_err(e: slashing::SlashingError) -> Status {
    use slashing::SlashingError;
    match e {
        SlashingError::SlashableBlock(_) | SlashingError::SlashableAttestation(_) => {
            // Terminal rejection log for the DVT partial-sign path: the slashing
            // crate logs the decision at debug, so this is the one record at the
            // layer that treats the rejection as terminal. It MUST be `error!`:
            // rvc-signer's default EnvFilter is ERROR-only (RUST_LOG unset), so a
            // warn! here would be dropped and the rejection would go unlogged.
            tracing::error!(error = %e, "DVT partial sign rejected by slashing protection");
            Status::failed_precondition(format!("slashing protection violation: {e}"))
        }
        _ => Status::failed_precondition(format!("slashing check failed: {e}")),
    }
}

/// Status for a partial-sign blocking task that did not finish. The log and
/// the status give the kind; the log also gives the task id. The text of
/// `err` can contain the panic payload, thus it is not used.
fn blocking_task_status(op: &'static str, err: &tokio::task::JoinError) -> Status {
    let kind = crate::join_failure::kind(err);
    // `error!`: rvc-signer's default EnvFilter is ERROR-only.
    tracing::error!(op, task_id = %err.id(), kind, "DVT partial sign: blocking task did not finish");
    Status::internal(format!("{op} blocking task {kind}"))
}

fn pubkey_hex(pubkey: &[u8; 48]) -> String {
    format!("0x{}", hex::encode(pubkey))
}

/// Sign the given `signing_root` using the share's secret key.
#[allow(clippy::result_large_err)]
fn partial_sign_with_share(signing_root: &[u8; 32], share: &ShareInfo) -> Result<[u8; 96], Status> {
    const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    #[cfg(test)]
    tests::maybe_panic_in_partial_sign(&share.aggregate_pubkey);
    let sk = blst::min_pk::SecretKey::from_bytes(&*share.scalar_bytes)
        .map_err(|_| Status::internal("invalid share scalar bytes"))?;
    let sig = sk.sign(signing_root, BLS_DST, &[]);
    Ok(sig.to_bytes())
}

/// Authenticate the peer and validate `requester_index`.
///
/// Returns the peer's allow-list entry on success.
#[allow(clippy::result_large_err)]
fn authenticate_peer<'a>(
    allow_list: &'a AllowedPeers,
    peer_cn: &str,
    requester_index: u64,
) -> Result<&'a crate::dvt::allow_list::AllowedPeer, Status> {
    let allowed = allow_list.lookup_by_cn(peer_cn).ok_or_else(|| {
        Status::unauthenticated(format!("peer CN '{peer_cn}' is not on the DVT allow-list"))
    })?;

    if allowed.share_index != requester_index {
        return Err(Status::unauthenticated(format!(
            "requester_index mismatch: allow-list assigns {peer_cn} share_index={}, \
             but request carries requester_index={requester_index}",
            allowed.share_index
        )));
    }

    Ok(allowed)
}

/// Re-hash `data` and require it to equal the requester's planned `object_root`.
///
/// `object_root` is required (exactly 32 bytes). Empty/short values are
/// `InvalidArgument` so agreement cannot be skipped by omitting the field.
#[allow(clippy::result_large_err)]
fn agree_payload_attestation_object_root(
    data: &eth_types::PayloadAttestationData,
    requested_object_root: &[u8],
) -> Result<[u8; 32], Status> {
    use tree_hash::TreeHash;
    let requested = validate_root32(requested_object_root, "object_root")?;
    let computed = data.tree_hash_root().0;
    if requested != computed {
        return Err(Status::failed_precondition(
            "payload attestation data does not re-hash to the requested object_root",
        ));
    }
    Ok(computed)
}

// ─────────────────────────────────────────────────────────────────────────────
// PeerSignerService v2 impl
// ─────────────────────────────────────────────────────────────────────────────

#[tonic::async_trait]
impl PeerSignerService for PeerSignerServiceImpl {
    // ── PartialSignBeaconBlock ────────────────────────────────────────────────

    /// `signer.v2.PeerSignerService/PartialSignBeaconBlock` (ARCH-7i).
    ///
    /// Enforcement: `GateRouting::SlashingScopedShare` via `stage_block`.
    /// Not `SigningGate`-routed.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_beacon_block",
        skip_all,
        fields(pubkey, slot, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_beacon_block(
        &self,
        req: Request<PartialSignBeaconBlockRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        // Extract Arc clones at the start so all borrows of `self` end here.
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);
        let db_arc: Arc<SlashingDb> = Arc::clone(self.require_db()?);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        // 1. Authenticate peer: CN on allow-list AND requester_index matches.
        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);

        // 2. Validate fields.
        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;

        // 3. Decode block and compute signing root via shared plan engine.
        let block = decode_beacon_block(&r.block_ssz, r.fork_id)?;
        let slot = block.slot;
        Span::current().record("slot", slot);

        // SEC-6c: typed body leaf — malformed Electra body SSZ must error, not panic.
        let object_root =
            block.try_tree_hash_root_for_layout(block_body_layout(r.fork_id)?).map_err(|e| {
                Status::invalid_argument(format!("invalid block body for tree_hash_root: {e}"))
            })?;
        let plan =
            plan_sign(&PlanInput::Block { object_root: object_root.0, slot, fork_version, gvr });
        let signing_root = plan.signing_root;
        let signing_root_hex = Some(hex::encode(signing_root));

        // 4. Get share — clone to own, then explicitly drop the Arc<HashMap> so the
        // borrow checker sees the borrow of `shares` is finished before spawn_blocking.
        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        // 5. Stage → sign → commit.
        let scoped = PubkeyScopedDb::new(db_arc, peer_cn.clone(), gvr);
        let peer_cn_for_log = peer_cn;

        // spawn_blocking is required because StagedBlock holds a !Send MutexGuard.
        let span = tracing::Span::current();
        let sig = tokio::task::spawn_blocking(move || -> Result<[u8; 96], Status> {
            let _enter = span.enter();
            let (staged, audit) = scoped
                .stage_block(&pubkey_hex_str, slot, signing_root_hex)
                .map_err(slashing_err)?;

            let sign_result = partial_sign_with_share(&signing_root, &share);

            match sign_result {
                Ok(sig) => {
                    // Emit after commit attempt regardless of success (matches StagedRow bridge).
                    let commit_result = staged
                        .commit()
                        .map_err(|e| Status::internal(format!("slashing DB commit failed: {e}")));
                    audit.emit();
                    commit_result?;
                    Ok(sig)
                }
                Err(e) => {
                    staged.discard();
                    audit.emit();
                    Err(e)
                }
            }
        })
        .await
        .map_err(|join_err| blocking_task_status("partial_sign_beacon_block", &join_err))??;

        tracing::info!(
            pubkey = %pubkey_hex(&pubkey),
            slot,
            peer_cn = %peer_cn_for_log,
            share_index,
            "partial_sign_beacon_block: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    // ── PartialSignAttestationData ────────────────────────────────────────────

    /// `signer.v2.PeerSignerService/PartialSignAttestationData` (ARCH-7i).
    ///
    /// Enforcement: `GateRouting::SlashingScopedShare` via `stage_attestation`.
    /// Not `SigningGate`-routed.
    ///
    /// `fork_id` does not change the partial signature: the handler does not read it.
    /// The domain comes from `fork_info` only, and `AttestationData` has one layout in
    /// each fork. Thus `decode_fork_info` is sufficient.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_attestation_data",
        skip_all,
        fields(pubkey, source_epoch, target_epoch, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_attestation_data(
        &self,
        req: Request<PartialSignAttestationDataRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        // Extract Arc clones at start so all borrows of `self` end here.
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);
        let db_arc: Arc<SlashingDb> = Arc::clone(self.require_db()?);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        // 1. Authenticate.
        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);

        // 2. Validate.
        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        let (fork_version, gvr) = decode_fork_info(r.fork_info)?;

        // 3. Decode AttestationData from proto fields; plan via shared engine.
        let (att_data, source_epoch, target_epoch) = decode_attestation_data(r.data)?;
        Span::current().record("source_epoch", source_epoch);
        Span::current().record("target_epoch", target_epoch);

        let plan = plan_sign(&PlanInput::Attestation { data: att_data, fork_version, gvr });
        let signing_root = plan.signing_root;
        let signing_root_hex = Some(hex::encode(signing_root));

        // 4. Get share — clone to own, explicitly drop Arc<HashMap>.
        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        // 5. Stage → sign → commit.
        let scoped = PubkeyScopedDb::new(db_arc, peer_cn.clone(), gvr);
        let peer_cn_for_log = peer_cn;

        // spawn_blocking is required because StagedAttestation holds a !Send MutexGuard.
        let span = tracing::Span::current();
        let sig = tokio::task::spawn_blocking(move || -> Result<[u8; 96], Status> {
            let _enter = span.enter();
            let (staged, audit) = scoped
                .stage_attestation(&pubkey_hex_str, source_epoch, target_epoch, signing_root_hex)
                .map_err(slashing_err)?;

            let sign_result = partial_sign_with_share(&signing_root, &share);

            match sign_result {
                Ok(sig) => {
                    // Emit after commit attempt regardless of success (matches StagedRow bridge).
                    let commit_result = staged
                        .commit()
                        .map_err(|e| Status::internal(format!("slashing DB commit failed: {e}")));
                    audit.emit();
                    commit_result?;
                    Ok(sig)
                }
                Err(e) => {
                    staged.discard();
                    audit.emit();
                    Err(e)
                }
            }
        })
        .await
        .map_err(|join_err| blocking_task_status("partial_sign_attestation_data", &join_err))??;

        tracing::info!(
            pubkey = %pubkey_hex(&pubkey),
            source_epoch,
            target_epoch,
            peer_cn = %peer_cn_for_log,
            share_index,
            "partial_sign_attestation_data: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    // ── PartialSignSyncCommittee ──────────────────────────────────────────────

    /// `signer.v2.PeerSignerService/PartialSignSyncCommittee` (ARCH-7j).
    ///
    /// Enforcement: `GateRouting::NonSlashable` (FR-P0-3 / DOMAIN_SYNC_COMMITTEE).
    /// No `SLASHING_STAGE_METHODS` member — sync is not slashable.
    ///
    /// `fork_id` does not change the partial signature: the handler does not read it.
    /// The domain comes from `fork_info` only, and the message is a root. Thus
    /// `decode_fork_info` is sufficient.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_sync_committee",
        skip_all,
        fields(pubkey, slot, peer_cn, share_index)
    )]
    async fn partial_sign_sync_committee(
        &self,
        req: Request<PartialSignSyncCommitteeRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        // Extract Arc clones at start so all borrows of `self` end here.
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        // 1. Authenticate.
        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);

        // 2. Validate.
        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        let (fork_version, gvr) = decode_fork_info(r.fork_info)?;

        let slot = r.slot;
        let beacon_block_root = validate_root32(&r.beacon_block_root, "beacon_block_root")?;
        Span::current().record("slot", slot);

        // 3. Signing root via shared plan engine (DOMAIN_SYNC_COMMITTEE).
        let plan =
            plan_sign(&PlanInput::SyncCommitteeMessage { beacon_block_root, fork_version, gvr });
        self.check_chain(&plan)?;
        let signing_root = plan.signing_root;

        // 4. Get share — clone to own, explicitly drop Arc<HashMap>.
        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        // 5. Sign directly — no slashing check for sync committee (FR-P0-3).
        let sig = partial_sign_with_share(&signing_root, &share)?;

        tracing::info!(
            pubkey = %pubkey_hex_str,
            slot,
            peer_cn = %peer_cn,
            share_index,
            "partial_sign_sync_committee: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    // ── PartialSignPayloadAttestation ─────────────────────────────────────────

    /// `signer.v2.PeerSignerService/PartialSignPayloadAttestation` (4.11b).
    ///
    /// Enforcement: `GateRouting::NonSlashable` (`DOMAIN_PTC_ATTESTER`).
    /// No `PubkeyScopedDb` stage/commit — PTC is not slashable.
    ///
    /// Agreement: re-hash decoded `PayloadAttestationData` against the requester's
    /// planned `object_root`. `fork_version` / `gvr` come from `fork_info` (no BN).
    ///
    /// `fork_id` does not change the partial signature: the handler checks only its
    /// range with `validate_transport_fork_id`, before `fork_info` and the share
    /// lookup. The domain comes from `fork_info` only, and `PayloadAttestationData`
    /// has one layout. Thus `decode_fork_info` is sufficient.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_payload_attestation",
        skip_all,
        fields(pubkey, slot, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_payload_attestation(
        &self,
        req: Request<PartialSignPayloadAttestationRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        // 1. Authenticate.
        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);

        // 2. Validate pubkey, then fork_id and fork_info — reject a malformed
        // fork_version before the share map is consulted.
        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        validate_transport_fork_id(r.fork_id)?;
        let (fork_version, gvr) = decode_fork_info(r.fork_info)?;

        // 3. Decode data; planned object_root must match the re-hash (4.11b agreement).
        let data = decode_payload_attestation_data(r.data)?;
        Span::current().record("slot", data.slot);

        let object_root = agree_payload_attestation_object_root(&data, &r.object_root)?;
        let plan = plan_sign(&PlanInput::PayloadAttestation { object_root, fork_version, gvr });
        self.check_chain(&plan)?;
        let signing_root = plan.signing_root;

        // 4. Get share — clone to own, explicitly drop Arc<HashMap>.
        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        // 5. Sign directly — no slashing check for PTC.
        let sig = partial_sign_with_share(&signing_root, &share)?;

        tracing::info!(
            pubkey = %pubkey_hex_str,
            slot = data.slot,
            peer_cn = %peer_cn,
            share_index,
            "partial_sign_payload_attestation: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    /// `signer.v2.PeerSignerService/PartialSignBlockHeader` (4.20b).
    ///
    /// Slashable: hashes the 5-leaf header and stages `slot` from the same
    /// message via `PubkeyScopedDb`. Transport fork identity uses
    /// `ForkName::try_from` (Gloas=7 is valid).
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_block_header",
        skip_all,
        fields(pubkey, slot, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_block_header(
        &self,
        req: Request<PartialSignBlockHeaderRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);
        let db_arc: Arc<SlashingDb> = Arc::clone(self.require_db()?);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);

        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        validate_transport_fork_id(r.fork_id)?;
        let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
        let header = decode_beacon_block_header(r.header)?;
        let slot = header.slot;
        Span::current().record("slot", slot);

        let object_root = header.tree_hash_root().0;
        let plan = plan_sign(&PlanInput::Block { object_root, slot, fork_version, gvr });
        let signing_root = plan.signing_root;
        let signing_root_hex = Some(hex::encode(signing_root));

        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        let scoped = PubkeyScopedDb::new(db_arc, peer_cn.clone(), gvr);
        let peer_cn_for_log = peer_cn;

        let span = tracing::Span::current();
        let sig = tokio::task::spawn_blocking(move || -> Result<[u8; 96], Status> {
            let _enter = span.enter();
            let (staged, audit) = scoped
                .stage_block(&pubkey_hex_str, slot, signing_root_hex)
                .map_err(slashing_err)?;

            let sign_result = partial_sign_with_share(&signing_root, &share);

            match sign_result {
                Ok(sig) => {
                    let commit_result = staged
                        .commit()
                        .map_err(|e| Status::internal(format!("slashing DB commit failed: {e}")));
                    audit.emit();
                    commit_result?;
                    Ok(sig)
                }
                Err(e) => {
                    staged.discard();
                    audit.emit();
                    Err(e)
                }
            }
        })
        .await
        .map_err(|join_err| blocking_task_status("partial_sign_block_header", &join_err))??;

        tracing::info!(
            pubkey = %pubkey_hex(&pubkey),
            slot,
            peer_cn = %peer_cn_for_log,
            share_index,
            "partial_sign_block_header: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    /// `signer.v2.PeerSignerService/PartialSignRoot` (4.20b).
    ///
    /// Non-slashable: no `PubkeyScopedDb` stage/commit. Same duty mapping as
    /// `SignRoot`.
    ///
    /// `fork_id` does not change the partial signature: the handler checks only its
    /// range. The requester hashed the object, thus the peer signs a root and has no
    /// layout to select. The domain comes from `fork_info`, or from the genesis fork
    /// version for a builder request. Thus `decode_fork_info` is sufficient.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_root",
        skip_all,
        fields(pubkey, duty, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_root(
        &self,
        req: Request<PartialSignRootRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        let allow_list = Arc::clone(&self.allow_list);
        let shares = Arc::clone(&self.shares);

        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());

        let r = req.into_inner();

        let share_index = {
            let allowed = authenticate_peer(&allow_list, &peer_cn, r.requester_index)?;
            allowed.share_index
        };
        Span::current().record("share_index", share_index);
        Span::current().record("duty", r.duty);

        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );

        validate_transport_fork_id(r.fork_id)?;
        let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
        // The fee recipient is not visible in a root.
        if r.duty == crate::proto::signer_v2::Duty::ProposerPreferences as i32 {
            return Err(Status::permission_denied(
                "proposer preferences need PartialSignTypedDuty: update the DVT peer",
            ));
        }
        let object_root = validate_root32(&r.object_root, "object_root")?;
        let planned =
            root_duty_plan(r.duty, object_root, fork_version, gvr, self.genesis_fork_version)?;
        let plan = plan_sign(&planned.input);
        self.check_chain(&plan)?;
        let signing_root = plan.signing_root;

        let share =
            shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?.clone();
        // Response index is this node's Shamir share, not the requester's allow-list index.
        let signing_share_index = share.index;
        drop(shares);

        let sig = partial_sign_with_share(&signing_root, &share)?;

        tracing::info!(
            pubkey = %pubkey_hex_str,
            duty = r.duty,
            peer_cn = %peer_cn,
            share_index,
            "partial_sign_root: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: signing_share_index,
        }))
    }

    /// `signer.v2.PeerSignerService/PartialSignTypedDuty` (#1127).
    ///
    /// Non-slashable. Computes the signing root from the fields of the duty.
    ///
    /// The request has no `fork_id`. The domain comes from `fork_info`, or from the
    /// genesis fork version for a builder registration. A voluntary exit must not get a
    /// fork check: EIP-7044 caps its `current_version` at Capella.
    #[tracing::instrument(
        name = "signer.dvt.partial_sign_typed_duty",
        skip_all,
        fields(pubkey, peer_cn, share_index)
    )]
    #[allow(clippy::result_large_err)]
    async fn partial_sign_typed_duty(
        &self,
        req: Request<PartialSignTypedDutyRequest>,
    ) -> Result<Response<PartialSignResponse>, Status> {
        let peer_cn = audit::cn::extract_client_cn(&req);
        Span::current().record("peer_cn", peer_cn.as_str());
        let r = req.into_inner();
        let share_index =
            authenticate_peer(&self.allow_list, &peer_cn, r.requester_index)?.share_index;
        Span::current().record("share_index", share_index);

        let pubkey = validate_pubkey(&r.pubkey)?;
        let pubkey_hex_str = pubkey_hex(&pubkey);
        record_display(
            &tracing::Span::current(),
            fields::PUBKEY,
            TruncatedPubkey::new(pubkey_hex_str.as_str()),
        );
        let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
        let duty = r.duty.ok_or_else(|| Status::invalid_argument("duty required"))?;
        let allowed = self.allowed_duties.check(&duty);
        if let TypedDuty::VoluntaryExit(d) = &duty {
            tracing::warn!(
                pubkey = %pubkey_hex_str,
                peer_cn = %peer_cn,
                epoch = d.epoch,
                validator_index = d.validator_index,
                allowed = allowed.is_ok(),
                "a DVT peer asks for a partial signature of a voluntary exit"
            );
        }
        if let Err(reason) = allowed {
            tracing::warn!(
                pubkey = %pubkey_hex_str,
                peer_cn = %peer_cn,
                reason,
                "refused a duty of a DVT peer"
            );
            return Err(Status::permission_denied(reason));
        }
        let plan = match duty {
            TypedDuty::RandaoEpoch(epoch) => {
                plan_sign(&PlanInput::Randao { epoch, fork_version, gvr })
            }
            TypedDuty::AggregationSlot(slot) => {
                plan_sign(&PlanInput::AggregationSlot { slot, fork_version, gvr })
            }
            TypedDuty::SyncSelection(d) => plan_sign(&PlanInput::SyncCommitteeSelection {
                data: SyncAggregatorSelectionData {
                    slot: d.slot,
                    subcommittee_index: d.subcommittee_index,
                },
                fork_version,
                gvr,
            }),
            TypedDuty::VoluntaryExit(d) => plan_voluntary_exit(
                &VoluntaryExit { epoch: d.epoch, validator_index: d.validator_index },
                fork_version,
                gvr,
            ),
            TypedDuty::BuilderRegistration(d) => {
                let fee_recipient: [u8; 20] = d
                    .fee_recipient
                    .as_slice()
                    .try_into()
                    .map_err(|_| Status::invalid_argument("fee_recipient must be 20 bytes"))?;
                let (gas_limit, timestamp) = (d.gas_limit, d.timestamp);
                plan_builder_registration(
                    &ValidatorRegistrationV1 { fee_recipient, gas_limit, timestamp, pubkey },
                    self.genesis_fork_version,
                )
            }
            TypedDuty::ProposerPreferences(d) => {
                let object_root = decode_proposer_preferences(&d)?.tree_hash_root().0;
                plan_sign(&PlanInput::ProposerPreferences { object_root, fork_version, gvr })
            }
        };
        self.check_chain(&plan)?;

        let share =
            self.shares.get(&pubkey).ok_or_else(|| Status::not_found("unknown public key"))?;
        let sig = partial_sign_with_share(&plan.signing_root, share)?;
        tracing::info!(
            pubkey = %pubkey_hex_str,
            peer_cn = %peer_cn,
            share_index,
            "partial_sign_typed_duty: success"
        );
        Ok(Response::new(PartialSignResponse {
            partial_signature: sig.to_vec(),
            share_index: share.index,
        }))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // Gate 1: tests round-trip raw key bytes for assertions; not a logging surface
    use std::collections::HashMap;
    use std::sync::Arc;

    use zeroize::Zeroizing;

    use super::*;
    use crate::dvt::allow_list::{AllowedPeer, AllowedPeers};
    use crate::dvt::types::ShareInfo;

    /// Issue 2.7: the DVT terminal slashing-rejection log MUST be `error!` so it
    /// survives rvc-signer's default ERROR-only EnvFilter (RUST_LOG unset). A
    /// `warn!` here would be dropped and the rejection would go unlogged.
    #[test]
    #[tracing_test::traced_test]
    fn test_dvt_slashing_rejection_logged_at_error() {
        let _status = slashing_err(slashing::SlashingError::SlashableBlock(
            slashing::BlockSlashingViolation::DoubleBlockProposal { slot: 42 },
        ));
        logs_assert(|lines: &[&str]| {
            let line = lines
                .iter()
                .find(|l| l.contains("DVT partial sign rejected by slashing protection"))
                .ok_or_else(|| "no DVT slashing-rejection log captured".to_string())?;
            if !line.contains("ERROR") {
                return Err(format!(
                    "DVT rejection must be ERROR to survive the default filter: {line}"
                ));
            }
            Ok(())
        });
    }

    /// Aggregate pubkeys whose partial sign panics. Each test uses a new key.
    static PANIC_IN_PARTIAL_SIGN: std::sync::Mutex<Vec<[u8; 48]>> =
        std::sync::Mutex::new(Vec::new());

    pub(super) fn maybe_panic_in_partial_sign(aggregate_pubkey: &[u8; 48]) {
        let armed = PANIC_IN_PARTIAL_SIGN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(aggregate_pubkey);
        if armed {
            panic!("injected partial sign panic sentinel-1168-peer-service");
        }
    }

    /// A service with one share whose partial sign panics.
    fn panicking_service() -> ([u8; 48], PeerSignerServiceImpl) {
        let (pk, share) = make_share(1);
        PANIC_IN_PARTIAL_SIGN.lock().unwrap_or_else(|e| e.into_inner()).push(pk);
        let svc =
            make_service(vec![(pk, share)], make_allow_list(vec![("unknown", 1)]), Some(make_db()));
        (pk, svc)
    }

    /// #1168: a panic in the blocking task of each of the three handlers that
    /// use one gives an `Internal` status with the kind, and no part of the
    /// panic payload in the status or the log.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn a_panic_in_each_blocking_handler_returns_and_logs_no_payload() {
        let (pk, svc) = panicking_service();
        let block = svc
            .partial_sign_beacon_block(Request::new(PartialSignBeaconBlockRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                block_ssz: sample_block_ssz(42),
                fork_id: 4,
            }))
            .await;
        let (pk, svc) = panicking_service();
        let attestation = svc
            .partial_sign_attestation_data(Request::new(PartialSignAttestationDataRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                data: Some(sample_attestation_data_proto()),
                fork_id: 4,
            }))
            .await;
        let (pk, svc) = panicking_service();
        let header = svc
            .partial_sign_block_header(Request::new(PartialSignBlockHeaderRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                header: Some(sample_header(77)),
                fork_id: 7,
            }))
            .await;

        for (op, result) in [
            ("partial_sign_beacon_block", block.map(|_| ())),
            ("partial_sign_attestation_data", attestation.map(|_| ())),
            ("partial_sign_block_header", header.map(|_| ())),
        ] {
            let status = result.expect_err("the handler fails");
            assert!(!format!("{status:?}").contains("sentinel"), "{op}: {status:?}");
            assert_eq!(status.code(), tonic::Code::Internal, "{op}");
            assert_eq!(status.message(), format!("{op} blocking task panicked"));
        }
        assert!(!logs_contain("sentinel"), "the log has the panic payload");
        assert!(logs_contain("DVT partial sign: blocking task did not finish"));
    }

    /// #1168: a panicked partial-sign task gives a status and an ERROR log
    /// with the kind, and no part of the panic payload.
    #[tokio::test(flavor = "current_thread")]
    #[tracing_test::traced_test]
    async fn a_panicked_blocking_task_status_has_no_payload() {
        let err = tokio::task::spawn_blocking(|| panic!("sentinel-1168-peer-service"))
            .await
            .expect_err("the task panics");

        let status = blocking_task_status("partial_sign_beacon_block", &err);

        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.message(), "partial_sign_beacon_block blocking task panicked");
        assert!(!format!("{status:?}").contains("sentinel"), "{status:?}");
        assert!(!logs_contain("sentinel"), "the log has the panic payload");
        let task_id = format!("task_id={}", err.id());
        logs_assert(|lines: &[&str]| {
            let line = lines
                .iter()
                .find(|l| l.contains("DVT partial sign: blocking task did not finish"))
                .ok_or_else(|| "no blocking-task log".to_string())?;
            if line.contains("ERROR")
                && line.contains("kind=\"panicked\"")
                && line.contains(&task_id)
            {
                Ok(())
            } else {
                Err(format!("expected ERROR with kind and {task_id}: {line}"))
            }
        });
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_blocking_task_status_says_cancelled() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("cancelled");

        let status = blocking_task_status("partial_sign_block_header", &err);

        assert_eq!(status.message(), "partial_sign_block_header blocking task cancelled");
    }

    fn make_share(index: u64) -> ([u8; 48], ShareInfo) {
        let sk = crypto::SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let scalar_bytes = Zeroizing::new(sk.to_bytes());
        let share = ShareInfo { index, threshold: 2, total: 3, scalar_bytes, aggregate_pubkey: pk };
        (pk, share)
    }

    fn make_allow_list(entries: Vec<(&str, u64)>) -> Arc<AllowedPeers> {
        Arc::new(AllowedPeers {
            peers: entries
                .into_iter()
                .map(|(cn, idx)| AllowedPeer {
                    peer_cn: cn.to_string(),
                    share_index: idx,
                    addr: None,
                })
                .collect(),
        })
    }

    fn make_db() -> Arc<SlashingDb> {
        // In-memory: avoids SEC-3 CorruptOrEmpty on 0-byte NamedTempFile paths.
        Arc::new(SlashingDb::open_in_memory().expect("open test DB"))
    }

    fn make_service(
        shares: Vec<([u8; 48], ShareInfo)>,
        allow_list: Arc<AllowedPeers>,
        db: Option<Arc<SlashingDb>>,
    ) -> PeerSignerServiceImpl {
        let map: HashMap<[u8; 48], ShareInfo> = shares.into_iter().collect();
        PeerSignerServiceImpl::new(Arc::new(map), allow_list, db)
    }

    fn sample_fork_info() -> crate::proto::signer_v2::ForkInfo {
        crate::proto::signer_v2::ForkInfo {
            previous_version: vec![0x04, 0x00, 0x00, 0x00],
            current_version: vec![0x04, 0x00, 0x00, 0x00],
            epoch: 0,
            genesis_validators_root: vec![0x00; 32],
        }
    }

    fn sample_block_ssz(slot: u64) -> Vec<u8> {
        use eth_types::{encode_beacon_block_ssz, BeaconBlock};
        let block = BeaconBlock {
            slot,
            proposer_index: 1,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body: eth_types::external_vector_deneb_body().as_ssz_bytes(),
        };
        encode_beacon_block_ssz(&block, 4)
    }

    fn sample_attestation_data_proto() -> crate::proto::signer_v2::AttestationData {
        crate::proto::signer_v2::AttestationData {
            slot: 10,
            index: 0,
            beacon_block_root: vec![0xAB; 32],
            source: Some(crate::proto::signer_v2::Checkpoint { epoch: 1, root: vec![0x01; 32] }),
            target: Some(crate::proto::signer_v2::Checkpoint { epoch: 2, root: vec![0x02; 32] }),
        }
    }

    // ── authenticate_peer unit tests ─────────────────────────────────────────

    #[test]
    fn test_authenticate_peer_success() {
        let al = make_allow_list(vec![("peer-A", 1)]);
        let result = authenticate_peer(&al, "peer-A", 1);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().share_index, 1);
    }

    #[test]
    fn test_authenticate_peer_cn_not_on_list() {
        let al = make_allow_list(vec![("peer-A", 1)]);
        let err = authenticate_peer(&al, "peer-X", 1).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("not on the DVT allow-list"));
    }

    #[test]
    fn test_authenticate_peer_requester_index_mismatch() {
        let al = make_allow_list(vec![("peer-A", 1)]);
        let err = authenticate_peer(&al, "peer-A", 2).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("mismatch"));
    }

    // ── partial_sign_beacon_block unit tests ──────────────────────────────────

    #[tokio::test]
    async fn test_partial_sign_block_happy_path() {
        // Without TLS, extract_client_cn returns "unknown".
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let req = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });

        let resp = svc.partial_sign_beacon_block(req).await.unwrap();
        let inner = resp.into_inner();
        assert_eq!(inner.partial_signature.len(), 96);
        assert_eq!(inner.share_index, 1);
    }

    #[tokio::test]
    async fn partial_sign_block_decodes_the_body_with_the_layout_of_its_fork_id() {
        use eth_types::encode_beacon_block_ssz;
        let deneb = encode_beacon_block_ssz(&eth_types::external_vector_deneb_block(), 4);
        let electra = encode_beacon_block_ssz(&eth_types::external_vector_electra_block(), 5);
        for (fork_id, block_ssz, signs) in [
            (4, &deneb, true),
            (5, &electra, true),
            (6, &electra, true),
            (4, &electra, false),
            (5, &deneb, false),
            (3, &deneb, false),
            (3, &electra, false),
            (7, &electra, false),
            (8, &electra, false),
        ] {
            let (pk, share) = make_share(1);
            let al = make_allow_list(vec![("unknown", 1)]);
            let result = make_service(vec![(pk, share)], al, Some(make_db()))
                .partial_sign_beacon_block(Request::new(PartialSignBeaconBlockRequest {
                    requester_index: 1,
                    pubkey: pk.to_vec(),
                    fork_info: Some(sample_fork_info()),
                    block_ssz: block_ssz.clone(),
                    fork_id,
                }))
                .await;
            let want = if signs { None } else { Some(tonic::Code::InvalidArgument) };
            assert_eq!(result.err().map(|e| e.code()), want, "fork_id {fork_id}");
        }
    }

    #[tokio::test]
    async fn partial_block_sign_rejects_a_fork_id_of_another_fork_than_current_version() {
        use eth_types::encode_beacon_block_ssz;
        let mainnet = eth_types::NetworkPreset::mainnet().genesis_validators_root;
        let devnet = [0xab; 32];
        for (gvr, version, fork_id, signs) in [
            (mainnet, [4, 0, 0, 0], 4, true),
            (mainnet, [5, 0, 0, 0], 5, true),
            (mainnet, [6, 0, 0, 0], 6, true),
            (mainnet, [4, 0, 0, 0], 5, false),
            (mainnet, [3, 0, 0, 0], 4, false),
            (mainnet, [5, 0, 0, 0], 6, false),
            (mainnet, [6, 0, 0, 0], 5, false),
            // Not a mainnet version: a shadow fork keeps the root.
            (mainnet, [0x10, 0, 0, 0x38], 5, true),
            (devnet, [4, 0, 0, 0], 5, true),
            (devnet, [0x60, 0, 0, 0x38], 4, true),
        ] {
            let block = if fork_id == 4 {
                eth_types::external_vector_deneb_block()
            } else {
                eth_types::external_vector_electra_block()
            };
            let fork_info = Some(crate::proto::signer_v2::ForkInfo {
                previous_version: version.to_vec(),
                current_version: version.to_vec(),
                epoch: 0,
                genesis_validators_root: gvr.to_vec(),
            });
            let (pk, share) = make_share(1);
            let al = make_allow_list(vec![("unknown", 1)]);
            let full_db = make_db();
            let svc = make_service(vec![(pk, share.clone())], al, Some(Arc::clone(&full_db)));
            let full = svc
                .partial_sign_beacon_block(Request::new(PartialSignBeaconBlockRequest {
                    requester_index: 1,
                    pubkey: pk.to_vec(),
                    fork_info: fork_info.clone(),
                    block_ssz: encode_beacon_block_ssz(&block, fork_id),
                    fork_id,
                }))
                .await;
            let al = make_allow_list(vec![("unknown", 1)]);
            let header_db = make_db();
            let header = make_service(vec![(pk, share)], al, Some(Arc::clone(&header_db)))
                .partial_sign_block_header(Request::new(PartialSignBlockHeaderRequest {
                    requester_index: 1,
                    pubkey: pk.to_vec(),
                    fork_info,
                    header: Some(crate::proto::signer_v2::BeaconBlockHeader {
                        slot: 1,
                        proposer_index: 1,
                        parent_root: vec![0x11; 32],
                        state_root: vec![0x22; 32],
                        body_root: vec![0x33; 32],
                    }),
                    fork_id,
                }))
                .await;
            let want = if signs { None } else { Some(tonic::Code::InvalidArgument) };
            for (rpc, result, db) in [("full", full, full_db), ("header", header, header_db)] {
                let case = format!("{rpc}, version {version:02x?}, fork_id {fork_id}");
                assert_eq!(result.err().map(|e| e.code()), want, "{case}");
                let rows = db.get_blocks(&pubkey_hex(&pk)).unwrap().len();
                assert_eq!(rows, usize::from(signs), "slashing rows: {case}");
            }
        }
    }

    #[tokio::test]
    async fn test_partial_sign_block_unauth_cn_not_on_allow_list() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("peer-A", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let req = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        // CN extracted from the request without TLS info → "unknown"
        let err = svc.partial_sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn test_partial_sign_block_unauth_requester_index_mismatch() {
        let (pk, share) = make_share(1);
        // TLS info absent → CN = "unknown"; allow-list says "unknown" → 1
        // but request sends requester_index=2 → mismatch
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let req = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 2, // mismatch: allow-list says "unknown" → 1
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });

        let err = svc.partial_sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(err.message().contains("mismatch"));
    }

    #[tokio::test]
    async fn test_partial_sign_block_replay_rejected() {
        let (pk, share1) = make_share(1);
        let share2 = ShareInfo {
            index: share1.index,
            threshold: share1.threshold,
            total: share1.total,
            scalar_bytes: share1.scalar_bytes.clone(),
            aggregate_pubkey: share1.aggregate_pubkey,
        };
        // CN will be "unknown" (no TLS); allow-list maps "unknown" → 1
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share1)], Arc::clone(&al), Some(Arc::clone(&db)));

        // First request — slot 42
        let req1 = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        svc.partial_sign_beacon_block(req1).await.expect("first sign succeeded");

        // Second request — same slot 42, different block body (different signing root)
        let mut different_body = sample_block_ssz(42);
        for b in &mut different_body[16..48] {
            *b ^= 0xFF;
        }
        let req2 = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: different_body,
            fork_id: 4,
        });

        let svc2 = make_service(vec![(pk, share2)], al, Some(db));
        let err = svc2.partial_sign_beacon_block(req2).await.unwrap_err();
        assert!(
            err.code() == tonic::Code::FailedPrecondition || err.code() == tonic::Code::Aborted,
            "expected slashing rejection, got {:?}",
            err.code()
        );
    }

    /// Proves pubkey-scoped enforcement across peers on a SHARED `SlashingDb`.
    ///
    /// Post-Issue-2.5, the slashing check is keyed by (pubkey, slot) only — not by CN.
    /// Two peers signing the same (pubkey, slot=42) with DIFFERENT block bodies (different
    /// signing roots) MUST produce a `DoubleBlockProposal` rejection for the second peer,
    /// regardless of which CN it presents.  Two separate DBs would only test DB isolation,
    /// not the pubkey-scoped enforcement that matters for DVT safety.
    #[tokio::test]
    async fn test_partial_sign_cross_peer_double_block_rejected() {
        let (pk, share_a_info) = make_share(1);
        let share_b_info = ShareInfo {
            index: 2,
            threshold: share_a_info.threshold,
            total: share_a_info.total,
            scalar_bytes: share_a_info.scalar_bytes.clone(),
            aggregate_pubkey: share_a_info.aggregate_pubkey,
        };

        // Both peers share ONE SlashingDb — this is what tests pubkey-scoped enforcement.
        // Each peer's CN goes to the audit log only (via PubkeyScopedDb); the slashing
        // check sees (pubkey, slot) regardless of CN.
        let shared_db = make_db();
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc_a =
            make_service(vec![(pk, share_a_info)], Arc::clone(&al), Some(Arc::clone(&shared_db)));
        let svc_b =
            make_service(vec![(pk, share_b_info)], Arc::clone(&al), Some(Arc::clone(&shared_db)));

        // Peer-A signs slot 42 with block body A (requester_index=1 per allow-list).
        let req_a = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        svc_a.partial_sign_beacon_block(req_a).await.expect("peer-A first sign must succeed");

        // Peer-B attempts slot 42 with a DIFFERENT block body → different signing root.
        // Must be rejected as DoubleBlockProposal (pubkey-scoped enforcement).
        let mut different_body = sample_block_ssz(42);
        for b in &mut different_body[16..48] {
            *b ^= 0xFF;
        }
        let req_b_conflict = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: different_body,
            fork_id: 4,
        });
        let err = svc_b
            .partial_sign_beacon_block(req_b_conflict)
            .await
            .expect_err("peer-B with conflicting root must be rejected");
        assert!(
            err.code() == tonic::Code::FailedPrecondition || err.code() == tonic::Code::Aborted,
            "expected slashing rejection (DoubleBlockProposal), got: {:?}",
            err.code()
        );

        // Peer-B with the SAME block body/root as peer-A → idempotent re-sign, must succeed.
        let req_b_resign = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        svc_b
            .partial_sign_beacon_block(req_b_resign)
            .await
            .expect("peer-B with same root must succeed (idempotent re-sign)");
    }

    // ── partial_sign_attestation_data tests ───────────────────────────────────

    #[tokio::test]
    async fn test_partial_sign_attestation_happy_path() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let req = Request::new(PartialSignAttestationDataRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            data: Some(sample_attestation_data_proto()),
            fork_id: 4,
        });

        let resp = svc.partial_sign_attestation_data(req).await.unwrap();
        let inner = resp.into_inner();
        assert_eq!(inner.partial_signature.len(), 96);
        assert_eq!(inner.share_index, 1);
    }

    #[tokio::test]
    async fn test_partial_sign_attestation_double_vote_rejected() {
        let (pk, share1) = make_share(1);
        let share2 = ShareInfo {
            index: share1.index,
            threshold: share1.threshold,
            total: share1.total,
            scalar_bytes: share1.scalar_bytes.clone(),
            aggregate_pubkey: share1.aggregate_pubkey,
        };
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();

        let svc1 = make_service(vec![(pk, share1)], Arc::clone(&al), Some(Arc::clone(&db)));
        let svc2 = make_service(vec![(pk, share2)], Arc::clone(&al), Some(Arc::clone(&db)));

        // First sign succeeds.
        let req1 = Request::new(PartialSignAttestationDataRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            data: Some(sample_attestation_data_proto()),
            fork_id: 4,
        });
        svc1.partial_sign_attestation_data(req1).await.expect("first attestation sign succeeded");

        // Second sign — same (source=1, target=2) but different beacon_block_root → double vote.
        let mut data2 = sample_attestation_data_proto();
        data2.beacon_block_root = vec![0xFF; 32]; // different root

        let req2 = Request::new(PartialSignAttestationDataRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            data: Some(data2),
            fork_id: 4,
        });

        let err = svc2.partial_sign_attestation_data(req2).await.unwrap_err();
        assert!(
            err.code() == tonic::Code::FailedPrecondition || err.code() == tonic::Code::Aborted,
            "expected slashing rejection, got {:?}",
            err.code()
        );
    }

    #[tokio::test]
    async fn test_partial_sign_refuses_another_chain() {
        let (pk, share) = make_share(1);
        let db = make_db();
        db.pin_genesis_validators_root(&[0x11; 32]).unwrap();
        let svc = make_service(vec![(pk, share)], make_allow_list(vec![("unknown", 1)]), Some(db));
        let (pubkey, fork_info) = (pk.to_vec(), Some(sample_fork_info()));

        let attestation = PartialSignAttestationDataRequest {
            requester_index: 1,
            pubkey: pubkey.clone(),
            fork_info: fork_info.clone(),
            data: Some(sample_attestation_data_proto()),
            fork_id: 4,
        };
        let sync = PartialSignSyncCommitteeRequest {
            requester_index: 1,
            pubkey: pubkey.clone(),
            fork_info: fork_info.clone(),
            slot: 10,
            beacon_block_root: vec![0xAB; 32],
            fork_id: 4,
        };
        let ptc_root = sample_payload_attestation_object_root();
        let ptc = sample_ptc_request(1, pk, sample_fork_info(), ptc_root.clone());
        let typed = PartialSignTypedDutyRequest {
            requester_index: 1,
            pubkey: pubkey.clone(),
            fork_info: fork_info.clone(),
            duty: Some(TypedDuty::RandaoEpoch(42)),
        };
        let root = PartialSignRootRequest {
            requester_index: 1,
            pubkey,
            fork_info,
            object_root: ptc_root,
            duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
            fork_id: 7,
        };
        for result in [
            svc.partial_sign_attestation_data(Request::new(attestation)).await,
            svc.partial_sign_sync_committee(Request::new(sync)).await,
            svc.partial_sign_payload_attestation(ptc).await,
            svc.partial_sign_root(Request::new(root)).await,
            svc.partial_sign_typed_duty(Request::new(typed)).await,
        ] {
            let err = result.unwrap_err();
            assert_eq!(err.code(), tonic::Code::FailedPrecondition);
            assert!(err.message().contains("genesis root mismatch"), "{}", err.message());
        }
    }

    // ── partial_sign_sync_committee tests ─────────────────────────────────────

    #[tokio::test]
    async fn test_partial_sign_sync_committee_happy_path() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let req = Request::new(PartialSignSyncCommitteeRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            slot: 100,
            beacon_block_root: vec![0xAB; 32],
            fork_id: 4,
        });

        let resp = svc.partial_sign_sync_committee(req).await.unwrap();
        let inner = resp.into_inner();
        assert_eq!(inner.partial_signature.len(), 96);
        assert_eq!(inner.share_index, 1);
    }

    #[tokio::test]
    async fn test_partial_sign_sync_committee_no_replay_check() {
        // Sync is NOT slashable — two identical requests must both succeed.
        let (pk, share1) = make_share(1);
        let share2 = ShareInfo {
            index: share1.index,
            threshold: share1.threshold,
            total: share1.total,
            scalar_bytes: share1.scalar_bytes.clone(),
            aggregate_pubkey: share1.aggregate_pubkey,
        };
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();

        let svc1 = make_service(vec![(pk, share1)], Arc::clone(&al), Some(Arc::clone(&db)));
        let svc2 = make_service(vec![(pk, share2)], Arc::clone(&al), Some(Arc::clone(&db)));

        let make_req = || {
            Request::new(PartialSignSyncCommitteeRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                slot: 50,
                beacon_block_root: vec![0xCC; 32],
                fork_id: 4,
            })
        };

        let resp1 = svc1.partial_sign_sync_committee(make_req()).await.unwrap();
        assert_eq!(resp1.into_inner().partial_signature.len(), 96);

        // Second request with identical inputs — must succeed (no replay check for sync).
        let resp2 = svc2.partial_sign_sync_committee(make_req()).await.unwrap();
        assert_eq!(resp2.into_inner().partial_signature.len(), 96);
    }

    #[tokio::test]
    async fn test_partial_sign_signer_failure_does_not_persist_row() {
        // Use an empty shares map so the sign will fail with `not_found`.
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![], al, Some(Arc::clone(&db)));

        let (pk, _) = make_share(1);
        let req = Request::new(PartialSignBeaconBlockRequest {
            requester_index: 1,
            pubkey: pk.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(99),
            fork_id: 4,
        });

        let err = svc.partial_sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // Verify no row was committed in the DB.
        let pubkey_hex_str = pubkey_hex(&pk);
        let blocks = db.get_blocks(&pubkey_hex_str).expect("get_blocks");
        assert!(blocks.is_empty(), "no row must be committed after signer failure");
    }

    // ── partial_sign_payload_attestation tests (4.11b) ────────────────────────

    fn sample_payload_attestation_data_proto() -> crate::proto::signer_v2::PayloadAttestationData {
        crate::proto::signer_v2::PayloadAttestationData {
            beacon_block_root: vec![0x11; 32],
            slot: 1,
            payload_present: true,
            blob_data_available: false,
        }
    }

    fn sample_payload_attestation_object_root() -> Vec<u8> {
        hex::decode(rvc_spec_vectors::spec_kat::SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT)
            .expect("SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT")
    }

    #[test]
    fn test_sample_ptc_data_matches_spec_kat() {
        use tree_hash::TreeHash;
        let computed =
            decode_payload_attestation_data(Some(sample_payload_attestation_data_proto()))
                .expect("sample payload attestation data")
                .tree_hash_root()
                .0
                .to_vec();
        assert_eq!(computed, sample_payload_attestation_object_root());
        assert_eq!(
            hex::encode(&computed),
            rvc_spec_vectors::spec_kat::SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT
        );
    }

    fn sample_ptc_request(
        requester_index: u64,
        pubkey: [u8; 48],
        fork_info: crate::proto::signer_v2::ForkInfo,
        object_root: Vec<u8>,
    ) -> Request<PartialSignPayloadAttestationRequest> {
        Request::new(PartialSignPayloadAttestationRequest {
            requester_index,
            pubkey: pubkey.to_vec(),
            fork_info: Some(fork_info),
            data: Some(sample_payload_attestation_data_proto()),
            fork_id: 7,
            object_root,
        })
    }

    #[tokio::test]
    async fn test_partial_sign_payload_attestation_happy_path() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let resp = svc
            .partial_sign_payload_attestation(sample_ptc_request(
                1,
                pk,
                sample_fork_info(),
                sample_payload_attestation_object_root(),
            ))
            .await
            .unwrap();
        let inner = resp.into_inner();
        assert_eq!(inner.partial_signature.len(), 96);
        assert_eq!(inner.share_index, 1);
    }

    #[tokio::test]
    async fn test_dvt_ptc_root_mismatch_produces_no_partial() {
        // Empty share map: share lookup would be NotFound. FailedPrecondition
        // proves agreement ran first and no partial was produced.
        let (pk, _) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc = make_service(vec![], al, Some(make_db()));

        let err = svc
            .partial_sign_payload_attestation(sample_ptc_request(
                1,
                pk,
                sample_fork_info(),
                vec![0xFF; 32],
            ))
            .await
            .expect_err("mismatched object_root must not produce a partial");
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert_ne!(
            err.code(),
            tonic::Code::NotFound,
            "share map must not be consulted on mismatch"
        );
        assert!(
            err.message().contains("object_root"),
            "typed mismatch error must name object_root, got: {}",
            err.message()
        );
    }

    #[tokio::test]
    async fn test_dvt_ptc_empty_object_root_rejected_before_share() {
        let (pk, _) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc = make_service(vec![], al, Some(make_db()));

        let err = svc
            .partial_sign_payload_attestation(sample_ptc_request(1, pk, sample_fork_info(), vec![]))
            .await
            .expect_err("empty object_root must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_ne!(err.code(), tonic::Code::NotFound, "share map must not be consulted");
        assert!(
            err.message().contains("object_root"),
            "empty object_root must fail field validation, got: {}",
            err.message()
        );
    }

    #[tokio::test]
    async fn test_dvt_ptc_invalid_fork_version_rejected_before_share() {
        // Empty share map: share lookup would be NotFound. An invalid
        // current_version error proves decode_fork_info ran first.
        let (pk, _) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc = make_service(vec![], al, Some(make_db()));

        let mut fork_info = sample_fork_info();
        fork_info.current_version = vec![0x04, 0x00, 0x00];

        let err = svc
            .partial_sign_payload_attestation(sample_ptc_request(
                1,
                pk,
                fork_info,
                sample_payload_attestation_object_root(),
            ))
            .await
            .expect_err("invalid fork_version must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().contains("current_version"),
            "invalid current_version must fail decode_fork_info, got: {}",
            err.message()
        );
        assert_ne!(
            err.code(),
            tonic::Code::NotFound,
            "share map must not be consulted before fork_info is valid"
        );
    }

    /// With a valid request, the unchecked handler signs an out-of-range `fork_id`.
    /// With no share, or with a bad `current_version`, the range error must come
    /// first: a check after the share lookup or after `decode_fork_info` gives
    /// another error.
    #[tokio::test]
    async fn test_dvt_ptc_out_of_range_fork_id_refused() {
        let (pk, share) = make_share(1);
        let allow_list = make_allow_list(vec![("unknown", 1)]);
        let loaded = make_service(vec![(pk, share)], Arc::clone(&allow_list), Some(make_db()));
        let empty = make_service(vec![], allow_list, Some(make_db()));
        let mut bad_fork_info = sample_fork_info();
        bad_fork_info.current_version = vec![0x04, 0x00, 0x00];
        for (svc, fork_info, fork_id) in [
            (&loaded, sample_fork_info(), 8),
            (&loaded, sample_fork_info(), u32::MAX),
            (&empty, sample_fork_info(), 8),
            (&empty, bad_fork_info.clone(), 8),
            (&empty, bad_fork_info, u32::MAX),
        ] {
            let mut req =
                sample_ptc_request(1, pk, fork_info, sample_payload_attestation_object_root());
            req.get_mut().fork_id = fork_id;
            let result = svc.partial_sign_payload_attestation(req).await;
            let refusal = result.as_ref().err().map(|e| (e.code(), e.message().to_string()));
            assert_eq!(
                refusal,
                Some((tonic::Code::InvalidArgument, format!("unknown fork id: {fork_id}"))),
                "fork_id {fork_id}"
            );
        }
    }

    #[tokio::test]
    async fn test_dvt_ptc_writes_no_slashing_row() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let pubkey_hex_str = pubkey_hex(&pk);
        let before_blocks = db.get_blocks(&pubkey_hex_str).expect("get_blocks before").len();
        let before_atts =
            db.get_attestations(&pubkey_hex_str).expect("get_attestations before").len();

        let svc = make_service(vec![(pk, share)], al, Some(Arc::clone(&db)));
        let resp = svc
            .partial_sign_payload_attestation(sample_ptc_request(
                1,
                pk,
                sample_fork_info(),
                sample_payload_attestation_object_root(),
            ))
            .await
            .expect("PTC partial sign must succeed without slashing");
        assert_eq!(resp.into_inner().partial_signature.len(), 96);

        let after_blocks = db.get_blocks(&pubkey_hex_str).expect("get_blocks after").len();
        let after_atts =
            db.get_attestations(&pubkey_hex_str).expect("get_attestations after").len();
        assert_eq!(after_blocks, before_blocks, "PTC must not write a block row");
        assert_eq!(after_atts, before_atts, "PTC must not write an attestation row");
    }

    fn sample_header(slot: u64) -> crate::proto::signer_v2::BeaconBlockHeader {
        crate::proto::signer_v2::BeaconBlockHeader {
            slot,
            proposer_index: 1,
            parent_root: vec![0x11; 32],
            state_root: vec![0x22; 32],
            body_root: vec![0x33; 32],
        }
    }

    #[tokio::test]
    async fn test_partial_sign_block_header_happy_path_gloas() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(Arc::clone(&db)));

        let resp = svc
            .partial_sign_block_header(Request::new(PartialSignBlockHeaderRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                header: Some(sample_header(77)),
                fork_id: 7,
            }))
            .await
            .unwrap();
        assert_eq!(resp.into_inner().partial_signature.len(), 96);

        let blocks = db.get_blocks(&pubkey_hex(&pk)).expect("get_blocks");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].slot, 77);
        let stored = blocks[0].signing_root.as_ref().expect("signing root").as_hex();
        assert!(!stored.starts_with("0x"), "SigningGate stores the same form: {stored}");
    }

    #[tokio::test]
    async fn test_partial_sign_root_payload_attestation_writes_no_slashing_row() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let pubkey_hex_str = pubkey_hex(&pk);
        let before_blocks = db.get_blocks(&pubkey_hex_str).expect("get_blocks before").len();
        let before_atts =
            db.get_attestations(&pubkey_hex_str).expect("get_attestations before").len();

        let svc = make_service(vec![(pk, share)], al, Some(Arc::clone(&db)));
        let resp = svc
            .partial_sign_root(Request::new(PartialSignRootRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: sample_payload_attestation_object_root(),
                duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
                fork_id: 7,
            }))
            .await
            .expect("partial_sign_root PTC");
        assert_eq!(resp.into_inner().partial_signature.len(), 96);

        assert_eq!(
            db.get_blocks(&pubkey_hex_str).expect("get_blocks after").len(),
            before_blocks,
            "non-slashable root duty must not write a block row"
        );
        assert_eq!(
            db.get_attestations(&pubkey_hex_str).expect("get_attestations after").len(),
            before_atts,
            "non-slashable root duty must not write an attestation row"
        );
    }

    #[tokio::test]
    async fn test_partial_sign_root_builder_request_auth_uses_configured_genesis() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let holesky = eth_types::NetworkPreset::holesky().genesis_fork_version;
        let mainnet = crate::sign_plan::builder_fork_version_mainnet();
        assert_ne!(holesky, mainnet, "holesky genesis must differ from mainnet");

        let object_root = [0x44u8; 32];
        let fv = [0x04, 0x00, 0x00, 0x00];
        let gvr = [0u8; 32];
        let duty = crate::proto::signer_v2::Duty::BuilderRequestAuth as i32;
        let holesky_root =
            plan_sign(&root_duty_plan(duty, object_root, fv, gvr, holesky).unwrap().input)
                .signing_root;
        let mainnet_root =
            plan_sign(&root_duty_plan(duty, object_root, fv, gvr, mainnet).unwrap().input)
                .signing_root;
        assert_ne!(holesky_root, mainnet_root);

        let expected_holesky = partial_sign_with_share(&holesky_root, &share).unwrap();
        let expected_mainnet = partial_sign_with_share(&mainnet_root, &share).unwrap();
        assert_ne!(expected_holesky.as_slice(), expected_mainnet.as_slice());

        let svc =
            make_service(vec![(pk, share)], al, Some(make_db())).with_genesis_fork_version(holesky);
        let resp = svc
            .partial_sign_root(Request::new(PartialSignRootRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: object_root.to_vec(),
                duty,
                fork_id: 7,
            }))
            .await
            .expect("partial_sign_root BUILDER_REQUEST_AUTH");
        let sig = resp.into_inner().partial_signature;
        assert_eq!(sig.as_slice(), expected_holesky.as_slice());
        assert_ne!(sig.as_slice(), expected_mainnet.as_slice());
    }

    #[tokio::test]
    async fn test_partial_sign_root_execution_payload_envelope_writes_no_slashing_row() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let pubkey_hex_str = pubkey_hex(&pk);
        let before_blocks = db.get_blocks(&pubkey_hex_str).expect("get_blocks before").len();
        let before_atts =
            db.get_attestations(&pubkey_hex_str).expect("get_attestations before").len();

        let svc = make_service(vec![(pk, share)], al, Some(Arc::clone(&db)));
        let resp = svc
            .partial_sign_root(Request::new(PartialSignRootRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: crate::proto::signer_v2::Duty::ExecutionPayloadEnvelope as i32,
                fork_id: 7,
            }))
            .await
            .expect("partial_sign_root EXECUTION_PAYLOAD_ENVELOPE");
        assert_eq!(resp.into_inner().partial_signature.len(), 96);

        assert_eq!(
            db.get_blocks(&pubkey_hex_str).expect("get_blocks after").len(),
            before_blocks,
            "non-slashable envelope duty must not write a block row"
        );
        assert_eq!(
            db.get_attestations(&pubkey_hex_str).expect("get_attestations after").len(),
            before_atts,
            "non-slashable envelope duty must not write an attestation row"
        );
    }

    #[tokio::test]
    async fn test_partial_sign_typed_duty_refuses_a_bad_request() {
        use crate::proto::signer_v2::BuilderRegistrationDuty;

        let (pk, share) = make_share(1);
        let svc = make_service(vec![(pk, share)], make_allow_list(vec![("unknown", 1)]), None);
        let randao = Some(TypedDuty::RandaoEpoch(42));
        let short_recipient = Some(TypedDuty::BuilderRegistration(BuilderRegistrationDuty {
            fee_recipient: vec![0xab; 19],
            gas_limit: 30_000_000,
            timestamp: 1,
        }));
        for (requester_index, duty, code) in [
            (2, randao, tonic::Code::Unauthenticated),
            (1, None, tonic::Code::InvalidArgument),
            (1, short_recipient, tonic::Code::PermissionDenied),
        ] {
            let err = svc
                .partial_sign_typed_duty(Request::new(PartialSignTypedDutyRequest {
                    requester_index,
                    pubkey: pk.to_vec(),
                    fork_info: Some(sample_fork_info()),
                    duty: duty.clone(),
                }))
                .await
                .expect_err("a bad request gets no partial signature");
            assert_eq!(err.code(), code, "{requester_index} {duty:?}");
        }
    }

    #[tokio::test]
    async fn test_partial_sign_root_unspecified_duty_rejected_before_share() {
        let (pk, _) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc = make_service(vec![], al, Some(make_db()));

        let err = svc
            .partial_sign_root(Request::new(PartialSignRootRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: 0,
                fork_id: 7,
            }))
            .await
            .expect_err("UNSPECIFIED must fail closed");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_ne!(err.code(), tonic::Code::NotFound, "share map must not be consulted");
    }

    #[tokio::test]
    async fn test_partial_sign_root_fork_id_8_rejected_before_share() {
        let (pk, _) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let svc = make_service(vec![], al, Some(make_db()));

        let err = svc
            .partial_sign_root(Request::new(PartialSignRootRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
                fork_id: 8,
            }))
            .await
            .expect_err("fork_id 8 must fail closed");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_ne!(err.code(), tonic::Code::NotFound, "share map must not be consulted");
    }

    #[tokio::test]
    async fn test_partial_sign_block_header_legacy_ssz_still_rejects_fork_id_7() {
        let (pk, share) = make_share(1);
        let al = make_allow_list(vec![("unknown", 1)]);
        let db = make_db();
        let svc = make_service(vec![(pk, share)], al, Some(db));

        let err = svc
            .partial_sign_beacon_block(Request::new(PartialSignBeaconBlockRequest {
                requester_index: 1,
                pubkey: pk.to_vec(),
                fork_info: Some(sample_fork_info()),
                block_ssz: sample_block_ssz(42),
                fork_id: 7,
            }))
            .await
            .expect_err("legacy SSZ path must keep rejecting Gloas");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("unknown fork_id: 7"));
    }

    /// The partial-sign handlers take the domain from `fork_info` only. A `fork_id`
    /// that disagrees with the mainnet Deneb `current_version` must give the same
    /// partial signature as the `fork_id` that agrees with it.
    #[tokio::test]
    async fn partial_sign_handlers_sign_the_same_message_for_each_fork_id() {
        async fn signatures(
            pk: [u8; 48],
            share: &ShareInfo,
            fork_id: u32,
        ) -> Vec<(&'static str, Result<Vec<u8>, String>)> {
            let fork_info = Some(crate::proto::signer_v2::ForkInfo {
                previous_version: vec![4, 0, 0, 0],
                current_version: vec![4, 0, 0, 0],
                epoch: 0,
                genesis_validators_root: eth_types::NetworkPreset::mainnet()
                    .genesis_validators_root
                    .to_vec(),
            });
            let svc = || {
                make_service(
                    vec![(pk, share.clone())],
                    make_allow_list(vec![("unknown", 1)]),
                    Some(make_db()),
                )
            };
            let results = [
                (
                    "attestation_data",
                    svc()
                        .partial_sign_attestation_data(Request::new(
                            PartialSignAttestationDataRequest {
                                requester_index: 1,
                                pubkey: pk.to_vec(),
                                fork_info: fork_info.clone(),
                                data: Some(sample_attestation_data_proto()),
                                fork_id,
                            },
                        ))
                        .await,
                ),
                (
                    "sync_committee",
                    svc()
                        .partial_sign_sync_committee(Request::new(
                            PartialSignSyncCommitteeRequest {
                                requester_index: 1,
                                pubkey: pk.to_vec(),
                                fork_info: fork_info.clone(),
                                slot: 100,
                                beacon_block_root: vec![0xAB; 32],
                                fork_id,
                            },
                        ))
                        .await,
                ),
                (
                    "payload_attestation",
                    svc()
                        .partial_sign_payload_attestation(Request::new(
                            PartialSignPayloadAttestationRequest {
                                requester_index: 1,
                                pubkey: pk.to_vec(),
                                fork_info: fork_info.clone(),
                                data: Some(sample_payload_attestation_data_proto()),
                                fork_id,
                                object_root: sample_payload_attestation_object_root(),
                            },
                        ))
                        .await,
                ),
                (
                    "root",
                    svc()
                        .partial_sign_root(Request::new(PartialSignRootRequest {
                            requester_index: 1,
                            pubkey: pk.to_vec(),
                            fork_info: fork_info.clone(),
                            object_root: vec![0x11; 32],
                            duty: crate::proto::signer_v2::Duty::ContributionAndProof as i32,
                            fork_id,
                        }))
                        .await,
                ),
            ];
            results
                .into_iter()
                .map(|(rpc, result)| {
                    (
                        rpc,
                        result.map(|r| r.into_inner().partial_signature).map_err(|e| e.to_string()),
                    )
                })
                .collect()
        }

        let (pk, share) = make_share(1);
        let agreeing = signatures(pk, &share, 4).await;
        assert_eq!(agreeing.len(), 4);
        for (rpc, result) in &agreeing {
            assert!(result.is_ok(), "{rpc}, fork_id 4: {result:?}");
        }
        for fork_id in [5, 6, 7] {
            let differing: Vec<_> = agreeing
                .iter()
                .zip(signatures(pk, &share, fork_id).await)
                .filter(|((_, want), (_, got))| want != got)
                .map(|((rpc, _), _)| *rpc)
                .collect();
            assert!(
                differing.is_empty(),
                "fork_id {fork_id} changes the partial signature of {differing:?}"
            );
        }
    }
}
