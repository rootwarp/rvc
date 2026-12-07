//! HTTP client and trait impls for Web3Signer remote signing.
//!
//! Depends on [`super::wire`] for request builders and config; does not define
//! any wire types (those live in `web3signer_wire`).

use async_trait::async_trait;
use crypto::{
    InsecureGate, InsecureMode, PublicKey, SignContext, Signature, Signer, SigningError,
    TypedSigner, PUBLIC_KEY_BYTES_LEN,
};
use eth_types::{
    AggregateAndProof, AttestationData, BeaconBlock, BeaconBlockHeader, BlindedBeaconBlock,
    BuilderRequestAuth, ContributionAndProof, ElectraAggregateAndProof, Epoch,
    PayloadAttestationData, ProposerPreferences, Root, Slot, ValidatorRegistrationV1,
    VoluntaryExit,
};
use observability::logging::{RedactedUrl, TruncatedPubkey};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use tracing::Instrument;
use web3signer_wire::SignRequest;

use crate::wire::{
    build_aggregate_and_proof_request, build_aggregate_and_proof_v2_request,
    build_aggregation_slot_request, build_attestation_request, build_blinded_block_v2_request,
    build_block_header_v2_request, build_block_v2_request, build_builder_request_auth_request,
    build_contribution_and_proof_request, build_payload_attestation_request,
    build_proposer_preferences_request, build_randao_reveal_request,
    build_sync_committee_message_request, build_sync_selection_proof_request,
    build_validator_registration_request, build_voluntary_exit_request, RemoteSignerConfig,
};

/// Environment variable that must be set to `"true"` to allow plaintext
/// `http://` remote-signer URLs.  `https://` URLs always pass without
/// consulting this variable.
pub const REMOTE_SIGNER_INSECURE_ENV_VAR: &str = "RVC_REMOTE_SIGNER_ALLOW_INSECURE";

/// Gate `url` against the plaintext-URL policy.
///
/// - `https://` URLs pass immediately — no env-var check, no log.
/// - Any other scheme (e.g. `http://`) is evaluated by [`InsecureGate`]:
///   - `mode = Warn` (Phase 2 default): emits an `error!`-level log and
///     returns `Ok(())` so existing deployments are not hard-broken.
///   - `mode = Refuse` (Phase 3, ISSUE-3.13): returns
///     `Err(SigningError::RemoteSignerError(...))` unless the operator has set
///     `RVC_REMOTE_SIGNER_ALLOW_INSECURE=true`.
///
/// The predicate passed to the gate is `|| true`: the scheme check is already
/// done above, so the remaining question is purely "has the operator opted
/// in via the env var?".  Predicate `true` means the gate's combined
/// condition (`env_ok && pred_ok`) becomes `env_ok`, giving clean opt-in
/// semantics.
pub fn check_remote_signer_url(url: &str, mode: InsecureMode) -> Result<(), SigningError> {
    if url.trim_end_matches('/').starts_with("https://") {
        return Ok(());
    }
    InsecureGate::with_predicate(REMOTE_SIGNER_INSECURE_ENV_VAR, mode, || true)
        .check()
        .map_err(|e| SigningError::RemoteSignerError(e.to_string()))
}

/// The largest `GET /api/v1/eth2/publicKeys` body that [`fetch_public_keys`]
/// reads. A hex key is about 100 bytes of JSON, so 16 MiB holds more than
/// 150,000 keys.
pub const MAX_PUBLIC_KEYS_BODY_BYTES: usize = 16 * 1024 * 1024;

/// The largest sign response body that [`RemoteSigner`] reads. The largest
/// valid body, `{"signature":"0x<192 hex digits>"}`, has 210 bytes. The limit
/// leaves space for whitespace and for one more short field.
pub const MAX_SIGN_RESPONSE_BODY_BYTES: usize = 1024;

/// The largest error body that [`RemoteSigner`] reads. The body is only
/// diagnostic text, and the signer crate keeps the first 200 bytes of the
/// error message.
pub const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;

/// List the keys of the Web3Signer at `config.url`
/// (`GET /api/v1/eth2/publicKeys`).
///
/// The URL passes the same plaintext gate as [`RemoteSigner::new`] before a
/// request is sent. A redirect is not followed, because it could leave the
/// checked origin. The request uses `config.timeout`. A body larger than
/// [`MAX_PUBLIC_KEYS_BODY_BYTES`] is refused. The entries come back as the
/// signer sent them: the caller parses and filters them.
///
/// # Errors
///
/// [`SigningError::RemoteSignerError`] when the gate refuses the URL, the
/// request fails or times out, the status is not a success (a redirect
/// included), or the body is not a JSON array of strings. The message does
/// not contain the URL.
pub async fn fetch_public_keys(config: &RemoteSignerConfig) -> Result<Vec<String>, SigningError> {
    let base = config.url.trim_end_matches('/');
    check_remote_signer_url(base, InsecureMode::Refuse)?;
    list_public_keys(base, config.timeout, MAX_PUBLIC_KEYS_BODY_BYTES).await
}

async fn list_public_keys(
    base: &str,
    timeout: std::time::Duration,
    max_body_bytes: usize,
) -> Result<Vec<String>, SigningError> {
    let fail = |what: String| SigningError::RemoteSignerError(format!("publicKeys: {what}"));
    let client = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| fail(e.to_string()))?;
    let url = format!("{}/api/v1/eth2/publicKeys", base.trim_end_matches('/'));
    // `without_url`: the URL can carry credentials.
    let request_failed = |e: reqwest::Error| {
        if e.is_timeout() {
            fail(format!("request timed out after {timeout:?}"))
        } else {
            fail(format!("request failed: {}", e.without_url()))
        }
    };
    let mut response = client.get(&url).send().await.map_err(request_failed)?;
    let status = response.status();
    if !status.is_success() {
        return Err(fail(format!("Web3Signer returned {status}")));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_failed)? {
        if body.len() + chunk.len() > max_body_bytes {
            return Err(fail(format!("body is larger than the limit of {max_body_bytes} bytes")));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| fail("body is not a JSON array of strings".into()))
}

/// Read the body of `response`, but stop at more than `limit` bytes.
///
/// A `Content-Length` over `limit` is refused before the read. A body with no
/// length, or a false length, is refused when the bytes read go over `limit`.
///
/// # Errors
///
/// [`SigningError::RemoteResponseTooLarge`] when the body has more than
/// `limit` bytes. [`SigningError::RemoteSignerError`] when the read fails.
/// The message does not contain the URL.
pub async fn read_body_capped(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, SigningError> {
    if response.content_length().is_some_and(|len| len > limit as u64) {
        return Err(SigningError::RemoteResponseTooLarge { limit });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        SigningError::RemoteSignerError(format!("response body read failed: {}", e.without_url()))
    })? {
        if body.len() + chunk.len() > limit {
            return Err(SigningError::RemoteResponseTooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub struct RemoteSigner {
    client: Client,
    url: String,
    pubkeys: Vec<[u8; PUBLIC_KEY_BYTES_LEN]>,
}

impl RemoteSigner {
    pub fn new(
        config: RemoteSignerConfig,
        pubkeys: Vec<[u8; PUBLIC_KEY_BYTES_LEN]>,
    ) -> Result<Self, SigningError> {
        let url = config.url.trim_end_matches('/').to_string();

        // Gate plaintext URLs. Per NFR-10 / ISSUE-3.13 (GA) the gate refuses
        // http:// URLs unless RVC_REMOTE_SIGNER_ALLOW_INSECURE=true is set.
        check_remote_signer_url(&url, InsecureMode::Refuse)?;

        let client = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| SigningError::RemoteSignerError(e.to_string()))?;

        Ok(Self { client, url, pubkeys })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Creates a `RemoteSigner` without running the insecure-URL gate check.
    ///
    /// **For tests / fixtures only** (e.g. registering a remote pubkey for
    /// policy resolution without dialing Web3Signer). Production callers must
    /// use [`Self::new`], which enforces the `InsecureMode::Refuse` gate
    /// (ISSUE-3.13 / NFR-10).
    ///
    /// Compiled only for this crate's tests (`cfg(test)`) or when the
    /// `test-utils` feature is enabled.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn new_for_tests(
        config: RemoteSignerConfig,
        pubkeys: Vec<[u8; PUBLIC_KEY_BYTES_LEN]>,
    ) -> Self {
        let url = config.url.trim_end_matches('/').to_string();
        let client =
            Client::builder().timeout(config.timeout).build().expect("test http client build");
        Self { client, url, pubkeys }
    }

    /// Alias kept for in-crate tests that predate [`Self::new_for_tests`].
    ///
    /// Same compiler gate as [`Self::new_for_tests`]. `pub(crate)`, so enabling
    /// `test-utils` does not expose the alias outside this crate. Unit tests in
    /// `client_tests.rs` are the only callers; `dead_code` is allowed because a
    /// `test-utils` library build (no `cfg(test)`) still compiles the alias.
    #[allow(dead_code)]
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn new_unchecked(
        config: RemoteSignerConfig,
        pubkeys: Vec<[u8; PUBLIC_KEY_BYTES_LEN]>,
    ) -> Self {
        Self::new_for_tests(config, pubkeys)
    }

    /// POST a fully-typed Web3Signer body and re-verify the returned signature
    /// against `signing_root` (SEC-8). Never sends a bare `{signing_root}` body.
    pub async fn sign_request(
        &self,
        pubkey: &[u8; PUBLIC_KEY_BYTES_LEN],
        request: &SignRequest,
        signing_root: &Root,
    ) -> Result<Signature, SigningError> {
        self.sign_request_classified(pubkey, request, signing_root, None).await
    }

    async fn sign_request_classified(
        &self,
        pubkey: &[u8; PUBLIC_KEY_BYTES_LEN],
        request: &SignRequest,
        signing_root: &Root,
        unsupported_duty: Option<&'static str>,
    ) -> Result<Signature, SigningError> {
        if !self.pubkeys.contains(pubkey) {
            return Err(SigningError::KeyNotFound(hex::encode(pubkey)));
        }

        let identifier = format!("0x{}", hex::encode(pubkey));
        let url = format!("{}/api/v1/eth2/sign/{}", self.url, identifier);

        // Logged URL truncates the pubkey path segment; the real request uses `url`.
        let log_url =
            format!("{}/api/v1/eth2/sign/{}", self.url, TruncatedPubkey::new(&identifier));

        let span = tracing::info_span!(
            "sign.remote",
            http.method = "POST",
            http.url = %RedactedUrl(&log_url),
            http.status_code = tracing::field::Empty,
            signer_type = "remote",
            web3signer_type = request.payload.type_name(),
        );

        async {
            // Inside `.instrument(span)` so traceparent's span-id is
            // `sign.remote`, not the caller's parent (T12).
            let mut headers = reqwest::header::HeaderMap::new();
            telemetry::inject_trace_context(&mut headers);
            let response =
                self.client.post(&url).headers(headers).json(request).send().await.map_err(
                    // `without_url`: the URL can carry credentials.
                    |e| {
                        SigningError::RemoteSignerError(format!(
                            "HTTP request failed: {}",
                            e.without_url()
                        ))
                    },
                )?;

            let status = response.status();
            tracing::Span::current().record("http.status_code", status.as_u16());

            if !status.is_success() {
                return Err(read_error_body(response, status, unsupported_duty).await);
            }

            let body = read_body_capped(response, MAX_SIGN_RESPONSE_BODY_BYTES).await?;
            let sign_response: SignResponse = serde_json::from_slice(&body).map_err(|e| {
                SigningError::RemoteSignerError(format!("invalid response body: {e}"))
            })?;

            let sig_hex =
                sign_response.signature.strip_prefix("0x").unwrap_or(&sign_response.signature);
            let sig_bytes = hex::decode(sig_hex).map_err(|e| {
                SigningError::RemoteSignerError(format!("invalid signature hex: {e}"))
            })?;

            let signature = Signature::from_bytes(&sig_bytes).map_err(|e| {
                SigningError::RemoteSignerError(format!("invalid BLS signature: {e}"))
            })?;

            let pk = PublicKey::from_bytes(pubkey)
                .map_err(|e| SigningError::RemoteSignerError(format!("invalid public key: {e}")))?;
            if signature.verify(&pk, signing_root).is_err() {
                tracing::error!(
                    pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                    "Remote signer returned invalid signature"
                );
                return Err(SigningError::InvalidRemoteSignature);
            }

            Ok(signature)
        }
        .instrument(span)
        .await
    }
}

#[derive(Deserialize)]
struct SignResponse {
    signature: String,
}

/// Classify a non-success response. The status alone tells that the signer
/// does not support the duty, thus a body over the limit does not hide it. A
/// failed body read gives an empty body.
async fn read_error_body(
    response: reqwest::Response,
    status: StatusCode,
    unsupported_duty: Option<&'static str>,
) -> SigningError {
    match read_body_capped(response, MAX_ERROR_BODY_BYTES).await {
        Ok(body) => classify_web3signer_http_error(
            status,
            &String::from_utf8_lossy(&body),
            unsupported_duty,
        ),
        Err(too_large @ SigningError::RemoteResponseTooLarge { .. }) => {
            match classify_web3signer_http_error(status, "", unsupported_duty) {
                unsupported @ SigningError::UnsupportedDuty { .. } => unsupported,
                _ => too_large,
            }
        }
        Err(_) => classify_web3signer_http_error(status, "", unsupported_duty),
    }
}

/// Classify a non-success Web3Signer HTTP status.
///
/// HTTP 400 is the generic bad-request code and stays
/// [`SigningError::RemoteSignerError`] (transient; callers may retry). It must
/// never become [`SigningError::UnsupportedDuty`] or
/// [`SigningError::UnsupportedSigningType`] — that would poison a key (4.10).
/// 404/501 for a named duty mean the signer does not support the type.
pub(crate) fn classify_web3signer_http_error(
    status: StatusCode,
    body: &str,
    unsupported_duty: Option<&'static str>,
) -> SigningError {
    if let Some(duty) = unsupported_duty {
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED) {
            tracing::warn!(
                status = status.as_u16(),
                duty,
                "remote signer does not support duty; dropping"
            );
            return SigningError::UnsupportedDuty { duty };
        }
    }
    SigningError::RemoteSignerError(format!("Web3Signer returned {status}: {body}"))
}

#[async_trait]
impl Signer for RemoteSigner {
    /// Raw-root signing is intentionally unsupported for Web3Signer HTTP
    /// (SEC-8). A bare root cannot produce a type-tagged contract body — use
    /// [`TypedSigner`] methods (or [`RemoteSigner::sign_request`]) instead.
    async fn sign(
        &self,
        _signing_root: &Root,
        pubkey: &[u8; PUBLIC_KEY_BYTES_LEN],
    ) -> Result<Signature, SigningError> {
        if !self.pubkeys.contains(pubkey) {
            return Err(SigningError::KeyNotFound(hex::encode(pubkey)));
        }
        Err(SigningError::UnsupportedSigningType(
            "raw-root signing is not supported for Web3Signer HTTP; \
             use TypedSigner::sign_block / sign_attestation / etc."
                .to_string(),
        ))
    }

    fn public_keys(&self) -> Vec<[u8; PUBLIC_KEY_BYTES_LEN]> {
        self.pubkeys.clone()
    }
}

/// Each duty is one typed Web3Signer request. The Gloas execution payload
/// envelope root and aggregate-and-proof root have no Web3Signer type (D19),
/// so they keep the [`SigningError::UnsupportedDuty`] defaults.
#[async_trait]
impl TypedSigner for RemoteSigner {
    async fn sign_block(
        &self,
        block: &BeaconBlock,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_block_v2_request(block, ctx)?;
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_block_header(
        &self,
        header: &BeaconBlockHeader,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_block_header_v2_request(header, ctx)?;
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_blinded_block(
        &self,
        block: &BlindedBeaconBlock,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_blinded_block_v2_request(block, ctx)?;
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_attestation(
        &self,
        data: &AttestationData,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_attestation_request(data, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_aggregate_and_proof(
        &self,
        agg: &AggregateAndProof,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_aggregate_and_proof_request(agg, ctx)?;
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_electra_aggregate_and_proof(
        &self,
        agg: &ElectraAggregateAndProof,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_aggregate_and_proof_v2_request(agg, ctx)?;
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_selection_proof(
        &self,
        slot: Slot,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_aggregation_slot_request(slot, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_sync_committee_message(
        &self,
        slot: Slot,
        beacon_block_root: Root,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) =
            build_sync_committee_message_request(slot, beacon_block_root, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_sync_aggregator_selection(
        &self,
        slot: Slot,
        subcommittee_index: u64,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_sync_selection_proof_request(slot, subcommittee_index, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_contribution_and_proof(
        &self,
        c: &ContributionAndProof,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_contribution_and_proof_request(c, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_builder_registration(
        &self,
        reg: &ValidatorRegistrationV1,
        genesis_fork_version: [u8; 4],
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_validator_registration_request(reg, genesis_fork_version);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_randao_reveal(
        &self,
        epoch: Epoch,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_randao_reveal_request(epoch, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_voluntary_exit(
        &self,
        exit: &VoluntaryExit,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_voluntary_exit_request(exit, ctx);
        self.sign_request(&pk, &req, &signing_root).await
    }

    async fn sign_payload_attestation(
        &self,
        data: &PayloadAttestationData,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_payload_attestation_request(data, ctx);
        self.sign_request_classified(&pk, &req, &signing_root, Some("payload_attestation")).await
    }

    async fn sign_proposer_preferences(
        &self,
        prefs: &ProposerPreferences,
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_proposer_preferences_request(prefs, ctx);
        self.sign_request_classified(&pk, &req, &signing_root, Some("proposer_preferences")).await
    }

    async fn sign_builder_request_auth(
        &self,
        auth: &BuilderRequestAuth,
        genesis_fork_version: [u8; 4],
        ctx: &SignContext,
    ) -> Result<Signature, SigningError> {
        let pk = ctx.pubkey.to_bytes();
        let (req, signing_root) = build_builder_request_auth_request(auth, genesis_fork_version);
        self.sign_request_classified(&pk, &req, &signing_root, Some("builder_request_auth")).await
    }
}

#[cfg(test)]
// RF1-12: unit tests mutate env via unsafe set_var/remove_var.
#[allow(unsafe_code)]
#[path = "client_tests.rs"]
mod tests;
