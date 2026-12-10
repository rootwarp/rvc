use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use eth_types::{
    AttestationData, BuilderRequestAuth, Checkpoint, ForkInfo, ForkName, PayloadAttestationData,
    ProposerPreferences,
};
use observability::logging::RedactedUrl;
use opentelemetry::trace::TracerProvider as _;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{Layer, Registry};
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::wire::{
    build_attestation_request, build_builder_request_auth_request,
    build_payload_attestation_request, build_proposer_preferences_request,
};
use crypto::{SecretKey, Signer, SigningError, TypedSigner, PUBLIC_KEY_BYTES_LEN};

/// Serialise tests in this module that read or mutate
/// `RVC_REMOTE_SIGNER_ALLOW_INSECURE`.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

fn test_fork_info() -> ForkInfo {
    ForkInfo {
        previous_version: [0x03, 0x00, 0x00, 0x00],
        current_version: [0x04, 0x00, 0x00, 0x00], // DENEB
        genesis_validators_root: [0xaa; 32],
    }
}

fn test_ctx(sk: &SecretKey) -> SignContext {
    SignContext {
        pubkey: sk.public_key(),
        fork_info: test_fork_info(),
        fork_name: eth_types::ForkName::Deneb,
    }
}

fn sample_attestation() -> AttestationData {
    AttestationData {
        slot: 5,
        index: 0,
        beacon_block_root: [0x11; 32],
        source: Checkpoint { epoch: 1, root: [0x22; 32] },
        target: Checkpoint { epoch: 2, root: [0x33; 32] },
    }
}

/// Mock Web3Signer that returns a valid BLS sig for the attestation root.
async fn mock_attestation_signer(
    sk: &SecretKey,
) -> (MockServer, RemoteSigner, AttestationData, SignContext, Root) {
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(sk);
    let data = sample_attestation();
    let (req, signing_root) = build_attestation_request(&data, &ctx);
    let _ = req;
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    (mock_server, signer, data, ctx, signing_root)
}

#[tokio::test]
async fn test_remote_signer_public_keys_returns_configured_keys() {
    let pk = [0xaa; PUBLIC_KEY_BYTES_LEN];
    let config = RemoteSignerConfig::new("http://localhost:9000");
    let signer = RemoteSigner::new_unchecked(config, vec![pk]);

    let keys = signer.public_keys();

    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0], pk);
}

#[tokio::test]
async fn test_remote_signer_sign_success() {
    let sk = SecretKey::generate();
    let (_mock, signer, data, ctx, signing_root) = mock_attestation_signer(&sk).await;
    let expected_sig = sk.sign(&signing_root);

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap().to_bytes(), expected_sig.to_bytes());
}

#[tokio::test]
async fn test_remote_signer_sign_server_error() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(serde_json::json!({"error": "internal"})),
        )
        .mount(&mock_server)
        .await;

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("500"));
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_key_not_found() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(serde_json::json!({"error": "Key not found"})),
        )
        .mount(&mock_server)
        .await;

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("404"));
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_invalid_signature_response() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": "0xinvalid"})),
        )
        .mount(&mock_server)
        .await;

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("invalid signature hex"));
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_connection_refused() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let config = RemoteSignerConfig::new("http://127.0.0.1:1");
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("HTTP request failed"));
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_unknown_pubkey_returns_key_not_found() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let unknown_sk = SecretKey::generate();
    let config = RemoteSignerConfig::new("http://localhost:9000");
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = SignContext {
        pubkey: unknown_sk.public_key(),
        fork_info: test_fork_info(),
        fork_name: eth_types::ForkName::Deneb,
    };
    let data = sample_attestation();

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::KeyNotFound(pk_hex) => {
            assert_eq!(pk_hex, hex::encode(unknown_sk.public_key().to_bytes()));
        }
        other => panic!("expected KeyNotFound, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_object_safety() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let (_mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;
    let config = RemoteSignerConfig::new(signer.url());
    let typed: Box<dyn TypedSigner> = Box::new(RemoteSigner::new_unchecked(config, vec![pk_bytes]));

    let sig = TypedSigner::sign_attestation(typed.as_ref(), &data, &ctx).await.unwrap();
    assert_eq!(sig.to_bytes().len(), 96);
}

#[tokio::test]
async fn test_remote_signer_raw_sign_returns_unsupported() {
    let pk_bytes = [0xaa; PUBLIC_KEY_BYTES_LEN];
    let config = RemoteSignerConfig::new("http://localhost:9000");
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);

    let result = Signer::sign(&signer, &[0xab; 32], &pk_bytes).await;
    match result.unwrap_err() {
        SigningError::UnsupportedSigningType(msg) => {
            assert!(msg.contains("TypedSigner"), "msg={msg}");
        }
        other => panic!("expected UnsupportedSigningType, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_strips_trailing_slash_from_url() {
    let config = RemoteSignerConfig::new("http://localhost:9000/");
    let signer = RemoteSigner::new_unchecked(config, vec![]);
    assert_eq!(signer.url(), "http://localhost:9000");
}

#[tokio::test]
async fn test_remote_signer_empty_public_keys() {
    let config = RemoteSignerConfig::new("http://localhost:9000");
    let signer = RemoteSigner::new_unchecked(config, vec![]);
    assert!(signer.public_keys().is_empty());
}

struct SpanCapture {
    spans: Arc<Mutex<Vec<String>>>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for SpanCapture {
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.spans.lock().unwrap().push(attrs.metadata().name().to_string());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn test_sign_creates_remote_span() {
    let sk = SecretKey::generate();
    let (_mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;

    let spans = Arc::new(Mutex::new(Vec::new()));
    let layer = SpanCapture { spans: spans.clone() };
    let subscriber = tracing_subscriber::registry().with(layer);

    let _guard = tracing::subscriber::set_default(subscriber);
    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());

    let captured = spans.lock().unwrap();
    assert!(
        captured.contains(&"sign.remote".to_string()),
        "Expected sign.remote span, got: {:?}",
        *captured
    );
}

struct FieldCapture {
    fields: Arc<Mutex<Vec<(String, String)>>>,
}

impl<S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>>
    tracing_subscriber::Layer<S> for FieldCapture
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        _id: &tracing::span::Id,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldVisitor(self.fields.clone());
        attrs.record(&mut visitor);
    }

    fn on_record(
        &self,
        _id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldVisitor(self.fields.clone());
        values.record(&mut visitor);
    }
}

struct FieldVisitor(Arc<Mutex<Vec<(String, String)>>>);

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.lock().unwrap().push((field.name().to_string(), format!("{:?}", value)));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.lock().unwrap().push((field.name().to_string(), value.to_string()));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.lock().unwrap().push((field.name().to_string(), value.to_string()));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn test_sign_span_records_status_code() {
    let sk = SecretKey::generate();
    let (_mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;

    let fields = Arc::new(Mutex::new(Vec::new()));
    let layer = FieldCapture { fields: fields.clone() };
    let subscriber = tracing_subscriber::registry().with(layer);

    let _guard = tracing::subscriber::set_default(subscriber);
    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());

    let captured = fields.lock().unwrap();
    assert!(
        captured.iter().any(|(k, v)| k == "http.method" && v == "POST"),
        "Expected http.method=POST, got: {:?}",
        *captured
    );
    assert!(
        captured.iter().any(|(k, v)| k == "signer_type" && v == "remote"),
        "Expected signer_type=remote, got: {:?}",
        *captured
    );
    assert!(
        captured.iter().any(|(k, v)| k == "http.status_code" && v == "200"),
        "Expected http.status_code=200, got: {:?}",
        *captured
    );
}

/// Gate 3: the `rvc.sign.remote` span carries the validator pubkey only in
/// its truncated form.
#[tokio::test(flavor = "current_thread")]
async fn test_sign_span_url_truncates_pubkey() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let full_pubkey_hex = hex::encode(pk_bytes);
    let (_mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;

    let fields = Arc::new(Mutex::new(Vec::new()));
    let layer = FieldCapture { fields: fields.clone() };
    let subscriber = tracing_subscriber::registry().with(layer);

    let _guard = tracing::subscriber::set_default(subscriber);
    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());

    let captured = fields.lock().unwrap();
    let http_url = captured.iter().find(|(k, _)| k == "http.url");
    assert!(http_url.is_some(), "Expected http.url span field, got: {:?}", *captured);
    let (_, url_value) = http_url.unwrap();
    assert!(url_value.contains("..."), "pubkey in URL must be truncated: {url_value}");
    assert!(
        !url_value.contains(&full_pubkey_hex),
        "full pubkey hex must never appear in http.url: {url_value}"
    );
    assert!(
        !captured.iter().any(|(_, v)| v.contains(&full_pubkey_hex)),
        "full pubkey hex leaked into a span field: {:?}",
        *captured
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_sign_span_records_error_status_code() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(serde_json::json!({"error": "internal"})),
        )
        .mount(&mock_server)
        .await;

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let fields = Arc::new(Mutex::new(Vec::new()));
    let layer = FieldCapture { fields: fields.clone() };
    let subscriber = tracing_subscriber::registry().with(layer);

    let _guard = tracing::subscriber::set_default(subscriber);
    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());

    let captured = fields.lock().unwrap();
    assert!(
        captured.iter().any(|(k, v)| k == "http.status_code" && v == "500"),
        "Expected http.status_code=500, got: {:?}",
        *captured
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_sign_span_redacts_url_credentials() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let url_with_creds = "http://user:secret@signer.example.com:9000";
    let config = RemoteSignerConfig::new(url_with_creds);
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);

    let fields = Arc::new(Mutex::new(Vec::new()));
    let layer = FieldCapture { fields: fields.clone() };
    let subscriber = tracing_subscriber::registry().with(layer);

    let _guard = tracing::subscriber::set_default(subscriber);
    let _ = TypedSigner::sign_attestation(&signer, &data, &ctx).await;

    let captured = fields.lock().unwrap();
    let http_url = captured.iter().find(|(k, _)| k == "http.url");
    assert!(http_url.is_some(), "Expected http.url field, got: {:?}", *captured);
    let (_, url_value) = http_url.unwrap();
    assert!(!url_value.contains("user"), "URL should not contain username: {url_value}");
    assert!(!url_value.contains("secret"), "URL should not contain password: {url_value}");
    assert!(url_value.contains("***"), "URL should contain redacted marker: {url_value}");
}

#[test]
fn test_redacted_url_hides_credentials() {
    let url = "http://user:pass@example.com:9000/api";
    let redacted = RedactedUrl(url).to_string();
    assert!(!redacted.contains("user"));
    assert!(!redacted.contains("pass"));
    assert!(redacted.contains("***"));
    assert!(redacted.contains("example.com"));
}

#[test]
fn test_redacted_url_preserves_url_without_credentials() {
    let url = "http://example.com:9000/api";
    let redacted = RedactedUrl(url).to_string();
    assert_eq!(redacted, "http://example.com:9000/api");
}

#[test]
fn test_redacted_url_handles_invalid_url() {
    let url = "not-a-url";
    let redacted = RedactedUrl(url).to_string();
    assert_eq!(redacted, "not-a-url");
}

/// GA regression: `http://` without env var must be refused (ISSUE-3.13 / NFR-10).
#[test]
fn test_remote_signer_refuses_http_url_without_env_var() {
    let _lock = env_lock();
    unsafe { std::env::remove_var(REMOTE_SIGNER_INSECURE_ENV_VAR) };
    let pk = [0xaa; PUBLIC_KEY_BYTES_LEN];
    let config = RemoteSignerConfig::new("http://signer.example.com:9000");
    let result = RemoteSigner::new(config, vec![pk]);
    assert!(result.is_err(), "http:// without env var must fail in GA (Refuse mode)");
}

#[test]
fn test_remote_signer_no_warn_on_https_url() {
    let pk = [0xaa; PUBLIC_KEY_BYTES_LEN];
    let config = RemoteSignerConfig::new("https://signer.example.com:9000");
    let signer = RemoteSigner::new(config, vec![pk]);
    assert!(signer.is_ok());
}

#[tokio::test]
async fn test_remote_signer_sign_sends_correct_request() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();
    let (_req, signing_root) = build_attestation_request(&data, &ctx);
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    let expected_path = format!("/api/v1/eth2/sign/0x{}", hex::encode(pk_bytes));
    Mock::given(method("POST"))
        .and(wiremock::matchers::path(expected_path))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_remote_signer_rejects_wrong_key_signature() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();
    let (_req, signing_root) = build_attestation_request(&data, &ctx);

    let wrong_sk = SecretKey::generate();
    let wrong_sig = wrong_sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(wrong_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
    match result.unwrap_err() {
        SigningError::InvalidRemoteSignature => {}
        other => panic!("expected InvalidRemoteSignature, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_accepts_correct_signature() {
    let sk = SecretKey::generate();
    let (_mock, signer, data, ctx, signing_root) = mock_attestation_signer(&sk).await;
    let correct_sig = sk.sign(&signing_root);

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap().to_bytes(), correct_sig.to_bytes());
}

#[tokio::test]
async fn test_remote_signer_rejects_garbage_signature_bytes() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();

    let garbage_bytes = [0xffu8; 96];
    let sig_hex = format!("0x{}", hex::encode(garbage_bytes));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_err());
}

#[test]
fn test_web3signer_client_unsupported_type_returns_error_not_malformed_body() {
    let pk = [0xcc; PUBLIC_KEY_BYTES_LEN];
    let config = RemoteSignerConfig::new("http://localhost:9000");
    let signer = RemoteSigner::new_unchecked(config, vec![pk]);

    let err = futures_executor_block_on(Signer::sign(&signer, &[0xde; 32], &pk)).unwrap_err();
    match err {
        SigningError::UnsupportedSigningType(msg) => {
            assert!(
                msg.contains("TypedSigner") || msg.contains("raw-root"),
                "typed error must name the supported path, got: {msg}"
            );
        }
        other => {
            panic!("expected UnsupportedSigningType (not a malformed body), got: {other:?}")
        }
    }
}

fn futures_executor_block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}

#[tokio::test]
// kat_exempt: name-pattern false positive — asserts a typed HTTP body, not a spec root
async fn test_web3signer_client_posts_typed_body_not_bare_root() {
    use wiremock::matchers::body_partial_json;

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();
    let (req, signing_root) = build_attestation_request(&data, &ctx);
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));
    let signing_root_hex = format!("0x{}", hex::encode(signing_root));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .and(body_partial_json(serde_json::json!({
            "type": "ATTESTATION",
            "signingRoot": signing_root_hex,
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = RemoteSignerConfig::new(mock_server.uri());
    let signer = RemoteSigner::new_unchecked(config, vec![pk_bytes]);
    let sig = TypedSigner::sign_attestation(&signer, &data, &ctx).await.unwrap();
    assert_eq!(sig.to_bytes(), expected_sig.to_bytes());
    // RF3-10-M1: request builder set signing_root.
    assert_eq!(req.signing_root, Some(signing_root));
}

fn gloas_ptc_data() -> PayloadAttestationData {
    PayloadAttestationData {
        beacon_block_root: [0x11; 32],
        slot: 1,
        payload_present: true,
        blob_data_available: false,
    }
}

fn gloas_kat_ctx(sk: &SecretKey) -> SignContext {
    SignContext {
        pubkey: sk.public_key(),
        fork_info: ForkInfo {
            previous_version: [0x06, 0x00, 0x00, 0x01],
            current_version: [0x07, 0x00, 0x00, 0x01],
            genesis_validators_root: [0u8; 32],
        },
        fork_name: ForkName::Gloas,
    }
}

async fn mock_ptc_status(
    status: u16,
    body: serde_json::Value,
) -> (MockServer, RemoteSigner, PayloadAttestationData, SignContext) {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_ptc_data();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&mock_server)
        .await;
    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    (mock_server, signer, data, ctx)
}

#[test]
fn test_classify_payload_attestation_400_is_transient_not_unsupported() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::BAD_REQUEST,
        "bad request",
        Some("payload_attestation"),
    );
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400")),
        other => panic!("400 must stay RemoteSignerError, got: {other:?}"),
    }
    assert!(
        !err.is_unambiguous_no_signature(),
        "400 is transient (retryable), never a permanent unsupported-type"
    );
}

#[test]
fn test_classify_payload_attestation_404_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_FOUND,
        "not found",
        Some("payload_attestation"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[test]
fn test_classify_payload_attestation_501_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_IMPLEMENTED,
        "not implemented",
        Some("payload_attestation"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[test]
fn test_classify_404_without_duty_stays_remote_error() {
    let err = classify_web3signer_http_error(reqwest::StatusCode::NOT_FOUND, "key missing", None);
    match err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("404")),
        other => {
            panic!("existing mapping: 404 without a duty stays RemoteSignerError, got: {other:?}")
        }
    }
}

#[tokio::test]
async fn test_payload_attestation_http_400_is_transient_not_unsupported() {
    let (_mock, signer, data, ctx) =
        mock_ptc_status(400, serde_json::json!({"error": "bad request"})).await;
    let err = TypedSigner::sign_payload_attestation(&signer, &data, &ctx).await.unwrap_err();
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400"), "msg={msg}"),
        other => panic!("400 must stay transient RemoteSignerError, got: {other:?}"),
    }
    assert!(!matches!(err, SigningError::UnsupportedDuty { .. }));
    assert!(!matches!(err, SigningError::UnsupportedSigningType(_)));
    assert!(!err.is_unambiguous_no_signature());
}

#[tokio::test]
async fn test_payload_attestation_http_404_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_ptc_status(404, serde_json::json!({"error": "not found"})).await;
    let err = TypedSigner::sign_payload_attestation(&signer, &data, &ctx).await.unwrap_err();
    assert!(err.is_unambiguous_no_signature(), "duty is dropped; no signature");
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_payload_attestation_http_501_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_ptc_status(501, serde_json::json!({"error": "not implemented"})).await;
    let err = TypedSigner::sign_payload_attestation(&signer, &data, &ctx).await.unwrap_err();
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_payload_attestation_success() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_ptc_data();
    let (_req, signing_root) = build_payload_attestation_request(&data, &ctx);
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    let sig = TypedSigner::sign_payload_attestation(&signer, &data, &ctx).await.unwrap();
    assert_eq!(sig.to_bytes(), expected_sig.to_bytes());
}

fn gloas_prefs_data() -> ProposerPreferences {
    ProposerPreferences {
        dependent_root: [0x33; 32],
        proposal_slot: 32,
        validator_index: 3,
        fee_recipient: [0x44; 20],
        target_gas_limit: 36_000_000,
    }
}

async fn mock_prefs_status(
    status: u16,
    body: serde_json::Value,
) -> (MockServer, RemoteSigner, ProposerPreferences, SignContext) {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_prefs_data();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&mock_server)
        .await;
    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    (mock_server, signer, data, ctx)
}

#[test]
fn test_classify_proposer_preferences_400_is_transient_not_unsupported() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::BAD_REQUEST,
        "bad request",
        Some("proposer_preferences"),
    );
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400")),
        other => panic!("400 must stay RemoteSignerError, got: {other:?}"),
    }
    assert!(
        !err.is_unambiguous_no_signature(),
        "400 is transient (retryable), never a permanent unsupported-type"
    );
}

#[test]
fn test_classify_proposer_preferences_404_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_FOUND,
        "not found",
        Some("proposer_preferences"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "proposer_preferences"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[test]
fn test_classify_proposer_preferences_501_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_IMPLEMENTED,
        "not implemented",
        Some("proposer_preferences"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "proposer_preferences"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_proposer_preferences_http_400_is_transient_not_unsupported() {
    let (_mock, signer, data, ctx) =
        mock_prefs_status(400, serde_json::json!({"error": "bad request"})).await;
    let err = TypedSigner::sign_proposer_preferences(&signer, &data, &ctx).await.unwrap_err();
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400"), "msg={msg}"),
        other => panic!("400 must stay transient RemoteSignerError, got: {other:?}"),
    }
    assert!(!matches!(err, SigningError::UnsupportedDuty { .. }));
    assert!(!matches!(err, SigningError::UnsupportedSigningType(_)));
    assert!(!err.is_unambiguous_no_signature());
}

#[tokio::test]
async fn test_proposer_preferences_http_404_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_prefs_status(404, serde_json::json!({"error": "not found"})).await;
    let err = TypedSigner::sign_proposer_preferences(&signer, &data, &ctx).await.unwrap_err();
    assert!(err.is_unambiguous_no_signature(), "duty is dropped; no signature");
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "proposer_preferences"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_proposer_preferences_http_501_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_prefs_status(501, serde_json::json!({"error": "not implemented"})).await;
    let err = TypedSigner::sign_proposer_preferences(&signer, &data, &ctx).await.unwrap_err();
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "proposer_preferences"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_proposer_preferences_success() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_prefs_data();
    let (_req, signing_root) = build_proposer_preferences_request(&data, &ctx);
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    let sig = TypedSigner::sign_proposer_preferences(&signer, &data, &ctx).await.unwrap();
    assert_eq!(sig.to_bytes(), expected_sig.to_bytes());
}

fn gloas_auth_data() -> BuilderRequestAuth {
    BuilderRequestAuth::new(hex::decode("1234567890abcdef").unwrap(), 1).unwrap()
}

async fn mock_auth_status(
    status: u16,
    body: serde_json::Value,
) -> (MockServer, RemoteSigner, BuilderRequestAuth, SignContext) {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_auth_data();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&mock_server)
        .await;
    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    (mock_server, signer, data, ctx)
}

#[test]
fn test_classify_builder_request_auth_400_is_transient_not_unsupported() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::BAD_REQUEST,
        "bad request",
        Some("builder_request_auth"),
    );
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400")),
        other => panic!("400 must stay RemoteSignerError, got: {other:?}"),
    }
    assert!(
        !err.is_unambiguous_no_signature(),
        "400 is transient (retryable), never a permanent unsupported-type"
    );
}

#[test]
fn test_classify_builder_request_auth_404_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_FOUND,
        "not found",
        Some("builder_request_auth"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "builder_request_auth"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[test]
fn test_classify_builder_request_auth_501_is_unsupported_duty() {
    let err = classify_web3signer_http_error(
        reqwest::StatusCode::NOT_IMPLEMENTED,
        "not implemented",
        Some("builder_request_auth"),
    );
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "builder_request_auth"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_builder_request_auth_http_400_is_transient_not_unsupported() {
    let (_mock, signer, data, ctx) =
        mock_auth_status(400, serde_json::json!({"error": "bad request"})).await;
    let err =
        TypedSigner::sign_builder_request_auth(&signer, &data, [0; 4], &ctx).await.unwrap_err();
    match &err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("400"), "msg={msg}"),
        other => panic!("400 must stay transient RemoteSignerError, got: {other:?}"),
    }
    assert!(!matches!(err, SigningError::UnsupportedDuty { .. }));
    assert!(!matches!(err, SigningError::UnsupportedSigningType(_)));
    assert!(!err.is_unambiguous_no_signature());
}

#[tokio::test]
async fn test_builder_request_auth_http_404_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_auth_status(404, serde_json::json!({"error": "not found"})).await;
    let err =
        TypedSigner::sign_builder_request_auth(&signer, &data, [0; 4], &ctx).await.unwrap_err();
    assert!(err.is_unambiguous_no_signature(), "duty is dropped; no signature");
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "builder_request_auth"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_builder_request_auth_http_501_is_unsupported_duty() {
    let (_mock, signer, data, ctx) =
        mock_auth_status(501, serde_json::json!({"error": "not implemented"})).await;
    let err =
        TypedSigner::sign_builder_request_auth(&signer, &data, [0; 4], &ctx).await.unwrap_err();
    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "builder_request_auth"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_remote_signer_sign_builder_request_auth_success() {
    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();
    let ctx = gloas_kat_ctx(&sk);
    let data = gloas_auth_data();
    let (_req, signing_root) = build_builder_request_auth_request(&data, [0; 4]);
    let expected_sig = sk.sign(&signing_root);
    let sig_hex = format!("0x{}", hex::encode(expected_sig.to_bytes()));

    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"signature": sig_hex})),
        )
        .mount(&mock_server)
        .await;

    let signer =
        RemoteSigner::new_unchecked(RemoteSignerConfig::new(mock_server.uri()), vec![pk_bytes]);
    let sig = TypedSigner::sign_builder_request_auth(&signer, &data, [0; 4], &ctx).await.unwrap();
    assert_eq!(sig.to_bytes(), expected_sig.to_bytes());
}

// ---- TRC-3e / T12: outbound traceparent span-id is sign.remote ----

/// W3C `traceparent` span-id, or `None` when the header is absent or not a
/// sampled non-zero context (`00-{trace}-{span}-{flags}`).
fn traceparent_span_id(traceparent: &str) -> Option<&str> {
    let mut parts = traceparent.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some()
        || version != "00"
        || trace_id.len() != 32
        || span_id.len() != 16
        || flags.len() != 2
        || trace_id.chars().all(|c| c == '0')
        || span_id.chars().all(|c| c == '0')
    {
        return None;
    }
    Some(span_id)
}

struct LiveSpanIds {
    ids: Arc<Mutex<Vec<(String, String)>>>,
}

impl LiveSpanIds {
    fn record_ref<S>(&self, span: &tracing_subscriber::registry::SpanRef<'_, S>)
    where
        S: for<'a> LookupSpan<'a>,
    {
        let name = span.name();
        if name != "sign.remote" && name != "duty.parent" {
            return;
        }
        let extensions = span.extensions();
        let Some(data) = extensions.get::<tracing_opentelemetry::OtelData>() else {
            return;
        };
        let Some(span_id) = data.span_id() else {
            return;
        };
        let hex = format!("{span_id:016x}");
        let mut ids = self.ids.lock().expect("span ids");
        if !ids.iter().any(|(recorded, _)| recorded == name) {
            ids.push((name.to_string(), hex));
        }
    }
}

impl<S> Layer<S> for LiveSpanIds
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if let Some(span) = ctx.span(id) {
            self.record_ref(&span);
        }
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if let Some(span) = ctx.event_span(event) {
            self.record_ref(&span);
        }
    }
}

fn captured_traceparent(requests: &[wiremock::Request]) -> Option<String> {
    let header = requests.first()?.headers.get("traceparent")?;
    Some(header.to_str().ok()?.to_string())
}

/// Strong assertion: with an OTel layer and a live `sign.remote` span,
/// outbound `traceparent`'s span-id is that span, not `duty.parent`.
///
/// Moving `telemetry::inject_trace_context` outside the `.instrument(span)`
/// block makes this red: the header then carries the parent span-id.
#[tokio::test(flavor = "current_thread")]
async fn test_traceparent_span_id_matches_sign_remote() {
    let ids = Arc::new(Mutex::new(Vec::new()));
    let capture = LiveSpanIds { ids: Arc::clone(&ids) };
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_sampler(opentelemetry_sdk::trace::Sampler::AlwaysOn)
        .build();
    let tracer = provider.tracer("rvc-remote-signer-client-test");
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    let subscriber = Registry::default().with(capture).with(otel_layer);
    let _guard = tracing::subscriber::set_default(subscriber);
    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );

    let sk = SecretKey::generate();
    let (mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;

    let parent = tracing::info_span!("duty.parent");
    let _enter = parent.enter();
    tracing::debug!("parent span live");
    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok(), "sign must succeed while capturing traceparent; got {result:?}");
    drop(_enter);

    let requests = mock.received_requests().await.expect("wiremock recorder");
    assert_eq!(requests.len(), 1, "expected one sign POST, got {}", requests.len());
    let header = captured_traceparent(&requests)
        .expect("outgoing request must carry traceparent while sign.remote is current");
    let header_span = traceparent_span_id(&header)
        .unwrap_or_else(|| panic!("traceparent must be a non-zero W3C value, got {header}"))
        .to_string();

    let recorded = ids.lock().expect("span ids").clone();
    let child = recorded
        .iter()
        .find(|(name, _)| name == "sign.remote")
        .unwrap_or_else(|| panic!("live sign.remote span id missing: {recorded:?}"))
        .1
        .clone();
    let parent_id = recorded
        .iter()
        .find(|(name, _)| name == "duty.parent")
        .unwrap_or_else(|| panic!("live duty.parent span id missing: {recorded:?}"))
        .1
        .clone();

    assert_ne!(child, parent_id, "child and parent OTel span ids must differ");
    assert_eq!(
        header_span, child,
        "traceparent span-id must be sign.remote ({child}), not duty.parent ({parent_id}); header={header}"
    );
    assert_ne!(
        header_span, parent_id,
        "traceparent must not carry the parent span-id ({parent_id})"
    );

    provider.shutdown().ok();
}

/// No OTel layer: inject is a no-op (header absent) and the sign request still succeeds.
#[tokio::test(flavor = "current_thread")]
async fn test_sign_remote_inject_without_otel_header_absent_request_succeeds() {
    let sk = SecretKey::generate();
    let (mock, signer, data, ctx, _root) = mock_attestation_signer(&sk).await;

    let result = TypedSigner::sign_attestation(&signer, &data, &ctx).await;
    assert!(result.is_ok(), "sign must succeed without an OTel layer; got {result:?}");

    let requests = mock.received_requests().await.expect("wiremock recorder");
    assert_eq!(requests.len(), 1, "expected one sign POST, got {}", requests.len());
    let header = captured_traceparent(&requests);
    assert!(header.is_none(), "no-OTel inject must not write traceparent, got {header:?}");
}

// ── GET /api/v1/eth2/publicKeys ─────────────────────────────────────────────

async fn public_keys_server(response: ResponseTemplate, calls: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
        .respond_with(response)
        .expect(calls)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn test_list_public_keys_returns_the_listed_keys_in_order() {
    let keys = ["0xaa", "0xbb", "0xcc"];
    let server =
        public_keys_server(ResponseTemplate::new(200).set_body_json(serde_json::json!(keys)), 1)
            .await;
    let base = format!("{}/", server.uri());

    let listed = list_public_keys(&base, Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES)
        .await
        .expect("list keys");

    assert_eq!(listed, keys);
}

#[tokio::test]
async fn test_list_public_keys_fails_on_a_status_that_is_not_success() {
    let server = public_keys_server(ResponseTemplate::new(503).set_body_string("down"), 1).await;

    let err = list_public_keys(&server.uri(), Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES)
        .await
        .expect_err("503 is a failure");

    assert!(err.to_string().contains("503"), "{err}");
}

#[tokio::test]
async fn test_list_public_keys_fails_on_a_body_that_is_not_a_key_list() {
    let server =
        public_keys_server(ResponseTemplate::new(200).set_body_json(serde_json::json!({})), 1)
            .await;

    let err = list_public_keys(&server.uri(), Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES)
        .await
        .expect_err("an object is not a key list");

    assert!(err.to_string().contains("publicKeys"), "{err}");
}

#[tokio::test]
async fn test_list_public_keys_refuses_a_body_larger_than_the_limit() {
    let body = serde_json::to_vec(&serde_json::json!(["0xaa", "0xbb", "0xcc"])).unwrap();
    let limit = body.len() - 1;
    let server = public_keys_server(ResponseTemplate::new(200).set_body_bytes(body), 1).await;

    let err = list_public_keys(&server.uri(), Duration::from_secs(5), limit)
        .await
        .expect_err("a body over the limit is refused");

    assert!(err.to_string().contains("limit"), "{err}");
}

#[tokio::test]
async fn test_list_public_keys_accepts_a_body_at_the_limit() {
    let body = serde_json::to_vec(&serde_json::json!(["0xaa"])).unwrap();
    let limit = body.len();
    let server = public_keys_server(ResponseTemplate::new(200).set_body_bytes(body), 1).await;

    let listed = list_public_keys(&server.uri(), Duration::from_secs(5), limit)
        .await
        .expect("a body at the limit is read");

    assert_eq!(listed, ["0xaa"]);
}

#[tokio::test]
async fn test_list_public_keys_transport_error_does_not_echo_the_url() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let base = format!("http://operator:hunter2@127.0.0.1:{port}");

    let err = list_public_keys(&base, Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES)
        .await
        .expect_err("closed port");

    let text = err.to_string();
    assert!(!text.contains("hunter2"), "{text}");
    assert!(!text.contains("127.0.0.1"), "{text}");
}

/// The plaintext gate of [`RemoteSigner::new`] also guards the key listing:
/// no request is sent.
#[test]
fn test_fetch_public_keys_refuses_http_url_without_env_var() {
    let _lock = env_lock();
    unsafe { std::env::remove_var(REMOTE_SIGNER_INSECURE_ENV_VAR) };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    runtime.block_on(async {
        let server = public_keys_server(
            ResponseTemplate::new(200).set_body_json(serde_json::json!(["0xaa"])),
            0,
        )
        .await;

        let err = fetch_public_keys(&RemoteSignerConfig::new(server.uri()))
            .await
            .expect_err("http:// without the env var is refused");

        assert!(err.to_string().contains(REMOTE_SIGNER_INSECURE_ENV_VAR), "{err}");
    });
}

#[test]
fn test_fetch_public_keys_lists_an_http_url_with_env_var() {
    let _lock = env_lock();
    unsafe { std::env::set_var(REMOTE_SIGNER_INSECURE_ENV_VAR, "true") };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    let listed = runtime.block_on(async {
        let server = public_keys_server(
            ResponseTemplate::new(200).set_body_json(serde_json::json!(["0xaa"])),
            1,
        )
        .await;
        fetch_public_keys(&RemoteSignerConfig::new(server.uri())).await
    });

    unsafe { std::env::remove_var(REMOTE_SIGNER_INSECURE_ENV_VAR) };
    assert_eq!(listed.expect("opted-in plaintext URL is listed"), ["0xaa"]);
}

/// A redirect is not followed: it could leave the origin that the plaintext
/// gate checked.
#[tokio::test]
async fn test_list_public_keys_does_not_follow_a_redirect() {
    let other = public_keys_server(
        ResponseTemplate::new(200).set_body_json(serde_json::json!(["0xaa"])),
        0,
    )
    .await;
    let location = format!("{}/api/v1/eth2/publicKeys", other.uri());
    let server =
        public_keys_server(ResponseTemplate::new(302).insert_header("Location", location), 1).await;

    let err = list_public_keys(&server.uri(), Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES)
        .await
        .expect_err("a redirect is a failure");

    assert!(err.to_string().contains("302"), "{err}");
}

/// A Web3Signer mock that answers `publicKeys` only after an hour.
async fn slow_public_keys_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!(["0xaa"]))
                .set_delay(Duration::from_secs(3600)),
        )
        .mount(&server)
        .await;
    server
}

/// Paused time: the listing gives up at its own timeout. Without that
/// timeout, the outer budget ends first.
#[tokio::test(start_paused = true)]
async fn test_list_public_keys_gives_up_at_its_timeout() {
    let server = slow_public_keys_server().await;

    let listed = tokio::time::timeout(
        Duration::from_secs(60),
        list_public_keys(&server.uri(), Duration::from_secs(5), MAX_PUBLIC_KEYS_BODY_BYTES),
    )
    .await
    .expect("the listing returns at its own 5 s timeout");

    let err = listed.expect_err("a signer slower than the timeout is a failure");
    assert!(err.to_string().contains("timed out"), "{err}");
}

/// [`fetch_public_keys`] uses the timeout of its config.
#[test]
fn test_fetch_public_keys_uses_the_config_timeout() {
    let _lock = env_lock();
    unsafe { std::env::set_var(REMOTE_SIGNER_INSECURE_ENV_VAR, "true") };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();

    let listed = runtime.block_on(async {
        let server = slow_public_keys_server().await;
        let config = RemoteSignerConfig::new(server.uri()).with_timeout(Duration::from_secs(2));
        tokio::time::timeout(Duration::from_secs(60), fetch_public_keys(&config)).await
    });

    unsafe { std::env::remove_var(REMOTE_SIGNER_INSECURE_ENV_VAR) };
    let err = listed
        .expect("the listing returns at the 2 s config timeout")
        .expect_err("a signer slower than the timeout is a failure");
    assert!(err.to_string().contains("timed out"), "{err}");
}

/// A failed sign request does not echo the URL: it can carry credentials.
#[tokio::test]
async fn test_sign_transport_error_does_not_echo_the_url() {
    let sk = SecretKey::generate();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = RemoteSignerConfig::new(format!("http://operator:hunter2@127.0.0.1:{port}"));
    let signer = RemoteSigner::new_unchecked(config, vec![sk.public_key().to_bytes()]);

    let err = TypedSigner::sign_attestation(&signer, &sample_attestation(), &test_ctx(&sk))
        .await
        .expect_err("closed port");

    let text = err.to_string();
    assert!(!text.contains("hunter2"), "{text}");
    assert!(!text.contains("127.0.0.1"), "{text}");
}

// ── Response body limits (#1340) ─────────────────────────────────────────────

/// A valid `{"signature":..}` body, padded with JSON whitespace to `len` bytes.
fn padded_sign_body(sig_hex: &str, len: usize) -> String {
    let body = format!("{{\"signature\":\"{sig_hex}\"}}");
    format!("{body}{}", " ".repeat(len - body.len()))
}

/// A signer whose sign endpoint answers `status` with `body(signature hex)`.
async fn attestation_signer_with_body(
    status: u16,
    body: impl FnOnce(&str) -> String,
) -> (MockServer, RemoteSigner, AttestationData, SignContext) {
    let sk = SecretKey::generate();
    let ctx = test_ctx(&sk);
    let data = sample_attestation();
    let (_, signing_root) = build_attestation_request(&data, &ctx);
    let sig_hex = format!("0x{}", hex::encode(sk.sign(&signing_root).to_bytes()));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"/api/v1/eth2/sign/.*"))
        .respond_with(ResponseTemplate::new(status).set_body_string(body(&sig_hex)))
        .mount(&server)
        .await;
    let signer = RemoteSigner::new_unchecked(
        RemoteSignerConfig::new(server.uri()),
        vec![sk.public_key().to_bytes()],
    );
    (server, signer, data, ctx)
}

#[tokio::test]
async fn test_sign_response_larger_than_the_limit_is_refused() {
    let (_server, signer, data, ctx) = attestation_signer_with_body(200, |sig| {
        padded_sign_body(sig, MAX_SIGN_RESPONSE_BODY_BYTES + 1)
    })
    .await;

    let err = signer.sign_attestation(&data, &ctx).await.expect_err("body over the limit");

    match &err {
        SigningError::RemoteResponseTooLarge { limit } => {
            assert_eq!(*limit, MAX_SIGN_RESPONSE_BODY_BYTES);
        }
        other => panic!("expected RemoteResponseTooLarge, got: {other:?}"),
    }
    assert!(!err.is_unambiguous_no_signature(), "the signer can have signed");
}

#[tokio::test]
async fn test_sign_response_at_the_limit_is_accepted() {
    let (_server, signer, data, ctx) = attestation_signer_with_body(200, |sig| {
        padded_sign_body(sig, MAX_SIGN_RESPONSE_BODY_BYTES)
    })
    .await;

    signer.sign_attestation(&data, &ctx).await.expect("a body at the limit is valid");
}

#[tokio::test]
async fn test_sign_error_body_larger_than_the_limit_is_refused() {
    let (_server, signer, data, ctx) =
        attestation_signer_with_body(500, |_| "x".repeat(MAX_ERROR_BODY_BYTES + 1)).await;

    let err = signer.sign_attestation(&data, &ctx).await.expect_err("HTTP 500");

    match err {
        SigningError::RemoteResponseTooLarge { limit } => assert_eq!(limit, MAX_ERROR_BODY_BYTES),
        other => panic!("expected RemoteResponseTooLarge, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_sign_error_body_at_the_limit_is_in_the_error() {
    let (_server, signer, data, ctx) =
        attestation_signer_with_body(500, |_| "x".repeat(MAX_ERROR_BODY_BYTES)).await;

    let err = signer.sign_attestation(&data, &ctx).await.expect_err("HTTP 500");

    match err {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("500"), "{msg}");
            assert!(msg.contains(&"x".repeat(MAX_ERROR_BODY_BYTES)), "the body is in the error");
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

/// The status, not the body, tells that the signer lacks the duty.
#[tokio::test]
async fn test_unsupported_duty_status_with_a_large_body_stays_unsupported_duty() {
    let big = serde_json::Value::String("x".repeat(MAX_ERROR_BODY_BYTES));
    let (_server, signer, data, ctx) = mock_ptc_status(404, big).await;

    let err = signer.sign_payload_attestation(&data, &ctx).await.expect_err("HTTP 404");

    match err {
        SigningError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
        other => panic!("expected UnsupportedDuty, got: {other:?}"),
    }
}

async fn capped_read_of(body: Vec<u8>, limit: usize) -> Result<Vec<u8>, SigningError> {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;
    let response = reqwest::get(server.uri()).await.expect("mock answers");
    read_body_capped(response, limit).await
}

#[tokio::test]
async fn test_read_body_capped_returns_a_body_at_the_limit() {
    let body = capped_read_of(vec![7; 64], 64).await.expect("at the limit");
    assert_eq!(body, vec![7; 64]);
}

#[tokio::test]
async fn test_read_body_capped_refuses_a_body_over_the_limit() {
    let err = capped_read_of(vec![7; 65], 64).await.expect_err("over the limit");
    assert!(matches!(err, SigningError::RemoteResponseTooLarge { limit: 64 }), "{err:?}");
}

/// A raw HTTP/1.1 server for one request. It reads the whole request, sends
/// `response` and then waits until the client closes the connection. With
/// `close_after_send`, it first closes its write side, thus the client sees
/// the end of the stream.
fn raw_http_server(response: Vec<u8>, close_after_send: bool) -> std::net::SocketAddr {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else { return };
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
            if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
        let body_len: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map_or(0, |len| len.trim().parse().unwrap());
        while request.len() < head_end + body_len {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        if stream.write_all(&response).is_err() {
            return;
        }
        if close_after_send {
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
    });
    addr
}

/// A signer that sends `status` with a `Content-Length` of 100 and 3 body
/// bytes, then closes the connection.
fn truncated_body_signer(status: u16) -> RemoteSigner {
    let response = format!("HTTP/1.1 {status} X\r\nContent-Length: 100\r\n\r\nabc");
    let addr = raw_http_server(response.into_bytes(), true);
    RemoteSigner::new_unchecked(
        RemoteSignerConfig::new(format!("http://{addr}")),
        vec![SecretKey::generate().public_key().to_bytes()],
    )
}

/// Reads the body of `response` from a raw server with a 2 s client timeout.
/// The server keeps the connection open, thus a read that waits for more
/// bytes ends in a timeout.
async fn capped_raw_read(response: &[u8], limit: usize) -> Result<Vec<u8>, SigningError> {
    let addr = raw_http_server(response.to_vec(), false);
    let client = Client::builder().timeout(Duration::from_secs(2)).build().unwrap();
    let response = client.get(format!("http://{addr}")).send().await.expect("headers");
    read_body_capped(response, limit).await
}

#[tokio::test]
async fn test_read_body_capped_refuses_an_advertised_length_over_the_limit_at_once() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n";

    let err = capped_raw_read(response, 64).await.expect_err("advertised length over the limit");

    assert!(matches!(err, SigningError::RemoteResponseTooLarge { limit: 64 }), "{err:?}");
}

#[tokio::test]
async fn test_read_body_capped_stops_a_chunked_body_at_the_limit() {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n41\r\n".to_vec();
    response.extend_from_slice(&[b'x'; 0x41]);
    response.extend_from_slice(b"\r\n");

    let err = capped_raw_read(&response, 64).await.expect_err("chunked body over the limit");

    assert!(matches!(err, SigningError::RemoteResponseTooLarge { limit: 64 }), "{err:?}");
}

#[tokio::test]
async fn test_sign_response_read_failure_is_a_remote_error_without_the_url() {
    let signer = truncated_body_signer(200);
    let pk = signer.public_keys()[0];
    let sk_ctx = SignContext {
        pubkey: PublicKey::from_bytes(&pk).unwrap(),
        ..test_ctx(&SecretKey::generate())
    };

    let err = signer.sign_attestation(&sample_attestation(), &sk_ctx).await.expect_err("truncated");

    match err {
        SigningError::RemoteSignerError(msg) => {
            assert!(msg.contains("response body read failed"), "{msg}");
            assert!(!msg.contains("127.0.0.1"), "{msg}");
        }
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_sign_error_body_read_failure_keeps_the_status() {
    let signer = truncated_body_signer(500);
    let pk = signer.public_keys()[0];
    let sk_ctx = SignContext {
        pubkey: PublicKey::from_bytes(&pk).unwrap(),
        ..test_ctx(&SecretKey::generate())
    };

    let err = signer.sign_attestation(&sample_attestation(), &sk_ctx).await.expect_err("HTTP 500");

    match err {
        SigningError::RemoteSignerError(msg) => assert!(msg.contains("500"), "{msg}"),
        other => panic!("expected RemoteSignerError, got: {other:?}"),
    }
}
