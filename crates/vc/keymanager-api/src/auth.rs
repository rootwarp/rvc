use std::sync::Arc;

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use rand::RngCore;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid token: {0}")]
    InvalidToken(String),
}

pub fn generate_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(bytes.as_mut());
    Zeroizing::new(hex::encode(*bytes))
}

pub fn write_token_file(path: &std::path::Path, token: &str) -> Result<(), AuthError> {
    use std::io::Write;

    // Write to a temp file in the same directory, then atomically rename.
    let parent = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp_path = parent.join(format!(".api-token.{}.tmp", std::process::id()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o400).open(&tmp_path)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
    }

    #[cfg(not(unix))]
    {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
    }

    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        AuthError::Io(e)
    })?;

    Ok(())
}

pub fn read_token_file(path: &std::path::Path) -> Result<Zeroizing<String>, AuthError> {
    let token = crypto::read_password_file(path, str::trim)?;
    validate_token(&token)?;
    Ok(token)
}

fn validate_token(token: &str) -> Result<(), AuthError> {
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AuthError::InvalidToken(format!(
            "expected 64 hex characters, got {} characters",
            token.len()
        )));
    }
    Ok(())
}

pub fn ensure_token(path: &std::path::Path) -> Result<Zeroizing<String>, AuthError> {
    use std::io::Write;

    // Attempt atomic exclusive creation (O_CREAT | O_EXCL) to avoid TOCTOU race.
    #[cfg(unix)]
    let create_result = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o400).open(path)
    };

    #[cfg(not(unix))]
    let create_result = std::fs::OpenOptions::new().write(true).create_new(true).open(path);

    match create_result {
        Ok(mut file) => {
            let token = generate_token();
            file.write_all(token.as_bytes())?;
            tracing::info!(path = %path.display(), "Generated new API token");
            Ok(token)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_token_file(path),
        Err(e) => Err(AuthError::Io(e)),
    }
}

pub fn warn_if_insecure_permissions(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{:o}", mode & 0o777),
                    "API token file has insecure permissions; group/other can read or write. Consider restricting to 0o400"
                );
                return true;
            }
        }
        false
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Maximum bearer-token length the comparator will inspect.
///
/// `validate_token` enforces 64 hex chars in production; this cap is a
/// defense-in-depth bound on attacker-controlled candidate length so that
/// a malicious oversized `Authorization: Bearer …` header cannot force a
/// large heap allocation or a long bytewise compare on every auth probe
/// (ISSUE-4.2 / L-2 follow-up).
const MAX_BEARER_TOKEN_BYTES: usize = 256;

/// Constant-time bearer-token comparison that does not leak the expected
/// token length via timing.
///
/// `subtle::ConstantTimeEq for [u8]` short-circuits with `Choice(0)` when
/// the slices have different lengths. That short-circuit is itself
/// constant-time at the bit level, but the *control-flow path* of "abort
/// before any byte compare" finishes in measurably less wall time than the
/// full bytewise loop. An attacker who can probe `/eth/v1/keystores` with
/// candidate tokens of varying lengths therefore learns the length of the
/// expected token, narrowing brute-force to a single length class
/// (ISSUE-4.2 / L-2 fix).
///
/// The fix copies both inputs into fixed-size [`MAX_BEARER_TOKEN_BYTES`]
/// stack buffers, runs `ct_eq` on equal-length buffers (no length-based
/// short-circuit), then folds in a constant-time length-equality check
/// against the *original, unclamped* lengths. The final answer is
/// `content_eq AND length_eq`, computed without branching on either
/// length. The stack buffers also avoid heap-allocation timing
/// side-channels and avoid leaving secret bytes on the heap freelist.
///
/// An empty `expected` token short-circuits to `false`. `validate_token`
/// already prevents an empty token from being persisted, but the explicit
/// guard makes `ct_token_match` safe as a standalone primitive — a future
/// caller that bypasses `validate_token` cannot accidentally
/// authenticate an empty bearer.
fn ct_token_match(candidate: &[u8], expected: &[u8]) -> bool {
    // Reject empty or oversized expected tokens.  validate_token enforces
    // 64 hex chars for persisted tokens; this guard makes ct_token_match
    // safe as a standalone primitive (a future caller bypassing
    // validate_token cannot accidentally authenticate against an empty
    // bearer, nor cause silent truncation of an over-long server token
    // past MAX_BEARER_TOKEN_BYTES).
    if expected.is_empty() || expected.len() > MAX_BEARER_TOKEN_BYTES {
        return false;
    }

    let mut padded_candidate = Zeroizing::new([0u8; MAX_BEARER_TOKEN_BYTES]);
    let mut padded_expected = Zeroizing::new([0u8; MAX_BEARER_TOKEN_BYTES]);
    let cand_clamped = candidate.len().min(MAX_BEARER_TOKEN_BYTES);
    let exp_clamped = expected.len().min(MAX_BEARER_TOKEN_BYTES);
    padded_candidate[..cand_clamped].copy_from_slice(&candidate[..cand_clamped]);
    padded_expected[..exp_clamped].copy_from_slice(&expected[..exp_clamped]);

    let content_eq = padded_candidate.ct_eq(padded_expected.as_ref());
    // `length_eq` uses the *original* lengths, so a clamped-but-too-long
    // candidate fails here even if its first MAX_BEARER_TOKEN_BYTES bytes
    // happened to match.
    let length_eq = (candidate.len() as u64).ct_eq(&(expected.len() as u64));
    // Safety: this `== 1` branches on the publicly observable auth decision
    // (200 vs 401); it is not a secret-leaking branch. Do not copy this
    // idiom to a context where the bool feeds non-public control flow.
    (content_eq & length_eq).unwrap_u8() == 1
}

async fn bearer_auth(
    axum::extract::State(expected_token): axum::extract::State<Arc<Zeroizing<String>>>,
    request: Request,
    next: Next,
) -> Response {
    let authorized = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(|token| ct_token_match(token.as_bytes(), expected_token.as_bytes()))
        .unwrap_or(false);

    tracing::debug!(valid = authorized, "Auth token validation");

    if authorized {
        next.run(request).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

pub fn with_auth(router: axum::Router, token: Arc<Zeroizing<String>>) -> axum::Router {
    router.layer(middleware::from_fn_with_state(token, bearer_auth))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_token_returns_64_hex_chars() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_generate_token_returns_unique_values() {
        let t1 = generate_token();
        let t2 = generate_token();
        assert_ne!(t1, t2);
    }

    // ─────────────────────────────────────────────────────────────────────
    // ISSUE-4.2 / L-2: ct_token_match must not leak length via control flow.
    // ─────────────────────────────────────────────────────────────────────

    #[test]
    fn test_ct_token_match_correct_token_passes() {
        let token = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(ct_token_match(token, token));
    }

    #[test]
    fn test_ct_token_match_wrong_content_same_length_fails() {
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let candidate = b"ffffff0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(!ct_token_match(candidate, expected));
    }

    #[test]
    fn test_ct_token_match_short_candidate_fails() {
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let candidate = b"abcdef";
        assert!(!ct_token_match(candidate, expected));
    }

    #[test]
    fn test_ct_token_match_long_candidate_fails() {
        let expected = b"abcdef0123456789";
        let candidate = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(!ct_token_match(candidate, expected));
    }

    #[test]
    fn test_ct_token_match_empty_candidate_fails() {
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(!ct_token_match(b"", expected));
    }

    #[test]
    fn test_ct_token_match_empty_expected_never_authenticates() {
        // validate_token forbids an empty token in production, but the helper
        // must be safe as a standalone primitive.  Both empty-vs-empty and
        // any-vs-empty must fail.
        assert!(!ct_token_match(b"", b""));
        assert!(!ct_token_match(b"anything", b""));
        assert!(!ct_token_match(
            b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            b""
        ));
    }

    #[test]
    fn test_ct_token_match_trailing_null_byte_fails() {
        // Without `length_eq`, this would alias: zero-padding extends the
        // shorter input with `\x00`, matching the candidate's trailing null.
        // `length_eq` blocks it.
        let expected = b"token";
        assert!(!ct_token_match(b"token\x00", expected));
        assert!(!ct_token_match(b"toke", expected));
    }

    #[test]
    fn test_ct_token_match_oversized_candidate_fails_no_panic() {
        // Defense-in-depth length cap: a 4 KiB candidate must not panic and
        // must return false (length_eq fails before content_eq matters).
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let oversized = vec![b'a'; 4096];
        assert!(!ct_token_match(&oversized, expected));
    }

    #[test]
    fn test_ct_token_match_oversized_expected_rejected() {
        // validate_token forbids this in production, but the standalone
        // primitive must reject expected lengths past MAX_BEARER_TOKEN_BYTES
        // to prevent silent truncation that could alias two distinct server
        // tokens sharing a 256-byte prefix.
        let expected = vec![b'x'; MAX_BEARER_TOKEN_BYTES + 1];
        assert!(!ct_token_match(&expected, &expected));
    }

    #[test]
    fn test_ct_token_match_one_byte_off_at_end_fails() {
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456788";
        let candidate = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        assert!(!ct_token_match(candidate, expected));
    }

    /// Structural assertion: `ct_token_match` does not have a length-mismatch
    /// fast path that returns before the constant-time byte loop.  Verified
    /// indirectly: candidates of *different* lengths (one shorter, one
    /// longer than the expected token) both produce identical `false`
    /// results without panic, exercising the padded-buffer code path.
    /// Direct timing assertions are flaky in CI; the threat-model
    /// justification lives in the `ct_token_match` doc comment.
    #[test]
    fn test_ct_token_match_no_length_fast_path() {
        let expected = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let shorter = b"abcdef";
        let longer = b"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789xx";
        assert!(!ct_token_match(shorter, expected));
        assert!(!ct_token_match(longer, expected));
    }

    #[test]
    fn test_write_and_read_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        write_token_file(&path, token).unwrap();
        let read_back = read_token_file(&path).unwrap();
        assert_eq!(&*read_back, token);
    }

    #[cfg(unix)]
    #[test]
    fn test_write_token_file_sets_permissions_0o400() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

        write_token_file(&path, token).unwrap();

        let metadata = std::fs::metadata(&path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
    }

    #[test]
    fn test_read_token_file_trims_whitespace_at_both_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        std::fs::write(&path, format!(" \t{token}\r\n")).unwrap();

        let read_back = read_token_file(&path);

        assert_eq!(read_back.map(|t| t.to_string()).map_err(|e| e.to_string()), Ok(token.into()));
    }

    #[test]
    fn test_read_token_file_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent.txt");
        let result = read_token_file(&path);
        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_insecure_permissions_world_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(warn_if_insecure_permissions(&path));
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_insecure_permissions_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();

        assert!(!warn_if_insecure_permissions(&path));
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_insecure_permissions_group_writable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();

        assert!(warn_if_insecure_permissions(&path));
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_insecure_permissions_world_writable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o602)).unwrap();

        assert!(warn_if_insecure_permissions(&path));
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_insecure_permissions_owner_rw_ok() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        assert!(!warn_if_insecure_permissions(&path));
    }

    #[test]
    fn test_read_token_file_trims_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let valid_hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        std::fs::write(&path, format!("  {valid_hex}  \n")).unwrap();

        let token = read_token_file(&path).unwrap();
        assert_eq!(&*token, valid_hex);
    }

    #[test]
    fn test_read_token_file_rejects_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "").unwrap();

        let result = read_token_file(&path);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), AuthError::InvalidToken(_)),
            "Expected AuthError::InvalidToken for empty file"
        );
    }

    #[test]
    fn test_read_token_file_rejects_non_hex_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "zzzz_not_hex_at_all!").unwrap();

        let result = read_token_file(&path);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), AuthError::InvalidToken(_)),
            "Expected AuthError::InvalidToken for non-hex content"
        );
    }

    #[test]
    fn test_read_token_file_rejects_wrong_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        std::fs::write(&path, "abcdef").unwrap();

        let result = read_token_file(&path);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), AuthError::InvalidToken(_)),
            "Expected AuthError::InvalidToken for wrong-length token"
        );
    }

    #[test]
    fn test_ensure_token_generates_new_token_when_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");

        let token = ensure_token(&path).unwrap();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk, *token);
    }

    #[test]
    fn test_ensure_token_reads_existing_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let existing = "deadbeef".repeat(8);
        std::fs::write(&path, &existing).unwrap();

        let token = ensure_token(&path).unwrap();
        assert_eq!(*token, existing);
    }

    #[cfg(unix)]
    #[test]
    fn test_ensure_token_creates_file_with_0o400_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");

        let _token = ensure_token(&path).unwrap();

        let metadata = std::fs::metadata(&path).unwrap();
        let mode = metadata.permissions().mode() & 0o777;
        assert_eq!(mode, 0o400);
    }

    #[test]
    fn test_ensure_token_concurrent_creation_reads_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api-token.txt");
        let existing = "deadbeef".repeat(8);

        // Pre-create the file to simulate a concurrent create_new failure
        std::fs::write(&path, &existing).unwrap();

        // ensure_token should fall back to reading the existing file
        let token = ensure_token(&path).unwrap();
        assert_eq!(*token, existing);
    }

    #[tokio::test]
    async fn test_middleware_allows_valid_bearer_token() {
        use axum::{routing::get, Router};
        use http_body_util::BodyExt;
        use std::sync::Arc;
        use tower::ServiceExt;

        let token = "abc123".to_string();
        let router = Router::new().route("/test", get(|| async { "ok" }));
        let app = with_auth(router, Arc::new(Zeroizing::new(token.clone())));

        let request = axum::http::Request::builder()
            .uri("/test")
            .header("Authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn test_middleware_rejects_invalid_bearer_token() {
        use axum::{routing::get, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        let token = "abc123".to_string();
        let router = Router::new().route("/test", get(|| async { "ok" }));
        let app = with_auth(router, Arc::new(Zeroizing::new(token)));

        let request = axum::http::Request::builder()
            .uri("/test")
            .header("Authorization", "Bearer wrong_token")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_middleware_rejects_missing_auth_header() {
        use axum::{routing::get, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        let token = "abc123".to_string();
        let router = Router::new().route("/test", get(|| async { "ok" }));
        let app = with_auth(router, Arc::new(Zeroizing::new(token)));

        let request =
            axum::http::Request::builder().uri("/test").body(axum::body::Body::empty()).unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_middleware_rejects_non_bearer_scheme() {
        use axum::{routing::get, Router};
        use std::sync::Arc;
        use tower::ServiceExt;

        let token = "abc123".to_string();
        let router = Router::new().route("/test", get(|| async { "ok" }));
        let app = with_auth(router, Arc::new(Zeroizing::new(token)));

        let request = axum::http::Request::builder()
            .uri("/test")
            .header("Authorization", "Basic abc123")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    }
}
