use std::time::Duration;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum BeaconError {
    #[error("HTTP request failed: {0}")]
    HttpError(String),

    #[error("Failed to parse response: {0}")]
    ParseError(String),

    #[error("Beacon node returned error: {status} - {message}")]
    ApiError { status: u16, message: String },

    #[error("Request timeout")]
    Timeout,

    #[error("{operation} timed out after {timeout:?}")]
    OperationTimeout { operation: String, timeout: Duration },

    #[error("Invalid endpoint URL: {0}")]
    InvalidUrl(String),

    /// Response body exceeds the configured cap (H-12).
    #[error(
        "response body too large: expected \u{2264} {expected} bytes, received {got_so_far} bytes"
    )]
    BodyTooLarge { expected: usize, got_so_far: usize },

    /// No BN matched the requested role and no `All`-role fallback exists.
    #[error("no beacon nodes eligible for {operation} (role {role})")]
    NoEligibleBn { operation: String, role: String },

    /// The beacon node returned a genesis validators root other than the configured one.
    #[error("genesis validators root {root} does not match configured root")]
    GenesisValidatorsRootMismatch { root: String },

    /// No beacon node is admitted, so a duty must not be sent or signed.
    #[error("no admitted beacon node; duties halted")]
    NoAdmittedNode,

    /// A response arrived after the node's admission generation changed.
    #[error("beacon node response dropped: admission revoked in flight")]
    RevokedInFlight,

    /// The PTC duties of the first Gloas epoch, requested before the fork.
    ///
    /// Only the beacon-node pool makes this error, after it checks the epoch
    /// and the time. The same request succeeds from the first slot of the fork.
    #[error("no PTC duties before the Gloas fork")]
    PtcDutiesBeforeFork,

    /// This client does not implement the named operation.
    ///
    /// A raw [`crate::BeaconClient`] returns this when produce is asked to
    /// apply a duty. Ranking and the fee, fork, and parent checks belong to
    /// the beacon-node pool.
    #[error("{0}")]
    Unsupported(&'static str),

    /// Produce round failed for a reason other than a transport error.
    #[error(transparent)]
    Produce(#[from] ProduceError),
}

/// A produce round that returned no block without a transport error.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ProduceError {
    /// Dropped candidates, and no transport error was stored.
    ///
    /// `reasons` is `bn {index} {label}` in index order, joined by `, `.
    /// Labels: `fork`, `unreadable`, `slot`, `proposer`, `parent`, `fee`,
    /// `shape`, or `fallback_parent` (hard checks passed, primary parent missed). Fee-only is not an entry.
    #[error("{operation}: all candidates rejected: {reasons}")]
    AllCandidatesRejected { operation: String, reasons: String },
}

/// The text of a reqwest error without the request URL.
///
/// reqwest adds `for url (<request URL>)` to the text of an error. That URL
/// has the path of the configured endpoint and the query of the request, and a
/// hosted beacon node can keep an API key there. Make the text of each reqwest
/// error that goes to a log field or to a [`BeaconError`] with this function.
///
/// # Examples
///
/// ```no_run
/// # async fn example() {
/// let err = reqwest::get("http://127.0.0.1:9/key/eth/v1/node/health?token=abc")
///     .await
///     .expect_err("the port refuses the connection");
/// assert_eq!(beacon::transport_error_text(err), "error sending request");
/// # }
/// ```
pub fn transport_error_text(err: reqwest::Error) -> String {
    err.without_url().to_string()
}

/// Most bytes of beacon-node text in an error, also a decoder message that
/// quotes the body or a header value.
pub const MAX_BN_TEXT: usize = 256;

/// Most bytes of response text in [`BeaconError::ApiError`] and in its log.
pub(crate) const MAX_API_ERROR_TEXT: usize = 1024;

/// Most bytes of an unparsed body in the `debug` log of a parse failure.
pub(crate) const MAX_BODY_PREVIEW: usize = 128;

/// `text` cut to at most `max` bytes on a UTF-8 boundary. A cut text ends
/// in `...`, which adds 3 bytes.
pub(crate) fn capped_text(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    format!("{}...", &text[..text.floor_char_boundary(max)])
}

/// Beacon-node text, or the text of an error that can quote it, cut to
/// [`MAX_BN_TEXT`] bytes on a UTF-8 boundary. A cut text ends in `...`.
///
/// ```
/// let root = format!("0x{}", "ab".repeat(1000));
/// let text = beacon::bn_text(&root);
/// assert_eq!(text.len(), beacon::MAX_BN_TEXT + 3);
/// assert!(text.ends_with("..."));
/// assert_eq!(beacon::bn_text("0x01"), "0x01");
/// ```
pub fn bn_text(err: impl std::fmt::Display) -> String {
    capped_text(&err.to_string(), MAX_BN_TEXT)
}

/// At most [`MAX_BODY_PREVIEW`] bytes of `body` as text. The cut moves back
/// over up to 3 UTF-8 continuation bytes, so a character that the cut splits
/// is dropped, not replaced. The text is cut again on a UTF-8 boundary after
/// the lossy conversion, so a replacement character never makes the preview
/// longer than the cap.
pub(crate) fn body_preview(body: &[u8]) -> String {
    let mut end = body.len().min(MAX_BODY_PREVIEW);
    let floor = end.saturating_sub(3);
    while end > floor && body.get(end).is_some_and(|&byte| byte & 0xC0 == 0x80) {
        end -= 1;
    }
    let mut text = String::from_utf8_lossy(&body[..end]).into_owned();
    text.truncate(text.floor_char_boundary(MAX_BODY_PREVIEW));
    text
}

/// [`BeaconError::ApiError`] with `text` cut to [`MAX_API_ERROR_TEXT`].
pub(crate) fn api_error(status: u16, text: &str) -> BeaconError {
    BeaconError::ApiError { status, message: capped_text(text, MAX_API_ERROR_TEXT) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_error_display() {
        let err = BeaconError::HttpError("connection refused".to_string());
        assert_eq!(err.to_string(), "HTTP request failed: connection refused");
    }

    #[test]
    fn capped_text_keeps_max_bytes_and_cuts_on_a_char_boundary() {
        assert_eq!(capped_text("abcd", 4), "abcd");
        assert_eq!(capped_text("abcde", 4), "abcd...");
        // `é` is 2 bytes at offsets 3..5: a cut at 4 keeps only "abc".
        assert_eq!(capped_text("abcéf", 4), "abc...");
        assert_eq!(bn_text("x".repeat(MAX_BN_TEXT + 1)).len(), MAX_BN_TEXT + 3);
        let err = api_error(503, &"y".repeat(MAX_API_ERROR_TEXT + 1));
        assert!(
            matches!(&err, BeaconError::ApiError { status: 503, message } if message.len() == MAX_API_ERROR_TEXT + 3),
            "{err:?}"
        );
    }

    #[test]
    fn body_preview_keeps_at_most_max_body_preview_bytes() {
        let invalid = body_preview(&[0xFF; MAX_BODY_PREVIEW]);
        assert!(invalid.len() <= MAX_BODY_PREVIEW, "{} bytes", invalid.len());
        assert!(invalid.chars().all(|c| c == char::REPLACEMENT_CHARACTER), "{invalid}");

        // `é` is 2 bytes at offsets 127..129: the preview keeps the 127 `a`.
        let mut split = "a".repeat(MAX_BODY_PREVIEW - 1).into_bytes();
        split.extend_from_slice("é and more".as_bytes());
        assert_eq!(body_preview(&split), "a".repeat(MAX_BODY_PREVIEW - 1));

        let long = "b".repeat(MAX_BODY_PREVIEW + 50);
        assert_eq!(body_preview(long.as_bytes()), "b".repeat(MAX_BODY_PREVIEW));
        assert_eq!(body_preview(b"short"), "short");
    }

    #[test]
    fn body_preview_drops_a_character_that_the_cut_splits() {
        for c in ['é', '€', '😀'] {
            for kept in 1..c.len_utf8() {
                let ascii = "a".repeat(MAX_BODY_PREVIEW - kept);
                let body = format!("{ascii}{c} and more");
                assert_eq!(
                    body_preview(body.as_bytes()),
                    ascii,
                    "{c}, {kept} bytes before the cut"
                );
            }
        }
    }

    #[test]
    fn test_parse_error_display() {
        let err = BeaconError::ParseError("invalid JSON".to_string());
        assert_eq!(err.to_string(), "Failed to parse response: invalid JSON");
    }

    #[test]
    fn test_api_error_display() {
        let err = BeaconError::ApiError { status: 404, message: "Validator not found".to_string() };
        assert_eq!(err.to_string(), "Beacon node returned error: 404 - Validator not found");
    }

    #[test]
    fn test_timeout_error_display() {
        let err = BeaconError::Timeout;
        assert_eq!(err.to_string(), "Request timeout");
    }

    #[test]
    fn test_invalid_url_error_display() {
        let err = BeaconError::InvalidUrl("not a valid url".to_string());
        assert_eq!(err.to_string(), "Invalid endpoint URL: not a valid url");
    }

    #[test]
    fn test_operation_timeout_error_display() {
        let err = BeaconError::OperationTimeout {
            operation: "produce_block_v3".to_string(),
            timeout: Duration::from_secs(3),
        };
        assert_eq!(err.to_string(), "produce_block_v3 timed out after 3s");
    }

    #[test]
    fn test_no_admitted_node_error_display() {
        let err = BeaconError::NoAdmittedNode;
        assert_eq!(err.to_string(), "no admitted beacon node; duties halted");
    }

    #[test]
    fn test_revoked_in_flight_error_display() {
        let err = BeaconError::RevokedInFlight;
        assert_eq!(err.to_string(), "beacon node response dropped: admission revoked in flight");
    }

    #[test]
    fn test_all_candidates_rejected_display() {
        let err = BeaconError::from(ProduceError::AllCandidatesRejected {
            operation: "produce_block_v3".to_string(),
            reasons: "bn 0 parent, bn 1 slot".to_string(),
        });
        assert_eq!(
            err.to_string(),
            "produce_block_v3: all candidates rejected: bn 0 parent, bn 1 slot"
        );
    }

    #[test]
    fn test_unsupported_error_display() {
        let err = BeaconError::Unsupported("duty-aware production requires BnManager");
        assert_eq!(err.to_string(), "duty-aware production requires BnManager");
    }

    #[test]
    fn test_no_eligible_bn_error_display() {
        let err = BeaconError::NoEligibleBn {
            operation: "submit_attestation".to_string(),
            role: "attestation".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "no beacon nodes eligible for submit_attestation (role attestation)"
        );
    }
}
