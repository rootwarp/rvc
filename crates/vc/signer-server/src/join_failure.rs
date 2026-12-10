//! The kind of a failed task, for logs and errors.
//!
//! On current Tokio, the `Display` of a panicked `JoinError` contains the
//! panic payload. Thus a log or an error gives only this kind and
//! `JoinError::id`, and never the text of the `JoinError`.

use tokio::task::JoinError;

/// `"cancelled"` for a cancelled task, otherwise `"panicked"`.
pub(crate) fn kind(err: &JoinError) -> &'static str {
    if err.is_cancelled() {
        "cancelled"
    } else {
        "panicked"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn a_panicked_task_is_panicked() {
        let err = tokio::spawn(async { panic!("sentinel-1168") }).await.expect_err("panics");
        assert_eq!(kind(&err), "panicked");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_task_is_cancelled() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("cancelled");
        assert_eq!(kind(&err), "cancelled");
    }
}
