//! The text of a task that did not finish, for logs and errors.
//!
//! On current Tokio, the `Display` of a panicked `JoinError` contains the
//! panic payload. Thus a log or an error gives only the kind and the task id,
//! and never the text of the `JoinError`.

/// `"<what> task <id> <kind>"` for a task that did not finish, where the kind
/// is `cancelled` or `panicked`.
pub(crate) fn task_failure(what: &str, err: &tokio::task::JoinError) -> String {
    let kind = if err.is_cancelled() { "cancelled" } else { "panicked" };
    format!("{what} task {} {kind}", err.id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn task_failure_gives_the_kind_and_id_of_a_panic_and_no_payload() {
        let err = tokio::task::spawn_blocking(|| panic!("sentinel-1168"))
            .await
            .expect_err("the task panics");
        assert_eq!(task_failure("x", &err), format!("x task {} panicked", err.id()));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn task_failure_tells_a_cancel_from_a_panic() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("cancelled");
        assert_eq!(task_failure("x", &err), format!("x task {} cancelled", err.id()));
    }
}
