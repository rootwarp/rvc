//! Order of a block and its execution payload envelope on one beacon node.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use crate::manager::BoxFut;

/// The latest block send to each endpoint.
///
/// A channel closes when its send ends: with an answer, an error, a timeout or
/// a cancel. The envelope for that endpoint waits for the close.
#[derive(Default)]
pub(crate) struct BlockSends(Mutex<HashMap<String, watch::Receiver<()>>>);

impl BlockSends {
    /// Marks `send` as the block send to `endpoint`.
    pub(crate) fn track<'a, T: 'a>(&self, endpoint: &str, send: BoxFut<'a, T>) -> BoxFut<'a, T> {
        let (open, closed) = watch::channel(());
        self.sends().insert(endpoint.to_owned(), closed);
        Box::pin(async move {
            let _open = open;
            send.await
        })
    }

    /// Starts `send` when the block send to `endpoint` has ended.
    pub(crate) fn after_block<T: 'static>(
        &self,
        endpoint: &str,
        send: BoxFut<'static, T>,
    ) -> BoxFut<'static, T> {
        let block = self.sends().get(endpoint).cloned();
        Box::pin(async move {
            if let Some(mut block) = block {
                // No value is sent, so this returns only when the channel closes.
                let _ = block.changed().await;
            }
            send.await
        })
    }

    /// Removes the entry of `endpoint`. `false` when there is none.
    #[cfg(test)]
    pub(crate) fn forget(&self, endpoint: &str) -> bool {
        self.sends().remove(endpoint).is_some()
    }

    fn sends(&self) -> MutexGuard<'_, HashMap<String, watch::Receiver<()>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
