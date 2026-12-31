//! More commits of columns, on the disk of the replay.

use crate::report::Samples;
use crate::slice::Entry;
use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::primitives::U256;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// The columns of a block, by index.
type Columns = Arc<Mutex<Arc<BTreeMap<u64, Vec<u8>>>>>;

/// A thread that writes the columns of the last block with blobs each `every` into a column store of
/// its own, so that real commits of columns share the disk with the imports. It has a thread because
/// a commit blocks. It stops when this value goes, so on each path out of a replay.
pub struct ColumnLoad {
    columns: Columns,
    /// The thread stops when this end is gone.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<Result<(), String>>>,
}

impl ColumnLoad {
    /// Writes into the new store `dir`. The time of each chunk goes into `load`.
    pub fn start(dir: PathBuf, every: Duration, load: Arc<Mutex<Samples>>) -> Result<Self, String> {
        let observe = move |took: Duration| load.lock().unwrap().nanos.push(took.as_nanos() as u64);
        let writer = ColumnWriter::open_seeded(dir).map_err(|e| format!("the column load: {e}"))?;
        let writer = writer.on_chunk(observe);
        let columns = Columns::default();
        let (stop, stopped) = channel();
        let of_thread = Arc::clone(&columns);
        let work = move || write(&writer, every, &of_thread, &stopped);
        let thread = std::thread::Builder::new().name("column-load".into());
        let thread = thread.spawn(work).map_err(|e| e.to_string())?;
        Ok(Self {
            columns,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The next writes have the columns of `entry`. If it has no blobs, the load goes on with the
    /// columns that it has.
    pub fn see(&self, entry: &Entry) {
        if !entry.columns.is_empty() {
            *self.columns.lock().unwrap() = Arc::new(entry.columns.clone());
        }
    }

    /// An error if a write failed.
    pub fn check(&mut self) -> Result<(), String> {
        let ended = self.thread.as_ref().is_some_and(JoinHandle::is_finished);
        if ended {
            self.end()
        } else {
            Ok(())
        }
    }

    /// Stops the thread after its last write, and gives the error of a write that failed.
    pub fn end(&mut self) -> Result<(), String> {
        self.stop = None;
        let joined = self.thread.take().map(JoinHandle::join);
        joined
            .unwrap_or(Ok(Ok(())))
            .unwrap_or_else(|_| Err("the column load panicked".into()))
    }
}

impl Drop for ColumnLoad {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

/// Each write has a new key, because MDBX does not write a value that it has.
fn write(
    writer: &ColumnWriter,
    every: Duration,
    columns: &Columns,
    stopped: &Receiver<()>,
) -> Result<(), String> {
    let mut n = 0u64;
    while stopped.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
        let columns = Arc::clone(&columns.lock().unwrap());
        if columns.is_empty() {
            continue;
        }
        n += 1;
        let columns = columns.iter().map(|(&index, ssz)| Column { index, ssz });
        let root = U256::from(n).to_be_bytes();
        let written = writer.write_columns(n, &root, &columns.collect::<Vec<_>>());
        written.map_err(|e| format!("the column load: {e}"))?;
        if n.is_multiple_of(256) {
            let pruned = writer.prune_before(n - 128);
            pruned.map_err(|e| format!("the column load: {e}"))?;
        }
    }
    Ok(())
}
