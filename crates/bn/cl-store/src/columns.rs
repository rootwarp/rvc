//! The column env as cl-store holds it: opened read-only, and reopened by [`crate::recover`] when
//! it cannot be read, as the store env is.

use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use cl_chain_columns::{ColumnReader, Error};

use crate::{
    ranges::{self, FinalizedColumn},
    reader::{Deadline, ReadError},
    recover::Handle,
};

/// The column env cl-chain's column writer writes, opened with `MDBX_RDONLY`. It has no write
/// method.
pub struct Columns {
    reader: ColumnReader,
    /// A read transaction failed to begin in a way only a new open can fix ([`wants_reopen`]).
    broken: AtomicBool,
}

impl Columns {
    /// Opens the env at `path` read-only.
    ///
    /// # Errors
    ///
    /// The env does not open, or has a layout this build does not read.
    pub fn open(path: &Path) -> cl_chain_columns::Result<Self> {
        Ok(Self {
            reader: ColumnReader::open(path)?,
            broken: AtomicBool::new(false),
        })
    }

    /// The finalized columns of a slot range, from one read transaction (`ranges::columns`).
    pub(crate) fn range(
        &self,
        start: u64,
        count: u64,
        indices: &[u64],
        deadline: &Deadline,
    ) -> Result<Vec<FinalizedColumn>, ReadError> {
        let snap = self.reader.snapshot().map_err(|err| self.refused(err))?;
        ranges::columns(&snap, start, count, indices, deadline)
    }

    /// The error of a read transaction that did not begin. One that only a new open can fix
    /// marks the reader broken.
    fn refused(&self, err: Error) -> ReadError {
        if wants_reopen(&err) {
            self.broken.store(true, Ordering::Relaxed);
            return ReadError::Unavailable;
        }
        ranges::store_err(err)
    }
}

/// Whether the env handle is of no further use after `err`.
fn wants_reopen(err: &Error) -> bool {
    matches!(
        err,
        Error::Mdbx(libmdbx::Error::WannaRecovery | libmdbx::Error::Panic)
    )
}

impl Handle for Columns {
    const ENV: &'static str = "column env";
    const ATTEMPTS: &'static str = "store_columns_reopen_attempts";
    type Error = Error;

    fn open_env(path: &Path) -> cl_chain_columns::Result<Self> {
        Self::open(path)
    }

    fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recover::{
            tests::{wait, Manual},
            Recovering,
        },
        testkit::deadline,
    };
    use cl_chain_columns::testing::Seeded;

    const ROOT: [u8; 32] = [7; 32];

    /// A column env that is not there is `Unavailable`, and opening it creates nothing. Once
    /// cl-chain has written it, the next read past the backoff opens it. A read transaction
    /// that fails with `MDBX_WANNA_RECOVERY` or `MDBX_PANIC` is `Unavailable` too, and takes
    /// the handle out, so the env opens again; one that fails because the env is busy does not.
    #[test]
    fn the_column_env_is_opened_when_it_appears_and_after_a_break() {
        let _serial = crate::testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("columns");
        let clock = Manual::new();
        let at = path.clone();
        let env = Recovering::<Columns>::with_opener(
            Box::new(move || Columns::open_env(&at)),
            clock.clock(),
        );
        let read = |env: &Recovering<Columns>| env.read(|c| c.range(3, 1, &[1], &deadline()));
        assert_eq!(read(&env), Err(ReadError::Unavailable));
        assert!(!path.exists(), "a reader creates no env");

        let writer = Seeded::open(&path).unwrap();
        writer.store(3, &ROOT, &[1], b"x").unwrap();
        writer.finalize(3, &[ROOT], 0).unwrap();
        drop(writer);
        assert_eq!(read(&env), Err(ReadError::Unavailable), "before the delay");
        clock.advance(wait(&env, &clock));
        let served = read(&env).expect("the env opens once it is there");
        assert_eq!((served.len(), served[0].ssz.as_slice()), (1, &b"x"[..]));
        assert_eq!(env.reopen_attempts(), 2);

        let busy = |c: &Columns| Err::<(), _>(c.refused(Error::Mdbx(libmdbx::Error::Busy)));
        assert_eq!(env.read(busy), Err(ReadError::Unavailable));
        assert!(env.is_open(), "a busy env keeps its handle");

        for (n, broken) in [libmdbx::Error::WannaRecovery, libmdbx::Error::Panic]
            .into_iter()
            .enumerate()
        {
            let refused = env.read(|c| Err::<(), _>(c.refused(Error::Mdbx(broken))));
            assert_eq!(refused, Err(ReadError::Unavailable));
            assert!(!env.is_open(), "break {n}");
            assert_eq!(read(&env), Err(ReadError::Unavailable));
            clock.advance(wait(&env, &clock));
            assert_eq!(read(&env).map(|served| served.len()), Ok(1));
            assert_eq!(env.reopen_attempts(), 3 + n as u64);
        }
    }
}
