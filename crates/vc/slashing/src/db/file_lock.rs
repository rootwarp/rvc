//! One process per slashing database file (#1235).
//!
//! `reconcile_unsigned` deletes a reserved row by value. Two signer processes
//! on one database can depend on the same row, and one can delete the
//! protection of the other. Thus
//! [`SlashingDb::open_with_create_info`](super::SlashingDb::open_with_create_info)
//! takes an exclusive OS lock on `<db file>.lock`, and a second process cannot
//! open the database.
//!
//! - `<db file>` is the canonical path of the database file. A symlink to the
//!   file or to its directory, a symlink to a file that does not exist yet,
//!   and a relative path all get the lock of the file that SQLite opens.
//! - The lock is `flock(2)` on Unix and `LockFileEx` on Windows, on a separate
//!   file: on macOS a `flock` on the database file conflicts with the `fcntl`
//!   locks that SQLite holds on it. The lock file is opened with
//!   `O_NOFOLLOW`, so a symlink in its place cannot move the lock.
//! - A path cannot identify a hard link. Thus, under the lock, the open is
//!   refused when the database file, its `-wal` or its `-shm` has more than
//!   one link (Unix).
//! - The kernel releases the lock when the process stops, also on a crash.
//!   The lock file is never deleted: a delete would let two holders lock two
//!   different files.
//!
//! The handles of one process share one OS lock. A count per lock path keeps
//! the lock until the last handle of the process drops.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;

use crate::error::SlashingError;

/// The OS locks that this process holds, by lock path. An entry exists only
/// while one or more handles hold it.
static HELD: Mutex<BTreeMap<PathBuf, HeldLock>> = Mutex::new(BTreeMap::new());

/// The most symlinks that [`resolve_db_file`] follows (the Linux `ELOOP` limit).
const MAX_SYMLINKS: usize = 40;

struct HeldLock {
    /// Closing this file releases the OS lock.
    _file: File,
    handles: usize,
}

/// One handle on the OS lock of one database file.
#[derive(Debug)]
pub(crate) struct DbFileLock {
    lock_path: PathBuf,
    /// The canonical database file that the lock covers. The open uses this
    /// path, so a symlink that changes after the lock cannot move the open.
    db_file: PathBuf,
}

impl DbFileLock {
    /// Take the lock of `db_path` without a wait, or share the lock that this
    /// process already holds. Then refuse a database file with hard links.
    ///
    /// # Errors
    ///
    /// - [`SlashingError::DatabaseInUse`]: another process holds the lock.
    /// - [`SlashingError::HardLinked`]: the database file, its `-wal` or its
    ///   `-shm` has more than one link.
    /// - [`SlashingError::LockFailed`]: the lock file cannot be opened or
    ///   locked for another reason.
    /// - [`SlashingError::InspectFailed`]: the path cannot be resolved.
    pub(crate) fn acquire(db_path: &Path) -> Result<Self, SlashingError> {
        let db_file = resolve_db_file(db_path)?;
        let lock_path = with_suffix(&db_file, ".lock");
        let lock = {
            let mut held = HELD.lock();
            if let Some(entry) = held.get_mut(&lock_path) {
                entry.handles += 1;
            } else {
                let file = lock_file(db_path, &lock_path)?;
                held.insert(lock_path.clone(), HeldLock { _file: file, handles: 1 });
            }
            Self { lock_path, db_file: db_file.clone() }
        };
        // Under the lock. A later link is refused at the open through it.
        refuse_hard_links(db_path, &db_file)?;
        Ok(lock)
    }

    /// The canonical database file that the lock covers.
    pub(crate) fn db_file(&self) -> &Path {
        &self.db_file
    }

    #[cfg(test)]
    pub(crate) fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for DbFileLock {
    fn drop(&mut self) {
        let mut held = HELD.lock();
        if let Some(entry) = held.get_mut(&self.lock_path) {
            if entry.handles <= 1 {
                held.remove(&self.lock_path);
            } else {
                entry.handles -= 1;
            }
        }
    }
}

fn lock_file(db_path: &Path, lock_path: &Path) -> Result<File, SlashingError> {
    let lock_failed = |message: String| SlashingError::LockFailed {
        path: db_path.display().to_string(),
        lock_path: lock_path.display().to_string(),
        message,
    };

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(lock_path).map_err(|e| lock_failed(e.to_string()))?;
    let is_file = file.metadata().map_err(|e| lock_failed(e.to_string()))?.is_file();
    if !is_file {
        return Err(lock_failed("the lock path is not a regular file".to_owned()));
    }

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(SlashingError::DatabaseInUse {
            path: db_path.display().to_string(),
            lock_path: lock_path.display().to_string(),
        }),
        Err(TryLockError::Error(e)) => Err(lock_failed(e.to_string())),
    }
}

/// The canonical path of the file that SQLite opens for `db_path`.
///
/// An existing file is `canonicalize`d. For a missing file, each symlink in
/// the last component is followed (a dangling symlink: SQLite creates its
/// target), and the directory of the last target is `canonicalize`d.
fn resolve_db_file(db_path: &Path) -> Result<PathBuf, SlashingError> {
    let inspect_failed = |message: String| SlashingError::InspectFailed {
        path: db_path.display().to_string(),
        message,
    };
    let mut current = db_path.to_path_buf();
    for _ in 0..=MAX_SYMLINKS {
        match std::fs::canonicalize(&current) {
            Ok(canonical) => return Ok(canonical),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(inspect_failed(e.to_string())),
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(&current)
                    .map_err(|e| inspect_failed(format!("symlink {}: {e}", current.display())))?;
                current = directory_of(&current).join(target);
            }
            Ok(_) => {
                return Err(inspect_failed(format!(
                    "{} exists but cannot be resolved",
                    current.display()
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let name = current
                    .file_name()
                    .ok_or_else(|| inspect_failed("the path has no file name".to_owned()))?;
                let directory = std::fs::canonicalize(directory_of(&current))
                    .map_err(|e| inspect_failed(format!("directory: {e}")))?;
                return Ok(directory.join(name));
            }
            Err(e) => return Err(inspect_failed(e.to_string())),
        }
    }
    Err(inspect_failed(format!("more than {MAX_SYMLINKS} symlinks")))
}

/// The directory of `path`; `.` for a bare file name.
fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn with_suffix(path: &Path, suffix: impl AsRef<OsStr>) -> PathBuf {
    let mut with_suffix = path.as_os_str().to_owned();
    with_suffix.push(suffix);
    PathBuf::from(with_suffix)
}

/// Refuse a database file, `-wal` or `-shm` with more than one link. A second
/// link is a second path to one database, with its own lock file. A path that
/// is not a regular file (for example a directory) is refused first.
#[cfg(unix)]
fn refuse_hard_links(db_path: &Path, db_file: &Path) -> Result<(), SlashingError> {
    use std::os::unix::fs::MetadataExt;

    for file in [db_file.to_path_buf(), with_suffix(db_file, "-wal"), with_suffix(db_file, "-shm")]
    {
        match std::fs::metadata(&file) {
            Ok(meta) if !meta.is_file() => {
                return Err(SlashingError::InspectFailed {
                    path: db_path.display().to_string(),
                    message: format!("{} is not a regular file", file.display()),
                })
            }
            Ok(meta) if meta.nlink() > 1 => {
                return Err(SlashingError::HardLinked {
                    path: db_path.display().to_string(),
                    file: file.display().to_string(),
                    links: meta.nlink(),
                })
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SlashingError::InspectFailed {
                    path: db_path.display().to_string(),
                    message: format!("{}: {e}", file.display()),
                })
            }
        }
    }
    Ok(())
}

/// Windows: std has no stable link count.
#[cfg(not(unix))]
fn refuse_hard_links(_db_path: &Path, _db_file: &Path) -> Result<(), SlashingError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_last_handle_removes_the_held_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("slashing.sqlite");

        let first = DbFileLock::acquire(&db_path).expect("first");
        let second = DbFileLock::acquire(&db_path).expect("second shares");
        let lock_path = first.lock_path().to_path_buf();
        assert_eq!(HELD.lock().get(&lock_path).map(|e| e.handles), Some(2));

        drop(first);
        assert_eq!(HELD.lock().get(&lock_path).map(|e| e.handles), Some(1));
        drop(second);
        assert!(!HELD.lock().contains_key(&lock_path), "no entry after the last handle");

        let other = File::open(&lock_path).expect("lock file stays");
        other.try_lock().expect("the OS lock is free after the last handle");
    }

    #[cfg(unix)]
    #[test]
    fn test_a_refused_hard_link_releases_its_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("slashing.sqlite");
        std::fs::write(&db_path, b"x").expect("file");
        std::fs::hard_link(&db_path, dir.path().join("link.sqlite")).expect("hard link");

        let err = DbFileLock::acquire(&db_path).expect_err("two links");
        assert!(matches!(err, SlashingError::HardLinked { links: 2, .. }), "got {err:?}");
        let lock_path = with_suffix(&resolve_db_file(&db_path).expect("resolve"), ".lock");
        assert!(!HELD.lock().contains_key(&lock_path), "a refused open holds no lock");
    }
}
