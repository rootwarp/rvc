//! Persistent deletion denylist for Keymanager API deletes (SEC-1b).
//!
//! Keys deleted via the Keymanager API are recorded here so a subsequent boot
//! does not re-activate them from keystore-dir or secret-provider sources
//! (RockLogic restart-resurrection pattern).
//!
//! # Storage
//!
//! Path: `<data_dir>/.rvc.deleted_keys` (typically the keystore directory,
//! sharing the operator's durable volume with `.rvc.lock`).
//!
//! Format: one `0x`-prefixed lowercase 48-byte pubkey hex per line
//! (96 hex chars after optional `0x`). Blank lines and `#` comments are ignored.
//! File mode: `0o600` on Unix. Rewrite uses sibling `.rvc.deleted_keys.tmp`.
//!
//! # Break-glass recovery
//!
//! To force-denylist a pubkey without the API (e.g. after a partial failure):
//! append a line `0x<96-hex>` to `.rvc.deleted_keys` as the process owner,
//! then restart. Malformed lines cause startup load to fail closed.
//!
//! # Semantics
//!
//! - **insert** on `DELETE` before registry removal (additive; retry-safe).
//! - **remove** only after successful intentional re-import via the Keymanager API.
//! - Loaders consult [`DeletionDenylist::contains`] and skip matching keys.
//!
//! # Platform
//!
//! Unix only. Directory fsyncs fail on other platforms, so each insert that
//! owes one returns an error.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use thiserror::Error;
use tracing::{info, warn};

/// Filename under the data directory for the denylist.
pub const DELETED_KEYS_FILENAME: &str = ".rvc.deleted_keys";

#[cfg(test)]
thread_local! {
    /// Every handle [`sync_handle`] fsyncs on this thread, in call order.
    static DENYLIST_SYNCS: std::cell::RefCell<Vec<Synced>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The next fsync of this path in [`sync_handle`] fails.
    static DENYLIST_SYNC_FAILS: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// The next [`set_owner_only_perms_on`] call fails.
    static DENYLIST_CHMOD_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Runs one time, before the mode of the denylist file is set.
    static BEFORE_DENYLIST_CHMOD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// One fsync seen by tests: the path the handle was opened from, keyed by
/// whether `fstat` on that same handle says it is a directory.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Synced {
    File(PathBuf),
    Dir(PathBuf),
}

/// Drain the fsyncs this thread has done so far.
#[cfg(test)]
pub(crate) fn take_syncs() -> Vec<Synced> {
    DENYLIST_SYNCS.with(|syncs| std::mem::take(&mut *syncs.borrow_mut()))
}

/// Absolute path of the denylist file for `data_dir`.
pub fn deleted_keys_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DELETED_KEYS_FILENAME)
}

/// Errors reading or writing the deletion denylist.
#[derive(Debug, Error)]
pub enum DeletionDenylistError {
    #[error("deletion denylist IO error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("deletion denylist contains invalid pubkey line in {path}: {line}")]
    InvalidLine { path: PathBuf, line: String },
}

/// Durable set of pubkeys that must not be loaded from any key source.
///
/// Thread-safe: `insert` / `remove` / `contains` may be called from the
/// Keymanager handler and (read-only) from loaders under a shared `Arc`.
pub struct DeletionDenylist {
    path: PathBuf,
    keys: Mutex<HashSet<[u8; 48]>>,
    /// Directories that still owe an fsync: the parent of a file this instance
    /// created, replaced, or could not fsync on load, each directory
    /// `create_dir_all` made for it, and the deepest ancestor that already
    /// existed. Emptied only after all of them
    /// are fsynced, so a failed insert leaves them to the next one. Locked
    /// only while `keys` is held.
    unsynced_dirs: Mutex<BTreeSet<PathBuf>>,
}

impl DeletionDenylist {
    /// Load (or create empty) denylist at `<data_dir>/.rvc.deleted_keys`.
    ///
    /// Missing file is treated as an empty denylist (first boot / no deletes yet).
    ///
    /// An existing file and its parent directory are fsynced, because a process
    /// that stopped during an insert can leave an entry that is not durable.
    /// If that fsync fails, the load continues and the next insert retries it.
    pub fn load(data_dir: &Path) -> Result<Self, DeletionDenylistError> {
        let path = deleted_keys_path(data_dir);
        let mut unsynced_dirs = BTreeSet::new();
        let keys = if path.exists() {
            let keys = load_keys_from_file(&path)?;
            let parent = parent_dir(&path);
            let synced = File::open(&path).and_then(|file| sync_handle(&file, &path));
            if let Err(e) = synced.and_then(|()| sync_dir(parent)) {
                warn!(path = %path.display(), error = %e, "Failed to fsync the deletion denylist");
                unsynced_dirs.insert(parent.to_path_buf());
            }
            keys
        } else {
            HashSet::new()
        };
        let count = keys.len();
        if count > 0 {
            info!(
                path = %path.display(),
                count,
                "Loaded deletion denylist"
            );
        }
        Ok(Self { path, keys: Mutex::new(keys), unsynced_dirs: Mutex::new(unsynced_dirs) })
    }

    /// Construct an in-memory denylist bound to `path` without reading disk.
    ///
    /// Intended for tests that control persistence explicitly.
    #[cfg(test)]
    pub fn empty_at(path: PathBuf) -> Self {
        Self { path, keys: Mutex::new(HashSet::new()), unsynced_dirs: Mutex::default() }
    }

    /// Path of the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `pubkey` is denylisted.
    pub fn contains(&self, pubkey: &[u8; 48]) -> bool {
        self.keys.lock().contains(pubkey)
    }

    /// Whether `pubkey` is denylisted. This does not wait for a file write.
    ///
    /// [`Self::insert`] and [`Self::remove`] lock the set until their file
    /// write ends. While the set is locked, this returns `true` for each key.
    /// The caller must skip the key then, and ask again later.
    pub fn contains_or_busy(&self, pubkey: &[u8; 48]) -> bool {
        self.try_contains(pubkey).unwrap_or(true)
    }

    /// Whether `pubkey` is denylisted, or `None` while [`Self::insert`] or
    /// [`Self::remove`] writes the file. This does not wait.
    pub fn try_contains(&self, pubkey: &[u8; 48]) -> Option<bool> {
        self.keys.try_lock().map(|keys| keys.contains(pubkey))
    }

    /// Lock the set as a file write does, until the guard drops.
    #[cfg(test)]
    pub(crate) fn hold_busy(&self) -> impl Drop + '_ {
        self.keys.lock()
    }

    /// Snapshot of all denylisted pubkeys (for loaders that need a `HashSet`).
    pub fn snapshot(&self) -> HashSet<[u8; 48]> {
        self.keys.lock().clone()
    }

    /// Number of denylisted pubkeys.
    pub fn len(&self) -> usize {
        self.keys.lock().len()
    }

    /// Whether the denylist is empty.
    pub fn is_empty(&self) -> bool {
        self.keys.lock().is_empty()
    }

    /// Record a deleted pubkey. Idempotent; persists immediately.
    ///
    /// The file is fsynced. When this call creates the file, its parent
    /// directory is fsynced too. When it also has to create that directory,
    /// every directory it creates and the deepest ancestor that already
    /// existed are fsynced as well. A directory fsync that fails stays owed:
    /// the next insert retries it, even though the file then exists. A
    /// [`Self::remove`] also leaves the parent owed to the next insert.
    pub fn insert(&self, pubkey: &[u8; 48]) -> Result<(), DeletionDenylistError> {
        self.insert_with(pubkey, |line, unsynced_dirs| append_line(&self.path, line, unsynced_dirs))
    }

    /// [`Self::insert`] through `dir`, the open directory that holds the file.
    ///
    /// The file is opened from `dir` with `O_NOFOLLOW`, and its mode is set
    /// on that handle. A symlink at the file name is an error, and a change
    /// of the directory path after `dir` was opened does not move the write.
    /// The caller must pass the directory of [`Self::path`].
    #[cfg(unix)]
    pub(crate) fn insert_in(
        &self,
        dir: &crate::dir_handle::DirHandle,
        pubkey: &[u8; 48],
    ) -> Result<(), DeletionDenylistError> {
        self.insert_with(pubkey, |line, unsynced_dirs| {
            append_line_in(dir, &self.path, line, unsynced_dirs)
        })
    }

    fn insert_with(
        &self,
        pubkey: &[u8; 48],
        append: impl FnOnce(&str, &mut BTreeSet<PathBuf>) -> Result<(), DeletionDenylistError>,
    ) -> Result<(), DeletionDenylistError> {
        let mut keys = self.keys.lock();
        let mut unsynced_dirs = self.unsynced_dirs.lock();
        let added = keys.insert(*pubkey);
        if !added && unsynced_dirs.is_empty() {
            // Already present — file already has the line, and it is durable.
            return Ok(());
        }
        // Drop the set mutation intent only after durable write succeeds: if
        // append fails, roll back the in-memory insert so state stays consistent.
        // A key that was already present is appended again. Load ignores duplicates.
        if let Err(e) = append(&format_pubkey_line(pubkey), &mut unsynced_dirs) {
            if added {
                keys.remove(pubkey);
            }
            return Err(e);
        }
        info!(
            pubkey = %format!("0x{}", hex::encode(pubkey)),
            path = %self.path.display(),
            "Recorded key in deletion denylist"
        );
        Ok(())
    }

    /// Create the file if it does not exist.
    ///
    /// A later [`Self::insert`] then also works in a directory that became
    /// read-only. An existing file does not change. A link, or a path that is
    /// not a regular file, is an error.
    pub fn create_file(&self) -> Result<(), DeletionDenylistError> {
        let io = |source| DeletionDenylistError::Io { path: self.path.clone(), source };
        let _keys = self.keys.lock();
        let mut unsynced_dirs = self.unsynced_dirs.lock();
        create_parent_dir(&self.path, &mut unsynced_dirs)?;
        let file = match open_for_append(&self.path, true) {
            Ok(file) => {
                unsynced_dirs.insert(parent_dir(&self.path).to_path_buf());
                file
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                open_regular_file(&self.path).map_err(io)?
            }
            Err(e) => return Err(io(e)),
        };
        if unsynced_dirs.is_empty() {
            return Ok(());
        }
        // A failed fsync of the file also leaves its directory owed.
        sync_handle(&file, &self.path).map_err(io)?;
        sync_owed_dirs(&mut unsynced_dirs)
    }

    /// Clear a denylist entry (intentional re-import). Idempotent; persists.
    pub fn remove(&self, pubkey: &[u8; 48]) -> Result<(), DeletionDenylistError> {
        let mut keys = self.keys.lock();
        if !keys.remove(pubkey) {
            return Ok(());
        }
        if let Err(e) = rewrite_file(&self.path, &keys) {
            // Restore in-memory membership so callers can retry.
            keys.insert(*pubkey);
            return Err(e);
        }
        self.unsynced_dirs.lock().insert(parent_dir(&self.path).to_path_buf());
        info!(
            pubkey = %format!("0x{}", hex::encode(pubkey)),
            path = %self.path.display(),
            "Cleared key from deletion denylist (re-import)"
        );
        Ok(())
    }
}

fn parse_pubkey_line(line: &str) -> Option<[u8; 48]> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    eth_types::canonical::pubkey_hex::parse_pubkey_hex(trimmed).map(|pk| *pk.as_bytes()).ok()
}

fn load_keys_from_file(path: &Path) -> Result<HashSet<[u8; 48]>, DeletionDenylistError> {
    let file = File::open(path)
        .map_err(|source| DeletionDenylistError::Io { path: path.to_path_buf(), source })?;
    let reader = BufReader::new(file);
    let mut keys = HashSet::new();
    for line_res in reader.lines() {
        let line = line_res
            .map_err(|source| DeletionDenylistError::Io { path: path.to_path_buf(), source })?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_pubkey_line(trimmed) {
            Some(pk) => {
                keys.insert(pk);
            }
            None => {
                warn!(
                    path = %path.display(),
                    line = %trimmed,
                    "Skipping invalid denylist line"
                );
                // Fail closed on clearly malformed non-comment content so an
                // operator typo does not silently drop protection. Blank/comment
                // already skipped above; anything else with wrong length/hex is
                // an error.
                return Err(DeletionDenylistError::InvalidLine {
                    path: path.to_path_buf(),
                    line: trimmed.to_string(),
                });
            }
        }
    }
    Ok(keys)
}

fn format_pubkey_line(pubkey: &[u8; 48]) -> String {
    format!("0x{}\n", hex::encode(pubkey))
}

/// Mode `0o600` on the open `file`, which was opened from `path`.
#[cfg(unix)]
fn set_owner_only_perms_on(file: &File, path: &Path) -> Result<(), DeletionDenylistError> {
    use std::os::unix::fs::PermissionsExt;
    #[cfg(test)]
    if DENYLIST_CHMOD_FAILS.take() {
        let source = std::io::Error::other("injected chmod failure");
        return Err(DeletionDenylistError::Io { path: path.to_path_buf(), source });
    }
    #[cfg(test)]
    if let Some(hook) = BEFORE_DENYLIST_CHMOD.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|source| DeletionDenylistError::Io { path: path.to_path_buf(), source })
}

/// [`append_line`] through `dir`, which holds the file `path`.
#[cfg(unix)]
fn append_line_in(
    dir: &crate::dir_handle::DirHandle,
    path: &Path,
    line: &str,
    unsynced_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), DeletionDenylistError> {
    let io = |source| DeletionDenylistError::Io { path: path.to_path_buf(), source };
    let name = path.file_name().unwrap_or(std::ffi::OsStr::new(DELETED_KEYS_FILENAME));
    let parent = parent_dir(path).to_path_buf();
    let append = libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let mut file = match dir.open_at(name, append | libc::O_CREAT | libc::O_EXCL, 0o600) {
        Ok(file) => {
            unsynced_dirs.insert(parent.clone());
            file
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            dir.open_at(name, append, 0).map_err(io)?
        }
        Err(e) => return Err(io(e)),
    };
    if !file.metadata().map_err(io)?.is_file() {
        return Err(io(std::io::Error::other("not a regular file")));
    }
    file.write_all(line.as_bytes()).map_err(io)?;
    sync_handle(&file, path).map_err(io)?;
    if unsynced_dirs.remove(&parent) {
        if let Err(source) = sync_handle(dir.file(), &parent) {
            unsynced_dirs.insert(parent.clone());
            return Err(DeletionDenylistError::Io { path: parent, source });
        }
    }
    sync_owed_dirs(unsynced_dirs)?;
    set_owner_only_perms_on(&file, path)
}

/// Mode `0o600` on the open `file`. No-op off Unix.
#[cfg(not(unix))]
fn set_owner_only_perms_on(_file: &File, _path: &Path) -> Result<(), DeletionDenylistError> {
    Ok(())
}

fn append_line(
    path: &Path,
    line: &str,
    unsynced_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), DeletionDenylistError> {
    let io = |source| DeletionDenylistError::Io { path: path.to_path_buf(), source };
    create_parent_dir(path, unsynced_dirs)?;
    let mut file = match open_for_append(path, true) {
        Ok(file) => {
            unsynced_dirs.insert(parent_dir(path).to_path_buf());
            file
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            open_for_append(path, false).map_err(io)?
        }
        Err(e) => return Err(io(e)),
    };
    if !file.metadata().map_err(io)?.is_file() {
        return Err(io(std::io::Error::other("not a regular file")));
    }
    file.write_all(line.as_bytes()).map_err(io)?;
    sync_handle(&file, path).map_err(io)?;
    sync_owed_dirs(unsynced_dirs)?;

    // Ensure mode even if the file already existed with looser perms.
    set_owner_only_perms_on(&file, path)
}

fn create_parent_dir(
    path: &Path,
    unsynced_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), DeletionDenylistError> {
    let parent = parent_dir(path);
    if parent.exists() {
        return Ok(());
    }
    // Owed before the create, so a partial `create_dir_all` stays owed.
    unsynced_dirs.extend(dirs_create_dir_all_adds_to(parent));
    fs::create_dir_all(parent)
        .map_err(|source| DeletionDenylistError::Io { path: parent.to_path_buf(), source })
}

fn sync_owed_dirs(unsynced_dirs: &mut BTreeSet<PathBuf>) -> Result<(), DeletionDenylistError> {
    for dir in unsynced_dirs.iter() {
        sync_dir(dir).map_err(|source| DeletionDenylistError::Io { path: dir.clone(), source })?;
    }
    unsynced_dirs.clear();
    Ok(())
}

/// Follows no link, and does not wait for the writer of a FIFO.
fn open_regular_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok(file)
}

/// Follows no link, and does not wait for the reader of a FIFO.
fn open_for_append(path: &Path, create_new: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create_new(create_new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// `dir`, each missing ancestor, and the deepest ancestor that exists: the
/// directories that gain an entry when `create_dir_all(dir)` runs.
fn dirs_create_dir_all_adds_to(dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for ancestor in dir.ancestors() {
        let ancestor = if ancestor.as_os_str().is_empty() { Path::new(".") } else { ancestor };
        dirs.push(ancestor.to_path_buf());
        if ancestor.exists() {
            break;
        }
    }
    dirs
}

/// Make the entries in `dir` durable.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    sync_handle(&File::open(dir)?, dir)
}

/// `sync_all` on `handle`, opened from `path`.
fn sync_handle(handle: &File, path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if DENYLIST_SYNC_FAILS
        .with(|failing| failing.borrow_mut().take_if(|failing| failing.as_path() == path).is_some())
    {
        return Err(std::io::Error::other("injected fsync failure"));
    }
    handle.sync_all()?;
    #[cfg(test)]
    {
        let synced = if handle.metadata()?.is_dir() { Synced::Dir } else { Synced::File };
        DENYLIST_SYNCS.with(|syncs| syncs.borrow_mut().push(synced(path.to_path_buf())));
    }
    let _ = path;
    Ok(())
}

fn rewrite_file(path: &Path, keys: &HashSet<[u8; 48]>) -> Result<(), DeletionDenylistError> {
    if keys.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(DeletionDenylistError::Io { path: path.to_path_buf(), source });
            }
        }
    }

    // Explicit sibling name (not `with_extension("tmp")` which yields `.rvc.tmp`).
    let tmp_path = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or(DELETED_KEYS_FILENAME)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            // No `O_NONBLOCK`: the #1041 liveness tests park this write on a FIFO.
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
        if !file
            .metadata()
            .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?
            .is_file()
        {
            let source = std::io::Error::other("not a regular file");
            return Err(DeletionDenylistError::Io { path: tmp_path, source });
        }
        for pk in keys {
            file.write_all(format_pubkey_line(pk).as_bytes())
                .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
        }
        file.sync_all()
            .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
        // The rename is the last step. An error after it would report a
        // failed remove for a key that the file no longer has.
        set_owner_only_perms_on(&file, &tmp_path)?;
    }

    #[cfg(not(unix))]
    {
        let mut file =
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
        for pk in keys {
            file.write_all(format_pubkey_line(pk).as_bytes())
                .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
        }
        file.sync_all()
            .map_err(|source| DeletionDenylistError::Io { path: tmp_path.clone(), source })?;
    }

    fs::rename(&tmp_path, path)
        .map_err(|source| DeletionDenylistError::Io { path: path.to_path_buf(), source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_pubkey(seed: u8) -> [u8; 48] {
        let mut pk = [0u8; 48];
        pk[0] = seed;
        pk[47] = seed.wrapping_add(1);
        pk
    }

    fn file(path: &Path) -> Synced {
        Synced::File(path.to_path_buf())
    }

    fn dir(path: &Path) -> Synced {
        Synced::Dir(path.to_path_buf())
    }

    struct ClearSyncFail;
    impl Drop for ClearSyncFail {
        fn drop(&mut self) {
            DENYLIST_SYNC_FAILS.with(|failing| failing.take());
        }
    }

    fn arm_sync_fail(failing: &Path) -> ClearSyncFail {
        DENYLIST_SYNC_FAILS.with(|slot| slot.replace(Some(failing.to_path_buf())));
        ClearSyncFail
    }

    #[test]
    fn contains_or_busy_denies_each_key_only_while_the_set_is_locked() {
        let root = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        let [denied, other] = [1, 2].map(sample_pubkey);
        denylist.insert(&denied).unwrap();
        let answers = || [&denied, &other].map(|key| denylist.contains_or_busy(key));

        let write = denylist.hold_busy();
        assert_eq!(answers(), [true, true], "A locked set must deny each key.");
        assert_eq!(denylist.try_contains(&other), None, "busy is not a denial");
        drop(write);
        assert_eq!(answers(), [true, false], "A free set must deny only its keys.");
        assert_eq!(denylist.try_contains(&other), Some(false));
    }

    #[test]
    fn insert_fsyncs_the_parent_directory_when_it_creates_the_file() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        take_syncs();
        denylist.insert(&sample_pubkey(1)).unwrap();
        assert_eq!(take_syncs(), [file(&path), dir(root.path())]);
        denylist.insert(&sample_pubkey(2)).unwrap();
        assert_eq!(
            take_syncs(),
            [file(&path)],
            "an append to an existing file does not fsync the parent"
        );

        let created = root.path().join("created");
        let nested = created.join("by-insert");
        let denylist = DeletionDenylist::load(&nested).unwrap();
        denylist.insert(&sample_pubkey(3)).unwrap();
        assert_eq!(
            take_syncs(),
            [file(&deleted_keys_path(&nested)), dir(root.path()), dir(&created), dir(&nested)],
            "every directory create_dir_all made, and the ancestor that held the first one"
        );
    }

    #[test]
    fn create_file_makes_a_durable_empty_file() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        let guard = arm_sync_fail(root.path());
        denylist.create_file().expect_err("a file that is not durable is not a success");
        drop(guard);
        take_syncs();
        denylist.create_file().expect("retry");
        assert_eq!(take_syncs(), [file(&path), dir(root.path())]);
        denylist.create_file().unwrap();
        assert_eq!(take_syncs(), [], "nothing is owed after the retry");
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        assert!(DeletionDenylist::load(root.path()).unwrap().is_empty());
    }

    /// The write by path (a DELETE with no keystore directory, an import
    /// rollback, and a remove) does not write or chmod through a link.
    #[cfg(unix)]
    #[test]
    fn a_write_by_path_does_not_follow_a_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let tmp = root.path().join(format!("{DELETED_KEYS_FILENAME}.tmp"));
        let target = root.path().join("validators.toml");
        fs::write(&target, "[defaults]\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let assert_unchanged = |case: &str| {
            assert_eq!(fs::read_to_string(&target).unwrap(), "[defaults]\n", "{case}");
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "{case}");
        };

        symlink(&target, &path).unwrap();
        let denylist = DeletionDenylist::empty_at(path.clone());
        denylist.insert(&sample_pubkey(1)).expect_err("insert through a link");
        assert_unchanged("insert");

        fs::remove_file(&path).unwrap();
        let denylist = DeletionDenylist::empty_at(path.clone());
        for n in [1, 2] {
            denylist.insert(&sample_pubkey(n)).unwrap();
        }
        symlink(&target, &tmp).unwrap();
        denylist.remove(&sample_pubkey(1)).expect_err("rewrite through a link");
        assert_unchanged("remove");

        // The file becomes a link after the open: the mode is set on the
        // open file, not on the link target.
        let (linked, aside) = (path.clone(), root.path().join("aside"));
        let to = target.clone();
        BEFORE_DENYLIST_CHMOD.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::rename(&linked, &aside).unwrap();
                symlink(&to, &linked).unwrap();
            }));
        });
        denylist.insert(&sample_pubkey(3)).unwrap();
        assert_unchanged("chmod");
        let mode = fs::metadata(root.path().join("aside")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn create_file_does_not_change_an_existing_file_or_follow_a_link() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let [target, missing] = ["target", "missing"].map(|name| root.path().join(name));
        let line = format_pubkey_line(&sample_pubkey(1));
        for name in [&path, &target] {
            fs::write(name, &line).unwrap();
            fs::set_permissions(name, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let assert_unchanged = |name: &Path| {
            assert_eq!(fs::read_to_string(name).unwrap(), line);
            assert_eq!(fs::metadata(name).unwrap().permissions().mode() & 0o777, 0o644);
        };
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        denylist.create_file().unwrap();
        assert_unchanged(&path);

        for linked in [&target, &missing] {
            fs::remove_file(&path).unwrap();
            symlink(linked, &path).unwrap();
            denylist.create_file().expect_err("a link is not the denylist file");
        }
        assert_unchanged(&target);
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn create_file_refuses_a_directory_and_a_fifo() {
        for command in ["mkdir", "mkfifo"] {
            let root = TempDir::new().unwrap();
            let denylist = DeletionDenylist::load(root.path()).unwrap();
            let path = deleted_keys_path(root.path());
            assert!(std::process::Command::new(command).arg(&path).status().unwrap().success());
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || done.send(denylist.create_file().is_err()));
            // Only an open that waits for a writer reaches this limit.
            let refused = result.recv_timeout(std::time::Duration::from_secs(60));
            assert_eq!(refused, Ok(true), "{command}");
        }
    }

    #[test]
    fn a_failed_parent_fsync_rolls_back_the_insert() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        let pk = sample_pubkey(4);
        let guard = arm_sync_fail(root.path());
        let err = denylist.insert(&pk).expect_err("a failed parent fsync is reported");
        drop(guard);
        assert!(
            matches!(&err, DeletionDenylistError::Io { path, .. } if path == root.path()),
            "{err}"
        );
        assert!(!denylist.contains(&pk), "the in-memory insert is rolled back");
        take_syncs();
        denylist.insert(&pk).expect("retry");
        assert_eq!(
            take_syncs(),
            [file(&path), dir(root.path())],
            "the retry fsyncs the parent the failed create left unsynced"
        );
        assert!(denylist.contains(&pk));
        assert!(DeletionDenylist::load(root.path()).unwrap().contains(&pk));
    }

    #[test]
    fn a_failed_ancestor_fsync_stays_owed_to_the_retry() {
        let root = TempDir::new().unwrap();
        let created = root.path().join("created");
        let nested = created.join("by-insert");
        let path = deleted_keys_path(&nested);
        let denylist = DeletionDenylist::load(&nested).unwrap();
        let pk = sample_pubkey(5);
        let guard = arm_sync_fail(root.path());
        let err = denylist.insert(&pk).expect_err("a failed ancestor fsync is reported");
        drop(guard);
        assert!(
            matches!(&err, DeletionDenylistError::Io { path, .. } if path == root.path()),
            "{err}"
        );
        assert!(!denylist.contains(&pk), "the in-memory insert is rolled back");
        assert!(nested.is_dir(), "the directories stay created");
        take_syncs();
        denylist.insert(&pk).expect("retry");
        assert_eq!(
            take_syncs(),
            [file(&path), dir(root.path()), dir(&created), dir(&nested)],
            "the retry fsyncs every directory the failed insert created"
        );
        take_syncs();
        denylist.insert(&sample_pubkey(6)).unwrap();
        assert_eq!(take_syncs(), [file(&path)], "nothing is owed after the retry");
        assert!(DeletionDenylist::load(&nested).unwrap().contains(&pk));
    }

    #[test]
    fn a_failed_file_fsync_after_the_create_leaves_the_parent_owed() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        let pk = sample_pubkey(7);
        let guard = arm_sync_fail(&path);
        denylist.insert(&pk).expect_err("a failed file fsync is reported");
        drop(guard);
        assert!(path.exists(), "the failed insert created the file");
        assert!(!denylist.contains(&pk), "the in-memory insert is rolled back");
        take_syncs();
        denylist.insert(&pk).expect("retry");
        assert_eq!(take_syncs(), [file(&path), dir(root.path())]);
    }

    #[test]
    fn insert_after_a_remove_fsyncs_the_parent_directory() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let [removed, kept, added] = [1, 2, 3].map(sample_pubkey);
        for next in [added, kept] {
            let denylist = DeletionDenylist::load(root.path()).unwrap();
            denylist.insert(&removed).unwrap();
            denylist.insert(&kept).unwrap();
            denylist.remove(&removed).unwrap();
            take_syncs();
            denylist.insert(&next).unwrap();
            assert_eq!(take_syncs(), [file(&path), dir(root.path())], "the rename is durable");
            denylist.insert(&next).unwrap();
            assert_eq!(take_syncs(), [], "nothing is owed after that insert");
        }
    }

    /// A process can stop after it wrote an entry and before the fsync. The
    /// next process sees the entry, but a power loss can still remove it.
    #[test]
    fn load_makes_the_entries_of_a_stopped_process_durable() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let pk = sample_pubkey(8);
        fs::write(&path, format_pubkey_line(&pk)).unwrap();
        take_syncs();
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        assert_eq!(take_syncs(), [file(&path), dir(root.path())]);
        denylist.insert(&pk).unwrap();
        assert_eq!(take_syncs(), [], "the loaded entry is already durable");
    }

    #[test]
    fn a_failed_fsync_on_load_stays_owed_to_the_next_insert() {
        let root = TempDir::new().unwrap();
        let path = deleted_keys_path(root.path());
        let pk = sample_pubkey(9);
        fs::write(&path, format_pubkey_line(&pk)).unwrap();
        for failing in [path.as_path(), root.path()] {
            let guard = arm_sync_fail(failing);
            let denylist = DeletionDenylist::load(root.path()).expect("boot continues");
            assert!(denylist.contains(&pk));
            drop(guard);

            let guard = arm_sync_fail(failing);
            denylist.insert(&pk).expect_err("an entry that is not durable is not a success");
            assert!(denylist.contains(&pk), "a loaded key stays denied");
            drop(guard);
            take_syncs();
            denylist.insert(&pk).expect("retry");
            assert_eq!(take_syncs(), [file(&path), dir(root.path())]);
        }
        assert_eq!(DeletionDenylist::load(root.path()).unwrap().len(), 1);
    }

    /// A failed remove keeps the key denied in memory. The file must agree, or
    /// the next insert returns early and a restart loads the deleted key.
    #[test]
    fn a_failed_remove_keeps_the_key_in_the_file() {
        let root = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(root.path()).unwrap();
        let [pk, other] = [1, 2].map(sample_pubkey);
        denylist.insert(&pk).unwrap();
        denylist.insert(&other).unwrap();
        DENYLIST_CHMOD_FAILS.set(true);
        let removed = denylist.remove(&pk);
        assert!(!DENYLIST_CHMOD_FAILS.take(), "the remove sets the file mode");
        removed.expect_err("a failed chmod is reported");
        denylist.insert(&pk).expect("the key is deleted again");
        let reloaded = DeletionDenylist::load(root.path()).unwrap();
        assert!(reloaded.contains(&pk), "a restart must not load the deleted key");
    }

    #[test]
    fn relative_dirs_to_fsync_end_at_the_current_directory() {
        let absent = Path::new("rvc-denylist-test-absent");
        let nested = absent.join("keystore");
        assert_eq!(
            dirs_create_dir_all_adds_to(&nested),
            [nested.clone(), absent.to_path_buf(), PathBuf::from(".")]
        );
    }

    #[test]
    fn test_denylist_persists_across_reload() {
        let dir = TempDir::new().unwrap();
        let path = deleted_keys_path(dir.path());
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let pk = sample_pubkey(0xAB);
        assert!(!denylist.contains(&pk));
        denylist.insert(&pk).unwrap();
        assert!(denylist.contains(&pk));
        assert!(path.exists());

        // Drop and reload from disk
        drop(denylist);
        let reloaded = DeletionDenylist::load(dir.path()).unwrap();
        assert!(reloaded.contains(&pk), "denylist must survive process restart");
        assert_eq!(reloaded.len(), 1);
    }

    #[test]
    fn test_never_deleted_key_not_in_denylist() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let deleted = sample_pubkey(1);
        let never = sample_pubkey(2);
        denylist.insert(&deleted).unwrap();
        assert!(denylist.contains(&deleted));
        assert!(!denylist.contains(&never));
    }

    #[test]
    fn test_remove_clears_entry_and_persists() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let pk = sample_pubkey(0xCD);
        denylist.insert(&pk).unwrap();
        denylist.remove(&pk).unwrap();
        assert!(!denylist.contains(&pk));

        let reloaded = DeletionDenylist::load(dir.path()).unwrap();
        assert!(!reloaded.contains(&pk));
        assert!(reloaded.is_empty());
    }

    #[test]
    fn test_insert_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let pk = sample_pubkey(0x11);
        denylist.insert(&pk).unwrap();
        denylist.insert(&pk).unwrap();
        assert_eq!(denylist.len(), 1);

        let reloaded = DeletionDenylist::load(dir.path()).unwrap();
        assert_eq!(reloaded.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_denylist_file_permissions_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        denylist.insert(&sample_pubkey(0x60)).unwrap();

        let meta = fs::metadata(denylist.path()).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "denylist file must be 0o600, got {:o}", mode);
    }

    #[test]
    fn test_load_missing_file_is_empty() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        assert!(denylist.is_empty());
        assert!(!denylist.path().exists());
    }

    #[test]
    fn test_snapshot_matches_contains() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let a = sample_pubkey(1);
        let b = sample_pubkey(2);
        denylist.insert(&a).unwrap();
        denylist.insert(&b).unwrap();
        let snap = denylist.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.contains(&a));
        assert!(snap.contains(&b));
    }

    #[test]
    fn test_invalid_line_fails_closed() {
        let dir = TempDir::new().unwrap();
        let path = deleted_keys_path(dir.path());
        fs::write(&path, "not-a-pubkey\n").unwrap();
        match DeletionDenylist::load(dir.path()) {
            Err(DeletionDenylistError::InvalidLine { .. }) => {}
            other => panic!("expected InvalidLine, got: {:?}", other.map(|_| "Ok")),
        }
    }

    #[test]
    fn test_rewrite_uses_deleted_keys_tmp_sibling() {
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::load(dir.path()).unwrap();
        let a = sample_pubkey(1);
        let b = sample_pubkey(2);
        denylist.insert(&a).unwrap();
        denylist.insert(&b).unwrap();
        denylist.remove(&a).unwrap(); // triggers rewrite_file

        let bad_tmp = dir.path().join(".rvc.tmp");
        let good_tmp = dir.path().join(".rvc.deleted_keys.tmp");
        assert!(!bad_tmp.exists(), "must not use with_extension tmp name .rvc.tmp");
        // tmp is renamed away on success
        assert!(!good_tmp.exists());
        assert!(denylist.contains(&b));
        assert!(!denylist.contains(&a));
    }

    /// RF3-15: blank lines and `#` comments stay skips; `0X` is accepted.
    #[test]
    fn test_denylist_line_parse_unchanged_for_comments_and_blanks() {
        assert!(parse_pubkey_line("").is_none());
        assert!(parse_pubkey_line("   ").is_none());
        assert!(parse_pubkey_line("# comment").is_none());
        assert!(parse_pubkey_line("  # indented comment").is_none());

        let bare = "ab".repeat(48);
        let expected = [0xabu8; 48];
        assert_eq!(parse_pubkey_line(&bare), Some(expected));
        assert_eq!(parse_pubkey_line(&format!("0x{bare}")), Some(expected));
        assert_eq!(parse_pubkey_line(&format!("0X{bare}")), Some(expected));
        assert_eq!(parse_pubkey_line(&format!("  0x{bare}  ")), Some(expected));
        assert!(parse_pubkey_line(&format!("0x0x{bare}")).is_none());
        assert!(parse_pubkey_line("not-hex").is_none());
    }
}
