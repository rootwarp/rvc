//! Env options shared by the writer and readers. Every opener uses [`SyncMode::Durable`] and
//! `max_tables` = [`MAX_TABLES`]: MDBX returns `MDBX_INCOMPATIBLE` when one process opens an
//! env `SafeNoSync`/`UtterlyNoSync` and another opens it `Durable`, so the sync mode is fixed
//! here and not configurable.
//!
//! The env's layout on disk is the writer's ([`open_writer`]): the directory [`DIR_MODE`] (a
//! setgid bit there kept), `mdbx.dat` [`DATA_MODE`] and `mdbx.lck` [`LOCK_MODE`], whatever
//! the umask (the units run `UMask=0077`), set when the writer creates the env and again on
//! every writer open. The writer never changes a group: the files are in its own, or in the
//! directory's if that is setgid.
//!
//! The deployment provisions the directory before the first open: owned by the writer, in the
//! store group, and with a path that a reader can pass. There are two ways:
//!
//! - Not setgid (`0750`), as cl-node's unit of cl-chain does it: the files are in the writer's
//!   group, and the reader (cl-store) is in both groups.
//! - Setgid, for a reader in the store group only (`scripts/store-two-users.sh`). Make it exactly
//!   `2750`, outside the writer's unit: the writer then needs no chmod of it. From any other mode
//!   it does a chmod with the setgid bit, which `RestrictSUIDSGID=yes` refuses, and whose bit the
//!   kernel clears if the writer is not in the store group. The open then fails
//!   ([`Error::EnvMode`]).
//!
//! What the modes do not protect: a process that can pass the directory and is in the group of
//! `mdbx.lck` can write or cut that file. So it can break the reader table and the writer's lock,
//! and with them the writer. It cannot write `mdbx.dat` or replace a file. Only processes trusted
//! like the writer belong there. The modes are also set by path, through a symlink, with no look at
//! the owner, the link count or the inode: the directories above must be closed to other users.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use libmdbx::{
    Cursor, Database, DatabaseOptions, Decodable, Mode, NoWriteMap, ReadWriteOptions, Stat,
    SyncMode, Table, TableFlags, Transaction, RO,
};

use crate::{
    blocks,
    tables::{self, BLOCK_INDEX, COLUMNS, COLUMN_LINKS, MAX_TABLES, TABLES},
    txn::{self, RwTxn},
    version, Error, Result,
};

/// The env handle.
pub type Env = Database<NoWriteMap>;

/// A read transaction of the env ([`WriterEnv::begin_ro_txn`], or [`begin_reader_txn`] for an
/// env [`open_reader`] opened). It only reads: it has no way to the libmdbx transaction inside
/// it, whose `db()` would hand out the env and with it a raw write transaction, committed past
/// [`txn::commit`].
#[derive(Debug)]
pub struct RoTxn<'env>(Transaction<'env, RO, NoWriteMap>);

impl RoTxn<'_> {
    /// libmdbx's `Transaction::open_table`.
    pub fn open_table(&self, name: Option<&str>) -> libmdbx::Result<Table<'_>> {
        self.0.open_table(name)
    }

    /// libmdbx's `Transaction::get`.
    pub fn get<'txn, V: Decodable<'txn>>(
        &'txn self,
        table: &Table<'txn>,
        key: &[u8],
    ) -> libmdbx::Result<Option<V>> {
        self.0.get(table, key)
    }

    /// libmdbx's `Transaction::cursor`.
    pub fn cursor<'txn>(&'txn self, table: &Table<'txn>) -> libmdbx::Result<Cursor<'txn, RO>> {
        self.0.cursor(table)
    }

    /// libmdbx's `Transaction::table_stat`.
    pub fn table_stat<'txn>(&'txn self, table: &Table<'txn>) -> libmdbx::Result<Stat> {
        self.0.table_stat(table)
    }
}

/// Default upper bound of the memory map, 256 GiB. Only address space is reserved up front; the
/// file grows in 256 MiB steps.
///
/// What that holds: a full-custody block at 48 blobs is 128 Fulu sidecars of
/// `356 + 48 * 2144` = 103,268 B, 104 KiB each once MDBX rounds the value up to 4 KiB overflow
/// pages, so about 13.6 MB per block. 256 GiB is then about 20,000 blocks: about 2.8 days of
/// 12 s slots without finality, nearer 2.7 after MDBX free-page overhead, less with more blobs.
/// Past that, writes fail with `MDBX_MAP_FULL`; raise [`WriterOptions::max_size`] for longer
/// non-finality.
///
/// With this geometry, 16 columns in a transaction and 16 MiB of a state in a part, the import
/// transaction passes the provisional gate of 50 ms (#1568, #1602). The run of 2027-01-01 has 10,000
/// Hoodi slots (4699905 to 4709904) on Linux ext4 in a VM on an NVMe disk, with column writes at the
/// same time: p50 1.0 ms, p99 19.2 ms, max 253.5 ms, and 12 of 9,352 are over 50 ms.
pub const DEFAULT_MAX_SIZE: usize = 256 << 30;
const GROWTH_STEP: usize = 256 << 20;

/// Smallest accepted [`WriterOptions::max_size`]: one growth step, far above MDBX's own minimum
/// (three pages).
pub const MIN_MAX_SIZE: usize = GROWTH_STEP;

/// [`WriterOptions::max_size`] must be a multiple of this. MDBX rounds the map's upper bound up
/// to the larger of the OS and DB page size (at most 64 KiB); with a 1 MiB multiple no rounding
/// happens, so the effective size can be compared with the requested one exactly.
pub const MAX_SIZE_ALIGN: usize = 1 << 20;

/// Options for [`open_writer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterOptions {
    /// Upper bound of the memory map in bytes: a multiple of [`MAX_SIZE_ALIGN`], at least
    /// [`MIN_MAX_SIZE`]. Default [`DEFAULT_MAX_SIZE`].
    ///
    /// MDBX applies a new size only when the writer opens the env alone. While another process
    /// (cl-store's reader) has it open, MDBX keeps the size stored in the env and the open fails
    /// with [`Error::GeometryMismatch`] rather than run with a size the caller did not ask for.
    pub max_size: usize,
}

impl Default for WriterOptions {
    fn default() -> Self {
        Self { max_size: DEFAULT_MAX_SIZE }
    }
}

/// File name (no sub-directory) of the writer guard env inside the env directory.
const WRITER_GUARD: &str = "writer.guard";

/// The env directory's mode: the writer's, listed and entered by the store group (cl-store).
/// A setgid bit on it is kept, so the files the writer creates stay in the directory's group.
pub const DIR_MODE: u32 = 0o750;

/// `mdbx.dat`'s mode: the writer's, read by the store group.
pub const DATA_MODE: u32 = 0o640;

/// `mdbx.lck`'s mode: written by its group too, whose readers register their read transactions
/// there. That group can also corrupt the file (see the module docs).
pub const LOCK_MODE: u32 = 0o660;

/// The setgid bit, kept on the env directory.
const SETGID: u32 = 0o2000;

/// The options of every open; only the mode differs between the writer and readers.
fn options(mode: Mode) -> DatabaseOptions {
    DatabaseOptions { max_tables: Some(MAX_TABLES), mode, ..DatabaseOptions::default() }
}

/// The env opened read-write, and the writer guard that keeps every other writer out. Dropping
/// it closes the env first, then releases the guard.
#[derive(Debug)]
pub struct WriterEnv {
    // Field order is drop order: close the data env before releasing the guard.
    env: Env,
    _guard: WriterGuard,
    #[cfg(feature = "test-hooks")]
    failing: FailingWrites,
}

/// The write transactions that a test refuses ([`WriterEnv::fail_write_txns`]): `.0` more begin, and
/// then `.1` do not.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Default)]
struct FailingWrites(std::sync::Mutex<(u32, u32)>);

#[cfg(feature = "test-hooks")]
impl FailingWrites {
    /// Whether the write transaction that begins now is refused.
    fn refuses(&self) -> bool {
        let mut left = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (passes, fails) = &mut *left;
        if *passes > 0 {
            *passes -= 1;
            return false;
        }
        let refused = *fails > 0;
        *fails = fails.saturating_sub(1);
        refused
    }
}

/// The held writer guard; dropping it lets the next writer in.
#[derive(Debug)]
pub struct WriterGuard {
    _env: Env,
}

impl WriterEnv {
    /// The env itself, inside this crate. Outside it, a write transaction comes from
    /// [`txn::begin`], an [`RwTxn`] whose only commit is [`txn::commit`].
    #[must_use]
    pub(crate) fn env(&self) -> &Env {
        &self.env
    }

    /// The env itself, for tests that write a store no writer path may (rows committed raw,
    /// with no stamp). Only with the `test-hooks` feature. A dev-dependency, the feature `test-hooks`
    /// of cl-store and `fuzz/` turn it on (`[features]` in `Cargo.toml`), and no normal build of a
    /// service has it (`scripts/check-test-hooks.sh`).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    #[must_use]
    pub fn raw_env(&self) -> &Env {
        self.env()
    }

    /// A read transaction of the env.
    pub fn begin_ro_txn(&self) -> Result<RoTxn<'_>> {
        Ok(RoTxn(self.env().begin_ro_txn()?))
    }

    /// [`free_page_bytes`] of the env.
    pub fn free_page_bytes(&self) -> Result<u64> {
        free_page_bytes(self.env())
    }

    /// A write transaction of the env, inside this crate; outside it, [`txn::begin`]. It
    /// commits only through [`txn::commit`].
    pub(crate) fn begin_rw_txn(&self) -> Result<RwTxn<'_>> {
        #[cfg(feature = "test-hooks")]
        if self.failing.refuses() {
            return Err(Error::Mdbx(libmdbx::Error::MapFull));
        }
        Ok(RwTxn::new(self.env().begin_rw_txn()?))
    }

    /// For the tests of a write that fails: the next `passes` write transactions begin, and the `fails`
    /// after them are refused as a full map ([`Error::is_full`]). A second call replaces the first. Only
    /// with the `test-hooks` feature, which no normal build of a service has (`[features]` in
    /// `Cargo.toml`).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn fail_write_txns(&self, passes: u32, fails: u32) {
        *self.failing.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = (passes, fails);
    }

    /// The env and the guard apart, for tests only (the `test-hooks` feature): the env itself
    /// begins raw write transactions. Drop the env before the guard.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    #[must_use]
    pub fn into_parts(self) -> (Env, WriterGuard) {
        (self.env, self._guard)
    }
}

/// The writer's open for the tests of a reader crate, which stand in for cl-chain:
/// [`open_writer`] at [`MIN_MAX_SIZE`]. A reader crate's sources never name the writer's open
/// (`scripts/check-store-readonly.sh` scans cl-store's tests too), so its tests reach a writer
/// only through this seam. Only with the `test-hooks` feature, which no normal build of a service
/// has (`[features]` in `Cargo.toml`).
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn test_writer(path: &Path) -> Result<WriterEnv> {
    open_writer(path, WriterOptions { max_size: MIN_MAX_SIZE })
}

/// The env as a crash between the writer's open and its first commit leaves it: no table, no
/// version row. For the tests of a reader crate, as [`test_writer`].
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn test_unwritten(path: &Path) -> Result<()> {
    open_rw(path, WriterOptions { max_size: MIN_MAX_SIZE }).map(drop)
}

/// [`open_writer_with`] with no upgrade of its own.
///
/// It refuses a column store from before `column_links` ([`Error::NeedsColumnWriter`]): only
/// cl-chain-columns can migrate that store, in the open that creates the table. An open here would
/// create the table empty, and then no later open would migrate. The refusal is one of the read-only
/// checks, so it keeps the rows, the map size and the modes of the env.
pub fn open_writer(path: &Path, opts: WriterOptions) -> Result<WriterEnv> {
    let upgrade = |_: &RwTxn<'_>, created: &[&'static str]| {
        // Only for an env that did not open read-only.
        if created.contains(&COLUMN_LINKS) && !created.contains(&COLUMNS) {
            return Err(Error::NeedsColumnWriter);
        }
        Ok(())
    };
    open_checked(path, opts, tables::check_links, upgrade)
}

/// Opens (creating if needed) the env at `path` as its one writer.
///
/// Takes the writer guard, opens the env read-write and checks that the requested map size is
/// in effect. Then, in one write transaction: checks the schema version ([`version`]) and that
/// every named table is one of [`TABLES`], creates every missing table, fills `block_index`
/// from `blocks` if this open created it, runs `upgrade` with the names of the tables this open
/// created, writes the version row if the env was not at
/// [`SCHEMA_VERSION`](version::SCHEMA_VERSION), and commits through `txn::commit_open` (this
/// is its one caller). A stored stamp is carried, as [`Update::Carry`](txn::Update::Carry)
/// carries it. With no stamp yet (none stored when the transaction began, or none at its
/// commit) no stamp row is written, and the open is refused ([`Error::StampMissing`]) if
/// `blocks` or `block_index` holds a row (a store written raw, or a v1 store with blocks and
/// no stamp), or if the open added a row to any table, `upgrade` included: a key that the table
/// did not hold when the open began, but for the version row and cl-chain-columns'
/// [`CONTIGUOUS_FROM_KEY`](crate::keys::CONTIGUOUS_FROM_KEY).
/// An unstamped store with rows and no block still opens, and `upgrade` may delete its rows or
/// rewrite their values. An error anywhere aborts the transaction, so a refused or failed open writes
/// no row.
///
/// MDBX stores a new map size when it opens the env, before that transaction. So the version and
/// the table names of an env that is there are checked read-only first, and an open that they
/// refuse keeps the map size too. An env that does not open or read that way (it needs recovery after
/// a crash) is checked only in the transaction.
///
/// `upgrade` is where a crate that owns some tables migrates their data in the same transaction
/// that creates the tables (cl-chain-columns' links migration). Before the first stamp it
/// adds no row but [`CONTIGUOUS_FROM_KEY`](crate::keys::CONTIGUOUS_FROM_KEY)'s: the store's
/// first rows come with its first stamp ([`Update::New`](txn::Update::New)).
///
/// Layout: the env directory is made [`DIR_MODE`] at most (its parents through the umask),
/// MDBX creates `mdbx.dat` and `mdbx.lck` no wider than [`DATA_MODE`] and [`LOCK_MODE`],
/// and once the env is open the directory and both files are given exactly those modes, the
/// directory's setgid bit kept: an env created under any umask, or left wider or narrower, is
/// laid out again. Only the modes: no group is changed here (see the module docs).
/// A mode that cannot be set (not the writer's file) fails the open ([`Error::EnvMode`]).
///
/// Blocking: an `EAGAIN` is retried for about a second on the guard, and then for about a second
/// more on the env ([`WRITER_LOCK_ATTEMPTS`] tries each, [`WRITER_LOCK_RETRY_INTERVAL`] apart). So
/// the calling thread can sleep for about two seconds. Call it at startup, or from async code through `spawn_blocking`.
///
/// Why a geometry error and not a resize after open: libmdbx 0.5.6 has no API to change the
/// geometry of an open env, and calling `mdbx_env_set_geometry` through the C API would run
/// MDBX's own write txn outside the caller's txn scheduler and libmdbx's txn manager thread.
/// Restarting with readers detached (or keeping the stored size) is the safe way to resize.
pub fn open_writer_with<E, F>(path: &Path, opts: WriterOptions, upgrade: F) -> Result<WriterEnv, E>
where
    E: From<Error>,
    F: FnOnce(&RwTxn<'_>, &[&'static str]) -> Result<(), E>,
{
    open_checked(path, opts, |_| Ok(()), upgrade)
}

/// [`open_writer_with`], with `check` as one more of its read-only checks.
fn open_checked<E, F>(
    path: &Path,
    opts: WriterOptions,
    check: impl FnOnce(&Transaction<'_, RO, NoWriteMap>) -> Result<()>,
    upgrade: F,
) -> Result<WriterEnv, E>
where
    E: From<Error>,
    F: FnOnce(&RwTxn<'_>, &[&'static str]) -> Result<(), E>,
{
    let guard = WriterGuard { _env: lock_writer(path)? };
    preflight(path, check)?;
    let env = open_rw(path, opts)?;
    lay_out(path)?;
    let txn = RwTxn::new(env.begin_rw_txn().map_err(Error::from)?);
    let upgrade_version = version::check_writer(txn.raw())?;
    tables::check_known(txn.raw())?;
    let mut created = Vec::new();
    for table in TABLES {
        match txn.open_table(Some(table)) {
            Ok(_) => {}
            Err(libmdbx::Error::NotFound) => {
                txn.raw().create_table(Some(table), TableFlags::empty()).map_err(Error::from)?;
                created.push(table);
            }
            Err(e) => return Err(Error::from(e).into()),
        }
    }
    if created.contains(&BLOCK_INDEX) {
        blocks::fill_index(&txn)?;
    }
    upgrade(&txn, &created)?;
    if upgrade_version {
        version::write(txn.raw())?;
    }
    txn::commit_open(txn, &created)?;
    Ok(WriterEnv {
        env,
        _guard: guard,
        #[cfg(feature = "test-hooks")]
        failing: FailingWrites::default(),
    })
}

/// The checks of [`open_writer_with`] that can refuse an env, and then `check`, on a read-only open
/// that is closed again. `Ok` if there is no env yet, or if it does not open or read: the open read-write has
/// the reason.
fn preflight(
    path: &Path,
    check: impl FnOnce(&Transaction<'_, RO, NoWriteMap>) -> Result<()>,
) -> Result<()> {
    if !path.join("mdbx.dat").exists() {
        return Ok(());
    }
    // MDBX can create a missing `mdbx.lck` here too, so it gets the writer's mode.
    let options = DatabaseOptions { permissions: Some(DATA_MODE as _), ..options(Mode::ReadOnly) };
    let Ok(env) = Env::open_with_options(path, options) else {
        return Ok(());
    };
    // An env that needs recovery, or whose reader table is full, can fail only here.
    let Ok(txn) = env.begin_ro_txn() else {
        return Ok(());
    };
    version::check_writer(&txn)?;
    tables::check_known(&txn)?;
    check(&txn)
}

/// Opens an existing env with `MDBX_RDONLY` (no write txn at all) and the writer's options,
/// and checks its schema version and that every named table is one of [`TABLES`]. Never opens
/// the writer guard.
pub fn open_reader(path: &Path) -> Result<Env> {
    let env = Env::open_with_options(path, options(Mode::ReadOnly))?;
    {
        let txn = env.begin_ro_txn()?;
        version::check_reader(&txn)?;
        tables::check_known(&txn)?;
    }
    Ok(env)
}

/// The bytes of the free pages in the file of `env`. A row that is deleted gives its pages to this
/// list, and new rows take them from it. The file itself does not get smaller for them.
///
/// It reads the whole list, so it can block on the disk.
pub fn free_page_bytes(env: &Env) -> Result<u64> {
    let pages = env.freelist()? as u64;
    Ok(pages.saturating_mul(u64::from(env.stat()?.page_size())))
}

/// A read transaction of an env [`open_reader`] opened. The caller holds the env already; the
/// [`RoTxn`] adds no way back to it.
pub fn begin_reader_txn(env: &Env) -> Result<RoTxn<'_>> {
    Ok(RoTxn(env.begin_ro_txn()?))
}

/// [`open_rw_with`] with the production pace and opener.
fn open_rw(path: &Path, opts: WriterOptions) -> Result<Env> {
    open_rw_with(path, opts, WriterLockPace::production(), |path, options| {
        Env::open_with_options(path, options)
    })
}

/// Opens the env read-write with the pace of the `EAGAIN` retries and the env opener given
/// (tests), and checks the map size.
fn open_rw_with(
    path: &Path,
    opts: WriterOptions,
    pace: WriterLockPace,
    mut open: impl FnMut(&Path, DatabaseOptions) -> std::result::Result<Env, libmdbx::Error>,
) -> Result<Env> {
    let requested = opts.max_size;
    let max_size = isize::try_from(requested)
        .ok()
        .filter(|_| requested >= MIN_MAX_SIZE && requested.is_multiple_of(MAX_SIZE_ALIGN))
        .ok_or(Error::InvalidMaxSize { max_size: requested })?;
    let growth_step = GROWTH_STEP as isize;
    std::fs::create_dir_all(path)?;
    // The same lingering lock the guard can meet after a writer is reaped ([`lock_writer`]):
    // retried on the same budget.
    let env = retry_writer_lock(path, pace, || {
        open(
            path,
            DatabaseOptions {
                // `mdbx.dat` is created no wider than this (the umask may narrow it), and MDBX
                // derives `mdbx.lck`'s from it: LOCK_MODE. `lay_out` then sets both exactly.
                // `as _`: `mode_t` is not `u32` on every target.
                permissions: Some(DATA_MODE as _),
                ..options(Mode::ReadWrite(ReadWriteOptions {
                    sync_mode: SyncMode::Durable,
                    max_size: Some(max_size),
                    growth_step: Some(growth_step),
                    ..ReadWriteOptions::default()
                }))
            },
        )
    })?;
    let effective = env.info()?.map_size();
    if effective != requested {
        return Err(Error::GeometryMismatch { requested, effective });
    }
    Ok(env)
}

/// How many times the writer guard is tried before [`Error::WriterHeld`].
pub const WRITER_LOCK_ATTEMPTS: u32 = 50;

/// Pause between those attempts. Fifty tries at this interval is about one second.
pub const WRITER_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(20);

/// How [`retry_writer_lock`] waits. Tests pass [`Duration::ZERO`] so a full budget does not
/// sleep.
struct WriterLockPace {
    /// Tries, including the first. At least 1.
    attempts: u32,
    /// Sleep after an `EAGAIN` that will be tried again. Zero skips the sleep.
    interval: Duration,
}

impl WriterLockPace {
    const fn production() -> Self {
        Self { attempts: WRITER_LOCK_ATTEMPTS, interval: WRITER_LOCK_RETRY_INTERVAL }
    }
}

/// Takes the writer guard: a tiny env next to the data opened `MDBX_EXCLUSIVE`.
///
/// A live holder makes that open return `EAGAIN`/`EWOULDBLOCK` (`libmdbx::Error::Other(11)`
/// on Linux): the OFD lock. The same errno comes back for a moment after the holder is reaped.
/// A `/proc` reader (`maps`, `smaps`, `environ`) can keep the dead child's address space alive,
/// and its mmaps pin the open-file description, so the lock lingers with no fd holder. Only
/// that errno is retried, [`WRITER_LOCK_ATTEMPTS`] times, [`WRITER_LOCK_RETRY_INTERVAL`] apart.
/// `MDBX_BUSY` is [`Error::EnvBusy`] on that attempt. Any other error is returned as-is, also
/// without a retry.
fn lock_writer(path: &Path) -> Result<Env> {
    make_dir(path)?;
    let guard = path.join(WRITER_GUARD);
    retry_writer_lock(path, WriterLockPace::production(), || {
        Env::open_with_options(
            &guard,
            DatabaseOptions { no_sub_dir: true, exclusive: true, ..DatabaseOptions::default() },
        )
    })
}

/// Makes the env directory if it is missing: its parents through the umask, itself
/// [`DIR_MODE`] at most ([`lay_out`] sets it exactly).
fn make_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(DIR_MODE).create(path) {
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        made => Ok(made?),
    }
}

/// Gives the open env at `path` its layout: the directory [`DIR_MODE`] with its setgid bit
/// kept, `mdbx.dat` [`DATA_MODE`], `mdbx.lck` [`LOCK_MODE`]. Each by path, and only if it
/// differs: no new descriptor of a file MDBX holds, whose close would drop this process's
/// POSIX locks on it were MDBX on them rather than OFD locks.
fn lay_out(path: &Path) -> Result<()> {
    lay_out_with(path, |path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    })
}

/// [`lay_out`] with the chmod given (tests).
fn lay_out_with(
    path: &Path,
    mut chmod: impl FnMut(&Path, u32) -> std::io::Result<()>,
) -> Result<()> {
    let dir = std::fs::metadata(path)?.mode();
    set_mode(path, DIR_MODE | (dir & SETGID), &mut chmod)?;
    set_mode(&path.join("mdbx.dat"), DATA_MODE, &mut chmod)?;
    set_mode(&path.join("mdbx.lck"), LOCK_MODE, &mut chmod)
}

/// Sets `path`'s mode (special bits included) to `want` unless it is that already, and checks
/// that it held: the kernel clears a setgid bit an owner outside the file's group asks for.
fn set_mode(
    path: &Path,
    want: u32,
    chmod: &mut impl FnMut(&Path, u32) -> std::io::Result<()>,
) -> Result<()> {
    let failed = |source| Error::EnvMode { path: path.to_path_buf(), want, source };
    let found = std::fs::metadata(path).map_err(failed)?.mode() & 0o7777;
    if found == want {
        return Ok(());
    }
    chmod(path, want).map_err(failed)?;
    let found = std::fs::metadata(path).map_err(failed)?.mode() & 0o7777;
    if found != want {
        return Err(failed(std::io::Error::other(format!("mode {found:o} after the chmod"))));
    }
    Ok(())
}

/// Runs `attempt` until the exclusive lock is held, the `EAGAIN` budget is spent, or some
/// other error comes back. `path` is the env directory, named in the error.
fn retry_writer_lock<T, F>(path: &Path, pace: WriterLockPace, mut attempt: F) -> Result<T>
where
    F: FnMut() -> std::result::Result<T, libmdbx::Error>,
{
    let held = || path.to_path_buf();
    let mut n = 0u32;
    loop {
        n += 1;
        match attempt() {
            Ok(guard) => return Ok(guard),
            Err(err) if is_eagain(&err) && n < pace.attempts => {
                if !pace.interval.is_zero() {
                    std::thread::sleep(pace.interval);
                }
            }
            Err(err) if is_eagain(&err) => return Err(Error::WriterHeld { path: held() }),
            Err(libmdbx::Error::Busy) => return Err(Error::EnvBusy { path: held() }),
            Err(err) => return Err(err.into()),
        }
    }
}

/// `EAGAIN` and `EWOULDBLOCK`. On Linux they are the same errno (`11`); both are
/// [`std::io::ErrorKind::WouldBlock`].
fn is_eagain(err: &libmdbx::Error) -> bool {
    match err {
        libmdbx::Error::Other(code) => {
            std::io::Error::from_raw_os_error(*code).kind() == std::io::ErrorKind::WouldBlock
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libmdbx::WriteFlags;

    // Errno that `is_eagain` treats as EAGAIN / EWOULDBLOCK on this platform.
    // Linux uses 11. macOS uses 35. Both map to `ErrorKind::WouldBlock`.
    fn eagain() -> i32 {
        (1..256)
            .find(|code| {
                std::io::Error::from_raw_os_error(*code).kind() == std::io::ErrorKind::WouldBlock
            })
            .expect("this platform has an EAGAIN errno")
    }

    fn pace() -> WriterLockPace {
        WriterLockPace { attempts: WRITER_LOCK_ATTEMPTS, interval: Duration::ZERO }
    }

    /// The parts of a state must be on the disk before the row that makes them valid (#1602).
    /// `tests/env.rs` checks the flags that MDBX has.
    #[test]
    fn durable_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut opened = Vec::new();
        let opts = WriterOptions { max_size: MIN_MAX_SIZE };
        open_rw_with(dir.path(), opts, pace(), |path, options| {
            let Mode::ReadWrite(write) = &options.mode else { panic!("a writer") };
            opened.push(write.sync_mode);
            Env::open_with_options(path, options)
        })
        .unwrap();
        assert_eq!(opened.len(), 1);
        for mode in opened {
            assert!(!matches!(mode, SyncMode::SafeNoSync | SyncMode::UtterlyNoSync));
            assert!(matches!(mode, SyncMode::Durable));
        }
    }

    /// A deleted row goes to the free pages, and the file keeps its size.
    #[test]
    fn the_pages_of_a_deleted_row_are_free_pages_of_the_file() {
        const ROW: usize = 8 << 20;
        let dir = tempfile::tempdir().unwrap();
        let env = open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
        let write = |key: &[u8], value: Option<&[u8]>| {
            let txn = env.env().begin_rw_txn().unwrap();
            let table = txn.open_table(Some(COLUMNS)).unwrap();
            match value {
                Some(value) => txn.put(&table, key, value, WriteFlags::UPSERT).unwrap(),
                None => assert!(txn.del(&table, key, None).unwrap()),
            }
            txn.commit().unwrap();
        };
        let size = || std::fs::metadata(dir.path().join("mdbx.dat")).unwrap().len();
        write(b"a", Some(&vec![1u8; ROW]));
        write(b"b", Some(&[2]));
        let (full, before) = (size(), env.free_page_bytes().unwrap());
        assert!(before < ROW as u64, "{before}");
        write(b"a", None);
        let free = env.free_page_bytes().unwrap();
        assert!(free >= ROW as u64, "{free}");
        assert_eq!(size(), full);
    }

    #[test]
    fn eagain_then_success_counts_every_attempt() {
        let mut calls = 0;
        let got = retry_writer_lock(Path::new("/env"), pace(), || {
            calls += 1;
            if calls <= 3 {
                Err(libmdbx::Error::Other(eagain()))
            } else {
                Ok(calls)
            }
        })
        .unwrap();
        assert_eq!(calls, 4);
        assert_eq!(got, 4);
    }

    #[test]
    fn eagain_until_the_cap_is_writer_held_after_exactly_50() {
        let mut calls = 0;
        let err = retry_writer_lock(Path::new("/env"), pace(), || {
            calls += 1;
            Err::<(), _>(libmdbx::Error::Other(eagain()))
        })
        .unwrap_err();
        assert!(
            matches!(err, Error::WriterHeld { ref path } if path == Path::new("/env")),
            "{err}"
        );
        assert_eq!(calls, WRITER_LOCK_ATTEMPTS);
    }

    #[test]
    fn mdbx_busy_is_env_busy_on_the_first_attempt() {
        let mut calls = 0;
        let err = retry_writer_lock(Path::new("/env"), pace(), || {
            calls += 1;
            Err::<(), _>(libmdbx::Error::Busy)
        })
        .unwrap_err();
        assert!(matches!(err, Error::EnvBusy { ref path } if path == Path::new("/env")), "{err}");
        assert_eq!(calls, 1);
    }

    #[test]
    fn eagain_then_busy_stops_without_finishing_the_budget() {
        let mut calls = 0;
        let err = retry_writer_lock(Path::new("/env"), pace(), || {
            calls += 1;
            if calls <= 2 {
                Err(libmdbx::Error::Other(eagain()))
            } else {
                Err::<(), _>(libmdbx::Error::Busy)
            }
        })
        .unwrap_err();
        assert!(matches!(err, Error::EnvBusy { .. }), "{err}");
        assert_eq!(calls, 3);
    }

    /// The data env open meets the same lingering lock as the guard after a writer is reaped
    /// (see [`lock_writer`]): its `EAGAIN` is retried on the same budget.
    #[test]
    fn the_data_env_open_retries_eagain_on_the_writer_lock_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut calls = 0;
        let env = open_rw_with(dir.path(), WriterOptions::default(), pace(), |path, options| {
            calls += 1;
            if calls <= 3 {
                Err(libmdbx::Error::Other(eagain()))
            } else {
                Env::open_with_options(path, options)
            }
        })
        .unwrap();
        assert_eq!(calls, 4);
        drop(env);
        let mut calls = 0;
        let err = open_rw_with(dir.path(), WriterOptions::default(), pace(), |_, _| {
            calls += 1;
            Err(libmdbx::Error::Other(eagain()))
        })
        .unwrap_err();
        assert!(matches!(err, Error::WriterHeld { .. }), "{err}");
        assert_eq!(calls, WRITER_LOCK_ATTEMPTS);
    }

    fn chmod(path: &Path, mode: u32) -> std::io::Result<()> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }

    /// An env laid out in a setgid directory, closed: 2750, 640 and 660.
    fn laid_out() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        chmod(dir.path(), 0o2750).unwrap();
        drop(open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap());
        dir
    }

    /// The path, the wanted mode and the source of an [`Error::EnvMode`].
    fn env_mode(result: Result<()>) -> (std::path::PathBuf, u32, std::io::Error) {
        match result {
            Err(Error::EnvMode { path, want, source }) => (path, want, source),
            other => panic!("not an EnvMode error: {other:?}"),
        }
    }

    /// A chmod that is refused (a file of another user, or the setgid bit under
    /// `RestrictSUIDSGID=yes`) is an [`Error::EnvMode`] that names the file and its mode.
    #[test]
    fn a_denied_chmod_is_an_env_mode_error() {
        for (name, found, want) in
            [("", 0o2700, 0o2750), ("mdbx.dat", 0o600, 0o640), ("mdbx.lck", 0o600, 0o660)]
        {
            let dir = laid_out();
            // Not `join("")`, which adds a slash.
            let file =
                if name.is_empty() { dir.path().to_path_buf() } else { dir.path().join(name) };
            chmod(&file, found).unwrap();
            let denied = |_: &Path, _| Err(std::io::ErrorKind::PermissionDenied.into());
            let (path, mode, source) = env_mode(lay_out_with(dir.path(), denied));
            assert_eq!((path, mode), (file, want));
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }

    /// A chmod that succeeds without the setgid bit, as the kernel does it for an owner outside
    /// the directory's group, is an [`Error::EnvMode`] too.
    #[test]
    fn a_mode_that_does_not_stick_is_an_env_mode_error() {
        let dir = laid_out();
        chmod(dir.path(), 0o2700).unwrap();
        let clears = |path: &Path, mode| chmod(path, mode & !SETGID);
        let (path, mode, source) = env_mode(lay_out_with(dir.path(), clears));
        assert_eq!((path.as_path(), mode), (dir.path(), 0o2750));
        assert_eq!(source.to_string(), "mode 750 after the chmod");
    }

    /// An env that has the exact layout needs no chmod, so a sandbox that refuses them all does
    /// not stop the writer.
    #[test]
    fn an_exact_layout_needs_no_chmod() {
        let dir = laid_out();
        let denied = |_: &Path, _| Err(std::io::ErrorKind::PermissionDenied.into());
        lay_out_with(dir.path(), denied).unwrap();
    }

    #[test]
    fn any_other_lock_error_fails_on_the_first_attempt() {
        let mut calls = 0;
        let err = retry_writer_lock(Path::new("/env"), pace(), || {
            calls += 1;
            Err::<(), _>(libmdbx::Error::Other(1))
        })
        .unwrap_err();
        assert!(matches!(err, Error::Mdbx(libmdbx::Error::Other(1))), "{err:?}");
        assert_eq!(calls, 1);
    }
}
