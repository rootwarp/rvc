//! One process per slashing database file (#1235).
//!
//! `reconcile_unsigned` deletes a reserved row by value. Two signer processes
//! that share one database can depend on the same row, so one can delete the
//! protection of the other. `SlashingDb::open` takes an exclusive lock on
//! `<canonical db file>.lock`. A second process is refused before it reads or
//! writes the database. The handles of one process share the lock. Each path
//! to the same file gets the same lock, or the open is refused.
//!
//! A second process is this test binary, started again with
//! [`CHILD_TEST`] and the `CHILD_*` environment.

use std::fs::{File, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;

use rvc_slashing::{InterchangeFormat, SlashingDb, SlashingError};
use tempfile::tempdir;

const PUBKEY: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GVR: &[u8; 32] = &[0u8; 32];

const CHILD_TEST: &str = "child_process_opens_the_database";
const CHILD_DB_ENV: &str = "RVC_SLASHING_DB_LOCK_CHILD_DB";
const CHILD_EXPECT_ENV: &str = "RVC_SLASHING_DB_LOCK_CHILD_EXPECT";
const CHILD_LOCK_ENV: &str = "RVC_SLASHING_DB_LOCK_CHILD_LOCK";
const CHILD_MARKER_ENV: &str = "RVC_SLASHING_DB_LOCK_CHILD_MARKER";
/// The line that a holding child prints after its open.
const HOLDING: &str = "RVC_SLASHING_DB_LOCK_HOLDING";

/// What the child process must see when it opens the database.
#[derive(Clone, Copy, Debug)]
enum Child {
    /// Refused with `DatabaseInUse`, and the lock path is this one.
    InUse,
    /// Opened, with this count of block rows for [`PUBKEY`].
    Opens { blocks: usize },
    /// Refused with `HardLinked`, with this count of links.
    HardLinked { links: u64 },
}

impl Child {
    fn text(self) -> String {
        match self {
            Self::InUse => "in_use".to_owned(),
            Self::Opens { blocks } => format!("opens:{blocks}"),
            Self::HardLinked { links } => format!("hard_linked:{links}"),
        }
    }
}

fn lock_path_of(db_path: &Path) -> PathBuf {
    let canonical_dir = std::fs::canonicalize(db_path.parent().expect("parent")).expect("dir");
    let mut name = db_path.file_name().expect("file name").to_os_string();
    name.push(".lock");
    canonical_dir.join(name)
}

fn assert_in_use(result: Result<SlashingDb, SlashingError>, db_path: &Path, lock_path: &Path) {
    match result {
        Err(SlashingError::DatabaseInUse { path, lock_path: got }) => {
            assert_eq!(path, db_path.display().to_string());
            assert_eq!(PathBuf::from(got), lock_path);
        }
        Err(other) => panic!("expected DatabaseInUse, got {other:?}"),
        Ok(_) => panic!("an open of a database that another process holds must be refused"),
    }
}

fn assert_hard_linked(result: Result<SlashingDb, SlashingError>, db_path: &Path, links: u64) {
    match result {
        Err(SlashingError::HardLinked { path, links: got, .. }) => {
            assert_eq!(path, db_path.display().to_string());
            assert_eq!(got, links);
        }
        Err(other) => panic!("expected HardLinked, got {other:?}"),
        Ok(_) => panic!("an open through a hard link must be refused"),
    }
}

fn reserve_one_block(db: &SlashingDb) {
    let root = format!("0x{}", "a1".repeat(32));
    let reservation = db.reserve_block(PUBKEY, 100, Some(root), GVR).expect("reserve");
    assert!(reservation.inserted);
}

fn child_command(open_path: &Path, lock_path: &Path, expect: &str, marker: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_DB_ENV, open_path)
        .env(CHILD_LOCK_ENV, lock_path)
        .env(CHILD_EXPECT_ENV, expect)
        .env(CHILD_MARKER_ENV, marker);
    command
}

/// Open `open_path` in a second process. `lock_path` is the lock that a
/// refusal must name.
fn run_child(open_path: &Path, lock_path: &Path, expect: Child, marker: &Path) {
    run_child_in(None, open_path, lock_path, expect, marker);
}

/// [`run_child`] with the working directory of the child set to `cwd`.
fn run_child_in(
    cwd: Option<&Path>,
    open_path: &Path,
    lock_path: &Path,
    expect: Child,
    marker: &Path,
) {
    let mut command = child_command(open_path, lock_path, &expect.text(), marker);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let output = command.output().expect("spawn child");
    assert!(
        output.status.success(),
        "child expecting {expect:?} failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(marker.exists(), "child expecting {expect:?} did not run its check");
}

/// Body of the second process. A no-op in a normal run.
#[test]
fn child_process_opens_the_database() {
    let Some(db_path) = std::env::var_os(CHILD_DB_ENV).map(PathBuf::from) else {
        return;
    };
    let lock_path = std::env::var_os(CHILD_LOCK_ENV).map(PathBuf::from).expect("lock path");
    let expect = std::env::var(CHILD_EXPECT_ENV).expect("expectation");
    let marker = std::env::var_os(CHILD_MARKER_ENV).map(PathBuf::from).expect("marker");
    if expect == "in_use" {
        assert_in_use(SlashingDb::open(&db_path), &db_path, &lock_path);
    } else if expect == "hold" {
        let db = SlashingDb::open(&db_path).expect("open in the holding process");
        reserve_one_block(&db);
        File::create(&marker).expect("marker");
        // libtest has printed "test <name> ... " without a newline.
        println!("\n{HOLDING}");
        // Hold until the parent kills this process (or closes stdin).
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        return;
    } else if let Some(links) = expect.strip_prefix("hard_linked:") {
        assert_hard_linked(SlashingDb::open(&db_path), &db_path, links.parse().expect("links"));
    } else {
        let blocks: usize =
            expect.strip_prefix("opens:").and_then(|n| n.parse().ok()).expect("opens:<n>");
        let db = SlashingDb::open(&db_path).expect("open in the second process");
        assert_eq!(db.get_blocks(PUBKEY).expect("rows").len(), blocks);
    }
    File::create(marker).expect("marker");
}

/// The issue scenario: signer A reserved a row and has not signed yet. A
/// second signer process cannot open the database, so it cannot reach
/// `reconcile_unsigned` and delete the row.
#[test]
fn test_a_second_signer_process_cannot_remove_a_row_the_first_reserved() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let signer_a = SlashingDb::open(&db_path).expect("signer A");
    reserve_one_block(&signer_a);

    run_child(&db_path, &lock_path_of(&db_path), Child::InUse, &dir.path().join("child"));

    assert_eq!(signer_a.get_blocks(PUBKEY).expect("rows").len(), 1);
    let err = signer_a
        .reserve_block(PUBKEY, 100, Some("0xroot_b".into()), GVR)
        .expect_err("the reserved row still protects slot 100");
    assert!(matches!(err, SlashingError::SlashableBlock(_)), "got {err:?}");
}

/// Restart: after the first process closes the database, the next process
/// opens it and sees the history.
#[test]
fn test_the_next_process_opens_the_database_after_the_holder_closes_it() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let db = SlashingDb::open(&db_path).expect("first open");
    reserve_one_block(&db);
    drop(db);

    run_child(
        &db_path,
        &lock_path_of(&db_path),
        Child::Opens { blocks: 1 },
        &dir.path().join("child"),
    );
}

/// Restart in one process (and the tests that open one database twice): the
/// handles of one process share the lock, and the last one releases it.
#[test]
fn test_handles_in_one_process_share_the_lock_until_the_last_drops() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let lock_path = lock_path_of(&db_path);
    let first = SlashingDb::open(&db_path).expect("first handle");
    reserve_one_block(&first);
    let (second, created_fresh) =
        SlashingDb::open_with_create_info(&db_path, first.metrics().clone())
            .expect("second handle in this process");
    assert!(!created_fresh);
    assert_eq!(second.get_blocks(PUBKEY).expect("rows").len(), 1);

    drop(first);
    run_child(&db_path, &lock_path, Child::InUse, &dir.path().join("child-1"));

    drop(second);
    run_child(&db_path, &lock_path, Child::Opens { blocks: 1 }, &dir.path().join("child-2"));

    let reopened = SlashingDb::open(&db_path).expect("reopen in this process");
    assert_eq!(reopened.get_blocks(PUBKEY).expect("rows").len(), 1);
}

/// The lock comes before any read or write: a refused open of a missing path
/// creates no database file. The holder here is a lock that this process
/// took outside `SlashingDb`, as another process would.
#[test]
fn test_a_refused_open_creates_no_database_file() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let lock_path = lock_path_of(&db_path);
    let holder = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .expect("lock file");
    holder.try_lock().expect("hold the lock as another process would");

    assert_in_use(SlashingDb::open(&db_path), &db_path, &lock_path);
    assert!(!db_path.exists(), "a refused open must not create the database");
}

/// A lock that cannot be taken for a reason other than another holder fails
/// closed with its own error.
#[test]
fn test_a_lock_error_fails_closed() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    std::fs::create_dir(lock_path_of(&db_path)).expect("a directory in place of the lock file");

    match SlashingDb::open(&db_path) {
        Err(SlashingError::LockFailed { path, lock_path, .. }) => {
            assert_eq!(path, db_path.display().to_string());
            assert_eq!(PathBuf::from(lock_path), lock_path_of(&db_path));
        }
        Err(other) => panic!("expected LockFailed, got {other:?}"),
        Ok(_) => panic!("an open without the lock must fail"),
    }
    assert!(!db_path.exists(), "a failed lock must not create the database");
}

/// A symlink to the database, or to its directory, gets the same lock.
#[cfg(unix)]
#[test]
fn test_a_symlinked_path_to_a_held_database_is_refused() {
    let dir = tempdir().expect("tempdir");
    let real_dir = dir.path().join("real");
    std::fs::create_dir(&real_dir).expect("real dir");
    let db_path = real_dir.join("slashing.sqlite");
    let lock_path = lock_path_of(&db_path);
    let _held = SlashingDb::open(&db_path).expect("open through the real path");

    let alias_dir = dir.path().join("alias");
    std::os::unix::fs::symlink(&real_dir, &alias_dir).expect("dir symlink");
    run_child(
        &alias_dir.join("slashing.sqlite"),
        &lock_path,
        Child::InUse,
        &dir.path().join("child-dir"),
    );

    let file_alias = dir.path().join("file-alias.sqlite");
    std::os::unix::fs::symlink(&db_path, &file_alias).expect("file symlink");
    run_child(&file_alias, &lock_path, Child::InUse, &dir.path().join("child-file"));
}

#[cfg(unix)]
#[test]
fn test_the_lock_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let _db = SlashingDb::open(&db_path).expect("open");

    let mode = std::fs::metadata(lock_path_of(&db_path)).expect("lock file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "lock file mode {mode:o}");
}

/// The keymanager import and export use the handle that holds the lock.
#[test]
fn test_interchange_export_and_import_work_on_the_held_handle() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let db = SlashingDb::open(&db_path).expect("open");
    reserve_one_block(&db);

    let exported: InterchangeFormat = db.export(GVR).expect("export");
    assert_eq!(exported.data.len(), 1);
    db.import(&exported, GVR).expect("import on the same handle");
    assert_eq!(db.get_blocks(PUBKEY).expect("rows").len(), 1);
}

/// Two hard links are two paths to one database, each with its own lock
/// file. A second process that opens the other link is refused.
#[cfg(unix)]
#[test]
fn test_a_second_process_on_a_hard_link_is_refused() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("a.sqlite");
    let held = SlashingDb::open(&db_path).expect("open a");
    reserve_one_block(&held);
    let link = dir.path().join("b.sqlite");
    std::fs::hard_link(&db_path, &link).expect("hard link");

    run_child(&link, &lock_path_of(&link), Child::HardLinked { links: 2 }, &dir.path().join("c"));
    assert_hard_linked(SlashingDb::open(&link), &link, 2);
    assert_eq!(held.get_blocks(PUBKEY).expect("rows").len(), 1);
}

/// A restart through the first path is refused too while the extra link
/// exists, and opens again when it is gone.
#[cfg(unix)]
#[test]
fn test_a_database_with_a_hard_link_is_refused_until_the_link_is_removed() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("a.sqlite");
    drop(SlashingDb::open(&db_path).expect("create"));
    let link = dir.path().join("backup.sqlite");
    std::fs::hard_link(&db_path, &link).expect("hard link");

    assert_hard_linked(SlashingDb::open(&db_path), &db_path, 2);
    std::fs::remove_file(&link).expect("remove the link");
    SlashingDb::open(&db_path).expect("one link again");
}

/// A `-wal` or `-shm` with a second link is refused before SQLite reads it.
#[cfg(unix)]
#[test]
fn test_a_hard_linked_wal_or_shm_is_refused() {
    for suffix in ["-wal", "-shm"] {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("a.sqlite");
        drop(SlashingDb::open(&db_path).expect("create"));
        let mut sidecar = db_path.as_os_str().to_owned();
        sidecar.push(suffix);
        let sidecar = PathBuf::from(sidecar);
        let _ = std::fs::remove_file(&sidecar);
        let other = dir.path().join(format!("other{suffix}"));
        std::fs::write(&other, b"").expect("other file");
        std::fs::hard_link(&other, &sidecar).expect("hard link");

        match SlashingDb::open(&db_path) {
            Err(SlashingError::HardLinked { file, links: 2, .. }) => {
                assert!(file.ends_with(&format!("a.sqlite{suffix}")), "{suffix}: {file}");
            }
            other => panic!("{suffix}: expected HardLinked, got {:?}", other.err()),
        }
    }
}

/// A symlink to a database that does not exist yet: the first open creates
/// the target through the symlink, and the lock is the lock of the target.
#[cfg(unix)]
#[test]
fn test_a_dangling_symlink_at_create_locks_the_target() {
    let dir = tempdir().expect("tempdir");
    let target_dir = dir.path().join("b");
    std::fs::create_dir(&target_dir).expect("target dir");
    let target = target_dir.join("slashing.sqlite");
    let link_dir = dir.path().join("a");
    std::fs::create_dir(&link_dir).expect("link dir");
    let link = link_dir.join("link.sqlite");
    std::os::unix::fs::symlink(&target, &link).expect("dangling symlink");

    let _held = SlashingDb::open(&link).expect("create through the symlink");
    assert!(target.exists(), "SQLite creates the target");
    let lock_path = lock_path_of(&target);
    assert!(lock_path.exists(), "the lock is next to the target");

    run_child(&target, &lock_path, Child::InUse, &dir.path().join("c1"));
    run_child(&link, &lock_path, Child::InUse, &dir.path().join("c2"));
}

/// A relative path with `..` gets the lock of the canonical file.
#[test]
fn test_a_relative_path_to_a_held_database_is_refused() {
    let dir = tempdir().expect("tempdir");
    let real = dir.path().join("real");
    let work = dir.path().join("work");
    std::fs::create_dir(&real).expect("real dir");
    std::fs::create_dir(&work).expect("work dir");
    let db_path = real.join("slashing.sqlite");
    let _held = SlashingDb::open(&db_path).expect("open");

    run_child_in(
        Some(&work),
        Path::new("../real/slashing.sqlite"),
        &lock_path_of(&db_path),
        Child::InUse,
        &dir.path().join("c"),
    );
}

/// A `file:` name is refused: SQLite can read it as a URI and open a
/// different file than the one that the lock covers.
#[test]
fn test_a_sqlite_uri_is_refused() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let _held = SlashingDb::open(&db_path).expect("open");

    for prefix in ["file:", "FILE:"] {
        let uri = PathBuf::from(format!("{prefix}{}", db_path.display()));
        match SlashingDb::open(&uri) {
            Err(SlashingError::InspectFailed { path, message }) => {
                assert_eq!(path, uri.display().to_string());
                assert!(message.contains("URI"), "{message}");
            }
            other => panic!("{prefix}: expected InspectFailed, got {:?}", other.err()),
        }
    }
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with("file:")), "no URI lock file: {names:?}");
}

/// A symlink in place of the lock file is not followed: the open fails
/// closed, and the symlink target is not locked.
#[cfg(unix)]
#[test]
fn test_a_symlink_at_the_lock_path_is_not_followed() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"").expect("victim");
    std::os::unix::fs::symlink(&victim, lock_path_of(&db_path)).expect("symlink at the lock");

    match SlashingDb::open(&db_path) {
        Err(SlashingError::LockFailed { .. }) => {}
        other => panic!("expected LockFailed, got {:?}", other.err()),
    }
    File::open(&victim).expect("victim").try_lock().expect("the target is not locked");
    assert!(!db_path.exists(), "a failed lock must not create the database");
}

/// A holder that is killed with SIGKILL runs no destructor. The kernel
/// releases its lock, and the next open succeeds with the history.
#[cfg(unix)]
#[test]
fn test_the_lock_of_a_killed_holder_is_released() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("slashing.sqlite");
    let marker = dir.path().join("holding");
    let mut holder = child_command(&db_path, &lock_path_of(&db_path), "hold", &marker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn holder");
    let stdout = holder.stdout.take().expect("stdout");
    let holding = BufReader::new(stdout)
        .lines()
        .map(|line| line.expect("line"))
        .any(|line| line.contains(HOLDING));
    assert!(holding && marker.exists(), "the holder must open the database");

    assert_in_use(SlashingDb::open(&db_path), &db_path, &lock_path_of(&db_path));
    holder.kill().expect("SIGKILL");
    let status = holder.wait().expect("wait");
    assert!(!status.success(), "the holder was killed: {status:?}");

    let reopened = SlashingDb::open(&db_path).expect("open after the holder was killed");
    assert_eq!(reopened.get_blocks(PUBKEY).expect("rows").len(), 1);
}

/// The open uses the file that the lock covers. A symlink that is moved to
/// another database after the lock does not move the open.
#[cfg(unix)]
#[test]
fn test_a_symlink_retargeted_after_the_lock_does_not_move_the_open() {
    let dir = tempdir().expect("tempdir");
    let live = dir.path().join("live.sqlite");
    let unused = dir.path().join("unused.sqlite");
    {
        let db = SlashingDb::open(&live).expect("live");
        reserve_one_block(&db);
    }
    drop(SlashingDb::open(&unused).expect("unused"));
    let link = dir.path().join("link.sqlite");
    std::os::unix::fs::symlink(&unused, &link).expect("link to unused");

    let (hook_link, hook_live) = (link.clone(), live.clone());
    SlashingDb::set_open_after_lock_hook_for_test(move || {
        std::fs::remove_file(&hook_link).expect("remove link");
        std::os::unix::fs::symlink(&hook_live, &hook_link).expect("link to live");
    });
    let opened = SlashingDb::open(&link).expect("open through the link");

    assert_eq!(std::fs::read_link(&link).expect("link"), live, "the hook ran");
    assert_eq!(
        opened.get_blocks(PUBKEY).expect("rows").len(),
        0,
        "the open must use the locked file (unused), not the new target (live)"
    );
}

/// A directory is not a database file: a clear error, not `HardLinked`.
#[cfg(unix)]
#[test]
fn test_a_directory_path_is_refused_as_not_a_regular_file() {
    let dir = tempdir().expect("tempdir");
    let db_dir = dir.path().join("slashing.sqlite");
    std::fs::create_dir(&db_dir).expect("a directory at the db path");
    std::fs::create_dir(db_dir.join("child")).expect("a second directory link");

    match SlashingDb::open(&db_dir) {
        Err(SlashingError::InspectFailed { path, message }) => {
            assert_eq!(path, db_dir.display().to_string());
            assert!(message.contains("not a regular file"), "{message}");
        }
        other => panic!("expected InspectFailed, got {:?}", other.err()),
    }
}
