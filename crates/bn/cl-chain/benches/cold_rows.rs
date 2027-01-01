//! `cold-rows`: what a read of the lengths of large rows costs on a cold page cache, and what the
//! read-ahead of the memory map does to it (#2148).
//!
//! ```bash
//! cargo bench --locked -p cl-chain --bench cold-rows -- build "$DIR"
//! cargo bench --locked -p cl-chain --bench cold-rows -- scan "$DIR"
//! cargo bench --locked -p cl-chain --bench cold-rows -- scan "$DIR" --no-rdahead
//! cargo bench --locked -p cl-chain --bench cold-rows -- scan "$DIR" --whole
//! ```
//!
//! - `build` writes an MDBX env with the options of the store env: `--rows` rows of `--row-kib`, each
//!   one behind `--gap-kib` of other data, as the blocks of a store are between the parts of its states.
//!   The defaults give a file of 2.5 GiB.
//! - `scan` opens that env read-only and reads the length of its last `--last` rows. The import that
//!   moved finality did that read for each block and each envelope above the finalized slot. MDBX reads
//!   the first page of a large value to give its length. Then `scan` counts the same rows from a map
//!   in memory, as that import does now (`persist::budget::recount`).
//! - `--whole` reads each page of those rows and not only the length. Read-ahead helps that read.
//! - `--no-rdahead` opens the env with `MDBX_NORDAHEAD`. The store env does not set that flag: on
//!   Linux it makes the read of whole rows 2 to 5 times slower, and peers and the API read whole
//!   rows. The numbers are in the issue.
//!
//! On Linux `scan` first drops the file from the page cache (`POSIX_FADV_DONTNEED`), so each run is
//! cold. Another OS has no such call: `evicted=false` says that the run was as warm as the caller left
//! the file. The size of the read-ahead of the disk changes the result on Linux
//! (`/sys/block/<disk>/queue/read_ahead_kb`), so give it with the numbers.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::time::Instant;

use libmdbx::{
    Database, DatabaseOptions, Mode, NoWriteMap, ObjectLength, ReadWriteOptions, SyncMode,
    TableFlags, WriteFlags,
};
use store_schema::env::{DEFAULT_MAX_SIZE, MIN_MAX_SIZE};
use store_schema::keys::slot_root_key;
use store_schema::tables::MAX_TABLES;

const USAGE: &str = "\
usage: cold-rows build DIR [--rows N] [--row-kib N] [--gap-kib N]
       cold-rows scan DIR [--last N] [--no-rdahead] [--whole]";

/// The large rows, by `slot ‖ root` as the blocks of the store env.
const ROWS: &str = "rows";
/// The data between two of them.
const FILLER: &str = "filler";
/// Rows in one commit of `build`.
const PER_COMMIT: u64 = 32;

type Env = Database<NoWriteMap>;

fn main() -> Result<(), Box<dyn Error>> {
    // `cargo bench` adds `--bench`.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--bench")
        .collect();
    let number = |flag: &str, default: u64| -> Result<u64, Box<dyn Error>> {
        match args.iter().position(|arg| arg == flag) {
            Some(at) => Ok(args.get(at + 1).ok_or(USAGE)?.parse()?),
            None => Ok(default),
        }
    };
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    let kib = |flag: &str, default: u64| -> Result<Vec<u8>, Box<dyn Error>> {
        Ok(vec![0x5a; usize::try_from(number(flag, default)?)? << 10])
    };
    match (args.first().map(String::as_str), args.get(1)) {
        (Some("build"), Some(dir)) => {
            let (row, gap) = (kib("--row-kib", 128)?, kib("--gap-kib", 1024)?);
            build(Path::new(dir), number("--rows", 2000)?, &row, &gap)
        }
        (Some("scan"), Some(dir)) => {
            let last = number("--last", 192)?;
            scan(Path::new(dir), last, has("--no-rdahead"), has("--whole"))
        }
        _ => Err(USAGE.into()),
    }
}

/// The env at `dir` with the options of the store env, and `MDBX_NORDAHEAD` if `no_rdahead`.
fn open(dir: &Path, mode: Mode, no_rdahead: bool) -> Result<Env, libmdbx::Error> {
    let options = DatabaseOptions {
        max_tables: Some(MAX_TABLES),
        mode,
        no_rdahead,
        ..DatabaseOptions::default()
    };
    Env::open_with_options(dir, options)
}

fn build(dir: &Path, rows: u64, row: &[u8], gap: &[u8]) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir_all(dir)?;
    let mode = Mode::ReadWrite(ReadWriteOptions {
        sync_mode: SyncMode::Durable,
        max_size: Some(isize::try_from(DEFAULT_MAX_SIZE)?),
        growth_step: Some(isize::try_from(MIN_MAX_SIZE)?),
        ..ReadWriteOptions::default()
    });
    let env = open(dir, mode, false)?;
    let start = Instant::now();
    let mut slot = 0;
    while slot < rows {
        let txn = env.begin_rw_txn()?;
        let table = txn.create_table(Some(ROWS), TableFlags::empty())?;
        let filler = txn.create_table(Some(FILLER), TableFlags::empty())?;
        for _ in 0..PER_COMMIT.min(rows - slot) {
            txn.put(
                &table,
                slot_root_key(slot, &[0x11; 32]),
                row,
                WriteFlags::UPSERT,
            )?;
            if !gap.is_empty() {
                txn.put(&filler, slot.to_be_bytes(), gap, WriteFlags::UPSERT)?;
            }
            slot += 1;
        }
        txn.commit()?;
    }
    let bytes = std::fs::metadata(dir.join("mdbx.dat"))?.len();
    let seconds = start.elapsed().as_secs_f64();
    println!("built rows={rows} file_bytes={bytes} seconds={seconds:.1}");
    Ok(())
}

fn scan(dir: &Path, last: u64, no_rdahead: bool, whole: bool) -> Result<(), Box<dyn Error>> {
    let evicted = evict(&dir.join("mdbx.dat"))?;
    let env = open(dir, Mode::ReadOnly, no_rdahead)?;
    let txn = env.begin_ro_txn()?;
    let table = txn.open_table(Some(ROWS))?;
    let stored = u64::try_from(txn.table_stat(&table)?.entries())?;
    let from = slot_root_key(stored.saturating_sub(last), &[0; 32]);
    let mut cursor = txn.cursor(&table)?;
    let mut lens = BTreeMap::new();
    let start = Instant::now();
    if whole {
        let mut touched = 0u64;
        let mut next = cursor.set_range::<Vec<u8>, Cow<'_, [u8]>>(&from)?;
        while let Some((key, value)) = next {
            // One byte of each page.
            touched += value
                .iter()
                .step_by(4096)
                .map(|b| u64::from(*b))
                .sum::<u64>();
            lens.insert(key, value.len() as u64);
            next = cursor.next()?;
        }
        std::hint::black_box(touched);
    } else {
        let mut next = cursor.set_range::<Vec<u8>, ObjectLength>(&from)?;
        while let Some((key, len)) = next {
            lens.insert(key, *len as u64);
            next = cursor.next()?;
        }
    }
    let read = start.elapsed();
    let start = Instant::now();
    let bytes = lens
        .values()
        .fold(0u64, |sum, len| sum.saturating_add(*len));
    let counted = start.elapsed();
    let rows = lens.len();
    let read_ms = read.as_secs_f64() * 1e3;
    let per_row_us = read.as_secs_f64() * 1e6 / (rows.max(1) as f64);
    let from_memory_us = counted.as_secs_f64() * 1e6;
    println!(
        "evicted={evicted} no_rdahead={no_rdahead} whole={whole} rows={rows} bytes={bytes} \
         read_ms={read_ms:.3} per_row_us={per_row_us:.1} count_from_memory_us={from_memory_us:.3}"
    );
    Ok(())
}

/// Drops `file` from the page cache. `false` on an OS with no call for it.
#[cfg(target_os = "linux")]
fn evict(file: &Path) -> std::io::Result<bool> {
    let file = std::fs::File::open(file)?;
    file.sync_all()?;
    rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)?;
    Ok(true)
}

/// Drops `file` from the page cache. `false` on an OS with no call for it.
#[cfg(not(target_os = "linux"))]
fn evict(_: &Path) -> std::io::Result<bool> {
    Ok(false)
}
