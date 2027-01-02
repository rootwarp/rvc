//! `epoch-write`: what the fork-choice snapshot costs in the write transaction of the import that
//! opens an epoch, and what that transaction costs without it (#2148).
//!
//! ```bash
//! cargo bench --locked -p cl-chain --bench epoch-write -- "$DIR"
//! cargo bench --locked -p cl-chain --bench epoch-write -- "$DIR" --durable
//! cargo bench --locked -p cl-chain --bench epoch-write -- "$DIR" --validators 1740000 --rounds 50
//! ```
//!
//! Each round is the writes of one epoch, in an MDBX env with the options of the store env:
//!
//! - `together`: one transaction with a block of `--block-kib`, the snapshot, and the delete of the
//!   snapshot of three rounds before. That was the import transaction of the first block of an epoch.
//! - `block`: a transaction with the block only, which is that import transaction now.
//! - `snapshot`: a transaction with the snapshot and that delete, which the core commits when the
//!   import is answered.
//!
//! The snapshot is 13 bytes for each of `--validators` (default 1,740,000, as Hoodi: 22.6 MB). `--fill-mib`
//! of other rows come first, in commits that delete a part of them again, so that the env has free
//! pages between its rows as a store has.
//!
//! Each line gives the median and the maximum of the rounds, in milliseconds: `put` (the copy of the
//! rows into the transaction, with the search for free pages), `del`, `write` and `sync`. By default
//! the env does not sync in its commit (`SafeNoSync`), and the bench calls the sync of the env after
//! it. So `write` is the `pwrite` of the pages, and `sync` is the `fdatasync`. `--durable` opens the
//! env as the store does: the commit has both, in `write`, and `sync` is 0.
//!
//! The sync of a Mac is not the one of Linux (`F_FULLFSYNC` is slower than `fdatasync`), so give the OS
//! and the disk with the numbers.

use std::error::Error;
use std::path::Path;
use std::time::{Duration, Instant};

use libmdbx::{
    Database, DatabaseOptions, Mode, NoWriteMap, ReadWriteOptions, SyncMode, TableFlags, WriteFlags,
};
use store_schema::env::{DEFAULT_MAX_SIZE, MIN_MAX_SIZE};
use store_schema::keys::{epoch_key, slot_root_key};
use store_schema::tables::MAX_TABLES;

const USAGE: &str = "\
usage: epoch-write DIR [--validators N] [--block-kib N] [--rounds N] [--fill-mib N] [--durable]";

/// The bytes of one latest message in a fork-choice snapshot: a slot, a root index and a flag.
const VOTE_LEN: u64 = 13;
/// The snapshots that stay: the finalized one and two above it.
const KEPT: u64 = 3;
const BLOCKS: &str = "blocks";
const SNAPSHOTS: &str = "snapshots";
const FILLER: &str = "filler";

type Env = Database<NoWriteMap>;

/// The times of one transaction.
#[derive(Clone, Copy, Default)]
struct Times {
    put: Duration,
    del: Duration,
    write: Duration,
    sync: Duration,
}

impl Times {
    fn total(&self) -> Duration {
        self.put + self.del + self.write + self.sync
    }
}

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
    let dir = args.first().filter(|arg| !arg.starts_with("--"));
    let dir = Path::new(dir.ok_or(USAGE)?);
    let durable = args.iter().any(|arg| arg == "--durable");
    let validators = number("--validators", 1_740_000)?;
    let rounds = number("--rounds", 20)?;
    let snapshot = vec![0x5a; usize::try_from(validators.saturating_mul(VOTE_LEN))?];
    let block = vec![0xa5; usize::try_from(number("--block-kib", 128)?)? << 10];

    std::fs::create_dir_all(dir)?;
    let env = open(dir, durable)?;
    fill(&env, number("--fill-mib", 256)?)?;
    let mut together = Vec::new();
    let mut alone = Vec::new();
    let mut after = Vec::new();
    // The two ways take turns, so the env is the same for both.
    for round in 0..rounds {
        let slot = 2 * round;
        together.push(commit(&env, durable, slot, Some(&block), Some(&snapshot))?);
        alone.push(commit(&env, durable, slot + 1, Some(&block), None)?);
        after.push(commit(&env, durable, slot + 1, None, Some(&snapshot))?);
    }
    println!(
        "epoch-write validators={validators} snapshot_bytes={} block_bytes={} rounds={rounds} \
         durable={durable} file_bytes={}",
        snapshot.len(),
        block.len(),
        std::fs::metadata(dir.join("mdbx.dat"))?.len()
    );
    report("together", &together);
    report("block", &alone);
    report("snapshot", &after);
    Ok(())
}

/// The env at `dir` with the options of the store env. Without `durable`, a commit does not sync.
fn open(dir: &Path, durable: bool) -> Result<Env, Box<dyn Error>> {
    let sync_mode = if durable {
        SyncMode::Durable
    } else {
        SyncMode::SafeNoSync
    };
    let options = DatabaseOptions {
        max_tables: Some(MAX_TABLES),
        mode: Mode::ReadWrite(ReadWriteOptions {
            sync_mode,
            max_size: Some(isize::try_from(DEFAULT_MAX_SIZE)?),
            growth_step: Some(isize::try_from(MIN_MAX_SIZE)?),
            ..ReadWriteOptions::default()
        }),
        ..DatabaseOptions::default()
    };
    Ok(Env::open_with_options(dir, options)?)
}

/// Writes `mib` of rows of 1 MiB, 16 in a commit, and deletes each fourth one again.
fn fill(env: &Env, mib: u64) -> Result<(), Box<dyn Error>> {
    let row = vec![0x3c; 1 << 20];
    let mut next = 0u64;
    while next < mib {
        let txn = env.begin_rw_txn()?;
        let filler = txn.create_table(Some(FILLER), TableFlags::empty())?;
        for _ in 0..16u64.min(mib - next) {
            txn.put(&filler, next.to_be_bytes(), &row, WriteFlags::UPSERT)?;
            if next % 4 == 3 {
                txn.del(&filler, (next - 2).to_be_bytes(), None)?;
            }
            next += 1;
        }
        txn.commit()?;
    }
    env.sync(true)?;
    Ok(())
}

/// One transaction at `slot`: the block, if any, then the snapshot of the epoch `slot`, if any, with the
/// delete of the one that leaves the kept ones.
fn commit(
    env: &Env,
    durable: bool,
    slot: u64,
    block: Option<&[u8]>,
    snapshot: Option<&[u8]>,
) -> Result<Times, Box<dyn Error>> {
    let mut times = Times::default();
    let txn = env.begin_rw_txn()?;
    let blocks = txn.create_table(Some(BLOCKS), TableFlags::empty())?;
    let snapshots = txn.create_table(Some(SNAPSHOTS), TableFlags::empty())?;
    let start = Instant::now();
    if let Some(block) = block {
        let key = slot_root_key(slot, &[0x11; 32]);
        txn.put(&blocks, key, block, WriteFlags::UPSERT)?;
    }
    if let Some(snapshot) = snapshot {
        txn.put(&snapshots, epoch_key(slot), snapshot, WriteFlags::UPSERT)?;
    }
    times.put = start.elapsed();
    if snapshot.is_some() {
        let start = Instant::now();
        // Each of the two ways writes a snapshot in each second slot, and keeps its own ones.
        if let Some(old) = slot.checked_sub(2 * KEPT) {
            txn.del(&snapshots, epoch_key(old), None)?;
        }
        times.del = start.elapsed();
    }
    let start = Instant::now();
    txn.commit()?;
    times.write = start.elapsed();
    if !durable {
        let start = Instant::now();
        env.sync(true)?;
        times.sync = start.elapsed();
    }
    Ok(times)
}

/// The median and the maximum of each time of `rounds`, in milliseconds.
fn report(name: &str, rounds: &[Times]) {
    let stat = |of: fn(&Times) -> Duration| -> String {
        let mut all: Vec<Duration> = rounds.iter().map(of).collect();
        all.sort_unstable();
        let ms = |d: Option<&Duration>| d.map_or(0.0, |d| d.as_secs_f64() * 1e3);
        format!("{:.2}/{:.2}", ms(all.get(all.len() / 2)), ms(all.last()))
    };
    println!(
        "{name:<9} median/max ms: put={} del={} write={} sync={} total={}",
        stat(|t| t.put),
        stat(|t| t.del),
        stat(|t| t.write),
        stat(|t| t.sync),
        stat(Times::total),
    );
}
