//! The raw samples of `/metrics`, and the report of a replay.

use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;

/// The whole import, from the queue of the core to its answer.
pub const IMPORT: &str = "chain_block_import_duration_nanoseconds";
/// The write transaction of an import, from the call to the return of the commit.
pub const WRITE: &str = "chain_block_import_write_nanoseconds";
/// The commit of one part of a state snapshot, before the write transaction of its import.
pub const PART: &str = "chain_state_part_commit_nanoseconds";
/// The commit of one chunk of at most 16 columns.
pub const CHUNK: &str = "chain_column_chunk_commit_nanoseconds";

/// All samples of one family. A log of cl-chain keeps only the newest ones, so they are collected
/// at each scrape.
#[derive(Debug)]
pub struct Samples {
    family: &'static str,
    /// How many samples of the log were read.
    pub seen: usize,
    pub nanos: Vec<u64>,
}

impl Samples {
    pub fn new(family: &'static str) -> Self {
        let (seen, nanos) = (0, Vec::new());
        Self {
            family,
            seen,
            nanos,
        }
    }

    /// Takes the new samples of a `/metrics` body. A sample that left its log before this scrape is
    /// an error, because a percentile without it is wrong.
    pub fn collect(&mut self, body: &str) -> Result<(), String> {
        let samples = body.lines().filter_map(|line| {
            let (n, nanos) = line
                .strip_prefix(self.family)?
                .strip_prefix("{n=\"")?
                .split_once("\"} ")?;
            Some((n.parse::<usize>().ok()?, nanos.parse::<u64>().ok()?))
        });
        for (n, nanos) in samples {
            if n > self.seen {
                let (family, lost) = (self.family, self.seen);
                return Err(format!("{family}: the sample {lost} was lost"));
            }
            if n == self.seen {
                self.nanos.push(nanos);
                self.seen += 1;
            }
        }
        Ok(())
    }

    /// Takes out the samples after the first `blocks`: those of imports with no verdict.
    pub fn keep(&mut self, blocks: u64) {
        self.nanos.truncate(blocks as usize);
    }

    /// An error if there is not exactly one sample for each of `blocks`.
    pub fn one_for_each(&self, blocks: u64) -> Result<(), String> {
        let (family, samples) = (self.family, self.nanos.len());
        let why = || format!("{family}: {samples} samples for {blocks} blocks");
        (samples as u64 == blocks).then_some(()).ok_or_else(why)
    }

    /// The count, and the nearest-rank p50, p99 and the maximum in milliseconds.
    pub fn summary(&self) -> Value {
        let mut sorted = self.nanos.clone();
        sorted.sort_unstable();
        let rank = |percent: usize| (sorted.len() * percent).div_ceil(100).max(1) - 1;
        let ms = |at: usize| sorted.get(at).map(|nanos| *nanos as f64 / 1e6);
        json!({
            "samples": sorted.len(),
            "p50_ms": ms(rank(50)),
            "p99_ms": ms(rank(99)),
            "max_ms": ms(sorted.len().saturating_sub(1)),
        })
    }
}

/// The standard output of the shell command `script`, on one line. `at` is its `$0`.
fn shell(script: &str, at: &Path) -> String {
    let out = Command::new("/bin/sh")
        .args(["-c", script])
        .arg(at)
        .output();
    let out = out.map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let out = out.unwrap_or_default();
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The commit of the source tree, with `-dirty` if it has changes.
pub fn commit() -> String {
    let script = "cd \"$0\" && git describe --always --abbrev=40 --dirty --exclude '*'";
    shell(script, Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// The host, and the file system that has `data`.
pub fn host(data: &Path) -> Value {
    let [cpu, nvme, mount] = if cfg!(target_os = "macos") {
        [
            "sysctl -n machdep.cpu.brand_string",
            "system_profiler SPNVMeDataType | sed -n 's/^ *Model: //p'",
            "mount | grep -F \"$(df -P \"$0\" | awk 'NR == 2 { print $1 }') on \"",
        ]
    } else {
        [
            "sed -n 's/^model name.*: //p' /proc/cpuinfo | head -n 1",
            "lsblk -dno NAME,MODEL",
            "findmnt -no SOURCE,FSTYPE,OPTIONS -T \"$0\"",
        ]
    }
    .map(|script| shell(script, data));
    let kernel = shell("uname -srm", data);
    json!({ "cpu": cpu, "kernel": kernel, "nvme": nvme, "filesystem_and_mount_options": mount })
}
