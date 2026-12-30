//! `replay`: replay a pinned devnet export from genesis, replay live archives from an anchor, or
//! publish an archive as gossip.
//!
//! ```text
//! replay --manifest PATH --out DIR
//! replay --anchor DIR --archive PATH=SHA256 [--archive PATH=SHA256 ...] --config PATH --out DIR
//! replay --gossip --archive PATH --records PATH --out DIR [--invalid-rate F] [--seed N] [--slots N]
//! replay --help
//! ```
//!
//! `--manifest` is a pin file (`testing/replay.manifest.toml`): the export directory, its
//! `export_sha256` and the devnet `config.yaml`, paths relative to the pin file. The replay
//! itself is [`testkit::replay::replay_pin`]. `--anchor` is [`testkit::replay::replay_live`]: an
//! `anchor-fetch` output directory, and archive segments that are each pinned to the
//! `archive_sha256` of their capture record. `--gossip` is [`testkit::gossip_replay`].
//! This binary only parses arguments.
//!
//! Exit codes: 0 the post-state root matched every block, or the gossip schedule was written,
//! 1 the pin, the export, a block or the gossip inputs failed, 64 usage.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use testkit::replay::{
    load_config, parse_sha256, replay_live, LiveOptions, LiveReport, PinnedArchive, ReplayError,
};

const USAGE: &str = "\
usage: replay --manifest PATH --out DIR
       replay --anchor DIR --archive PATH=SHA256 [--archive PATH=SHA256 ...] --config PATH --out DIR
       replay --gossip --archive PATH --records PATH --out DIR [--invalid-rate F] [--seed N] [--slots N]
       replay --help";

const HELP: &str = "\
Replay a pinned devnet export from its genesis state, replay live archives from an anchor, or
publish an archive as gossip.

  replay --manifest PATH --out DIR
  replay --anchor DIR --archive PATH=SHA256 [--archive PATH=SHA256 ...] --config PATH --out DIR
  replay --gossip --archive PATH --records PATH --out DIR [--invalid-rate F] [--seed N] [--slots N]

Every block is applied with state_transition(validate_result = true) and the in-process BLS
backend. The post-state hash_tree_root must equal the block's state_root, and the block root
must equal the exported root. The export is opened only through open_export_pinned (each
segment through open_verified). A bad pin, a bad manifest or a root-list mismatch stops
before the first block. The first mismatched block writes pre_state.ssz, block.ssz and
post_state.ssz under --out and the process exits 1.

Anchor mode replays the archived beacon_block files after the anchor slot, in slot order over
all segments. Every segment is opened and compared with its pinned archive_sha256 before the
anchor is read. Then anchor.json, block.ssz and state.ssz are checked (sha256, block root, state
root), the fork digests of each segment are compared with the config, and the blocks must be one
parent chain from the anchor block. A failed check stops before the first block. A mismatch is
handled as in the genesis replay. The report on stdout has the providers, the anchor, the
window, the counts, the scan for slashings and builder exits that overlap a pending builder
payment, the peak RSS (on macOS, the RSS at the end) and the run time. A flagged scan does not
change the exit code.

Gossip mode opens each archive segment through open_verified, joins collector records on
(topic, slot, block_root), and writes schedule.jsonl in monotonic-offset order. --invalid-rate
adds mutated copies from a seeded invalid sender.

  --manifest PATH    the pin file: export, export_sha256, config (paths relative to the file)
  --anchor DIR       the anchor-fetch output directory: anchor.json, block.ssz, state.ssz
  --archive PATH=SHA256
                     anchor: a sealed segment directory and its archive_sha256, 64 lowercase hex
                     digits from the capture record. Repeat it for each segment
  --archive-sha256 SHA256
                     anchor: the archive_sha256 of the --archive PATH before it, in place of =SHA256
  --config PATH      anchor: the config.yaml of the network. PRESET_BASE selects the preset
  --out DIR          genesis and anchor replay: the three SSZ files on the first mismatch;
                     gossip: the schedule
  --gossip           publish archived messages per topic at their recorded monotonic offsets
  --archive PATH     gossip: a sealed segment, a network directory, or a capture root
  --records PATH     gossip: records.jsonl, or the collector directory that holds it
  --invalid-rate F   gossip: fraction of honest messages that also get a mutated copy (default 0)
  --seed N           gossip: seed of the invalid-sender draws (default 1)
  --slots N          gossip: keep the first N distinct slots

Exit codes: 0 every block matched or the gossip schedule was written, 1 the replay failed, 64 usage.";

enum Mode {
    Genesis { manifest: PathBuf, out: PathBuf },
    Anchor(AnchorArgs),
    Gossip(GossipArgs),
}

struct AnchorArgs {
    anchor: PathBuf,
    archives: Vec<PinnedArchive>,
    config: PathBuf,
    out: PathBuf,
}

struct GossipArgs {
    archive: PathBuf,
    records: PathBuf,
    out: PathBuf,
    invalid_rate: f64,
    seed: u64,
    slots: Option<u64>,
}

fn main() -> ExitCode {
    match parse(env::args().skip(1)) {
        Ok(Mode::Genesis { manifest, out }) => match testkit::replay::replay_pin(&manifest, &out) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("replay: {e}");
                ExitCode::from(1)
            }
        },
        Ok(Mode::Anchor(args)) => match run_anchor(&args) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("replay: {e}");
                ExitCode::from(1)
            }
        },
        Ok(Mode::Gossip(args)) => match run_gossip(&args) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("replay: {e}");
                ExitCode::from(1)
            }
        },
        Err(Usage::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Err(Usage::Bad(message)) => {
            eprintln!("replay: {message}\n{USAGE}");
            ExitCode::from(64)
        }
    }
}

fn run_anchor(args: &AnchorArgs) -> Result<LiveReport, ReplayError> {
    replay_live(&LiveOptions {
        anchor_dir: &args.anchor,
        archives: &args.archives,
        config: &load_config(&args.config)?,
        out: &args.out,
    })
}

fn run_gossip(args: &GossipArgs) -> Result<String, testkit::gossip_replay::GossipReplayError> {
    let plan = testkit::gossip_replay::plan(
        &args.archive,
        &args.records,
        args.invalid_rate,
        args.seed,
        args.slots,
    )?;
    testkit::gossip_replay::write_plan(&plan, &args.out)
}

/// The flags of the other modes.
const NOT_ANCHOR: [&str; 6] = [
    "--manifest",
    "--gossip",
    "--records",
    "--invalid-rate",
    "--seed",
    "--slots",
];

/// `--archive`, and the `--archive-sha256` after it.
struct ArchiveArg {
    text: String,
    sha256: Option<String>,
}

impl ArchiveArg {
    fn is_pinned(&self) -> bool {
        let inline = self.text.rsplit_once('=');
        self.sha256.is_some() || inline.is_some_and(|(_, pin)| parse_sha256(pin).is_some())
    }

    /// The segment and its pin: `PATH` with a separate digest, or `PATH=SHA256`. The last `=`
    /// splits, so a path can hold one.
    fn pinned(self) -> Result<PinnedArchive, Usage> {
        let (path, sha256) = match (&self.sha256, self.text.rsplit_once('=')) {
            (Some(sha256), _) => (self.text.as_str(), sha256.as_str()),
            (None, Some((path, sha256))) => (path, sha256),
            (None, None) => (self.text.as_str(), ""),
        };
        parse_sha256(sha256)
            .filter(|_| !path.is_empty())
            .map(|archive_sha256| PinnedArchive {
                dir: PathBuf::from(path),
                archive_sha256,
            })
            .ok_or_else(|| {
                Usage::Bad(format!(
                    "--archive {} needs its archive_sha256, as PATH=SHA256 or with \
                     --archive-sha256: 64 lowercase hex digits",
                    self.text
                ))
            })
    }
}

enum Usage {
    Help,
    Bad(String),
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Mode, Usage> {
    let mut manifest = None;
    let mut out = None;
    let mut gossip = false;
    let mut anchor = None;
    let mut config = None;
    let mut archives: Vec<ArchiveArg> = Vec::new();
    let mut records = None;
    let mut invalid_rate = 0.0;
    let mut seed = 1u64;
    let mut slots = None;
    // The first flag given that `--anchor` does not take.
    let mut not_anchor = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if NOT_ANCHOR.contains(&arg.as_str()) {
            not_anchor.get_or_insert(arg.clone());
        }
        match arg.as_str() {
            "--help" | "-h" => return Err(Usage::Help),
            "--manifest" => manifest = Some(value(&mut args, "--manifest")?),
            "--out" => out = Some(value(&mut args, "--out")?),
            "--gossip" => gossip = true,
            "--anchor" => anchor = Some(value(&mut args, "--anchor")?),
            "--config" => config = Some(value(&mut args, "--config")?),
            "--archive" => archives.push(ArchiveArg {
                text: value(&mut args, "--archive")?,
                sha256: None,
            }),
            "--archive-sha256" => {
                let sha256 = value(&mut args, "--archive-sha256")?;
                match archives.last_mut() {
                    Some(last) if !last.is_pinned() => last.sha256 = Some(sha256),
                    _ => {
                        return Err(Usage::Bad(
                            "--archive-sha256 must follow an --archive PATH that has no pin yet"
                                .into(),
                        ))
                    }
                }
            }
            "--records" => records = Some(value(&mut args, "--records")?),
            "--invalid-rate" => {
                invalid_rate = value(&mut args, "--invalid-rate")?
                    .parse()
                    .map_err(|_| Usage::Bad("--invalid-rate needs a number".into()))?;
            }
            "--seed" => {
                seed = value(&mut args, "--seed")?
                    .parse()
                    .map_err(|_| Usage::Bad("--seed needs an integer".into()))?;
            }
            "--slots" => {
                slots = Some(
                    value(&mut args, "--slots")?
                        .parse()
                        .map_err(|_| Usage::Bad("--slots needs an integer".into()))?,
                );
            }
            other => return Err(Usage::Bad(format!("unknown argument {other}"))),
        }
    }
    let out = out.ok_or_else(|| Usage::Bad("--out is required".into()))?;
    if let Some(anchor) = anchor {
        if let Some(flag) = not_anchor {
            return Err(Usage::Bad(format!("{flag} does not go with --anchor")));
        }
        if archives.is_empty() {
            return Err(Usage::Bad("--archive is required with --anchor".into()));
        }
        let config =
            config.ok_or_else(|| Usage::Bad("--config is required with --anchor".into()))?;
        return Ok(Mode::Anchor(AnchorArgs {
            anchor: PathBuf::from(anchor),
            archives: archives
                .into_iter()
                .map(ArchiveArg::pinned)
                .collect::<Result<_, _>>()?,
            config: PathBuf::from(config),
            out: PathBuf::from(out),
        }));
    }
    if config.is_some() {
        return Err(Usage::Bad("--config needs --anchor".into()));
    }
    if archives.iter().any(|a| a.sha256.is_some()) {
        return Err(Usage::Bad("--archive-sha256 needs --anchor".into()));
    }
    if gossip {
        let archive = archives
            .pop()
            .ok_or_else(|| Usage::Bad("--archive is required with --gossip".into()))?
            .text;
        let records =
            records.ok_or_else(|| Usage::Bad("--records is required with --gossip".into()))?;
        return Ok(Mode::Gossip(GossipArgs {
            archive: PathBuf::from(archive),
            records: PathBuf::from(records),
            out: PathBuf::from(out),
            invalid_rate,
            seed,
            slots,
        }));
    }
    match manifest {
        Some(manifest) => Ok(Mode::Genesis {
            manifest: PathBuf::from(manifest),
            out: PathBuf::from(out),
        }),
        None => Err(Usage::Bad("--manifest or --anchor is required".into())),
    }
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, Usage> {
    args.next()
        .filter(|v| !v.starts_with("--"))
        .ok_or_else(|| Usage::Bad(format!("{flag} needs a value")))
}
