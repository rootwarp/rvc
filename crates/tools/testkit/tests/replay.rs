//! Acceptance tests for devnet replay from genesis and for live replay from an anchor.
//!
//! The pinned export is the chain [`chain::genesis_and_blocks`] writes. It is a minimal Gloas
//! chain from this crate, not a Kurtosis capture: no enclave export is in the tree. The live
//! tests archive the same chain with the capture writer and anchor it at [`ANCHOR_SLOT`].

#[path = "support/chain.rs"]
mod chain;

use consensus_types::caps::NetworkCaps;
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::Minimal;
use network_config::digest::digest_schedule;
use ssz::{Decode, Encode};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use testkit::anchor::fixtures::AnchorFiles;
use testkit::anchor::{AnchorError, ANCHOR_FILE};
use testkit::archive::{
    fixtures, open_verified, open_verified_pinned, ArchiveError, Capture, CaptureConfig,
    ChainParams, Writer,
};
use testkit::replay::{
    replay_live, replay_pin, LiveOptions, LiveReport, PinnedArchive, ReplayError, BLOCK_SSZ,
    POST_STATE_SSZ, PRE_STATE_SSZ,
};
use tree_hash::TreeHash;

fn workspace() -> PathBuf {
    // crates/tools/testkit is one level deeper than eth-swarm's crates/testkit.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn pin_path() -> PathBuf {
    workspace().join("testing/replay.manifest.toml")
}

fn hex_sha(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_pin(dir: &Path, export_dir: &Path, sha: &[u8; 32]) -> PathBuf {
    let config = dir.join("config.yaml");
    fs::write(&config, chain::CONFIG).unwrap();
    let manifest = dir.join("replay.manifest.toml");
    let export = path_from(&manifest, export_dir);
    let config_rel = path_from(&manifest, &config);
    fs::write(
        &manifest,
        format!(
            "export = \"{}\"\nexport_sha256 = \"{}\"\nconfig = \"{}\"\n",
            export.display(),
            hex_sha(sha),
            config_rel.display()
        ),
    )
    .unwrap();
    manifest
}

/// A path `manifest` can name. Absolute, so the pin does not depend on the process cwd.
fn path_from(manifest: &Path, target: &Path) -> PathBuf {
    let _ = manifest;
    target.to_owned()
}

/// `refuses_bad_manifest`: a flipped manifest byte makes `open_verified` fail and stops
/// the run before the first block.
#[test]
fn refuses_bad_manifest() {
    let pin = load_committed_pin();
    let scratch = tempfile::tempdir().unwrap();
    let export = scratch.path().join(chain::DEVNET);
    copy_dir(&pin.export_dir, &export);
    flip_segment_manifest(&export);
    let manifest = write_pin(scratch.path(), &export, &pin.sha);
    let out = scratch.path().join("out");
    let err = replay_pin(&manifest, &out).expect_err("a flipped manifest must fail");
    assert!(err.before_first_block(), "replay started despite {err}");
    assert!(
        err.open_verified_failed(),
        "expected open_verified to fail, got {err}"
    );
    assert!(
        !out.exists(),
        "mismatch files were written before the first block"
    );
}

/// `stops_at_first_mismatch`: a tampered `state_root` exits non-zero and writes the three
/// SSZ files. The export still opens: the block is re-signed and re-exported, so the
/// archive hashes match and the failure is the transition.
#[tokio::test]
async fn stops_at_first_mismatch() {
    let (genesis, mut blocks) = chain::genesis_and_blocks();
    let last = blocks.len() - 1;
    let slot = blocks[last].message.slot;
    chain::tamper_state_root(&genesis, &mut blocks[last]);
    let scratch = tempfile::tempdir().unwrap();
    let exported = chain::export_chain(&genesis, &blocks, scratch.path()).await;
    let manifest = write_pin(scratch.path(), exported.dir(), &exported.export_sha256());
    let out = scratch.path().join("out");
    let err = replay_pin(&manifest, &out).expect_err("a tampered state root must fail");
    assert!(
        !err.before_first_block(),
        "stopped before the first block: {err}"
    );
    match &err {
        ReplayError::Mismatch {
            slot: got, detail, ..
        } => {
            assert_eq!(*got, slot);
            assert!(
                detail.contains("state root"),
                "the tampered state_root must fail the post-state check, got {detail}"
            );
        }
        other => panic!("expected a mismatch, got {other}"),
    }
    let pre = BeaconState::<Minimal>::from_ssz_bytes(&fs::read(out.join(PRE_STATE_SSZ)).unwrap())
        .unwrap();
    let block = consensus_types::gloas::SignedBeaconBlock::<Minimal>::from_ssz_bytes(
        &fs::read(out.join(BLOCK_SSZ)).unwrap(),
    )
    .unwrap();
    let post = BeaconState::<Minimal>::from_ssz_bytes(&fs::read(out.join(POST_STATE_SSZ)).unwrap())
        .unwrap();
    assert_eq!(block.message.slot, slot);
    assert_eq!(
        block.message.state_root,
        consensus_types::primitives::Root::repeat_byte(0xab)
    );
    assert_eq!(post.slot, slot);
    assert_ne!(post.tree_hash_root(), block.message.state_root);
    assert!(pre.slot < slot);
    let ssz = fs::read_dir(&out).unwrap().filter_map(|e| e.ok()).count();
    assert_eq!(
        ssz, 3,
        "the mismatch writes the three SSZ files and nothing else"
    );
}

/// The pinned export replays from genesis and crosses at least two epoch boundaries.
#[test]
fn replays_pinned_export() {
    let root = workspace();
    let out = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_replay");
    let output = Command::new(bin)
        .arg("--manifest")
        .arg(pin_path())
        .arg("--out")
        .arg(out.path())
        .current_dir(&root)
        .output()
        .expect("run replay");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        output.status.success(),
        "replay failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(field(&stdout, "blocks"), 16, "{stdout}");
    assert_eq!(field(&stdout, "epochs_crossed"), 2, "{stdout}");
    assert_eq!(field(&stdout, "full_parents"), 1, "{stdout}");
    assert_eq!(field(&stdout, "empty_parents"), 14, "{stdout}");
    assert_eq!(field(&stdout, "self_build"), 15, "{stdout}");
    assert_eq!(field(&stdout, "builder_bids"), 0, "{stdout}");
    assert!(
        stdout.contains("flag: builder_bids=0 for adversarial devnet [5.32]"),
        "{stdout}"
    );
    assert!(!stdout.contains("flag: full_parents"), "{stdout}");
    assert!(!stdout.contains("flag: empty_parents"), "{stdout}");
    assert!(!stdout.contains("flag: self_build"), "{stdout}");
    assert!(!out.path().join(PRE_STATE_SSZ).exists());
}

/// The bytes under `testing/replay/` are the chain [`chain::genesis_and_blocks`] exports.
#[tokio::test]
async fn pinned_export_matches_generator() {
    let scratch = tempfile::tempdir().unwrap();
    let (genesis, blocks) = chain::genesis_and_blocks();
    let exported = chain::export_chain(&genesis, &blocks, scratch.path()).await;
    let pin = load_committed_pin();
    assert_eq!(
        exported.export_sha256(),
        pin.sha,
        "regenerated export_sha256 is {}\ncommitted pin is {}\nrewrite with REPLAY_WRITE_FIXTURE=1",
        hex_sha(&exported.export_sha256()),
        hex_sha(&pin.sha)
    );
    let committed = fs::read(pin.export_dir.join("genesis_state.ssz")).unwrap();
    let fresh = fs::read(exported.dir().join("genesis_state.ssz")).unwrap();
    assert_eq!(committed, fresh);
}

/// Writes `testing/replay/` and `testing/replay.manifest.toml`.
///
/// `REPLAY_WRITE_FIXTURE=1 cargo test -p testkit --test replay write_fixture_when_asked -- --ignored --exact`
#[tokio::test]
#[ignore = "rewrites testing/replay; set REPLAY_WRITE_FIXTURE=1"]
async fn write_fixture_when_asked() {
    if std::env::var_os("REPLAY_WRITE_FIXTURE").is_none() {
        return;
    }
    let root = workspace();
    let replay_dir = root.join("testing/replay");
    let export_dir = replay_dir.join(chain::DEVNET);
    if export_dir.exists() {
        fs::remove_dir_all(&export_dir).unwrap();
    }
    fs::create_dir_all(&replay_dir).unwrap();
    fs::write(replay_dir.join("config.yaml"), chain::CONFIG).unwrap();
    let (genesis, blocks) = chain::genesis_and_blocks();
    let exported = chain::export_chain(&genesis, &blocks, &replay_dir).await;
    let sha = hex_sha(&exported.export_sha256());
    let manifest = format!(
        "\
# Pin of the export `replay` and `.github/workflows/replay-nightly.yml` run.
# Paths are relative to this file. A change here is the only way the nightly input changes.
# The chain is the minimal Gloas fixture from crates/testkit/tests/support/chain.rs
# (slots 0..={last}, empty slot {empty}, two epoch boundaries). It is not a Kurtosis capture.
export = \"replay/{devnet}\"
export_sha256 = \"{sha}\"
config = \"replay/config.yaml\"
",
        last = chain::LAST_SLOT,
        empty = chain::EMPTY_SLOT,
        devnet = chain::DEVNET,
    );
    fs::write(root.join("testing/replay.manifest.toml"), manifest).unwrap();
    println!("wrote testing/replay.manifest.toml export_sha256 {sha}");
}

/// The slot the live tests anchor at, inside epoch 0.
const ANCHOR_SLOT: Slot = 4;
const COLUMN_TOPIC: &str = "data_column_sidecar_3";

/// An anchor at [`ANCHOR_SLOT`] and the archive of a chain, in a scratch directory.
struct Live {
    dir: tempfile::TempDir,
    files: AnchorFiles,
    archives: Vec<PinnedArchive>,
}

impl Live {
    fn new() -> Self {
        let (genesis, blocks) = chain::genesis_and_blocks();
        Self::of(&genesis, &blocks, None)
    }

    /// Anchors `blocks` at [`ANCHOR_SLOT`] and archives all of them. `capture_root` replaces the
    /// genesis validators root that the capture computed its fork digests with.
    fn of(
        genesis: &BeaconState<Minimal>,
        blocks: &[SignedBeaconBlock<Minimal>],
        capture_root: Option<[u8; 32]>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = chain::state_after(genesis, blocks, ANCHOR_SLOT);
        let block = blocks
            .iter()
            .find(|b| b.message.slot == ANCHOR_SLOT)
            .unwrap();
        let files = AnchorFiles {
            block_ssz: block.as_ssz_bytes(),
            state_ssz: state.as_ssz_bytes(),
            block_root: block.message.tree_hash_root(),
            state_root: block.message.state_root,
            slot: ANCHOR_SLOT,
        };
        fs::create_dir(dir.path().join("anchor")).unwrap();
        files.write(&dir.path().join("anchor")).unwrap();
        fs::write(dir.path().join("config.yaml"), chain::CONFIG).unwrap();
        let root = capture_root.unwrap_or(genesis.genesis_validators_root.0);
        let archives = archive_chain(&dir.path().join("archive"), blocks, root);
        Self {
            dir,
            files,
            archives,
        }
    }

    fn anchor(&self) -> PathBuf {
        self.dir.path().join("anchor")
    }

    fn out(&self) -> PathBuf {
        self.dir.path().join("out")
    }

    fn replay_from(&self, anchor_dir: &Path) -> Result<LiveReport, ReplayError> {
        replay_live(&LiveOptions {
            anchor_dir,
            archives: &self.archives,
            config: &chain::chain_config(),
            out: &self.out(),
        })
    }

    fn replay(&self) -> Result<LiveReport, ReplayError> {
        self.replay_from(&self.anchor())
    }

    /// The error of a replay that must stop before its first block and write nothing.
    fn refused_from(&self, anchor_dir: &Path) -> ReplayError {
        let err = self
            .replay_from(anchor_dir)
            .expect_err("the replay must be refused");
        assert!(err.before_first_block(), "replay started despite {err}");
        assert!(!self.out().exists(), "mismatch files were written: {err}");
        err
    }

    /// Runs the binary with `archive_args` as the archive arguments.
    fn run(&self, archive_args: &[String]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_replay"))
            .arg("--anchor")
            .arg(self.anchor())
            .args(archive_args)
            .arg("--config")
            .arg(self.dir.path().join("config.yaml"))
            .arg("--out")
            .arg(self.out())
            .output()
            .expect("run replay")
    }

    fn archive_args(&self) -> Vec<String> {
        self.archives
            .iter()
            .flat_map(|a| {
                let pin = hex_sha(&a.archive_sha256);
                ["--archive".into(), format!("{}={pin}", a.dir.display())]
            })
            .collect()
    }
}

/// Archives `blocks` and one column sidecar in segments of ten slots.
fn archive_chain(
    out: &Path,
    blocks: &[SignedBeaconBlock<Minimal>],
    genesis_validators_root: [u8; 32],
) -> Vec<PinnedArchive> {
    let config = chain::chain_config();
    let schedule = digest_schedule(&config, &genesis_validators_root);
    let digest = schedule.last().unwrap().fork_digest;
    let mut writer = Writer::<Minimal>::create(
        out,
        CaptureConfig {
            network: chain::DEVNET.into(),
            topics: vec!["beacon_block".into(), COLUMN_TOPIC.into()],
            capture_host: "test".into(),
            clock_source: "test".into(),
            slots_per_segment: 10,
            max_bytes: 1 << 30,
            fork_digests: schedule.iter().map(|d| (d.epoch, d.fork_digest)).collect(),
        },
        ChainParams {
            schedule: *config.fork_schedule(),
            caps: NetworkCaps::from_config(&config),
        },
    )
    .unwrap();
    let mut put = |topic: &str, payload: &[u8]| {
        writer
            .put(Capture {
                topic,
                fork_digest: digest,
                payload,
            })
            .unwrap();
    };
    let (column, _) = fixtures::column_on::<Minimal>(config.fork_schedule(), 5, 0, 3);
    put(COLUMN_TOPIC, &column);
    for block in blocks {
        put("beacon_block", &fixtures::snappy(&block.as_ssz_bytes()));
    }
    let segments = writer.close().unwrap();
    segments
        .into_iter()
        .map(|dir| PinnedArchive {
            archive_sha256: open_verified(&dir).unwrap().archive_sha256(),
            dir,
        })
        .collect()
}

/// `anchor_disagreement_aborts`: an anchor whose state is not the one `anchor.json` names, and
/// a directory without `anchor.json` (what `anchor-fetch` leaves when its providers disagree),
/// both stop before the first block.
#[test]
fn anchor_disagreement_aborts() {
    let live = Live::new();

    // The file record has the sha256 and the length of the changed state.
    let mut state = BeaconState::<Minimal>::from_ssz_bytes(&live.files.state_ssz).unwrap();
    state.genesis_time += 1;
    let tampered = AnchorFiles {
        state_ssz: state.as_ssz_bytes(),
        ..live.files.clone()
    };
    tampered.write(&live.anchor()).unwrap();
    let err = live.refused_from(&live.anchor());
    assert!(
        matches!(err, ReplayError::Anchor(AnchorError::StateRoot { .. })),
        "{err}"
    );

    let other_root = AnchorFiles {
        state_root: Root::repeat_byte(0xab),
        ..live.files.clone()
    };
    other_root.write(&live.anchor()).unwrap();
    let err = live.refused_from(&live.anchor());
    assert!(
        matches!(err, ReplayError::Anchor(AnchorError::StateRoot { .. })),
        "{err}"
    );

    live.files.write(&live.anchor()).unwrap();
    fs::remove_file(live.anchor().join(ANCHOR_FILE)).unwrap();
    let err = live.refused_from(&live.anchor());
    assert!(
        matches!(err, ReplayError::Anchor(AnchorError::NotCommitted { .. })),
        "{err}"
    );
    let output = live.run(&live.archive_args());
    assert_eq!(output.status.code(), Some(1));
    assert!(!live.out().exists());
}

/// `archive_sha_mismatch`: a segment that is not the pinned one, and a segment whose manifest
/// does not hash to its own digest, are refused before the anchor is read. The anchor directory
/// does not exist, so a replay that reads it first fails with an anchor error.
#[test]
fn archive_sha_mismatch() {
    let mut live = Live::new();
    let missing = live.dir.path().join("no-anchor");
    let err = live.refused_from(&missing);
    assert!(matches!(err, ReplayError::Anchor(_)), "{err}");
    assert!(!err.open_verified_failed());

    // The last segment: every segment is checked before the anchor is read.
    let pinned = live.archives[1].clone();
    live.archives[1].archive_sha256[0] ^= 1;
    open_verified(&pinned.dir).expect("only the pin is wrong");
    let err = live.refused_from(&missing);
    assert!(err.open_verified_failed(), "{err}");
    assert!(
        matches!(err, ReplayError::Archive(ArchiveError::NotPinned { .. })),
        "{err}"
    );
    let output = live.run(&live.archive_args());
    assert_eq!(output.status.code(), Some(1));

    live.archives[1] = pinned;
    flip_manifest(&live.archives[1].dir.join("manifest.toml"));
    let err = live.refused_from(&missing);
    assert!(err.open_verified_failed(), "{err}");
    assert!(
        matches!(err, ReplayError::Archive(ArchiveError::Manifest { .. })),
        "{err}"
    );
}

#[test]
fn open_verified_pinned_returns_only_the_pinned_archive() {
    let live = Live::new();
    let PinnedArchive {
        dir,
        archive_sha256,
    } = &live.archives[0];
    let archive = open_verified_pinned(dir, archive_sha256).unwrap();
    assert_eq!(archive.archive_sha256(), *archive_sha256);
    let err = open_verified_pinned(dir, &live.archives[1].archive_sha256).unwrap_err();
    assert!(matches!(err, ArchiveError::NotPinned { .. }), "{err}");
}

/// A capture that is pinned, but whose fork digests are of another network.
#[test]
fn refuses_fork_digests_that_are_not_the_configs() {
    let (genesis, blocks) = chain::genesis_and_blocks();
    let live = Live::of(&genesis, &blocks, Some([0x43; 32]));
    let err = live.refused_from(&live.anchor());
    assert!(matches!(err, ReplayError::Config(_)), "{err}");
    assert!(err.to_string().contains("digest_schedule"), "{err}");
}

/// A block that is missing from the archive breaks the parent chain, next to the anchor and in
/// the window.
#[test]
fn refuses_an_archive_with_a_missing_block() {
    let (genesis, blocks) = chain::genesis_and_blocks();
    for missing in [ANCHOR_SLOT + 1, 11] {
        let mut live = Live::new();
        let kept: Vec<_> = blocks
            .iter()
            .filter(|b| b.message.slot != missing)
            .cloned()
            .collect();
        live.archives = archive_chain(
            &live.dir.path().join("gap"),
            &kept,
            genesis.genesis_validators_root.0,
        );
        let err = live.refused_from(&live.anchor());
        assert!(matches!(err, ReplayError::Window(_)), "{err}");
        let next = format!("slot {}", missing + 1);
        assert!(err.to_string().contains(&next), "{err}");
    }
}

#[test]
fn refuses_an_archive_without_a_block_after_the_anchor() {
    let (genesis, blocks) = chain::genesis_and_blocks();
    let mut live = Live::new();
    let kept: Vec<_> = blocks
        .into_iter()
        .filter(|b| b.message.slot <= ANCHOR_SLOT)
        .collect();
    live.archives = archive_chain(
        &live.dir.path().join("early"),
        &kept,
        genesis.genesis_validators_root.0,
    );
    let err = live.refused_from(&live.anchor());
    assert!(matches!(err, ReplayError::Window(_)), "{err}");
}

/// Two segments replay from the anchor in slot order. The blocks through the anchor slot and
/// the column sidecar are not replayed.
#[test]
fn replays_two_segments_from_an_anchor() {
    let mut live = Live::new();
    assert_eq!(live.archives.len(), 2, "the chain must span two segments");
    let blocks = chain::LAST_SLOT - ANCHOR_SLOT;
    let check = |report: &LiveReport| {
        assert_eq!(report.anchor_block_root, live.files.block_root);
        assert_eq!(report.anchor_state_root, live.files.state_root);
        assert_eq!((report.anchor_slot, report.anchor_epoch), (ANCHOR_SLOT, 0));
        assert_eq!(report.first_slot, ANCHOR_SLOT + 1);
        assert_eq!(report.last_slot, chain::LAST_SLOT);
        assert_eq!(report.counts.blocks, blocks);
        assert_eq!(report.counts.epochs_crossed, 2);
        assert_eq!(
            report.counts.full_parents + report.counts.empty_parents,
            blocks
        );
        assert_eq!(report.counts.self_build, blocks);
        assert_eq!(report.counts.builder_bids, 0);
        assert_eq!(report.providers.len(), 1);
        assert_eq!(report.providers[0].name, "fixture");
        assert!(report.prescan.is_clean(), "{}", report.prescan);
        assert!(report.peak_rss_kib.is_some_and(|kib| kib > 1024));
    };
    check(&live.replay().expect("the archive must replay"));
    assert!(!live.out().exists());
    // Slot order does not depend on the order of the arguments, and a segment given twice
    // replays once.
    let mut reversed: Vec<_> = live.archives.iter().rev().cloned().collect();
    reversed.push(live.archives[0].clone());
    let report = replay_live(&LiveOptions {
        anchor_dir: &live.anchor(),
        archives: &reversed,
        config: &chain::chain_config(),
        out: &live.out(),
    });
    check(&report.expect("the reversed archive must replay"));

    let split: Vec<String> = live
        .archives
        .iter()
        .flat_map(|a| {
            [
                "--archive".into(),
                a.dir.display().to_string(),
                "--archive-sha256".into(),
                hex_sha(&a.archive_sha256),
            ]
        })
        .collect();
    for args in [&live.archive_args(), &split] {
        let output = live.run(args);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stdout}\n{stderr}");
        for line in [
            "provider: role=\"a\" name=\"fixture\" operator=\"fixture\" url=\"http://127.0.0.1\"",
            &format!("anchor_block_root: {}", live.files.block_root),
            &format!("anchor_state_root: {}", live.files.state_root),
            "window: 5..=16",
            "prescan: clean",
        ] {
            assert!(stdout.lines().any(|l| l == line), "no {line:?} in {stdout}");
        }
        assert_eq!(field(&stdout, "anchor_slot"), ANCHOR_SLOT);
        assert_eq!(field(&stdout, "anchor_epoch"), 0);
        assert_eq!(field(&stdout, "blocks"), blocks);
        assert_eq!(field(&stdout, "epochs_crossed"), 2);
        assert_eq!(field(&stdout, "self_build"), blocks);
        assert!(field(&stdout, "peak_rss_kib") > 1024);
        field(&stdout, "elapsed_ms");
    }
    live.archives.clear();
    let err = live.refused_from(&live.anchor());
    assert!(matches!(err, ReplayError::Pin(_)), "{err}");
}

/// The first mismatch of a live replay writes the three files and exits 1.
#[test]
fn live_replay_stops_at_first_mismatch() {
    let (genesis, mut blocks) = chain::genesis_and_blocks();
    chain::tamper_state_root(&genesis, blocks.last_mut().unwrap());
    let live = Live::of(&genesis, &blocks, None);
    let output = live.run(&live.archive_args());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("slot 16"), "{stderr}");
    let read = |name: &str| fs::read(live.out().join(name)).unwrap();
    let pre = BeaconState::<Minimal>::from_ssz_bytes(&read(PRE_STATE_SSZ)).unwrap();
    let post = BeaconState::<Minimal>::from_ssz_bytes(&read(POST_STATE_SSZ)).unwrap();
    assert_eq!((pre.slot, post.slot), (15, 16));
    assert_eq!(read(BLOCK_SSZ), blocks.last().unwrap().as_ssz_bytes());
    assert_eq!(fs::read_dir(live.out()).unwrap().count(), 3);
}

#[test]
fn live_usage_errors_exit_64() {
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_replay"))
            .args(args)
            .output()
            .expect("run replay");
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let pin = "ab".repeat(32);
    let pinned = format!("seg={pin}");
    let upper = format!("seg={}", pin.to_uppercase());
    let base = ["--anchor", "a", "--config", "c", "--out", "o"];
    let cases: [(&[&str], &str); 11] = [
        (&[], "--archive"),
        (&["--archive", "seg"], "sha256"),
        (&["--archive", "seg=abcd"], "sha256"),
        (&["--archive", &upper], "sha256"),
        (&["--archive", &pin], "sha256"),
        (&["--archive", "seg", "--archive-sha256", "abcd"], "sha256"),
        (&["--archive-sha256", &pin], "--archive"),
        (
            &["--archive", &pinned, "--archive-sha256", &pin],
            "--archive",
        ),
        (&["--archive", &pinned, "--manifest", "m"], "--manifest"),
        (&["--archive", &pinned, "--gossip"], "--gossip"),
        (&["--archive", &pinned, "--seed", "1"], "--seed"),
    ];
    for (extra, want) in cases {
        let (code, _, stderr) = run(&[&base[..], extra].concat());
        assert_eq!(code, Some(64), "{extra:?}: {stderr}");
        let message = stderr.lines().next().unwrap();
        assert!(message.contains(want), "{extra:?}: {stderr}");
    }
    let (code, _, stderr) = run(&["--anchor", "a", "--archive", &pinned, "--out", "o"]);
    assert_eq!(code, Some(64), "{stderr}");
    assert!(stderr.contains("--config"), "{stderr}");
    for flag in ["--config", "--archive-sha256"] {
        let (code, _, stderr) = run(&["--manifest", "m", "--out", "o", flag, &pin]);
        assert_eq!(code, Some(64), "{stderr}");
        assert!(stderr.contains(flag), "{stderr}");
    }
    let (code, stdout, _) = run(&["--help"]);
    assert_eq!(code, Some(0));
    for text in [
        "--anchor DIR",
        "PATH=SHA256",
        "--archive-sha256",
        "--config PATH",
    ] {
        assert!(stdout.contains(text), "no {text} in {stdout}");
    }
}

struct CommittedPin {
    export_dir: PathBuf,
    sha: [u8; 32],
}

fn load_committed_pin() -> CommittedPin {
    let path = pin_path();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut export = None;
    let mut sha = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("export = ") {
            export = Some(rest.trim_matches('"').to_owned());
        } else if let Some(rest) = line.strip_prefix("export_sha256 = ") {
            sha = Some(rest.trim_matches('"').to_owned());
        }
    }
    let export = export.expect("export");
    let sha_text = sha.expect("export_sha256");
    let mut sha = [0u8; 32];
    for (i, byte) in sha.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&sha_text[2 * i..2 * i + 2], 16).expect("hex");
    }
    let export_dir = path.parent().unwrap().join(export);
    CommittedPin { export_dir, sha }
}

fn field(report: &str, name: &str) -> u64 {
    report
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
        .unwrap_or_else(|| panic!("no {name} in {report}"))
        .trim()
        .parse()
        .unwrap()
}

fn flip_segment_manifest(export: &Path) {
    let mut manifest = None;
    for entry in fs::read_dir(export).unwrap() {
        let path = entry.unwrap().path().join("manifest.toml");
        if path.is_file() {
            manifest = Some(path);
            break;
        }
    }
    flip_manifest(&manifest.expect("segment manifest.toml"));
}

/// Flips a bit of the manifest body, so the body does not hash to the header digest.
fn flip_manifest(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let newline = bytes.iter().position(|b| *b == b'\n').expect("header line");
    let at = newline + 8;
    assert!(at < bytes.len(), "manifest body is shorter than 8 bytes");
    bytes[at] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        let ty = entry.file_type().unwrap();
        if ty.is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}
