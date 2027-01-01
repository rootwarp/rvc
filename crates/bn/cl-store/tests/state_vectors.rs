//! Known answers for the hash that a read proves a stored state with (`cl_store::state::walk`): the
//! `BeaconState` cases of `ssz_static` in consensus-specs, for Fulu and Gloas, against `roots.yaml`.
//!
//! - The cases are under `target/spec-vectors` (`testing/fetch-vectors.sh`). `SPEC_VECTORS_DIR`
//!   replaces that directory. Each preset tree that is there runs (`minimal`, `mainnet`).
//! - With no tree the test is skipped. `RVC_SPEC_VECTORS_REQUIRED=1` makes a missing tree a failure,
//!   and also a preset tree with no case of a fork. The spec-vectors CI job sets that variable.

use std::path::{Path, PathBuf};

use cl_store::fixture::walked_state_root;
use network_config::{ForkSchedule, ScheduledFork};

const FORKS: [&str; 2] = ["fulu", "gloas"];
/// The preset trees, with the slots of an epoch.
const PRESETS: [(&str, u64); 2] = [("minimal", 8), ("mainnet", 32)];

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// The tag of consensus-specs in `testing/vectors.manifest.toml`: the fetched tree has its name.
fn pinned_tag(manifest: &str) -> Option<&str> {
    let named =
        |line: &str| line.trim_start().starts_with("name") && line.contains("consensus-specs");
    let source = manifest
        .split("[[source]]")
        .find(|source| source.lines().any(named))?;
    let tag = source
        .lines()
        .find(|line| line.trim_start().starts_with("tag"))?;
    tag.split('"').nth(1)
}

/// The directories in `dir`, in the order of their names. None when `dir` is not there.
fn dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let paths = entries.filter_map(|entry| Some(entry.ok()?.path()));
    let mut dirs: Vec<PathBuf> = paths.filter(|path| path.is_dir()).collect();
    dirs.sort();
    dirs
}

/// `root: '0x…'` of a `roots.yaml`.
fn root_of(yaml: &str) -> Option<[u8; 32]> {
    let hex = yaml.split("0x").nth(1)?.get(..64)?;
    let mut root = [0u8; 32];
    for (byte, pair) in root.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(root)
}

/// Walks the state of `case`, whole and in pieces of a prime length that end inside the items and
/// the fields, and compares with its `roots.yaml`.
fn check(case: &Path, fork: &str, spe: u64) -> Result<(), String> {
    let read = |name: &str| std::fs::read(case.join(name)).map_err(|err| format!("{name}: {err}"));
    let ssz = snap::raw::Decoder::new()
        .decompress_vec(&read("serialized.ssz_snappy")?)
        .map_err(|err| format!("serialized.ssz_snappy: {err}"))?;
    let yaml =
        String::from_utf8(read("roots.yaml")?).map_err(|err| format!("roots.yaml: {err}"))?;
    let root = root_of(&yaml).ok_or("roots.yaml has no root")?;
    // The slot of a case is random, so each slot has the fork of the case.
    let gloas = if fork == "gloas" { 0 } else { u64::MAX };
    let at = |major, epoch| ScheduledFork {
        version: [major, 0, 0, 0],
        epoch,
    };
    let schedule =
        ForkSchedule::new(at(6, 0), at(7, gloas)).map_err(|err| format!("schedule: {err:?}"))?;
    for piece in [ssz.len(), 4_099] {
        let walked = walked_state_root(&ssz, spe, &schedule, piece)
            .map_err(|err| format!("in pieces of {piece}: {err:?}"))?;
        if walked != root {
            return Err(format!(
                "in pieces of {piece} the walk gives {walked:02x?}, roots.yaml has {root:02x?}"
            ));
        }
    }
    Ok(())
}

/// What a run proved, from the cases of each fork in each preset tree that is there. No tree, or a
/// fork with no case, is a skip, and an error when the vectors are required.
fn enough(required: bool, counts: &[(String, usize)]) -> Result<String, String> {
    let line = |(states, count): &(String, usize)| format!("{states} {count}");
    let none: Vec<&str> = counts
        .iter()
        .filter(|(_, count)| *count == 0)
        .map(|(states, _)| states.as_str())
        .collect();
    let gap = match (counts.is_empty(), none.is_empty()) {
        (true, _) => "no spec vectors: run testing/fetch-vectors.sh".to_string(),
        (false, false) => format!("no BeaconState case of {}", none.join(", ")),
        (false, true) => {
            let walked: Vec<String> = counts.iter().map(line).collect();
            return Ok(format!("states walked: {}", walked.join(", ")));
        }
    };
    if required {
        return Err(gap);
    }
    Ok(format!("skipping: {gap}"))
}

#[test]
fn the_walk_hashes_each_official_state_as_its_roots_file_says() {
    let required = std::env::var("RVC_SPEC_VECTORS_REQUIRED").is_ok_and(|value| value == "1");
    let root = std::env::var_os("SPEC_VECTORS_DIR")
        .map_or_else(|| workspace().join("target/spec-vectors"), PathBuf::from);
    let manifest = std::fs::read_to_string(workspace().join("testing/vectors.manifest.toml"))
        .expect("the manifest of the vectors");
    let tag = pinned_tag(&manifest).expect("the manifest pins a tag of consensus-specs");
    let (mut counts, mut differ) = (Vec::new(), Vec::new());
    for (preset, spe) in PRESETS {
        let tests = root.join("consensus-specs").join(tag).join(preset);
        let tests = tests.join("tests").join(preset);
        if !tests.is_dir() {
            continue;
        }
        for fork in FORKS {
            let suites = dirs(&tests.join(fork).join("ssz_static/BeaconState"));
            let cases: Vec<PathBuf> = suites.iter().flat_map(|suite| dirs(suite)).collect();
            for case in &cases {
                if let Err(why) = check(case, fork, spe) {
                    differ.push(format!("{}: {why}", case.display()));
                }
            }
            counts.push((format!("{fork} {preset}"), cases.len()));
        }
    }
    assert!(
        differ.is_empty(),
        "{} states:\n{}",
        differ.len(),
        differ.join("\n")
    );
    match enough(required, &counts) {
        Ok(proved) => eprintln!("{proved} (under {})", root.display()),
        Err(gap) => panic!("{gap} (under {})", root.display()),
    }
}

#[test]
fn a_missing_tree_or_a_fork_with_no_case_fails_only_when_required() {
    let of = |counts: &[(&str, usize)]| -> Vec<(String, usize)> {
        let owned = |(states, count): &(&str, usize)| (states.to_string(), *count);
        counts.iter().map(owned).collect()
    };
    let both = of(&[("fulu minimal", 123), ("gloas minimal", 123)]);
    for required in [false, true] {
        let proved = enough(required, &both).expect("each fork has cases");
        assert_eq!(proved, "states walked: fulu minimal 123, gloas minimal 123");
    }
    // No tree.
    let skipped = enough(false, &[]).expect("a skip");
    assert!(
        skipped.starts_with("skipping: no spec vectors"),
        "{skipped}"
    );
    let gap = enough(true, &[]).expect_err("the vectors are required");
    assert!(gap.contains("no spec vectors"), "{gap}");
    // A preset tree that lost the states of a fork: a skip entry no longer hides them, they moved.
    let fulu_only = of(&[("fulu minimal", 123), ("gloas minimal", 0)]);
    let skipped = enough(false, &fulu_only).expect("a skip");
    assert_eq!(skipped, "skipping: no BeaconState case of gloas minimal");
    let gap = enough(true, &fulu_only).expect_err("the vectors are required");
    assert_eq!(gap, "no BeaconState case of gloas minimal");
}

#[test]
fn the_tag_and_a_root_are_read_from_their_files() {
    let manifest = "[[source]]\nname = \"ssz-specs\"\ntag = \"v0.1.0\"\n\n[[source]]\n\
        name   = \"consensus-specs\"\nrepo = \"x\"\ntag    = \"v9.9.9\"   # published\n";
    assert_eq!(pinned_tag(manifest), Some("v9.9.9"));
    assert_eq!(pinned_tag("[[source]]\nname = \"ssz-specs\"\n"), None);
    let pinned = std::fs::read_to_string(workspace().join("testing/vectors.manifest.toml"));
    assert!(pinned_tag(&pinned.expect("the manifest")).is_some_and(|tag| tag.starts_with('v')));
    let yaml = format!("{{root: '0x{}'}}\n", "a1".repeat(32));
    assert_eq!(root_of(&yaml), Some([0xa1; 32]));
    assert_eq!(root_of("{root: '0x12'}"), None);
}
