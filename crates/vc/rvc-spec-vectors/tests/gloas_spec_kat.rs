//! Gloas output target for `gen-spec-kat` (issue 5.1b).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn gloas_fixtures() -> PathBuf {
    crate_dir().join("tests/gloas_fixtures")
}

fn p3_fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures")
}

fn gen_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_gen-spec-kat"))
}

fn island_out(out: &Path) -> PathBuf {
    out.parent().unwrap_or_else(|| Path::new(".")).join("gloas_spec_kat.rs")
}

fn run_gen(vectors: &Path, out: &Path, gloas_vectors: &Path) -> Output {
    Command::new(gen_bin())
        .arg("--vectors")
        .arg(vectors)
        .arg("--out")
        .arg(out)
        .arg("--gloas-vectors")
        .arg(gloas_vectors)
        .output()
        .unwrap_or_else(|e| panic!("spawn gen-spec-kat: {e}"))
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn header_field(src: &str, key: &str) -> String {
    let prefix = format!("//! {key}:");
    for line in src.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return rest.trim().to_owned();
        }
    }
    String::new()
}

#[test]
fn test_gloas_spec_kat_regeneration_is_byte_identical() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let first = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(first.status.success(), "first gen failed: {}", combined(&first));
    let a = fs::read(&gloas_out).expect("read first");
    let second = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(second.status.success(), "second gen failed: {}", combined(&second));
    let b = fs::read(&gloas_out).expect("read second");
    assert_eq!(a, b, "gloas spec_kat twice must be byte-identical");
}

#[test]
fn test_gloas_spec_kat_header_provenance_fields_are_nonempty() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let result = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(result.status.success(), "gen failed: {}", combined(&result));
    let src = fs::read_to_string(&gloas_out).expect("read gloas");
    for key in
        ["provenance-source", "provenance-generated", "provenance-generator", "provenance-date"]
    {
        let value = header_field(&src, key);
        assert!(!value.is_empty(), "{key} must be non-empty");
    }
    assert!(src.contains("pub mod minimal"), "missing pub mod minimal");
    assert!(src.contains("pub mod mainnet"), "missing pub mod mainnet");
    assert!(src.contains("pub use minimal::*;"), "missing default pub use minimal");
    assert!(src.contains("SPEC_GLOAS_SYNC_AGGREGATE_ROOT"), "missing SyncAggregate root");
    assert!(src.contains("SPEC_PROGRESSIVE_ACTIVE_FIELDS_5_ALL_ONES"), "missing width 5");
}

fn module_spec_tag(mod_src: &str) -> Option<&str> {
    let needle = "pub const SPEC_TAG";
    let at = mod_src.find(needle)?;
    for line in mod_src[at..].lines().take(3) {
        let t = line.trim().trim_end_matches(';').trim();
        if let Some(rest) = t.strip_prefix("pub const SPEC_TAG: &str =") {
            return Some(rest.trim().trim_matches('"'));
        }
        if t.len() >= 2 && t.starts_with('"') {
            return Some(t.trim_matches('"'));
        }
    }
    None
}

#[test]
fn test_gloas_spec_kat_emits_spec_tag_in_both_preset_headers() {
    let lock = fs::read_to_string(crate_dir().join("../../../testing/generated.lock"))
        .expect("generated.lock");
    let tag = lock
        .lines()
        .find_map(|l| l.strip_prefix("SPEC_TAG=").map(str::trim))
        .expect("SPEC_TAG")
        .to_owned();
    assert_eq!(
        rvc_spec_vectors::gloas_spec_kat::minimal::SPEC_TAG,
        tag,
        "island SPEC_TAG must match generated.lock"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let result = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(result.status.success(), "gen failed: {}", combined(&result));
    let src = fs::read_to_string(&gloas_out).expect("read gloas");
    let provenance = header_field(&src, "provenance-source");
    assert!(
        provenance.contains(&format!("ethereum/consensus-specs@{tag}")),
        "provenance-source must name SPEC_TAG {tag}: {provenance}"
    );
    assert!(
        src.contains(&format!("/// `minimal` Gloas island KATs at consensus-specs `{tag}`.")),
        "minimal preset header must name SPEC_TAG {tag}"
    );
    assert!(
        src.contains(&format!("/// `mainnet` Gloas island KATs at consensus-specs `{tag}`.")),
        "mainnet preset header must name SPEC_TAG {tag}"
    );
    let min_idx = src.find("pub mod minimal").expect("minimal");
    let main_idx = src.find("pub mod mainnet").expect("mainnet");
    let min_tag = module_spec_tag(&src[min_idx..main_idx]).expect("minimal SPEC_TAG");
    let main_tag = module_spec_tag(&src[main_idx..]).expect("mainnet SPEC_TAG");
    assert_eq!(min_tag, tag, "minimal preset SPEC_TAG const");
    assert_eq!(main_tag, tag, "mainnet preset SPEC_TAG const");
}

#[test]
fn test_gloas_spec_kat_sync_aggregate_roots_differ_in_generated_source() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let result = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(result.status.success(), "gen failed: {}", combined(&result));
    let src = fs::read_to_string(&gloas_out).expect("read gloas");
    let min_idx = src.find("pub mod minimal").expect("minimal");
    let main_idx = src.find("pub mod mainnet").expect("mainnet");
    let min_mod = &src[min_idx..main_idx];
    let main_mod = &src[main_idx..];
    fn module_root(mod_src: &str) -> Option<&str> {
        let needle = "pub const SPEC_GLOAS_SYNC_AGGREGATE_ROOT";
        let at = mod_src.find(needle)?;
        for line in mod_src[at..].lines().take(4) {
            let t = line.trim().trim_end_matches(';').trim_matches('"');
            if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(t);
            }
        }
        None
    }
    let min_root = module_root(min_mod).expect("minimal SyncAggregate root hex");
    let main_root = module_root(main_mod).expect("mainnet SyncAggregate root hex");
    assert_ne!(min_root, main_root, "fixture SyncAggregate roots must differ");
}

#[test]
fn test_gloas_spec_kat_checked_in_regeneration_is_noop_when_archives_present() {
    let tag = {
        let lock = fs::read_to_string(crate_dir().join("../../../testing/generated.lock"))
            .expect("generated.lock");
        lock.lines()
            .find_map(|l| l.strip_prefix("SPEC_TAG=").map(str::trim))
            .expect("SPEC_TAG")
            .to_owned()
    };
    let archives = crate_dir().join("../../../target/spec-vectors/consensus-specs").join(&tag);
    let minimal = archives.join("minimal.tar.gz");
    let mainnet = archives.join("mainnet.tar.gz");
    if !minimal.is_file() || !mainnet.is_file() {
        eprintln!("skipping: gloas archives missing at {}", archives.display());
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let checked = crate_dir().join("src/gloas_spec_kat.rs");
    fs::copy(&checked, &gloas_out).unwrap_or_else(|e| panic!("copy {}: {e}", checked.display()));
    let before = fs::read(&gloas_out).expect("read copy");
    let result = run_gen(&p3_fixtures(), &out, &archives);
    assert!(result.status.success(), "regen failed: {}", combined(&result));
    let after = fs::read(&gloas_out).expect("read regenerated");
    assert_eq!(
        before, after,
        "regeneration must be a no-op (checked-in src/gloas_spec_kat.rs is stale); run `make spec-kat`"
    );
}

#[test]
fn test_gloas_spec_kat_refuses_to_drop_previously_emitted_root_names() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let gloas_out = island_out(&out);
    let first = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(first.status.success(), "first gen failed: {}", combined(&first));
    let mut src = fs::read_to_string(&gloas_out).expect("read gloas");
    src.push_str("\npub const SPEC_GLOAS_MUST_NOT_DISAPPEAR_ROOT: &str =\n    \"0000000000000000000000000000000000000000000000000000000000000000\";\n");
    fs::write(&gloas_out, src).expect("inject extra root name");
    let second = run_gen(&p3_fixtures(), &out, &gloas_fixtures());
    assert!(!second.status.success(), "dropping a previously emitted name must fail");
    let log = combined(&second);
    assert!(
        log.contains("SPEC_GLOAS_MUST_NOT_DISAPPEAR_ROOT"),
        "error must name the dropped constant: {log}"
    );
}

/// A pull-request fetch can leave `mainnet.tar.gz` absent under
/// `target/spec-vectors/consensus-specs/<SPEC_TAG>`. Omitting `--gloas-vectors`
/// must still regenerate the P3/P4 output. Island KATs stay off unless that flag is passed.
#[test]
fn test_minimal_only_preset_cache_without_gloas_vectors_succeeds() {
    let tag = {
        let lock = fs::read_to_string(crate_dir().join("../../../testing/generated.lock"))
            .expect("generated.lock");
        lock.lines()
            .find_map(|l| l.strip_prefix("SPEC_TAG=").map(str::trim))
            .expect("SPEC_TAG")
            .to_owned()
    };
    let vectors = crate_dir().join("../../../target/spec-vectors/consensus-specs");
    let cache = vectors.join(&tag);
    let minimal = cache.join("minimal.tar.gz");
    let mainnet_present = cache.join("mainnet.tar.gz").is_file();
    let guard = PresetCacheGuard::minimal_only_if_mainnet_absent(
        &vectors,
        &cache,
        &minimal,
        mainnet_present,
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("spec_kat.rs");
    let output = Command::new(gen_bin())
        .arg("--vectors")
        .arg(p3_fixtures())
        .arg("--out")
        .arg(&out)
        .output()
        .expect("spawn");
    drop(guard);
    assert!(output.status.success(), "regen failed: {}", combined(&output));
    assert!(out.is_file(), "P3 spec_kat.rs must be written");
    assert!(
        !island_out(&out).exists(),
        "omitting --gloas-vectors must not write gloas_spec_kat.rs"
    );
}

#[test]
fn test_preset_cache_guard_removes_a_spec_vectors_root_it_created() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("spec-vectors");
    let vectors = root.join("consensus-specs");
    let cache = vectors.join("v1.7.0-beta.4");
    let minimal = cache.join("minimal.tar.gz");
    assert!(!root.exists(), "the spec-vectors root must start absent");
    let guard = PresetCacheGuard::minimal_only_if_mainnet_absent(&vectors, &cache, &minimal, false);
    assert!(minimal.is_file(), "the guard must install minimal.tar.gz");
    assert!(root.is_dir(), "create_dir_all must create the spec-vectors root");
    drop(guard);
    assert!(
        !root.exists(),
        "PresetCacheGuard must remove target/spec-vectors when it created that directory"
    );
}

/// Installs a CI-shaped cache (`minimal.tar.gz` only) when `mainnet.tar.gz` is
/// absent, and removes only the files and directories this test created.
/// `create_dir_all` also creates `target/spec-vectors` when that root is
/// absent. Drop removes that root too, so an empty directory is not left
/// for the Rust build cache to save.
struct PresetCacheGuard {
    root: PathBuf,
    vectors: PathBuf,
    cache: PathBuf,
    created_root: bool,
    created_vectors: bool,
    created_cache: bool,
    created_minimal: bool,
}

impl PresetCacheGuard {
    fn minimal_only_if_mainnet_absent(
        vectors: &Path,
        cache: &Path,
        minimal: &Path,
        mainnet_present: bool,
    ) -> Self {
        let root = vectors
            .parent()
            .unwrap_or_else(|| panic!("consensus-specs cache has a parent: {}", vectors.display()))
            .to_path_buf();
        // Record absence before `create_dir_all`, which creates every parent.
        let created_root = !root.exists();
        let created_vectors = !vectors.exists();
        let created_cache = !cache.exists();
        let created_minimal = !mainnet_present && !minimal.is_file();
        if created_minimal {
            fs::create_dir_all(cache).unwrap_or_else(|e| panic!("create {}: {e}", cache.display()));
            fs::write(minimal, b"not a gzip archive")
                .unwrap_or_else(|e| panic!("write {}: {e}", minimal.display()));
        }
        Self {
            root,
            vectors: vectors.to_path_buf(),
            cache: cache.to_path_buf(),
            created_root,
            created_vectors,
            created_cache,
            created_minimal,
        }
    }
}

impl Drop for PresetCacheGuard {
    fn drop(&mut self) {
        if self.created_minimal {
            let _ = fs::remove_file(self.cache.join("minimal.tar.gz"));
        }
        if self.created_cache {
            let _ = fs::remove_dir(&self.cache);
        }
        if self.created_vectors {
            let _ = fs::remove_dir(&self.vectors);
        }
        if self.created_root {
            let _ = fs::remove_dir(&self.root);
        }
    }
}

#[test]
fn test_gloas_out_flag_is_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = tmp.path().join("p3.rs");
    let output = Command::new(gen_bin())
        .arg("--vectors")
        .arg(p3_fixtures())
        .arg("--out")
        .arg(&out)
        .arg("--gloas-out")
        .arg(tmp.path().join("ignored.rs"))
        .output()
        .expect("spawn");
    assert!(!output.status.success(), "--gloas-out must be rejected");
    let log = combined(&output);
    assert!(log.contains("unexpected argument: --gloas-out"), "{log}");
}
