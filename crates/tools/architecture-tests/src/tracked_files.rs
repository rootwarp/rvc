//! Reads of tracked repository files for the architecture scans.
//!
//! A scan reads the files that `git ls-files` lists. A tracked symlink, a
//! symlink on disk, or a symlinked directory makes a plain read get a different
//! file than the tracked content. The functions here fail closed:
//!
//! - Each scan directory is a tracked tree. A tracked entry at the directory
//!   path itself (a symlink, a submodule or a file), or no tracked entry under
//!   it, is an error.
//! - Each tracked entry under a scan directory, of any name, is a regular file
//!   (mode `100644` or `100755`) at index stage 0. A symlink (also a directory
//!   symlink), a submodule, an unmerged entry, or a path that is not UTF-8 is an
//!   error.
//! - A read is of a regular file on disk whose real path is the repo root
//!   joined with the tracked path. A path that is not repo-relative is an
//!   error before the join.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A tracked regular file at index stage 0. Only [`tracked_files`],
/// [`tracked_file`] and [`tracked_repo`] make one, so a scan cannot read a path that the index did
/// not approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedFile {
    root: PathBuf,
    path: String,
}

impl TrackedFile {
    /// The repo-relative path, as `git ls-files` gives it.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The file content. The file on disk is a regular file and its real path
    /// is the repo root joined with [`TrackedFile::path`].
    pub fn read(&self) -> Result<String, String> {
        let rel = self.path.as_str();
        repo_rel(rel)?;
        let path = self.root.join(rel);
        let on_disk = std::fs::symlink_metadata(&path).map_err(|err| format!("{rel}: {err}"))?;
        if !on_disk.file_type().is_file() {
            return Err(format!("{rel}: not a tracked regular file"));
        }
        let real = path.canonicalize().map_err(|err| format!("{rel}: {err}"))?;
        let base = self.root.canonicalize().map_err(|err| format!("{rel}: {err}"))?;
        if real != base.join(rel) {
            return Err(format!("{rel}: does not resolve to its tracked path"));
        }
        std::fs::read_to_string(real).map_err(|err| format!("{rel}: {err}"))
    }
}

/// The variables that select a repository, an index or repository config
/// (`git rev-parse --local-env-vars`). A git hook exports some of them, for
/// example `GIT_INDEX_FILE` on a partial commit.
const GIT_LOCAL_ENV_VARS: [&str; 15] = [
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
];

/// `git` in `root`, without the variables that select a repository, an index
/// or repository config (`git rev-parse --local-env-vars`, for example
/// `GIT_DIR` and `GIT_INDEX_FILE`), so git finds the repository and the index
/// from `root` only.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::{git_command, workspace_root};
///
/// let out = git_command(&workspace_root()).args(["rev-parse", "--git-dir"]).output().unwrap();
/// assert!(out.status.success());
/// ```
pub fn git_command(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.current_dir(root);
    for name in GIT_LOCAL_ENV_VARS {
        command.env_remove(name);
    }
    command
}

/// One `git ls-files -s` entry.
struct IndexEntry {
    mode: String,
    stage: String,
    path: String,
}

impl IndexEntry {
    /// A regular-file mode at index stage 0.
    fn check_regular(&self) -> Result<(), String> {
        let (path, mode, stage) = (&self.path, &self.mode, &self.stage);
        if !matches!(mode.as_str(), "100644" | "100755") {
            return Err(format!("{path}: not a tracked regular file (mode {mode})"));
        }
        if stage != "0" {
            return Err(format!("{path}: unmerged index entry (stage {stage})"));
        }
        Ok(())
    }
}

/// The index entries at `path` and under it (`:(literal)<path>`), or every
/// index entry when `path` is `None`.
fn ls_files(root: &Path, label: &str, path: Option<&str>) -> Result<Vec<IndexEntry>, String> {
    let mut command = git_command(root);
    command.args(["-c", "core.quotePath=false", "ls-files", "-z", "-s"]);
    if let Some(path) = path {
        command.args(["--", &format!(":(literal){path}")]);
    }
    let output = command.output().map_err(|err| format!("{label}: git ls-files: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "{label}: git ls-files failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let mut entries = Vec::new();
    for entry in output.stdout.split(|b| *b == 0).filter(|entry| !entry.is_empty()) {
        let tab = entry.iter().position(|b| *b == b'\t').ok_or_else(|| {
            format!("{label}: git ls-files -s: no tab in entry: {}", String::from_utf8_lossy(entry))
        })?;
        let (meta, raw) = (&entry[..tab], &entry[tab + 1..]);
        let path = String::from_utf8(raw.to_vec())
            .map_err(|_| format!("non-utf8 {label} path: {}", String::from_utf8_lossy(raw)))?;
        let meta = String::from_utf8_lossy(meta);
        let fields: Vec<&str> = meta.split(' ').collect();
        let [mode, _, stage] = fields.as_slice() else {
            return Err(format!("{path}: unrecognised git ls-files -s entry: {meta}"));
        };
        entries.push(IndexEntry { mode: mode.to_string(), stage: stage.to_string(), path });
    }
    Ok(entries)
}

/// Every tracked file under each directory of `dirs`, in index order.
///
/// `label` names the scan in an error. See the module documentation for the
/// checks.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::{tracked_files, workspace_root};
///
/// let files = tracked_files(&workspace_root(), "docs", &["docs"]).unwrap();
/// assert!(files.iter().any(|file| file.path() == "docs/forks.md"));
/// ```
pub fn tracked_files(root: &Path, label: &str, dirs: &[&str]) -> Result<Vec<TrackedFile>, String> {
    let mut files = Vec::new();
    for dir in dirs {
        repo_rel(dir)?;
        let entries = ls_files(root, label, Some(dir))?;
        let not_tree =
            |why: &str| format!("{label} scan directory {dir}: not a tracked tree ({why})");
        if let Some(entry) = entries.iter().find(|entry| entry.path == *dir) {
            return Err(not_tree(&format!("mode {}", entry.mode)));
        }
        if entries.is_empty() {
            return Err(not_tree("no tracked entry"));
        }
        for entry in entries {
            entry.check_regular()?;
            files.push(TrackedFile { root: root.to_path_buf(), path: entry.path });
        }
    }
    Ok(files)
}

/// Every tracked file of the repository at `root`, in index order, from one
/// `git ls-files` call. Each entry is a regular file at stage 0, as in
/// [`tracked_files`]: a symlink, a submodule or an unmerged entry anywhere in
/// the index is an error.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::{tracked_repo, workspace_root};
///
/// let files = tracked_repo(&workspace_root(), "repo").unwrap();
/// assert!(files.iter().any(|file| file.path() == "Cargo.toml"));
/// assert!(files.iter().any(|file| file.path() == "docs/forks.md"));
/// ```
pub fn tracked_repo(root: &Path, label: &str) -> Result<Vec<TrackedFile>, String> {
    let entries = ls_files(root, label, None)?;
    if entries.is_empty() {
        return Err(format!("{label}: no tracked entry"));
    }
    entries
        .into_iter()
        .map(|entry| {
            entry.check_regular()?;
            repo_rel(&entry.path)?;
            Ok(TrackedFile { root: root.to_path_buf(), path: entry.path })
        })
        .collect()
}

/// The tracked file at `rel`: one index entry at stage 0 with a regular-file
/// mode.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::{tracked_file, workspace_root};
///
/// let root = workspace_root();
/// assert_eq!(tracked_file(&root, "Cargo.toml").unwrap().path(), "Cargo.toml");
/// assert!(tracked_file(&root, "docs").is_err());
/// ```
pub fn tracked_file(root: &Path, rel: &str) -> Result<TrackedFile, String> {
    repo_rel(rel)?;
    let entries = ls_files(root, rel, Some(rel))?;
    if entries.is_empty() || entries.iter().any(|entry| entry.path != rel) {
        return Err(format!("{rel}: not a tracked regular file"));
    }
    for entry in &entries {
        entry.check_regular()?;
    }
    Ok(TrackedFile { root: root.to_path_buf(), path: rel.to_string() })
}

/// The content of the tracked file at `rel`. [`tracked_file`] checks the
/// index and [`TrackedFile::read`] checks the file on disk.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::{read_tracked_file, workspace_root};
///
/// let manifest = read_tracked_file(&workspace_root(), "Cargo.toml").unwrap();
/// assert!(manifest.contains("[workspace]"));
/// ```
pub fn read_tracked_file(root: &Path, rel: &str) -> Result<String, String> {
    tracked_file(root, rel)?.read()
}

/// A repo-relative path. Empty, absolute, `.`, and `..` are errors.
///
/// # Examples
///
/// ```
/// use rvc_architecture_tests::repo_rel;
///
/// assert!(repo_rel("crates/vc/rvc/src/lib.rs").is_ok());
/// assert!(repo_rel("../etc/passwd").is_err());
/// ```
pub fn repo_rel(path: &str) -> Result<(), String> {
    if path.is_empty()
        || Path::new(path).is_absolute()
        || path.split(['/', '\\']).any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("not repo-relative: {path}"));
    }
    Ok(())
}

/// A git repository in a temporary directory, for the scan fixtures. Drop
/// removes the directory.
#[derive(Debug)]
pub struct FixtureRepo {
    root: PathBuf,
}

impl FixtureRepo {
    /// A new repository that tracks `files` (repo-relative path, content).
    pub fn new(files: &[(&str, &str)]) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "arch-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("The fixture must create its root.");
        let repo = Self { root };
        repo.git(&["init", "-q"]);
        for (rel, content) in files {
            repo.write(rel, content);
        }
        repo.git(&["add", "-A"]);
        repo
    }

    /// The repository root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes `content` to `rel`. The index does not change.
    pub fn write(&self, rel: &str, content: &str) {
        let path = self.root.join(rel);
        let parent = path.parent().expect("A fixture path must have a parent.");
        std::fs::create_dir_all(parent).expect("The fixture must create the parent.");
        std::fs::write(path, content).expect("The fixture must write the file.");
    }

    /// Makes `rel` a symlink to `target`. The index does not change.
    pub fn symlink(&self, target: &Path, rel: &str) {
        let path = self.root.join(rel);
        let parent = path.parent().expect("A fixture path must have a parent.");
        std::fs::create_dir_all(parent).expect("The fixture must create the parent.");
        std::os::unix::fs::symlink(target, path).expect("The fixture must make the symlink.");
    }

    /// Runs git in the repository and returns its stdout. A failure panics.
    pub fn git(&self, args: &[&str]) -> String {
        let output =
            git_command(&self.root).args(args).output().expect("The fixture must run git.");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("git output must be UTF-8.")
    }

    /// Stages every change in the work tree.
    pub fn add_all(&self) {
        self.git(&["add", "-A"]);
    }

    /// Replaces the index entries of `rel` with one entry at `stage`.
    pub fn stage_only(&self, rel: &str, stage: u8) {
        let sha = self.git(&["hash-object", "-w", "--", rel]);
        let sha = sha.trim();
        self.git(&["update-index", "--force-remove", "--", rel]);
        let info = self.root.join(".git/fixture-index-info");
        std::fs::write(&info, format!("100644 {sha} {stage}\t{rel}\n"))
            .expect("The fixture must write the index info.");
        let stdin = std::fs::File::open(&info).expect("The fixture must open the index info.");
        let output = git_command(&self.root)
            .args(["update-index", "--index-info"])
            .stdin(stdin)
            .output()
            .expect("The fixture must run git update-index.");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
}

impl Drop for FixtureRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECOY: &str = "decoy\n";

    fn paths(files: &[TrackedFile]) -> Vec<&str> {
        files.iter().map(TrackedFile::path).collect()
    }

    fn mode_of(repo: &FixtureRepo, rel: &str) -> String {
        repo.git(&["ls-files", "-s", "--", rel])
    }

    /// Set only in the child run of
    /// [`git_ignores_a_repository_selected_by_the_environment`].
    const CHILD_ROOT: &str = "ARCH_FIXTURE_CHILD_ROOT";

    /// The child run: the decoy variables are in its environment from the start.
    #[test]
    fn child_reads_the_real_index() {
        let Some(root) = std::env::var_os(CHILD_ROOT) else {
            return;
        };
        let files = tracked_files(Path::new(&root), "fixture", &["a"]).unwrap();
        assert_eq!(paths(&files), ["a/real.rs"]);
        assert_eq!(read_tracked_file(Path::new(&root), "a/real.rs").unwrap(), "1\n");
        let fresh = FixtureRepo::new(&[("b/new.rs", "2\n")]);
        fresh.stage_only("b/new.rs", 2);
        let err = tracked_files(fresh.root(), "fixture", &["b"]).unwrap_err();
        assert!(err.contains("b/new.rs") && err.contains("unmerged"), "{err}");
    }

    #[test]
    fn git_ignores_a_repository_selected_by_the_environment() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let decoy = FixtureRepo::new(&[("a/decoy.rs", DECOY)]);
        let git_dir = decoy.root().join(".git");
        let index = git_dir.join("index");
        let before = std::fs::read(&index).unwrap();
        let cases: [&[(&str, &Path)]; 3] = [
            &[("GIT_INDEX_FILE", &index)],
            &[("GIT_DIR", &git_dir), ("GIT_WORK_TREE", decoy.root())],
            &[("GIT_DIR", &git_dir), ("GIT_WORK_TREE", decoy.root()), ("GIT_INDEX_FILE", &index)],
        ];
        for vars in cases {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", "tracked_files::tests::child_reads_the_real_index"])
                .args(["--nocapture", "--test-threads=1"])
                .env(CHILD_ROOT, repo.root());
            for (name, value) in vars {
                child.env(name, value);
            }
            let out = child.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{vars:?}\n{stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(std::fs::read(&index).unwrap(), before, "{vars:?}: the decoy index changed");
        }
    }

    #[test]
    fn tracked_files_lists_regular_and_executable_files_under_each_dir() {
        let repo = FixtureRepo::new(&[
            ("a/one.rs", "1\n"),
            ("a/sub/two.md", "2\n"),
            ("a-sibling/three.rs", "3\n"),
            ("b/four.rs", "4\n"),
        ]);
        repo.git(&["update-index", "--chmod=+x", "--", "a/one.rs"]);
        assert!(mode_of(&repo, "a/one.rs").starts_with("100755 "));
        let files = tracked_files(repo.root(), "fixture", &["a", "b"]).unwrap();
        assert_eq!(paths(&files), ["a/one.rs", "a/sub/two.md", "b/four.rs"]);
        assert_eq!(files[0].read().unwrap(), "1\n");
    }

    #[test]
    fn tracked_repo_lists_every_file_and_refuses_a_symlink() {
        let repo =
            FixtureRepo::new(&[("top.rs", "0\n"), ("a/one.rs", "1\n"), ("b/c/two.md", "2\n")]);
        let files = tracked_repo(repo.root(), "fixture").unwrap();
        assert_eq!(paths(&files), ["a/one.rs", "b/c/two.md", "top.rs"]);
        assert_eq!(files[2].read().unwrap(), "0\n");
        repo.symlink(Path::new("top.rs"), "d/link.rs");
        repo.add_all();
        let err = tracked_repo(repo.root(), "fixture").unwrap_err();
        assert!(err.contains("d/link.rs") && err.contains("120000"), "{err}");
    }

    #[test]
    fn tracked_files_reads_non_ascii_and_quoted_paths() {
        let cafe = "a/café.rs";
        let messy = "a/q\"b\\c\td.rs";
        let repo = FixtureRepo::new(&[(cafe, "1\n"), (messy, "2\n")]);
        let files = tracked_files(repo.root(), "fixture", &["a"]).unwrap();
        let mut got = paths(&files);
        got.sort_unstable();
        let mut want = [cafe, messy];
        want.sort_unstable();
        assert_eq!(got, want);
    }

    #[test]
    fn tracked_files_refuses_a_tracked_symlink() {
        let outside = FixtureRepo::new(&[("decoy.rs", DECOY)]);
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        repo.symlink(&outside.root().join("decoy.rs"), "a/link.rs");
        repo.add_all();
        assert!(mode_of(&repo, "a/link.rs").starts_with("120000 "));
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a/link.rs") && err.contains("not a tracked regular file"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_tracked_directory_symlink_of_any_name() {
        let repo = FixtureRepo::new(&[("a/lib.rs", "mod hidden;\n"), ("x/hidden/mod.rs", DECOY)]);
        repo.symlink(Path::new("../x/hidden"), "a/hidden");
        repo.add_all();
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a/hidden") && err.contains("not a tracked regular file"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_submodule_under_a_scan_dir() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let sha = repo.git(&["hash-object", "-w", "--", "a/real.rs"]);
        repo.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},a/sub", sha.trim()),
        ]);
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a/sub") && err.contains("not a tracked regular file"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_an_unmerged_entry() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        repo.stage_only("a/real.rs", 2);
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a/real.rs") && err.contains("unmerged"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_scan_dir_that_is_a_tracked_symlink() {
        let repo = FixtureRepo::new(&[("x/decoy.rs", DECOY)]);
        repo.symlink(Path::new("x"), "a");
        repo.add_all();
        assert!(mode_of(&repo, "a").starts_with("120000 "));
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("fixture") && err.contains("a: not a tracked tree"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_scan_dir_that_is_a_submodule() {
        let repo = FixtureRepo::new(&[("x/real.rs", "1\n")]);
        let sha = repo.git(&["hash-object", "-w", "--", "x/real.rs"]);
        repo.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{},a", sha.trim())]);
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a: not a tracked tree"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_scan_dir_that_is_a_tracked_file() {
        let repo = FixtureRepo::new(&[("a", "not a tree\n")]);
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(err.contains("a: not a tracked tree"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_scan_dir_without_tracked_entries() {
        let repo = FixtureRepo::new(&[("b/real.rs", "1\n")]);
        repo.write("a/untracked.rs", "1\n");
        let err = tracked_files(repo.root(), "fixture", &["b", "a"]).unwrap_err();
        assert!(err.contains("a: not a tracked tree"), "{err}");
    }

    #[test]
    fn tracked_files_refuses_a_scan_dir_that_is_not_repo_relative() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        for dir in ["", "/a", "a/", "./a", "a/../a"] {
            let err = tracked_files(repo.root(), "fixture", &[dir]).unwrap_err();
            assert!(err.contains("not repo-relative"), "{dir:?}: {err}");
        }
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "APFS rejects a file name that is not UTF-8")]
    fn tracked_files_names_a_non_utf8_path() {
        use std::os::unix::ffi::OsStringExt;
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let mut name = b"bad".to_vec();
        name.push(0xff);
        name.extend(b".rs");
        let path = repo.root().join("a").join(std::ffi::OsString::from_vec(name));
        std::fs::write(path, "1\n").unwrap();
        repo.add_all();
        let err = tracked_files(repo.root(), "fixture", &["a"]).unwrap_err();
        assert!(
            err.contains("non-utf8") && err.contains("fixture") && err.contains("bad"),
            "{err}"
        );
    }

    #[test]
    fn read_refuses_a_symlink_on_disk_at_a_tracked_regular_path() {
        let outside = FixtureRepo::new(&[("decoy.rs", DECOY)]);
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let files = tracked_files(repo.root(), "fixture", &["a"]).unwrap();
        std::fs::remove_file(repo.root().join("a/real.rs")).unwrap();
        repo.symlink(&outside.root().join("decoy.rs"), "a/real.rs");
        let err = files[0].read().unwrap_err();
        assert!(err.contains("a/real.rs") && err.contains("not a tracked regular file"), "{err}");
    }

    #[test]
    fn read_refuses_a_directory_at_a_tracked_regular_path() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let file = tracked_file(repo.root(), "a/real.rs").unwrap();
        std::fs::remove_file(repo.root().join("a/real.rs")).unwrap();
        std::fs::create_dir(repo.root().join("a/real.rs")).unwrap();
        let err = file.read().unwrap_err();
        assert!(err.contains("a/real.rs") && err.contains("not a tracked regular file"), "{err}");
    }

    #[test]
    fn read_refuses_a_file_under_a_redirected_directory() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let outside = FixtureRepo::new(&[("a/real.rs", DECOY)]);
        let files = tracked_files(repo.root(), "fixture", &["a"]).unwrap();
        std::fs::remove_dir_all(repo.root().join("a")).unwrap();
        repo.symlink(&outside.root().join("a"), "a");
        let err = files[0].read().unwrap_err();
        assert!(err.contains("a/real.rs") && err.contains("does not resolve to its tracked path"));
    }

    #[test]
    fn read_refuses_a_path_that_is_not_repo_relative() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        let outside = FixtureRepo::new(&[("decoy.rs", DECOY)]);
        let absolute = outside.root().canonicalize().unwrap().join("decoy.rs");
        let name = outside.root().file_name().unwrap().to_str().unwrap();
        for path in [absolute.to_str().unwrap().to_string(), format!("../{name}/decoy.rs")] {
            let file = TrackedFile { root: repo.root().to_path_buf(), path };
            let err = file.read().unwrap_err();
            assert!(err.contains("not repo-relative"), "{err}");
        }
    }

    #[test]
    fn read_tracked_file_reads_a_tracked_regular_file() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        assert_eq!(read_tracked_file(repo.root(), "a/real.rs").unwrap(), "1\n");
    }

    #[test]
    fn read_tracked_file_refuses_an_untracked_file_or_a_directory() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        repo.write("a/untracked.rs", "1\n");
        for rel in ["a/untracked.rs", "a"] {
            let err = read_tracked_file(repo.root(), rel).unwrap_err();
            assert!(err.contains(rel) && err.contains("not a tracked regular file"), "{err}");
        }
    }

    #[test]
    fn read_tracked_file_refuses_a_tracked_symlink() {
        let outside = FixtureRepo::new(&[("decoy.md", DECOY)]);
        let repo = FixtureRepo::new(&[("plan/real.md", "1\n")]);
        repo.symlink(&outside.root().join("decoy.md"), "plan/census.md");
        repo.add_all();
        let err = read_tracked_file(repo.root(), "plan/census.md").unwrap_err();
        assert!(err.contains("plan/census.md") && err.contains("not a tracked regular file"));
    }

    #[test]
    fn read_tracked_file_requires_index_stage_zero() {
        for stage in [1, 2, 3] {
            let repo = FixtureRepo::new(&[("plan/census.md", "1\n")]);
            repo.stage_only("plan/census.md", stage);
            let staged = mode_of(&repo, "plan/census.md");
            assert!(staged.ends_with(&format!(" {stage}\tplan/census.md\n")), "{staged}");
            let err = read_tracked_file(repo.root(), "plan/census.md").unwrap_err();
            assert!(err.contains("plan/census.md") && err.contains("unmerged"), "{err}");
        }
    }

    #[test]
    fn read_tracked_file_refuses_a_path_that_is_not_repo_relative() {
        let repo = FixtureRepo::new(&[("a/real.rs", "1\n")]);
        for rel in ["", "/etc/hosts", "../a/real.rs", "a/./real.rs", "a//real.rs"] {
            let err = read_tracked_file(repo.root(), rel).unwrap_err();
            assert!(err.contains("not repo-relative"), "{rel:?}: {err}");
        }
    }
}
