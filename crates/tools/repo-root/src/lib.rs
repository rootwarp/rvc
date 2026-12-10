//! Find the workspace root from a directory inside the repository.
//!
//! A chain of `.parent()` calls breaks when a crate moves one directory deeper.
//! [`workspace_root_from`] walks up until a `Cargo.toml` contains a `[workspace]` table.

use std::path::{Path, PathBuf};

/// Directory of the workspace `Cargo.toml` at or above `start`.
///
/// `start` may be a directory or a file. A member manifest does not stop the walk.
/// A line that is exactly `[workspace]` counts. A comment and `[workspace.package]` do not.
///
/// # Errors
///
/// Returns an error when no directory at or above `start` has a workspace manifest.
///
/// # Examples
///
/// ```
/// use std::path::Path;
///
/// let root = repo_root::workspace_root_from(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap();
/// assert!(root.join("Cargo.toml").is_file());
/// ```
pub fn workspace_root_from(start: &Path) -> Result<PathBuf, String> {
    let mut dir = if start.is_file() {
        start.parent().ok_or_else(|| format!("{} has no parent", start.display()))?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file() && manifest_is_workspace(&manifest)? {
            return Ok(dir);
        }
        if !dir.pop() {
            return Err(format!("no workspace Cargo.toml above {}", start.display()));
        }
    }
}

fn manifest_is_workspace(path: &Path) -> Result<bool, String> {
    let text =
        std::fs::read_to_string(path).map_err(|err| format!("read {}: {err}", path.display()))?;
    Ok(text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#') && trimmed == "[workspace]"
    }))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::workspace_root_from;

    fn write(path: impl AsRef<Path>, text: &str) {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, text).unwrap();
    }

    #[test]
    fn finds_the_workspace_root_from_a_nested_crate() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n");
        let nested = root.join("crates/vc/demo");
        write(nested.join("Cargo.toml"), "[package]\nname = \"demo\"\n");

        let found = workspace_root_from(&nested).unwrap();
        assert_eq!(found, root);
    }

    #[test]
    fn skips_a_comment_that_names_the_workspace_table() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n");
        let nested = root.join("crates/tools/demo");
        write(nested.join("Cargo.toml"), "# [workspace]\n[package]\nname = \"demo\"\n");

        let found = workspace_root_from(&nested).unwrap();
        assert_eq!(found, root);
    }

    #[test]
    fn does_not_stop_at_a_workspace_package_table() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n");
        let nested = root.join("crates/bn/demo");
        write(
            nested.join("Cargo.toml"),
            "[package]\nname = \"demo\"\n\n[workspace.package]\nversion = \"0.1.0\"\n",
        );

        let found = workspace_root_from(&nested).unwrap();
        assert_eq!(found, root);
    }

    #[test]
    fn accepts_the_start_directory_when_it_holds_the_workspace_table() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[workspace]\n");

        let found = workspace_root_from(root).unwrap();
        assert_eq!(found, root);
    }

    #[test]
    fn walks_from_the_parent_of_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[workspace]\n");
        let file = root.join("crates/vc/demo/src/lib.rs");
        write(&file, "fn demo() {}\n");

        let found = workspace_root_from(&file).unwrap();
        assert_eq!(found, root);
    }

    #[test]
    fn rejects_a_tree_with_no_workspace_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root.join("Cargo.toml"), "[package]\nname = \"leaf\"\n");

        let err = workspace_root_from(root).unwrap_err();
        assert!(err.contains("workspace"), "{err}");
        assert!(err.contains(root.to_str().unwrap()), "{err}");
    }
}
