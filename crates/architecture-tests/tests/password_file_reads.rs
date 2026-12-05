//! #1195: `rvc-keygen`, `rvc-signer`, `rvc` and the keymanager API read a
//! password file or the API token file only through
//! `crypto::read_password_file`, which keeps each copy of the secret in a
//! `Zeroizing` buffer. `crates/crypto/tests/password_file_zeroize.rs` shows
//! that this read leaves no plain copy in freed memory.
//!
//! The scan walks the module tree of each crate in `SCANNED_CRATES` and
//! `SECRET_READER_CRATES` from its root file and parses each file. A `#[cfg(test)]` module, impl or function,
//! and a `#[test]` function, is test code and is skipped. In the other code:
//!
//! - Each function in `PASSWORD_READERS` calls a function named
//!   `read_password_file` and makes no direct file read.
//! - In the crates of `SCANNED_CRATES`, each other direct file read is in
//!   `OTHER_FILE_READS`, with the file that
//!   it reads. A direct file read is a call of `fs::read`,
//!   `fs::read_to_string`, `fs::read_to_end`, `File::open` or `BufReader::new`,
//!   or a `.read_to_string()`, `.read_to_end()` or
//!   `.read_line()` method call. Each entry of the list must still match a read.
//!   A one-segment call is a direct read when it is `read_to_string(..)` or
//!   `read_to_end(..)`, or when a `use` of the file imports it from an `fs`
//!   module (also with `as` or a glob), for example `use std::fs::read;`.
//!
//! Known gaps: a read in the tokens of a macro, a read through a helper in
//! another crate (for example `Keystore::from_file`), and a read through a
//! function value (for example `let f = std::fs::read; f(path)`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{
    Attribute, ExprCall, ExprMethodCall, ImplItemFn, ItemFn, ItemImpl, ItemMod, ItemUse, Meta,
    UseTree,
};

/// The root file of each crate whose direct file reads are all listed.
const SCANNED_CRATES: &[&str] = &[
    "bin/rvc-keygen/src/main.rs",
    "bin/rvc-signer/src/main.rs",
    "crates/signer-server/src/lib.rs",
];

/// The root file of each other crate that reads a password or token file.
/// Only its `PASSWORD_READERS` are checked.
const SECRET_READER_CRATES: &[&str] =
    &["crates/keymanager-api/src/lib.rs", "crates/rvc/src/lib.rs"];

/// (file, function) of each password-file read.
const PASSWORD_READERS: &[(&str, &str)] = &[
    ("bin/rvc-keygen/src/password.rs", "read_password_text"),
    ("bin/rvc-signer/src/main.rs", "run_split_key"),
    ("crates/signer-server/src/config.rs", "load_serve_password"),
    ("crates/signer-server/src/config.rs", "read_password_file"),
    ("crates/rvc/src/config/types.rs", "read_password_file"),
    ("crates/keymanager-api/src/auth.rs", "read_token_file"),
];

/// (file, function, what it reads) of each direct file read that does not
/// read a password.
const OTHER_FILE_READS: &[(&str, &str, &str)] = &[
    ("crates/signer-server/src/audit/cn.rs", "load_from_path", "the client CN allow-list"),
    ("crates/signer-server/src/config.rs", "load_config", "the TOML config file"),
    ("crates/signer-server/src/dvt/allow_list.rs", "load_from_path", "the DVT peer allow-list"),
    ("crates/signer-server/src/dvt/types.rs", "load_shares", "share-meta.json"),
    ("crates/signer-server/src/tls_io.rs", "read_tls_file", "a TLS certificate or key"),
];

const READ_METHODS: &[&str] = &["read_to_string", "read_to_end", "read_line"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the workspace root is two levels above the crate")
        .to_path_buf()
}

fn is_test_code(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        let is_cfg_test = a.path().is_ident("cfg")
            && matches!(&a.meta, Meta::List(list) if list.tokens.to_string() == "test");
        let is_test_fn = a.path().segments.last().is_some_and(|s| s.ident == "test");
        is_cfg_test || is_test_fn
    })
}

const FS_READ_FNS: &[&str] = &["read", "read_to_string", "read_to_end"];

/// The local names of the `fs` read functions that the `use` items of a file
/// import.
#[derive(Default)]
struct FsReadImports(BTreeSet<String>);

impl FsReadImports {
    fn add(&mut self, tree: &UseTree, in_fs: bool) {
        match tree {
            UseTree::Path(path) => self.add(&path.tree, in_fs || path.ident == "fs"),
            UseTree::Name(name)
                if in_fs && FS_READ_FNS.contains(&name.ident.to_string().as_str()) =>
            {
                self.0.insert(name.ident.to_string());
            }
            UseTree::Rename(rename)
                if in_fs && FS_READ_FNS.contains(&rename.ident.to_string().as_str()) =>
            {
                self.0.insert(rename.rename.to_string());
            }
            UseTree::Glob(_) if in_fs => self.0.extend(FS_READ_FNS.iter().map(|f| f.to_string())),
            UseTree::Group(group) => group.items.iter().for_each(|item| self.add(item, in_fs)),
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for FsReadImports {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        self.add(&node.tree, false);
    }
}

fn is_direct_read(segments: &[String], fs_imports: &BTreeSet<String>) -> bool {
    if let [only] = segments {
        return matches!(only.as_str(), "read_to_string" | "read_to_end")
            || fs_imports.contains(only);
    }
    let [.., before, last] = segments else {
        return false;
    };
    let fs_read = matches!(last.as_str(), "read" | "read_to_string" | "read_to_end")
        && segments.iter().any(|s| s == "fs");
    fs_read || (before == "File" && last == "open") || (before == "BufReader" && last == "new")
}

#[derive(Default)]
struct Scan {
    file: String,
    functions: Vec<String>,
    modules: Vec<String>,
    /// The `fs` read functions that the `use` items of `file` import.
    fs_imports: BTreeSet<String>,
    /// (file, function) -> the direct reads in it.
    reads: BTreeMap<(String, String), Vec<String>>,
    /// (file, function) that call `read_password_file`.
    password_file_calls: BTreeSet<(String, String)>,
}

impl Scan {
    /// Collects the `fs` imports of the file first, so that a `use` after a
    /// call also counts.
    fn scan_file(&mut self, ast: &syn::File) {
        let mut imports = FsReadImports::default();
        imports.visit_file(ast);
        self.fs_imports = imports.0;
        self.visit_file(ast);
    }

    fn site(&self) -> (String, String) {
        let function = self.functions.last().cloned().unwrap_or_else(|| "<module>".to_string());
        (self.file.clone(), function)
    }

    fn visit_function(&mut self, name: String, visit_body: impl FnOnce(&mut Self)) {
        self.functions.push(name);
        visit_body(self);
        self.functions.pop();
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if is_test_code(&node.attrs) {
            return;
        }
        if node.content.is_none() {
            self.modules.push(node.ident.to_string());
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !is_test_code(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !is_test_code(&node.attrs) {
            self.visit_function(node.sig.ident.to_string(), |s| visit::visit_item_fn(s, node));
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if !is_test_code(&node.attrs) {
            self.visit_function(node.sig.ident.to_string(), |s| visit::visit_impl_item_fn(s, node));
        }
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            let segments: Vec<String> =
                path.path.segments.iter().map(|s| s.ident.to_string()).collect();
            if is_direct_read(&segments, &self.fs_imports) {
                self.reads.entry(self.site()).or_default().push(segments.join("::"));
            }
            if segments.last().is_some_and(|s| s == "read_password_file") {
                self.password_file_calls.insert(self.site());
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        if READ_METHODS.contains(&method.as_str()) {
            self.reads.entry(self.site()).or_default().push(format!(".{method}()"));
        }
        visit::visit_expr_method_call(self, node);
    }
}

/// The file of `mod name;` declared in `parent`.
fn module_file(parent: &Path, name: &str) -> PathBuf {
    let stem = parent.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
    let dir = parent.parent().expect("a source file has a directory");
    let dir =
        if matches!(stem, "main" | "lib" | "mod") { dir.to_path_buf() } else { dir.join(stem) };
    let flat = dir.join(format!("{name}.rs"));
    if flat.is_file() {
        flat
    } else {
        dir.join(name).join("mod.rs")
    }
}

/// Scans the production code of each crate in `SCANNED_CRATES` and
/// `SECRET_READER_CRATES`.
fn scan_crates(root: &Path) -> (Scan, usize) {
    let mut scan = Scan::default();
    let mut files = 0;
    let mut pending: Vec<PathBuf> =
        SCANNED_CRATES.iter().chain(SECRET_READER_CRATES).map(|f| root.join(f)).collect();
    while let Some(path) = pending.pop() {
        let src = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let ast = syn::parse_file(&src).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        scan.file = path
            .strip_prefix(root)
            .expect("a scanned file is in the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        scan.scan_file(&ast);
        pending.extend(scan.modules.drain(..).map(|name| module_file(&path, &name)));
        files += 1;
    }
    (scan, files)
}

#[test]
fn test_password_files_are_read_only_through_read_password_file() {
    let (scan, files) = scan_crates(&workspace_root());
    assert!(files > 100, "scanned only {files} files; the module walk likely broke");

    let mut findings = Vec::new();
    for &(file, function) in PASSWORD_READERS {
        let site = (file.to_string(), function.to_string());
        if !scan.password_file_calls.contains(&site) {
            findings.push(format!("{file} `{function}` does not call read_password_file"));
        }
        if let Some(reads) = scan.reads.get(&site) {
            findings.push(format!("{file} `{function}` reads a password file directly: {reads:?}"));
        }
    }
    let listed: BTreeSet<(String, String)> =
        OTHER_FILE_READS.iter().map(|&(f, func, _)| (f.to_string(), func.to_string())).collect();
    let password_readers: BTreeSet<(String, String)> =
        PASSWORD_READERS.iter().map(|&(f, func)| (f.to_string(), func.to_string())).collect();
    let listed_crate = |file: &str| {
        SCANNED_CRATES.iter().any(|root| {
            Path::new(file)
                .starts_with(Path::new(root).parent().expect("a root file has a directory"))
        })
    };
    for ((file, function), reads) in &scan.reads {
        let site = (file.clone(), function.clone());
        if listed_crate(file) && !listed.contains(&site) && !password_readers.contains(&site) {
            findings.push(format!(
                "{file} `{function}` reads a file directly ({reads:?}): read a password file with \
                 crypto::read_password_file, or add the read to OTHER_FILE_READS with what it reads"
            ));
        }
    }
    for (file, function) in &listed {
        if !scan.reads.contains_key(&(file.clone(), function.clone())) {
            findings.push(format!("OTHER_FILE_READS entry {file} `{function}` matches no read"));
        }
    }
    assert!(findings.is_empty(), "password-file read findings:\n{}", findings.join("\n"));
}

#[test]
fn test_scan_finds_each_kind_of_direct_read_and_skips_test_code() {
    let src = r#"
        fn plain() { let _ = std::fs::read_to_string(p); }
        fn bytes() { let _ = fs::read(p); }
        fn open() { let mut f = File::open(p)?; f.read_to_end(&mut v)?; }
        fn buffered() { let _ = BufReader::new(f); }
        fn write() { let _ = OpenOptions::new().write(true).open(p); }
        fn line() { stdin.read_line(&mut s)?; }
        fn helper() { let _ = crypto::read_password_file(p, |t| t); }
        fn not_a_read() { let _ = std::fs::read_dir(p); let _ = reader.read(&mut b); let _ = read(p); }
        fn imported() { let _ = read_to_string(p); }
        fn renamed() { let _ = slurp(p); }
        impl Loader { fn load(&self) { let _ = std::fs::read_to_string(p); } }
        #[cfg(test)] mod tests { fn t() { let _ = std::fs::read_to_string(p); } }
        #[test] fn t2() { let _ = std::fs::read_to_string(p); }
        #[cfg(test)] impl Loader { fn t3() { let _ = std::fs::read(p); } }
        use std::{fs::{read_to_end as slurp}, io};
    "#;
    let mut scan = Scan { file: "x.rs".to_string(), ..Scan::default() };
    scan.scan_file(&syn::parse_file(src).expect("parse the sample"));

    let found: Vec<(&str, Vec<String>)> =
        scan.reads.iter().map(|((_, f), r)| (f.as_str(), r.clone())).collect();
    let expected: Vec<(&str, Vec<String>)> = vec![
        ("buffered", vec!["BufReader::new".into()]),
        ("bytes", vec!["fs::read".into()]),
        ("imported", vec!["read_to_string".into()]),
        ("line", vec![".read_line()".into()]),
        ("load", vec!["std::fs::read_to_string".into()]),
        ("open", vec!["File::open".into(), ".read_to_end()".into()]),
        ("plain", vec!["std::fs::read_to_string".into()]),
        ("renamed", vec!["slurp".into()]),
    ];
    assert_eq!(found, expected);
    let mut glob = FsReadImports::default();
    glob.visit_file(&syn::parse_file("use std::fs::*; use std::io::Read;").expect("parse"));
    assert_eq!(glob.0, FS_READ_FNS.iter().map(|f| f.to_string()).collect::<BTreeSet<_>>());
    assert_eq!(
        scan.password_file_calls,
        BTreeSet::from([("x.rs".to_string(), "helper".to_string())])
    );
}
