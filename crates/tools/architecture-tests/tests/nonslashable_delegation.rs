//! One non-slashable sign path (ARCH-5c / ARCH-P1-6).
//!
//! `SigningGate` (gate.rs) and `SignerService` (lib.rs) both call
//! `sign_nonslashable_core`. Only `core.rs` calls a backend `sign` and only
//! `core.rs` uses `timeout` or `timeout_at`, with one exception: the lock wait
//! of `SignerService::drain_pubkey`. Every `.rs` file under `crates/vc/signer/src`
//! is parsed with `syn`. Exact `#[cfg(test)]`, `#[test]` and `#[tokio::test]`
//! items are skipped, wherever they are in the file; all other code is
//! production. A `sign`, `timeout` or `timeout_at` path counts whatever its
//! qualifier (`Signer::sign`, `<S as Signer>::sign`, `r#sign`), and so does a
//! `.sign(..)` method call. Macro tokens are scanned too.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use syn::buffer::{Cursor, TokenBuffer};
use syn::ext::IdentExt;
use syn::visit::{self, Visit};
use syn::{Attribute, Ident};

const CORE_FN: &str = "sign_nonslashable_core";
const SIGN: &str = "sign";
const TIMEOUTS: [&str; 2] = ["timeout", "timeout_at"];
/// The only production `timeout` outside core.rs, one call: a lock wait, not a sign.
const TIMEOUT_ALLOWED: &str = "lib.rs: SignerService::drain_pubkey";

fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = attr.path();
        let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let test_fn = names == ["test"] || names == ["tokio", "test"];
        let cfg_test =
            path.is_ident("cfg") && attr.parse_args::<Ident>().is_ok_and(|ident| ident == "test");
        test_fn || cfg_test
    })
}

/// Production sites of one source file, by enclosing fn.
#[derive(Debug, Default, PartialEq)]
struct Sites {
    /// Fns that call `sign_nonslashable_core`.
    core_calls: Vec<String>,
    /// One entry per `timeout` or `timeout_at` site, by enclosing fn.
    timeouts: Vec<String>,
    /// Fns that call a backend `sign`, as a method or through a path.
    sign_calls: Vec<String>,
}

#[derive(Default)]
struct SiteVisitor {
    /// `use … as alias` of a watched name: alias → name.
    aliases: BTreeMap<String, String>,
    mods: Vec<String>,
    owners: Vec<String>,
    fns: Vec<String>,
    seen: BTreeMap<String, usize>,
    sites: Sites,
}

impl SiteVisitor {
    fn current_fn(&self) -> String {
        self.fns.last().cloned().unwrap_or_else(|| "<outside fn>".to_string())
    }

    /// `mod::Owner::name`, or `mod::name` for a free fn.
    fn key(&self, name: &Ident) -> String {
        let mut parts = self.mods.clone();
        parts.extend(self.owners.last().cloned());
        parts.push(name.to_string());
        parts.join("::")
    }

    fn push_site(list: &mut Vec<String>, function: String) {
        if !list.contains(&function) {
            list.push(function);
        }
    }

    fn record(&mut self, name: &str) {
        let name = self.aliases.get(name).map_or(name, String::as_str).to_string();
        let function = self.current_fn();
        if name == CORE_FN {
            Self::push_site(&mut self.sites.core_calls, function);
        } else if name == SIGN {
            Self::push_site(&mut self.sites.sign_calls, function);
        } else if TIMEOUTS.contains(&name.as_str()) {
            self.sites.timeouts.push(function);
        }
    }

    /// In macro tokens, a name followed by a group, with an optional turbofish
    /// between them, is a call (`x.sign(..)`, `timeout::<_>(..)`).
    fn record_tokens(&mut self, mut cursor: Cursor<'_>) {
        while !cursor.eof() {
            if let Some((inner, _, _, next)) = cursor.any_group() {
                self.record_tokens(inner);
                cursor = next;
            } else if let Some((ident, next)) = cursor.ident() {
                if skip_turbofish(next).any_group().is_some() {
                    self.record(&ident.unraw().to_string());
                }
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
        }
    }

    /// A second fn with the same key in one file is `key#2`, so an allow-listed
    /// key names one fn.
    fn in_fn(&mut self, function: String, walk: impl FnOnce(&mut Self)) {
        let count = {
            let count = self.seen.entry(function.clone()).or_default();
            *count += 1;
            *count
        };
        let function = if count == 1 { function } else { format!("{function}#{count}") };
        self.fns.push(function);
        walk(self);
        self.fns.pop();
    }
}

impl<'ast> Visit<'ast> for SiteVisitor {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if !is_test_only(&node.attrs) {
            self.mods.push(node.ident.to_string());
            visit::visit_item_mod(self, node);
            self.mods.pop();
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if is_test_only(&node.attrs) {
            return;
        }
        let owner = match node.self_ty.as_ref() {
            syn::Type::Path(ty) => ty.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        };
        self.owners.push(owner.unwrap_or_else(|| "<impl>".to_string()));
        visit::visit_item_impl(self, node);
        self.owners.pop();
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if !is_test_only(&node.attrs) {
            self.owners.push(node.ident.to_string());
            visit::visit_item_trait(self, node);
            self.owners.pop();
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if !is_test_only(&node.attrs) {
            let function = self.key(&node.sig.ident);
            self.in_fn(function, |v| visit::visit_item_fn(v, node));
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test_only(&node.attrs) {
            let function = self.key(&node.sig.ident);
            self.in_fn(function, |v| visit::visit_impl_item_fn(v, node));
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if !is_test_only(&node.attrs) {
            let function = self.key(&node.sig.ident);
            self.in_fn(function, |v| visit::visit_trait_item_fn(v, node));
        }
    }

    /// A path that cannot be a local value counts as is: a qualifier, a leading
    /// `::` or a turbofish. A bare name counts only as the callee of a call, so a
    /// local `timeout` value is not a site.
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if !is_bare_name(node) {
            if let Some(last) = node.path.segments.last() {
                self.record(&last.ident.unraw().to_string());
            }
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = node.func.as_ref() {
            if is_bare_name(path) {
                if let Some(ident) = path.path.get_ident() {
                    self.record(&ident.unraw().to_string());
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method.unraw() == SIGN {
            let function = self.current_fn();
            Self::push_site(&mut self.sites.sign_calls, function);
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.record_tokens(TokenBuffer::new2(node.tokens.clone()).begin());
        visit::visit_macro(self, node);
    }
}

/// `name`, with no qualifier, no leading `::` and no turbofish.
fn is_bare_name(node: &syn::ExprPath) -> bool {
    node.qself.is_none() && node.path.get_ident().is_some()
}

/// The cursor after an optional `::<..>`, or the same cursor.
fn skip_turbofish(cursor: Cursor<'_>) -> Cursor<'_> {
    let colons = cursor
        .punct()
        .filter(|(p, _)| p.as_char() == ':')
        .and_then(|(_, next)| next.punct().filter(|(p, _)| p.as_char() == ':'))
        .and_then(|(_, next)| next.punct().filter(|(p, _)| p.as_char() == '<'));
    let Some((_, mut next)) = colons else {
        return cursor;
    };
    let mut depth = 1usize;
    while depth > 0 {
        if let Some((punct, after)) = next.punct() {
            match punct.as_char() {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
            next = after;
        } else if let Some((_, after)) = next.token_tree() {
            next = after;
        } else {
            return cursor;
        }
    }
    next
}

/// Every `use … as alias` in the file whose source name is watched, at any depth.
fn watched_aliases(file: &syn::File) -> BTreeMap<String, String> {
    struct Aliases(BTreeMap<String, String>);
    impl<'ast> Visit<'ast> for Aliases {
        fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
            let name = node.ident.unraw().to_string();
            if name == CORE_FN || name == SIGN || TIMEOUTS.contains(&name.as_str()) {
                self.0.insert(node.rename.unraw().to_string(), name);
            }
        }
    }
    let mut aliases = Aliases(BTreeMap::new());
    aliases.visit_file(file);
    aliases.0
}

fn sites_of(src: &str) -> Sites {
    let file = syn::parse_file(src).unwrap_or_else(|e| panic!("parse: {e}"));
    let mut visitor = SiteVisitor { aliases: watched_aliases(&file), ..SiteVisitor::default() };
    visitor.visit_file(&file);
    visitor.sites
}

fn signer_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vc/signer/src")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Sites of every `.rs` file under `root`, keyed by `/`-separated relative path.
fn scan_tree(root: &Path) -> BTreeMap<String, Sites> {
    let mut paths = Vec::new();
    collect_rs(root, &mut paths);
    paths
        .into_iter()
        .map(|path| {
            let src = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let relative = path.strip_prefix(root).expect("under root");
            let key =
                relative.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>();
            (key.join("/"), sites_of(&src))
        })
        .collect()
}

/// Files of the top-level modules that lib.rs declares under exactly
/// `#[cfg(any(test, feature = "test-utils"))]`: they are not in a production build.
fn test_utils_module_files(lib_src: &str) -> Vec<String> {
    let file = syn::parse_file(lib_src).unwrap_or_else(|e| panic!("parse: {e}"));
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(module) if module.content.is_none() => Some(module),
            _ => None,
        })
        .filter(|module| {
            module.attrs.iter().any(|attr| {
                let tokens = match &attr.meta {
                    syn::Meta::List(list) if list.path.is_ident("cfg") => list.tokens.to_string(),
                    _ => return false,
                };
                let compact: String = tokens.chars().filter(|c| !c.is_whitespace()).collect();
                compact == r#"any(test,feature="test-utils")"#
            })
        })
        .map(|module| format!("{}.rs", module.ident))
        .collect()
}

/// Every `timeout` (except one site in [`TIMEOUT_ALLOWED`]) and every `sign`
/// outside core.rs and the `skip` files.
fn outside_core(files: &BTreeMap<String, Sites>, skip: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let checked = files.iter().filter(|(file, _)| *file != "core.rs" && !skip.contains(file));
    let mut allowed_seen = false;
    for (file, sites) in checked {
        for function in &sites.timeouts {
            let site = format!("{file}: {function}");
            if site == TIMEOUT_ALLOWED && !allowed_seen {
                allowed_seen = true;
            } else {
                out.push(format!("timeout in {site}"));
            }
        }
        out.extend(sites.sign_calls.iter().map(|function| format!("sign in {file}: {function}")));
    }
    out
}

fn files_of(sources: &[(&str, &str)]) -> BTreeMap<String, Sites> {
    sources.iter().map(|(file, src)| ((*file).to_string(), sites_of(src))).collect()
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_string()).collect()
}

#[test]
fn test_nonslashable_entry_points_delegate_to_core() {
    let files = scan_tree(&signer_src());
    for facade in ["gate.rs", "lib.rs"] {
        assert!(
            !files[facade].core_calls.is_empty(),
            "{facade} must delegate the non-slashable flow to {CORE_FN}"
        );
    }
    let core = &files["core.rs"];
    assert!(
        !core.timeouts.is_empty() && !core.sign_calls.is_empty(),
        "the scan must find the timeout(sign) of core.rs: {core:?}"
    );
    assert_eq!(
        files["lib.rs"].timeouts,
        names(&["SignerService::drain_pubkey"]),
        "the allowed lock-wait timeout must still be seen"
    );
    let lib = std::fs::read_to_string(signer_src().join("lib.rs")).expect("read lib.rs");
    let skip = test_utils_module_files(&lib);
    assert_eq!(skip, names(&["test_utils.rs"]), "modules outside a production build");
    assert_eq!(
        outside_core(&files, &skip),
        Vec::<String>::new(),
        "only core.rs may call sign or time it out: a second copy of the flow"
    );
}

#[test]
fn fixture_production_code_after_a_test_module_is_scanned() {
    let src = r#"
#[cfg(test)]
mod early_tests {
    fn helper() { sign_nonslashable_core(); }
}

impl SignerService {
    async fn sign_nonslashable_checked(&self) { sign_nonslashable_core().await }

    #[cfg(test)]
    async fn test_only_copy(&self) {
        tokio::time::timeout(t, self.signer.sign(&root, &pubkey)).await
    }

    async fn second_copy(&self) {
        let _ = tokio::time::timeout(self.timeout, self.signer.sign(&root, &pubkey)).await;
    }
}

#[test]
fn top_level_test() { let _ = tokio::time::timeout(t, signer.sign(&root, &pk)); }
"#;
    assert_eq!(
        sites_of(src),
        Sites {
            core_calls: names(&["SignerService::sign_nonslashable_checked"]),
            timeouts: names(&["SignerService::second_copy"]),
            sign_calls: names(&["SignerService::second_copy"]),
        }
    );
}

#[test]
fn fixture_every_sign_and_timeout_shape_outside_core_is_reported() {
    let gate = r#"
impl SigningGate {
    async fn bound_future(&self) {
        let fut = self.signer.sign(&root, &pk);
        tokio::time::timeout(self.sign_timeout, fut).await
    }
    async fn deadline(&self, fut: F) { tokio::time::timeout_at(deadline, fut).await }
    async fn ufcs(&self) { Signer::sign(&*self.signer, &root, &pk).await }
    async fn qualified(&self) { <dyn Signer as Signer>::sign(&*self.signer, &root, &pk).await }
    async fn untimed(&self) { self.signer.sign(&root, &pk).await }
    async fn raw(&self) { tokio::time::r#timeout(t, self.signer.r#sign(&root, &pk)).await }
    async fn bare_raw(&self) { r#timeout(t, r#sign(&root, &pk)).await }
    async fn blocking(&self) { self.handle.block_on(timeout(t, fut)) }
    async fn in_macro(&self) {
        tokio::select! { r = r#timeout(t, fut) => r, s = Signer::r#sign(s, &root, &pk) => s }
    }
    async fn drain_pubkey(&self) { tokio::time::timeout(t, self.locks.lock(pk)).await }
    fn sign_block(&self) { self.signing_root(); }
    fn with_sign_timeout(mut self, timeout: Duration, sign: bool) -> Self {
        self.sign_timeout = timeout;
        let _ = sign;
        self
    }
}
"#;
    let lib = r#"
impl SignerService {
    pub async fn drain_pubkey(&self) { tokio::time::timeout(t, self.locks.lock(pk)).await }
}
"#;
    let core = r#"
async fn sign_nonslashable_inner() { tokio::time::timeout(t, signer.sign(&root, &pk)).await }
"#;
    let test_utils = "pub fn mock_sig(tag: &[u8]) -> Signature { SecretKey::generate().sign(tag) }";
    let files = files_of(&[
        ("gate.rs", gate),
        ("lib.rs", lib),
        ("core.rs", core),
        ("test_utils.rs", test_utils),
        ("helpers.rs", test_utils),
    ]);
    assert_eq!(
        outside_core(&files, &names(&["test_utils.rs"])),
        [
            "timeout in gate.rs: SigningGate::bound_future",
            "timeout in gate.rs: SigningGate::deadline",
            "timeout in gate.rs: SigningGate::raw",
            "timeout in gate.rs: SigningGate::bare_raw",
            "timeout in gate.rs: SigningGate::blocking",
            "timeout in gate.rs: SigningGate::in_macro",
            "timeout in gate.rs: SigningGate::drain_pubkey",
            "sign in gate.rs: SigningGate::bound_future",
            "sign in gate.rs: SigningGate::ufcs",
            "sign in gate.rs: SigningGate::qualified",
            "sign in gate.rs: SigningGate::untimed",
            "sign in gate.rs: SigningGate::raw",
            "sign in gate.rs: SigningGate::bare_raw",
            "sign in gate.rs: SigningGate::in_macro",
            "sign in helpers.rs: mock_sig",
        ]
    );
}

#[test]
fn fixture_only_a_test_utils_gated_module_is_skipped() {
    let lib = r#"
mod core;
mod gate;
#[cfg(any(test, feature = "test-utils"))]
mod test_utils;
#[cfg(feature = "test-utils")]
mod feature_only;
#[cfg(any(test, feature = "test-utils", feature = "extra"))]
mod wider;
#[cfg(any(test, feature = "test-utils"))]
mod inline { fn f() {} }
"#;
    assert_eq!(test_utils_module_files(lib), names(&["test_utils.rs"]));
}

#[test]
fn fixture_the_allowed_timeout_is_one_call_in_one_fn() {
    let lib = r#"
impl SignerService {
    pub async fn drain_pubkey(&self) {
        tokio::time::timeout(t, self.locks.lock(pk)).await;
        tokio::time::timeout(t, helper_future()).await;
    }
}
impl Extra for SignerService {
    async fn drain_pubkey(&self) { tokio::time::timeout(t, fut).await }
}
mod shadow {
    struct SignerService;
    impl SignerService {
        async fn drain_pubkey(&self) { tokio::time::timeout(t, fut).await }
    }
}
"#;
    let files = files_of(&[("lib.rs", lib)]);
    assert_eq!(
        files["lib.rs"].timeouts,
        names(&[
            "SignerService::drain_pubkey",
            "SignerService::drain_pubkey",
            "SignerService::drain_pubkey#2",
            "shadow::SignerService::drain_pubkey",
        ])
    );
    assert_eq!(
        outside_core(&files, &[]),
        [
            "timeout in lib.rs: SignerService::drain_pubkey",
            "timeout in lib.rs: SignerService::drain_pubkey#2",
            "timeout in lib.rs: shadow::SignerService::drain_pubkey",
        ]
    );
}

#[test]
fn fixture_turbofish_leading_colon_and_aliased_timeouts_are_reported() {
    let gate = r#"
use tokio::time::timeout;
use tokio::time::{timeout as run_timed, timeout_at as by_deadline};
use crate::core::sign_nonslashable_core as core_sign;

impl SigningGate {
    async fn turbofish(&self) { timeout::<_>(self.sign_timeout, fut).await }
    async fn leading_colon(&self) { ::timeout(t, fut).await }
    async fn deadline_turbofish(&self) { timeout_at::<_>(deadline, fut).await }
    async fn aliased(&self) { run_timed(self.sign_timeout, fut).await }
    async fn aliased_deadline(&self) { by_deadline(deadline, fut).await }
    async fn delegates(&self) { core_sign(enablement).await }
    async fn in_select(&self) {
        tokio::select! {
            a = timeout::<_>(t, fut) => a,
            b = timeout_at::<_>(deadline, fut) => b,
            c = run_timed(t, fut) => c,
        }
    }
    fn local_values(&self, timeout: Duration, run: bool) { let _ = (timeout, run); }
}
"#;
    assert_eq!(
        sites_of(gate),
        Sites {
            core_calls: names(&["SigningGate::delegates"]),
            timeouts: names(&[
                "SigningGate::turbofish",
                "SigningGate::leading_colon",
                "SigningGate::deadline_turbofish",
                "SigningGate::aliased",
                "SigningGate::aliased_deadline",
                "SigningGate::in_select",
                "SigningGate::in_select",
                "SigningGate::in_select",
            ]),
            sign_calls: vec![],
        }
    );
}
