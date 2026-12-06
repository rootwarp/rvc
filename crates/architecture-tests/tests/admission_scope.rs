//! Production signer call sites install an admission scope.
//!
//! The sign methods are the `sign_*` methods of `ValidatorSigner`, read from
//! the trait, less the methods that need no scope. A voluntary exit needs no
//! admission scope: the signed message is the exit epoch and validator index.
//! The keymanager may still read the index from a beacon node.
//!
//! Each production file of each `[workspace].members` crate is parsed with
//! `syn`. The files are the targets of the crate (`[lib].path` or
//! `src/lib.rs`, `src/main.rs`, `[[bin]]` paths, `src/bin`) and each file that
//! a `mod` declaration reaches from them; a `mod` that only a test build
//! compiles is not followed. Items and statements that only a test build
//! compiles are skipped; `cfg(any(test, feature = "…"))` code is production
//! code.
//!
//! The scan fails closed on each item it cannot see into: a file that does
//! not parse, a missing module file, a module with `#[path]` or `#[cfg_attr]`,
//! an out-of-line module inside a fn, `include!` in any form and at any depth
//! (also a `use` of `include`), and macro tokens that do not parse as
//! expressions and name a sign method, a scope name, `mod`, `include` or
//! `macro_rules`. Macro tokens that parse as expressions are scanned as code.
//!
//! A sign call is a method call or a path of a sign method, with any receiver
//! or qualifier, so an aliased receiver or a fn pointer is found too. It is
//! scoped only inside the last argument of `signer::with_beacon_admission`,
//! or of a crate-local `under_admission` whose every production definition
//! passes its last parameter as the last argument of
//! `signer::with_beacon_admission`. A fn nested in that argument, and the
//! argument of a `spawn*` call, start with no scope. A marker in a string, a
//! comment, an earlier statement or a closed block does not cover a call. A
//! scanned crate may not define `with_beacon_admission`, and may not import,
//! rename or bind a scope name. A trait impl method that calls the method of
//! the same name only forwards the call (the bridges in `traits.rs`). The
//! signer crates below the callers are listed with a reason; an entry whose
//! crate passes the rule fails as stale.
//!
//! `BeaconAdmission::unbound` is a scope that never revokes. Production code
//! may name it only in `crates/signer-server/src`, the process with no beacon
//! node, and at its definition in `crates/signer/src/lib.rs`. The one
//! exception is builder registration in `crates/builder/src/service.rs`: its
//! message is local config, and the scope must wrap exactly
//! `self.signer.sign_builder_registration(`. Any `::unbound` path counts, so a
//! type alias or `Self::unbound` is found too. Code after the bottom
//! `#[cfg(test)] mod tests` of a file is not production code.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::buffer::{Cursor, TokenBuffer};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Item, Meta, Token, TraitItem};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
            if name == "target" || name.starts_with('.') || name == "tests" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_cfg_test_attr(trimmed: &str) -> bool {
    let t = trimmed.trim_end_matches(',').trim();
    if !(t.starts_with("#[cfg(") || t.starts_with("#![cfg(")) {
        return false;
    }
    let inner_start = t.find('(').map(|index| index + 1).unwrap_or(0);
    let inner_end = t.rfind(')').unwrap_or(t.len());
    if inner_start >= inner_end {
        return false;
    }
    t[inner_start..inner_end]
        .split(|c: char| c == ',' || c == '(' || c == ')' || c.is_whitespace())
        .any(|token| token == "test")
}

/// Bottom `#[cfg(test)] mod tests`, not a mid-file `#[cfg(test)]` field.
fn tests_module_line(src: &str) -> Option<usize> {
    let lines: Vec<&str> = src.lines().collect();
    lines.iter().enumerate().find_map(|(index, line)| {
        let trimmed = line.trim();
        if trimmed != "mod tests {" && trimmed != "mod tests{" {
            return None;
        }
        let start = index.saturating_sub(4);
        lines[start..index].iter().any(|prev| is_cfg_test_attr(prev.trim())).then_some(index + 1)
    })
}
fn line_of(src: &str, byte: usize) -> usize {
    src[..byte].bytes().filter(|b| *b == b'\n').count() + 1
}

/// `ValidatorSigner` sign methods that need no admission scope, with the reason.
const NO_SCOPE_METHODS: &[(&str, &str)] = &[(
    "sign_voluntary_exit",
    "the message is the exit epoch and validator index, not a beacon node body",
)];

/// The only path that installs the signer's admission scope.
const SIGNER_SCOPE: [&str; 2] = ["signer", "with_beacon_admission"];

/// A crate-local wrapper around [`SIGNER_SCOPE`]. A call to it is a scope only
/// when each production fn of this name in the crate passes its future
/// parameter as the last argument of [`SIGNER_SCOPE`].
const SCOPE_WRAPPER: &str = "under_admission";

/// Names that only the signer scope and its checked wrappers may carry. A
/// `use`, a binding or a fn definition of one of them is a miss.
const SCOPE_NAMES: &[&str] = &["under_admission", "with_beacon_admission"];

/// Macro names that fail closed in macro tokens that do not parse: they could
/// hide a file or code that the scan cannot read. An out-of-line `mod name;`
/// and a `#[path]` or `#[cfg_attr]` in such tokens fail closed too.
const MACRO_HAZARDS: &[&str] = &["include", "macro_rules"];

/// The trait whose `sign_*` methods the scan finds.
const SIGNER_TRAIT_FILE: &str = "crates/signer/src/traits.rs";
const SIGNER_TRAIT: &str = "ValidatorSigner";

/// Crates whose production code the scan does not hold to the rule, with the
/// reason. The scan still reads them: an entry whose crate passes the rule is
/// stale and fails, so this list only shrinks.
const UNSCOPED_CRATES: &[(&str, &str)] = &[
    ("crates/signer", "it defines the sign methods and reads the scope that the callers install"),
    ("crates/grpc-signer", "a signer backend below the signer core, which checks the scope first"),
];

/// Crates that must hold at least one scoped sign call, so a scan that
/// reaches no file cannot pass.
const SCOPED_CRATES: &[&str] = &["crates/builder", "crates/block-service", "crates/rvc"];

/// The sign methods of [`SIGNER_TRAIT`], less [`NO_SCOPE_METHODS`].
fn scoped_sign_methods(trait_src: &str) -> Result<BTreeSet<String>, String> {
    let file = syn::parse_file(trait_src).map_err(|err| format!("{SIGNER_TRAIT_FILE}: {err}"))?;
    let methods: BTreeSet<String> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Trait(item) if item.ident == SIGNER_TRAIT => Some(item),
            _ => None,
        })
        .flat_map(|item| &item.items)
        .filter_map(|item| match item {
            TraitItem::Fn(method) => Some(method.sig.ident.unraw().to_string()),
            _ => None,
        })
        .filter(|name| name.starts_with("sign_"))
        .collect();
    if methods.is_empty() {
        return Err(format!("{SIGNER_TRAIT_FILE}: no sign method of {SIGNER_TRAIT}"));
    }
    for (method, _) in NO_SCOPE_METHODS {
        if !methods.contains(*method) {
            return Err(format!("{method} is no longer a {SIGNER_TRAIT} method; remove it"));
        }
    }
    Ok(methods
        .into_iter()
        .filter(|name| NO_SCOPE_METHODS.iter().all(|(method, _)| method != name))
        .collect())
}

/// True when the `cfg` predicate holds only in a test build.
fn cfg_requires_test(meta: &Meta) -> bool {
    let nested = |list: &syn::MetaList| {
        list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .map(|items| items.into_iter().collect::<Vec<_>>())
            .unwrap_or_default()
    };
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) if list.path.is_ident("all") => nested(list).iter().any(cfg_requires_test),
        Meta::List(list) if list.path.is_ident("any") => {
            let items = nested(list);
            !items.is_empty() && items.iter().all(cfg_requires_test)
        }
        _ => false,
    }
}

/// `#[test]`, `#[tokio::test]`, or a `cfg` that holds only in a test build.
/// `cfg(any(test, feature = "…"))` is production code.
fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let names: Vec<String> =
            attr.path().segments.iter().map(|segment| segment.ident.to_string()).collect();
        if names == ["test"] || names == ["tokio", "test"] {
            return true;
        }
        attr.path().is_ident("cfg")
            && attr.parse_args::<Meta>().is_ok_and(|m| cfg_requires_test(&m))
    })
}

/// Why the scan cannot follow a production `mod`, if it cannot: a `#[path]`
/// or a `cfg_attr` (which can set a path) on it.
fn unfollowed_module(module: &syn::ItemMod) -> Option<String> {
    let name = module.ident.unraw().to_string();
    module.attrs.iter().find_map(|attr| {
        if attr.path().is_ident("path") {
            Some(format!("the module {name} has a #[path]"))
        } else if attr.path().is_ident("cfg_attr") {
            Some(format!("the module {name} has a #[cfg_attr]"))
        } else {
            None
        }
    })
}

fn is_include(path: &syn::Path) -> bool {
    last_ident(path).is_some_and(|name| name == "include")
}

fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// One production source file of a crate.
struct SourceFile {
    rel: String,
    ast: syn::File,
}

/// The production files of a crate: its `targets` (repo-relative; a missing
/// default target is skipped by the caller) and each file that a `mod`
/// declaration reaches from them. A `mod` that only a test build compiles is
/// not followed. `read` gives a repo-relative file, or `None` when there is no
/// such file. A missing module file, a file that does not parse, an
/// `include!`, and a `#[path]` or `#[cfg_attr]` on a production module are
/// errors: the scan fails closed.
fn production_files(
    crate_dir: &str,
    targets: &[String],
    read: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<SourceFile>, String> {
    if targets.is_empty() {
        return Err(format!("{crate_dir}: no lib, main or bin target"));
    }
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();
    for target in targets {
        let dir = parent_dir(target).to_string();
        walk_module_file(target, &dir, read, &mut seen, &mut files)?;
    }
    Ok(files)
}

fn walk_module_file(
    rel: &str,
    mod_dir: &str,
    read: &dyn Fn(&str) -> Option<String>,
    seen: &mut BTreeSet<String>,
    files: &mut Vec<SourceFile>,
) -> Result<(), String> {
    if !seen.insert(rel.to_string()) {
        return Ok(());
    }
    let src = read(rel).ok_or_else(|| format!("{rel}: the module file is missing"))?;
    let ast = syn::parse_file(&src).map_err(|err| format!("{rel}: cannot parse ({err})"))?;
    walk_items(rel, &ast.items, mod_dir, read, seen, files)?;
    files.push(SourceFile { rel: rel.to_string(), ast });
    Ok(())
}

fn walk_items(
    rel: &str,
    items: &[Item],
    mod_dir: &str,
    read: &dyn Fn(&str) -> Option<String>,
    seen: &mut BTreeSet<String>,
    files: &mut Vec<SourceFile>,
) -> Result<(), String> {
    for item in items {
        match item {
            Item::Mod(module) if is_test_only(&module.attrs) => {}
            Item::Mod(module) => {
                if let Some(why) = unfollowed_module(module) {
                    return Err(format!("{rel}: {why}"));
                }
                let name = module.ident.unraw().to_string();
                if let Some((_, inline)) = &module.content {
                    walk_items(rel, inline, &format!("{mod_dir}/{name}"), read, seen, files)?;
                    continue;
                }
                let flat = format!("{mod_dir}/{name}.rs");
                let nested = format!("{mod_dir}/{name}/mod.rs");
                let (child, child_dir) = match (read(&flat).is_some(), read(&nested).is_some()) {
                    (true, false) => (flat, format!("{mod_dir}/{name}")),
                    (false, true) => (nested, format!("{mod_dir}/{name}")),
                    (true, true) => return Err(format!("{rel}: both {flat} and {nested}")),
                    (false, false) => return Err(format!("{rel}: no file for the module {name}")),
                };
                walk_module_file(&child, &child_dir, read, seen, files)?;
            }
            Item::Macro(item) if is_include(&item.mac.path) => {
                return Err(format!("{rel}: include! is not followed"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The sign calls of one file or one crate.
#[derive(Debug, Default)]
struct ScopeScan {
    /// Sign calls under a scope, or forwarded by a trait bridge.
    scoped: usize,
    /// One line for each sign call outside a scope, and each shape that the
    /// scan cannot check.
    misses: Vec<String>,
    /// Calls to [`SCOPE_WRAPPER`], by file.
    wrapper_calls: Vec<String>,
    /// Production definitions of [`SCOPE_WRAPPER`] that pass the check.
    wrapper_defs: usize,
}

impl ScopeScan {
    fn add(&mut self, other: Self) {
        self.scoped += other.scoped;
        self.misses.extend(other.misses);
        self.wrapper_calls.extend(other.wrapper_calls);
        self.wrapper_defs += other.wrapper_defs;
    }

    /// A crate that calls [`SCOPE_WRAPPER`] must define a checked one.
    fn finish_crate(&mut self, crate_dir: &str) {
        if self.wrapper_defs == 0 {
            for at in std::mem::take(&mut self.wrapper_calls) {
                self.misses.push(format!(
                    "{at} calls {SCOPE_WRAPPER} with no checked definition in {crate_dir}"
                ));
            }
        }
    }
}

/// One enclosing fn of the visitor.
struct FnFrame {
    name: String,
    in_trait_impl: bool,
    /// For a [`SCOPE_WRAPPER`] definition: its last parameter.
    future_param: Option<String>,
    /// The fn passes `future_param` as the last argument of [`SIGNER_SCOPE`].
    wraps_future: bool,
    /// The scope depth outside this fn. A nested fn runs where it is called,
    /// not where it is written, so it starts with no scope.
    outer_depth: usize,
}

struct ScopeVisitor<'a> {
    rel: &'a str,
    sign_methods: &'a BTreeSet<String>,
    /// `Some(trait)` while inside an `impl Trait for Type`.
    impls: Vec<Option<String>>,
    owners: Vec<String>,
    fns: Vec<FnFrame>,
    /// The number of scope-call arguments around the current expression.
    scope_depth: usize,
    /// The number of macros around the current tokens. The module walk does
    /// not read macro tokens, so an out-of-line module in them fails.
    macro_depth: usize,
    scan: ScopeScan,
}

fn last_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|segment| segment.ident.unraw().to_string())
}

fn is_signer_scope(path: &syn::Path) -> bool {
    path.segments.len() == SIGNER_SCOPE.len()
        && path.segments.iter().zip(SIGNER_SCOPE).all(|(segment, name)| segment.ident == name)
}

fn is_spawn(name: &str) -> bool {
    name.starts_with("spawn")
}

impl<'a> ScopeVisitor<'a> {
    fn new(rel: &'a str, sign_methods: &'a BTreeSet<String>) -> Self {
        Self {
            rel,
            sign_methods,
            impls: Vec::new(),
            owners: Vec::new(),
            fns: Vec::new(),
            scope_depth: 0,
            macro_depth: 0,
            scan: ScopeScan::default(),
        }
    }

    fn current_fn(&self) -> String {
        let name = self.fns.last().map_or("<outside fn>", |frame| frame.name.as_str());
        match self.owners.last() {
            Some(owner) => format!("{owner}::{name}"),
            None => name.to_string(),
        }
    }

    fn miss(&mut self, what: String) {
        let at = self.current_fn();
        self.scan.misses.push(format!("{}: {at} {what}", self.rel));
    }

    fn record(&mut self, method: &str) {
        // A trait bridge method forwards the call of the same name: its caller
        // installs the scope.
        let forward =
            self.fns.last().is_some_and(|frame| frame.in_trait_impl && frame.name == method);
        if self.scope_depth > 0 || forward {
            self.scan.scoped += 1;
        } else {
            self.miss(format!("calls .{method}( outside an admission scope"));
        }
    }

    fn in_fn(&mut self, sig: &syn::Signature, in_trait_impl: bool, walk: impl FnOnce(&mut Self)) {
        let name = sig.ident.unraw().to_string();
        let future_param = sig.inputs.last().and_then(|input| match input {
            syn::FnArg::Typed(typed) => match &*typed.pat {
                syn::Pat::Ident(ident) => Some(ident.ident.unraw().to_string()),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        });
        let frame = FnFrame {
            name: name.clone(),
            in_trait_impl,
            future_param: (name == SCOPE_WRAPPER).then_some(future_param).flatten(),
            wraps_future: false,
            outer_depth: self.scope_depth,
        };
        self.fns.push(frame);
        self.scope_depth = 0;
        walk(self);
        let frame = self.fns.pop().expect("pushed above");
        self.scope_depth = frame.outer_depth;
        if name == SCOPE_WRAPPER {
            if frame.wraps_future {
                self.scan.wrapper_defs += 1;
            } else {
                self.fns.push(frame);
                self.miss(format!(
                    "does not pass its last parameter as the last argument of {}",
                    SIGNER_SCOPE.join("::")
                ));
                self.fns.pop();
            }
        } else if SCOPE_NAMES.contains(&name.as_str()) {
            self.fns.push(frame);
            self.miss("defines a scope fn outside the signer".to_string());
            self.fns.pop();
        }
    }

    /// Visit `expr` with the scope depth set to `depth`.
    fn visit_at_depth(&mut self, depth: usize, expr: &Expr) {
        let outer = std::mem::replace(&mut self.scope_depth, depth);
        self.visit_expr(expr);
        self.scope_depth = outer;
    }

    /// The first hazard in the tokens, at any group depth: a sign method, a
    /// scope name, `include`, `macro_rules`, an out-of-line `mod name;`, or a
    /// `#[path]` or `#[cfg_attr]` attribute. An inline `mod name { … }` is not
    /// a hazard: its tokens are scanned with the rest.
    fn named_hazard(&self, mut cursor: Cursor<'_>) -> Option<String> {
        while !cursor.eof() {
            if let Some(attr) = path_attribute(cursor) {
                return Some(attr);
            }
            if let Some((inner, _, _, next)) = cursor.any_group() {
                if let Some(found) = self.named_hazard(inner) {
                    return Some(found);
                }
                cursor = next;
            } else if let Some((ident, next)) = cursor.ident() {
                let name = ident.unraw().to_string();
                if self.sign_methods.contains(&name)
                    || SCOPE_NAMES.contains(&name.as_str())
                    || MACRO_HAZARDS.contains(&name.as_str())
                {
                    return Some(name);
                }
                if name == "mod" && out_of_line_mod(next) {
                    return Some("mod".to_string());
                }
                cursor = next;
            } else if let Some((_, next)) = cursor.token_tree() {
                cursor = next;
            } else {
                break;
            }
        }
        None
    }
}

/// `#[path …]`, `#[cfg_attr …]` or an inner `#![…]` of them at the cursor.
fn path_attribute(cursor: Cursor<'_>) -> Option<String> {
    let (punct, next) = cursor.punct()?;
    if punct.as_char() != '#' {
        return None;
    }
    let next = match next.punct() {
        Some((bang, after)) if bang.as_char() == '!' => after,
        _ => next,
    };
    let (inner, _, _, _) = next.any_group()?;
    let (ident, _) = inner.ident()?;
    (ident == "path" || ident == "cfg_attr").then(|| format!("#[{ident}]"))
}

/// After a `mod` token: a name (`name` or `$name`) and then `;`.
fn out_of_line_mod(cursor: Cursor<'_>) -> bool {
    let cursor = match cursor.punct() {
        Some((punct, next)) if punct.as_char() == '$' => next,
        _ => cursor,
    };
    let Some((_, after_name)) = cursor.ident() else {
        return false;
    };
    after_name.punct().is_some_and(|(punct, _)| punct.as_char() == ';')
}

fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map_or_else(|| "<type>".to_string(), |segment| segment.ident.to_string()),
        _ => "<type>".to_string(),
    }
}

impl<'ast> Visit<'ast> for ScopeVisitor<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Fn(item) => &item.attrs,
            Item::Mod(item) => &item.attrs,
            Item::Impl(item) => &item.attrs,
            Item::Trait(item) => &item.attrs,
            Item::Const(item) => &item.attrs,
            Item::Static(item) => &item.attrs,
            Item::Macro(item) => &item.attrs,
            Item::Struct(item) => &item.attrs,
            Item::Enum(item) => &item.attrs,
            Item::Use(item) => &item.attrs,
            _ => return visit::visit_item(self, item),
        };
        if !is_test_only(attrs) {
            visit::visit_item(self, item);
        }
    }

    /// The module walk follows only file-level and inline modules. A module
    /// it cannot follow fails closed wherever it is.
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if let Some(why) = unfollowed_module(module) {
            self.miss(why);
        } else if module.content.is_none() && (self.macro_depth > 0 || !self.fns.is_empty()) {
            let place = if self.macro_depth > 0 { "a macro" } else { "a fn" };
            let name = module.ident.unraw().to_string();
            self.miss(format!("declares the out-of-line module {name} inside {place}"));
        }
        visit::visit_item_mod(self, module);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut names = Vec::new();
        use_names(&item.tree, &mut names);
        for name in names {
            if SCOPE_NAMES.contains(&name.as_str())
                || name == "include"
                || self.sign_methods.contains(&name)
            {
                self.miss(format!("imports or renames {name}"));
            }
        }
    }

    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        let name = pat.ident.unraw().to_string();
        if SCOPE_NAMES.contains(&name.as_str()) {
            self.miss(format!("binds the name {name}"));
        }
        visit::visit_pat_ident(self, pat);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.in_fn(&item.sig, false, |visitor| visit::visit_item_fn(visitor, item));
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let trait_name = item.trait_.as_ref().map(|(_, path, _)| {
            path.segments.last().map_or_else(String::new, |segment| segment.ident.to_string())
        });
        self.impls.push(trait_name);
        self.owners.push(type_name(&item.self_ty));
        visit::visit_item_impl(self, item);
        self.owners.pop();
        self.impls.pop();
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let test_only = match item {
            syn::ImplItem::Fn(item) => is_test_only(&item.attrs),
            syn::ImplItem::Const(item) => is_test_only(&item.attrs),
            _ => false,
        };
        if !test_only {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        let in_trait_impl = self.impls.last().is_some_and(Option::is_some);
        self.in_fn(&item.sig, in_trait_impl, |visitor| visit::visit_impl_item_fn(visitor, item));
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.owners.push(item.ident.to_string());
        self.impls.push(None);
        visit::visit_item_trait(self, item);
        self.impls.pop();
        self.owners.pop();
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if is_test_only(&item.attrs) {
            return;
        }
        self.in_fn(&item.sig, false, |visitor| visit::visit_trait_item_fn(visitor, item));
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if !is_test_only(&local.attrs) {
            visit::visit_local(self, local);
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        let path = match &*call.func {
            Expr::Path(path) => Some(&path.path),
            _ => None,
        };
        let name = path.and_then(last_ident).unwrap_or_default();
        let signer_scope = path.is_some_and(is_signer_scope);
        if signer_scope {
            let last = call.args.last();
            let param = last.and_then(|arg| match arg {
                Expr::Path(arg) => arg.path.get_ident().map(|ident| ident.unraw().to_string()),
                _ => None,
            });
            if let Some(frame) = self.fns.last_mut() {
                if frame.future_param.is_some() && frame.future_param == param {
                    frame.wraps_future = true;
                }
            }
        } else if name == SCOPE_WRAPPER {
            self.scan.wrapper_calls.push(format!("{}: {}", self.rel, self.current_fn()));
        }
        self.visit_expr(&call.func);
        let scope = signer_scope || name == SCOPE_WRAPPER;
        let last = call.args.len().saturating_sub(1);
        for (index, arg) in call.args.iter().enumerate() {
            if is_spawn(&name) {
                // A spawned task does not inherit the task-local scope.
                self.visit_at_depth(0, arg);
            } else if scope && index == last {
                self.visit_at_depth(self.scope_depth + 1, arg);
            } else {
                self.visit_expr(arg);
            }
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.unraw().to_string();
        if self.sign_methods.contains(&method) {
            self.record(&method);
        }
        if is_spawn(&method) {
            self.visit_expr(&call.receiver);
            for arg in &call.args {
                self.visit_at_depth(0, arg);
            }
            return;
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(name) = last_ident(&path.path) {
            if self.sign_methods.contains(&name) {
                self.record(&name);
            }
        }
        visit::visit_expr_path(self, path);
    }

    /// Each macro, at any depth: `include!` fails closed. Tokens that parse as
    /// a list of expressions are scanned as code. Other tokens that name a
    /// sign method, a scope name or a [`MACRO_HAZARDS`] name fail closed.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = last_ident(&mac.path).unwrap_or_default();
        if is_include(&mac.path) {
            self.miss("uses include!, which the scan does not follow".to_string());
            return;
        }
        match mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            Ok(exprs) => {
                self.macro_depth += 1;
                exprs.iter().for_each(|expr| self.visit_expr(expr));
                self.macro_depth -= 1;
            }
            Err(_) => {
                let tokens = TokenBuffer::new2(mac.tokens.clone());
                if let Some(hazard) = self.named_hazard(tokens.begin()) {
                    self.miss(format!("names {hazard} in a {name}! the scan cannot parse"));
                }
            }
        }
    }
}

/// Each name that a `use` tree imports or renames, also the original name of
/// a rename.
fn use_names(tree: &syn::UseTree, out: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(path) => use_names(&path.tree, out),
        syn::UseTree::Name(name) => out.push(name.ident.unraw().to_string()),
        syn::UseTree::Rename(rename) => {
            out.push(rename.ident.unraw().to_string());
            out.push(rename.rename.unraw().to_string());
        }
        syn::UseTree::Glob(_) => {}
        syn::UseTree::Group(group) => group.items.iter().for_each(|tree| use_names(tree, out)),
    }
}

/// The sign calls of one production file.
fn scan_scope(rel: &str, ast: &syn::File, sign_methods: &BTreeSet<String>) -> ScopeScan {
    let mut visitor = ScopeVisitor::new(rel, sign_methods);
    visitor.visit_file(ast);
    visitor.scan
}

/// [`scan_scope`] over the source text of one crate file, with the crate
/// check, for the self-tests.
fn scan_scope_src(rel: &str, src: &str) -> Result<ScopeScan, String> {
    let ast = syn::parse_file(src).map_err(|err| format!("{rel}: cannot parse ({err})"))?;
    let mut scan = scan_scope(rel, &ast, &test_sign_methods());
    scan.finish_crate("the crate");
    Ok(scan)
}

fn test_sign_methods() -> BTreeSet<String> {
    let src = std::fs::read_to_string(workspace_root().join(SIGNER_TRAIT_FILE))
        .expect("The signer trait file must exist.");
    scoped_sign_methods(&src).expect("The signer trait must parse.")
}

/// The members of the workspace manifest, with the target files of each:
/// `[lib].path` or `src/lib.rs`, `src/main.rs`, each `[[bin]].path`, and
/// `src/bin/*.rs` and `src/bin/*/main.rs`. A target that the manifest names
/// must exist.
fn member_crates(
    root_manifest: &str,
    read: &dyn Fn(&str) -> Option<String>,
    bin_dir: &dyn Fn(&str) -> Vec<String>,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let workspace: toml::Table =
        root_manifest.parse().map_err(|err| format!("Cargo.toml: {err}"))?;
    let members = workspace
        .get("workspace")
        .and_then(|table| table.get("members"))
        .and_then(toml::Value::as_array)
        .ok_or("Cargo.toml: no [workspace].members")?;
    let mut crates = Vec::new();
    for member in members {
        let dir = member.as_str().ok_or("Cargo.toml: a member is not a string")?;
        if dir.contains('*') {
            return Err(format!("Cargo.toml: the member glob {dir} is not expanded"));
        }
        let manifest =
            read(&format!("{dir}/Cargo.toml")).ok_or_else(|| format!("{dir}: no Cargo.toml"))?;
        let manifest: toml::Table =
            manifest.parse().map_err(|err| format!("{dir}/Cargo.toml: {err}"))?;
        let mut named = Vec::new();
        if let Some(path) = manifest.get("lib").and_then(|lib| lib.get("path")) {
            named.push(path.as_str().ok_or(format!("{dir}: [lib].path"))?.to_string());
        }
        for bin in manifest.get("bin").and_then(toml::Value::as_array).into_iter().flatten() {
            if let Some(path) = bin.get("path") {
                named.push(path.as_str().ok_or(format!("{dir}: [[bin]].path"))?.to_string());
            }
        }
        let mut targets = Vec::new();
        for path in named {
            let rel = format!("{dir}/{path}");
            read(&rel).ok_or_else(|| format!("{dir}: the target {path} is missing"))?;
            targets.push(rel);
        }
        let mut defaults = vec![format!("{dir}/src/lib.rs"), format!("{dir}/src/main.rs")];
        defaults.extend(bin_dir(dir));
        targets.extend(defaults.into_iter().filter(|rel| read(rel).is_some()));
        targets.sort();
        targets.dedup();
        crates.push((dir.to_string(), targets));
    }
    Ok(crates)
}

/// `src/bin/*.rs` and `src/bin/*/main.rs` of `crate_dir` on disk.
fn auto_bins(root: &Path, crate_dir: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root.join(crate_dir).join("src/bin")) else {
        return Vec::new();
    };
    let mut bins = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        if path.is_dir() {
            bins.push(format!("{crate_dir}/src/bin/{name}/main.rs"));
        } else if name.ends_with(".rs") {
            bins.push(format!("{crate_dir}/src/bin/{name}"));
        }
    }
    bins
}

/// The scan of each workspace crate, and the problems of the scan itself.
fn scan_workspace(
    root_manifest: &str,
    read: &dyn Fn(&str) -> Option<String>,
    bin_dir: &dyn Fn(&str) -> Vec<String>,
    sign_methods: &BTreeSet<String>,
) -> (std::collections::BTreeMap<String, ScopeScan>, Vec<String>) {
    let mut scans = std::collections::BTreeMap::new();
    let mut problems = Vec::new();
    let crates = match member_crates(root_manifest, read, bin_dir) {
        Ok(crates) => crates,
        Err(err) => return (scans, vec![format!("{err}; fails closed")]),
    };
    for (crate_dir, targets) in crates {
        let files = match production_files(&crate_dir, &targets, read) {
            Ok(files) => files,
            Err(err) => {
                problems.push(format!("{err}; fails closed"));
                continue;
            }
        };
        let mut scan = ScopeScan::default();
        for file in &files {
            scan.add(scan_scope(&file.rel, &file.ast, sign_methods));
        }
        scan.finish_crate(&crate_dir);
        scans.insert(crate_dir, scan);
    }
    (scans, problems)
}

/// The misses of `scans`, less the [`UNSCOPED_CRATES`]. An unscoped crate
/// that is gone, or that has no miss, is a stale entry.
fn scope_misses(scans: &std::collections::BTreeMap<String, ScopeScan>) -> Vec<String> {
    let mut misses = Vec::new();
    for (crate_dir, scan) in scans {
        if UNSCOPED_CRATES.iter().all(|(dir, _)| dir != crate_dir) {
            misses.extend(scan.misses.iter().cloned());
        }
    }
    for (crate_dir, _) in UNSCOPED_CRATES {
        match scans.get(*crate_dir) {
            None => misses.push(format!("{crate_dir} is not a scanned crate; remove the entry")),
            Some(scan) if scan.misses.is_empty() => {
                misses.push(format!("{crate_dir} passes the rule; remove its exemption"))
            }
            Some(_) => {}
        }
    }
    misses
}

#[test]
fn production_signer_calls_install_an_admission_scope() {
    let root = workspace_root();
    let read = |rel: &str| {
        let path = root.join(rel);
        path.is_file().then(|| std::fs::read_to_string(path).ok()).flatten()
    };
    let bin_dir = |crate_dir: &str| auto_bins(&root, crate_dir);
    let manifest = read("Cargo.toml").expect("The workspace manifest must exist.");
    let (scans, mut misses) = scan_workspace(&manifest, &read, &bin_dir, &test_sign_methods());
    for crate_dir in SCOPED_CRATES {
        assert!(
            scans.get(*crate_dir).is_some_and(|scan| scan.scoped > 0),
            "the scan must reach the scoped sign calls of {crate_dir}"
        );
    }
    misses.extend(scope_misses(&scans));
    assert!(
        misses.is_empty(),
        "each production sign call must be in the last argument of {} or a checked \
         {SCOPE_WRAPPER}:\n{}",
        SIGNER_SCOPE.join("::"),
        misses.join("\n")
    );
}

#[test]
fn the_sign_method_list_follows_the_signer_trait() {
    let methods = test_sign_methods();
    for method in ["sign_block", "sign_attestation", "sign_builder_registration"] {
        assert!(methods.contains(method), "{method} must be scanned: {methods:?}");
    }
    assert!(!methods.contains("sign_voluntary_exit"), "a voluntary exit needs no scope");
    let added =
        "pub trait ValidatorSigner { fn sign_new_duty(&self); fn sign_voluntary_exit(&self); }";
    assert_eq!(
        scoped_sign_methods(added).expect("parse"),
        BTreeSet::from(["sign_new_duty".to_string()]),
        "a new sign method of the trait must be scanned with no edit of this test"
    );
    let stale = "pub trait ValidatorSigner { fn sign_block(&self); }";
    assert!(scoped_sign_methods(stale).is_err(), "a stale no-scope entry must fail");
}

/// A checked wrapper, as `slot_context.rs` and the block service define it.
const WRAPPER: &str = r#"
    async fn under_admission<T>(fence: &Fence, fut: impl Future<Output = T>) -> T {
        match fence.generation() {
            Some(current) => signer::with_beacon_admission(admission(current), fut).await,
            None => fut.await,
        }
    }
"#;

#[test]
fn a_call_in_the_last_argument_of_a_scope_call_is_scoped() {
    let src = format!(
        "{WRAPPER}{}",
        r#"
        impl Service {
            async fn propose(&self) {
                let randao = Self::under_admission(
                    &fence,
                    self.signer.sign_randao_reveal(epoch, pk, &schedule, &root),
                )
                .instrument(span)
                .await;
                let sig = signer::with_beacon_admission(admission.clone(), async move {
                    let signer = &self.signer;
                    signer.sign_block(&header, slot, pk, &schedule, &root).await
                })
                .await;
                super::slot_context::under_admission(fence, ValidatorSigner::sign_attestation(&*s, a));
            }
        }
    "#
    );
    let scan = scan_scope_src("crates/rvc/src/example.rs", &src).expect("parse");
    assert!(scan.misses.is_empty(), "{:?}", scan.misses);
    assert_eq!(scan.scoped, 3);
}

/// SC1 and its kin: the receiver or the path of the call does not matter.
#[test]
fn an_aliased_receiver_or_path_outside_a_scope_is_a_miss() {
    let src = r#"
        fn aliased(&self) {
            let signer = &self.signer;
            signer.sign_block(&header, slot, pk, &schedule, &root);
        }
        fn qualified(&self) {
            ValidatorSigner::sign_attestation(&*self.signer, &data, pk, &schedule, &root);
        }
        fn pointer(&self) {
            let sign = <S as ValidatorSigner>::r#sign_selection_proof;
        }
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.misses.len(), 3, "{misses}");
    for name in ["aliased", "qualified", "pointer"] {
        assert!(misses.contains(&format!(" {name} calls")), "{name} must be a miss: {misses}");
    }
}

/// SC3, a marker in a literal or a comment, and a marker in a block that
/// has closed: none of them covers the call.
#[test]
fn a_marker_that_does_not_wrap_the_call_is_a_miss() {
    let src = r#"
        fn unrelated_unbound(&self) {
            let _admission = signer::BeaconAdmission::unbound();
            self.signer.sign_block(&header, slot, pk, &schedule, &root);
        }
        fn url_literal(&self) {
            let url = "http://under_admission.example/with_beacon_admission(";
            // under_admission(&fence,
            self.signer.sign_block(&header, slot, pk, &schedule, &root);
        }
        fn closed_block(&self) {
            {
                signer::with_beacon_admission(admission, async {}).await;
            }
            self.signer.sign_block(&header, slot, pk, &schedule, &root);
        }
        fn earlier_scope(&self) {
            signer::with_beacon_admission(admission, async {}).await;
            self.signer.sign_block(&header, slot, pk, &schedule, &root);
        }
        fn admission_argument(&self) {
            signer::with_beacon_admission(make(self.signer.sign_block(&h, s, pk, &f, &r)), ready(()));
        }
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.misses.len(), 5, "{misses}");
    assert_eq!(scan.scoped, 0, "{misses}");
}

/// Only `signer::with_beacon_admission` and a checked `under_admission`
/// are scopes. A look-alike defined, imported, renamed or bound in a
/// scanned crate is a miss, and so is a wrapper call with no checked
/// definition in the crate.
#[test]
fn a_look_alike_scope_is_a_miss() {
    let src = r#"
        async fn with_beacon_admission<T>(_: (), f: impl Future<Output = T>) -> T { f.await }
        use noop as under_admission;
        use signer::with_beacon_admission as scoped;
        fn own_core(&self) {
            with_beacon_admission((), self.signer.sign_block(&h, s, pk, &f, &r));
        }
        fn other_core(&self) {
            fake::with_beacon_admission((), self.signer.sign_block(&h, s, pk, &f, &r));
        }
        fn closure(&self) {
            let under_admission = |_, fut| fut;
        }
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    for expected in [
        "with_beacon_admission defines a scope fn outside the signer",
        "imports or renames under_admission",
        "imports or renames with_beacon_admission",
        "own_core calls .sign_block(",
        "other_core calls .sign_block(",
        "closure binds the name under_admission",
    ] {
        assert!(misses.contains(expected), "{expected:?} must be a miss: {misses}");
    }
    assert_eq!(scan.misses.len(), 6, "{misses}");

    let unchecked =
        "fn propose(&self) { under_admission(&f, self.signer.sign_block(&h, s, pk, &g, &r)); }";
    let scan = scan_scope_src("crates/rvc/src/example.rs", unchecked).expect("parse");
    assert_eq!(scan.misses.len(), 1, "{:?}", scan.misses);
    assert!(scan.misses[0].contains("with no checked definition"), "{:?}", scan.misses);
}

/// A wrapper must pass its future parameter to the signer scope.
#[test]
fn a_wrapper_that_does_not_scope_its_future_is_a_miss() {
    for body in [
        "fut.await",
        "signer::with_beacon_admission(admission, async {}).await; fut.await",
        "signer::with_beacon_admission(admission, other).await",
    ] {
        let src = format!(
            "async fn under_admission<T>(fence: &Fence, fut: impl Future<Output = T>) -> T {{ {body} }}\n\
             fn propose(&self) {{ under_admission(&f, self.signer.sign_block(&h, s, pk, &g, &r)); }}"
        );
        let scan = scan_scope_src("crates/rvc/src/example.rs", &src).expect("parse");
        let misses = scan.misses.join("\n");
        assert!(
            misses.contains("under_admission does not pass its last parameter"),
            "{body}: {misses}"
        );
        assert!(misses.contains("with no checked definition"), "{body}: {misses}");
    }
}

/// A fn defined inside a scope argument runs where it is called, and a
/// spawned task does not inherit the task-local scope.
#[test]
fn a_nested_fn_or_a_spawned_task_does_not_inherit_the_scope() {
    let src = r#"
        fn nested(&self) {
            signer::with_beacon_admission(admission, async {
                fn later(s: &S) { s.sign_block(&h, s, pk, &g, &r); }
                later
            });
        }
        fn spawned(&self) {
            signer::with_beacon_admission(admission, async {
                tokio::spawn(self.signer.sign_attestation(&d, pk, &g, &r));
                set.spawn(self.signer.sign_attestation(&d, pk, &g, &r));
            });
        }
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.misses.len(), 3, "{misses}");
    assert!(misses.contains(" later calls .sign_block("), "{misses}");
    assert!(misses.contains(" spawned calls .sign_attestation("), "{misses}");
}

/// A trait bridge forwards the call of the same name. Any other method of a
/// trait impl, and an inherent method, is held to the rule.
#[test]
fn only_a_trait_bridge_of_the_same_name_forwards_a_call() {
    let src = r#"
        impl RegistrationSigner for Arc<dyn ValidatorSigner> {
            async fn sign_builder_registration(&self, r: &R, pk: &P, v: [u8; 4]) -> Res {
                (**self).sign_builder_registration(r, pk, v).await
            }
            async fn sign_proposer_preferences(&self, p: &P) -> Res {
                (**self).sign_builder_request_auth(p).await
            }
        }
        impl Wrapper {
            async fn sign_block(&self) -> Res {
                self.inner.sign_block().await
            }
        }
    "#;
    let scan = scan_scope_src("crates/builder/src/traits.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.scoped, 1, "{misses}");
    assert_eq!(scan.misses.len(), 2, "{misses}");
    assert!(misses.contains("Arc::sign_proposer_preferences calls .sign_builder_request_auth("));
    assert!(misses.contains("Wrapper::sign_block calls .sign_block("));
}

#[test]
fn test_only_code_is_skipped_and_feature_gated_code_is_not() {
    let src = r#"
        #[cfg(test)]
        mod tests {
            fn fixture(&self) { self.signer.sign_block(&h, s, pk, &f, &r); }
        }
        #[test]
        fn direct() { signer.sign_block(&h, s, pk, &f, &r); }
        #[cfg(all(test, feature = "slow"))]
        fn slow() { signer.sign_block(&h, s, pk, &f, &r); }
        impl Service {
            #[cfg(test)]
            fn hook(&self) { self.signer.sign_block(&h, s, pk, &f, &r); }
        }
        #[cfg(any(test, feature = "test-utils"))]
        fn shipped_with_a_feature(&self) { self.signer.sign_block(&h, s, pk, &f, &r); }
        #[cfg(not(test))]
        fn production(&self) { self.signer.sign_block(&h, s, pk, &f, &r); }
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.misses.len(), 2, "{misses}");
    assert!(misses.contains("shipped_with_a_feature") && misses.contains(" production calls"));
}

/// Macros at any depth: their tokens are code when they parse, `include!`
/// in any form fails closed, and tokens that do not parse fail closed when
/// they name a sign method, a scope name, a module or a macro definition.
#[test]
fn macros_at_any_depth_are_scanned_or_fail_closed() {
    let src = format!(
        "{WRAPPER}{}",
        r#"
        fn scoped(&self) {
            tracing::debug!("{:?}", under_admission(&f, self.signer.sign_block(&h, s, pk, &g, &r)));
        }
        fn listed(&self) {
            let all = vec![format!("{:?}", self.signer.sign_attestation(&d, pk, &g, &r))];
        }
        fn selected(&self) {
            tokio::select! {
                sig = self.signer.sign_block(&h, s, pk, &g, &r) => sig,
                _ = stop.cancelled() => return,
            }
        }
        fn included(&self) {
            r#include!("unscoped.rs");
            core::r#include!("unscoped.rs");
            std::include!("unscoped.rs");
            if ready { core::include!("unscoped.rs"); }
            let x = vec![include!("unscoped.rs")];
        }
        fn hidden_module() {
            items! { mod hidden; }
        }
        fn pathed_module() {
            items! { #[path = "unscoped.rs"] mod pathed { } }
        }
        macro_rules! inline_module {
            ($name:ident) => { pub mod $name { pub fn f() {} } };
        }
        macro_rules! outline_module {
            ($name:ident) => { mod $name; };
        }
        macro_rules! sign_it {
            ($s:expr) => { $s.sign_block(&h, s, pk, &g, &r) };
        }
        macro_rules! scope_it {
            ($f:expr) => { under_admission(&fence, $f) };
        }
        use core::include as inc;
    "#
    );
    let scan = scan_scope_src("crates/rvc/src/example.rs", &src).expect("parse");
    let misses = scan.misses.join("\n");
    assert_eq!(scan.scoped, 1, "{misses}");
    for expected in [
        " listed calls .sign_attestation(",
        " selected names sign_block in a select!",
        " hidden_module names mod in a items!",
        " pathed_module names #[path] in a items!",
        "names mod in a macro_rules!",
        "names sign_block in a macro_rules!",
        "names under_admission in a macro_rules!",
        "imports or renames include",
    ] {
        assert!(misses.contains(expected), "{expected:?} must be a miss: {misses}");
    }
    assert_eq!(misses.matches(" included uses include!").count(), 5, "{misses}");
    assert_eq!(
        misses.matches("names mod in a macro_rules!").count(),
        1,
        "only the out-of-line module of outline_module fails; inline_module is code: {misses}"
    );
    assert_eq!(scan.misses.len(), 13, "{misses}");
}

/// syn reads Unicode text, so a call after non-ASCII text is still found and
/// named by its fn.
#[test]
fn a_call_after_non_ascii_text_is_found() {
    let wide = "\u{2014}".repeat(40);
    let src = format!(
        "fn note() {{ let n = \"{wide}\"; }}\nfn production(&self) {{\n    let n = '\u{2014}';\n    self.signer.sign_block(&h, s, pk, &f, &r);\n}}\n#[cfg(test)]\nmod tests {{}}\n"
    );
    let scan = scan_scope_src("crates/rvc/src/wide.rs", &src).expect("parse");
    assert_eq!(
        scan.misses,
        ["crates/rvc/src/wide.rs: production calls .sign_block( outside an admission scope"]
    );
}

/// The module walk follows production `mod` declarations, also into a
/// `tests` directory and through inline modules. A module it cannot follow
/// fails closed, wherever it is.
#[test]
fn the_module_walk_follows_production_modules_only() {
    let files = std::collections::BTreeMap::from([
        ("c/src/lib.rs", "mod a; mod tests; #[cfg(test)] mod unit; mod i { mod j; }"),
        ("c/src/a.rs", "mod b;"),
        ("c/src/a/b.rs", "fn b() {}"),
        ("c/src/tests/mod.rs", "fn shipped() {}"),
        ("c/src/unit.rs", "fn not_reached() {}"),
        ("c/src/i/j.rs", "fn nested() {}"),
    ]);
    let read = |rel: &str| files.get(rel).map(|src| src.to_string());
    let walked: BTreeSet<String> = production_files("c", &["c/src/lib.rs".to_string()], &read)
        .expect("walk")
        .into_iter()
        .map(|file| file.rel)
        .collect();
    let expected =
        ["c/src/lib.rs", "c/src/a.rs", "c/src/a/b.rs", "c/src/tests/mod.rs", "c/src/i/j.rs"];
    assert_eq!(walked, expected.iter().map(|rel| rel.to_string()).collect());

    for (lib, why) in [
        ("mod missing;", "no file for the module"),
        ("#[path = \"x.rs\"] mod z;", "has a #[path]"),
        ("mod i { #[path = \"k.rs\"] mod k; }", "has a #[path]"),
        ("#[cfg_attr(not(test), path = \"x.rs\")] mod stub;", "has a #[cfg_attr]"),
        ("include!(\"other.rs\");", "include!"),
        ("core::r#include!(\"other.rs\");", "include!"),
        ("std::include!(\"other.rs\");", "include!"),
        ("fn f( {", "cannot parse"),
    ] {
        let read = |rel: &str| (rel == "d/src/lib.rs").then(|| lib.to_string());
        let err =
            production_files("d", &["d/src/lib.rs".to_string()], &read).err().unwrap_or_default();
        assert!(err.contains(why), "{lib:?} must fail closed with {why:?}: {err:?}");
    }
}

/// A module inside a fn body, and a `#[path]` or `cfg_attr` module the walk
/// did not reach, fail the file.
#[test]
fn a_module_the_walk_cannot_follow_fails_the_file() {
    let src = r#"
        fn f(&self) {
            #[path = "unscoped.rs"]
            mod hidden;
            hidden::run(&self.signer);
        }
        fn g() {
            mod plain;
        }
        #[cfg_attr(not(test), path = "unscoped.rs")]
        mod stub;
        macro_rules! emit {
            ({ $($t:tt)* }) => { $($t)* };
        }
        emit!({ mod hidden_by_macro; });
        emit!({ mod inline_in_macro { fn f() {} } });
    "#;
    let scan = scan_scope_src("crates/rvc/src/example.rs", src).expect("parse");
    let misses = scan.misses.join("\n");
    for expected in [
        " f the module hidden has a #[path]",
        " g declares the out-of-line module plain inside a fn",
        "the module stub has a #[cfg_attr]",
        "declares the out-of-line module hidden_by_macro inside a macro",
    ] {
        assert!(misses.contains(expected), "{expected:?} must be a miss: {misses}");
    }
    assert_eq!(scan.misses.len(), 4, "an inline module in a macro is code: {misses}");
}

/// The crate list comes from `[workspace].members`, with `[lib].path`
/// targets. A member or a named target that is missing fails closed.
#[test]
fn the_crate_list_follows_the_workspace_manifest() {
    let files = std::collections::BTreeMap::from([
        ("crates/a/Cargo.toml", "[lib]\npath = \"src/custom.rs\""),
        ("crates/a/src/main.rs", "fn main() {}"),
        ("crates/a/src/custom.rs", "fn f() {}"),
        ("tools/b/Cargo.toml", "[[bin]]\nname = \"b\"\npath = \"src/b.rs\""),
        ("tools/b/src/b.rs", "fn main() {}"),
    ]);
    let read = |rel: &str| files.get(rel).map(|src| src.to_string());
    let no_bins = |_: &str| Vec::new();
    let crates =
        member_crates("[workspace]\nmembers = [\"crates/a\", \"tools/b\"]", &read, &no_bins)
            .expect("members");
    assert_eq!(
        crates,
        [
            (
                "crates/a".to_string(),
                vec!["crates/a/src/custom.rs".to_string(), "crates/a/src/main.rs".to_string()]
            ),
            ("tools/b".to_string(), vec!["tools/b/src/b.rs".to_string()]),
        ]
    );
    for manifest in [
        "[workspace]\nmembers = [\"crates/gone\"]",
        "[workspace]\nmembers = [\"crates/*\"]",
        "[package]\nname = \"x\"",
    ] {
        assert!(member_crates(manifest, &read, &no_bins).is_err(), "{manifest:?} must fail");
    }
    let missing =
        std::collections::BTreeMap::from([("crates/m/Cargo.toml", "[lib]\npath = \"src/x.rs\"")]);
    let read_missing = |rel: &str| missing.get(rel).map(|src| src.to_string());
    let err = member_crates("[workspace]\nmembers = [\"crates/m\"]", &read_missing, &no_bins)
        .expect_err("a missing named target must fail");
    assert!(err.contains("the target src/x.rs is missing"), "{err}");
}

/// An exemption whose crate passes the rule, or is gone, fails.
#[test]
fn a_stale_exemption_fails() {
    let (exempt, _) = UNSCOPED_CRATES[0];
    let passing = ScopeScan { scoped: 3, ..ScopeScan::default() };
    let mut scans = std::collections::BTreeMap::from([(exempt.to_string(), passing)]);
    let misses = scope_misses(&scans).join("\n");
    assert!(misses.contains(&format!("{exempt} passes the rule")), "{misses}");
    for (crate_dir, _) in &UNSCOPED_CRATES[1..] {
        assert!(misses.contains(&format!("{crate_dir} is not a scanned crate")), "{misses}");
    }
    let failing = ScopeScan { misses: vec!["x".to_string()], ..ScopeScan::default() };
    scans.insert(exempt.to_string(), failing);
    assert!(!scope_misses(&scans).iter().any(|miss| miss.contains(exempt)));
}

const UNBOUND_ALLOWED_DIRS: &[&str] = &["crates/signer-server/src/"];
const UNBOUND_DEFINITION: &str = "pubfnunbound()";
const UNBOUND_DEFINITION_FILE: &str = "crates/signer/src/lib.rs";
const UNBOUND_REGISTRATION_FILE: &str = "crates/builder/src/service.rs";
const UNBOUND_REGISTRATION_SCOPE: &str = "::unbound(),self.signer.sign_builder_registration(";

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The identifier that ends just before byte `at`.
fn ident_before(bytes: &[u8], at: usize) -> &[u8] {
    let start = bytes[..at].iter().rposition(|byte| !is_ident_byte(*byte)).map_or(0, |i| i + 1);
    &bytes[start..at]
}

/// Bytes of a char escape after its backslash: `\n`, `\x7f`, `\u{1F600}`.
fn char_escape_len(after: &[u8]) -> Option<usize> {
    match after.first()? {
        b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => Some(1),
        b'x' => after.get(1..3)?.iter().all(u8::is_ascii_hexdigit).then_some(3),
        b'u' => {
            if after.get(1) != Some(&b'{') {
                return None;
            }
            let digits = after[2..].iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
            ((1..=6).contains(&digits) && after.get(2 + digits) == Some(&b'}'))
                .then_some(3 + digits)
        }
        _ => None,
    }
}

/// `src` with each comment, string literal and char literal replaced by
/// spaces. Newlines stay, so a byte offset and a line number are the same as
/// in `src`. It knows plain, byte and C strings (`"…"`, `b"…"`, `c"…"`), their
/// raw forms (`r#"…"#`, `br`, `cr`), raw identifiers, char and byte literals,
/// lifetimes, and line and nested block comments. Any other literal form, and
/// any unterminated comment or literal, is an error: the caller fails closed.
fn mask_comments_and_literals(src: &str) -> Result<Vec<u8>, String> {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut index = 0;
    while index < bytes.len() {
        let rest = &bytes[index..];
        let prev_ident = index > 0 && is_ident_byte(bytes[index - 1]);
        if rest.starts_with(b"//") {
            let end = src[index..].find('\n').map_or(bytes.len(), |offset| index + offset);
            blank(&mut out, index, end);
            index = end;
        } else if rest.starts_with(b"/*") {
            let mut depth = 0usize;
            let mut at = index;
            loop {
                if at + 1 >= bytes.len() {
                    return Err(format!("unterminated block comment at byte {index}"));
                }
                if bytes[at..].starts_with(b"/*") {
                    depth += 1;
                    at += 2;
                } else if bytes[at..].starts_with(b"*/") {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    at += 1;
                }
            }
            blank(&mut out, index, at);
            index = at;
        } else if !prev_ident && [&b"r"[..], b"br", b"cr"].iter().any(|p| rest.starts_with(p)) {
            let prefix = if rest[0] == b'r' { 1 } else { 2 };
            let mut at = index + prefix;
            let hashes = bytes[at..].iter().take_while(|byte| **byte == b'#').count();
            at += hashes;
            match bytes.get(at) {
                Some(b'"') => {}
                // `r#ident`, a raw identifier.
                Some(next) if prefix == 1 && hashes == 1 && is_ident_byte(*next) => {
                    index = at;
                    continue;
                }
                // An identifier that starts with `r`, `br` or `cr`.
                _ if hashes == 0 => {
                    index += 1;
                    continue;
                }
                _ => return Err(format!("unknown raw literal form at byte {index}")),
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let Some(offset) = src[at + 1..].find(&close) else {
                return Err(format!("unterminated raw string at byte {index}"));
            };
            let end = at + 1 + offset + close.len();
            blank(&mut out, index, end);
            index = end;
        } else if rest[0] == b'"' {
            let prefix = ident_before(bytes, index);
            if !(prefix.is_empty() || prefix == b"b" || prefix == b"c") {
                return Err(format!("unknown string prefix at byte {index}"));
            }
            if index > 0 && bytes[index - 1] == b'#' {
                return Err(format!("unknown raw literal form at byte {index}"));
            }
            let mut at = index + 1;
            loop {
                match bytes.get(at) {
                    None => return Err(format!("unterminated string at byte {index}")),
                    Some(b'\\') => at += 2,
                    Some(b'"') => break,
                    Some(_) => at += 1,
                }
            }
            blank(&mut out, index, at + 1);
            index = at + 1;
        } else if rest[0] == b'\'' {
            let prefix = ident_before(bytes, index);
            if !(prefix.is_empty() || prefix == b"b") {
                return Err(format!("unknown char prefix at byte {index}"));
            }
            if rest.get(1) == Some(&b'\\') {
                let Some(escape) = char_escape_len(&rest[2..]) else {
                    return Err(format!("unknown char escape at byte {index}"));
                };
                if rest.get(2 + escape) != Some(&b'\'') {
                    return Err(format!("unterminated char literal at byte {index}"));
                }
                let end = index + 2 + escape + 1;
                blank(&mut out, index, end);
                index = end;
                continue;
            }
            let Some(next) = src[index + 1..].chars().next() else {
                return Err(format!("unterminated char literal at byte {index}"));
            };
            let width = next.len_utf8();
            if bytes.get(index + 1 + width) == Some(&b'\'') {
                blank(&mut out, index, index + width + 2);
                index += width + 2;
            } else if prefix.is_empty() && (next.is_alphabetic() || next == '_') {
                // A lifetime or a label.
                index += 1;
            } else {
                return Err(format!("unknown char literal form at byte {index}"));
            }
        } else {
            index += 1;
        }
    }
    Ok(out)
}

/// The code bytes from `from` on, without whitespace, up to `len` bytes.
fn compact_from(code: &[u8], from: usize, len: usize) -> Vec<u8> {
    code[from..].iter().copied().filter(|byte| !byte.is_ascii_whitespace()).take(len).collect()
}

/// Production `::unbound` paths of `rel`, outside the allowed directories.
fn unbound_sites(rel: &str, src: &str) -> Vec<String> {
    if UNBOUND_ALLOWED_DIRS.iter().any(|dir| rel.starts_with(dir)) {
        return Vec::new();
    }
    let code = match mask_comments_and_literals(src) {
        Ok(code) => code,
        Err(reason) => return vec![format!("{rel}: cannot parse ({reason}); fails closed")],
    };
    // Literals and comments are blanked byte for byte, so the masked text
    // is valid UTF-8 with the same lines.
    let cutoff = tests_module_line(&String::from_utf8_lossy(&code));
    let mut sites = Vec::new();
    let mut at = 0;
    while at + 1 < code.len() {
        if &code[at..at + 2] != b"::" {
            at += 1;
            continue;
        }
        let path_at = at;
        at += 2;
        let mut name = at;
        while code.get(name).is_some_and(u8::is_ascii_whitespace) {
            name += 1;
        }
        let named = code[name..].starts_with(b"unbound")
            && !code.get(name + "unbound".len()).copied().is_some_and(is_ident_byte);
        if !named {
            continue;
        }
        let line_no = line_of(src, path_at);
        if cutoff.is_some_and(|cutoff| line_no >= cutoff) {
            break;
        }
        let scope = UNBOUND_REGISTRATION_SCOPE.as_bytes();
        if rel == UNBOUND_REGISTRATION_FILE && compact_from(&code, path_at, scope.len()) == scope {
            continue;
        }
        sites.push(format!("{rel}:{line_no} names BeaconAdmission::unbound"));
    }
    let definition = UNBOUND_DEFINITION.as_bytes();
    let has_definition = compact_from(&code, 0, code.len())
        .windows(definition.len())
        .any(|window| window == definition);
    if rel == UNBOUND_DEFINITION_FILE && !has_definition {
        sites.push(format!("{rel}: the definition of BeaconAdmission::unbound moved"));
    }
    sites
}

#[test]
fn unbound_admission_is_named_only_in_the_signer_server() {
    let root = workspace_root();
    let mut files = Vec::new();
    for parent in ["crates", "bin"] {
        let Ok(entries) = std::fs::read_dir(root.join(parent)) else {
            continue;
        };
        for entry in entries.flatten() {
            collect_rs(&entry.path().join("src"), &mut files);
        }
    }
    assert!(
        files.iter().any(|path| path.ends_with("crates/signer-server/src/sign_plan.rs")),
        "the scan must reach the signer server"
    );
    let mut sites = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        sites.extend(unbound_sites(&rel, &src));
    }
    assert!(
        sites.is_empty(),
        "BeaconAdmission::unbound never revokes; only the signer server may use it:\n{}",
        sites.join("\n")
    );
}

#[test]
fn unbound_scan_finds_aliases_and_skips_comments_and_tests() {
    let src = r#"
        // BeaconAdmission::unbound() in a comment does not count.
        fn direct() {
            signer::with_beacon_admission(signer::BeaconAdmission::unbound(), fut);
        }
        fn aliased() {
            let scope = Scope :: unbound ();
            let made = None.unwrap_or_else(Scope::unbound);
            let gate = InflightGate::unbounded();
        }
        #[cfg(test)]
        mod tests {
            fn fixture() {
                let _ = BeaconAdmission::unbound();
            }
        }
    "#;
    let sites = unbound_sites("crates/rvc/src/example.rs", src);
    assert_eq!(sites.len(), 3, "{sites:?}");
    assert!(unbound_sites("crates/signer-server/src/sign_plan.rs", src).is_empty());
    let moved = unbound_sites(UNBOUND_DEFINITION_FILE, "fn other() {}");
    assert_eq!(moved.len(), 1, "{moved:?}");

    let registration = r#"
        fn sign_registration() {
            signer::with_beacon_admission(
                signer::BeaconAdmission::unbound(),
                self.signer.sign_builder_registration(&registration, &pk, fork),
            );
        }
        fn sign_preferences() {
            signer::with_beacon_admission(
                signer::BeaconAdmission::unbound(),
                self.signer.sign_proposer_preferences(&prefs, &pk, &schedule, &root),
            );
        }
    "#;
    let sites = unbound_sites(UNBOUND_REGISTRATION_FILE, registration);
    assert_eq!(sites.len(), 1, "only builder registration is the exception: {sites:?}");
    assert_eq!(
        unbound_sites("crates/builder/src/other.rs", registration).len(),
        2,
        "the exception holds only in the builder service file"
    );
}

/// Byte offsets stay right after non-ASCII text, so a production use just
/// above the tests module is still found.
#[test]
fn unbound_scan_keeps_byte_offsets_after_non_ascii_text() {
    let wide = format!(
        "fn production() {{\n    let note = \"{}\";\n    let scope = signer::BeaconAdmission::unbound();\n}}\n#[cfg(test)]\nmod tests {{\n}}\n",
        "\u{2014}".repeat(40)
    );
    let sites = unbound_sites("crates/rvc/src/wide.rs", &wide);
    assert_eq!(sites, vec!["crates/rvc/src/wide.rs:3 names BeaconAdmission::unbound"]);
}

/// A string or char literal that looks like a comment does not hide a
/// production use, and a literal that holds `::unbound` is not a use.
#[test]
fn unbound_scan_reads_string_and_char_literals() {
    let literals = r##"
        fn production<'a>(url: &'a str) {
            let url = "http://x"; let a = Scope::unbound();
            let open = "/*"; let b = Scope::unbound();
            let quote = '"'; let c = Scope::unbound();
            let text = "::unbound"; let raw = r#"::unbound "#;
            let escaped = "\"::unbound"; let byte = b'\'';
        }
    "##;
    let sites = unbound_sites("crates/rvc/src/literals.rs", literals);
    assert_eq!(sites.len(), 3, "the three calls count, the literals do not: {sites:?}");
}

/// A shape the scan cannot read fails closed.
#[test]
fn unbound_scan_fails_closed_on_an_unterminated_literal() {
    for broken in ["fn f() { let s = \"open; }", "fn f() { /* open }", "fn f() { r#\"open\" }"] {
        let sites = unbound_sites("crates/rvc/src/broken.rs", broken);
        assert!(
            sites.iter().any(|site| site.contains("cannot parse")),
            "{broken:?} must fail closed: {sites:?}"
        );
    }
}

/// An escaped quote char literal ends at its own closing quote, so the
/// tokens after it are read as code.
#[test]
fn unbound_scan_reads_escaped_char_literals() {
    let src = "fn production() {\n    foo!('\\'','\\\"'); let a = Scope::unbound(); let b = \"x\";\n    let c = b'\\''; let d = Scope::unbound(); let e = '\\u{1F600}';\n}\n";
    let sites = unbound_sites("crates/rvc/src/chars.rs", src);
    assert_eq!(sites.len(), 2, "both calls count: {sites:?}");
}

/// A raw C string is a raw literal: a backslash in it is no escape.
#[test]
fn unbound_scan_reads_raw_c_strings() {
    let src = "fn production() {\n    let s = cr#\"\\\"#; let a = Scope::unbound(); let b = \"x\";\n    let t = c\"y\"; let u = cr\"\\\"; let c = Scope::unbound();\n}\n";
    let sites = unbound_sites("crates/rvc/src/cstr.rs", src);
    assert_eq!(sites.len(), 2, "both calls count: {sites:?}");
}

/// Text inside a literal or a comment that looks like the tests module does
/// not end the production code.
#[test]
fn unbound_scan_finds_the_tests_module_in_code_only() {
    let src = "fn production() {\n    let doc = r#\"\n#[cfg(test)]\nmod tests {\n\"#;\n    /*\n#[cfg(test)]\nmod tests {\n*/\n    let a = Scope::unbound();\n}\n#[cfg(test)]\nmod tests {\n    fn fixture() { let _ = Scope::unbound(); }\n}\n";
    let sites = unbound_sites("crates/rvc/src/module.rs", src);
    assert_eq!(sites, vec!["crates/rvc/src/module.rs:10 names BeaconAdmission::unbound"]);
}

/// A literal form that the scan does not know fails closed.
#[test]
fn unbound_scan_fails_closed_on_an_unknown_literal_form() {
    for unknown in [
        "fn f() { let s = z\"x\"; }",
        "fn f() { let s = zr#\"x\"#; }",
        "fn f() { let c = '\\q'; }",
        "fn f() { let c = ' '; let d = ' ; }",
        "fn f() { let c = '\\u{zz}'; }",
    ] {
        let sites = unbound_sites("crates/rvc/src/unknown.rs", unknown);
        assert!(
            sites.iter().any(|site| site.contains("cannot parse")),
            "{unknown:?} must fail closed: {sites:?}"
        );
    }
}
