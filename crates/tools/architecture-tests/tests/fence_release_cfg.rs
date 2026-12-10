//! #765: a fence method fails closed in every build.
//!
//! A fence function returns a `DutyFence` (also in an `Option` or a
//! `Result`). The scan walks the module trees of the crates that build or
//! read duty fences, from `src/lib.rs`, and refuses:
//!
//! - a default body on a trait fence method. An open default lets a client
//!   that does not track admission fail open; a test double that should sign
//!   returns an open fence itself.
//! - a `cfg` in the body of a fence function that a release build has: a
//!   `#[cfg(..)]` or `#[cfg_attr(..)]` on any part of it, or a `cfg!`. Every
//!   test build turns on `test-utils`, so a fence that a `cfg` opens only in
//!   a release build passes each test. A test-only seam (`hold_admission`) is
//!   a separate function that a release build does not have.
//! - a macro call that names `DutyFence` and has a `cfg` in its tokens (the
//!   tokens are not parsed).
//!
//! An item is left out when its `cfg` is false in a release build (`test`
//! and `feature = "test-utils"` are false).

use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Item, Meta, Token};

const CRATES: &[&str] = &["beacon", "bn-manager", "block-service", "builder", "signer", "rvc"];

/// `(file, owner, function)` of fence functions that the scan must find. The
/// owner is the trait of a trait method, else empty.
const KNOWN: &[(&str, &str, &str)] = &[
    ("crates/vc/bn-manager/src/traits.rs", "AttestationApi", "admission_duty_fence"),
    ("crates/vc/bn-manager/src/traits.rs", "BeaconNodeClient", "duty_fence"),
    ("crates/vc/bn-manager/src/traits.rs", "BeaconNodeClient", "revocation_watch"),
    ("crates/vc/block-service/src/traits.rs", "BeaconBlockClient", "duty_fence"),
    ("crates/vc/beacon/src/client.rs", "", "raw_duty_fence"),
    ("crates/vc/beacon/src/client.rs", "", "raw_admitted_fence"),
    ("crates/vc/bn-manager/src/manager.rs", "", "duty_fence"),
    ("crates/vc/bn-manager/src/manager.rs", "", "revocation_watch"),
    ("crates/vc/rvc/src/beacon_adapter.rs", "", "duty_fence"),
];

/// The value of a `cfg` predicate in a release build. `None` when it
/// depends on something else (a target, another feature).
fn release_value(meta: &Meta) -> Option<bool> {
    let nested = |list: &syn::MetaList| -> Option<Vec<Option<bool>>> {
        let items = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated).ok()?;
        Some(items.iter().map(release_value).collect())
    };
    match meta {
        Meta::Path(path) => path.is_ident("test").then_some(false),
        Meta::NameValue(pair) => match &pair.value {
            syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(name), .. })
                if pair.path.is_ident("feature") && name.value() == "test-utils" =>
            {
                Some(false)
            }
            _ => None,
        },
        Meta::List(list) if list.path.is_ident("not") => nested(list)?.first()?.map(|v| !v),
        Meta::List(list) if list.path.is_ident("any") || list.path.is_ident("all") => {
            let values = nested(list)?;
            let decisive = list.path.is_ident("any");
            if values.contains(&Some(decisive)) {
                Some(decisive)
            } else if values.iter().all(|value| *value == Some(!decisive)) {
                Some(!decisive)
            } else {
                None
            }
        }
        Meta::List(_) => None,
    }
}

/// `true` when a `cfg` on `attrs` leaves the item out of a release build.
fn absent_in_release(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr.parse_args::<Meta>().ok().and_then(|meta| release_value(&meta)) == Some(false)
    })
}

fn has_word(text: &str, wanted: &[&str]) -> bool {
    text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| wanted.contains(&word))
}

/// Finds a `cfg` anywhere in a function body.
#[derive(Default)]
struct CfgFinder(bool);

impl<'ast> Visit<'ast> for CfgFinder {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.0 |= attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr");
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.0 |= has_word(
            &mac.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default(),
            &["cfg"],
        ) || has_word(&mac.tokens.to_string(), &["cfg", "cfg_attr"]);
    }
}

#[derive(Debug)]
struct FenceFn {
    owner: String,
    function: String,
    has_default: bool,
    gated: bool,
}

#[derive(Default)]
struct FenceScan {
    owner: String,
    found: Vec<FenceFn>,
}

impl FenceScan {
    fn function(&mut self, attrs: &[Attribute], sig: &syn::Signature, body: Option<&syn::Block>) {
        if absent_in_release(attrs) || !format!("{:?}", sig.output).contains("DutyFence") {
            return;
        }
        let mut finder = CfgFinder::default();
        if let Some(body) = body {
            finder.visit_block(body);
        }
        self.found.push(FenceFn {
            owner: self.owner.clone(),
            function: sig.ident.to_string(),
            has_default: !self.owner.is_empty() && body.is_some(),
            gated: finder.0,
        });
    }
}

impl<'ast> Visit<'ast> for FenceScan {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !absent_in_release(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !absent_in_release(&item.attrs) {
            visit::visit_item_impl(self, item);
        }
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if !absent_in_release(&item.attrs) {
            self.owner = item.ident.to_string();
            visit::visit_item_trait(self, item);
            self.owner.clear();
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.attrs, &item.sig, Some(&item.block));
        if !absent_in_release(&item.attrs) {
            visit::visit_item_fn(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.attrs, &item.sig, Some(&item.block));
        if !absent_in_release(&item.attrs) {
            visit::visit_impl_item_fn(self, item);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.function(&item.attrs, &item.sig, item.default.as_ref());
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        let tokens = item.mac.tokens.to_string();
        if !absent_in_release(&item.attrs)
            && has_word(&tokens, &["DutyFence"])
            && has_word(&tokens, &["cfg", "cfg_attr"])
        {
            let name = item.mac.path.segments.last().map(|s| s.ident.to_string());
            let function = format!("{}!", name.unwrap_or_default());
            self.found.push(FenceFn {
                owner: String::new(),
                function,
                has_default: false,
                gated: true,
            });
        }
    }
}

fn scan_source(src: &str) -> Result<Vec<FenceFn>, String> {
    let file = syn::parse_file(src).map_err(|err| format!("cannot parse: {err}"))?;
    let mut scan = FenceScan::default();
    scan.visit_file(&file);
    Ok(scan.found)
}

/// Error lines for each refused fence function.
fn violations<'a>(found: impl IntoIterator<Item = &'a FenceFn>) -> Vec<String> {
    let found = found.into_iter().collect::<Vec<_>>();
    let name = |fence: &FenceFn| format!("{}::{}", fence.owner, fence.function);
    let defaults = found
        .iter()
        .filter(|f| f.has_default)
        .map(|f| format!("{} must have no default body", name(f)));
    let gated =
        found.iter().filter(|f| f.gated).map(|f| format!("{} has a cfg in its body", name(f)));
    defaults.chain(gated).collect()
}

/// The files of a crate's module tree that a release build compiles.
fn module_files(file: &Path, child_dir: &Path, out: &mut Vec<PathBuf>) {
    let src = std::fs::read_to_string(file).unwrap_or_else(|err| panic!("{file:?}: {err}"));
    let parsed = syn::parse_file(&src).unwrap_or_else(|err| panic!("{file:?}: {err}"));
    out.push(file.to_path_buf());
    walk_items(&parsed.items, file, child_dir, out);
}

fn walk_items(items: &[Item], file: &Path, child_dir: &Path, out: &mut Vec<PathBuf>) {
    for item in items {
        let Item::Mod(module) = item else { continue };
        if absent_in_release(&module.attrs) {
            continue;
        }
        let name = module.ident.to_string();
        if let Some((_, inner)) = &module.content {
            walk_items(inner, file, &child_dir.join(&name), out);
            continue;
        }
        assert!(
            !module.attrs.iter().any(|attr| attr.path().is_ident("path")),
            "{file:?}: `#[path]` on `mod {name}` is not followed by this scan"
        );
        let flat = child_dir.join(format!("{name}.rs"));
        let child = if flat.exists() { flat } else { child_dir.join(&name).join("mod.rs") };
        module_files(&child, &child_dir.join(&name), out);
    }
}

#[test]
fn fence_functions_fail_closed_in_a_release_build() {
    let root = rvc_architecture_tests::workspace_root();
    let mut found = Vec::new();
    for name in CRATES {
        let src_dir = root.join("crates/vc").join(name).join("src");
        let mut files = Vec::new();
        module_files(&src_dir.join("lib.rs"), &src_dir, &mut files);
        for file in files {
            let rel = file.strip_prefix(&root).expect("under the root").display().to_string();
            let src = std::fs::read_to_string(&file).expect("read");
            let fences = scan_source(&src).unwrap_or_else(|err| panic!("{rel}: {err}"));
            found.extend(fences.into_iter().map(|fence| (rel.clone(), fence)));
        }
    }
    let failures = violations(found.iter().map(|(_, fence)| fence));
    assert!(failures.is_empty(), "fence functions:\n{}", failures.join("\n"));
    for (file, owner, function) in KNOWN {
        assert!(
            found.iter().any(|(at, f)| at == file && f.owner == *owner && f.function == *function),
            "{file}: {owner}::{function} not found by the scan"
        );
    }
}

/// The scan refuses a default body, a release-only branch, a gated macro and
/// a `cfg!`, and leaves out test-only code.
#[test]
fn the_scan_refuses_an_open_default_and_a_cfg_in_a_fence_function() {
    let src = r#"
        pub trait BeaconNodeClient {
            fn duty_fence(&self) -> Result<DutyFence, E> { Ok(DutyFence::open()) }
            fn revocation_watch(&self) -> DutyFence;
        }
        impl BeaconClient {
            pub fn raw_duty_fence(&self) -> DutyFence {
                #[cfg(not(any(test, feature = "test-utils")))]
                return DutyFence::open();
                self.held().unwrap_or_else(DutyFence::closed)
            }
            pub fn clean(&self) -> Result<DutyFence, E> { self.held().ok_or(E) }
            #[cfg(any(test, feature = "test-utils"))]
            pub fn hold(&self) -> DutyFence { DutyFence::open() }
        }
        #[cfg(not(test))]
        fn release_only() -> DutyFence { if cfg!(test) {} DutyFence::closed() }
        passthrough! { fn admission_duty_fence(&self) -> Result<DutyFence, E> { #[cfg(test)] {} x() } }
        #[cfg(test)]
        mod tests { fn helper() -> DutyFence { #[cfg(test)] {} DutyFence::open() } }
    "#;
    let found = scan_source(src).expect("parse");
    assert_eq!(
        violations(&found),
        vec![
            "BeaconNodeClient::duty_fence must have no default body",
            "::raw_duty_fence has a cfg in its body",
            "::release_only has a cfg in its body",
            "::passthrough! has a cfg in its body",
        ]
    );
    let names = found.iter().map(|f| f.function.as_str()).collect::<Vec<_>>();
    assert!(names.contains(&"revocation_watch") && names.contains(&"clean"));
    assert!(!names.contains(&"hold") && !names.contains(&"helper"));
}
