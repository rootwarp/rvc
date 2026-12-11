//! Reviewed allow-list for production `unsafe` in beacon-node crates.
//!
//! The workspace lint is `unsafe_code = "deny"`.
//! A file on this list sets `#![allow(unsafe_code)]`.
//! Each `unsafe` block has a `// SAFETY:` comment.
//! The scan parses each file with `syn`.
//! An item whose attribute is `cfg(test)` is not production.
//! A file-level `#![cfg(test)]` applies to that file only.
//! The decision record is `docs/decisions/eth-swarm-monorepo.md`.

use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Attribute, ImplItem, Item, Meta, TraitItem};

/// Production files that may contain `unsafe`. The list is sorted.
const PRODUCTION_UNSAFE: &[&str] = &[
    "crates/bn/cl-node/src/bin/fake-service.rs",
    "crates/bn/cl-node/src/launch.rs",
    "crates/bn/cl-p2p/src/m2a_session/os_user.rs",
    "crates/bn/cl-verify-cache/src/persist.rs",
];

fn code_of(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

fn is_allow_attribute(code: &str) -> bool {
    code.contains("allow(unsafe_code)")
}

/// The attribute matches when its `cfg` argument is the path `test`.
fn is_exact_cfg_test(attr: &Attribute) -> bool {
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    list.path.is_ident("cfg")
        && attr
            .parse_args::<Meta>()
            .ok()
            .is_some_and(|meta| matches!(meta, Meta::Path(path) if path.is_ident("test")))
}

fn attrs_are_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_exact_cfg_test)
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        Item::Verbatim(_) => &[],
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(item) => &item.attrs,
        ImplItem::Fn(item) => &item.attrs,
        ImplItem::Type(item) => &item.attrs,
        ImplItem::Macro(item) => &item.attrs,
        ImplItem::Verbatim(_) => &[],
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(item) => &item.attrs,
        TraitItem::Fn(item) => &item.attrs,
        TraitItem::Type(item) => &item.attrs,
        TraitItem::Macro(item) => &item.attrs,
        TraitItem::Verbatim(_) => &[],
        _ => &[],
    }
}

fn foreign_item_attrs(item: &syn::ForeignItem) -> &[Attribute] {
    match item {
        syn::ForeignItem::Fn(item) => &item.attrs,
        syn::ForeignItem::Static(item) => &item.attrs,
        syn::ForeignItem::Type(item) => &item.attrs,
        syn::ForeignItem::Macro(item) => &item.attrs,
        syn::ForeignItem::Verbatim(_) => &[],
        _ => &[],
    }
}

/// The word `unsafe` outside a comment, a string, or a character literal.
fn masked_has_unsafe_word(text: &str) -> bool {
    let masked = rvc_architecture_tests::mask_comments_and_strings(text);
    let bytes = masked.as_bytes();
    let word = b"unsafe";
    bytes.windows(word.len()).enumerate().any(|(index, window)| {
        window == word
            && rvc_architecture_tests::ident_boundary_before(bytes, index)
            && bytes.get(index + word.len()).is_none_or(|byte| !is_ident_continue(*byte))
    })
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Production `unsafe` in one source file.
///
/// `syn` decides which items are `cfg(test)`. A field attribute and an
/// expression attribute stay inside the item. The scan still sees `unsafe`
/// in that item. If `syn` cannot parse the file, an `unsafe` word in the
/// code still counts.
fn file_has_production_unsafe(text: &str) -> bool {
    let Ok(file) = syn::parse_file(text) else {
        return masked_has_unsafe_word(text);
    };
    let file_is_test = file
        .attrs
        .iter()
        .any(|attr| matches!(attr.style, syn::AttrStyle::Inner(_)) && is_exact_cfg_test(attr));
    if file_is_test {
        return false;
    }
    let mut scan = ProductionUnsafe { hit: false };
    scan.visit_file(&file);
    scan.hit
}

struct ProductionUnsafe {
    hit: bool,
}

impl ProductionUnsafe {
    fn note_rendered(&mut self, rendered: &str) {
        if masked_has_unsafe_word(rendered) {
            self.hit = true;
        }
    }
}

impl<'ast> Visit<'ast> for ProductionUnsafe {
    fn visit_item(&mut self, item: &'ast Item) {
        if self.hit || attrs_are_cfg_test(item_attrs(item)) {
            return;
        }
        if let Item::Verbatim(tokens) = item {
            self.note_rendered(&tokens.to_string());
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if self.hit || attrs_are_cfg_test(impl_item_attrs(item)) {
            return;
        }
        if let ImplItem::Verbatim(tokens) = item {
            self.note_rendered(&tokens.to_string());
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if self.hit || attrs_are_cfg_test(trait_item_attrs(item)) {
            return;
        }
        if let TraitItem::Verbatim(tokens) = item {
            self.note_rendered(&tokens.to_string());
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        if self.hit || attrs_are_cfg_test(foreign_item_attrs(item)) {
            return;
        }
        if let syn::ForeignItem::Verbatim(tokens) = item {
            self.note_rendered(&tokens.to_string());
        }
        visit::visit_foreign_item(self, item);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_signature(&mut self, node: &'ast syn::Signature) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_signature(self, node);
    }

    fn visit_type_bare_fn(&mut self, node: &'ast syn::TypeBareFn) {
        if node.unsafety.is_some() {
            self.hit = true;
        }
        visit::visit_type_bare_fn(self, node);
    }

    fn visit_expr_unsafe(&mut self, _node: &'ast syn::ExprUnsafe) {
        self.hit = true;
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.note_rendered(&node.tokens.to_string());
    }
}

fn has_file_level_allow(text: &str) -> bool {
    text.lines().any(|line| {
        let code = code_of(line).trim();
        code == "#![allow(unsafe_code)]" || code.starts_with("#![allow(unsafe_code)]")
    })
}

fn walk_src(dir: &Path, root: &Path, hits: &mut Vec<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_src(&path, root, hits);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if !rel.contains("/src/") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {rel}: {err}"));
        if file_has_production_unsafe(&text) {
            hits.push(rel);
        }
    }
}

fn assert_safety_on_each_block(text: &str, path: &str) {
    let lines: Vec<&str> = text.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let code = code_of(line);
        if !code.contains("unsafe") || is_allow_attribute(code) {
            continue;
        }
        let start = index.saturating_sub(5);
        let has_safety = lines[start..=index].iter().any(|near| near.contains("// SAFETY:"));
        assert!(has_safety, "{path}:{} unsafe block has no // SAFETY: comment", index + 1);
    }
}

#[test]
fn production_unsafe_files_are_on_the_reviewed_list() {
    let root = rvc_architecture_tests::workspace_root();
    let mut hits = Vec::new();
    walk_src(&root.join("crates/bn"), &root, &mut hits);
    hits.sort();
    let mut listed: Vec<&str> = PRODUCTION_UNSAFE.to_vec();
    listed.sort_unstable();
    assert_eq!(listed, PRODUCTION_UNSAFE, "PRODUCTION_UNSAFE must stay sorted");

    for hit in &hits {
        assert!(
            PRODUCTION_UNSAFE.contains(&hit.as_str()),
            "production unsafe is not on the reviewed allow-list: {hit}"
        );
    }
    for path in PRODUCTION_UNSAFE {
        let text =
            fs::read_to_string(root.join(path)).unwrap_or_else(|err| panic!("read {path}: {err}"));
        assert!(has_file_level_allow(&text), "{path} must set #![allow(unsafe_code)]");
        assert!(
            hits.iter().any(|hit| hit == path),
            "{path} is on the allow-list and has no production unsafe"
        );
        assert_safety_on_each_block(&text, path);
    }
}

#[test]
fn cfg_test_unsafe_is_not_production() {
    let only_test = "fn prod() {}\n#[cfg(test)]\nfn t() { unsafe { let _ = 1; } }\n";
    assert!(!file_has_production_unsafe(only_test));
    let after = "#[cfg(test)]\nfn t() {}\nfn prod() { unsafe { let _ = 1; } }\n";
    assert!(file_has_production_unsafe(after));
    let whole_file = "#![cfg(test)]\nfn t() { unsafe { let _ = 1; } }\n";
    assert!(!file_has_production_unsafe(whole_file));
}

#[test]
fn five_bypasses_still_report_production_unsafe() {
    let cases = [
        (
            "inner attribute inside a module",
            "mod t { #![cfg(test)] }\nfn prod() { unsafe { let _ = 1; } }\n",
        ),
        (
            "quote character",
            "#[cfg(test)]\nfn t() -> char { '\"' }\nfn prod() { unsafe { let _ = 1; } }\n",
        ),
        (
            "brace character",
            "#[cfg(test)]\nconst C: char = '{';\nfn prod() { unsafe { let _ = 1; } }\n",
        ),
        (
            "brace in a comment",
            "#[cfg(test)]\nfn t() {} // {\nfn prod() { unsafe { let _ = 1; } }\n",
        ),
        (
            "struct field",
            "fn prod() {\n    let _ = S {\n        #[cfg(test)]\n        hook: None,\n        raw: unsafe { ffi() },\n    };\n}\n",
        ),
    ];
    for (name, src) in cases {
        assert!(file_has_production_unsafe(src), "{name} must still report production unsafe");
    }
}

#[test]
fn strings_comments_and_chars_do_not_hide_or_fake_unsafe() {
    let raw = "#[cfg(test)]\nfn t() { let _ = r#\" } unsafe \"#; }\nfn prod() { unsafe { let _ = 1; } }\n";
    assert!(
        file_has_production_unsafe(raw),
        "a raw string in a test item must not hide later unsafe"
    );
    let fake = "fn prod() {\n    let _ = \"unsafe\";\n    let _ = r#\"unsafe\"#;\n    // unsafe\n    /* unsafe */\n}\n";
    assert!(!file_has_production_unsafe(fake), "unsafe inside a string or a comment is not code");
}

#[test]
fn cl_chain_columns_cfg_test_unsafe_is_not_production() {
    let root = rvc_architecture_tests::workspace_root().join("crates/bn/cl-chain-columns/src");
    for name in ["env.rs", "reader.rs", "writer.rs", "lib.rs", "keys.rs", "sched.rs", "error.rs"] {
        let text = std::fs::read_to_string(root.join(name)).unwrap_or_default();
        assert!(
            !file_has_production_unsafe(&text),
            "{name} must not count a cfg(test) helper as production unsafe"
        );
    }
    let persist =
        rvc_architecture_tests::workspace_root().join("crates/bn/cl-verify-cache/src/persist.rs");
    let text = std::fs::read_to_string(persist).unwrap_or_default();
    assert!(file_has_production_unsafe(&text), "persist.rs production unsafe must stay visible");
}
