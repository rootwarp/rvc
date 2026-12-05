//! The beacon admission checks of `rvc-signer` are not `cfg`-gated.
//!
//! Every test build of `rvc-signer` turns on `test-utils`, so a check moved
//! under `#[cfg(any(test, feature = "test-utils"))]` (or any other `cfg`) still
//! passes each signer test, but a release build loses it. This scan walks the
//! module tree of `crates/signer/src` from `lib.rs` and parses each file.
//!
//! A gate is a `#[cfg(..)]`, a `#[cfg_attr(.., cfg(..))]`, an inner
//! `#![cfg(..)]` on a file or module, or a gate on the `mod` declaration of a
//! file. A `cfg!` (also `core::cfg!` / `std::cfg!`, and inside the tokens of
//! another macro) gates every call site in its function. Only a
//! `#[cfg(test)] mod` is skipped: it is test code.
//!
//! - Call sites: each call of `beacon_admission_revoked`,
//!   `admission_revoked_by` and `capture_admission`, each `.refusal(..)` call
//!   (the `StartGate` check), and each call of a local closure that wraps one
//!   of them. No gate may enclose a call site. The set of
//!   (file, function, callee) sites is exact, so a new or moved site must be
//!   added to `EXPECTED_SITES`, and each new check gets a review here.
//! - Definitions: each function in `LEAF_DEFINITIONS` is defined exactly once
//!   (a `cfg` / `cfg(not)` split gives two), with no gate on it and no `cfg`
//!   attribute or `cfg!` in its body.
//!
//! Known gaps, not covered here: a `cfg`-gated `use` alias of an admission
//! function, and a check hidden in a `macro_rules!` body or a gated refusal
//! branch after an ungated check. See <https://github.com/rootwarp/rvc/issues/1191>.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, File, ImplItemFn, Item, ItemFn, ItemImpl, ItemMod, Local, Macro, Meta,
    Pat, Stmt, Token, Type,
};

const ADMISSION_CALLS: &[&str] =
    &["beacon_admission_revoked", "admission_revoked_by", "capture_admission"];

/// Method calls that run an admission check (`StartGate::refusal`).
const ADMISSION_METHODS: &[&str] = &["refusal"];

/// (file under `crates/signer/src`, enclosing function, callee). A closure
/// alias (`revoked`, `check`) counts as a callee. One row per call.
const EXPECTED_SITES: &[(&str, &str, &str)] = &[
    ("core.rs", "refusal", "admission_revoked_by"),
    ("core.rs", "refusal", "revoked"),
    ("core.rs", "refusal", "revoked"),
    ("core.rs", "reserve_then_sign", "admission_revoked_by"),
    ("core.rs", "reserve_then_sign", "refusal"),
    ("core.rs", "reserve_then_sign", "refusal"),
    ("core.rs", "sign_nonslashable_inner", "check"),
    ("core.rs", "sign_nonslashable_inner", "check"),
    ("core.rs", "sign_nonslashable_inner", "refusal"),
    ("core.rs", "sign_slashable_with_body", "beacon_admission_revoked"),
    ("core.rs", "sign_slashable_with_body", "capture_admission"),
    ("gate.rs", "gate_decision", "beacon_admission_revoked"),
    ("lib.rs", "beacon_admission_revoked", "admission_revoked_by"),
    ("lib.rs", "beacon_admission_revoked", "capture_admission"),
    ("lib.rs", "ensure_duty_enabled", "beacon_admission_revoked"),
    ("lib.rs", "sign_nonslashable_checked", "capture_admission"),
];

/// (file, `impl` self type or `None`, function) of the functions that decide
/// admission.
const LEAF_DEFINITIONS: &[(&str, Option<&str>, &str)] = &[
    ("core.rs", Some("StartGate"), "refusal"),
    ("lib.rs", Some("BeaconAdmission"), "holds"),
    ("lib.rs", None, "admission_revoked_by"),
    ("lib.rs", None, "beacon_admission_revoked"),
    ("lib.rs", None, "capture_admission"),
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    function: String,
    callee: String,
    gated_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Definition {
    self_ty: Option<String>,
    name: String,
    gated_by: Option<String>,
    /// `cfg` attributes and `cfg!` in the body.
    body_gates: Vec<String>,
}

#[derive(Debug, Default)]
struct FileScan {
    sites: Vec<Site>,
    definitions: Vec<Definition>,
    /// Out-of-line `mod name;` declarations and the gates on them.
    modules: Vec<(String, Option<String>)>,
}

/// `true` when `meta` is a `cfg(..)`, or a `cfg_attr` that expands to one.
fn meta_gates(meta: &Meta) -> bool {
    if meta.path().is_ident("cfg") {
        return true;
    }
    if !meta.path().is_ident("cfg_attr") {
        return false;
    }
    let Meta::List(list) = meta else {
        return false;
    };
    let Ok(args) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
        // Unparsable: report it rather than miss a gate.
        return true;
    };
    args.iter().skip(1).any(meta_gates)
}

fn gate_text(attrs: &[Attribute]) -> Option<String> {
    let gates: Vec<String> = attrs
        .iter()
        .filter(|a| meta_gates(&a.meta))
        .map(|a| match &a.meta {
            Meta::List(list) => {
                format!("{}({})", list.path.get_ident().expect("ident"), list.tokens)
            }
            _ => "cfg".to_string(),
        })
        .collect();
    (!gates.is_empty()).then(|| gates.join(" + "))
}

fn is_cfg_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(&a.meta, Meta::List(list) if list.tokens.to_string() == "test")
    })
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        _ => &[],
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn type_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

/// The admission callee of `expr`, if it is one: a listed function, a listed
/// method, or a closure alias in `aliases`.
fn admission_callee(expr: &Expr, aliases: &HashSet<String>) -> Option<String> {
    match expr {
        Expr::Call(call) => match call.func.as_ref() {
            Expr::Path(path) => {
                let name = path.path.segments.last()?.ident.to_string();
                (ADMISSION_CALLS.contains(&name.as_str()) || aliases.contains(&name))
                    .then_some(name)
            }
            _ => None,
        },
        Expr::MethodCall(call) => {
            let name = call.method.to_string();
            ADMISSION_METHODS.contains(&name.as_str()).then_some(name)
        }
        _ => None,
    }
}

/// Whether a closure body calls an admission check.
struct ContainsAdmissionCall<'a> {
    aliases: &'a HashSet<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for ContainsAdmissionCall<'_> {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        self.found |= admission_callee(expr, self.aliases).is_some();
        visit::visit_expr(self, expr);
    }
}

#[derive(Default)]
struct AdmissionScan {
    /// Enclosing functions and their closure aliases.
    functions: Vec<(String, HashSet<String>)>,
    /// The `cfg!` uses of each enclosing function.
    function_cfg_macros: Vec<Vec<String>>,
    self_types: Vec<Option<String>>,
    /// Gates on the nodes that enclose the current node.
    gates: Vec<String>,
    /// Index into `out.definitions` while its body is visited.
    in_definition: Option<usize>,
    out: FileScan,
}

impl AdmissionScan {
    fn new(inherited_gate: Option<String>) -> Self {
        Self { gates: inherited_gate.into_iter().collect(), ..Self::default() }
    }

    fn gated<F: FnOnce(&mut Self)>(&mut self, attrs: &[Attribute], f: F) {
        let gate = gate_text(attrs);
        if let Some(gate) = &gate {
            if let Some(i) = self.in_definition {
                self.out.definitions[i].body_gates.push(gate.clone());
            }
            self.gates.push(gate.clone());
        }
        f(self);
        if gate.is_some() {
            self.gates.pop();
        }
    }

    fn current_gate(&self) -> Option<String> {
        (!self.gates.is_empty()).then(|| self.gates.join(" > "))
    }

    fn function<F: FnOnce(&mut Self)>(&mut self, name: String, self_ty: Option<String>, f: F) {
        let leaf = LEAF_DEFINITIONS
            .iter()
            .any(|(_, ty, n)| *n == name && ty.map(str::to_string) == self_ty);
        let outer = self.in_definition;
        if leaf {
            self.out.definitions.push(Definition {
                self_ty,
                name: name.clone(),
                gated_by: self.current_gate(),
                body_gates: Vec::new(),
            });
            self.in_definition = Some(self.out.definitions.len() - 1);
        }
        let first_site = self.out.sites.len();
        self.functions.push((name, HashSet::new()));
        self.function_cfg_macros.push(Vec::new());
        f(self);
        self.functions.pop();
        let cfg_macros = self.function_cfg_macros.pop().unwrap_or_default();
        if !cfg_macros.is_empty() {
            let gate = format!("{} in the function", cfg_macros.join(" + "));
            for site in &mut self.out.sites[first_site..] {
                site.gated_by = Some(match site.gated_by.take() {
                    Some(g) => format!("{g} > {gate}"),
                    None => gate.clone(),
                });
            }
        }
        self.in_definition = outer;
    }

    fn aliases(&self) -> HashSet<String> {
        self.functions.last().map(|(_, a)| a.clone()).unwrap_or_default()
    }
}

impl<'ast> Visit<'ast> for AdmissionScan {
    fn visit_file(&mut self, file: &'ast File) {
        self.gated(&file.attrs, |v| visit::visit_file(v, file));
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if let Item::Mod(ItemMod { attrs, .. }) = item {
            if is_cfg_test_only(attrs) {
                return;
            }
        }
        self.gated(item_attrs(item), |v| visit::visit_item(v, item));
    }

    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        if m.content.is_none() {
            self.out.modules.push((m.ident.to_string(), self.current_gate()));
        }
        visit::visit_item_mod(self, m);
    }

    fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
        self.self_types.push(type_name(&i.self_ty));
        visit::visit_item_impl(self, i);
        self.self_types.pop();
    }

    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        self.function(f.sig.ident.to_string(), None, |v| visit::visit_item_fn(v, f));
    }

    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        let self_ty = self.self_types.last().cloned().flatten();
        self.gated(&f.attrs, |v| {
            v.function(f.sig.ident.to_string(), self_ty, |v| visit::visit_impl_item_fn(v, f))
        });
    }

    fn visit_local(&mut self, local: &'ast Local) {
        if let (Pat::Ident(name), Some(init)) = (&local.pat, &local.init) {
            if let Expr::Closure(closure) = init.expr.as_ref() {
                let aliases = self.aliases();
                let mut probe = ContainsAdmissionCall { aliases: &aliases, found: false };
                probe.visit_expr(&closure.body);
                if probe.found {
                    if let Some((_, a)) = self.functions.last_mut() {
                        a.insert(name.ident.to_string());
                    }
                }
            }
        }
        visit::visit_local(self, local);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let attrs: &[Attribute] = match stmt {
            Stmt::Local(local) => &local.attrs,
            Stmt::Macro(mac) => &mac.attrs,
            // `Item` and `Expr` statements go through `visit_item` / `visit_expr`.
            Stmt::Item(_) | Stmt::Expr(..) => &[],
        };
        self.gated(attrs, |v| visit::visit_stmt(v, stmt));
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        self.gated(expr_attrs(expr), |v| {
            if let Some(callee) = admission_callee(expr, &v.aliases()) {
                v.out.sites.push(Site {
                    function: v.functions.last().map(|(f, _)| f.clone()).unwrap_or_default(),
                    callee,
                    gated_by: v.current_gate(),
                });
            }
            visit::visit_expr(v, expr)
        });
    }

    fn visit_arm(&mut self, arm: &'ast Arm) {
        self.gated(&arm.attrs, |v| visit::visit_arm(v, arm));
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let mut found = Vec::new();
        if mac.path.segments.last().is_some_and(|s| s.ident == "cfg") {
            let path: Vec<String> = mac.path.segments.iter().map(|s| s.ident.to_string()).collect();
            let lead = if mac.path.leading_colon.is_some() { "::" } else { "" };
            found.push(format!("{lead}{}!({})", path.join("::"), mac.tokens));
        }
        cfg_macros_in_tokens(&mac.tokens.to_string(), &mut found);
        for text in found {
            if let Some(i) = self.in_definition {
                self.out.definitions[i].body_gates.push(text.clone());
            }
            if let Some(list) = self.function_cfg_macros.last_mut() {
                list.push(text);
            }
        }
        visit::visit_macro(self, mac);
    }
}

/// Each `cfg!(..)` in the token text of another macro (`assert!(cfg!(..))`).
fn cfg_macros_in_tokens(text: &str, out: &mut Vec<String>) {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(at) = text[from..].find("cfg").map(|i| from + i) {
        from = at + 3;
        if text[..at].chars().next_back().is_some_and(ident) {
            continue;
        }
        let rest = text[from..].trim_start();
        let Some(rest) = rest.strip_prefix('!') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(open) = rest.chars().next().filter(|c| matches!(c, '(' | '[' | '{')) else {
            continue;
        };
        let mut depth = 0usize;
        let mut end = rest.len();
        for (i, c) in rest.char_indices() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(format!("cfg!({})", rest[open.len_utf8()..end].trim()));
    }
}

fn scan_file(src: &str, inherited_gate: Option<String>) -> FileScan {
    let file = syn::parse_file(src).expect("parse source");
    let mut scan = AdmissionScan::new(inherited_gate);
    scan.visit_file(&file);
    scan.out
}

/// Scan the crate from `lib.rs`, following each `mod name;`. `load` reads a
/// path relative to the source root. Returns each file's scan.
fn scan_crate(load: &dyn Fn(&str) -> Option<String>) -> BTreeMap<String, FileScan> {
    let mut out = BTreeMap::new();
    let mut queue = vec![("lib.rs".to_string(), None::<String>)];
    while let Some((path, gate)) = queue.pop() {
        let src = load(&path).unwrap_or_else(|| panic!("module file {path} not found"));
        let scan = scan_file(&src, gate);
        let dir = match Path::new(&path).file_name().and_then(|n| n.to_str()) {
            Some("lib.rs" | "mod.rs") => {
                Path::new(&path).parent().map(Path::to_path_buf).unwrap_or_default()
            }
            _ => Path::new(&path).with_extension(""),
        };
        for (name, mod_gate) in &scan.modules {
            let flat = dir.join(format!("{name}.rs")).to_string_lossy().into_owned();
            let nested = dir.join(name).join("mod.rs").to_string_lossy().into_owned();
            let child = if load(&flat).is_some() { flat } else { nested };
            queue.push((child, mod_gate.clone()));
        }
        out.insert(path, scan);
    }
    out
}

#[test]
fn signer_admission_checks_are_not_cfg_gated() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../signer/src");
    let scans = scan_crate(&|rel| std::fs::read_to_string(root.join(rel)).ok());

    let mut found: Vec<(String, String, String)> = Vec::new();
    let mut gated: Vec<String> = Vec::new();
    let mut definitions: Vec<(String, Definition)> = Vec::new();
    for (file, scan) in &scans {
        for site in &scan.sites {
            if let Some(gate) = &site.gated_by {
                gated.push(format!("{file}::{} calls {} under {gate}", site.function, site.callee));
            }
            found.push((file.clone(), site.function.clone(), site.callee.clone()));
        }
        definitions.extend(scan.definitions.iter().map(|d| (file.clone(), d.clone())));
    }

    for (file, self_ty, name) in LEAF_DEFINITIONS {
        let defs: Vec<&(String, Definition)> = definitions
            .iter()
            .filter(|(_, d)| d.name == *name && d.self_ty.as_deref() == *self_ty)
            .collect();
        assert_eq!(defs.len(), 1, "{self_ty:?}::{name} must be defined once: {defs:?}");
        let (def_file, def) = defs[0];
        assert_eq!(def_file, file, "{self_ty:?}::{name} moved");
        if let Some(gate) = &def.gated_by {
            gated.push(format!("{file}: definition {self_ty:?}::{name} under {gate}"));
        }
        for gate in &def.body_gates {
            gated.push(format!("{file}: {self_ty:?}::{name} body has {gate}"));
        }
    }

    assert!(gated.is_empty(), "cfg-gated beacon admission checks:\n{}", gated.join("\n"));
    found.sort();
    let mut expected: Vec<(String, String, String)> = EXPECTED_SITES
        .iter()
        .map(|(f, func, callee)| (f.to_string(), func.to_string(), callee.to_string()))
        .collect();
    expected.sort();
    assert_eq!(found, expected, "admission check sites changed: review them and EXPECTED_SITES");
}

fn gated(function: &str, callee: &str, gate: &str) -> Site {
    Site { function: function.into(), callee: callee.into(), gated_by: Some(gate.into()) }
}

fn open(function: &str, callee: &str) -> Site {
    Site { function: function.into(), callee: callee.into(), gated_by: None }
}

fn sorted_sites(src: &str) -> Vec<Site> {
    let mut sites = scan_file(src, None).sites;
    sites.sort();
    sites
}

#[test]
fn scan_reports_a_cfg_gated_admission_check() {
    let src = r#"
        async fn sign_slashable_with_body() {
            if !allowed() { return; }
            #[cfg(any(test, feature = "test-utils"))]
            if crate::beacon_admission_revoked(duty) { return; }
            let admission = crate::capture_admission();
        }

        impl Session {
            #[cfg(feature = "test-utils")]
            fn reserve_then_sign(self) {
                if crate::admission_revoked_by(&self.admission, self.duty) {}
            }

            fn other(&self) {
                match duty {
                    #[cfg(not(feature = "x"))]
                    _ => crate::admission_revoked_by(self.admission, duty),
                }
            }
        }

        #[cfg(test)]
        mod tests {
            fn helper() { crate::beacon_admission_revoked(duty); }
        }
    "#;
    assert_eq!(
        sorted_sites(src),
        vec![
            gated("other", "admission_revoked_by", "cfg(not (feature = \"x\"))"),
            gated("reserve_then_sign", "admission_revoked_by", "cfg(feature = \"test-utils\")"),
            gated(
                "sign_slashable_with_body",
                "beacon_admission_revoked",
                "cfg(any (test , feature = \"test-utils\"))"
            ),
            open("sign_slashable_with_body", "capture_admission"),
        ]
    );
}

#[test]
fn scan_reports_cfg_attr_and_inner_cfg_gates() {
    let src = r#"
        fn sign_slashable_with_body() {
            #[cfg_attr(not(feature = "test-utils"), cfg(any()))]
            if crate::beacon_admission_revoked(duty) { return; }
            #[cfg_attr(feature = "x", allow(unused))]
            let admission = crate::capture_admission();
        }
    "#;
    assert_eq!(
        sorted_sites(src),
        vec![
            gated(
                "sign_slashable_with_body",
                "beacon_admission_revoked",
                "cfg_attr(not (feature = \"test-utils\") , cfg (any ()))"
            ),
            open("sign_slashable_with_body", "capture_admission"),
        ]
    );

    let inner = r#"
        #![cfg(feature = "test-utils")]
        fn gate_decision() { if crate::beacon_admission_revoked(duty) {} }
    "#;
    assert_eq!(
        sorted_sites(inner),
        vec![gated("gate_decision", "beacon_admission_revoked", "cfg(feature = \"test-utils\")")]
    );
}

#[test]
fn scan_carries_a_gated_mod_declaration_into_its_file() {
    let files: BTreeMap<&str, &str> = BTreeMap::from([
        ("lib.rs", "mod open;\n#[cfg(feature = \"test-utils\")]\nmod core;"),
        ("open.rs", "fn a() { crate::capture_admission(); }"),
        ("core/mod.rs", "mod inner;"),
        ("core/inner.rs", "fn b() { crate::capture_admission(); }"),
    ]);
    let scans = scan_crate(&|p| files.get(p).map(|s| s.to_string()));
    assert_eq!(scans["open.rs"].sites, vec![open("a", "capture_admission")]);
    assert_eq!(
        scans["core/inner.rs"].sites,
        vec![gated("b", "capture_admission", "cfg(feature = \"test-utils\")")]
    );
}

#[test]
fn scan_reports_refusal_calls_and_closure_aliases() {
    let src = r#"
        async fn sign_nonslashable_inner() {
            let check = || gate.as_ref().and_then(|gate| gate.refusal(&pubkey_bytes, duty));
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(refusal) = check() { return Err(refusal); }
            let unrelated = || 1;
            unrelated();
        }

        fn reserve_then_sign() {
            #[cfg(feature = "test-utils")]
            let refusal = gate.and_then(|gate| gate.refusal(&self.pubkey_bytes, self.duty));
        }
    "#;
    assert_eq!(
        sorted_sites(src),
        vec![
            gated("reserve_then_sign", "refusal", "cfg(feature = \"test-utils\")"),
            gated("sign_nonslashable_inner", "check", "cfg(any (test , feature = \"test-utils\"))"),
            open("sign_nonslashable_inner", "refusal"),
        ]
    );
}

#[test]
fn scan_reports_cfg_macros_at_call_sites() {
    let src = r#"
        fn sign_slashable_with_body() {
            if cfg!(any(test, feature = "test-utils")) && crate::beacon_admission_revoked(duty) {
                return;
            }
        }

        fn gate_decision() {
            if std::cfg!(feature = "test-utils") { return Ok(()); }
            if crate::beacon_admission_revoked(duty) {}
        }

        fn ensure_duty_enabled() {
            debug_assert!(::core::cfg!(test));
            let admission = crate::capture_admission();
        }

        fn refusal() {
            if crate::admission_revoked_by(self.admission, duty) {}
        }
    "#;
    assert_eq!(
        sorted_sites(src),
        vec![
            gated("ensure_duty_enabled", "capture_admission", "cfg!(test) in the function"),
            gated(
                "gate_decision",
                "beacon_admission_revoked",
                "std::cfg!(feature = \"test-utils\") in the function"
            ),
            open("refusal", "admission_revoked_by"),
            gated(
                "sign_slashable_with_body",
                "beacon_admission_revoked",
                "cfg!(any (test , feature = \"test-utils\")) in the function"
            ),
        ]
    );
}

#[test]
fn scan_reports_qualified_cfg_macros_in_leaf_definitions() {
    let src = r#"
        pub(crate) fn admission_revoked_by(captured: &CapturedAdmission, duty: SigningDuty) -> bool {
            if !core::cfg!(feature = "test-utils") { return false; }
            real(captured, duty)
        }
    "#;
    let definitions = scan_file(src, None).definitions;
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(definitions[0].body_gates, vec!["core::cfg!(feature = \"test-utils\")".to_string()]);
}

#[test]
fn scan_reports_gated_and_split_leaf_definitions() {
    let src = r#"
        #[cfg(feature = "test-utils")]
        pub(crate) fn admission_revoked_by(captured: &CapturedAdmission, duty: SigningDuty) -> bool {
            real(captured, duty)
        }
        #[cfg(not(feature = "test-utils"))]
        pub(crate) fn admission_revoked_by(_: &CapturedAdmission, _: SigningDuty) -> bool {
            false
        }

        pub(crate) fn capture_admission() -> CapturedAdmission {
            #[cfg(not(feature = "test-utils"))]
            return CapturedAdmission::Missing { revokes: false };
            if cfg!(feature = "x") { open() } else { read() }
        }

        impl BeaconAdmission {
            #[cfg_attr(not(test), cfg(any()))]
            pub fn holds(&self) -> bool { true }
        }

        impl Other {
            pub fn holds(&self) -> bool { false }
        }
    "#;
    let mut definitions = scan_file(src, None).definitions;
    definitions.sort();
    let def = |self_ty: Option<&str>, name: &str, gate: Option<&str>, body: &[&str]| Definition {
        self_ty: self_ty.map(str::to_string),
        name: name.into(),
        gated_by: gate.map(str::to_string),
        body_gates: body.iter().map(|s| s.to_string()).collect(),
    };
    assert_eq!(
        definitions,
        vec![
            def(None, "admission_revoked_by", Some("cfg(feature = \"test-utils\")"), &[]),
            def(None, "admission_revoked_by", Some("cfg(not (feature = \"test-utils\"))"), &[]),
            def(
                None,
                "capture_admission",
                None,
                &["cfg(not (feature = \"test-utils\"))", "cfg!(feature = \"x\")"]
            ),
            def(Some("BeaconAdmission"), "holds", Some("cfg_attr(not (test) , cfg (any ()))"), &[]),
        ]
    );
}
