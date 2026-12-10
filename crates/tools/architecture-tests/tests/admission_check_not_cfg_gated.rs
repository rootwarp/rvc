//! The beacon admission checks of `rvc-signer` are not `cfg`-gated.
//!
//! Every test build of `rvc-signer` turns on `test-utils`, so a check moved
//! under `#[cfg(any(test, feature = "test-utils"))]` (or any other `cfg`) still
//! passes each signer test, but a release build loses it. This scan walks the
//! module tree of `crates/vc/signer/src` from `lib.rs` and parses each file.
//!
//! A gate is a `#[cfg(..)]`, a `#[cfg_attr(.., cfg(..))]`, an inner
//! `#![cfg(..)]` on a file or module, or a gate on the `mod` declaration of a
//! file. A `cfg!` (also `core::cfg!` / `std::cfg!`, and inside the tokens of
//! another macro) gates every call site in its function. Only a
//! `#[cfg(test)] mod` is skipped: it is test code.
//!
//! - Call sites: each call of `beacon_admission_revoked`,
//!   `admission_revoked_by`, `capture_admission` and `start_check` (the
//!   sign-start check), each `.refusal(..)` call (the `StartGate` check), and
//!   each call of a local closure that wraps one of them. No gate may enclose a call site. The set of
//!   (file, function, callee) sites is exact, so a new or moved site must be
//!   added to `EXPECTED_SITES`, and each new check gets a review here.
//! - Definitions: each function in `LEAF_DEFINITIONS` is defined exactly once
//!   (a `cfg` / `cfg(not)` split gives two), with no gate on it and no `cfg`
//!   attribute or `cfg!` in its body.
//! - Refusals: a check is an `if`, `match` or `let … else` whose condition
//!   calls an admission check or reads a check local (a local set from a
//!   check by `let` or by an assignment). No gate may be on the check or
//!   inside its branches, so the `return Err(..)` after an ungated check
//!   stays. No gate may be on a `let` or an assignment that sets or shadows a
//!   check local.
//! - `use` items: the scan finds a callee by its last path segment. Thus no
//!   gated `use` may import or rename an admission function or a leaf self
//!   type (`StartGate`, `BeaconAdmission`), and no `use` may rename to or from
//!   one of these names. A glob `use` outside a `#[cfg(test)] mod` is refused:
//!   it can bring in any name.
//! - Types: no gate may be on a struct, enum, union, type alias or trait
//!   named as a leaf self type.
//! - Macros: the scan does not expand `macro_rules!`. Thus a leaf definition,
//!   and a function with a call site, may not define a `macro_rules!` or call
//!   a macro that the crate defines or renames with `use`. A call in the
//!   tokens of another macro and a call in a nested function count. A `cfg!`
//!   in a nested function gates the sites of the enclosing function.
//!
//! Known gaps. A source scan without name resolution cannot be complete:
//!
//! - The tokens of a macro that the crate does not define (`cfg_if!`, a proc
//!   macro, a macro of another crate) are not parsed, so a check or a gate in
//!   them is not seen. `EXPECTED_SITES` still fails when a site moves into one.
//! - Calls are not followed. A refusal branch that calls a helper defined
//!   outside the function is not checked for gates in that helper. That needs
//!   interprocedural analysis.
//! - A gated early `return` before a check is not refused. `lib.rs`
//!   `sign_nonslashable_checked` has a correct one (the test-only paused
//!   core), and to tell the two apart needs control-flow analysis.
//! - Check locals are matched by name in the function, with no scope or data
//!   flow. A check result that goes through a struct field, a return value, an
//!   argument or a `&mut` out-parameter is not a check local.
//! - A function pointer (`let f = crate::beacon_admission_revoked; f(duty)`)
//!   and a path call of a method (`StartGate::refusal(&gate, ..)`) are not
//!   call sites. `EXPECTED_SITES` still fails when a listed site changes to
//!   one of these forms.
//! - The crate walk follows the default module paths only. A `mod` with
//!   `#[path = ".."]` or a file that `include!` reads is not scanned, or the
//!   scan panics with "module file not found".

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use syn::buffer::{Cursor, TokenBuffer};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, BinOp, Expr, File, ImplItemFn, Item, ItemFn, ItemImpl, ItemMacro, ItemMod,
    ItemUse, Local, Macro, Meta, Pat, PatIdent, Stmt, Token, Type, UseTree,
};

const ADMISSION_CALLS: &[&str] =
    &["beacon_admission_revoked", "admission_revoked_by", "capture_admission", "start_check"];

/// Method calls that run an admission check (`StartGate::refusal`).
const ADMISSION_METHODS: &[&str] = &["refusal"];

/// (file under `crates/vc/signer/src`, enclosing function, callee). A closure
/// alias (`revoked`, `check`) counts as a callee. One row per call.
const EXPECTED_SITES: &[(&str, &str, &str)] = &[
    ("core.rs", "refusal", "admission_revoked_by"),
    ("core.rs", "refusal", "revoked"),
    ("core.rs", "refusal", "revoked"),
    ("core.rs", "reserve_then_sign", "admission_revoked_by"),
    ("core.rs", "reserve_then_sign", "refusal"),
    ("core.rs", "reserve_then_sign", "start_check"),
    ("core.rs", "sign_nonslashable_inner", "check"),
    ("core.rs", "sign_nonslashable_inner", "check"),
    ("core.rs", "sign_nonslashable_inner", "start_check"),
    ("core.rs", "sign_slashable_with_body", "beacon_admission_revoked"),
    ("core.rs", "sign_slashable_with_body", "capture_admission"),
    ("core.rs", "start_check", "refusal"),
    ("gate.rs", "gate_decision", "beacon_admission_revoked"),
    ("lib.rs", "beacon_admission_revoked", "admission_revoked_by"),
    ("lib.rs", "beacon_admission_revoked", "capture_admission"),
    ("lib.rs", "ensure_duty_enabled", "beacon_admission_revoked"),
    ("lib.rs", "sign_nonslashable_checked", "capture_admission"),
];

/// Whether `name` is an admission function or the self type of a leaf
/// definition.
fn admission_name(name: &str) -> bool {
    ADMISSION_CALLS.contains(&name) || LEAF_DEFINITIONS.iter().any(|(_, ty, _)| *ty == Some(name))
}

/// (file, `impl` self type or `None`, function) of the functions that decide
/// admission.
const LEAF_DEFINITIONS: &[(&str, Option<&str>, &str)] = &[
    ("core.rs", Some("StartGate"), "refusal"),
    ("core.rs", None, "start_check"),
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

/// A `use` leaf that imports or renames an admission function.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct UseAlias {
    name: String,
    rename: Option<String>,
    gated_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum MacroUse {
    /// A `macro_rules!` item.
    Rules(String),
    /// A macro call, also one in the tokens of another macro.
    Call(String),
}

#[derive(Debug, Default)]
struct FileScan {
    sites: Vec<Site>,
    definitions: Vec<Definition>,
    /// Out-of-line `mod name;` declarations and the gates on them.
    modules: Vec<(String, Option<String>)>,
    uses: Vec<UseAlias>,
    /// The path of each glob `use` (`crate::m::*`).
    globs: Vec<String>,
    /// Each (name, rename) of a `use … as …`.
    renames: Vec<(String, String)>,
    /// (type, gate) of a gated item that defines a leaf self type.
    leaf_types: Vec<(String, String)>,
    /// The names of the `macro_rules!` items in the file.
    macro_rules: Vec<String>,
    /// (function, macro) in a leaf definition or in a function with a site.
    macro_uses: Vec<(String, MacroUse)>,
    /// (function, gate) on a check `if` / `match` / `let … else`, or inside
    /// its branches.
    refusals: Vec<(String, String)>,
    /// (function, locals, gate) of a gated `let` or assignment that sets a
    /// check local.
    check_locals: Vec<(String, String, String)>,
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

/// The operand that holds the attributes of a statement: syn puts them on the
/// left-most operand of an assignment, a binary expression or a cast.
fn attr_target(expr: &Expr) -> &Expr {
    match expr {
        Expr::Assign(e) => attr_target(&e.left),
        Expr::Binary(e) => attr_target(&e.left),
        Expr::Cast(e) => attr_target(&e.expr),
        _ => expr,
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
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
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

/// Whether an expression calls an admission check or reads a check local.
struct ContainsAdmissionCall<'a> {
    aliases: &'a HashSet<String>,
    check_vars: &'a HashSet<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for ContainsAdmissionCall<'_> {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        self.found |= admission_callee(expr, self.aliases).is_some()
            || matches!(expr, Expr::Path(p)
                if p.path.get_ident().is_some_and(|i| self.check_vars.contains(&i.to_string())));
        visit::visit_expr(self, expr);
    }
}

/// The lowercase bindings of a pattern (`None` is a variant, not a binding).
struct PatBindings(Vec<String>);

impl<'ast> Visit<'ast> for PatBindings {
    fn visit_pat_ident(&mut self, p: &'ast PatIdent) {
        let name = p.ident.to_string();
        if name.starts_with(|c: char| c.is_lowercase() || c == '_') {
            self.0.push(name);
        }
        visit::visit_pat_ident(self, p);
    }
}

/// Each (path, name, rename) leaf of a `use` tree. A glob has the name `*`.
fn use_leaves(tree: &UseTree, path: String, out: &mut Vec<(String, String, Option<String>)>) {
    match tree {
        UseTree::Path(p) => use_leaves(&p.tree, format!("{path}{}::", p.ident), out),
        UseTree::Name(n) => out.push((path, n.ident.to_string(), None)),
        UseTree::Rename(r) => out.push((path, r.ident.to_string(), Some(r.rename.to_string()))),
        UseTree::Glob(_) => out.push((path, "*".to_string(), None)),
        UseTree::Group(g) => g.items.iter().for_each(|t| use_leaves(t, path.clone(), out)),
    }
}

/// The check local that an assignment (`=`, `&=`, `|=`, …) sets.
fn assigned_name(expr: &Expr) -> Option<String> {
    let left = match expr {
        Expr::Assign(e) => &e.left,
        Expr::Binary(e)
            if matches!(
                e.op,
                BinOp::AddAssign(_)
                    | BinOp::SubAssign(_)
                    | BinOp::MulAssign(_)
                    | BinOp::DivAssign(_)
                    | BinOp::RemAssign(_)
                    | BinOp::BitXorAssign(_)
                    | BinOp::BitAndAssign(_)
                    | BinOp::BitOrAssign(_)
                    | BinOp::ShlAssign(_)
                    | BinOp::ShrAssign(_)
            ) =>
        {
            &e.left
        }
        _ => return None,
    };
    match left.as_ref() {
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

/// One enclosing function.
#[derive(Default)]
struct Frame {
    name: String,
    /// Closure aliases of an admission check.
    aliases: HashSet<String>,
    /// Locals set from a check.
    check_vars: HashSet<String>,
    cfg_macros: Vec<String>,
    /// Macro items and calls here and in nested functions without a site.
    macros: Vec<(String, MacroUse)>,
    /// A leaf definition, or a function with an admission call site.
    at_check: bool,
}

#[derive(Default)]
struct AdmissionScan {
    frames: Vec<Frame>,
    self_types: Vec<Option<String>>,
    /// Gates on the nodes that enclose the current node.
    gates: Vec<String>,
    /// Index into `out.definitions` while its body is visited.
    in_definition: Option<usize>,
    /// The number of check branches that enclose the current node.
    refusal_depth: usize,
    /// Addresses of the operands whose attributes an enclosing expression
    /// took (see [`attr_target`]).
    hoisted: HashSet<usize>,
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
            if self.refusal_depth > 0 {
                self.push_refusal(gate.clone());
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
        self.frames.push(Frame { name, at_check: leaf, ..Frame::default() });
        f(self);
        let frame = self.frames.pop().expect("pushed above");
        if let Some(outer) = self.frames.last_mut() {
            // A nested helper can run in a branch of the outer check.
            outer.cfg_macros.extend(frame.cfg_macros.iter().cloned());
        }
        if frame.at_check {
            self.out.macro_uses.extend(frame.macros);
        } else if let Some(outer) = self.frames.last_mut() {
            outer.macros.extend(frame.macros);
        }
        if !frame.cfg_macros.is_empty() {
            let gate = format!("{} in the function", frame.cfg_macros.join(" + "));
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
        self.frames.last().map(|f| f.aliases.clone()).unwrap_or_default()
    }

    fn function_name(&self) -> String {
        self.frames.last().map(|f| f.name.clone()).unwrap_or_default()
    }

    fn is_check(&self, expr: &Expr) -> bool {
        let none = HashSet::new();
        let frame = self.frames.last();
        let mut probe = ContainsAdmissionCall {
            aliases: frame.map_or(&none, |f| &f.aliases),
            check_vars: frame.map_or(&none, |f| &f.check_vars),
            found: false,
        };
        probe.visit_expr(expr);
        probe.found
    }

    fn push_refusal(&mut self, gate: String) {
        let function = self.function_name();
        self.out.refusals.push((function, gate));
    }

    /// Visit the branches of a check: a gate in them can remove the refusal.
    /// A gate on the check itself does the same.
    fn refusal_branches<F: FnOnce(&mut Self)>(&mut self, f: F) {
        if let Some(gate) = self.current_gate() {
            self.push_refusal(gate);
        }
        self.refusal_depth += 1;
        f(self);
        self.refusal_depth -= 1;
    }

    /// Report a gate on a `let` or an assignment that sets a check local.
    fn check_local_gate(&mut self, names: String) {
        if let Some(gate) = self.current_gate() {
            let function = self.function_name();
            self.out.check_locals.push((function, names, gate));
        }
    }

    fn is_check_var(&self, name: &str) -> bool {
        self.frames.last().is_some_and(|f| f.check_vars.contains(name))
    }

    fn macro_use(&mut self, use_: MacroUse) {
        if let Some(frame) = self.frames.last_mut() {
            frame.macros.push((frame.name.clone(), use_));
        }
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
        self.gated(item_attrs(item), |v| {
            let ident = match item {
                Item::Struct(i) => Some(&i.ident),
                Item::Enum(i) => Some(&i.ident),
                Item::Union(i) => Some(&i.ident),
                Item::Type(i) => Some(&i.ident),
                Item::Trait(i) => Some(&i.ident),
                _ => None,
            };
            if let (Some(ident), Some(gate)) = (ident, v.current_gate()) {
                let name = ident.to_string();
                if admission_name(&name) {
                    v.out.leaf_types.push((name, gate));
                }
            }
            visit::visit_item(v, item)
        });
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
        let mut bindings = PatBindings(Vec::new());
        bindings.visit_pat(&local.pat);
        let check = local.init.as_ref().is_some_and(|init| self.is_check(&init.expr));
        if check || bindings.0.iter().any(|b| self.is_check_var(b)) {
            self.check_local_gate(bindings.0.join(", "));
        }
        let Some(init) = &local.init else {
            return visit::visit_local(self, local);
        };
        if let (Pat::Ident(name), Expr::Closure(closure)) = (&local.pat, init.expr.as_ref()) {
            let aliases = self.aliases();
            let none = HashSet::new();
            let mut probe =
                ContainsAdmissionCall { aliases: &aliases, check_vars: &none, found: false };
            probe.visit_expr(&closure.body);
            if probe.found {
                if let Some(frame) = self.frames.last_mut() {
                    frame.aliases.insert(name.ident.to_string());
                }
            }
        }
        if !check {
            return visit::visit_local(self, local);
        }
        if let Some(frame) = self.frames.last_mut() {
            frame.check_vars.extend(bindings.0);
        }
        self.visit_pat(&local.pat);
        self.visit_expr(&init.expr);
        if let Some((_, diverge)) = &init.diverge {
            self.refusal_branches(|v| v.visit_expr(diverge));
        }
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        let mut leaves = Vec::new();
        let root = if item.leading_colon.is_some() { "::" } else { "" };
        use_leaves(&item.tree, root.to_string(), &mut leaves);
        for (path, name, rename) in leaves {
            if name == "*" {
                self.out.globs.push(format!("{path}*"));
                continue;
            }
            if let Some(rename) = &rename {
                self.out.renames.push((name.clone(), rename.clone()));
            }
            if admission_name(&name) || rename.as_deref().is_some_and(admission_name) {
                let gated_by = self.current_gate();
                self.out.uses.push(UseAlias { name, rename, gated_by });
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast ItemMacro) {
        if let (true, Some(name)) = (item.mac.path.is_ident("macro_rules"), &item.ident) {
            self.out.macro_rules.push(name.to_string());
            self.macro_use(MacroUse::Rules(name.to_string()));
        }
        visit::visit_item_macro(self, item);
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
        let addr = |e: &Expr| e as *const Expr as usize;
        let target = attr_target(expr);
        let attrs: Vec<Attribute> = if self.hoisted.remove(&addr(expr)) {
            Vec::new()
        } else if !std::ptr::eq(target, expr) && self.hoisted.insert(addr(target)) {
            expr_attrs(expr).iter().chain(expr_attrs(target)).cloned().collect()
        } else {
            expr_attrs(expr).to_vec()
        };
        self.gated(&attrs, |v| {
            if let Some(name) = assigned_name(expr) {
                let from_check = match expr {
                    Expr::Assign(e) => v.is_check(&e.right),
                    // `assigned_name` takes only compound assignments here.
                    Expr::Binary(e) => v.is_check(&e.right),
                    _ => false,
                };
                if from_check || v.is_check_var(&name) {
                    v.check_local_gate(name.clone());
                }
                if let (true, Some(frame)) = (from_check, v.frames.last_mut()) {
                    frame.check_vars.insert(name);
                }
            }
            if let Some(callee) = admission_callee(expr, &v.aliases()) {
                let (function, gated_by) = (v.function_name(), v.current_gate());
                v.out.sites.push(Site { function, callee, gated_by });
                if let Some(frame) = v.frames.last_mut() {
                    frame.at_check = true;
                }
            }
            match expr {
                Expr::If(e) if v.is_check(&e.cond) => {
                    v.visit_expr(&e.cond);
                    v.refusal_branches(|v| {
                        v.visit_block(&e.then_branch);
                        if let Some((_, other)) = &e.else_branch {
                            v.visit_expr(other);
                        }
                    });
                }
                Expr::Match(e) if v.is_check(&e.expr) => {
                    v.visit_expr(&e.expr);
                    v.refusal_branches(|v| e.arms.iter().for_each(|arm| v.visit_arm(arm)));
                }
                _ => visit::visit_expr(v, expr),
            }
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
            if let Some(frame) = self.frames.last_mut() {
                frame.cfg_macros.push(text);
            }
        }
        if !mac.path.is_ident("macro_rules") {
            let name = mac.path.segments.last().map(|s| s.ident.to_string());
            let nested = macro_calls_in_tokens(mac);
            for call in name.into_iter().chain(nested) {
                self.macro_use(MacroUse::Call(call));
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

/// The name of each `name!(..)` call in the tokens of a macro, also in
/// nested groups. Literals are skipped, so `"fail!(1)"` is no call.
fn macro_calls_in_tokens(mac: &Macro) -> Vec<String> {
    fn walk(mut cursor: Cursor, out: &mut Vec<String>) {
        while !cursor.eof() {
            if let Some((ident, next)) = cursor.ident() {
                if let Some((bang, after)) = next.punct() {
                    if bang.as_char() == '!' && after.any_group().is_some() {
                        out.push(ident.to_string());
                    }
                }
                cursor = next;
            } else if let Some((inner, _, _, next)) = cursor.any_group() {
                walk(inner, out);
                cursor = next;
            } else {
                cursor = cursor.token_tree().expect("not at the end").1;
            }
        }
    }
    let buffer = TokenBuffer::new2(mac.tokens.clone());
    let mut out = Vec::new();
    walk(buffer.begin(), &mut out);
    out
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

/// Each refused gate, `use` alias and local macro, one line each.
fn violations(scans: &BTreeMap<String, FileScan>) -> Vec<String> {
    let mut local_macros: HashSet<&str> =
        scans.values().flat_map(|s| s.macro_rules.iter().map(String::as_str)).collect();
    // A `use m::local as other;` makes `other!` a local macro too.
    loop {
        let renamed: Vec<&str> = scans
            .values()
            .flat_map(|s| &s.renames)
            .filter(|(name, rename)| {
                local_macros.contains(name.as_str()) && !local_macros.contains(rename.as_str())
            })
            .map(|(_, rename)| rename.as_str())
            .collect();
        if renamed.is_empty() {
            break;
        }
        local_macros.extend(renamed);
    }
    let mut out = Vec::new();
    for (file, scan) in scans {
        for site in &scan.sites {
            if let Some(gate) = &site.gated_by {
                out.push(format!("{file}::{} calls {} under {gate}", site.function, site.callee));
            }
        }
        for def in &scan.definitions {
            let (self_ty, name) = (&def.self_ty, &def.name);
            if let Some(gate) = &def.gated_by {
                out.push(format!("{file}: definition {self_ty:?}::{name} under {gate}"));
            }
            for gate in &def.body_gates {
                out.push(format!("{file}: {self_ty:?}::{name} body has {gate}"));
            }
        }
        for alias in &scan.uses {
            let text = match &alias.rename {
                Some(rename) => format!("{} as {rename}", alias.name),
                None => alias.name.clone(),
            };
            if let Some(gate) = &alias.gated_by {
                out.push(format!("{file}: use {text} under {gate}"));
            } else if alias.rename.as_ref().is_some_and(|r| *r != alias.name) {
                out.push(format!("{file}: use {text} renames an admission name"));
            }
        }
        for path in &scan.globs {
            out.push(format!("{file}: glob use {path} outside a #[cfg(test)] mod"));
        }
        for (name, gate) in &scan.leaf_types {
            out.push(format!("{file}: type {name} under {gate}"));
        }
        for (function, use_) in &scan.macro_uses {
            match use_ {
                MacroUse::Rules(name) => {
                    out.push(format!("{file}::{function} defines macro_rules! {name}"))
                }
                MacroUse::Call(name) if local_macros.contains(name.as_str()) => {
                    out.push(format!("{file}::{function} calls local macro {name}!"))
                }
                MacroUse::Call(_) => {}
            }
        }
        for (function, gate) in &scan.refusals {
            out.push(format!("{file}::{function} refusal after a check under {gate}"));
        }
        for (function, names, gate) in &scan.check_locals {
            out.push(format!("{file}::{function} sets check local {names} under {gate}"));
        }
    }
    out
}

#[test]
fn signer_admission_checks_are_not_cfg_gated() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vc/signer/src");
    let scans = scan_crate(&|rel| std::fs::read_to_string(root.join(rel)).ok());

    let definitions: Vec<(&String, &Definition)> = scans
        .iter()
        .flat_map(|(file, scan)| scan.definitions.iter().map(move |d| (file, d)))
        .collect();
    for (file, self_ty, name) in LEAF_DEFINITIONS {
        let defs: Vec<&(&String, &Definition)> = definitions
            .iter()
            .filter(|(_, d)| d.name == *name && d.self_ty.as_deref() == *self_ty)
            .collect();
        assert_eq!(defs.len(), 1, "{self_ty:?}::{name} must be defined once: {defs:?}");
        assert_eq!(defs[0].0, file, "{self_ty:?}::{name} moved");
    }

    let refused = violations(&scans);
    assert!(refused.is_empty(), "cfg-gated beacon admission checks:\n{}", refused.join("\n"));
    let mut found: Vec<(String, String, String)> = scans
        .iter()
        .flat_map(|(file, scan)| {
            scan.sites.iter().map(move |s| (file.clone(), s.function.clone(), s.callee.clone()))
        })
        .collect();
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

fn crate_violations(files: &[(&str, &str)]) -> Vec<String> {
    let files: BTreeMap<&str, &str> = files.iter().copied().collect();
    let mut out = violations(&scan_crate(&|p| files.get(p).map(|s| s.to_string())));
    out.sort();
    out
}

#[test]
fn scan_reports_use_aliases_of_admission_functions() {
    let lib = r#"
        mod core;
        #[cfg(feature = "test-utils")]
        mod gated;
        #[cfg(not(feature = "test-utils"))]
        use crate::fallback::never_revoked as beacon_admission_revoked;
        #[cfg_attr(test, cfg(any()))]
        use crate::fallback::{admission_revoked_by, other};
        use crate::fallback::open as capture_admission;
        use crate::capture_admission as captured;
        use crate::admission_revoked_by as admission_revoked_by;
        use crate::beacon_admission_revoked;
        use crate::fallback::*;
        #[cfg(not(feature = "test-utils"))]
        use ::other::{inner::*};
        #[cfg(not(feature = "test-utils"))]
        use crate::fake::NoopGate as StartGate;
        use crate::BeaconAdmission;
        #[cfg(test)]
        use std::fmt::Debug;
        #[cfg(test)]
        mod tests {
            use super::*;
        }
    "#;
    let core = r#"
        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            #[cfg(not(test))]
            use crate::fallback::{inner::{open as capture_admission}};
            if crate::beacon_admission_revoked(duty) { return Err(E); }
            Ok(())
        }
    "#;
    let gated = "use crate::capture_admission;";
    assert_eq!(
        crate_violations(&[("lib.rs", lib), ("core.rs", core), ("gated.rs", gated)]),
        vec![
            "core.rs: use open as capture_admission under cfg(not (test))",
            "gated.rs: use capture_admission under cfg(feature = \"test-utils\")",
            "lib.rs: glob use ::other::inner::* outside a #[cfg(test)] mod",
            "lib.rs: glob use crate::fallback::* outside a #[cfg(test)] mod",
            "lib.rs: use NoopGate as StartGate under cfg(not (feature = \"test-utils\"))",
            "lib.rs: use admission_revoked_by under cfg_attr(test , cfg (any ()))",
            "lib.rs: use capture_admission as captured renames an admission name",
            "lib.rs: use never_revoked as beacon_admission_revoked under cfg(not (feature = \"test-utils\"))",
            "lib.rs: use open as capture_admission renames an admission name",
        ]
    );
}

#[test]
fn scan_reports_local_macros_at_checks_and_in_leaf_definitions() {
    let lib = r#"
        mod core;
        #[cfg(not(feature = "test-utils"))]
        macro_rules! refuse { () => { () } }
        #[cfg(feature = "test-utils")]
        macro_rules! refuse { () => { return Err(E) } }

        pub(crate) fn capture_admission() -> CapturedAdmission {
            macro_rules! read { () => { open() } }
            read!()
        }

        fn helper() { refuse!(); }
    "#;
    let core = r#"
        macro_rules! hidden { ($d:expr) => { true } }

        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            warn!("checking {}", format!("{duty:?}"));
            if crate::beacon_admission_revoked(duty) { refuse!(); }
            Ok(())
        }

        fn ensure_duty_enabled(duty: SigningDuty) {
            debug_assert!(hidden!(duty) != false);
            let admission = crate::capture_admission();
        }

        fn sign_slashable_with_body(duty: SigningDuty) {
            fn inner() { crate::refuse!() }
            if crate::beacon_admission_revoked(duty) { inner(); }
        }
    "#;
    assert_eq!(
        crate_violations(&[("lib.rs", lib), ("core.rs", core)]),
        vec![
            "core.rs::ensure_duty_enabled calls local macro hidden!",
            "core.rs::gate_decision calls local macro refuse!",
            "core.rs::inner calls local macro refuse!",
            "lib.rs::capture_admission calls local macro read!",
            "lib.rs::capture_admission defines macro_rules! read",
        ]
    );
}

#[test]
fn scan_reports_gated_refusal_branches() {
    let lib = r#"
        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            if crate::beacon_admission_revoked(duty) {
                #[cfg(not(feature = "x"))]
                return Err(E::Revoked);
            }
            Ok(())
        }

        fn sign_nonslashable_inner() {
            let check = || gate.as_ref().and_then(|gate| gate.refusal(&pubkey_bytes, duty));
            if let Some(refusal) = check() {
                #[cfg(any(test, feature = "test-utils"))]
                {
                    return Err(refusal);
                }
            }
            match check() {
                #[cfg(test)]
                Some(refusal) => return Err(refusal),
                _ => {}
            }
        }

        fn reserve_then_sign() {
            let refusal = gate.and_then(|gate| gate.refusal(&self.pubkey_bytes, self.duty));
            let blocked = refusal.is_some();
            #[cfg_attr(not(test), cfg(any()))]
            if blocked { return Err(E); }
            let None = refusal else {
                #[cfg(feature = "y")]
                return Err(E);
            };
        }

        fn ensure_duty_enabled(duty: SigningDuty) -> Result<(), E> {
            if crate::beacon_admission_revoked(duty) {
                warn!("revoked");
                return Err(E);
            }
            #[cfg(any(test, feature = "test-utils"))]
            if let Some(barrier) = &after_check {
                #[cfg(test)]
                barrier.wait();
            }
            Ok(())
        }
    "#;
    assert_eq!(
        crate_violations(&[("lib.rs", lib)]),
        vec![
            "lib.rs::gate_decision refusal after a check under cfg(not (feature = \"x\"))",
            "lib.rs::reserve_then_sign refusal after a check under cfg(feature = \"y\")",
            "lib.rs::reserve_then_sign refusal after a check under cfg_attr(not (test) , cfg (any ()))",
            "lib.rs::sign_nonslashable_inner refusal after a check under cfg(any (test , feature = \"test-utils\"))",
            "lib.rs::sign_nonslashable_inner refusal after a check under cfg(test)",
        ]
    );
}

#[test]
fn scan_reports_gated_leaf_types() {
    let lib = r#"
        #[cfg(test)]
        pub struct BeaconAdmission { primary: Arc<AtomicU64> }
        #[cfg(not(test))]
        pub type BeaconAdmission = Noop;
        #[cfg_attr(not(test), cfg(any()))]
        pub(crate) struct StartGate<'a> { store: &'a Store }
        #[cfg(test)]
        struct Unrelated;
        pub(crate) enum CapturedAdmission { Missing }
    "#;
    assert_eq!(
        crate_violations(&[("lib.rs", lib)]),
        vec![
            "lib.rs: type BeaconAdmission under cfg(not (test))",
            "lib.rs: type BeaconAdmission under cfg(test)",
            "lib.rs: type StartGate under cfg_attr(not (test) , cfg (any ()))",
        ]
    );
}

#[test]
fn scan_reports_use_renamed_local_macros() {
    let lib = r#"
        mod m {
            #[cfg(test)]
            macro_rules! inner_refuse { () => { return Err(E) } }
            #[cfg(not(test))]
            macro_rules! inner_refuse { () => { () } }
            pub(crate) use inner_refuse as check_exit;
            pub(crate) use check_exit as exit_again;
        }

        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            if crate::beacon_admission_revoked(duty) {
                m::exit_again!();
            }
            Ok(())
        }
    "#;
    assert_eq!(
        crate_violations(&[("lib.rs", lib)]),
        vec!["lib.rs::gate_decision calls local macro exit_again!"]
    );
}

#[test]
fn scan_reports_gated_check_local_rebinding() {
    let lib = r#"
        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            let revoked = crate::beacon_admission_revoked(duty);
            #[cfg(not(feature = "test-utils"))]
            let revoked = false;
            let mut blocked = revoked;
            #[cfg(not(test))]
            {
                blocked = false;
            }
            #[cfg(feature = "z")]
            blocked &= false;
            #[cfg(test)]
            let unrelated = 1;
            if blocked { return Err(E); }
            let mut late = false;
            #[cfg(feature = "w")]
            late = crate::beacon_admission_revoked(duty) as bool;
            if late {
                #[cfg(feature = "v")]
                return Err(E);
            }
            let mut late_or = false;
            late_or |= crate::beacon_admission_revoked(duty);
            if late_or {
                #[cfg(feature = "u")]
                return Err(E);
            }
            Ok(())
        }

        fn reserve_then_sign() -> Result<(), E> {
            let refusal = gate.and_then(|gate| gate.refusal(&self.pubkey_bytes, self.duty));
            #[cfg(feature = "x")]
            let blocked = refusal.is_some();
            #[cfg(not(feature = "x"))]
            let blocked = false;
            if blocked { return Err(E); }
            Ok(())
        }
    "#;
    assert_eq!(
        crate_violations(&[("lib.rs", lib)]),
        vec![
            "lib.rs::gate_decision calls beacon_admission_revoked under cfg(feature = \"w\")",
            "lib.rs::gate_decision refusal after a check under cfg(feature = \"u\")",
            "lib.rs::gate_decision refusal after a check under cfg(feature = \"v\")",
            "lib.rs::gate_decision sets check local blocked under cfg(feature = \"z\")",
            "lib.rs::gate_decision sets check local blocked under cfg(not (test))",
            "lib.rs::gate_decision sets check local late under cfg(feature = \"w\")",
            "lib.rs::gate_decision sets check local revoked under cfg(not (feature = \"test-utils\"))",
            "lib.rs::reserve_then_sign sets check local blocked under cfg(feature = \"x\")",
            "lib.rs::reserve_then_sign sets check local blocked under cfg(not (feature = \"x\"))",
        ]
    );
}

#[test]
fn scan_carries_cfg_macros_of_nested_functions() {
    let src = r#"
        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            if crate::beacon_admission_revoked(duty) {
                fn inner() -> Result<(), E> {
                    if cfg!(feature = "test-utils") { return Err(E); }
                    Ok(())
                }
                return inner();
            }
            Ok(())
        }
    "#;
    assert_eq!(
        sorted_sites(src),
        vec![gated(
            "gate_decision",
            "beacon_admission_revoked",
            "cfg!(feature = \"test-utils\") in the function"
        )]
    );
}

#[test]
fn scan_reads_macro_tokens_without_literals() {
    let Expr::Macro(call) = syn::parse_str::<Expr>(
        r#"warn!("check — !(ok)", ré!(1), "reserve → fail!(1)", '!', x != y, z![2], inner! { deep!(3) })"#,
    )
    .expect("parse macro") else {
        panic!("not a macro call");
    };
    assert_eq!(macro_calls_in_tokens(&call.mac), vec!["ré", "z", "inner", "deep"]);
    let src = r#"
        macro_rules! fail { () => { () } }
        fn gate_decision(duty: SigningDuty) -> Result<(), E> {
            warn!("check — !(ok)");
            warn!("reserve → fail!(1)");
            if crate::beacon_admission_revoked(duty) { return Err(E); }
            Ok(())
        }
    "#;
    assert_eq!(crate_violations(&[("lib.rs", src)]), Vec::<String>::new());
}
