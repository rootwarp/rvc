//! #758: production builds the liveness loop only on `BnManager`.
//!
//! The witness rule of `LivenessApi::post_validator_liveness_merged` is in
//! `BnManager` only. `LivenessObservationLoop` accepts any
//! `Arc<dyn LivenessApi>`, and `BeaconClient` passes a not-live answer
//! through without the rule. This test pins the one production path, in the
//! `src` tree of every workspace crate and binary:
//!
//! - `LivenessObservationLoop::new` is named only in `prepare_liveness_loop`.
//!   A qualified path (`<LivenessObservationLoop>::new`) counts.
//! - `prepare_liveness_loop` is named only in `wire_signing_enablement_body`,
//!   as a call whose beacon argument is `beacon.bn_manager`.
//! - `BeaconHandles::bn_manager` is an `Arc<BnManager>`.
//! - Only `LivenessObservationLoop::new` sets the `beacon` field, and no code
//!   of the `rvc` crate or binary assigns to a `beacon` field.
//! - `post_validator_liveness_merged` is called only by the loop, on its own
//!   `beacon` field. A method call and a path (`LivenessApi::…`) count.
//! - No `use … as` renames one of these three names, and no type alias names
//!   the loop, so a renamed use cannot hide from the checks above.
//!
//! Test code is skipped: a `#[cfg(test)]` item, an item behind a `cfg` that
//! holds only in test builds (`any(test, feature = "test-utils")`), a function
//! with a `test` attribute, and the file of an out-of-line module declared
//! behind such a `cfg`. Known gap: a use in the tokens of a macro.

use std::fmt;
use std::path::Path;

use rvc_architecture_tests::{tracked_files, workspace_root};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprAssign, ExprCall, ExprLit, ExprMethodCall, ExprPath, ExprStruct,
    GenericArgument, ImplItemFn, ItemFn, ItemImpl, ItemMod, ItemStruct, ItemType, ItemUse, Lit,
    Member, Meta, PathArguments, Token, Type, TypeParamBound, UseRename,
};

const SCANNED_DIRS: &[&str] = &["crates/vc", "bin"];
/// The only code that can name the loop: the `rvc` crate and binary.
const LOOP_DIRS: &[&str] = &["crates/vc/rvc/src/", "bin/rvc/src/"];
const TEST_FEATURES: &[&str] = &["test-utils", "test-fixtures"];
const LOOP: &str = "LivenessObservationLoop";
const PREPARE: &str = "prepare_liveness_loop";
const MERGED: &str = "post_validator_liveness_merged";
const LOOP_FILE: &str = "crates/vc/rvc/src/liveness_loop.rs";
const ENABLEMENT_FILE: &str = "crates/vc/rvc/src/bootstrap/enablement.rs";
const HANDLES_FILE: &str = "crates/vc/rvc/src/bootstrap/beacon.rs";
const PRODUCTION_BEACON_ARG: &str = "Arc::clone(&beacon.bn_manager) as Arc<dyn LivenessApi>";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    /// `LivenessObservationLoop::new`, called or not.
    LoopNew,
    /// A call of `prepare_liveness_loop` with its beacon argument.
    Prepare(String),
    /// `prepare_liveness_loop` named other than as the callee of a call.
    PrepareValue,
    /// A struct literal of the loop that sets `beacon`.
    BeaconInit,
    /// An assignment to a `beacon` field.
    BeaconAssign,
    /// The type of `BeaconHandles::bn_manager`.
    HandlesBnManager(String),
    /// A call of `post_validator_liveness_merged`: the receiver of a method
    /// call, or the path that names it.
    MergedCall(String),
    /// `use … as` of the loop, `prepare_liveness_loop`, or the merged call.
    Rename(String),
    /// A type alias whose type names the loop.
    LoopAlias(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: String,
    function: String,
    found: Use,
}

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in `{}`: {:?}", self.file, self.function, self.found)
    }
}

/// `true` for a `cfg` predicate that holds only in a test build: `test`, a
/// test-only feature, `any(..)` of those, or `all(..)` with one of those.
fn test_only_predicate(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::NameValue(pair) => {
            pair.path.is_ident("feature")
                && matches!(&pair.value, Expr::Lit(ExprLit { lit: Lit::Str(name), .. })
                    if TEST_FEATURES.contains(&name.value().as_str()))
        }
        Meta::List(list) => {
            let Ok(items) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("any") {
                !items.is_empty() && items.iter().all(test_only_predicate)
            } else if list.path.is_ident("all") {
                items.iter().any(test_only_predicate)
            } else {
                false
            }
        }
    }
}

fn is_test_code(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let cfg_test = attr.path().is_ident("cfg")
            && attr.parse_args::<Meta>().is_ok_and(|meta| test_only_predicate(&meta));
        let test_fn = attr.path().segments.last().is_some_and(|segment| segment.ident == "test");
        cfg_test || test_fn
    })
}

/// Out-of-line modules declared behind a test-only `cfg` in one file.
struct GatedMods {
    /// Directory of the child modules of the file.
    dir: String,
    /// Names of the enclosing inline modules.
    inline: Vec<String>,
    gated: bool,
    /// Each gated module's file and the directory of its children.
    found: Vec<String>,
}

impl<'ast> Visit<'ast> for GatedMods {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let gated = self.gated || is_test_code(&node.attrs);
        if node.content.is_none() {
            if gated {
                let mut parts = vec![self.dir.clone()];
                parts.extend(self.inline.iter().cloned());
                parts.push(node.ident.to_string());
                let base = parts.join("/");
                self.found.push(format!("{base}.rs"));
                self.found.push(format!("{base}/"));
            }
            return;
        }
        let outer = self.gated;
        self.gated = gated;
        self.inline.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        self.inline.pop();
        self.gated = outer;
    }
}

/// The files and directories of the test-only out-of-line modules that
/// `file` declares.
fn gated_module_paths(file: &str, parsed: &syn::File) -> Vec<String> {
    let path = Path::new(file);
    let parent = path.parent().and_then(Path::to_str).unwrap_or_default();
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    let dir = match name {
        "lib.rs" | "main.rs" | "mod.rs" => parent.to_string(),
        _ => format!("{parent}/{}", name.trim_end_matches(".rs")),
    };
    let mut mods = GatedMods { dir, inline: Vec::new(), gated: false, found: Vec::new() };
    mods.visit_file(parsed);
    mods.found
}

fn is_gated_file(file: &str, gated: &[String]) -> bool {
    gated.iter().any(|entry| match entry.strip_suffix('/') {
        Some(_) => file.starts_with(entry.as_str()),
        None => file == entry,
    })
}

fn render_path(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|segment| {
            let args = match &segment.arguments {
                PathArguments::AngleBracketed(angle) => {
                    let args: Vec<String> = angle
                        .args
                        .iter()
                        .map(|arg| match arg {
                            GenericArgument::Type(ty) => render_type(ty),
                            _ => "<arg>".to_string(),
                        })
                        .collect();
                    format!("<{}>", args.join(", "))
                }
                _ => String::new(),
            };
            format!("{}{args}", segment.ident)
        })
        .collect::<Vec<_>>()
        .join("::")
}

fn render_type(ty: &Type) -> String {
    match ty {
        Type::Path(path) => render_path(&path.path),
        Type::TraitObject(object) => {
            let bounds: Vec<String> = object
                .bounds
                .iter()
                .map(|bound| match bound {
                    TypeParamBound::Trait(bound) => render_path(&bound.path),
                    _ => "<bound>".to_string(),
                })
                .collect();
            format!("dyn {}", bounds.join(" + "))
        }
        Type::Reference(reference) => format!("&{}", render_type(&reference.elem)),
        _ => "<type>".to_string(),
    }
}

/// The shape of an expression, for the few forms that can pass a client.
fn render_expr(expr: &Expr) -> String {
    match expr {
        Expr::Path(path) => render_path(&path.path),
        Expr::Field(field) => {
            let member = match &field.member {
                Member::Named(name) => name.to_string(),
                Member::Unnamed(index) => index.index.to_string(),
            };
            format!("{}.{member}", render_expr(&field.base))
        }
        Expr::Reference(reference) => format!("&{}", render_expr(&reference.expr)),
        Expr::Call(call) => {
            let args: Vec<String> = call.args.iter().map(render_expr).collect();
            format!("{}({})", render_expr(&call.func), args.join(", "))
        }
        Expr::MethodCall(call) => {
            let args: Vec<String> = call.args.iter().map(render_expr).collect();
            format!("{}.{}({})", render_expr(&call.receiver), call.method, args.join(", "))
        }
        Expr::Cast(cast) => format!("{} as {}", render_expr(&cast.expr), render_type(&cast.ty)),
        Expr::Paren(paren) => format!("({})", render_expr(&paren.expr)),
        _ => "<expr>".to_string(),
    }
}

fn path_ends_with(path: &syn::Path, names: &[&str]) -> bool {
    let segments: Vec<String> =
        path.segments.iter().map(|segment| segment.ident.to_string()).collect();
    segments.len() >= names.len() && segments[segments.len() - names.len()..] == *names
}

struct Scan {
    file: String,
    /// The file is in the `rvc` crate or binary.
    loop_rules: bool,
    /// Self type of each enclosing impl.
    impls: Vec<String>,
    /// Qualified name of each enclosing function.
    functions: Vec<String>,
    sites: Vec<Site>,
}

impl Scan {
    fn new(file: &str) -> Self {
        Self {
            file: file.to_string(),
            loop_rules: LOOP_DIRS.iter().any(|dir| file.starts_with(dir)),
            impls: Vec::new(),
            functions: Vec::new(),
            sites: Vec::new(),
        }
    }

    fn record(&mut self, found: Use) {
        let function = self.functions.last().cloned().unwrap_or_else(|| "<module>".to_string());
        self.sites.push(Site { file: self.file.clone(), function, found });
    }

    fn in_loop_impl(&self) -> bool {
        self.impls.last().is_some_and(|ty| ty == "LivenessObservationLoop")
    }

    fn names_loop_new(&self, node: &ExprPath) -> bool {
        let path = &node.path;
        let qualified_loop = node.qself.as_ref().is_some_and(
            |qself| matches!(&*qself.ty, Type::Path(ty) if path_ends_with(&ty.path, &[LOOP])),
        );
        path_ends_with(path, &[LOOP, "new"])
            || (self.in_loop_impl() && path_ends_with(path, &["Self", "new"]))
            || (qualified_loop && path_ends_with(path, &["new"]))
    }

    fn names_loop(&self, path: &syn::Path) -> bool {
        path_ends_with(path, &["LivenessObservationLoop"])
            || (self.in_loop_impl() && path.is_ident("Self"))
    }

    fn enter_fn(&mut self, name: String) {
        let qualified = match self.impls.last() {
            Some(ty) => format!("{ty}::{name}"),
            None => name,
        };
        self.functions.push(qualified);
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !is_test_code(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if is_test_code(&node.attrs) {
            return;
        }
        let self_ty = match &*node.self_ty {
            Type::Path(path) => path
                .path
                .segments
                .last()
                .map(|segment| segment.ident.to_string())
                .unwrap_or_default(),
            other => render_type(other),
        };
        self.impls.push(self_ty);
        visit::visit_item_impl(self, node);
        self.impls.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test_code(&node.attrs) {
            return;
        }
        self.enter_fn(node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.functions.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_test_code(&node.attrs) {
            return;
        }
        self.enter_fn(node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.functions.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if node.ident == "BeaconHandles" {
            for field in &node.fields {
                if field.ident.as_ref().is_some_and(|ident| ident == "bn_manager") {
                    self.record(Use::HandlesBnManager(render_type(&field.ty)));
                }
            }
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(callee) = &*node.func {
            if path_ends_with(&callee.path, &["prepare_liveness_loop"]) {
                let beacon = node.args.iter().nth(1).map(render_expr).unwrap_or_default();
                self.record(Use::Prepare(beacon));
                node.args.iter().for_each(|arg| self.visit_expr(arg));
                return;
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if self.names_loop_new(node) {
            self.record(Use::LoopNew);
        }
        if path_ends_with(&node.path, &[PREPARE]) {
            self.record(Use::PrepareValue);
        }
        if path_ends_with(&node.path, &[MERGED]) {
            let qself = node
                .qself
                .as_ref()
                .map(|qself| format!("<{}>::", render_type(&qself.ty)))
                .unwrap_or_default();
            self.record(Use::MergedCall(format!("{qself}{}", render_path(&node.path))));
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == MERGED {
            self.record(Use::MergedCall(render_expr(&node.receiver)));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if !is_test_code(&node.attrs) {
            visit::visit_item_use(self, node);
        }
    }

    fn visit_use_rename(&mut self, node: &'ast UseRename) {
        if [LOOP, PREPARE, MERGED].iter().any(|name| node.ident == name) {
            self.record(Use::Rename(format!("{} as {}", node.ident, node.rename)));
        }
        visit::visit_use_rename(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if is_test_code(&node.attrs) {
            return;
        }
        let aliased = render_type(&node.ty);
        if aliased.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| word == LOOP) {
            self.record(Use::LoopAlias(format!("{} = {aliased}", node.ident)));
        }
        visit::visit_item_type(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let sets_beacon = node
            .fields
            .iter()
            .any(|field| matches!(&field.member, Member::Named(name) if name == "beacon"));
        if self.names_loop(&node.path) && sets_beacon {
            self.record(Use::BeaconInit);
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if let Expr::Field(field) = &*node.left {
            if self.loop_rules && matches!(&field.member, Member::Named(name) if name == "beacon") {
                self.record(Use::BeaconAssign);
            }
        }
        visit::visit_expr_assign(self, node);
    }
}

fn scan_parsed(file: &str, parsed: &syn::File) -> Vec<Site> {
    let mut scan = Scan::new(file);
    scan.visit_file(parsed);
    scan.sites
}

fn scan_source(file: &str, source: &str) -> Result<Vec<Site>, String> {
    let parsed = syn::parse_file(source).map_err(|err| format!("{file}: {err}"))?;
    Ok(scan_parsed(file, &parsed))
}

/// Every production `.rs` file under a `src` tree of the workspace, parsed.
fn production_sources() -> Vec<(String, syn::File)> {
    let root = workspace_root();
    let files = tracked_files(&root, "liveness witness client", SCANNED_DIRS)
        .unwrap_or_else(|err| panic!("{err}"));
    let mut parsed = Vec::new();
    for file in files.iter().filter(|file| is_src_file(file.path())) {
        let source = file.read().unwrap_or_else(|err| panic!("{err}"));
        let syntax =
            syn::parse_file(&source).unwrap_or_else(|err| panic!("{}: {err}", file.path()));
        parsed.push((file.path().to_string(), syntax));
    }
    parsed
}

/// The sites of every file that no test-only module declaration gates.
fn scan_files(files: &[(String, syn::File)]) -> Vec<Site> {
    let gated: Vec<String> =
        files.iter().flat_map(|(file, syntax)| gated_module_paths(file, syntax)).collect();
    let mut sites: Vec<Site> = files
        .iter()
        .filter(|(file, _)| !is_gated_file(file, &gated))
        .flat_map(|(file, syntax)| scan_parsed(file, syntax))
        .collect();
    sites.sort();
    sites
}

/// `crates/vc/<name>/src/**/*.rs` or `bin/<name>/src/**/*.rs`.
fn is_src_file(path: &str) -> bool {
    if !path.ends_with(".rs") {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["bin", _, "src", ..] | ["crates", "vc", _, "src", ..])
}

fn site(file: &str, function: &str, found: Use) -> Site {
    Site { file: file.to_string(), function: function.to_string(), found }
}

fn expected_sites() -> Vec<Site> {
    let mut sites = vec![
        site(LOOP_FILE, "prepare_liveness_loop", Use::LoopNew),
        site(LOOP_FILE, "LivenessObservationLoop::new", Use::BeaconInit),
        site(
            ENABLEMENT_FILE,
            "wire_signing_enablement_body",
            Use::Prepare(PRODUCTION_BEACON_ARG.to_string()),
        ),
        site(HANDLES_FILE, "<module>", Use::HandlesBnManager("Arc<BnManager>".to_string())),
        site(
            LOOP_FILE,
            "LivenessObservationLoop::observe_adjacent",
            Use::MergedCall("self.beacon".to_string()),
        ),
    ];
    sites.sort();
    sites
}

#[test]
fn production_builds_the_liveness_loop_only_on_bn_manager() {
    let sites = scan_files(&production_sources());
    let render = |sites: &[Site]| sites.iter().map(|s| format!("  {s}\n")).collect::<String>();
    assert_eq!(
        sites,
        expected_sites(),
        "the liveness loop must be built only on BnManager, whose merge applies the \
         not-live witness rule.\nfound:\n{}expected:\n{}",
        render(&sites),
        render(&expected_sites()),
    );
}

#[test]
fn scan_finds_a_production_loop_built_on_another_client() {
    let source = r#"
        fn build(client: Arc<BeaconClient>) {
            let _ = LivenessObservationLoop::new(m, client, r, c, t);
            let _ = prepare_liveness_loop(m, Arc::clone(&beacon.beacon_client) as Arc<dyn LivenessApi>, r);
            let make = rvc::liveness_loop::LivenessObservationLoop::new;
            let prepare = prepare_liveness_loop;
        }
        impl LivenessObservationLoop {
            fn with_beacon(mut self, beacon: Arc<dyn LivenessApi>) -> Self {
                self.beacon = beacon;
                Self { beacon, ..self }
            }
        }
    "#;
    let sites = scan_source("crates/vc/rvc/src/f.rs", source).expect("parses");
    let found: Vec<(&str, &Use)> =
        sites.iter().map(|site| (site.function.as_str(), &site.found)).collect();
    assert_eq!(
        found,
        vec![
            ("build", &Use::LoopNew),
            (
                "build",
                &Use::Prepare(
                    "Arc::clone(&beacon.beacon_client) as Arc<dyn LivenessApi>".to_string()
                )
            ),
            ("build", &Use::LoopNew),
            ("build", &Use::PrepareValue),
            ("LivenessObservationLoop::with_beacon", &Use::BeaconAssign),
            ("LivenessObservationLoop::with_beacon", &Use::BeaconInit),
        ]
    );
}

#[test]
fn scan_skips_test_code() {
    let source = r#"
        #[cfg(test)]
        mod tests {
            fn helper() { let _ = LivenessObservationLoop::new(a, b, c, d, e); }
        }
        #[cfg(test)]
        fn gated() { let _ = prepare_liveness_loop(a, b, c); }
        #[tokio::test]
        async fn case() { let _ = LivenessObservationLoop::new(a, b, c, d, e); }
        fn production() {}
    "#;
    assert_eq!(scan_source("f.rs", source).expect("parses"), Vec::new());
}

#[test]
fn scan_finds_a_renamed_or_qualified_loop_and_a_direct_merged_call() {
    let source = r#"
        use crate::liveness_loop::LivenessObservationLoop as Loop;
        use crate::liveness_loop::{prepare_liveness_loop as prepare, Other};
        type Alias = Arc<LivenessObservationLoop>;
        fn build(beacon: &BeaconHandles) {
            let _ = <LivenessObservationLoop>::new(m, c, r, k, t);
            let _ = beacon.beacon_client.post_validator_liveness_merged(1, &[]);
            let _ = LivenessApi::post_validator_liveness_merged(&*client, 1, &[]);
        }
    "#;
    let sites = scan_source("crates/other/src/lib.rs", source).expect("parses");
    let found: Vec<(&str, &Use)> =
        sites.iter().map(|site| (site.function.as_str(), &site.found)).collect();
    assert_eq!(
        found,
        vec![
            ("<module>", &Use::Rename("LivenessObservationLoop as Loop".to_string())),
            ("<module>", &Use::Rename("prepare_liveness_loop as prepare".to_string())),
            ("<module>", &Use::LoopAlias("Alias = Arc<LivenessObservationLoop>".to_string())),
            ("build", &Use::LoopNew),
            ("build", &Use::MergedCall("beacon.beacon_client".to_string())),
            ("build", &Use::MergedCall("LivenessApi::post_validator_liveness_merged".to_string())),
        ]
    );
}

#[test]
fn beacon_assignment_counts_only_in_the_rvc_crate_and_binary() {
    let source = "fn set(mut s: S, b: B) { s.beacon = b; }";
    let rvc = scan_source("crates/vc/rvc/src/x.rs", source).expect("parses");
    let other = scan_source("crates/other/src/x.rs", source).expect("parses");
    assert_eq!(rvc, vec![site("crates/vc/rvc/src/x.rs", "set", Use::BeaconAssign)]);
    assert_eq!(other, Vec::new());
}

#[test]
fn gated_modules_are_found_by_their_test_only_cfg() {
    let source = r#"
        #[cfg(any(test, feature = "test-utils"))]
        mod mock;
        #[cfg(test)]
        mod tests;
        #[cfg(all(unix, test))]
        mod unix_tests;
        #[cfg(feature = "dvt")]
        mod dvt;
        #[cfg(not(test))]
        mod real;
        #[cfg(any(test, feature = "dvt"))]
        mod mixed;
        #[cfg(test)]
        mod inline { mod child; }
        mod open { mod child; }
    "#;
    let parsed = syn::parse_file(source).expect("parses");
    let lib = gated_module_paths("crates/a/src/lib.rs", &parsed);
    assert_eq!(
        lib,
        [
            "crates/a/src/mock.rs",
            "crates/a/src/mock/",
            "crates/a/src/tests.rs",
            "crates/a/src/tests/",
            "crates/a/src/unix_tests.rs",
            "crates/a/src/unix_tests/",
            "crates/a/src/inline/child.rs",
            "crates/a/src/inline/child/",
        ]
    );
    let nested = gated_module_paths("crates/a/src/x/y.rs", &parsed);
    assert_eq!(nested[0], "crates/a/src/x/y/mock.rs");
    assert!(is_gated_file("crates/a/src/mock/deep.rs", &lib));
    assert!(!is_gated_file("crates/a/src/mockery.rs", &lib));
    assert!(!is_gated_file("crates/a/src/real.rs", &lib));
}

#[test]
fn scan_skips_the_file_of_a_test_only_module() {
    let parse =
        |file: &str, source: &str| (file.to_string(), syn::parse_file(source).expect("parses"));
    let files = [
        parse(
            "crates/a/src/lib.rs",
            "#[cfg(any(test, feature = \"test-utils\"))] mod mock; mod real;",
        ),
        parse(
            "crates/a/src/mock.rs",
            "fn call(m: M) { m.post_validator_liveness_merged(0, &[]); }",
        ),
        parse(
            "crates/a/src/real.rs",
            "fn call(m: M) { m.post_validator_liveness_merged(0, &[]); }",
        ),
    ];
    assert_eq!(
        scan_files(&files),
        vec![site("crates/a/src/real.rs", "call", Use::MergedCall("m".to_string()))]
    );
}
