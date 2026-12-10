//! #1209: the text of a `reqwest::Error` has the request URL (`for url (..)`).
//! That URL has the path of the configured beacon-node endpoint and the query
//! of the request, and a hosted node can keep an API key there. In the
//! production code of the crates that send requests to a beacon node
//! (`SCANNED_CRATES`), each reqwest error goes to a log field or an error text
//! only through `beacon::transport_error_text`, which removes the URL.
//!
//! The scan walks the module tree of each crate from `lib.rs` and parses each
//! file. A `#[cfg(test)]` module, function or impl is test code and is
//! skipped.
//!
//! - A reqwest result is an expression whose outer call (after `.await`, `?`
//!   and parentheses) is a method in `SOURCE_METHODS` or `request_fn`, or a
//!   method in `KEEP_ERROR` on a reqwest result, or a local or a
//!   `tokio::select!` arm binding of a reqwest result. The scan parses the
//!   arms of `tokio::select!` as code. A `select!` that does not parse is a
//!   finding.
//! - A reqwest error binding is the `Err(name)` of a `match` arm or of an
//!   `if let` on a reqwest result, or the closure parameter of a method in
//!   `TAKE_ERROR` (`map_err`, `inspect_err`, `or_else`, ...) on one.
//! - In its arm, branch or closure, the binding may only be the receiver of
//!   an `is_*()` check or the argument of `transport_error_text`. Each other
//!   use is a finding, for example `e.to_string()`, `format!("{e}")`,
//!   `error = %e` and `error = ?e`. The tokens of other macros get the same
//!   check as text.
//! - A `TAKE_ERROR` method with a function path on a reqwest result must use
//!   `transport_error_text`.
//!
//! Known gaps: a reqwest result that comes in through a parameter other than
//! `request_fn` or through a call that wraps it (for example
//! `tokio::time::timeout(d, request)`), a binding made in the tokens of a
//! macro other than `select!`, and `.err()` / `.unwrap_err()`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use syn::parse::{Parse, ParseStream};
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprIf, ExprMatch, ExprMethodCall, ImplItemFn, ItemFn, ItemImpl,
    ItemMod, Local, Macro, Meta, Pat, Token,
};

/// Methods whose result is a `Result<_, reqwest::Error>` in `beacon`.
const SOURCE_METHODS: &[&str] = &["send", "chunk", "build", "bytes", "text", "json"];
/// `Result` methods that keep the error, so their result is still a reqwest
/// result.
const KEEP_ERROR: &[&str] = &["inspect_err", "inspect", "map", "and_then"];
/// `Result` methods whose argument (at this index) gets the error.
const TAKE_ERROR: &[(&str, usize)] = &[
    ("map_err", 0),
    ("inspect_err", 0),
    ("or_else", 0),
    ("unwrap_or_else", 0),
    ("map_or_else", 0),
];
/// The parameter of the retry engine that makes one request.
const SOURCE_CALLS: &[&str] = &["request_fn"];
const REDACT: &str = "transport_error_text";

/// (crate, file, function) of each reqwest error binding that the scan must find.
const EXPECTED_BINDINGS: &[(&str, &str, &str)] = &[
    ("beacon", "client.rs", "execute_with_retry_gated"),
    ("beacon", "client.rs", "fetch_aggregate_attestation_v2"),
    ("beacon", "client.rs", "http_client"),
    ("beacon", "http_caps.rs", "read_body_capped"),
    ("bn-manager", "sse.rs", "subscribe_events_admitted_inner"),
];

/// The crates that send requests to a beacon node with reqwest.
const SCANNED_CRATES: &[&str] = &["beacon", "bn-manager"];

#[derive(Default)]
struct FileScan {
    modules: Vec<String>,
    bindings: BTreeSet<String>,
    findings: Vec<String>,
}

#[derive(Default)]
struct Scan {
    out: FileScan,
    functions: Vec<String>,
    sources: Vec<HashSet<String>>,
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(&a.meta, Meta::List(list) if list.tokens.to_string() == "test")
    })
}

fn last_segment(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn single_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) if p.path.segments.len() == 1 && p.qself.is_none() => {
            Some(p.path.segments[0].ident.to_string())
        }
        _ => None,
    }
}

fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(p) => Some(p.ident.to_string()),
        Pat::Type(p) => pat_ident(&p.pat),
        _ => None,
    }
}

/// `name` of an `Err(name)` pattern.
fn err_binding(pat: &Pat) -> Option<String> {
    match pat {
        Pat::TupleStruct(p)
            if p.path.segments.last().is_some_and(|s| s.ident == "Err") && p.elems.len() == 1 =>
        {
            pat_ident(&p.elems[0])
        }
        _ => None,
    }
}

fn is_redact_call(expr: &Expr) -> bool {
    matches!(expr, Expr::Call(c) if last_segment(&c.func).as_deref() == Some(REDACT))
}

/// True when the outer call of `expr`, after `.await`, `?` and parentheses,
/// makes a reqwest result.
fn makes_reqwest_result(expr: &Expr, locals: &HashSet<String>) -> bool {
    match expr {
        Expr::Await(e) => makes_reqwest_result(&e.base, locals),
        Expr::Try(e) => makes_reqwest_result(&e.expr, locals),
        Expr::Paren(e) => makes_reqwest_result(&e.expr, locals),
        Expr::MethodCall(m) => {
            let method = m.method.to_string();
            SOURCE_METHODS.contains(&method.as_str())
                || (KEEP_ERROR.contains(&method.as_str())
                    && makes_reqwest_result(&m.receiver, locals))
        }
        Expr::Call(c) => last_segment(&c.func).is_some_and(|f| SOURCE_CALLS.contains(&&*f)),
        Expr::Path(_) => single_ident(expr).is_some_and(|n| locals.contains(&n)),
        _ => false,
    }
}

/// Each use of `name` other than `name.is_*()` and `transport_error_text(name)`.
struct UseCheck<'a> {
    name: &'a str,
    uses: Vec<String>,
}

impl<'ast> Visit<'ast> for UseCheck<'_> {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::MethodCall(m)
                if single_ident(&m.receiver).as_deref() == Some(self.name)
                    && m.method.to_string().starts_with("is_") =>
            {
                m.args.iter().for_each(|arg| self.visit_expr(arg));
            }
            Expr::Call(c)
                if is_redact_call(expr)
                    && c.args.len() == 1
                    && single_ident(&c.args[0]).as_deref() == Some(self.name) => {}
            Expr::Path(_) if single_ident(expr).as_deref() == Some(self.name) => {
                self.uses.push(self.name.to_string());
            }
            _ => visit::visit_expr(self, expr),
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        let text: String = mac.tokens.to_string().split_whitespace().collect();
        if let Some(rest) = raw_uses_in_tokens(&text, self.name) {
            let path: Vec<String> = mac.path.segments.iter().map(|s| s.ident.to_string()).collect();
            self.uses.push(format!("{}!({rest})", path.join("::")));
        }
    }
}

/// `text` (with no white space) after the allowed forms are removed, when
/// `name` is still in it as a whole word.
fn raw_uses_in_tokens(text: &str, name: &str) -> Option<String> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut rest = text.replace(&format!("{REDACT}({name})"), "");
    let check = format!("{name}.is_");
    let mut from = 0;
    while let Some(at) = rest[from..].find(&check).map(|i| from + i) {
        let tail = &rest[at + check.len()..];
        let method = tail.find(|c: char| !ident(c)).unwrap_or(tail.len());
        let boundary = !rest[..at].chars().next_back().is_some_and(|c| ident(c) || c == '.');
        if boundary && method > 0 && tail[method..].starts_with("()") {
            rest.replace_range(at..at + check.len() + method + 2, "");
            from = at;
        } else {
            from = at + check.len();
        }
    }
    let mut from = 0;
    while let Some(at) = rest[from..].find(name).map(|i| from + i) {
        from = at + name.len();
        let before = rest[..at].chars().next_back().is_some_and(ident);
        let after = rest[from..].chars().next().is_some_and(ident);
        if !before && !after {
            return Some(rest);
        }
    }
    None
}

impl Scan {
    fn function(&mut self, name: String, block: &Block) {
        self.functions.push(name);
        self.sources.push(HashSet::new());
        self.visit_block(block);
        self.functions.pop();
        self.sources.pop();
    }

    fn here(&self) -> String {
        self.functions.last().cloned().unwrap_or_default()
    }

    fn makes_reqwest_result(&self, expr: &Expr) -> bool {
        self.sources.last().is_some_and(|locals| makes_reqwest_result(expr, locals))
    }

    fn check_binding<'a>(&mut self, name: &str, scope: impl IntoIterator<Item = &'a Expr>) {
        let function = self.here();
        self.out.bindings.insert(function.clone());
        let mut check = UseCheck { name, uses: Vec::new() };
        scope.into_iter().for_each(|expr| check.visit_expr(expr));
        for raw in check.uses {
            self.out.findings.push(format!("{function}: reqwest error `{name}` used raw: {raw}"));
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_mod(&mut self, m: &'ast ItemMod) {
        if is_cfg_test(&m.attrs) {
            return;
        }
        if m.content.is_none() {
            self.out.modules.push(m.ident.to_string());
        }
        visit::visit_item_mod(self, m);
    }

    fn visit_item_impl(&mut self, i: &'ast ItemImpl) {
        if !is_cfg_test(&i.attrs) {
            visit::visit_item_impl(self, i);
        }
    }

    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        if !is_cfg_test(&f.attrs) {
            self.function(f.sig.ident.to_string(), &f.block);
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        if !is_cfg_test(&f.attrs) {
            self.function(f.sig.ident.to_string(), &f.block);
        }
    }

    /// The arms of `tokio::select!` are parsed and scanned as code. The name
    /// of an arm binding of a reqwest future is a reqwest result in the rest
    /// of the function.
    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac.path.segments.last().is_none_or(|s| s.ident != "select") {
            return;
        }
        let Ok(SelectBody(arms)) = mac.parse_body::<SelectBody>() else {
            self.out.findings.push(format!("{}: tokio::select! does not parse", self.here()));
            return;
        };
        for arm in &arms {
            if let Some(future) = &arm.future {
                self.visit_expr(future);
                let binding = arm.binding.as_ref().and_then(pat_ident);
                if let Some(name) = binding.filter(|_| self.makes_reqwest_result(future)) {
                    self.sources.last_mut().map(|s| s.insert(name));
                }
            }
            arm.guard.iter().for_each(|guard| self.visit_expr(guard));
            self.visit_expr(&arm.handler);
        }
    }

    fn visit_local(&mut self, local: &'ast Local) {
        if let (Some(init), Some(name)) = (&local.init, pat_ident(&local.pat)) {
            if self.makes_reqwest_result(&init.expr) {
                self.sources.last_mut().map(|s| s.insert(name));
            }
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_match(&mut self, m: &'ast ExprMatch) {
        if self.makes_reqwest_result(&m.expr) {
            for arm in &m.arms {
                if let Some(name) = err_binding(&arm.pat) {
                    let guard = arm.guard.as_ref().map(|(_, g)| g.as_ref());
                    self.check_binding(&name, guard.into_iter().chain([arm.body.as_ref()]));
                }
            }
        }
        visit::visit_expr_match(self, m);
    }

    fn visit_expr_if(&mut self, i: &'ast ExprIf) {
        if let Expr::Let(l) = i.cond.as_ref() {
            if let Some(name) = err_binding(&l.pat).filter(|_| self.makes_reqwest_result(&l.expr)) {
                let then = Expr::Block(syn::ExprBlock {
                    attrs: Vec::new(),
                    label: None,
                    block: i.then_branch.clone(),
                });
                self.check_binding(&name, [&then]);
            }
        }
        visit::visit_expr_if(self, i);
    }

    fn visit_expr_method_call(&mut self, m: &'ast ExprMethodCall) {
        let takes = TAKE_ERROR.iter().find(|(method, _)| m.method == method);
        if let Some((method, index)) = takes.filter(|_| self.makes_reqwest_result(&m.receiver)) {
            match m.args.iter().nth(*index) {
                Some(Expr::Closure(c)) if c.inputs.len() == 1 => {
                    if let Some(name) = pat_ident(&c.inputs[0]) {
                        self.check_binding(&name, [c.body.as_ref()]);
                    }
                }
                Some(f @ Expr::Path(_)) if last_segment(f).as_deref() != Some(REDACT) => {
                    let here = self.here();
                    self.out
                        .findings
                        .push(format!("{here}: {method} with a function on a reqwest result"));
                }
                _ => {}
            }
        }
        visit::visit_expr_method_call(self, m);
    }
}

/// One arm of `tokio::select!`: `binding = future, if guard => handler`, or
/// `else => handler`.
struct SelectArm {
    binding: Option<Pat>,
    future: Option<Expr>,
    guard: Option<Expr>,
    handler: Expr,
}

/// The body of `tokio::select!`, with an optional `biased;`.
struct SelectBody(Vec<SelectArm>);

impl Parse for SelectBody {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let fork = input.fork();
        if fork.parse::<syn::Ident>().is_ok_and(|i| i == "biased") && fork.peek(Token![;]) {
            input.parse::<syn::Ident>()?;
            input.parse::<Token![;]>()?;
        }
        let mut arms = Vec::new();
        while !input.is_empty() {
            let (binding, future) = if input.peek(Token![else]) {
                input.parse::<Token![else]>()?;
                (None, None)
            } else {
                let binding = Pat::parse_single(input)?;
                input.parse::<Token![=]>()?;
                (Some(binding), Some(input.parse::<Expr>()?))
            };
            let guard = if input.peek(Token![,]) && input.peek2(Token![if]) {
                input.parse::<Token![,]>()?;
                input.parse::<Token![if]>()?;
                Some(input.parse::<Expr>()?)
            } else {
                None
            };
            input.parse::<Token![=>]>()?;
            let handler = input.parse::<Expr>()?;
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            }
            arms.push(SelectArm { binding, future, guard, handler });
        }
        Ok(Self(arms))
    }
}

fn scan_source(src: &str) -> FileScan {
    let file = syn::parse_file(src).expect("parse source");
    let mut scan = Scan::default();
    scan.visit_file(&file);
    scan.out
}

/// Scan the crate from `lib.rs`, following each `mod name;` that is not test code.
fn scan_crate(root: &Path) -> BTreeMap<String, FileScan> {
    let mut out = BTreeMap::new();
    let mut queue = vec!["lib.rs".to_string()];
    while let Some(path) = queue.pop() {
        let src = std::fs::read_to_string(root.join(&path))
            .unwrap_or_else(|e| panic!("read module file {path}: {e}"));
        let scan = scan_source(&src);
        let dir = match Path::new(&path).file_name().and_then(|n| n.to_str()) {
            Some("lib.rs" | "mod.rs") => {
                Path::new(&path).parent().map(Path::to_path_buf).unwrap_or_default()
            }
            _ => Path::new(&path).with_extension(""),
        };
        for name in &scan.modules {
            let flat = dir.join(format!("{name}.rs"));
            let child =
                if root.join(&flat).is_file() { flat } else { dir.join(name).join("mod.rs") };
            queue.push(child.to_string_lossy().into_owned());
        }
        out.insert(path, scan);
    }
    out
}

#[test]
fn beacon_node_reqwest_errors_reach_text_only_without_the_url() {
    let mut findings = Vec::new();
    for krate in SCANNED_CRATES {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vc").join(krate).join("src");
        let scans = scan_crate(&root);
        for (file, scan) in &scans {
            findings.extend(scan.findings.iter().map(|f| format!("{krate}/{file}: {f}")));
        }
        for (_, file, function) in EXPECTED_BINDINGS.iter().filter(|(k, ..)| k == krate) {
            assert!(
                scans.get(*file).is_some_and(|scan| scan.bindings.contains(*function)),
                "the scan must find the reqwest error binding of {krate}/{file}::{function}"
            );
        }
    }
    assert!(findings.is_empty(), "reqwest error text with the URL:\n{}", findings.join("\n"));
}

fn findings_of(body: &str) -> Vec<String> {
    scan_source(&format!("impl C {{ async fn f(&self) -> R {{ {body} }} }}")).findings
}

#[test]
fn the_scan_reports_each_raw_use_of_a_reqwest_error() {
    let raw = [
        "self.client.get(u).send().await.map_err(|e| BeaconError::HttpError(e.to_string()))",
        "match request_fn().await { Ok(r) => r, Err(e) => return Err(HttpError(e.to_string())) }",
        "match request_fn().await { Ok(r) => r, Err(e) => { warn!(error = %e, \"x\"); } }",
        "match request_fn().await { Ok(r) => r, Err(err) => { warn!(error = ?err, \"x\"); } }",
        "match r.chunk().await { Ok(c) => c, Err(e) => return Err(ParseError(format!(\"{e}\"))) }",
        "match r.chunk().await { Ok(c) => c, Err(e) => return Err(P(format!(\"x {}\", e))) }",
        "let res = c.get(u).send().await; if let Err(e) = res { log(e); }",
        "Client::builder().build().map_err(BeaconError::from)",
        "match c.send().await { Err(e) if e.is_connect() => { let t = e.to_string(); } _ => {} }",
        "match request_fn().await { Ok(r) => r, \
         Err(e) => warn!(active = node.is_active(slot), error = %e, \"x\") }",
        "match request_fn().await { Ok(r) => r, Err(e) => warn!(flag = e.is_connect, error = %e) }",
        "c.send().await.inspect_err(|e| warn!(error = %e, \"x\")).map_err(transport_error_text)",
        "c.send().await.inspect_err(|_| ()).map_err(|e| BeaconError::HttpError(e.to_string()))",
        "c.send().await.or_else(|e| Err(e.to_string()))",
        "c.send().await.unwrap_or_else(|e| panic!(\"{e}\"))",
        "c.send().await.map_or_else(|e| e.to_string(), |r| r.status().to_string())",
        "c.send().await.inspect_err(log_error)",
        "let chunk = tokio::select! { _ = stop.changed() => None, chunk = resp.chunk() => Some(chunk), }; \
         let Some(chunk) = chunk else { return; }; \
         match chunk { Ok(_) => {} Err(err) => warn!(reason = %err, \"x\") }",
        "tokio::select! { biased; r = c.send() => match r { Ok(_) => {} Err(e) => warn!(error = %e) } }",
    ];
    let missed: Vec<&str> = raw.into_iter().filter(|body| findings_of(body).is_empty()).collect();
    assert!(missed.is_empty(), "the scan must report:\n{}", missed.join("\n"));
}

#[test]
fn the_scan_accepts_a_redacted_reqwest_error() {
    let clean = [
        "Client::builder().build().map_err(|e| BeaconError::HttpError(transport_error_text(e)))",
        "match request_fn().await { Ok(r) => r, Err(e) if e.is_timeout() => continue, \
         Err(e) => { let text = transport_error_text(e); warn!(error = %text, \"x\"); \
         return Err(BeaconError::HttpError(text)); } }",
        "match r.chunk().await { Ok(c) => c, Err(e) => return Err(P(format!(\"x {}\", \
         transport_error_text(e)))) }",
        "response.send().await.map_err(beacon::transport_error_text)",
        "Err(BeaconError::HttpError(\"Unknown error\".to_string()))",
        "match parse(x) { Ok(v) => v, Err(e) => return Err(P(e.to_string())) }",
        "let response = self.raw(|| async { c.send().await }).await?; \
         match decode(response).await { Ok(v) => v, Err(e) => warn!(error = %e, \"x\") }",
        "serde_json::to_vec(b).map_err(|e| BeaconError::HttpError(format!(\"x: {e}\")))",
        "match request_fn().await { Ok(r) => r, \
         Err(e) => warn!(active = node.is_active(slot), error = %transport_error_text(e)) }",
        "c.send().await.inspect_err(|e| if e.is_timeout() { t += 1 }).map_err(transport_error_text)",
        "let chunk = tokio::select! { chunk = resp.chunk() => Some(chunk), else => None }; \
         let Some(chunk) = chunk else { return; }; \
         match chunk { Ok(_) => {} Err(err) => warn!(reason = %beacon::transport_error_text(err)) }",
    ];
    let wrong: Vec<String> = clean
        .into_iter()
        .map(|body| (body, findings_of(body)))
        .filter(|(_, findings)| !findings.is_empty())
        .map(|(body, findings)| format!("{body}: {findings:?}"))
        .collect();
    assert!(wrong.is_empty(), "the scan must accept:\n{}", wrong.join("\n"));
}
