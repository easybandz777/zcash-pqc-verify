//! Syntax-only review inventory for a Rust source tree. Names and documentation
//! select candidates. Evidence records the syntax seen, without inferring runtime behavior.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde::Serialize;
use syn::{
    punctuated::Punctuated,
    visit::{self, Visit},
    Attribute, Expr, ExprCall, ExprMethodCall, ExprUnsafe, Ident, ImplItem, ItemEnum, ItemImpl,
    ItemMod, ItemStruct, Lit, Meta, Stmt, Token, Type,
};

/// Deterministic file-relative evidence for manual source review.
#[derive(Serialize)]
pub struct Audit {
    schema: &'static str,
    rust_files: usize,
    candidates: Vec<Candidate>,
    unsafe_block_count: usize,
    unsafe_blocks: Vec<Location>,
}

#[derive(Serialize)]
struct Location {
    file: String,
    line: usize,
}

#[derive(Serialize)]
struct Candidate {
    name: String,
    location: Location,
    matched_by: &'static str,
    derives: BTreeSet<String>,
    evidence: Evidence,
    review: Vec<&'static str>,
}

#[derive(Clone, Default, Serialize)]
struct Evidence {
    zeroize: bool,
    zeroize_on_drop: bool,
    drop_calls_zeroize: bool,
    zeroizing_field: bool,
    constant_time_eq: bool,
    custom_debug: bool,
    literal_only_debug: bool,
}

fn sensitive(text: &str) -> bool {
    let normalized: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "secret",
        "spendingkey",
        "viewingkey",
        "seed",
        "signingkey",
        "privatekey",
        "privkey",
        "keymaterial",
    ]
    .iter()
    .any(|word| normalized.contains(word))
        || normalized
            .split_once("bonsai")
            .is_some_and(|(_, rest)| rest.contains("key"))
}

fn doc_matches(attr: &Attribute) -> bool {
    if let Meta::NameValue(pair) = &attr.meta {
        if let Expr::Lit(lit) = &pair.value {
            if let Lit::Str(value) = &lit.lit {
                return pair.path.is_ident("doc") && sensitive(&value.value());
            }
        }
    }
    false
}

fn on_self(expr: &Expr) -> bool {
    match expr {
        Expr::Path(e) => e.path.is_ident("self"),
        Expr::Field(e) => on_self(&e.base),
        Expr::Reference(e) => on_self(&e.expr),
        Expr::Paren(e) => on_self(&e.expr),
        _ => false,
    }
}

#[derive(Default)]
struct DropCalls(bool);

impl<'ast> Visit<'ast> for DropCalls {
    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        self.0 |= call.method == "zeroize" && on_self(&call.receiver) && call.args.is_empty();
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(func) = &*call.func {
            self.0 |= func
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "zeroize")
                && call.args.first().is_some_and(on_self);
        }
        visit::visit_expr_call(self, call);
    }
}

fn literal(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(e) => matches!(e.lit, Lit::Str(_)),
        Expr::Reference(e) => literal(&e.expr),
        _ => false,
    }
}

// Intentionally narrow. For example, any field read, formatting macro,
// helper, conditional or intermediate variable requires human inspection.
fn formatter_chain(expr: &Expr, formatter: &Ident) -> bool {
    let Expr::MethodCall(call) = expr else {
        return false;
    };
    if !call.args.iter().all(literal) {
        return false;
    }
    match call.method.to_string().as_str() {
        "write_str" | "debug_struct" | "debug_tuple" => {
            matches!(&*call.receiver, Expr::Path(p) if p.path.is_ident(formatter))
        }
        "field" | "finish" | "finish_non_exhaustive" => formatter_chain(&call.receiver, formatter),
        _ => false,
    }
}

fn literal_debug(item: &ItemImpl) -> bool {
    let [ImplItem::Fn(f)] = item.items.as_slice() else {
        return false;
    };
    let Some(syn::FnArg::Typed(arg)) = f.sig.inputs.last() else {
        return false;
    };
    let syn::Pat::Ident(binding) = &*arg.pat else {
        return false;
    };
    let [Stmt::Expr(expr, None)] = f.block.stmts.as_slice() else {
        return false;
    };
    f.sig.ident == "fmt" && formatter_chain(expr, &binding.ident)
}

#[derive(Default)]
struct Inventory {
    file: String,
    module: Vec<String>,
    candidates: Vec<Candidate>,
    implementations: BTreeMap<String, Evidence>,
    blocks: Vec<Location>,
    error: Option<String>,
}

impl Inventory {
    fn location(&self, line: usize) -> Location {
        Location {
            file: self.file.clone(),
            line,
        }
    }

    fn record(&mut self, id: &Ident, attrs: &[Attribute], fields: impl Iterator<Item = bool>) {
        let matched_by = if sensitive(&id.to_string()) {
            "name"
        } else if attrs.iter().any(doc_matches) {
            "documentation"
        } else {
            return;
        };
        let mut derives = BTreeSet::new();
        for attr in attrs.iter().filter(|a| a.path().is_ident("derive")) {
            let parser = Punctuated::<syn::Path, Token![,]>::parse_terminated;
            match attr.parse_args_with(parser) {
                Ok(paths) => {
                    for path in paths {
                        if let Some(seg) = path.segments.last() {
                            derives.insert(seg.ident.to_string());
                        }
                    }
                }
                Err(e) => self.error = Some(format!("{}: {e}", self.file)),
            }
        }
        let mut path = self.module.clone();
        path.push(id.to_string());
        self.candidates.push(Candidate {
            name: path.join("::"),
            location: self.location(id.span().start().line),
            matched_by,
            derives,
            evidence: Evidence {
                zeroizing_field: fields.into_iter().any(|b| b),
                ..Evidence::default()
            },
            review: Vec::new(),
        });
    }

    fn resolve(&self, ty: &Type) -> Option<String> {
        let Type::Path(p) = ty else { return None };
        if p.qself.is_some() {
            return None;
        }
        let mut parts = self.module.clone();
        for seg in &p.path.segments {
            match seg.ident.to_string().as_str() {
                "crate" => parts.clear(),
                "super" => {
                    parts.pop()?;
                }
                "self" => (),
                name => parts.push(name.into()),
            }
        }
        Some(parts.join("::"))
    }

    fn finish(mut self, rust_files: usize) -> Audit {
        for c in &mut self.candidates {
            let mut e = self
                .implementations
                .get(&c.name)
                .cloned()
                .unwrap_or_default();
            e.zeroizing_field = c.evidence.zeroizing_field;
            e.zeroize |= c.derives.contains("Zeroize");
            e.zeroize_on_drop |= c.derives.contains("ZeroizeOnDrop");
            e.constant_time_eq |= c.derives.contains("ConstantTimeEq");
            if !(e.zeroize_on_drop || e.drop_calls_zeroize) {
                c.review.push(if e.zeroize {
                    "confirm_drop"
                } else {
                    "check_erasure"
                });
            }
            if (c.derives.contains("Eq") || c.derives.contains("PartialEq")) && !e.constant_time_eq
            {
                c.review.push("derived_equality");
            }
            if c.derives.contains("Debug") && !e.custom_debug {
                c.review.push("derived_debug");
            }
            if e.custom_debug && !e.literal_only_debug {
                c.review.push("inspect_formatter");
            }
            c.evidence = e;
        }
        Audit {
            schema: "zcash.cbom.source_inventory/1",
            rust_files,
            candidates: self.candidates,
            unsafe_block_count: self.blocks.len(),
            unsafe_blocks: self.blocks,
        }
    }
}

fn wrapper(field: &syn::Field) -> bool {
    matches!(&field.ty, Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Zeroizing"))
}

impl<'ast> Visit<'ast> for Inventory {
    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        self.module.push(item.ident.to_string());
        visit::visit_item_mod(self, item);
        self.module.pop();
    }

    fn visit_item_struct(&mut self, item: &'ast ItemStruct) {
        self.record(&item.ident, &item.attrs, item.fields.iter().map(wrapper));
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast ItemEnum) {
        self.record(
            &item.ident,
            &item.attrs,
            item.variants.iter().flat_map(|v| &v.fields).map(wrapper),
        );
        visit::visit_item_enum(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        if let (Some((None, path, _)), Some(name)) = (&item.trait_, self.resolve(&item.self_ty)) {
            if let Some(last) = path.segments.last() {
                let e = self.implementations.entry(name).or_default();
                match last.ident.to_string().as_str() {
                    "Zeroize" => e.zeroize = true,
                    "ZeroizeOnDrop" => e.zeroize_on_drop = true,
                    "ConstantTimeEq" => e.constant_time_eq = true,
                    "Drop" => {
                        for member in &item.items {
                            if let ImplItem::Fn(f) = member {
                                if f.sig.ident == "drop" {
                                    let mut calls = DropCalls::default();
                                    calls.visit_block(&f.block);
                                    e.drop_calls_zeroize |= calls.0;
                                }
                            }
                        }
                    }
                    "Debug" => {
                        let only_literals = literal_debug(item);
                        e.literal_only_debug =
                            only_literals && (!e.custom_debug || e.literal_only_debug);
                        e.custom_debug = true;
                    }
                    _ => (),
                }
            }
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_expr_unsafe(&mut self, expr: &'ast ExprUnsafe) {
        self.blocks
            .push(self.location(expr.unsafe_token.span.start().line));
        visit::visit_expr_unsafe(self, expr);
    }
}

fn files(path: &Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let child = entry.path();
        if ty.is_dir() && !matches!(entry.file_name().to_str(), Some("target" | ".git")) {
            files(&child, out)?;
        } else if ty.is_file() && child.extension().is_some_and(|ext| ext == "rs") {
            out.push(child);
        }
    }
    Ok(())
}

/// Inspect Rust files under a crate's source directory without executing them.
/// Fails on unreadable or unparseable sources, malformed derives or an empty tree.
pub fn audit_source(root: &Path) -> Result<Audit, String> {
    let mut sources = Vec::new();
    files(root, &mut sources).map_err(|e| format!("{}: {e}", root.display()))?;
    if sources.is_empty() {
        return Err("no Rust files found".into());
    }
    sources.sort();
    let mut inventory = Inventory::default();
    for path in &sources {
        let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
        inventory.file = rel.to_string_lossy().replace('\\', "/");
        let mut module: Vec<_> = rel
            .with_extension("")
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        if matches!(
            module.last().map(String::as_str),
            Some("lib" | "main" | "mod")
        ) {
            module.pop();
        }
        inventory.module = module;
        let src = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = syn::parse_file(&src).map_err(|e| format!("{}: {e}", path.display()))?;
        inventory.visit_file(&file);
        if let Some(e) = inventory.error.take() {
            return Err(e);
        }
    }
    Ok(inventory.finish(sources.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(source: &str) -> Audit {
        let mut inventory = Inventory {
            file: "lib.rs".into(),
            ..Inventory::default()
        };
        let ast = syn::parse_file(source).expect("test syntax");
        inventory.visit_file(&ast);
        inventory.finish(1)
    }

    #[test]
    fn associates_evidence_by_module_and_type() {
        let report = inspect(
            r#"
            mod a {
                impl subtle::ConstantTimeEq for Seed {}
                #[derive(PartialEq, Eq, zeroize::ZeroizeOnDrop)]
                struct Seed([u8; 32]);
            }
            mod b {
                #[derive(PartialEq, Debug)]
                enum Seed { Empty }
            }
            impl core::fmt::Debug for crate::a::Seed {
                fn fmt(&self, f: &mut Formatter) -> Result { f.write_str("[redacted]") }
            }
        "#,
        );
        let [a, b] = report.candidates.as_slice() else {
            panic!("expected two candidates")
        };
        assert!(a.review.is_empty());
        assert!(a.evidence.literal_only_debug && a.evidence.constant_time_eq);
        assert_eq!(
            b.review,
            ["check_erasure", "derived_equality", "derived_debug"]
        );
        assert_eq!(b.name, "b::Seed");
    }

    #[test]
    fn separates_wrapper_manual_debug_and_erasure_evidence() {
        let report = inspect(
            r#"
            /// Stores a private key.
            struct Container(Zeroizing<Bytes>);
            impl Drop for Container { fn drop(&mut self) { self.0.zeroize(); } }
            impl Debug for Container {
                fn fmt(&self, f: &mut Formatter) -> Result {
                    f.debug_tuple("Container").field(&self.0).finish()
                }
            }
            #[derive(Zeroize)] enum BonsaiWalletKey { Empty }
            impl Drop for BonsaiWalletKey { fn drop(&mut self) { unrelated.zeroize(); } }
            struct SpendingKey(Bytes);
            impl Drop for SpendingKey {
                fn drop(&mut self) { Zeroize::zeroize(&mut self.0); }
            }
        "#,
        );
        let [a, b, c] = report.candidates.as_slice() else {
            panic!("expected three candidates")
        };
        assert_eq!(a.matched_by, "documentation");
        assert!(a.evidence.zeroizing_field && a.evidence.drop_calls_zeroize);
        assert_eq!(a.review, ["inspect_formatter"]);
        assert_eq!(b.review, ["confirm_drop"]);
        assert!(c.evidence.drop_calls_zeroize);
    }

    #[test]
    fn uses_ast_locations_and_ignores_comments_and_strings() {
        let report =
            inspect("// unsafe {} struct Seed;\nfn f() { let x = \"unsafe {}\";\nunsafe {} }");
        assert_eq!(report.unsafe_block_count, 1);
        assert_eq!(report.unsafe_blocks[0].file, "lib.rs");
        assert_eq!(report.unsafe_blocks[0].line, 3);
        assert!(report.candidates.is_empty());
    }
}
