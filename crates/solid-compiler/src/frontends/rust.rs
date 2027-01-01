//! Solid-focused Rust frontend (`solid build --rust` / `solid run --rust`).
//!
//! Packaging standard: Cargo (`Cargo.toml` with `[package]`, `[dependencies]` local path crates,
//! `[package.metadata.solid]`, `src/main.rs` / `src/lib.rs`, `mod` / `use`).

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::{load_sibling_solid_toml, manifest_from_toml_value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct RustFrontend;

impl LanguageFrontend for RustFrontend {
    fn language(&self) -> Language {
        Language::Rust
    }

    fn compile(&self, req: &BuildRequest<'_>) -> CompilerResult<FrontendResult> {
        let abs = if req.input.exists() {
            std::fs::canonicalize(req.input).unwrap_or_else(|_| req.input.to_path_buf())
        } else {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: PathBuf::from("."),
                reason: "input path does not exist".into(),
            });
        };

        let mut watched_files = Vec::new();
        let (project_root, cargo_toml) = if abs.is_dir() {
            let ct = abs.join("Cargo.toml");
            (abs.clone(), ct.is_file().then_some(ct))
        } else if abs.file_name().and_then(|s| s.to_str()) == Some("Cargo.toml") {
            let root = abs.parent().unwrap_or(Path::new(".")).to_path_buf();
            (root, Some(abs.clone()))
        } else {
            let root = abs.parent().unwrap_or(Path::new(".")).to_path_buf();
            let ct = root.join("Cargo.toml");
            (root, ct.is_file().then_some(ct))
        };

        let mut pkg_name: Option<String> = None;
        let mut manifest = None;
        let mut dep_paths: Vec<PathBuf> = Vec::new();

        if let Some(ct_path) = &cargo_toml {
            watched_files.push(ct_path.clone());
            let raw = std::fs::read_to_string(ct_path).map_err(|e| {
                CompilerError::Manifest(format!("failed to read {}: {e}", ct_path.display()))
            })?;
            let val: toml::Value = toml::from_str(&raw).map_err(|e| {
                CompilerError::Manifest(format!("failed to parse {}: {e}", ct_path.display()))
            })?;
            pkg_name = val
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(|s| s.to_string());

            let default_name = req
                .name_override
                .or(pkg_name.as_deref())
                .unwrap_or("rust-app");
            if let Some(solid_tbl) = val
                .get("package")
                .and_then(|p| p.get("metadata"))
                .and_then(|m| m.get("solid"))
            {
                manifest = Some(manifest_from_toml_value(solid_tbl, default_name)?);
            }
            // Local path dependencies in `[dependencies]`
            if let Some(deps) = val.get("dependencies").and_then(|d| d.as_table()) {
                for (_dname, spec) in deps {
                    if let Some(rel) = spec.get("path").and_then(|p| p.as_str()) {
                        let dep_dir = project_root.join(rel);
                        if dep_dir.is_dir() {
                            dep_paths.push(dep_dir);
                        }
                    }
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(pkg_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "rust-app".to_string());

        if manifest.is_none() {
            let sib = project_root.join("solid.toml");
            if sib.is_file() {
                watched_files.push(sib);
            }
            manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;
        }

        let mut rs_files = Vec::new();
        for dep in &dep_paths {
            let src_dir = dep.join("src");
            if src_dir.is_dir() {
                collect_files_by_ext(&src_dir, &["rs"], &mut rs_files);
            } else {
                collect_files_by_ext(dep, &["rs"], &mut rs_files);
            }
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("rs") {
            rs_files.push(abs);
        } else {
            let src_dir = project_root.join("src");
            if src_dir.is_dir() {
                collect_files_by_ext(&src_dir, &["rs"], &mut rs_files);
            } else {
                collect_files_by_ext(&project_root, &["rs"], &mut rs_files);
            }
        }
        if rs_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .rs source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&rs_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_rust_files(&loaded)?;
        let ir = lower_lang_module(module)?;

        Ok(FrontendResult {
            artifact_name,
            project_root,
            manifest,
            ir,
            watched_files,
        })
    }
}

pub fn compile_rust_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.rs")), source.to_string())];
    let module = parse_rust_files(&loaded)?;
    lower_lang_module(module)
}

fn parse_rust_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut struct_idx: HashMap<String, usize> = HashMap::new();
    let mut seen_fns: HashSet<String> = HashSet::new();

    for (path, src) in files {
        let toks = lex_brace_lang(src, false);
        let mut cur = TokenCursor::new(path.clone(), toks);
        while !matches!(cur.peek(), TokKind::Eof) {
            // Skip attributes `#[...]`
            if matches!(cur.peek(), TokKind::Hash) {
                cur.bump();
                cur.eat(&TokKind::Bang);
                cur.skip_balanced(&TokKind::LBracket, &TokKind::RBracket);
                continue;
            }
            let is_pub = cur.eat_kw("pub");
            if is_pub && matches!(cur.peek(), TokKind::LParen) {
                cur.skip_balanced(&TokKind::LParen, &TokKind::RParen);
            }

            if cur.eat_kw("use") || cur.eat_kw("mod") || cur.eat_kw("extern") || cur.eat_kw("type")
            {
                // Skip `use ...;`, `mod foo;`, or `mod foo { ... }`
                while !matches!(cur.peek(), TokKind::Semi | TokKind::LBrace | TokKind::Eof) {
                    cur.bump();
                }
                if matches!(cur.peek(), TokKind::LBrace) {
                    cur.bump(); // enter inline module items
                } else {
                    cur.eat(&TokKind::Semi);
                }
                continue;
            }

            if cur.eat(&TokKind::RBrace) {
                continue;
            }

            if cur.eat_kw("const") || cur.eat_kw("static") {
                let mutable = cur.eat_kw("mut");
                let gname = cur.expect_ident()?;
                let ty = if cur.eat(&TokKind::Colon) {
                    Some(parse_simple_type_name(&mut cur)?)
                } else {
                    None
                };
                cur.expect(&TokKind::Eq)?;
                let init = parse_brace_expr(&mut cur, true)?;
                cur.eat(&TokKind::Semi);
                module.globals.push(LangGlobal {
                    name: gname,
                    ty,
                    mutable,
                    init,
                });
                continue;
            }

            if cur.eat_kw("struct") {
                let sname = cur.expect_ident()?;
                if matches!(cur.peek(), TokKind::Lt) {
                    cur.skip_balanced(&TokKind::Lt, &TokKind::Gt);
                }
                cur.expect(&TokKind::LBrace)?;
                let mut fields = Vec::new();
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    cur.eat_kw("pub");
                    let fname = cur.expect_ident()?;
                    cur.expect(&TokKind::Colon)?;
                    let fty = parse_simple_type_name(&mut cur)?;
                    fields.push((fname, fty));
                    cur.eat(&TokKind::Comma);
                }
                cur.expect(&TokKind::RBrace)?;
                let idx = module.structs.len();
                struct_idx.insert(sname.clone(), idx);
                module.structs.push(LangStruct {
                    name: sname,
                    fields,
                    methods: Vec::new(),
                    constructor: None,
                });
                continue;
            }

            if cur.eat_kw("impl") {
                if matches!(cur.peek(), TokKind::Lt) {
                    cur.skip_balanced(&TokKind::Lt, &TokKind::Gt);
                }
                let target = cur.expect_ident()?;
                if cur.eat_kw("for") {
                    let _ = cur.expect_ident()?;
                }
                cur.expect(&TokKind::LBrace)?;
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    if matches!(cur.peek(), TokKind::Hash) {
                        cur.bump();
                        cur.skip_balanced(&TokKind::LBracket, &TokKind::RBracket);
                        continue;
                    }
                    let m_pub = cur.eat_kw("pub");
                    let _ = cur.eat_kw("async");
                    if cur.eat_kw("fn") {
                        let f = parse_rust_fn(&mut cur, Some(&target), m_pub)?;
                        if f.receiver.is_some() {
                            if let Some(&idx) = struct_idx.get(&target) {
                                module.structs[idx].methods.push(f);
                            } else {
                                module.functions.push(f);
                            }
                        } else {
                            // Associated function e.g. `Point::new` -> register as `Point.new`
                            let mut assoc = f;
                            assoc.name = format!("{target}.{}", assoc.name);
                            module.functions.push(assoc);
                        }
                    } else {
                        cur.bump();
                    }
                }
                cur.expect(&TokKind::RBrace)?;
                continue;
            }

            let _ = cur.eat_kw("async");
            if cur.eat_kw("fn") {
                let f = parse_rust_fn(&mut cur, None, is_pub)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }

            cur.bump();
        }
    }

    Ok(module)
}

fn parse_rust_fn(
    cur: &mut TokenCursor,
    impl_struct: Option<&str>,
    exported: bool,
) -> CompilerResult<LangFunc> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    if matches!(cur.peek(), TokKind::Lt) {
        cur.skip_balanced(&TokKind::Lt, &TokKind::Gt);
    }
    cur.expect(&TokKind::LParen)?;
    let mut receiver = None;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        // Handle `&self`, `&mut self`, `mut self`, `self`
        if matches!(cur.peek(), TokKind::Amp)
            || cur.is_kw("self")
            || (cur.is_kw("mut") && matches!(cur.peek_n(1), TokKind::Ident(s) if s == "self"))
        {
            while matches!(cur.peek(), TokKind::Amp) || cur.is_kw("mut") {
                cur.bump();
            }
            if cur.eat_kw("self") {
                if let Some(sname) = impl_struct {
                    receiver = Some(("this".to_string(), sname.to_string()));
                }
                cur.eat(&TokKind::Comma);
                continue;
            }
        }
        cur.eat_kw("mut");
        let pname = cur.expect_ident()?;
        cur.expect(&TokKind::Colon)?;
        let pty = parse_simple_type_name(cur)?;
        params.push((pname, pty));
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    let ret = if cur.eat(&TokKind::Arrow) {
        parse_simple_type_name(cur)?
    } else {
        LangType::Void
    };
    let mut body = parse_rust_block(cur)?;
    // Rust implicit tail expression return!
    if ret != LangType::Void {
        if let Some(LangStmt::Expr(tail)) = body.last().cloned() {
            if !matches!(tail, LangExpr::Print { .. }) {
                body.pop();
                body.push(LangStmt::Return(Some(tail)));
            }
        }
    }
    Ok(LangFunc {
        name,
        receiver,
        params,
        ret,
        body,
        exported,
        loc,
    })
}

fn parse_rust_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        stmts.push(parse_rust_stmt(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn parse_rust_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat_kw("let") {
        cur.eat_kw("mut");
        let name = cur.expect_ident()?;
        let ty = if cur.eat(&TokKind::Colon) {
            Some(parse_simple_type_name(cur)?)
        } else {
            None
        };
        cur.expect(&TokKind::Eq)?;
        let init = parse_brace_expr(cur, true)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Var {
            name,
            ty,
            init,
            loc,
        });
    }
    if cur.eat_kw("return") {
        if cur.eat(&TokKind::Semi) || matches!(cur.peek(), TokKind::RBrace) {
            return Ok(LangStmt::Return(None));
        }
        let e = parse_brace_expr(cur, true)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Return(Some(e)));
    }
    if cur.eat_kw("if") {
        let cond = parse_brace_expr(cur, false)?;
        let then_body = parse_rust_block(cur)?;
        let else_body = if cur.eat_kw("else") {
            if cur.is_kw("if") {
                vec![parse_rust_stmt(cur)?]
            } else {
                parse_rust_block(cur)?
            }
        } else {
            vec![]
        };
        return Ok(LangStmt::If {
            cond,
            then_body,
            else_body,
        });
    }
    if cur.eat_kw("while") {
        let cond = parse_brace_expr(cur, false)?;
        let body = parse_rust_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("loop") {
        let body = parse_rust_block(cur)?;
        return Ok(LangStmt::While {
            cond: LangExpr::Bool(true),
            body,
        });
    }
    if cur.eat_kw("for") {
        let var = cur.expect_ident()?;
        cur.eat_kw("in");
        // Support both `for i in a..=b` and parenthesized ranges with iterator adaptors
        // such as `for i in (3..=((n as f64).sqrt() as u64)).step_by(2)` and `(0..n).rev()`.
        let mut range_parts: Option<(LangExpr, LangExpr, bool)> = None;
        if matches!(cur.peek(), TokKind::LParen) {
            let saved = cur.pos;
            cur.bump(); // consume '('
            if let Ok(st) = parse_brace_expr(cur, false) {
                let inc = if cur.eat(&TokKind::DotDotEq) {
                    Some(true)
                } else if cur.eat(&TokKind::DotDot) {
                    Some(false)
                } else {
                    None
                };
                if let Some(inclusive) = inc {
                    let end = parse_brace_expr(cur, false)?;
                    cur.expect(&TokKind::RParen)?;
                    range_parts = Some((st, end, inclusive));
                } else {
                    cur.pos = saved;
                }
            } else {
                cur.pos = saved;
            }
        }
        let mut fallback_iter: Option<LangExpr> = None;
        if range_parts.is_none() {
            let start = parse_brace_expr(cur, false)?;
            if cur.eat(&TokKind::DotDotEq) {
                let end = parse_brace_expr(cur, false)?;
                range_parts = Some((start, end, true));
            } else if cur.eat(&TokKind::DotDot) {
                let end = parse_brace_expr(cur, false)?;
                range_parts = Some((start, end, false));
            } else {
                fallback_iter = Some(start);
            }
        }
        if let Some((mut start, mut end, mut inclusive)) = range_parts {
            let mut step: Option<LangExpr> = None;
            let mut reversed = false;
            while cur.eat(&TokKind::Dot) {
                let method = cur.expect_ident()?;
                cur.expect(&TokKind::LParen)?;
                if method == "step_by" {
                    let s = parse_brace_expr(cur, true)?;
                    cur.expect(&TokKind::RParen)?;
                    step = Some(s);
                } else if method == "rev" {
                    cur.expect(&TokKind::RParen)?;
                    reversed = !reversed;
                } else {
                    // Skip any other zero/single-arg no-op range adaptor cleanly
                    if !matches!(cur.peek(), TokKind::RParen) {
                        let _ = parse_brace_expr(cur, true)?;
                    }
                    cur.expect(&TokKind::RParen)?;
                }
            }
            if reversed {
                let orig_start = start;
                let orig_end = end;
                start = if inclusive {
                    orig_end
                } else {
                    LangExpr::Binary(
                        crate::ir::BinaryOp::Sub,
                        Box::new(orig_end),
                        Box::new(LangExpr::Int64(1)),
                    )
                };
                end = orig_start;
                inclusive = true;
                step = Some(match step {
                    Some(s) => LangExpr::Unary(crate::ir::UnaryOp::Neg, Box::new(s)),
                    None => LangExpr::Int64(-1),
                });
            }
            let body = parse_rust_block(cur)?;
            return Ok(LangStmt::ForRange {
                var,
                start,
                end,
                inclusive,
                step,
                body,
            });
        }
        let body = parse_rust_block(cur)?;
        return Ok(LangStmt::ForEach {
            var,
            iter: fallback_iter.unwrap(),
            body,
        });
    }
    if cur.eat_kw("break") {
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Break);
    }
    if cur.eat_kw("continue") {
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Continue);
    }

    let expr = parse_brace_expr(cur, true)?;
    let assign_op = match cur.peek() {
        TokKind::Eq => Some(None),
        TokKind::PlusEq => Some(Some(crate::ir::BinaryOp::Add)),
        TokKind::MinusEq => Some(Some(crate::ir::BinaryOp::Sub)),
        TokKind::StarEq => Some(Some(crate::ir::BinaryOp::Mul)),
        TokKind::SlashEq => Some(Some(crate::ir::BinaryOp::Div)),
        _ => None,
    };
    if let Some(op) = assign_op {
        cur.bump();
        let val = parse_brace_expr(cur, true)?;
        cur.eat(&TokKind::Semi);
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(LangStmt::Assign {
            target,
            op,
            value: val,
            loc,
        });
    }
    cur.eat(&TokKind::Semi);
    Ok(LangStmt::Expr(expr))
}

use std::collections::HashMap;
