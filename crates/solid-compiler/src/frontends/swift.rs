//! Solid-focused Swift frontend (`solid build --swift` / `solid run --swift`).
//!
//! Packaging standard: Swift Package Manager (`Package.swift` targets, local `.package(path: ...)`
//! dependencies, `Sources/<Target>/*.swift`, and sibling `solid.toml`).

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct SwiftFrontend;

impl LanguageFrontend for SwiftFrontend {
    fn language(&self) -> Language {
        Language::Swift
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
        let project_root = if abs.is_dir() {
            abs.clone()
        } else {
            abs.parent().unwrap_or(Path::new(".")).to_path_buf()
        };

        let mut pkg_name: Option<String> = None;
        let mut local_pkgs: Vec<PathBuf> = Vec::new();
        let pkg_swift = project_root.join("Package.swift");
        if pkg_swift.is_file() {
            watched_files.push(pkg_swift.clone());
            if let Ok(raw) = std::fs::read_to_string(&pkg_swift) {
                pkg_name = extract_swift_quoted_arg(&raw, "name:");
                // Collect local `.package(path: "...")` dependencies
                let mut search = raw.as_str();
                while let Some(idx) = search.find("path:") {
                    search = &search[idx + 5..];
                    if let Some(p) = extract_first_quoted(search) {
                        let dep = project_root.join(&p);
                        if dep.is_dir() {
                            local_pkgs.push(dep);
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
            .unwrap_or_else(|| "swift-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut swift_files = Vec::new();
        for dep in &local_pkgs {
            let s = dep.join("Sources");
            collect_files_by_ext(if s.is_dir() { &s } else { dep }, &["swift"], &mut swift_files);
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("swift") {
            swift_files.push(abs);
        } else {
            let sources = project_root.join("Sources");
            if sources.is_dir() {
                collect_files_by_ext(&sources, &["swift"], &mut swift_files);
            } else {
                collect_files_by_ext(&project_root, &["swift"], &mut swift_files);
            }
            swift_files.retain(|p| p.file_name().and_then(|s| s.to_str()) != Some("Package.swift"));
        }

        if swift_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .swift source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&swift_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_swift_files(&loaded)?;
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

pub fn compile_swift_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.swift")), source.to_string())];
    let module = parse_swift_files(&loaded)?;
    lower_lang_module(module)
}

fn extract_swift_quoted_arg(src: &str, label: &str) -> Option<String> {
    let idx = src.find(label)?;
    extract_first_quoted(&src[idx + label.len()..])
}

fn extract_first_quoted(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = s[start..].find('"')?;
    Some(s[start..start + end].to_string())
}

fn parse_swift_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let toks = lex_brace_lang(src, true);
        let mut cur = TokenCursor::new(path.clone(), toks);
        while !matches!(cur.peek(), TokKind::Eof) {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::Eof) {
                break;
            }
            if matches!(cur.peek(), TokKind::At) {
                cur.bump();
                let _ = cur.expect_ident();
                continue;
            }
            if cur.eat_kw("import") {
                let _ = cur.expect_ident();
                continue;
            }
            let is_pub = cur.eat_kw("public") || cur.eat_kw("open");
            cur.eat_kw("private");
            cur.eat_kw("internal");
            cur.eat_kw("final");

            if cur.eat_kw("struct") || cur.eat_kw("class") {
                let sname = cur.expect_ident()?;
                if cur.eat(&TokKind::Colon) {
                    let _ = cur.expect_ident();
                }
                cur.expect(&TokKind::LBrace)?;
                let mut fields = Vec::new();
                let mut methods = Vec::new();
                let mut constructor = None;
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    cur.skip_newlines();
                    if matches!(cur.peek(), TokKind::RBrace) {
                        break;
                    }
                    cur.eat_kw("public");
                    cur.eat_kw("private");
                    cur.eat_kw("mutating");
                    if cur.eat_kw("var") || cur.eat_kw("let") {
                        let fname = cur.expect_ident()?;
                        cur.expect(&TokKind::Colon)?;
                        let fty = parse_simple_type_name(&mut cur)?;
                        if cur.eat(&TokKind::Eq) {
                            let _ = parse_brace_expr(&mut cur, true);
                        }
                        fields.push((fname, fty));
                    } else if cur.eat_kw("init") {
                        let loc = cur.loc();
                        let params = parse_swift_params(&mut cur)?;
                        let body = parse_swift_block(&mut cur)?;
                        constructor = Some(LangFunc {
                            name: "init".into(),
                            receiver: Some(("this".into(), sname.clone())),
                            params,
                            ret: LangType::Void,
                            body,
                            exported: false,
                            loc,
                        });
                    } else if cur.eat_kw("func") {
                        let f = parse_swift_fn(&mut cur, Some(&sname), false)?;
                        methods.push(f);
                    } else {
                        cur.bump();
                    }
                    cur.skip_newlines();
                }
                cur.expect(&TokKind::RBrace)?;
                module.structs.push(LangStruct {
                    name: sname,
                    fields,
                    methods,
                    constructor,
                });
                continue;
            }
            if cur.eat_kw("func") {
                let f = parse_swift_fn(&mut cur, None, is_pub || true)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            // Top-level executable statement (Swift scripts / main.swift!)
            let stmt = parse_swift_stmt(&mut cur)?;
            module.top_level_stmts.push(stmt);
        }
    }

    Ok(module)
}

fn parse_swift_params(cur: &mut TokenCursor) -> CompilerResult<Vec<(String, LangType)>> {
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        let first = cur.expect_ident()?;
        // Swift external/internal param label: `_ x: Double` or `from x: Double`
        let pname = if matches!(cur.peek(), TokKind::Ident(_)) {
            cur.expect_ident()?
        } else {
            first
        };
        cur.expect(&TokKind::Colon)?;
        let pty = parse_simple_type_name(cur)?;
        params.push((pname, pty));
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    Ok(params)
}

fn parse_swift_fn(
    cur: &mut TokenCursor,
    owner: Option<&str>,
    exported: bool,
) -> CompilerResult<LangFunc> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    let params = parse_swift_params(cur)?;
    while cur.eat_kw("async") || cur.eat_kw("throws") || cur.eat_kw("rethrows") {}
    let ret = if cur.eat(&TokKind::Arrow) {
        parse_simple_type_name(cur)?
    } else {
        LangType::Void
    };
    let body = parse_swift_block(cur)?;
    Ok(LangFunc {
        name,
        receiver: owner.map(|s| ("this".to_string(), s.to_string())),
        params,
        ret,
        body,
        exported,
        loc,
    })
}

fn parse_swift_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.skip_newlines();
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    loop {
        cur.skip_newlines();
        if matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            break;
        }
        stmts.push(parse_swift_stmt(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn parse_swift_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat_kw("let") || cur.eat_kw("var") {
        let name = cur.expect_ident()?;
        let ty = if cur.eat(&TokKind::Colon) {
            Some(parse_simple_type_name(cur)?)
        } else {
            None
        };
        cur.expect(&TokKind::Eq)?;
        let init = parse_brace_expr(cur, false)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Var {
            name,
            ty,
            init,
            loc,
        });
    }
    if cur.eat_kw("return") {
        if matches!(cur.peek(), TokKind::Newline | TokKind::Semi | TokKind::RBrace) {
            return Ok(LangStmt::Return(None));
        }
        let e = parse_brace_expr(cur, false)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Return(Some(e)));
    }
    if cur.eat_kw("if") {
        let cond = parse_brace_expr(cur, false)?;
        let then_body = parse_swift_block(cur)?;
        let else_body = if cur.eat_kw("else") {
            if cur.is_kw("if") {
                vec![parse_swift_stmt(cur)?]
            } else {
                parse_swift_block(cur)?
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
        let body = parse_swift_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("for") {
        let var = cur.expect_ident()?;
        cur.eat_kw("in");
        let start = parse_brace_expr(cur, false)?;
        if cur.eat(&TokKind::DotDotDot) {
            let end = parse_brace_expr(cur, false)?;
            let body = parse_swift_block(cur)?;
            return Ok(LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: true,
                step: None,
                body,
            });
        }
        if cur.eat(&TokKind::DotDot) {
            let _ = cur.eat(&TokKind::Lt);
            let end = parse_brace_expr(cur, false)?;
            let body = parse_swift_block(cur)?;
            return Ok(LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: false,
                step: None,
                body,
            });
        }
        let body = parse_swift_block(cur)?;
        return Ok(LangStmt::ForEach {
            var,
            iter: start,
            body,
        });
    }
    if cur.eat_kw("break") {
        return Ok(LangStmt::Break);
    }
    if cur.eat_kw("continue") {
        return Ok(LangStmt::Continue);
    }
    let expr = parse_brace_expr(cur, false)?;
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
        let val = parse_brace_expr(cur, false)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op,
            value: val,
            loc,
        });
    }
    cur.eat(&TokKind::Semi);
    Ok(LangStmt::Expr(expr))
}
