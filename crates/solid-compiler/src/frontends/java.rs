//! Solid-focused Java frontend (`solid build --java` / `solid run --java`).
//!
//! Packaging standard: Gradle (`settings.gradle.kts` / `settings.gradle` multi-project includes,
//! `build.gradle.kts` / `build.gradle`, `src/main/java/**/*.java`), with Maven `pom.xml` fallback
//! and sibling `solid.toml`.

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct JavaFrontend;

impl LanguageFrontend for JavaFrontend {
    fn language(&self) -> Language {
        Language::Java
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

        let mut gradle_name: Option<String> = None;
        let mut subprojects: Vec<PathBuf> = Vec::new();

        for settings in &["settings.gradle.kts", "settings.gradle"] {
            let sp = project_root.join(settings);
            if sp.is_file() {
                watched_files.push(sp.clone());
                if let Ok(raw) = std::fs::read_to_string(&sp) {
                    for line in raw.lines() {
                        let t = line.trim();
                        if t.contains("rootProject.name") {
                            if let Some((_, rhs)) = t.split_once('=') {
                                let cleaned = rhs.trim().trim_matches(|c| c == '"' || c == '\'' || c == ';');
                                if !cleaned.is_empty() {
                                    gradle_name = Some(cleaned.to_string());
                                }
                            }
                        } else if t.starts_with("include") {
                            // Extract quoted Gradle subproject names e.g. `include(":core", ":app")`
                            let mut rest = t;
                            while let Some(q1) = rest.find(|c| c == '"' || c == '\'') {
                                let quote = rest.as_bytes()[q1] as char;
                                rest = &rest[q1 + 1..];
                                if let Some(q2) = rest.find(quote) {
                                    let sub = rest[..q2].trim_start_matches(':').replace(':', "/");
                                    let sub_dir = project_root.join(&sub);
                                    if sub_dir.is_dir() {
                                        subprojects.push(sub_dir);
                                    }
                                    rest = &rest[q2 + 1..];
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        for build_file in &["build.gradle.kts", "build.gradle", "pom.xml"] {
            let bp = project_root.join(build_file);
            if bp.is_file() {
                watched_files.push(bp);
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(gradle_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "java-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut java_files = Vec::new();
        for sp in &subprojects {
            let main_java = sp.join("src/main/java");
            collect_files_by_ext(
                if main_java.is_dir() { &main_java } else { sp },
                &["java"],
                &mut java_files,
            );
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("java") {
            java_files.push(abs);
        } else {
            let main_java = project_root.join("src/main/java");
            if main_java.is_dir() {
                collect_files_by_ext(&main_java, &["java"], &mut java_files);
            } else {
                collect_files_by_ext(&project_root, &["java"], &mut java_files);
            }
        }
        if java_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .java source files found (expected src/main/java/**/*.java or *.java)".into(),
            });
        }

        let loaded = read_files_with_watch(&java_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_java_files(&loaded)?;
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

pub fn compile_java_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.java")), source.to_string())];
    let module = parse_java_files(&loaded)?;
    lower_lang_module(module)
}

fn parse_java_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let toks = lex_brace_lang(src, false);
        let mut cur = TokenCursor::new(path.clone(), toks);
        while !matches!(cur.peek(), TokKind::Eof) {
            if matches!(cur.peek(), TokKind::At) {
                cur.bump();
                let _ = cur.expect_ident();
                if matches!(cur.peek(), TokKind::LParen) {
                    cur.skip_balanced(&TokKind::LParen, &TokKind::RParen);
                }
                continue;
            }
            if cur.eat_kw("package") || cur.eat_kw("import") {
                while !matches!(cur.peek(), TokKind::Semi | TokKind::Eof) {
                    cur.bump();
                }
                cur.eat(&TokKind::Semi);
                continue;
            }
            while cur.eat_kw("public")
                || cur.eat_kw("private")
                || cur.eat_kw("protected")
                || cur.eat_kw("final")
                || cur.eat_kw("abstract")
                || cur.eat_kw("static")
            {}
            if cur.eat_kw("class") || cur.eat_kw("record") {
                let cname = cur.expect_ident()?;
                // Optional Java record header `record Point(double x, double y)`
                let mut fields = Vec::new();
                if cur.eat(&TokKind::LParen) {
                    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                        let fty = parse_simple_type_name(&mut cur)?;
                        let fname = cur.expect_ident()?;
                        fields.push((fname, fty));
                        cur.eat(&TokKind::Comma);
                    }
                    cur.expect(&TokKind::RParen)?;
                }
                if cur.eat_kw("extends") {
                    let _ = cur.expect_ident();
                }
                if cur.eat_kw("implements") {
                    let _ = cur.expect_ident();
                    while cur.eat(&TokKind::Comma) {
                        let _ = cur.expect_ident();
                    }
                }
                cur.expect(&TokKind::LBrace)?;
                let mut methods = Vec::new();
                let mut constructor = None;
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    if matches!(cur.peek(), TokKind::At) {
                        cur.bump();
                        let _ = cur.expect_ident();
                        continue;
                    }
                    let mut is_static = false;
                    let mut is_pub = false;
                    loop {
                        if cur.eat_kw("public") {
                            is_pub = true;
                        } else if cur.eat_kw("static") {
                            is_static = true;
                        } else if cur.eat_kw("private")
                            || cur.eat_kw("protected")
                            || cur.eat_kw("final")
                            || cur.eat_kw("synchronized")
                        {
                        } else {
                            break;
                        }
                    }
                    // Constructor
                    if matches!(cur.peek(), TokKind::Ident(s) if s == &cname)
                        && matches!(cur.peek_n(1), TokKind::LParen)
                    {
                        let loc = cur.loc();
                        cur.bump();
                        let params = parse_java_params(&mut cur)?;
                        let body = parse_java_block(&mut cur)?;
                        constructor = Some(LangFunc {
                            name: cname.clone(),
                            receiver: Some(("this".into(), cname.clone())),
                            params,
                            ret: LangType::Void,
                            body,
                            exported: false,
                            loc,
                        });
                        continue;
                    }
                    let ty = parse_simple_type_name(&mut cur)?;
                    let loc = cur.loc();
                    let mname = cur.expect_ident()?;
                    if matches!(cur.peek(), TokKind::LParen) {
                        let params = parse_java_params(&mut cur)?;
                        if cur.eat_kw("throws") {
                            let _ = cur.expect_ident();
                            while cur.eat(&TokKind::Comma) {
                                let _ = cur.expect_ident();
                            }
                        }
                        let body = parse_java_block(&mut cur)?;
                        if is_static {
                            let clean_params = if mname == "main" { vec![] } else { params };
                            if seen_fns.insert(mname.clone()) {
                                module.functions.push(LangFunc {
                                    name: mname,
                                    receiver: None,
                                    params: clean_params,
                                    ret: ty,
                                    body,
                                    exported: is_pub,
                                    loc,
                                });
                            }
                        } else {
                            methods.push(LangFunc {
                                name: mname,
                                receiver: Some(("this".into(), cname.clone())),
                                params,
                                ret: ty,
                                body,
                                exported: false,
                                loc,
                            });
                        }
                    } else {
                        let init = if cur.eat(&TokKind::Eq) {
                            Some(parse_brace_expr(&mut cur, false)?)
                        } else {
                            None
                        };
                        cur.eat(&TokKind::Semi);
                        if is_static {
                            module.globals.push(LangGlobal {
                                name: mname,
                                ty: Some(ty),
                                mutable: true,
                                init: init.unwrap_or(LangExpr::Num(0.0)),
                            });
                        } else {
                            fields.push((mname, ty));
                        }
                    }
                }
                cur.expect(&TokKind::RBrace)?;
                if !fields.is_empty() || !methods.is_empty() || constructor.is_some() {
                    module.structs.push(LangStruct {
                        name: cname,
                        fields,
                        methods,
                        constructor,
                    });
                }
                continue;
            }
            cur.bump();
        }
    }
    Ok(module)
}

fn parse_java_params(cur: &mut TokenCursor) -> CompilerResult<Vec<(String, LangType)>> {
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        cur.eat_kw("final");
        let pty = parse_simple_type_name(cur)?;
        let pname = cur.expect_ident()?;
        if cur.eat(&TokKind::LBracket) {
            cur.eat(&TokKind::RBracket);
        }
        params.push((pname, pty));
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    Ok(params)
}

fn parse_java_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        if cur.eat(&TokKind::Semi) {
            continue;
        }
        stmts.push(parse_java_stmt(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn is_java_var_decl(cur: &TokenCursor) -> bool {
    match cur.peek() {
        TokKind::Ident(s) => {
            if matches!(
                s.as_str(),
                "var"
                    | "final"
                    | "int"
                    | "long"
                    | "double"
                    | "float"
                    | "boolean"
                    | "String"
                    | "short"
                    | "byte"
                    | "char"
            ) {
                return true;
            }
            // `Type name` or `Type[] name` or `List<T> name`
            s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                && matches!(
                    cur.peek_n(1),
                    TokKind::Ident(_) | TokKind::LBracket | TokKind::Lt
                )
        }
        _ => false,
    }
}

fn parse_java_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat_kw("return") {
        if cur.eat(&TokKind::Semi) {
            return Ok(LangStmt::Return(None));
        }
        let e = parse_brace_expr(cur, false)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Return(Some(e)));
    }
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_brace_expr(cur, false)?;
        cur.expect(&TokKind::RParen)?;
        let then_body = if matches!(cur.peek(), TokKind::LBrace) {
            parse_java_block(cur)?
        } else {
            vec![parse_java_stmt(cur)?]
        };
        let else_body = if cur.eat_kw("else") {
            if matches!(cur.peek(), TokKind::LBrace) {
                parse_java_block(cur)?
            } else {
                vec![parse_java_stmt(cur)?]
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
        cur.expect(&TokKind::LParen)?;
        let cond = parse_brace_expr(cur, false)?;
        cur.expect(&TokKind::RParen)?;
        let body = parse_java_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("for") {
        cur.expect(&TokKind::LParen)?;
        // Enhanced for-each: `for (double x : arr)`
        let save = cur.pos;
        if is_java_var_decl(cur) {
            cur.eat_kw("final");
            if let Ok(_ty) = parse_simple_type_name(cur) {
                if let Ok(var) = cur.expect_ident() {
                    if cur.eat(&TokKind::Colon) {
                        let iter = parse_brace_expr(cur, false)?;
                        cur.expect(&TokKind::RParen)?;
                        let body = parse_java_block(cur)?;
                        return Ok(LangStmt::ForEach { var, iter, body });
                    }
                }
            }
        }
        cur.pos = save;
        let init = if cur.eat(&TokKind::Semi) {
            None
        } else {
            Some(Box::new(parse_java_stmt(cur)?))
        };
        let cond = if cur.eat(&TokKind::Semi) {
            None
        } else {
            let c = parse_brace_expr(cur, false)?;
            cur.expect(&TokKind::Semi)?;
            Some(c)
        };
        let update = if matches!(cur.peek(), TokKind::RParen) {
            None
        } else {
            Some(Box::new(parse_java_simple(cur)?))
        };
        cur.expect(&TokKind::RParen)?;
        let body = parse_java_block(cur)?;
        return Ok(LangStmt::ForC {
            init,
            cond,
            update,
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
    if is_java_var_decl(cur) {
        cur.eat_kw("final");
        let ty = if cur.eat_kw("var") {
            LangType::Inferred
        } else {
            parse_simple_type_name(cur)?
        };
        let name = cur.expect_ident()?;
        let init = if cur.eat(&TokKind::Eq) {
            if cur.eat(&TokKind::LBrace) {
                let mut els = Vec::new();
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    els.push(parse_brace_expr(cur, false)?);
                    cur.eat(&TokKind::Comma);
                }
                cur.expect(&TokKind::RBrace)?;
                let hint = match &ty {
                    LangType::Array(et) => Some((**et).clone()),
                    _ => None,
                };
                LangExpr::ArrayLit(els, hint)
            } else {
                parse_brace_expr(cur, false)?
            }
        } else {
            LangExpr::Num(0.0)
        };
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Var {
            name,
            ty: Some(ty),
            init,
            loc,
        });
    }
    let stmt = parse_java_simple(cur)?;
    cur.eat(&TokKind::Semi);
    Ok(stmt)
}

fn parse_java_simple(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    let expr = parse_brace_expr(cur, false)?;
    if cur.eat(&TokKind::PlusPlus) {
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op: Some(crate::ir::BinaryOp::Add),
            value: LangExpr::Num(1.0),
            loc,
        });
    }
    if cur.eat(&TokKind::MinusMinus) {
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op: Some(crate::ir::BinaryOp::Sub),
            value: LangExpr::Num(1.0),
            loc,
        });
    }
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
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op,
            value: val,
            loc,
        });
    }
    Ok(LangStmt::Expr(expr))
}
