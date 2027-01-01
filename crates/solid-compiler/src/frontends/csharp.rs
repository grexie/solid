//! Solid-focused C# frontend (`solid build --cs` / `solid run --cs`).
//!
//! Packaging standard: Modern .NET SDK-style `*.csproj` (`<AssemblyName>`, `<ProjectReference>`,
//! implicit recursive `**/*.cs` discovery, and sibling `solid.toml`).

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct CSharpFrontend;

impl LanguageFrontend for CSharpFrontend {
    fn language(&self) -> Language {
        Language::CSharp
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

        let mut csproj_name: Option<String> = None;
        let mut ref_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&project_root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("csproj") {
                    watched_files.push(p.clone());
                    csproj_name = p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string());
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        if let Some(an) = extract_xml_tag(&raw, "AssemblyName") {
                            csproj_name = Some(an);
                        }
                        for inc in extract_xml_attr_all(&raw, "ProjectReference", "Include") {
                            let ref_path = project_root.join(inc.replace('\\', "/"));
                            if let Some(dir) = ref_path.parent() {
                                if dir.is_dir() {
                                    ref_dirs.push(dir.to_path_buf());
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(csproj_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "csharp-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut cs_files = Vec::new();
        for dep in &ref_dirs {
            collect_files_by_ext(dep, &["cs"], &mut cs_files);
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("cs") {
            cs_files.push(abs);
        } else {
            collect_files_by_ext(&project_root, &["cs"], &mut cs_files);
        }
        if cs_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .cs source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&cs_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_csharp_files(&loaded)?;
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

pub fn compile_csharp_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.cs")), source.to_string())];
    let module = parse_csharp_files(&loaded)?;
    lower_lang_module(module)
}

fn parse_csharp_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let toks = lex_brace_lang(src, false);
        let mut cur = TokenCursor::new(path.clone(), toks);
        while !matches!(cur.peek(), TokKind::Eof) {
            if cur.eat(&TokKind::Semi) || cur.eat(&TokKind::RBrace) {
                continue;
            }
            if matches!(cur.peek(), TokKind::LBracket) {
                cur.skip_balanced(&TokKind::LBracket, &TokKind::RBracket);
                continue;
            }
            if cur.eat_kw("using") {
                while !matches!(cur.peek(), TokKind::Semi | TokKind::Eof) {
                    cur.bump();
                }
                cur.eat(&TokKind::Semi);
                continue;
            }
            if cur.eat_kw("namespace") {
                while !matches!(cur.peek(), TokKind::Semi | TokKind::LBrace | TokKind::Eof) {
                    cur.bump();
                }
                cur.bump();
                continue;
            }
            let save = cur.pos;
            while cur.eat_kw("public")
                || cur.eat_kw("private")
                || cur.eat_kw("internal")
                || cur.eat_kw("protected")
                || cur.eat_kw("static")
                || cur.eat_kw("sealed")
                || cur.eat_kw("partial")
                || cur.eat_kw("readonly")
            {}
            if cur.eat_kw("class") || cur.eat_kw("struct") || cur.eat_kw("record") {
                let cname = cur.expect_ident()?;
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
                if cur.eat(&TokKind::Colon) {
                    let _ = cur.expect_ident();
                    while cur.eat(&TokKind::Comma) {
                        let _ = cur.expect_ident();
                    }
                }
                if cur.eat(&TokKind::Semi) {
                    module.structs.push(LangStruct {
                        name: cname,
                        fields,
                        methods: Vec::new(),
                        constructor: None,
                    });
                    continue;
                }
                cur.expect(&TokKind::LBrace)?;
                let mut methods = Vec::new();
                let mut constructor = None;
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    if matches!(cur.peek(), TokKind::LBracket) {
                        cur.skip_balanced(&TokKind::LBracket, &TokKind::RBracket);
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
                            || cur.eat_kw("internal")
                            || cur.eat_kw("protected")
                            || cur.eat_kw("readonly")
                            || cur.eat_kw("const")
                            || cur.eat_kw("virtual")
                            || cur.eat_kw("override")
                            || cur.eat_kw("async")
                        {
                        } else {
                            break;
                        }
                    }
                    if matches!(cur.peek(), TokKind::Ident(s) if s == &cname)
                        && matches!(cur.peek_n(1), TokKind::LParen)
                    {
                        let loc = cur.loc();
                        cur.bump();
                        let params = parse_cs_params(&mut cur)?;
                        let body = parse_cs_block(&mut cur)?;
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
                        let params = parse_cs_params(&mut cur)?;
                        let body = if cur.eat(&TokKind::FatArrow) {
                            let e = parse_brace_expr(&mut cur, false)?;
                            cur.eat(&TokKind::Semi);
                            vec![LangStmt::Return(Some(e))]
                        } else {
                            parse_cs_block(&mut cur)?
                        };
                        if is_static {
                            let clean_params = if mname == "Main" { vec![] } else { params };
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
                        // Property `{ get; set; }` or field
                        if matches!(cur.peek(), TokKind::LBrace) {
                            cur.skip_balanced(&TokKind::LBrace, &TokKind::RBrace);
                        }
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
            // Top-level statements (modern C# 9+!)
            cur.pos = save;
            let stmt = parse_cs_stmt(&mut cur)?;
            module.top_level_stmts.push(stmt);
        }
    }
    Ok(module)
}

fn parse_cs_params(cur: &mut TokenCursor) -> CompilerResult<Vec<(String, LangType)>> {
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        cur.eat_kw("ref");
        cur.eat_kw("out");
        cur.eat_kw("in");
        let pty = parse_simple_type_name(cur)?;
        let pname = cur.expect_ident()?;
        params.push((pname, pty));
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    Ok(params)
}

fn parse_cs_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        if cur.eat(&TokKind::Semi) {
            continue;
        }
        stmts.push(parse_cs_stmt(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn is_cs_var_decl(cur: &TokenCursor) -> bool {
    match cur.peek() {
        TokKind::Ident(s) => {
            if matches!(
                s.as_str(),
                "var" | "const" | "int" | "long" | "double" | "float" | "decimal" | "bool" | "string" | "char"
            ) {
                return true;
            }
            s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                && matches!(
                    cur.peek_n(1),
                    TokKind::Ident(_) | TokKind::LBracket | TokKind::Lt
                )
        }
        _ => false,
    }
}

fn parse_cs_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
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
            parse_cs_block(cur)?
        } else {
            vec![parse_cs_stmt(cur)?]
        };
        let else_body = if cur.eat_kw("else") {
            if matches!(cur.peek(), TokKind::LBrace) {
                parse_cs_block(cur)?
            } else {
                vec![parse_cs_stmt(cur)?]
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
        let body = parse_cs_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("foreach") {
        cur.expect(&TokKind::LParen)?;
        if !cur.eat_kw("var") {
            let _ = parse_simple_type_name(cur)?;
        }
        let var = cur.expect_ident()?;
        cur.eat_kw("in");
        let iter = parse_brace_expr(cur, false)?;
        cur.expect(&TokKind::RParen)?;
        let body = parse_cs_block(cur)?;
        return Ok(LangStmt::ForEach { var, iter, body });
    }
    if cur.eat_kw("for") {
        cur.expect(&TokKind::LParen)?;
        let init = if cur.eat(&TokKind::Semi) {
            None
        } else {
            Some(Box::new(parse_cs_stmt(cur)?))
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
            Some(Box::new(parse_cs_simple(cur)?))
        };
        cur.expect(&TokKind::RParen)?;
        let body = parse_cs_block(cur)?;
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
    if is_cs_var_decl(cur) {
        cur.eat_kw("const");
        let ty = if cur.eat_kw("var") {
            LangType::Inferred
        } else {
            parse_simple_type_name(cur)?
        };
        let name = cur.expect_ident()?;
        let init = if cur.eat(&TokKind::Eq) {
            parse_brace_expr(cur, false)?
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
    let stmt = parse_cs_simple(cur)?;
    cur.eat(&TokKind::Semi);
    Ok(stmt)
}

fn parse_cs_simple(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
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
