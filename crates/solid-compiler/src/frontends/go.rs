//! Solid-focused Go frontend (`solid build --go` / `solid run --go`).
//!
//! Packaging standard: Go modules (`go.mod` `module`, `replace` local modules, multi-file
//! packages, local subpackages, sibling `solid.toml`).

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct GoFrontend;

impl LanguageFrontend for GoFrontend {
    fn language(&self) -> Language {
        Language::Go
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

        let mut mod_name: Option<String> = None;
        let mut replace_dirs: Vec<PathBuf> = Vec::new();
        let go_mod = project_root.join("go.mod");
        if go_mod.is_file() {
            watched_files.push(go_mod.clone());
            if let Ok(raw) = std::fs::read_to_string(&go_mod) {
                for line in raw.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("module ") {
                        mod_name = Some(rest.trim().to_string());
                    } else if let Some(rest) = t.strip_prefix("replace ") {
                        if let Some((_, rhs)) = rest.split_once("=>") {
                            let target = project_root.join(rhs.trim());
                            if target.is_dir() {
                                replace_dirs.push(target);
                            }
                        }
                    }
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or_else(|| {
                mod_name
                    .as_deref()
                    .map(|m| m.rsplit('/').next().unwrap_or(m).to_string())
            })
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "go-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut go_files = Vec::new();
        for dep in &replace_dirs {
            collect_files_by_ext(dep, &["go"], &mut go_files);
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("go") {
            go_files.push(abs);
        } else {
            collect_files_by_ext(&project_root, &["go"], &mut go_files);
        }
        // Skip `*_test.go`
        go_files.retain(|p| {
            !p.file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.ends_with("_test.go"))
                .unwrap_or(false)
        });
        if go_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .go source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&go_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_go_files(&loaded)?;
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

pub fn compile_go_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.go")), source.to_string())];
    let module = parse_go_files(&loaded)?;
    lower_lang_module(module)
}

fn parse_go_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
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
            if cur.eat_kw("package") {
                let _ = cur.expect_ident()?;
                continue;
            }
            if cur.eat_kw("import") {
                if matches!(cur.peek(), TokKind::LParen) {
                    cur.skip_balanced(&TokKind::LParen, &TokKind::RParen);
                } else {
                    while !matches!(cur.peek(), TokKind::Newline | TokKind::Semi | TokKind::Eof) {
                        cur.bump();
                    }
                }
                continue;
            }
            if cur.eat_kw("type") {
                let sname = cur.expect_ident()?;
                if cur.eat_kw("struct") {
                    cur.expect(&TokKind::LBrace)?;
                    let mut fields = Vec::new();
                    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                        cur.skip_newlines();
                        if matches!(cur.peek(), TokKind::RBrace) {
                            break;
                        }
                        let fname = cur.expect_ident()?;
                        let fty = parse_simple_type_name(&mut cur)?;
                        fields.push((fname, fty));
                        // Skip optional struct tags like `` `json:"x"` ``
                        if matches!(cur.peek(), TokKind::Str(_)) {
                            cur.bump();
                        }
                        cur.eat(&TokKind::Semi);
                        cur.skip_newlines();
                    }
                    cur.expect(&TokKind::RBrace)?;
                    module.structs.push(LangStruct {
                        name: sname,
                        fields,
                        methods: Vec::new(),
                        constructor: None,
                    });
                } else {
                    let _ = parse_simple_type_name(&mut cur);
                }
                continue;
            }
            if cur.eat_kw("const") || cur.eat_kw("var") {
                let gname = cur.expect_ident()?;
                let ty = if !matches!(cur.peek(), TokKind::Eq) {
                    Some(parse_simple_type_name(&mut cur)?)
                } else {
                    None
                };
                let init = if cur.eat(&TokKind::Eq) {
                    parse_brace_expr(&mut cur, true)?
                } else {
                    LangExpr::Num(0.0)
                };
                module.globals.push(LangGlobal {
                    name: gname,
                    ty,
                    mutable: true,
                    init,
                });
                continue;
            }
            if cur.eat_kw("func") {
                let f = parse_go_fn(&mut cur)?;
                let key = match &f.receiver {
                    Some((_, s)) => format!("{s}.{}", f.name),
                    None => f.name.clone(),
                };
                if seen_fns.insert(key) {
                    module.functions.push(f);
                }
                continue;
            }
            cur.bump();
        }
    }

    Ok(module)
}

fn parse_go_fn(cur: &mut TokenCursor) -> CompilerResult<LangFunc> {
    let loc = cur.loc();
    // Optional method receiver `func (r *Rect) Area() float64`
    let mut receiver = None;
    if cur.eat(&TokKind::LParen) {
        let rname = cur.expect_ident()?;
        cur.eat(&TokKind::Star);
        let rtype = cur.expect_ident()?;
        cur.expect(&TokKind::RParen)?;
        receiver = Some((rname, rtype));
    }
    let name = cur.expect_ident()?;
    let exported = name
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false);
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        // Go allows `a, b float64` grouped parameter types!
        let mut group = vec![cur.expect_ident()?];
        while cur.eat(&TokKind::Comma) {
            if matches!(cur.peek(), TokKind::Ident(_))
                && matches!(cur.peek_n(1), TokKind::Comma | TokKind::Ident(_) | TokKind::Star | TokKind::LBracket)
            {
                group.push(cur.expect_ident()?);
            } else {
                break;
            }
        }
        let pty = parse_simple_type_name(cur)?;
        for pn in group {
            params.push((pn, pty.clone()));
        }
        cur.eat(&TokKind::Comma);
    }
    cur.expect(&TokKind::RParen)?;

    let ret = if !matches!(cur.peek(), TokKind::LBrace | TokKind::Newline | TokKind::Eof) {
        parse_simple_type_name(cur)?
    } else {
        LangType::Void
    };
    cur.skip_newlines();
    let body = parse_go_block(cur)?;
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

fn parse_go_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    loop {
        cur.skip_newlines();
        if matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            break;
        }
        stmts.extend(parse_go_stmts(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn parse_go_stmts(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    let loc = cur.loc();
    // Multi-variable `var a, b = 0, 1` or `var a, b int = 0, 1` or `var a, b int`
    {
        let save = cur.pos;
        if cur.eat_kw("var") {
            let mut names = Vec::new();
            while let TokKind::Ident(_) = cur.peek() {
                names.push(cur.expect_ident()?);
                if !cur.eat(&TokKind::Comma) {
                    break;
                }
            }
            if names.len() >= 2 {
                let ty = if !matches!(cur.peek(), TokKind::Eq | TokKind::Newline | TokKind::Semi | TokKind::RBrace) {
                    Some(parse_simple_type_name(cur)?)
                } else {
                    None
                };
                let mut rhs = Vec::new();
                if cur.eat(&TokKind::Eq) {
                    rhs.push(parse_go_expr(cur, true)?);
                    while cur.eat(&TokKind::Comma) {
                        rhs.push(parse_go_expr(cur, true)?);
                    }
                }
                cur.eat(&TokKind::Semi);
                let mut out = Vec::with_capacity(names.len() * 2);
                if rhs.is_empty() {
                    for name in names {
                        if name == "_" {
                            continue;
                        }
                        out.push(LangStmt::Var {
                            name,
                            ty: ty.clone(),
                            init: LangExpr::Num(0.0),
                            loc: loc.clone(),
                        });
                    }
                } else {
                    let uid = save;
                    for (i, expr) in rhs.into_iter().enumerate() {
                        out.push(LangStmt::Var {
                            name: format!("__go_v_{uid}_{i}"),
                            ty: None,
                            init: expr,
                            loc: loc.clone(),
                        });
                    }
                    for (i, name) in names.into_iter().enumerate() {
                        if name == "_" {
                            continue;
                        }
                        out.push(LangStmt::Var {
                            name,
                            ty: ty.clone(),
                            init: LangExpr::Ident(format!("__go_v_{uid}_{i}"), loc.clone()),
                            loc: loc.clone(),
                        });
                    }
                }
                return Ok(out);
            }
            cur.pos = save;
        }
    }
    // Multi-variable short declaration `a, b := expr1, expr2`
    if matches!(cur.peek(), TokKind::Ident(_)) && matches!(cur.peek_n(1), TokKind::Comma) {
        let save = cur.pos;
        let mut lhs_names = Vec::new();
        while let TokKind::Ident(_) = cur.peek() {
            lhs_names.push(cur.expect_ident()?);
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        if lhs_names.len() >= 2 && cur.eat(&TokKind::ColonEq) {
            let mut rhs = vec![parse_go_expr(cur, true)?];
            while cur.eat(&TokKind::Comma) {
                rhs.push(parse_go_expr(cur, true)?);
            }
            cur.eat(&TokKind::Semi);
            let mut out = Vec::with_capacity(lhs_names.len() * 2);
            let uid = save;
            // Evaluate all RHS expressions into temporaries first (exact Go parallel semantics)
            for (i, expr) in rhs.into_iter().enumerate() {
                out.push(LangStmt::Var {
                    name: format!("__go_d_{uid}_{i}"),
                    ty: None,
                    init: expr,
                    loc: loc.clone(),
                });
            }
            for (i, name) in lhs_names.into_iter().enumerate() {
                if name == "_" {
                    continue;
                }
                out.push(LangStmt::Var {
                    name,
                    ty: None,
                    init: LangExpr::Ident(format!("__go_d_{uid}_{i}"), loc.clone()),
                    loc: loc.clone(),
                });
            }
            return Ok(out);
        }
        // Multi-variable parallel assignment `a, b = b, a + b`
        if lhs_names.len() >= 2 && cur.eat(&TokKind::Eq) {
            let mut rhs = vec![parse_go_expr(cur, true)?];
            while cur.eat(&TokKind::Comma) {
                rhs.push(parse_go_expr(cur, true)?);
            }
            cur.eat(&TokKind::Semi);
            let mut out = Vec::with_capacity(lhs_names.len() * 2);
            let uid = save;
            for (i, expr) in rhs.into_iter().enumerate() {
                out.push(LangStmt::Var {
                    name: format!("__go_p_{uid}_{i}"),
                    ty: None,
                    init: expr,
                    loc: loc.clone(),
                });
            }
            for (i, name) in lhs_names.into_iter().enumerate() {
                if name == "_" {
                    continue;
                }
                out.push(LangStmt::Assign {
                    target: LangAssignTarget::Var(name),
                    op: None,
                    value: LangExpr::Ident(format!("__go_p_{uid}_{i}"), loc.clone()),
                    loc: loc.clone(),
                });
            }
            return Ok(out);
        }
        cur.pos = save;
    }
    Ok(vec![parse_go_stmt(cur)?])
}

fn parse_go_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat_kw("var") {
        let name = cur.expect_ident()?;
        let ty = if !matches!(cur.peek(), TokKind::Eq | TokKind::Newline | TokKind::Semi) {
            Some(parse_simple_type_name(cur)?)
        } else {
            None
        };
        let init = if cur.eat(&TokKind::Eq) {
            parse_go_expr(cur, true)?
        } else {
            LangExpr::Num(0.0)
        };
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
            cur.eat(&TokKind::Semi);
            return Ok(LangStmt::Return(None));
        }
        let first = parse_go_expr(cur, true)?;
        if cur.eat(&TokKind::Comma) {
            let mut els = vec![first];
            els.push(parse_go_expr(cur, true)?);
            while cur.eat(&TokKind::Comma) {
                els.push(parse_go_expr(cur, true)?);
            }
            cur.eat(&TokKind::Semi);
            return Ok(LangStmt::Return(Some(LangExpr::TupleLit(els))));
        }
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Return(Some(first)));
    }
    if cur.eat_kw("if") {
        // Support Go `if initStmt; cond { ... }` (including multi-var `if a, b := ...; cond`)
        let save = cur.pos;
        let mut init_stmts: Option<Vec<LangStmt>> = None;
        if let Ok(inits) = parse_go_simple_stmts(cur, false) {
            if cur.eat(&TokKind::Semi) {
                init_stmts = Some(inits);
            } else {
                cur.pos = save;
            }
        } else {
            cur.pos = save;
        }
        let cond = parse_go_expr(cur, false)?;
        let then_body = parse_go_block(cur)?;
        let else_body = if cur.eat_kw("else") {
            if cur.is_kw("if") {
                vec![parse_go_stmt(cur)?]
            } else {
                parse_go_block(cur)?
            }
        } else {
            vec![]
        };
        let if_stmt = LangStmt::If {
            cond,
            then_body,
            else_body,
        };
        if let Some(mut stmts) = init_stmts {
            stmts.push(if_stmt);
            return Ok(LangStmt::Scoped(stmts));
        }
        return Ok(if_stmt);
    }
    if cur.eat_kw("for") {
        if matches!(cur.peek(), TokKind::LBrace) {
            let body = parse_go_block(cur)?;
            return Ok(LangStmt::While {
                cond: LangExpr::Bool(true),
                body,
            });
        }
        // `for _, v := range slice { ... }`
        if matches!(cur.peek(), TokKind::Ident(_))
            && matches!(cur.peek_n(1), TokKind::Comma)
            && matches!(cur.peek_n(2), TokKind::Ident(_))
            && matches!(cur.peek_n(3), TokKind::ColonEq)
            && matches!(cur.peek_n(4), TokKind::Ident(s) if s == "range")
        {
            let _idx = cur.expect_ident()?;
            cur.bump();
            let val = cur.expect_ident()?;
            cur.bump();
            cur.eat_kw("range");
            let iter = parse_go_expr(cur, false)?;
            let body = parse_go_block(cur)?;
            return Ok(LangStmt::ForEach {
                var: val,
                iter,
                body,
            });
        }
        // C-style `for init; cond; post { ... }` (supports multi-var `a, b := 0, 1` & `a, b = b, a+b` & omitted init)
        let save = cur.pos;
        let parsed_init = if cur.eat(&TokKind::Semi) {
            Some(None)
        } else if let Ok(inits) = parse_go_simple_stmts(cur, false) {
            if cur.eat(&TokKind::Semi) {
                Some(Some(Box::new(if inits.len() == 1 {
                    inits.into_iter().next().unwrap()
                } else {
                    LangStmt::Seq(inits)
                })))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(init) = parsed_init {
            let cond = if !matches!(cur.peek(), TokKind::Semi) {
                Some(parse_go_expr(cur, false)?)
            } else {
                None
            };
            cur.expect(&TokKind::Semi)?;
            let update = if !matches!(cur.peek(), TokKind::LBrace) {
                let ups = parse_go_simple_stmts(cur, false)?;
                Some(Box::new(if ups.len() == 1 {
                    ups.into_iter().next().unwrap()
                } else {
                    LangStmt::Seq(ups)
                }))
            } else {
                None
            };
            let body = parse_go_block(cur)?;
            return Ok(LangStmt::ForC {
                init,
                cond,
                update,
                body,
            });
        }
        cur.pos = save;
        let cond = parse_go_expr(cur, false)?;
        let body = parse_go_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("break") {
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Break);
    }
    if cur.eat_kw("continue") {
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Continue);
    }

    let stmt = parse_go_simple_stmt(cur, true)?;
    cur.eat(&TokKind::Semi);
    Ok(stmt)
}

fn parse_go_simple_stmts(cur: &mut TokenCursor, allow_struct: bool) -> CompilerResult<Vec<LangStmt>> {
    let loc = cur.loc();
    if matches!(cur.peek(), TokKind::Ident(_)) && matches!(cur.peek_n(1), TokKind::Comma) {
        let save = cur.pos;
        let mut lhs_names = Vec::new();
        while let TokKind::Ident(_) = cur.peek() {
            lhs_names.push(cur.expect_ident()?);
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        if lhs_names.len() >= 2 && cur.eat(&TokKind::ColonEq) {
            let mut rhs = vec![parse_go_expr(cur, allow_struct)?];
            while cur.eat(&TokKind::Comma) {
                rhs.push(parse_go_expr(cur, allow_struct)?);
            }
            let mut out = Vec::with_capacity(lhs_names.len() * 2);
            let uid = save;
            for (i, expr) in rhs.into_iter().enumerate() {
                out.push(LangStmt::Var {
                    name: format!("__go_sd_{uid}_{i}"),
                    ty: None,
                    init: expr,
                    loc: loc.clone(),
                });
            }
            for (i, name) in lhs_names.into_iter().enumerate() {
                if name == "_" { continue; }
                out.push(LangStmt::Var {
                    name,
                    ty: None,
                    init: LangExpr::Ident(format!("__go_sd_{uid}_{i}"), loc.clone()),
                    loc: loc.clone(),
                });
            }
            return Ok(out);
        }
        if lhs_names.len() >= 2 && cur.eat(&TokKind::Eq) {
            let mut rhs = vec![parse_go_expr(cur, allow_struct)?];
            while cur.eat(&TokKind::Comma) {
                rhs.push(parse_go_expr(cur, allow_struct)?);
            }
            let mut out = Vec::with_capacity(lhs_names.len() * 2);
            let uid = save;
            for (i, expr) in rhs.into_iter().enumerate() {
                out.push(LangStmt::Var {
                    name: format!("__go_sp_{uid}_{i}"),
                    ty: None,
                    init: expr,
                    loc: loc.clone(),
                });
            }
            for (i, name) in lhs_names.into_iter().enumerate() {
                if name == "_" { continue; }
                out.push(LangStmt::Assign {
                    target: LangAssignTarget::Var(name),
                    op: None,
                    value: LangExpr::Ident(format!("__go_sp_{uid}_{i}"), loc.clone()),
                    loc: loc.clone(),
                });
            }
            return Ok(out);
        }
        cur.pos = save;
    }
    Ok(vec![parse_go_simple_stmt(cur, allow_struct)?])
}

fn parse_go_simple_stmt(cur: &mut TokenCursor, allow_struct: bool) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    // Short variable declaration `x := expr`
    if matches!(cur.peek(), TokKind::Ident(_)) && matches!(cur.peek_n(1), TokKind::ColonEq) {
        let name = cur.expect_ident()?;
        cur.bump();
        let init = parse_go_expr(cur, allow_struct)?;
        return Ok(LangStmt::Var {
            name,
            ty: None,
            init,
            loc,
        });
    }
    let expr = parse_go_expr(cur, allow_struct)?;
    if cur.eat(&TokKind::PlusPlus) {
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(LangStmt::Assign {
            target,
            op: Some(crate::ir::BinaryOp::Add),
            value: LangExpr::Num(1.0),
            loc,
        });
    }
    if cur.eat(&TokKind::MinusMinus) {
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(LangStmt::Assign {
            target,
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
        let val = parse_go_expr(cur, allow_struct)?;
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(LangStmt::Assign {
            target,
            op,
            value: val,
            loc,
        });
    }
    Ok(LangStmt::Expr(expr))
}

fn parse_go_expr(cur: &mut TokenCursor, allow_struct: bool) -> CompilerResult<LangExpr> {
    // Go slice literal `[]float64{1, 2, 3}`
    if matches!(cur.peek(), TokKind::LBracket) && matches!(cur.peek_n(1), TokKind::RBracket) {
        cur.bump();
        cur.bump();
        let et = parse_simple_type_name(cur)?;
        cur.expect(&TokKind::LBrace)?;
        let mut els = Vec::new();
        while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::RBrace) {
                break;
            }
            els.push(parse_go_expr(cur, true)?);
            cur.eat(&TokKind::Comma);
            cur.skip_newlines();
        }
        cur.expect(&TokKind::RBrace)?;
        return Ok(LangExpr::ArrayLit(els, Some(et)));
    }
    parse_brace_expr(cur, allow_struct)
}
