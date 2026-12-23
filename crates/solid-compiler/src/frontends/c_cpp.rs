//! Solid-focused C (`solid build --c`) and C++ (`solid build --cpp`) frontends.
//!
//! Packaging standards: CMake (`CMakeLists.txt`), Meson (`meson.build`), vcpkg (`vcpkg.json`),
//! Makefile, `include/` + `src/` trees, `#include "..."` local headers, and sibling `solid.toml`.

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{
    collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor,
};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct CFrontend;
pub struct CppFrontend;

impl LanguageFrontend for CFrontend {
    fn language(&self) -> Language {
        Language::C
    }

    fn compile(&self, req: &BuildRequest<'_>) -> CompilerResult<FrontendResult> {
        compile_c_or_cpp(req, false)
    }
}

impl LanguageFrontend for CppFrontend {
    fn language(&self) -> Language {
        Language::Cpp
    }

    fn compile(&self, req: &BuildRequest<'_>) -> CompilerResult<FrontendResult> {
        compile_c_or_cpp(req, true)
    }
}

pub fn compile_c_source(source: &str, name: &str, is_cpp: bool) -> CompilerResult<crate::ir::IrProgram> {
    let ext = if is_cpp { "cpp" } else { "c" };
    let loaded = vec![(PathBuf::from(format!("{name}.{ext}")), source.to_string())];
    let module = parse_c_cpp_files(&loaded, is_cpp)?;
    lower_lang_module(module)
}

fn compile_c_or_cpp(req: &BuildRequest<'_>, is_cpp: bool) -> CompilerResult<FrontendResult> {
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

    let mut cmake_proj_name: Option<String> = None;
    let cmake = project_root.join("CMakeLists.txt");
    if cmake.is_file() {
        watched_files.push(cmake.clone());
        if let Ok(raw) = std::fs::read_to_string(&cmake) {
            for line in raw.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("project(") {
                    if let Some(name) = rest.split(|c: char| c.is_whitespace() || c == ')').next() {
                        if !name.is_empty() {
                            cmake_proj_name = Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    for cfg in &["meson.build", "vcpkg.json", "Makefile"] {
        let p = project_root.join(cfg);
        if p.is_file() {
            watched_files.push(p);
        }
    }

    let artifact_name = req
        .name_override
        .map(|s| s.to_string())
        .or(cmake_proj_name)
        .or_else(|| {
            project_root
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| if is_cpp { "cpp-app" } else { "c-app" }.to_string());

    let sib = project_root.join("solid.toml");
    if sib.is_file() {
        watched_files.push(sib);
    }
    let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

    let exts: &[&str] = if is_cpp {
        &["hpp", "hh", "hxx", "h", "cpp", "cc", "cxx"]
    } else {
        &["h", "c"]
    };
    let mut src_files = Vec::new();
    if abs.is_file() {
        src_files.push(abs);
    } else {
        collect_files_by_ext(&project_root, exts, &mut src_files);
    }
    // Sort headers before implementation files so struct/function defs are available cleanly
    src_files.sort_by_key(|p| {
        let is_hdr = matches!(
            p.extension().and_then(|s| s.to_str()),
            Some("h" | "hpp" | "hh" | "hxx")
        );
        (!is_hdr, p.clone())
    });

    if src_files.is_empty() {
        return Err(CompilerError::Resolve {
            specifier: req.input.display().to_string(),
            from: project_root,
            reason: format!("no {} source files found", if is_cpp { "C++" } else { "C" }),
        });
    }

    let loaded = read_files_with_watch(&src_files)?;
    for (p, _) in &loaded {
        watched_files.push(p.clone());
    }

    let module = parse_c_cpp_files(&loaded, is_cpp)?;
    let ir = lower_lang_module(module)?;

    Ok(FrontendResult {
        artifact_name,
        project_root,
        manifest,
        ir,
        watched_files,
    })
}

fn preprocess_c_source(src: &str) -> String {
    // Strip preprocessor lines (`#include`, `#pragma`, `#ifndef`, `#define`, `#endif`)
    // while keeping simple numeric `#define NAME VALUE` as `const double NAME = VALUE;`
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
                if !name.contains('(') && val.parse::<f64>().is_ok() {
                    out.push_str(&format!("const double {name} = {val};\n"));
                    continue;
                }
            }
            out.push('\n');
        } else if t.starts_with('#') {
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn parse_c_cpp_files(files: &[(PathBuf, String)], _is_cpp: bool) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();
    let mut seen_structs = HashSet::new();

    for (path, raw_src) in files {
        let cleaned = preprocess_c_source(raw_src);
        let toks = lex_brace_lang(&cleaned, false);
        let mut cur = TokenCursor::new(path.clone(), toks);

        while !matches!(cur.peek(), TokKind::Eof) {
            if cur.eat(&TokKind::Semi) || cur.eat(&TokKind::RBrace) {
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
                let _ = cur.expect_ident();
                cur.eat(&TokKind::LBrace);
                continue;
            }
            if cur.eat_kw("extern") {
                if matches!(cur.peek(), TokKind::Str(_)) {
                    cur.bump();
                }
                cur.eat(&TokKind::LBrace);
                continue;
            }
            if cur.eat_kw("typedef") {
                if cur.eat_kw("struct") {
                    let opt_name = if matches!(cur.peek(), TokKind::Ident(_)) {
                        Some(cur.expect_ident()?)
                    } else {
                        None
                    };
                    let mut st = parse_c_struct_body(&mut cur, opt_name.unwrap_or_default())?;
                    if let TokKind::Ident(alias) = cur.peek().clone() {
                        cur.bump();
                        st.name = alias;
                    }
                    cur.eat(&TokKind::Semi);
                    if !st.name.is_empty() && seen_structs.insert(st.name.clone()) {
                        module.structs.push(st);
                    }
                } else {
                    while !matches!(cur.peek(), TokKind::Semi | TokKind::Eof) {
                        cur.bump();
                    }
                    cur.eat(&TokKind::Semi);
                }
                continue;
            }
            if cur.eat_kw("struct") || cur.eat_kw("class") {
                let sname = cur.expect_ident()?;
                if matches!(cur.peek(), TokKind::LBrace) {
                    let st = parse_c_struct_body(&mut cur, sname.clone())?;
                    cur.eat(&TokKind::Semi);
                    if seen_structs.insert(st.name.clone()) {
                        module.structs.push(st);
                    }
                    continue;
                }
                // Otherwise fallthrough: e.g. `struct Point make_point(...)`
                let ret_ty = LangType::Named(sname);
                if let Some(item) = parse_c_fn_or_global(&mut cur, ret_ty)? {
                    match item {
                        CItem::Func(f) if seen_fns.insert(f.name.clone()) => module.functions.push(f),
                        CItem::Global(g) => module.globals.push(g),
                        _ => {}
                    }
                }
                continue;
            }

            // Skip linkage/storage specifiers
            while cur.eat_kw("static")
                || cur.eat_kw("inline")
                || cur.eat_kw("constexpr")
                || cur.eat_kw("const")
                || cur.eat_kw("virtual")
            {}

            let ret_ty = parse_simple_type_name(&mut cur)?;
            if let Some(item) = parse_c_fn_or_global(&mut cur, ret_ty)? {
                match item {
                    CItem::Func(f) if seen_fns.insert(f.name.clone()) => module.functions.push(f),
                    CItem::Global(g) => module.globals.push(g),
                    _ => {}
                }
            }
        }
    }

    Ok(module)
}

enum CItem {
    Func(LangFunc),
    Global(LangGlobal),
}

fn parse_c_struct_body(cur: &mut TokenCursor, sname: String) -> CompilerResult<LangStruct> {
    cur.expect(&TokKind::LBrace)?;
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut constructor = None;

    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        if (cur.is_kw("public") || cur.is_kw("private") || cur.is_kw("protected"))
            && matches!(cur.peek_n(1), TokKind::Colon)
        {
            cur.bump();
            cur.bump();
            continue;
        }
        // Constructor `ClassName(params) { ... }`
        if matches!(cur.peek(), TokKind::Ident(s) if s == &sname)
            && matches!(cur.peek_n(1), TokKind::LParen)
        {
            let loc = cur.loc();
            cur.bump();
            let params = parse_c_params(cur)?;
            // Optional member initializer list `: x(a), y(b)`
            let mut body = Vec::new();
            if cur.eat(&TokKind::Colon) {
                while !matches!(cur.peek(), TokKind::LBrace | TokKind::Eof) {
                    let fname = cur.expect_ident()?;
                    cur.expect(&TokKind::LParen)?;
                    let val = parse_brace_expr(cur, true)?;
                    cur.expect(&TokKind::RParen)?;
                    body.push(LangStmt::Assign {
                        target: LangAssignTarget::Field(
                            LangExpr::Ident("this".into(), loc.clone()),
                            fname,
                        ),
                        op: None,
                        value: val,
                        loc: loc.clone(),
                    });
                    cur.eat(&TokKind::Comma);
                }
            }
            body.extend(parse_c_block(cur)?);
            constructor = Some(LangFunc {
                name: sname.clone(),
                receiver: Some(("this".into(), sname.clone())),
                params,
                ret: LangType::Void,
                body,
                exported: false,
                loc,
            });
            continue;
        }

        let ty = parse_simple_type_name(cur)?;
        let loc = cur.loc();
        let mname = cur.expect_ident()?;
        if matches!(cur.peek(), TokKind::LParen) {
            let params = parse_c_params(cur)?;
            cur.eat_kw("const");
            let body = if cur.eat(&TokKind::Semi) {
                continue;
            } else {
                parse_c_block(cur)?
            };
            methods.push(LangFunc {
                name: mname,
                receiver: Some(("this".into(), sname.clone())),
                params,
                ret: ty,
                body,
                exported: false,
                loc,
            });
        } else {
            fields.push((mname, ty));
            cur.eat(&TokKind::Semi);
        }
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(LangStruct {
        name: sname,
        fields,
        methods,
        constructor,
    })
}

fn parse_c_fn_or_global(cur: &mut TokenCursor, ty: LangType) -> CompilerResult<Option<CItem>> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    if matches!(cur.peek(), TokKind::LParen) {
        let params = parse_c_params(cur)?;
        if cur.eat(&TokKind::Semi) {
            // Forward prototype declaration
            return Ok(None);
        }
        let body = parse_c_block(cur)?;
        let ret = if name == "main" { LangType::Void } else { ty };
        let clean_params = if name == "main" { vec![] } else { params };
        Ok(Some(CItem::Func(LangFunc {
            name,
            receiver: None,
            params: clean_params,
            ret,
            body,
            exported: true,
            loc,
        })))
    } else {
        let init = if cur.eat(&TokKind::Eq) {
            parse_brace_expr(cur, true)?
        } else {
            LangExpr::Num(0.0)
        };
        cur.eat(&TokKind::Semi);
        Ok(Some(CItem::Global(LangGlobal {
            name,
            ty: Some(ty),
            mutable: true,
            init,
        })))
    }
}

fn parse_c_params(cur: &mut TokenCursor) -> CompilerResult<Vec<(String, LangType)>> {
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    if cur.is_kw("void") && matches!(cur.peek_n(1), TokKind::RParen) {
        cur.bump();
    }
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        let pty = parse_simple_type_name(cur)?;
        let pname = if matches!(cur.peek(), TokKind::Ident(_)) {
            cur.expect_ident()?
        } else {
            format!("p{}", params.len())
        };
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

fn parse_c_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        if cur.eat(&TokKind::Semi) {
            continue;
        }
        stmts.push(parse_c_stmt(cur)?);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn is_c_type_start(cur: &TokenCursor) -> bool {
    match cur.peek() {
        TokKind::Ident(s) => {
            if matches!(
                s.as_str(),
                "int"
                    | "double"
                    | "float"
                    | "long"
                    | "short"
                    | "char"
                    | "bool"
                    | "void"
                    | "const"
                    | "unsigned"
                    | "signed"
                    | "auto"
                    | "size_t"
                    | "int64_t"
                    | "int32_t"
                    | "uint32_t"
                    | "uint64_t"
                    | "string"
                    | "String"
                    | "struct"
            ) {
                return true;
            }
            // `std::string`, `std::vector<...>`
            if s == "std" && matches!(cur.peek_n(1), TokKind::ColonColon) {
                if let TokKind::Ident(m) = cur.peek_n(2) {
                    return matches!(m.as_str(), "string" | "vector");
                }
            }
            // Capitalized type followed by identifier (`Point p = ...`)
            s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                && matches!(cur.peek_n(1), TokKind::Ident(_) | TokKind::Star | TokKind::Amp)
        }
        _ => false,
    }
}

fn parse_c_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat_kw("return") {
        if cur.eat(&TokKind::Semi) {
            return Ok(LangStmt::Return(None));
        }
        let e = parse_brace_expr(cur, true)?;
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Return(Some(e)));
    }
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_brace_expr(cur, true)?;
        cur.expect(&TokKind::RParen)?;
        let then_body = if matches!(cur.peek(), TokKind::LBrace) {
            parse_c_block(cur)?
        } else {
            vec![parse_c_stmt(cur)?]
        };
        let else_body = if cur.eat_kw("else") {
            if matches!(cur.peek(), TokKind::LBrace) {
                parse_c_block(cur)?
            } else {
                vec![parse_c_stmt(cur)?]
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
        let cond = parse_brace_expr(cur, true)?;
        cur.expect(&TokKind::RParen)?;
        let body = parse_c_block(cur)?;
        return Ok(LangStmt::While { cond, body });
    }
    if cur.eat_kw("for") {
        cur.expect(&TokKind::LParen)?;
        let init = if cur.eat(&TokKind::Semi) {
            None
        } else {
            Some(Box::new(parse_c_stmt(cur)?))
        };
        let cond = if cur.eat(&TokKind::Semi) {
            None
        } else {
            let c = parse_brace_expr(cur, true)?;
            cur.expect(&TokKind::Semi)?;
            Some(c)
        };
        let update = if matches!(cur.peek(), TokKind::RParen) {
            None
        } else {
            Some(Box::new(parse_c_simple_expr_stmt(cur)?))
        };
        cur.expect(&TokKind::RParen)?;
        let body = parse_c_block(cur)?;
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

    if is_c_type_start(cur) {
        let ty = if cur.eat_kw("auto") {
            LangType::Inferred
        } else {
            parse_simple_type_name(cur)?
        };
        let name = cur.expect_ident()?;
        // C++ direct constructor init: `Point p(3.0, 4.0);`
        if matches!(cur.peek(), TokKind::LParen) {
            if let LangType::Named(ref cname) = ty {
                cur.bump();
                let args = parse_arg_list(cur)?;
                cur.eat(&TokKind::Semi);
                return Ok(LangStmt::Var {
                    name,
                    ty: Some(ty.clone()),
                    init: LangExpr::NewClass {
                        name: cname.clone(),
                        args,
                        loc: loc.clone(),
                    },
                    loc,
                });
            }
        }
        // Array declaration `double arr[] = {1.0, 2.0};`
        let mut eff_ty = ty;
        if cur.eat(&TokKind::LBracket) {
            while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
                cur.bump();
            }
            cur.expect(&TokKind::RBracket)?;
            eff_ty = LangType::Array(Box::new(eff_ty));
        }
        let init = if cur.eat(&TokKind::Eq) {
            if cur.eat(&TokKind::LBrace) {
                let mut els = Vec::new();
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    els.push(parse_brace_expr(cur, true)?);
                    cur.eat(&TokKind::Comma);
                }
                cur.expect(&TokKind::RBrace)?;
                if let LangType::Named(ref sname) = eff_ty {
                    LangExpr::NewClass {
                        name: sname.clone(),
                        args: els,
                        loc: loc.clone(),
                    }
                } else {
                    let hint = match &eff_ty {
                        LangType::Array(et) => Some((**et).clone()),
                        _ => None,
                    };
                    LangExpr::ArrayLit(els, hint)
                }
            } else {
                parse_brace_expr(cur, true)?
            }
        } else if let LangType::Array(ref et) = eff_ty {
            LangExpr::ArrayLit(vec![], Some((**et).clone()))
        } else {
            LangExpr::Num(0.0)
        };
        cur.eat(&TokKind::Semi);
        return Ok(LangStmt::Var {
            name,
            ty: Some(eff_ty),
            init,
            loc,
        });
    }

    let stmt = parse_c_simple_expr_stmt(cur)?;
    cur.eat(&TokKind::Semi);
    Ok(stmt)
}

fn parse_c_simple_expr_stmt(cur: &mut TokenCursor) -> CompilerResult<LangStmt> {
    let loc = cur.loc();
    if cur.eat(&TokKind::PlusPlus) {
        let e = parse_brace_expr(cur, true)?;
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(e, loc.clone())?,
            op: Some(crate::ir::BinaryOp::Add),
            value: LangExpr::Num(1.0),
            loc,
        });
    }
    if cur.eat(&TokKind::MinusMinus) {
        let e = parse_brace_expr(cur, true)?;
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(e, loc.clone())?,
            op: Some(crate::ir::BinaryOp::Sub),
            value: LangExpr::Num(1.0),
            loc,
        });
    }
    let expr = parse_brace_expr(cur, true)?;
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
        let val = parse_brace_expr(cur, true)?;
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op,
            value: val,
            loc,
        });
    }
    Ok(LangStmt::Expr(expr))
}
