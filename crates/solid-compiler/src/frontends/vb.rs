//! Solid-focused Visual Basic (.NET) frontend (`solid build --vb` / `solid run --vb`).
//!
//! Packaging standard: Modern .NET SDK-style `*.vbproj` (`<AssemblyName>`, `<ProjectReference>`,
//! implicit recursive `**/*.vb` discovery, and sibling `solid.toml`).

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct VisualBasicFrontend;

impl LanguageFrontend for VisualBasicFrontend {
    fn language(&self) -> Language {
        Language::VisualBasic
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

        let mut vbproj_name: Option<String> = None;
        let mut ref_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&project_root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("vbproj") {
                    watched_files.push(p.clone());
                    vbproj_name = p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string());
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        if let Some(an) = extract_xml_tag(&raw, "AssemblyName") {
                            vbproj_name = Some(an);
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
            .or(vbproj_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "vb-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut vb_files = Vec::new();
        for dep in &ref_dirs {
            collect_files_by_ext(dep, &["vb"], &mut vb_files);
        }
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("vb") {
            vb_files.push(abs);
        } else {
            collect_files_by_ext(&project_root, &["vb"], &mut vb_files);
        }
        if vb_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .vb source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&vb_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_vb_files(&loaded)?;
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

pub fn compile_vb_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.vb")), source.to_string())];
    let module = parse_vb_files(&loaded)?;
    lower_lang_module(module)
}

fn strip_vb_comment(line: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    for ch in line.chars() {
        if ch == '"' {
            in_str = !in_str;
        } else if !in_str && ch == '\'' {
            break;
        }
        out.push(ch);
    }
    out
}

fn parse_vb_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let lines: Vec<(usize, String)> = src
            .lines()
            .enumerate()
            .map(|(i, l)| (i + 1, strip_vb_comment(l).trim().to_string()))
            .filter(|(_, t)| !t.is_empty())
            .collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let (line_no, ref text) = lines[idx];
            let low = text.to_ascii_lowercase();
            if low.starts_with("imports ")
                || low.starts_with("option ")
                || low.starts_with("namespace ")
                || low == "end namespace"
                || low.starts_with("module ")
                || low == "end module"
            {
                idx += 1;
                continue;
            }
            if low.starts_with("public class ") || low.starts_with("class ") {
                let st = parse_vb_class(path, &lines, &mut idx)?;
                module.structs.push(st);
                continue;
            }
            if starts_vb_proc(&low) {
                let f = parse_vb_proc(path, &lines, &mut idx, None)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            let _ = line_no;
            idx += 1;
        }
    }
    Ok(module)
}

fn starts_vb_proc(low: &str) -> bool {
    let mut trimmed = low;
    loop {
        if let Some(rest) = trimmed
            .strip_prefix("public ")
            .or_else(|| trimmed.strip_prefix("private "))
            .or_else(|| trimmed.strip_prefix("shared "))
            .or_else(|| trimmed.strip_prefix("friend "))
            .or_else(|| trimmed.strip_prefix("async "))
        {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.starts_with("sub ") || trimmed.starts_with("function ")
}

fn parse_vb_class(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<LangStruct> {
    let header = &lines[*idx].1;
    let cname = header
        .split_whitespace()
        .last()
        .unwrap_or("VbClass")
        .to_string();
    *idx += 1;

    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut constructor = None;

    while *idx < lines.len() {
        let low = lines[*idx].1.to_ascii_lowercase();
        if low == "end class" {
            *idx += 1;
            break;
        }
        if starts_vb_proc(&low) {
            let f = parse_vb_proc(path, lines, idx, Some(&cname))?;
            if f.name.eq_ignore_ascii_case("new") {
                constructor = Some(f);
            } else {
                methods.push(f);
            }
        } else if low.starts_with("public ") || low.starts_with("private ") || low.starts_with("dim ")
        {
            if let Some((fname, fty)) = parse_vb_field_decl(&lines[*idx].1) {
                fields.push((fname, fty));
            }
            *idx += 1;
        } else {
            *idx += 1;
        }
    }

    Ok(LangStruct {
        name: cname,
        fields,
        methods,
        constructor,
    })
}

fn parse_vb_field_decl(line: &str) -> Option<(String, LangType)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let mut i = 0;
    while i < toks.len()
        && matches!(
            toks[i].to_ascii_lowercase().as_str(),
            "public" | "private" | "dim" | "readonly" | "property"
        )
    {
        i += 1;
    }
    let name = toks.get(i)?.to_string();
    let ty = if toks.get(i + 1).map(|s| s.eq_ignore_ascii_case("as")).unwrap_or(false) {
        toks.get(i + 2).map(|t| map_type_name(t)).unwrap_or(LangType::F64)
    } else {
        LangType::F64
    };
    Some((name, ty))
}

fn parse_vb_proc(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    owner: Option<&str>,
) -> CompilerResult<LangFunc> {
    let (line_no, ref header) = lines[*idx];
    let loc = SourceLoc::line_col(path, line_no, 1);
    let toks = lex_brace_lang(header, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    while matches!(cur.peek(), TokKind::Ident(s) if matches!(s.to_ascii_lowercase().as_str(), "public" | "private" | "shared" | "friend" | "async"))
    {
        cur.bump();
    }
    let is_func = match cur.bump().kind {
        TokKind::Ident(s) => s.eq_ignore_ascii_case("function"),
        _ => false,
    };
    let name = cur.expect_ident()?;
    let mut params = Vec::new();
    if cur.eat(&TokKind::LParen) {
        while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
            if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("byval") || s.eq_ignore_ascii_case("byref"))
            {
                cur.bump();
            }
            let pname = cur.expect_ident()?;
            let mut is_arr = false;
            if cur.eat(&TokKind::LParen) {
                cur.eat(&TokKind::RParen);
                is_arr = true;
            }
            let mut pty = LangType::F64;
            if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("as")) {
                cur.bump();
                let tname = cur.expect_ident()?;
                pty = map_type_name(&tname);
                if cur.eat(&TokKind::LParen) {
                    cur.eat(&TokKind::RParen);
                    is_arr = true;
                }
            }
            if is_arr {
                pty = LangType::Array(Box::new(pty));
            }
            params.push((pname, pty));
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        cur.expect(&TokKind::RParen)?;
    }
    let ret = if is_func {
        if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("as")) {
            cur.bump();
            let tname = cur.expect_ident()?;
            if tname.eq_ignore_ascii_case("task") && cur.eat(&TokKind::LParen) {
                if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("of")) {
                    cur.bump();
                }
                let inner = cur.expect_ident()?;
                cur.eat(&TokKind::RParen);
                map_type_name(&inner)
            } else {
                map_type_name(&tname)
            }
        } else {
            LangType::F64
        }
    } else {
        LangType::Void
    };
    *idx += 1;
    let body = parse_vb_block(path, lines, idx, &["end sub", "end function"])?;
    let clean_params = if name.eq_ignore_ascii_case("main") {
        vec![]
    } else {
        params
    };

    Ok(LangFunc {
        name,
        receiver: owner.map(|s| ("this".to_string(), s.to_string())),
        params: clean_params,
        ret,
        body,
        exported: owner.is_none(),
        loc,
    })
}

fn parse_vb_block(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    terminators: &[&str],
) -> CompilerResult<Vec<LangStmt>> {
    let mut stmts = Vec::new();
    while *idx < lines.len() {
        let low = lines[*idx].1.to_ascii_lowercase();
        if terminators.iter().any(|t| low == *t || low.starts_with(t)) {
            if matches!(low.as_str(), "end sub" | "end function" | "end if" | "end while" | "next")
                || low.starts_with("next ")
            {
                *idx += 1;
            }
            break;
        }
        stmts.push(parse_vb_stmt(path, lines, idx)?);
    }
    Ok(stmts)
}

fn parse_vb_stmt(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<LangStmt> {
    let (line_no, ref text) = lines[*idx];
    let loc = SourceLoc::line_col(path, line_no, 1);
    let low = text.to_ascii_lowercase();

    if low == "exit for" || low == "exit while" || low == "exit do" {
        *idx += 1;
        return Ok(LangStmt::Break);
    }
    if low == "continue for" || low == "continue while" {
        *idx += 1;
        return Ok(LangStmt::Continue);
    }
    if low == "return" {
        *idx += 1;
        return Ok(LangStmt::Return(None));
    }
    if low.starts_with("return ") {
        let expr_str = text[7..].trim();
        *idx += 1;
        let e = parse_vb_expr_str(path, expr_str)?;
        return Ok(LangStmt::Return(Some(e)));
    }
    if low.starts_with("dim ") {
        let rest = text[4..].trim();
        *idx += 1;
        return parse_vb_dim(path, rest, loc);
    }
    if low.starts_with("if ") {
        let inner = text[3..].trim();
        let cond_str = if let Some(pos) = inner.to_ascii_lowercase().rfind(" then") {
            inner[..pos].trim()
        } else {
            inner
        };
        let cond = parse_vb_expr_str(path, cond_str)?;
        *idx += 1;
        let then_body = parse_vb_block(path, lines, idx, &["elseif ", "else", "end if"])?;
        let else_body = parse_vb_else(path, lines, idx)?;
        return Ok(LangStmt::If {
            cond,
            then_body,
            else_body,
        });
    }
    if low.starts_with("while ") {
        let cond = parse_vb_expr_str(path, text[6..].trim())?;
        *idx += 1;
        let body = parse_vb_block(path, lines, idx, &["end while"])?;
        return Ok(LangStmt::While { cond, body });
    }
    if low.starts_with("for ") {
        // `For i As Integer = 1 To 10 [Step 2]` or `For i = 1 To 10`
        let rest = text[4..].trim();
        let (lhs, rhs) = rest.split_once('=').ok_or_else(|| CompilerError::Parse {
            loc: loc.clone(),
            message: "expected '=' in VB For loop".into(),
        })?;
        let var = lhs.split_whitespace().next().unwrap_or("i").to_string();
        let rhs_low = rhs.to_ascii_lowercase();
        let to_pos = rhs_low.find(" to ").ok_or_else(|| CompilerError::Parse {
            loc: loc.clone(),
            message: "expected 'To' in VB For loop".into(),
        })?;
        let start = parse_vb_expr_str(path, rhs[..to_pos].trim())?;
        let after_to = &rhs[to_pos + 4..];
        let (end, step) = if let Some(sp) = after_to.to_ascii_lowercase().find(" step ") {
            (
                parse_vb_expr_str(path, after_to[..sp].trim())?,
                Some(parse_vb_expr_str(path, after_to[sp + 6..].trim())?),
            )
        } else {
            (parse_vb_expr_str(path, after_to.trim())?, None)
        };
        *idx += 1;
        let body = parse_vb_block(path, lines, idx, &["next"])?;
        return Ok(LangStmt::ForRange {
            var,
            start,
            end,
            inclusive: true,
            step,
            body,
        });
    }

    let line_text = text.clone();
    *idx += 1;
    let toks = lex_brace_lang(&line_text, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    let expr = parse_vb_expr_cur(&mut cur)?;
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
        let val = parse_vb_expr_cur(&mut cur)?;
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op,
            value: val,
            loc,
        });
    }
    Ok(LangStmt::Expr(expr))
}

fn parse_vb_else(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<Vec<LangStmt>> {
    if *idx < lines.len() {
        let low = lines[*idx].1.to_ascii_lowercase();
        if low.starts_with("elseif ") {
            let inner = lines[*idx].1[7..].trim();
            let cond_str = if let Some(pos) = inner.to_ascii_lowercase().rfind(" then") {
                inner[..pos].trim()
            } else {
                inner
            };
            let cond = parse_vb_expr_str(path, cond_str)?;
            *idx += 1;
            let then_body = parse_vb_block(path, lines, idx, &["elseif ", "else", "end if"])?;
            let else_body = parse_vb_else(path, lines, idx)?;
            return Ok(vec![LangStmt::If {
                cond,
                then_body,
                else_body,
            }]);
        }
        if low == "else" {
            *idx += 1;
            return parse_vb_block(path, lines, idx, &["end if"]);
        }
        if low == "end if" {
            *idx += 1;
        }
    }
    Ok(vec![])
}

fn parse_vb_dim(path: &Path, rest: &str, loc: SourceLoc) -> CompilerResult<LangStmt> {
    let toks = lex_brace_lang(rest, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    let name = cur.expect_ident()?;
    let mut ty = None;
    let mut init = None;
    if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("as")) {
        cur.bump();
        if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("new")) {
            cur.bump();
            let cname = cur.expect_ident()?;
            let mut args = Vec::new();
            if cur.eat(&TokKind::LParen) {
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    args.push(parse_vb_expr_cur(&mut cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
            }
            ty = Some(LangType::Named(cname.clone()));
            init = Some(LangExpr::NewClass {
                name: cname,
                args,
                loc: loc.clone(),
            });
        } else {
            let tname = cur.expect_ident()?;
            let mut parsed_t = map_type_name(&tname);
            if cur.eat(&TokKind::LParen) {
                cur.eat(&TokKind::RParen);
                parsed_t = LangType::Array(Box::new(parsed_t));
            }
            ty = Some(parsed_t);
        }
    }
    if cur.eat(&TokKind::Eq) {
        if cur.eat(&TokKind::LBrace) {
            let mut els = Vec::new();
            while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                els.push(parse_vb_expr_cur(&mut cur)?);
                cur.eat(&TokKind::Comma);
            }
            cur.expect(&TokKind::RBrace)?;
            init = Some(LangExpr::ArrayLit(els, None));
        } else {
            init = Some(parse_vb_expr_cur(&mut cur)?);
        }
    }
    Ok(LangStmt::Var {
        name,
        ty,
        init: init.unwrap_or(LangExpr::Num(0.0)),
        loc,
    })
}

fn parse_vb_expr_str(path: &Path, src: &str) -> CompilerResult<LangExpr> {
    let toks = lex_brace_lang(src, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    parse_vb_expr_cur(&mut cur)
}

fn parse_vb_expr_cur(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    parse_vb_or(cur)
}

fn parse_vb_or(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_vb_and(cur)?;
    while matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("or") || s.eq_ignore_ascii_case("orelse"))
    {
        cur.bump();
        let rhs = parse_vb_and(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::Or, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_vb_and(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_vb_cmp(cur)?;
    while matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("and") || s.eq_ignore_ascii_case("andalso"))
    {
        cur.bump();
        let rhs = parse_vb_cmp(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::And, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_vb_cmp(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_vb_add(cur)?;
    loop {
        if matches!(cur.peek(), TokKind::Lt) && matches!(cur.peek_n(1), TokKind::Gt) {
            cur.bump();
            cur.bump();
            let rhs = parse_vb_add(cur)?;
            lhs = LangExpr::Binary(crate::ir::BinaryOp::Neq, Box::new(lhs), Box::new(rhs));
            continue;
        }
        let op = match cur.peek() {
            TokKind::Eq | TokKind::EqEq => crate::ir::BinaryOp::Eq,
            TokKind::Lt => crate::ir::BinaryOp::Lt,
            TokKind::LtEq => crate::ir::BinaryOp::Le,
            TokKind::Gt => crate::ir::BinaryOp::Gt,
            TokKind::GtEq => crate::ir::BinaryOp::Ge,
            _ => break,
        };
        // Only consume `=` as equality when inside an expression that isn't a top-level assignment target
        if matches!(cur.peek(), TokKind::Eq)
            && matches!(lhs, LangExpr::Ident(_, _) | LangExpr::Field { .. })
        {
            break;
        }
        cur.bump();
        let rhs = parse_vb_add(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_vb_add(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_vb_mul(cur)?;
    loop {
        match cur.peek() {
            TokKind::Plus => {
                cur.bump();
                let rhs = parse_vb_mul(cur)?;
                lhs = LangExpr::Binary(crate::ir::BinaryOp::Add, Box::new(lhs), Box::new(rhs));
            }
            TokKind::Amp => {
                // VB string concatenation `&`
                cur.bump();
                let rhs = parse_vb_mul(cur)?;
                lhs = LangExpr::Binary(
                    crate::ir::BinaryOp::Add,
                    Box::new(LangExpr::ToString(Box::new(lhs))),
                    Box::new(LangExpr::ToString(Box::new(rhs))),
                );
            }
            TokKind::Minus => {
                cur.bump();
                let rhs = parse_vb_mul(cur)?;
                lhs = LangExpr::Binary(crate::ir::BinaryOp::Sub, Box::new(lhs), Box::new(rhs));
            }
            _ => break,
        }
    }
    Ok(lhs)
}

fn parse_vb_mul(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_vb_unary(cur)?;
    loop {
        if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("mod")) {
            cur.bump();
            let rhs = parse_vb_unary(cur)?;
            lhs = LangExpr::Binary(crate::ir::BinaryOp::Rem, Box::new(lhs), Box::new(rhs));
            continue;
        }
        let op = match cur.peek() {
            TokKind::Star => crate::ir::BinaryOp::Mul,
            TokKind::Slash => crate::ir::BinaryOp::Div,
            TokKind::Caret => crate::ir::BinaryOp::Pow,
            _ => break,
        };
        cur.bump();
        let rhs = parse_vb_unary(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_vb_unary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("await")) {
        cur.bump();
        return parse_vb_unary(cur);
    }
    if cur.eat(&TokKind::Minus) {
        let e = parse_vb_unary(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Neg, Box::new(e)));
    }
    if matches!(cur.peek(), TokKind::Ident(s) if s.eq_ignore_ascii_case("not")) {
        cur.bump();
        let e = parse_vb_unary(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Not, Box::new(e)));
    }
    parse_vb_postfix(cur)
}

fn parse_vb_postfix(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut expr = parse_vb_primary(cur)?;
    loop {
        if cur.eat(&TokKind::Dot) {
            let loc = cur.loc();
            let field = cur.expect_ident()?;
            if cur.eat(&TokKind::LParen) {
                let mut args = Vec::new();
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    args.push(parse_vb_expr_cur(cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
                if matches!(&expr, LangExpr::Ident(s, _) if s.eq_ignore_ascii_case("console"))
                    && (field.eq_ignore_ascii_case("writeline")
                        || field.eq_ignore_ascii_case("write"))
                {
                    expr = LangExpr::Print {
                        is_stderr: false,
                        args,
                    };
                    continue;
                }
                if matches!(&expr, LangExpr::Ident(s, _) if s.eq_ignore_ascii_case("math")) {
                    if let Some(op) = match field.to_ascii_lowercase().as_str() {
                        "sqrt" => Some(crate::ir::MathUnaryOp::Sqrt),
                        "abs" => Some(crate::ir::MathUnaryOp::Abs),
                        "floor" => Some(crate::ir::MathUnaryOp::Floor),
                        "ceiling" => Some(crate::ir::MathUnaryOp::Ceil),
                        _ => None,
                    } {
                        expr = LangExpr::MathUnary(
                            op,
                            Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                        );
                        continue;
                    }
                }
                expr = LangExpr::MethodCall {
                    object: Box::new(expr),
                    method: field,
                    args,
                    loc,
                };
            } else {
                expr = LangExpr::Field {
                    object: Box::new(expr),
                    field,
                    loc,
                };
            }
        } else {
            break;
        }
    }
    Ok(expr)
}

fn parse_vb_primary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let loc = cur.loc();
    match cur.peek().clone() {
        TokKind::Number(n, _) => {
            cur.bump();
            Ok(LangExpr::Num(n))
        }
        TokKind::Str(s) => {
            cur.bump();
            Ok(LangExpr::Str(s))
        }
        TokKind::LParen => {
            cur.bump();
            let e = parse_vb_expr_cur(cur)?;
            cur.expect(&TokKind::RParen)?;
            Ok(e)
        }
        TokKind::Ident(s) => {
            cur.bump();
            match s.to_ascii_lowercase().as_str() {
                "true" => return Ok(LangExpr::Bool(true)),
                "false" => return Ok(LangExpr::Bool(false)),
                "nothing" => return Ok(LangExpr::Null),
                "me" => return Ok(LangExpr::Ident("this".into(), loc)),
                "new" => {
                    let cname = cur.expect_ident()?;
                    let mut args = Vec::new();
                    if cur.eat(&TokKind::LParen) {
                        while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                            args.push(parse_vb_expr_cur(cur)?);
                            if !cur.eat(&TokKind::Comma) {
                                break;
                            }
                        }
                        cur.expect(&TokKind::RParen)?;
                    }
                    return Ok(LangExpr::NewClass {
                        name: cname,
                        args,
                        loc,
                    });
                }
                _ => {}
            }
            if cur.eat(&TokKind::LParen) {
                let mut args = Vec::new();
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    args.push(parse_vb_expr_cur(cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
                return Ok(LangExpr::Call {
                    callee: s,
                    args,
                    loc,
                });
            }
            Ok(LangExpr::Ident(s, loc))
        }
        other => Err(CompilerError::Parse {
            loc,
            message: format!("unexpected VB token: {:?}", other),
        }),
    }
}
