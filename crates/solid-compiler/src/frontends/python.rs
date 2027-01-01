//! Solid-focused Python frontend (`solid build --python` / `solid run --python`).
//!
//! Packaging standard: PEP 621 `pyproject.toml` (`[project]`, `[tool.solid]` manifest,
//! `src/` or package root layout, `__init__.py` packages, `import` / `from ... import`).
//! Strictly rejects `Any` type annotations!

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor};
use crate::frontends::lang_ast::*;
use crate::manifest::{load_sibling_solid_toml, manifest_from_toml_value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct PythonFrontend;

impl LanguageFrontend for PythonFrontend {
    fn language(&self) -> Language {
        Language::Python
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
        let (project_root, pyproj) = if abs.is_dir() {
            let pp = abs.join("pyproject.toml");
            (abs.clone(), pp.is_file().then_some(pp))
        } else if abs.file_name().and_then(|s| s.to_str()) == Some("pyproject.toml") {
            let root = abs.parent().unwrap_or(Path::new(".")).to_path_buf();
            (root, Some(abs.clone()))
        } else {
            let root = abs.parent().unwrap_or(Path::new(".")).to_path_buf();
            let pp = root.join("pyproject.toml");
            (root, pp.is_file().then_some(pp))
        };

        let mut proj_name: Option<String> = None;
        let mut manifest = None;

        if let Some(pp_path) = &pyproj {
            watched_files.push(pp_path.clone());
            let raw = std::fs::read_to_string(pp_path).map_err(|e| {
                CompilerError::Manifest(format!("failed to read {}: {e}", pp_path.display()))
            })?;
            let val: toml::Value = toml::from_str(&raw).map_err(|e| {
                CompilerError::Manifest(format!("failed to parse {}: {e}", pp_path.display()))
            })?;
            proj_name = val
                .get("project")
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(|s| s.to_string());
            let default_name = req
                .name_override
                .or(proj_name.as_deref())
                .unwrap_or("python-app");
            if let Some(solid_tbl) = val.get("tool").and_then(|t| t.get("solid")) {
                manifest = Some(manifest_from_toml_value(solid_tbl, default_name)?);
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(proj_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "python-app".to_string());

        if manifest.is_none() {
            let sib = project_root.join("solid.toml");
            if sib.is_file() {
                watched_files.push(sib);
            }
            manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;
        }

        let mut py_files = Vec::new();
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("py") {
            py_files.push(abs);
        } else {
            let src_dir = project_root.join("src");
            if src_dir.is_dir() {
                collect_files_by_ext(&src_dir, &["py"], &mut py_files);
            } else {
                collect_files_by_ext(&project_root, &["py"], &mut py_files);
            }
            // Place main.py / __main__.py last so helper modules load first
            py_files.sort_by_key(|p| {
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_entry = matches!(fname, "main.py" | "__main__.py" | "app.py");
                (is_entry, p.clone())
            });
        }

        if py_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .py source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&py_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_python_files(&loaded)?;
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

pub fn compile_python_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.py")), source.to_string())];
    let module = parse_python_files(&loaded)?;
    lower_lang_module(module)
}

#[derive(Debug, Clone)]
struct PyLine {
    indent: usize,
    line_no: usize,
    text: String,
}

fn preprocess_py_lines(src: &str) -> Vec<PyLine> {
    let mut out = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let stripped = strip_py_comment(raw);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum();
        out.push(PyLine {
            indent,
            line_no: idx + 1,
            text: trimmed.to_string(),
        });
    }
    out
}

fn strip_py_comment(line: &str) -> String {
    let mut out = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if (in_sq || in_dq) && c == '\\' && i + 1 < chars.len() {
            out.push(c);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if !in_dq && c == '\'' {
            in_sq = !in_sq;
        } else if !in_sq && c == '"' {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq && c == '#' {
            break;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn parse_python_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let lines = preprocess_py_lines(src);
        let mut idx = 0usize;
        while idx < lines.len() {
            let line = &lines[idx];
            if line.text.starts_with("import ")
                || line.text.starts_with("from ")
                || line.text.starts_with('@')
            {
                idx += 1;
                continue;
            }
            if line.text.starts_with("if __name__") {
                let base_indent = line.indent;
                idx += 1;
                let stmts = parse_py_block(path, &lines, &mut idx, base_indent)?;
                module.top_level_stmts.extend(stmts);
                continue;
            }
            if line.text.starts_with("class ") {
                let st = parse_py_class(path, &lines, &mut idx)?;
                module.structs.push(st);
                continue;
            }
            if line.text.starts_with("def ") || line.text.starts_with("async def ") {
                let f = parse_py_def(path, &lines, &mut idx, None)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            let stmt = parse_py_stmt(path, &lines, &mut idx)?;
            module.top_level_stmts.push(stmt);
        }
    }

    Ok(module)
}

fn parse_py_class(
    path: &Path,
    lines: &[PyLine],
    idx: &mut usize,
) -> CompilerResult<LangStruct> {
    let header = &lines[*idx];
    let base_indent = header.indent;
    let rest = header.text.strip_prefix("class ").unwrap().trim();
    let cname = rest
        .split(|c: char| c == '(' || c == ':')
        .next()
        .unwrap()
        .trim()
        .to_string();
    *idx += 1;

    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut constructor = None;

    while *idx < lines.len() && lines[*idx].indent > base_indent {
        let t = &lines[*idx].text;
        if t.starts_with("def ") || t.starts_with("async def ") {
            let f = parse_py_def(path, lines, idx, Some(&cname))?;
            if f.name == "__init__" {
                // Collect `self.x = ...` assignments as struct fields if not already declared
                for s in &f.body {
                    if let LangStmt::Assign {
                        target: LangAssignTarget::Field(_, fname),
                        ..
                    } = s
                    {
                        if !fields.iter().any(|(n, _)| n == fname) {
                            let fty = f
                                .params
                                .iter()
                                .find(|(pn, _)| pn == fname)
                                .map(|(_, pt)| pt.clone())
                                .unwrap_or(LangType::F64);
                            fields.push((fname.clone(), fty));
                        }
                    }
                }
                constructor = Some(f);
            } else {
                methods.push(f);
            }
        } else if t.contains(':') && !t.starts_with('#') {
            // Class field annotation `x: float`
            if let Some((lhs, rhs)) = t.split_once(':') {
                let fname = lhs.trim().to_string();
                let rtype_raw = rhs.split('=').next().unwrap().trim();
                let fty = parse_py_type_str(rtype_raw, SourceLoc::line_col(path, lines[*idx].line_no, 1))?;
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

fn parse_py_def(
    path: &Path,
    lines: &[PyLine],
    idx: &mut usize,
    owner: Option<&str>,
) -> CompilerResult<LangFunc> {
    let header = &lines[*idx];
    let base_indent = header.indent;
    let loc = SourceLoc::line_col(path, header.line_no, 1);
    let toks = lex_brace_lang(&header.text, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    cur.eat_kw("async");
    cur.eat_kw("def");
    let name = cur.expect_ident()?;
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    let mut receiver = None;
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        let pname = cur.expect_ident()?;
        if pname == "self" && owner.is_some() {
            receiver = Some(("this".to_string(), owner.unwrap().to_string()));
            cur.eat(&TokKind::Comma);
            continue;
        }
        let pty = if cur.eat(&TokKind::Colon) {
            parse_py_type_cursor(&mut cur)?
        } else {
            LangType::F64
        };
        if cur.eat(&TokKind::Eq) {
            let _ = parse_py_expr_cur(&mut cur)?;
        }
        params.push((pname, pty));
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    let ret = if cur.eat(&TokKind::Arrow) {
        parse_py_type_cursor(&mut cur)?
    } else {
        LangType::Void
    };
    *idx += 1;
    let body = parse_py_block(path, lines, idx, base_indent)?;

    // Infer return type if omitted and body returns an expression
    let final_ret = if ret == LangType::Void && body_has_value_return(&body) {
        LangType::F64
    } else {
        ret
    };

    Ok(LangFunc {
        name,
        receiver,
        params,
        ret: final_ret,
        body,
        exported: owner.is_none(),
        loc,
    })
}

fn body_has_value_return(stmts: &[LangStmt]) -> bool {
    for s in stmts {
        match s {
            LangStmt::Return(Some(_)) => return true,
            LangStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if body_has_value_return(then_body) || body_has_value_return(else_body) {
                    return true;
                }
            }
            LangStmt::While { body, .. }
            | LangStmt::ForRange { body, .. }
            | LangStmt::ForEach { body, .. } => {
                if body_has_value_return(body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn parse_py_block(
    path: &Path,
    lines: &[PyLine],
    idx: &mut usize,
    parent_indent: usize,
) -> CompilerResult<Vec<LangStmt>> {
    let mut stmts = Vec::new();
    while *idx < lines.len() && lines[*idx].indent > parent_indent {
        if lines[*idx].text == "pass" {
            *idx += 1;
            continue;
        }
        stmts.push(parse_py_stmt(path, lines, idx)?);
    }
    Ok(stmts)
}

fn parse_py_stmt(
    path: &Path,
    lines: &[PyLine],
    idx: &mut usize,
) -> CompilerResult<LangStmt> {
    let line = &lines[*idx];
    let base_indent = line.indent;
    let loc = SourceLoc::line_col(path, line.line_no, 1);
    let text = line.text.clone();

    if text == "break" {
        *idx += 1;
        return Ok(LangStmt::Break);
    }
    if text == "continue" {
        *idx += 1;
        return Ok(LangStmt::Continue);
    }
    if text == "return" {
        *idx += 1;
        return Ok(LangStmt::Return(None));
    }
    if let Some(rest) = text.strip_prefix("return ") {
        *idx += 1;
        let e = parse_py_expr_str(path, line.line_no, rest)?;
        return Ok(LangStmt::Return(Some(e)));
    }
    if let Some(rest) = text.strip_prefix("if ") {
        let cond_str = rest.trim_end_matches(':').trim();
        let cond = parse_py_expr_str(path, line.line_no, cond_str)?;
        *idx += 1;
        let then_body = parse_py_block(path, lines, idx, base_indent)?;
        let else_body = parse_py_elif_else(path, lines, idx, base_indent)?;
        return Ok(LangStmt::If {
            cond,
            then_body,
            else_body,
        });
    }
    if let Some(rest) = text.strip_prefix("while ") {
        let cond_str = rest.trim_end_matches(':').trim();
        let cond = parse_py_expr_str(path, line.line_no, cond_str)?;
        *idx += 1;
        let body = parse_py_block(path, lines, idx, base_indent)?;
        return Ok(LangStmt::While { cond, body });
    }
    if let Some(rest) = text.strip_prefix("for ") {
        let header = rest.trim_end_matches(':').trim();
        if let Some((var_part, iter_part)) = header.split_once(" in ") {
            let var = var_part.trim().to_string();
            let iter_trim = iter_part.trim();
            *idx += 1;
            let body = parse_py_block(path, lines, idx, base_indent)?;
            if let Some(inner) = iter_trim
                .strip_prefix("range(")
                .and_then(|s| s.strip_suffix(')'))
            {
                let toks = lex_brace_lang(inner, false);
                let mut cur = TokenCursor::new(path.to_path_buf(), toks);
                let mut rargs = Vec::new();
                while !matches!(cur.peek(), TokKind::Eof) {
                    rargs.push(parse_py_expr_cur(&mut cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                let (start, end, step) = match rargs.len() {
                    1 => (LangExpr::Num(0.0), rargs.remove(0), None),
                    2 => {
                        let a = rargs.remove(0);
                        let b = rargs.remove(0);
                        (a, b, None)
                    }
                    _ => {
                        let a = rargs.remove(0);
                        let b = rargs.remove(0);
                        let c = rargs.remove(0);
                        (a, b, Some(c))
                    }
                };
                return Ok(LangStmt::ForRange {
                    var,
                    start,
                    end,
                    inclusive: false,
                    step,
                    body,
                });
            }
            let iter = parse_py_expr_str(path, line.line_no, iter_trim)?;
            return Ok(LangStmt::ForEach { var, iter, body });
        }
    }

    *idx += 1;
    let toks = lex_brace_lang(&text, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);

    // Typed variable declaration: `x: float = 3.14`
    if matches!(cur.peek(), TokKind::Ident(_)) && matches!(cur.peek_n(1), TokKind::Colon) {
        let name = cur.expect_ident()?;
        cur.bump();
        let ty = parse_py_type_cursor(&mut cur)?;
        cur.expect(&TokKind::Eq)?;
        let init = parse_py_expr_cur(&mut cur)?;
        return Ok(LangStmt::Var {
            name,
            ty: Some(ty),
            init,
            loc,
        });
    }

    let expr = parse_py_expr_cur(&mut cur)?;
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
        let val = parse_py_expr_cur(&mut cur)?;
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

fn parse_py_elif_else(
    path: &Path,
    lines: &[PyLine],
    idx: &mut usize,
    base_indent: usize,
) -> CompilerResult<Vec<LangStmt>> {
    if *idx < lines.len() && lines[*idx].indent == base_indent {
        let t = lines[*idx].text.clone();
        if let Some(rest) = t.strip_prefix("elif ") {
            let cond_str = rest.trim_end_matches(':').trim();
            let cond = parse_py_expr_str(path, lines[*idx].line_no, cond_str)?;
            *idx += 1;
            let then_body = parse_py_block(path, lines, idx, base_indent)?;
            let else_body = parse_py_elif_else(path, lines, idx, base_indent)?;
            return Ok(vec![LangStmt::If {
                cond,
                then_body,
                else_body,
            }]);
        }
        if t.starts_with("else:") {
            *idx += 1;
            return parse_py_block(path, lines, idx, base_indent);
        }
    }
    Ok(vec![])
}

fn parse_py_type_str(raw: &str, loc: SourceLoc) -> CompilerResult<LangType> {
    let trimmed = raw.trim();
    if trimmed == "Any" || trimmed == "typing.Any" {
        return Err(CompilerError::AnyNotSupported {
            loc,
            detail: "Python 'Any' type is explicitly not supported by Solid".into(),
        });
    }
    let toks = lex_brace_lang(trimmed, false);
    let mut cur = TokenCursor::new(loc.file, toks);
    parse_py_type_cursor(&mut cur)
}

fn parse_py_type_cursor(cur: &mut TokenCursor) -> CompilerResult<LangType> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    if name == "Any" {
        return Err(CompilerError::AnyNotSupported {
            loc,
            detail: "Python 'Any' type is explicitly not supported by Solid".into(),
        });
    }
    if cur.eat(&TokKind::LBracket) {
        let inner = parse_py_type_cursor(cur)?;
        while cur.eat(&TokKind::Comma) {
            let _ = parse_py_type_cursor(cur)?;
        }
        cur.expect(&TokKind::RBracket)?;
        if matches!(name.as_str(), "list" | "List" | "Sequence") {
            return Ok(LangType::Array(Box::new(inner)));
        }
        return Ok(inner);
    }
    Ok(map_type_name(&name))
}

fn parse_py_expr_str(path: &Path, line_no: usize, src: &str) -> CompilerResult<LangExpr> {
    // Preprocess Python `and`/`or`/`not`/`True`/`False`/`None`/`f"..."` into brace-compatible tokens
    let mut normalized = String::new();
    let toks = lex_brace_lang(src, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    let _ = (line_no, &mut normalized);
    parse_py_expr_cur(&mut cur)
}

fn parse_py_expr_cur(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    parse_py_or(cur)
}

fn parse_py_or(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_and(cur)?;
    while cur.eat_kw("or") {
        let rhs = parse_py_and(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::Or, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_and(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_not(cur)?;
    while cur.eat_kw("and") {
        let rhs = parse_py_not(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::And, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_not(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    if cur.eat_kw("not") {
        let e = parse_py_not(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Not, Box::new(e)));
    }
    parse_py_cmp(cur)
}

fn parse_py_cmp(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_add(cur)?;
    loop {
        let op = match cur.peek() {
            TokKind::EqEq => crate::ir::BinaryOp::Eq,
            TokKind::BangEq => crate::ir::BinaryOp::Neq,
            TokKind::Lt => crate::ir::BinaryOp::Lt,
            TokKind::LtEq => crate::ir::BinaryOp::Le,
            TokKind::Gt => crate::ir::BinaryOp::Gt,
            TokKind::GtEq => crate::ir::BinaryOp::Ge,
            _ => break,
        };
        cur.bump();
        let rhs = parse_py_add(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_add(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_mul(cur)?;
    loop {
        let op = match cur.peek() {
            TokKind::Plus => crate::ir::BinaryOp::Add,
            TokKind::Minus => crate::ir::BinaryOp::Sub,
            _ => break,
        };
        cur.bump();
        let rhs = parse_py_mul(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_mul(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_pow(cur)?;
    loop {
        if matches!(cur.peek(), TokKind::Slash) && matches!(cur.peek_n(1), TokKind::Slash) {
            cur.bump();
            cur.bump();
            let rhs = parse_py_pow(cur)?;
            lhs = LangExpr::MathUnary(
                crate::ir::MathUnaryOp::Floor,
                Box::new(LangExpr::Binary(
                    crate::ir::BinaryOp::Div,
                    Box::new(lhs),
                    Box::new(rhs),
                )),
            );
            continue;
        }
        let op = match cur.peek() {
            TokKind::Star => crate::ir::BinaryOp::Mul,
            TokKind::Slash => crate::ir::BinaryOp::Div,
            TokKind::Percent => crate::ir::BinaryOp::Rem,
            _ => break,
        };
        cur.bump();
        let rhs = parse_py_pow(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_pow(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_py_unary(cur)?;
    if matches!(cur.peek(), TokKind::Star) && matches!(cur.peek_n(1), TokKind::Star) {
        cur.bump();
        cur.bump();
        let rhs = parse_py_pow(cur)?;
        lhs = LangExpr::Binary(crate::ir::BinaryOp::Pow, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_py_unary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    if cur.eat_kw("await") {
        return parse_py_unary(cur);
    }
    if cur.eat(&TokKind::Minus) {
        let e = parse_py_unary(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Neg, Box::new(e)));
    }
    parse_py_postfix(cur)
}

fn parse_py_postfix(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut expr = parse_py_primary(cur)?;
    loop {
        match cur.peek() {
            TokKind::Dot => {
                cur.bump();
                let loc = cur.loc();
                let field = cur.expect_ident()?;
                if cur.eat(&TokKind::LParen) {
                    let mut args = Vec::new();
                    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                        args.push(parse_py_expr_cur(cur)?);
                        if !cur.eat(&TokKind::Comma) {
                            break;
                        }
                    }
                    cur.expect(&TokKind::RParen)?;
                    if matches!(&expr, LangExpr::Ident(s, _) if s == "math") {
                        let m_low = field.to_ascii_lowercase();
                        if let Some(op) = match m_low.as_str() {
                            "sqrt" => Some(crate::ir::MathUnaryOp::Sqrt),
                            "fabs" | "abs" => Some(crate::ir::MathUnaryOp::Abs),
                            "floor" => Some(crate::ir::MathUnaryOp::Floor),
                            "ceil" => Some(crate::ir::MathUnaryOp::Ceil),
                            "sin" => Some(crate::ir::MathUnaryOp::Sin),
                            "cos" => Some(crate::ir::MathUnaryOp::Cos),
                            "tan" => Some(crate::ir::MathUnaryOp::Tan),
                            "exp" => Some(crate::ir::MathUnaryOp::Exp),
                            "log" => Some(crate::ir::MathUnaryOp::Log),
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
            }
            TokKind::LBracket => {
                let loc = cur.loc();
                cur.bump();
                let idx = parse_py_expr_cur(cur)?;
                cur.expect(&TokKind::RBracket)?;
                expr = LangExpr::Index {
                    object: Box::new(expr),
                    index: Box::new(idx),
                    loc,
                };
            }
            _ => break,
        }
    }
    Ok(expr)
}

fn parse_py_primary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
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
            let e = parse_py_expr_cur(cur)?;
            cur.expect(&TokKind::RParen)?;
            Ok(e)
        }
        TokKind::LBracket => {
            cur.bump();
            let mut els = Vec::new();
            while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
                els.push(parse_py_expr_cur(cur)?);
                if !cur.eat(&TokKind::Comma) {
                    break;
                }
            }
            cur.expect(&TokKind::RBracket)?;
            Ok(LangExpr::ArrayLit(els, None))
        }
        TokKind::Ident(s) => {
            cur.bump();
            // f-string `f"hello {name}"`
            if s == "f" && matches!(cur.peek(), TokKind::Str(_)) {
                if let TokKind::Str(tpl) = cur.bump().kind {
                    return expand_py_fstring(&cur.file, &tpl);
                }
            }
            match s.as_str() {
                "True" => return Ok(LangExpr::Bool(true)),
                "False" => return Ok(LangExpr::Bool(false)),
                "None" => return Ok(LangExpr::Null),
                "self" => return Ok(LangExpr::Ident("this".into(), loc)),
                _ => {}
            }
            if cur.eat(&TokKind::LParen) {
                let mut args = Vec::new();
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    args.push(parse_py_expr_cur(cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
                return match s.as_str() {
                    "print" => Ok(LangExpr::Print {
                        is_stderr: false,
                        args,
                    }),
                    "len" => Ok(LangExpr::Len(Box::new(
                        args.into_iter().next().unwrap_or(LangExpr::Num(0.0)),
                    ))),
                    "str" => Ok(LangExpr::ToString(Box::new(
                        args.into_iter().next().unwrap_or(LangExpr::Str(String::new())),
                    ))),
                    "abs" => Ok(LangExpr::MathUnary(
                        crate::ir::MathUnaryOp::Abs,
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                    )),
                    "min" if args.len() >= 2 => {
                        let mut it = args.into_iter();
                        Ok(LangExpr::MathBinary(
                            crate::ir::MathBinaryOp::Min,
                            Box::new(it.next().unwrap()),
                            Box::new(it.next().unwrap()),
                        ))
                    }
                    "max" if args.len() >= 2 => {
                        let mut it = args.into_iter();
                        Ok(LangExpr::MathBinary(
                            crate::ir::MathBinaryOp::Max,
                            Box::new(it.next().unwrap()),
                            Box::new(it.next().unwrap()),
                        ))
                    }
                    "float" | "int" => Ok(LangExpr::Cast(
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                        LangType::F64,
                    )),
                    _ => Ok(LangExpr::Call {
                        callee: s,
                        args,
                        loc,
                    }),
                };
            }
            Ok(LangExpr::Ident(s, loc))
        }
        other => Err(CompilerError::Parse {
            loc,
            message: format!("unexpected Python token: {:?}", other),
        }),
    }
}

fn expand_py_fstring(file: &Path, tpl: &str) -> CompilerResult<LangExpr> {
    let mut acc: Option<LangExpr> = None;
    let push = |acc: &mut Option<LangExpr>, part: LangExpr| {
        *acc = Some(match acc.take() {
            None => part,
            Some(prev) => LangExpr::Binary(crate::ir::BinaryOp::Add, Box::new(prev), Box::new(part)),
        });
    };
    let chars: Vec<char> = tpl.chars().collect();
    let mut i = 0;
    let mut lit = String::new();
    while i < chars.len() {
        if chars[i] == '{' {
            if !lit.is_empty() {
                push(&mut acc, LangExpr::Str(std::mem::take(&mut lit)));
            }
            i += 1;
            let start = i;
            let mut depth = 1;
            while i < chars.len() && depth > 0 {
                if chars[i] == '{' {
                    depth += 1;
                } else if chars[i] == '}' {
                    depth -= 1;
                }
                if depth > 0 {
                    i += 1;
                }
            }
            let expr_str: String = chars[start..i].iter().collect();
            i += 1;
            let e = parse_py_expr_str(file, 1, &expr_str)?;
            push(&mut acc, LangExpr::ToString(Box::new(e)));
        } else {
            lit.push(chars[i]);
            i += 1;
        }
    }
    if !lit.is_empty() || acc.is_none() {
        push(&mut acc, LangExpr::Str(lit));
    }
    Ok(acc.unwrap())
}
