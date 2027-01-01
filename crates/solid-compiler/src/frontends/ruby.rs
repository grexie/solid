//! Solid-focused Ruby frontend (`solid build --ruby` / `solid run --ruby`).
//!
//! Packaging standard: Bundler (`Gemfile`, `*.gemspec`, `lib/**/*.rb`, `main.rb` / `app.rb`,
//! `require` / `require_relative`, and sibling `solid.toml`).

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor};
use crate::frontends::lang_ast::*;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct RubyFrontend;

impl LanguageFrontend for RubyFrontend {
    fn language(&self) -> Language {
        Language::Ruby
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

        let mut gem_name: Option<String> = None;
        let gemfile = project_root.join("Gemfile");
        if gemfile.is_file() {
            watched_files.push(gemfile);
        }
        if let Ok(entries) = std::fs::read_dir(&project_root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("gemspec") {
                    watched_files.push(p.clone());
                    let parsed_name = std::fs::read_to_string(&p)
                        .ok()
                        .and_then(|src| extract_gemspec_name(&src));
                    gem_name = parsed_name
                        .or_else(|| p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string()));
                    break;
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(gem_name)
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "ruby-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut rb_files = Vec::new();
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("rb") {
            rb_files.push(abs);
        } else {
            // Load `lib/**/*.rb` before root/bin entry scripts
            let lib_dir = project_root.join("lib");
            if lib_dir.is_dir() {
                collect_files_by_ext(&lib_dir, &["rb"], &mut rb_files);
            }
            let mut root_files = Vec::new();
            collect_files_by_ext(&project_root, &["rb"], &mut root_files);
            for f in root_files {
                if !rb_files.contains(&f) {
                    rb_files.push(f);
                }
            }
            rb_files.sort_by_key(|p| {
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_entry = matches!(fname, "main.rb" | "app.rb" | "index.rb");
                (is_entry, p.clone())
            });
        }

        if rb_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .rb source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&rb_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_ruby_files(&loaded)?;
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

pub fn compile_ruby_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.rb")), source.to_string())];
    let module = parse_ruby_files(&loaded)?;
    lower_lang_module(module)
}

fn strip_rb_comment(line: &str) -> String {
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

fn parse_ruby_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let lines: Vec<(usize, String)> = src
            .lines()
            .enumerate()
            .map(|(i, l)| (i + 1, strip_rb_comment(l).trim().to_string()))
            .filter(|(_, t)| !t.is_empty())
            .collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let text = &lines[idx].1;
            if text.starts_with("require ")
                || text.starts_with("require_relative ")
                || text.starts_with("frozen_string_literal")
                || text.starts_with("module ")
                || text == "end"
            {
                idx += 1;
                continue;
            }
            if text.starts_with("class ") {
                let st = parse_rb_class(path, &lines, &mut idx)?;
                module.structs.push(st);
                continue;
            }
            if text.starts_with("def ") {
                let f = parse_rb_def(path, &lines, &mut idx, None)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            let stmt = parse_rb_stmt(path, &lines, &mut idx)?;
            module.top_level_stmts.push(stmt);
        }
    }
    infer_ruby_call_site_types(&mut module);
    Ok(module)
}

fn parse_rb_class(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<LangStruct> {
    let header = &lines[*idx].1;
    let cname = header
        .strip_prefix("class ")
        .unwrap()
        .split(|c: char| c.is_whitespace() || c == '<')
        .next()
        .unwrap_or("RubyClass")
        .to_string();
    *idx += 1;

    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut constructor = None;

    while *idx < lines.len() {
        let text = &lines[*idx].1;
        if text == "end" {
            *idx += 1;
            break;
        }
        if text.starts_with("attr_accessor ")
            || text.starts_with("attr_reader ")
            || text.starts_with("attr_writer ")
        {
            for part in text.split_whitespace().skip(1) {
                let fname = part.trim_matches(|c| c == ':' || c == ',').to_string();
                if !fname.is_empty() && !fields.iter().any(|(n, _)| n == &fname) {
                    fields.push((fname, LangType::F64));
                }
            }
            *idx += 1;
            continue;
        }
        if text.starts_with("def ") {
            let f = parse_rb_def(path, lines, idx, Some(&cname))?;
            if f.name == "initialize" {
                for s in &f.body {
                    if let LangStmt::Assign {
                        target: LangAssignTarget::Field(_, fname),
                        ..
                    } = s
                    {
                        if !fields.iter().any(|(n, _)| n == fname) {
                            fields.push((fname.clone(), LangType::F64));
                        }
                    }
                }
                constructor = Some(f);
            } else {
                methods.push(f);
            }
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

fn parse_rb_def(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    owner: Option<&str>,
) -> CompilerResult<LangFunc> {
    let (line_no, ref header) = lines[*idx];
    let loc = SourceLoc::line_col(path, line_no, 1);
    let rest = header.strip_prefix("def ").unwrap().trim();
    let toks = lex_brace_lang(rest, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    let name = cur.expect_ident()?;
    let mut params = Vec::new();
    if cur.eat(&TokKind::LParen) {
        while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
            let pname = cur.expect_ident()?;
            params.push((pname, LangType::F64));
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        cur.expect(&TokKind::RParen)?;
    } else {
        while matches!(cur.peek(), TokKind::Ident(_)) {
            let pname = cur.expect_ident()?;
            params.push((pname, LangType::F64));
            cur.eat(&TokKind::Comma);
        }
    }
    *idx += 1;
    let mut body = parse_rb_block(path, lines, idx, &["end"])?;

    // Ruby implicit return of last expression (except in `initialize` or `puts`)
    let mut ret = LangType::Void;
    if name != "initialize" && name != "main" {
        if let Some(LangStmt::Expr(tail)) = body.last().cloned() {
            if !matches!(tail, LangExpr::Print { .. }) {
                body.pop();
                ret = infer_rb_expr_type_in_body(&tail, &body);
                body.push(LangStmt::Return(Some(tail)));
            }
        } else if let Some(LangStmt::Return(Some(e))) = body.iter().find(|s| matches!(s, LangStmt::Return(Some(_)))) {
            ret = infer_rb_expr_type_in_body(e, &body);
        }
    }

    Ok(LangFunc {
        name,
        receiver: owner.map(|s| ("this".to_string(), s.to_string())),
        params,
        ret,
        body,
        exported: owner.is_none(),
        loc,
    })
}

fn infer_rb_expr_type(e: &LangExpr) -> LangType {
    match e {
        LangExpr::Str(_) | LangExpr::FormatStr { .. } | LangExpr::ToString(_) => LangType::Str,
        LangExpr::Bool(_) => LangType::Bool,
        LangExpr::Binary(crate::ir::BinaryOp::Add, l, r)
            if infer_rb_expr_type(l) == LangType::Str || infer_rb_expr_type(r) == LangType::Str =>
        {
            LangType::Str
        }
        LangExpr::Call { callee, .. } => {
            let norm: String = callee
                .chars()
                .filter(|c| *c != '_')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if matches!(
                norm.as_str(),
                "getenv" | "solidenv" | "httpquery" | "httpheader" | "httpbody" | "httpget" | "fetch" | "jsonget"
            ) {
                LangType::Str
            } else {
                LangType::F64
            }
        }
        _ => LangType::F64,
    }
}

fn infer_rb_expr_type_in_body(e: &LangExpr, body: &[LangStmt]) -> LangType {
    let direct = infer_rb_expr_type(e);
    if direct != LangType::F64 {
        return direct;
    }
    if let LangExpr::Ident(vname, _) = e {
        for stmt in body {
            match stmt {
                LangStmt::Var { name, init, .. } if name == vname => {
                    let t = infer_rb_expr_type(init);
                    if t != LangType::F64 {
                        return t;
                    }
                }
                LangStmt::Assign { target: LangAssignTarget::Var(name), value, .. } if name == vname => {
                    let t = infer_rb_expr_type(value);
                    if t != LangType::F64 {
                        return t;
                    }
                }
                _ => {}
            }
        }
    }
    LangType::F64
}

fn parse_rb_block(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    terminators: &[&str],
) -> CompilerResult<Vec<LangStmt>> {
    let mut stmts = Vec::new();
    while *idx < lines.len() {
        let t = lines[*idx].1.as_str();
        if terminators.iter().any(|term| t == *term || t.starts_with(term)) {
            if t == "end" {
                *idx += 1;
            }
            break;
        }
        stmts.push(parse_rb_stmt(path, lines, idx)?);
    }
    Ok(stmts)
}

fn parse_rb_stmt(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<LangStmt> {
    let (line_no, ref text) = lines[*idx];
    let loc = SourceLoc::line_col(path, line_no, 1);
    let line_text = text.clone();

    if line_text == "break" {
        *idx += 1;
        return Ok(LangStmt::Break);
    }
    if line_text == "next" {
        *idx += 1;
        return Ok(LangStmt::Continue);
    }
    if line_text == "return" {
        *idx += 1;
        return Ok(LangStmt::Return(None));
    }
    if let Some(rest) = line_text.strip_prefix("return ") {
        *idx += 1;
        let e = parse_rb_expr_str(path, rest)?;
        return Ok(LangStmt::Return(Some(e)));
    }
    if let Some(rest) = line_text.strip_prefix("puts ") {
        *idx += 1;
        let e = parse_rb_expr_str(path, rest)?;
        return Ok(LangStmt::Expr(LangExpr::Print {
            is_stderr: false,
            args: vec![e],
        }));
    }
    if let Some(rest) = line_text.strip_prefix("print ") {
        *idx += 1;
        let e = parse_rb_expr_str(path, rest)?;
        return Ok(LangStmt::Expr(LangExpr::Print {
            is_stderr: false,
            args: vec![e],
        }));
    }
    if let Some(rest) = line_text.strip_prefix("if ") {
        let cond = parse_rb_expr_str(path, rest.trim_end_matches(" then").trim())?;
        *idx += 1;
        let then_body = parse_rb_block(path, lines, idx, &["elsif ", "else", "end"])?;
        let else_body = parse_rb_else(path, lines, idx)?;
        return Ok(LangStmt::If {
            cond,
            then_body,
            else_body,
        });
    }
    if let Some(rest) = line_text.strip_prefix("while ") {
        let cond = parse_rb_expr_str(path, rest.trim_end_matches(" do").trim())?;
        *idx += 1;
        let body = parse_rb_block(path, lines, idx, &["end"])?;
        return Ok(LangStmt::While { cond, body });
    }
    if let Some(rest) = line_text.strip_prefix("for ") {
        if let Some((var_part, iter_part)) = rest.split_once(" in ") {
            let var = var_part.trim().to_string();
            let it_clean = iter_part.trim().trim_end_matches(" do").trim();
            *idx += 1;
            let body = parse_rb_block(path, lines, idx, &["end"])?;
            if let Some((a, b)) = it_clean.split_once("...") {
                return Ok(LangStmt::ForRange {
                    var,
                    start: parse_rb_expr_str(path, a.trim())?,
                    end: parse_rb_expr_str(path, b.trim())?,
                    inclusive: false,
                    step: None,
                    body,
                });
            }
            if let Some((a, b)) = it_clean.split_once("..") {
                return Ok(LangStmt::ForRange {
                    var,
                    start: parse_rb_expr_str(path, a.trim())?,
                    end: parse_rb_expr_str(path, b.trim())?,
                    inclusive: true,
                    step: None,
                    body,
                });
            }
            return Ok(LangStmt::ForEach {
                var,
                iter: parse_rb_expr_str(path, it_clean)?,
                body,
            });
        }
    }

    *idx += 1;
    let toks = lex_brace_lang(&line_text, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    let expr = parse_rb_expr_cur(&mut cur)?;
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
        let val = parse_rb_expr_cur(&mut cur)?;
        return Ok(LangStmt::Assign {
            target: expr_to_assign_target(expr, loc.clone())?,
            op,
            value: val,
            loc,
        });
    }
    Ok(LangStmt::Expr(expr))
}

fn parse_rb_else(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<Vec<LangStmt>> {
    if *idx < lines.len() {
        let t = lines[*idx].1.clone();
        if let Some(rest) = t.strip_prefix("elsif ") {
            let cond = parse_rb_expr_str(path, rest.trim_end_matches(" then").trim())?;
            *idx += 1;
            let then_body = parse_rb_block(path, lines, idx, &["elsif ", "else", "end"])?;
            let else_body = parse_rb_else(path, lines, idx)?;
            return Ok(vec![LangStmt::If {
                cond,
                then_body,
                else_body,
            }]);
        }
        if t == "else" {
            *idx += 1;
            return parse_rb_block(path, lines, idx, &["end"]);
        }
        if t == "end" {
            *idx += 1;
        }
    }
    Ok(vec![])
}

fn parse_rb_expr_str(path: &Path, src: &str) -> CompilerResult<LangExpr> {
    let toks = lex_brace_lang(src, false);
    let mut cur = TokenCursor::new(path.to_path_buf(), toks);
    parse_rb_expr_cur(&mut cur)
}

fn parse_rb_expr_cur(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    parse_rb_or(cur)
}

fn parse_rb_or(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_rb_and(cur)?;
    while cur.eat(&TokKind::PipePipe) || cur.eat_kw("or") {
        let rhs = parse_rb_and(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::Or, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rb_and(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_rb_cmp(cur)?;
    while cur.eat(&TokKind::AmpAmp) || cur.eat_kw("and") {
        let rhs = parse_rb_cmp(cur)?;
        lhs = LangExpr::Logical(crate::ir::LogicalOp::And, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rb_cmp(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_rb_add(cur)?;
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
        let rhs = parse_rb_add(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rb_add(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_rb_mul(cur)?;
    loop {
        let op = match cur.peek() {
            TokKind::Plus => crate::ir::BinaryOp::Add,
            TokKind::Minus => crate::ir::BinaryOp::Sub,
            _ => break,
        };
        cur.bump();
        let rhs = parse_rb_mul(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rb_mul(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut lhs = parse_rb_unary(cur)?;
    loop {
        if matches!(cur.peek(), TokKind::Star) && matches!(cur.peek_n(1), TokKind::Star) {
            cur.bump();
            cur.bump();
            let rhs = parse_rb_unary(cur)?;
            lhs = LangExpr::Binary(crate::ir::BinaryOp::Pow, Box::new(lhs), Box::new(rhs));
            continue;
        }
        let op = match cur.peek() {
            TokKind::Star => crate::ir::BinaryOp::Mul,
            TokKind::Slash => crate::ir::BinaryOp::Div,
            TokKind::Percent => crate::ir::BinaryOp::Rem,
            _ => break,
        };
        cur.bump();
        let rhs = parse_rb_unary(cur)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rb_unary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    if cur.eat(&TokKind::Minus) {
        let e = parse_rb_unary(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Neg, Box::new(e)));
    }
    if cur.eat(&TokKind::Bang) || cur.eat_kw("not") {
        let e = parse_rb_unary(cur)?;
        return Ok(LangExpr::Unary(crate::ir::UnaryOp::Not, Box::new(e)));
    }
    parse_rb_postfix(cur)
}

fn parse_rb_postfix(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let mut expr = parse_rb_primary(cur)?;
    loop {
        match cur.peek() {
            TokKind::Dot => {
                cur.bump();
                let loc = cur.loc();
                let field = cur.expect_ident()?;
                let args = if cur.eat(&TokKind::LParen) {
                    let mut a = Vec::new();
                    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                        a.push(parse_rb_expr_cur(cur)?);
                        if !cur.eat(&TokKind::Comma) {
                            break;
                        }
                    }
                    cur.expect(&TokKind::RParen)?;
                    Some(a)
                } else {
                    None
                };
                // Ruby `ClassName.new(args)` constructor call!
                if field == "new" {
                    if let LangExpr::Ident(ref cname, _) = expr {
                        expr = LangExpr::NewClass {
                            name: cname.clone(),
                            args: args.unwrap_or_default(),
                            loc,
                        };
                        continue;
                    }
                }
                if field == "to_s" {
                    expr = LangExpr::ToString(Box::new(expr));
                    continue;
                }
                if field == "length" || field == "size" {
                    expr = LangExpr::Len(Box::new(expr));
                    continue;
                }
                if let Some(a) = args {
                    if matches!(&expr, LangExpr::Ident(s, _) if s == "Math") {
                        if let Some(op) = match field.as_str() {
                            "sqrt" => Some(crate::ir::MathUnaryOp::Sqrt),
                            "sin" => Some(crate::ir::MathUnaryOp::Sin),
                            "cos" => Some(crate::ir::MathUnaryOp::Cos),
                            "log" => Some(crate::ir::MathUnaryOp::Log),
                            "exp" => Some(crate::ir::MathUnaryOp::Exp),
                            _ => None,
                        } {
                            expr = LangExpr::MathUnary(
                                op,
                                Box::new(a.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                            );
                            continue;
                        }
                    }
                    expr = LangExpr::MethodCall {
                        object: Box::new(expr),
                        method: field,
                        args: a,
                        loc,
                    };
                } else {
                    // In Ruby zero-arg method calls omit parens (`p.area` or `p.x`)
                    expr = LangExpr::MethodCall {
                        object: Box::new(expr),
                        method: field,
                        args: vec![],
                        loc,
                    };
                }
            }
            TokKind::LBracket => {
                let loc = cur.loc();
                cur.bump();
                let idx = parse_rb_expr_cur(cur)?;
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

fn parse_rb_primary(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    let loc = cur.loc();
    match cur.peek().clone() {
        TokKind::Number(n, _) => {
            cur.bump();
            Ok(LangExpr::Num(n))
        }
        TokKind::Str(s) => {
            cur.bump();
            if s.contains("#{") {
                expand_rb_interp(&cur.file, &s)
            } else {
                Ok(LangExpr::Str(s))
            }
        }
        TokKind::At => {
            // Ruby instance variable `@x` -> `this.x`
            cur.bump();
            let fname = cur.expect_ident()?;
            Ok(LangExpr::Field {
                object: Box::new(LangExpr::Ident("this".into(), loc.clone())),
                field: fname,
                loc,
            })
        }
        TokKind::LParen => {
            cur.bump();
            let e = parse_rb_expr_cur(cur)?;
            cur.expect(&TokKind::RParen)?;
            Ok(e)
        }
        TokKind::LBracket => {
            cur.bump();
            let mut els = Vec::new();
            while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
                els.push(parse_rb_expr_cur(cur)?);
                if !cur.eat(&TokKind::Comma) {
                    break;
                }
            }
            cur.expect(&TokKind::RBracket)?;
            Ok(LangExpr::ArrayLit(els, None))
        }
        TokKind::Ident(s) => {
            cur.bump();
            match s.as_str() {
                "true" => return Ok(LangExpr::Bool(true)),
                "false" => return Ok(LangExpr::Bool(false)),
                "nil" => return Ok(LangExpr::Null),
                "self" => return Ok(LangExpr::Ident("this".into(), loc)),
                _ => {}
            }
            if cur.eat(&TokKind::LParen) {
                let mut args = Vec::new();
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    args.push(parse_rb_expr_cur(cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
                if s == "puts" || s == "print" || s == "p" {
                    return Ok(LangExpr::Print {
                        is_stderr: false,
                        args,
                    });
                }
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
            message: format!("unexpected Ruby token: {:?}", other),
        }),
    }
}

fn expand_rb_interp(file: &Path, tpl: &str) -> CompilerResult<LangExpr> {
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
        if chars[i] == '#' && i + 1 < chars.len() && chars[i + 1] == '{' {
            if !lit.is_empty() {
                push(&mut acc, LangExpr::Str(std::mem::take(&mut lit)));
            }
            i += 2;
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
            let e = parse_rb_expr_str(file, &expr_str)?;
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

fn extract_gemspec_name(src: &str) -> Option<String> {
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(pos) = trimmed.find(".name") {
            let after = trimmed[pos + 5..].trim_start();
            if let Some(after_eq) = after.strip_prefix('=') {
                let val = after_eq.trim();
                for quote in ['"', '\''] {
                    if let Some(rest) = val.strip_prefix(quote) {
                        if let Some(end) = rest.find(quote) {
                            let name = rest[..end].trim();
                            if !name.is_empty() {
                                return Some(name.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn infer_ruby_call_site_types(module: &mut LangModule) {
    let mut call_arg_types: std::collections::HashMap<String, Vec<LangType>> =
        std::collections::HashMap::new();

    fn record_call(
        name: &str,
        args: &[LangExpr],
        map: &mut std::collections::HashMap<String, Vec<LangType>>,
    ) {
        let entry = map.entry(name.to_string()).or_default();
        for (i, a) in args.iter().enumerate() {
            let ty = infer_rb_expr_type(a);
            if i >= entry.len() {
                entry.push(ty);
            } else if matches!(ty, LangType::Str | LangType::Bool) {
                entry[i] = ty;
            }
        }
    }

    fn walk_expr(e: &LangExpr, map: &mut std::collections::HashMap<String, Vec<LangType>>) {
        match e {
            LangExpr::Call { callee, args, .. } => {
                record_call(callee, args, map);
                for a in args {
                    walk_expr(a, map);
                }
            }
            LangExpr::NewClass { name, args, .. } => {
                record_call(name, args, map);
                for a in args {
                    walk_expr(a, map);
                }
            }
            LangExpr::MethodCall { object, args, .. } => {
                walk_expr(object, map);
                for a in args {
                    walk_expr(a, map);
                }
            }
            LangExpr::Binary(_, l, r) | LangExpr::Logical(_, l, r) => {
                walk_expr(l, map);
                walk_expr(r, map);
            }
            LangExpr::Unary(_, x) | LangExpr::ToString(x) => walk_expr(x, map),
            LangExpr::ArrayLit(els, _) | LangExpr::TupleLit(els) => {
                for x in els {
                    walk_expr(x, map);
                }
            }
            LangExpr::Print { args, .. } => {
                for a in args {
                    walk_expr(a, map);
                }
            }
            _ => {}
        }
    }

    fn walk_stmts(stmts: &[LangStmt], map: &mut std::collections::HashMap<String, Vec<LangType>>) {
        for s in stmts {
            match s {
                LangStmt::Var { init, .. } | LangStmt::Assign { value: init, .. } => {
                    walk_expr(init, map);
                }
                LangStmt::Expr(e) | LangStmt::Return(Some(e)) => walk_expr(e, map),
                LangStmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    walk_expr(cond, map);
                    walk_stmts(then_body, map);
                    walk_stmts(else_body, map);
                }
                LangStmt::While { cond, body } => {
                    walk_expr(cond, map);
                    walk_stmts(body, map);
                }
                _ => {}
            }
        }
    }

    walk_stmts(&module.top_level_stmts, &mut call_arg_types);
    for f in &module.functions {
        walk_stmts(&f.body, &mut call_arg_types);
    }
    for s in &module.structs {
        if let Some(c) = &s.constructor {
            walk_stmts(&c.body, &mut call_arg_types);
        }
        for m in &s.methods {
            walk_stmts(&m.body, &mut call_arg_types);
        }
    }

    // Apply inferred arg types to top-level functions
    for f in &mut module.functions {
        if let Some(types) = call_arg_types.get(&f.name) {
            for (i, t) in types.iter().enumerate() {
                if let Some((_, pty)) = f.params.get_mut(i) {
                    *pty = t.clone();
                }
            }
        }
    }

    // Apply inferred arg types to class constructors (`ClassName.new(...)` -> `Call { callee: ClassName }`)
    // and propagate `@field = param` types to class fields!
    for s in &mut module.structs {
        if let Some(types) = call_arg_types.get(&s.name) {
            if let Some(ctor) = &mut s.constructor {
                let mut param_map = std::collections::HashMap::new();
                for (i, t) in types.iter().enumerate() {
                    if let Some((pname, pty)) = ctor.params.get_mut(i) {
                        *pty = t.clone();
                        param_map.insert(pname.clone(), t.clone());
                    }
                }
                for st in &ctor.body {
                    if let LangStmt::Assign {
                        target: LangAssignTarget::Field(_, fname),
                        value: LangExpr::Ident(vname, _),
                        ..
                    } = st
                    {
                        if let Some(t) = param_map.get(vname) {
                            if let Some((_, fty)) = s.fields.iter_mut().find(|(n, _)| n == fname) {
                                *fty = t.clone();
                            }
                        }
                    }
                }
            }
        }
    }
}
