//! Solid-focused COBOL frontend (`solid build --cobol` / `solid run --cobol`).
//!
//! Packaging standard: COBOL programs & copybooks (`*.cob`, `*.cbl`, `*.cpy`, sibling `solid.toml`).
//!
//! Supported authentic COBOL idioms (both free-format and fixed-format column-7 `*` comments):
//! - `IDENTIFICATION DIVISION`, `PROGRAM-ID`, `DATA DIVISION`, `WORKING-STORAGE SECTION`, `PROCEDURE DIVISION`
//! - `01`/`77` data declarations with `PIC`/`PICTURE` (`9(n)`, `S9(n)`, `9(n)V9(m)`, `X(n)`, `A(n)`) & `VALUE`
//! - Paragraphs (`PARA-NAME.`) callable via `PERFORM PARA-NAME`, `PERFORM PARA-NAME N TIMES`,
//!   `PERFORM VARYING I FROM 1 BY 1 UNTIL I > 10 ... END-PERFORM`, and inline `PERFORM ... END-PERFORM`
//! - `DISPLAY`, `MOVE ... TO ...`, `COMPUTE ... = ...`, `ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`
//! - `IF ... [THEN] ... [ELSE ...] END-IF`, `EVALUATE ... WHEN ... WHEN OTHER ... END-EVALUATE`
//! - `FUNCTION SQRT/ABS/MOD/MAX/MIN(...)`, `STOP RUN`, `GOBACK`, `EXIT PARAGRAPH`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct CobolFrontend;

const COBOL_EXTS: &[&str] = &["cob", "cbl", "cpy"];

impl LanguageFrontend for CobolFrontend {
    fn language(&self) -> Language {
        Language::Cobol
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

        let mut src_files = Vec::new();
        if abs.is_file() {
            let ext = abs
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if COBOL_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, COBOL_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no COBOL source files (.cob/.cbl/.cpy) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let prog_id = loaded.iter().find_map(|(_, s)| extract_program_id(s));
        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(prog_id)
            .or_else(|| {
                if abs.is_file() {
                    abs.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string())
                } else {
                    project_root
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                }
            })
            .unwrap_or_else(|| "cobol-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_cobol_files(&loaded)?;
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

pub fn compile_cobol_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.cob")), source.to_string())];
    let module = parse_cobol_files(&loaded)?;
    lower_lang_module(module)
}

fn extract_program_id(src: &str) -> Option<String> {
    for line in src.lines() {
        let up = line.trim().to_ascii_uppercase();
        if let Some(rest) = up.strip_prefix("PROGRAM-ID.") {
            let name = rest.trim().trim_end_matches('.').trim();
            if !name.is_empty() {
                return Some(name.to_ascii_lowercase());
            }
        }
    }
    None
}

fn norm_cobol_ident(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .replace('-', "_")
}

fn strip_cobol_line(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("*>") || trimmed.starts_with('*') {
        return String::new();
    }
    // Fixed-format COBOL: 6-digit sequence number followed by column 7 `*` or `/` comment
    let bytes = raw.as_bytes();
    if bytes.len() >= 7
        && bytes[..6].iter().all(|b| b.is_ascii_digit() || *b == b' ')
        && matches!(bytes[6], b'*' | b'/')
    {
        return String::new();
    }
    let body = if bytes.len() >= 7 && bytes[..6].iter().all(|b| b.is_ascii_digit()) && bytes[6] == b' ' {
        &raw[7..]
    } else {
        raw
    };
    // Strip inline `*>` comment outside quotes
    let mut out = String::new();
    let mut in_s = false;
    let mut in_d = false;
    let b = body.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\'' && !in_d {
            in_s = !in_s;
            out.push('\'');
            i += 1;
        } else if b[i] == b'"' && !in_s {
            in_d = !in_d;
            out.push('"');
            i += 1;
        } else if !in_s && !in_d && b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'>' {
            break;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out.trim().to_string()
}

// ============================================================================
// COBOL Tokenization & Parsing
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum CTokKind {
    Word(String), // uppercase keyword or identifier
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    Plus,
    Minus,
    Star,
    StarStar,
    Slash,
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
    Dot,
    Comma,
    Eof,
}

#[derive(Debug, Clone)]
struct CTok {
    kind: CTokKind,
    line: usize,
}

fn lex_cobol_words(line: &str, line_no: usize) -> Vec<CTok> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == q {
                    if i + 1 < bytes.len() && bytes[i + 1] == q {
                        s.push(q as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                s.push(bytes[i] as char);
                i += 1;
            }
            toks.push(CTok { kind: CTokKind::Str(s), line: line_no });
            continue;
        }
        if b.is_ascii_digit()
            || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()
                && toks.last().map(|t| matches!(t.kind, CTokKind::Eq | CTokKind::LParen | CTokKind::Plus | CTokKind::Minus | CTokKind::Star | CTokKind::Slash | CTokKind::Word(_))).unwrap_or(true))
        {
            let start = i;
            if b == b'-' {
                i += 1;
            }
            let mut is_float = false;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            // If immediately followed by `-` and letter, it's a hyphenated identifier (rare)
            if is_float {
                let v = line[start..i].parse::<f64>().unwrap_or(0.0);
                toks.push(CTok { kind: CTokKind::Float(v), line: line_no });
            } else {
                let v = line[start..i].parse::<i64>().unwrap_or(0);
                toks.push(CTok { kind: CTokKind::Int(v), line: line_no });
            }
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_')
            {
                i += 1;
            }
            let w = line[start..i].to_ascii_uppercase();
            toks.push(CTok { kind: CTokKind::Word(w), line: line_no });
            continue;
        }
        if i + 1 < bytes.len() {
            let two = &bytes[i..i + 2];
            let m = match two {
                b"**" => Some(CTokKind::StarStar),
                b"<=" => Some(CTokKind::Le),
                b">=" => Some(CTokKind::Ge),
                _ => None,
            };
            if let Some(k) = m {
                toks.push(CTok { kind: k, line: line_no });
                i += 2;
                continue;
            }
        }
        let k = match b {
            b'(' => Some(CTokKind::LParen),
            b')' => Some(CTokKind::RParen),
            b'+' => Some(CTokKind::Plus),
            b'-' => Some(CTokKind::Minus),
            b'*' => Some(CTokKind::Star),
            b'/' => Some(CTokKind::Slash),
            b'=' => Some(CTokKind::Eq),
            b'<' => Some(CTokKind::Lt),
            b'>' => Some(CTokKind::Gt),
            b'.' => Some(CTokKind::Dot),
            b',' => Some(CTokKind::Comma),
            _ => None,
        };
        if let Some(kind) = k {
            toks.push(CTok { kind, line: line_no });
        }
        i += 1;
    }
    toks
}

fn parse_cobol_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut globals_seen = HashSet::new();
    let mut paragraphs: Vec<(String, PathBuf, usize, Vec<(usize, String)>)> = Vec::new();
    let mut main_lines: Vec<(PathBuf, usize, String)> = Vec::new();

    for (path, src) in files {
        let mut section = "NONE";
        let mut cur_para: Option<(String, usize, Vec<(usize, String)>)> = None;

        for (i, raw) in src.lines().enumerate() {
            let line_no = i + 1;
            let text = strip_cobol_line(raw);
            if text.is_empty() {
                continue;
            }
            let up = text.to_ascii_uppercase();

            if up.starts_with("IDENTIFICATION DIVISION") || up.starts_with("ID DIVISION") {
                section = "ID";
                continue;
            }
            if up.starts_with("ENVIRONMENT DIVISION") {
                section = "ENV";
                continue;
            }
            if up.starts_with("DATA DIVISION") {
                section = "DATA";
                continue;
            }
            if up.starts_with("WORKING-STORAGE SECTION") || up.starts_with("LOCAL-STORAGE SECTION") {
                section = "WS";
                continue;
            }
            if up.starts_with("PROCEDURE DIVISION") {
                section = "PROC";
                continue;
            }

            if section == "WS" || section == "DATA" {
                if let Some((name, ty, init)) = parse_cobol_data_item(&text) {
                    if globals_seen.insert(name.clone()) {
                        module.globals.push(LangGlobal {
                            name,
                            ty: Some(ty),
                            mutable: true,
                            init,
                        });
                    }
                }
                continue;
            }

            if section == "PROC" {
                // Paragraph header: single hyphenated identifier followed by `.`
                if is_cobol_paragraph_header(&up) {
                    if let Some((pname, pline, plines)) = cur_para.take() {
                        paragraphs.push((pname, path.clone(), pline, plines));
                    }
                    let pname = norm_cobol_ident(&up);
                    cur_para = Some((pname, line_no, Vec::new()));
                    continue;
                }

                if let Some((_, _, ref mut plines)) = cur_para {
                    plines.push((line_no, text));
                } else {
                    main_lines.push((path.clone(), line_no, text));
                }
            }
        }

        if let Some((pname, pline, plines)) = cur_para.take() {
            paragraphs.push((pname, path.clone(), pline, plines));
        }
    }

    // If procedure division started directly with paragraphs (classic COBOL: `MAIN-PARA.`),
    // the first paragraph is the entry point, and all other paragraphs are callable subroutines!
    let mut main_body = Vec::new();
    let para_names: HashSet<String> = paragraphs.iter().map(|(n, _, _, _)| n.clone()).collect();

    if !main_lines.is_empty() {
        let first_path = main_lines[0].0.clone();
        let pairs: Vec<(usize, String)> = main_lines.iter().map(|(_, ln, t)| (*ln, t.clone())).collect();
        let mut idx = 0usize;
        while idx < pairs.len() {
            main_body.extend(parse_cobol_stmt(&first_path, &pairs, &mut idx, &para_names)?);
        }
    }

    for (pi, (pname, ppath, pline, plines)) in paragraphs.into_iter().enumerate() {
        let mut pbody = Vec::new();
        let mut idx = 0usize;
        while idx < plines.len() {
            pbody.extend(parse_cobol_stmt(&ppath, &plines, &mut idx, &para_names)?);
        }
        let loc = SourceLoc::line_col(&ppath, pline, 1);
        if main_body.is_empty() && pi == 0 {
            main_body = pbody;
        } else {
            module.functions.push(LangFunc {
                name: pname,
                receiver: None,
                params: Vec::new(),
                ret: LangType::Void,
                body: pbody,
                exported: false,
                loc,
            });
        }
    }

    let main_loc = files
        .first()
        .map(|(p, _)| SourceLoc::line_col(p, 1, 1))
        .unwrap_or_else(|| SourceLoc::line_col(Path::new("main.cob"), 1, 1));
    module.functions.push(LangFunc {
        name: "main".to_string(),
        receiver: None,
        params: Vec::new(),
        ret: LangType::Void,
        body: main_body,
        exported: true,
        loc: main_loc,
    });

    Ok(module)
}

fn is_cobol_paragraph_header(up: &str) -> bool {
    let t = up.trim();
    if !t.ends_with('.') || t.contains(' ') {
        return false;
    }
    let name = &t[..t.len() - 1];
    if name.is_empty() {
        return false;
    }
    if matches!(
        name,
        "END-IF" | "END-PERFORM" | "END-EVALUATE" | "ELSE" | "GOBACK" | "EXIT" | "CONTINUE"
    ) {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && name.bytes().next().unwrap().is_ascii_alphabetic()
}

fn parse_cobol_data_item(text: &str) -> Option<(String, LangType, LangExpr)> {
    let toks = lex_cobol_words(text, 1);
    if toks.len() < 2 {
        return None;
    }
    // Level number `01`, `77`, `05`, etc.
    let level = match toks[0].kind {
        CTokKind::Int(n) => n,
        _ => return None,
    };
    if level == 88 {
        return None;
    }
    let name = match &toks[1].kind {
        CTokKind::Word(w) if w != "FILLER" => norm_cobol_ident(w),
        _ => return None,
    };

    // Determine type from `PIC` / `PICTURE`
    let up = text.to_ascii_uppercase();
    let ty = if let Some(pic_pos) = up.find("PIC ").or_else(|| up.find("PICTURE ")) {
        let after_pic = up[pic_pos..].split_whitespace().nth(1).unwrap_or("9");
        let after_pic = after_pic.trim_end_matches('.');
        if after_pic.contains('X') || after_pic.contains('A') {
            LangType::Str
        } else if after_pic.contains('V') || after_pic.contains('.') || up.contains("COMP-2") || up.contains("COMP-1") {
            LangType::F64
        } else {
            LangType::I64
        }
    } else if up.contains("COMP-2") || up.contains("COMP-1") {
        LangType::F64
    } else {
        // Group header without PIC
        return None;
    };

    // Determine initial value from `VALUE ...`
    let mut init = match ty {
        LangType::Str => LangExpr::Str(String::new()),
        LangType::F64 => LangExpr::Num(0.0),
        _ => LangExpr::Int64(0),
    };
    for (idx, t) in toks.iter().enumerate() {
        if matches!(&t.kind, CTokKind::Word(w) if w == "VALUE" || w == "VALUES") {
            if let Some(next) = toks.get(idx + 1) {
                init = match &next.kind {
                    CTokKind::Str(s) => LangExpr::Str(s.clone()),
                    CTokKind::Int(n) => {
                        if ty == LangType::F64 {
                            LangExpr::Num(*n as f64)
                        } else {
                            LangExpr::Int64(*n)
                        }
                    }
                    CTokKind::Float(f) => LangExpr::Num(*f),
                    CTokKind::Word(w) if matches!(w.as_str(), "ZERO" | "ZEROS" | "ZEROES") => {
                        if ty == LangType::F64 {
                            LangExpr::Num(0.0)
                        } else {
                            LangExpr::Int64(0)
                        }
                    }
                    CTokKind::Word(w) if matches!(w.as_str(), "SPACE" | "SPACES") => {
                        LangExpr::Str(" ".to_string())
                    }
                    _ => init,
                };
            }
            break;
        }
    }

    Some((name, ty, init))
}

fn parse_cobol_stmt(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    para_names: &HashSet<String>,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref raw_text) = lines[*idx];
    let text = raw_text.trim().trim_end_matches('.').trim();
    let loc = SourceLoc::line_col(path, line_no, 1);
    let toks = lex_cobol_words(text, line_no);
    if toks.is_empty() {
        *idx += 1;
        return Ok(Vec::new());
    }

    let first = match &toks[0].kind {
        CTokKind::Word(w) => w.as_str(),
        _ => {
            *idx += 1;
            return Ok(Vec::new());
        }
    };

    match first {
        "STOP" | "GOBACK" => {
            *idx += 1;
            Ok(vec![LangStmt::Return(None)])
        }
        "EXIT" | "CONTINUE" => {
            *idx += 1;
            Ok(Vec::new())
        }
        "DISPLAY" => {
            *idx += 1;
            let mut args = Vec::new();
            let mut i = 1usize;
            while i < toks.len() {
                if matches!(&toks[i].kind, CTokKind::Word(w) if w == "WITH" || w == "UPON") {
                    break;
                }
                if matches!(toks[i].kind, CTokKind::Comma | CTokKind::Dot) {
                    i += 1;
                    continue;
                }
                let e = cobol_atom_to_expr(&toks[i], &loc);
                args.push(e);
                i += 1;
            }
            let print_args = if args.len() <= 1 {
                args
            } else {
                let mut it = args.into_iter();
                let first = it.next().unwrap();
                let joined = it.fold(first, |acc, item| {
                    LangExpr::Binary(BinaryOp::Add, Box::new(acc), Box::new(item))
                });
                vec![joined]
            };
            Ok(vec![LangStmt::Expr(LangExpr::Print {
                is_stderr: false,
                args: print_args,
            })])
        }
        "MOVE" => {
            *idx += 1;
            if let Some(to_pos) = toks
                .iter()
                .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "TO"))
            {
                let val = parse_cobol_expr_slice(path, line_no, &toks[1..to_pos])?;
                let mut out = Vec::new();
                for t in &toks[to_pos + 1..] {
                    if let CTokKind::Word(w) = &t.kind {
                        out.push(LangStmt::Assign {
                            target: LangAssignTarget::Var(norm_cobol_ident(w)),
                            op: None,
                            value: val.clone(),
                            loc: loc.clone(),
                        });
                    }
                }
                return Ok(out);
            }
            Ok(Vec::new())
        }
        "COMPUTE" => {
            *idx += 1;
            if let Some(eq_pos) = toks.iter().position(|t| t.kind == CTokKind::Eq) {
                if let Some(CTokKind::Word(target)) = toks.get(1).map(|t| &t.kind) {
                    let val = parse_cobol_expr_slice(path, line_no, &toks[eq_pos + 1..])?;
                    return Ok(vec![LangStmt::Assign {
                        target: LangAssignTarget::Var(norm_cobol_ident(target)),
                        op: None,
                        value: val,
                        loc,
                    }]);
                }
            }
            Ok(Vec::new())
        }
        "ADD" => {
            *idx += 1;
            parse_cobol_arith_verb(path, line_no, &toks, BinaryOp::Add, "TO", false)
        }
        "SUBTRACT" => {
            *idx += 1;
            parse_cobol_arith_verb(path, line_no, &toks, BinaryOp::Sub, "FROM", true)
        }
        "MULTIPLY" => {
            *idx += 1;
            parse_cobol_arith_verb(path, line_no, &toks, BinaryOp::Mul, "BY", false)
        }
        "DIVIDE" => {
            *idx += 1;
            if toks.iter().any(|t| matches!(&t.kind, CTokKind::Word(w) if w == "BY")) {
                parse_cobol_arith_verb(path, line_no, &toks, BinaryOp::Div, "BY", false)
            } else {
                parse_cobol_arith_verb(path, line_no, &toks, BinaryOp::Div, "INTO", true)
            }
        }
        "IF" => parse_cobol_if(path, lines, idx, para_names),
        "EVALUATE" => parse_cobol_evaluate(path, lines, idx, para_names),
        "PERFORM" => parse_cobol_perform(path, lines, idx, para_names),
        _ => {
            *idx += 1;
            Ok(Vec::new())
        }
    }
}

fn parse_cobol_arith_verb(
    path: &Path,
    line_no: usize,
    toks: &[CTok],
    op: BinaryOp,
    prep: &str,
    flip_operands: bool,
) -> CompilerResult<Vec<LangStmt>> {
    let loc = SourceLoc::line_col(path, line_no, 1);
    let Some(prep_pos) = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == prep))
    else {
        return Ok(Vec::new());
    };
    let giving_pos = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "GIVING"));
    let rem_pos = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "REMAINDER"));

    let a = parse_cobol_expr_slice(path, line_no, &toks[1..prep_pos])?;
    let b_end = giving_pos.unwrap_or(toks.len());
    let b = parse_cobol_expr_slice(path, line_no, &toks[prep_pos + 1..b_end])?;

    let (lhs, rhs) = if flip_operands { (b.clone(), a.clone()) } else { (a.clone(), b.clone()) };

    let target_name = if let Some(gp) = giving_pos {
        match toks.get(gp + 1).map(|t| &t.kind) {
            Some(CTokKind::Word(w)) => norm_cobol_ident(w),
            _ => return Ok(Vec::new()),
        }
    } else {
        match toks.get(prep_pos + 1).map(|t| &t.kind) {
            Some(CTokKind::Word(w)) => norm_cobol_ident(w),
            _ => return Ok(Vec::new()),
        }
    };

    let mut out = vec![LangStmt::Assign {
        target: LangAssignTarget::Var(target_name),
        op: None,
        value: LangExpr::Binary(op, Box::new(lhs.clone()), Box::new(rhs.clone())),
        loc: loc.clone(),
    }];

    if let Some(rp) = rem_pos {
        if let Some(CTokKind::Word(rw)) = toks.get(rp + 1).map(|t| &t.kind) {
            out.push(LangStmt::Assign {
                target: LangAssignTarget::Var(norm_cobol_ident(rw)),
                op: None,
                value: LangExpr::Binary(BinaryOp::Rem, Box::new(lhs), Box::new(rhs)),
                loc,
            });
        }
    }
    Ok(out)
}

fn parse_cobol_if(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    para_names: &HashSet<String>,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref raw) = lines[*idx];
    let text = raw.trim().trim_end_matches('.').trim();
    let toks = lex_cobol_words(text, line_no);
    let cond_end = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "THEN"))
        .unwrap_or(toks.len());
    let cond = parse_cobol_cond(path, line_no, &toks[1..cond_end])?;
    *idx += 1;

    let mut then_body = Vec::new();
    let mut else_body = Vec::new();
    let mut in_else = false;

    while *idx < lines.len() {
        let t = lines[*idx].1.trim().trim_end_matches('.').trim();
        let up = t.to_ascii_uppercase();
        if up == "END-IF" {
            *idx += 1;
            break;
        }
        if up == "ELSE" {
            in_else = true;
            *idx += 1;
            continue;
        }
        let stmts = parse_cobol_stmt(path, lines, idx, para_names)?;
        if in_else {
            else_body.extend(stmts);
        } else {
            then_body.extend(stmts);
        }
    }

    Ok(vec![LangStmt::If {
        cond,
        then_body,
        else_body,
    }])
}

fn parse_cobol_evaluate(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    para_names: &HashSet<String>,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref raw) = lines[*idx];
    let text = raw.trim().trim_end_matches('.').trim();
    let toks = lex_cobol_words(text, line_no);
    let loc = SourceLoc::line_col(path, line_no, 1);
    let scrutinee = parse_cobol_expr_slice(path, line_no, &toks[1..])?;
    let tmp = format!("__eval_{line_no}");
    *idx += 1;

    let mut branches: Vec<(LangExpr, Vec<LangStmt>)> = Vec::new();
    let mut other_body = Vec::new();
    let mut cur_cond: Option<LangExpr> = None;
    let mut cur_body = Vec::new();
    let mut in_other = false;

    while *idx < lines.len() {
        let (ln, ref r) = lines[*idx];
        let t = r.trim().trim_end_matches('.').trim();
        let up = t.to_ascii_uppercase();
        if up == "END-EVALUATE" {
            *idx += 1;
            break;
        }
        if up.starts_with("WHEN ") {
            if in_other {
                other_body = std::mem::take(&mut cur_body);
            } else if let Some(c) = cur_cond.take() {
                branches.push((c, std::mem::take(&mut cur_body)));
            }
            let after = t[5..].trim();
            if after.eq_ignore_ascii_case("OTHER") {
                in_other = true;
            } else {
                in_other = false;
                let wt = lex_cobol_words(after, ln);
                let val = parse_cobol_expr_slice(path, ln, &wt)?;
                cur_cond = Some(LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(LangExpr::Ident(tmp.clone(), loc.clone())),
                    Box::new(val),
                ));
            }
            *idx += 1;
            continue;
        }
        cur_body.extend(parse_cobol_stmt(path, lines, idx, para_names)?);
    }
    if in_other {
        other_body = cur_body;
    } else if let Some(c) = cur_cond {
        branches.push((c, cur_body));
    }

    let mut acc = other_body;
    for (c, b) in branches.into_iter().rev() {
        acc = vec![LangStmt::If {
            cond: c,
            then_body: b,
            else_body: acc,
        }];
    }
    let mut out = vec![LangStmt::Var {
        name: tmp,
        ty: None,
        init: scrutinee,
        loc,
    }];
    out.extend(acc);
    Ok(out)
}

fn parse_cobol_perform(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    para_names: &HashSet<String>,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref raw) = lines[*idx];
    let text = raw.trim().trim_end_matches('.').trim();
    let loc = SourceLoc::line_col(path, line_no, 1);
    let toks = lex_cobol_words(text, line_no);
    *idx += 1;

    // `PERFORM VARYING var FROM start BY step UNTIL cond` (inline ... END-PERFORM)
    if let Some(var_pos) = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "VARYING"))
    {
        let from_pos = toks.iter().position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "FROM"));
        let by_pos = toks.iter().position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "BY"));
        let until_pos = toks.iter().position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "UNTIL"));
        if let (Some(fp), Some(bp), Some(up)) = (from_pos, by_pos, until_pos) {
            let var = match toks.get(var_pos + 1).map(|t| &t.kind) {
                Some(CTokKind::Word(w)) => norm_cobol_ident(w),
                _ => "i".to_string(),
            };
            let start = parse_cobol_expr_slice(path, line_no, &toks[fp + 1..bp])?;
            let step = parse_cobol_expr_slice(path, line_no, &toks[bp + 1..up])?;
            let until_cond = parse_cobol_cond(path, line_no, &toks[up + 1..])?;

            let mut body = Vec::new();
            // Check if a paragraph name was given before `VARYING`: `PERFORM PARA VARYING ...`
            if var_pos > 1 {
                if let CTokKind::Word(pname) = &toks[1].kind {
                    let pn = norm_cobol_ident(pname);
                    if para_names.contains(&pn) {
                        body.push(LangStmt::Expr(LangExpr::Call {
                            callee: pn,
                            args: Vec::new(),
                            loc: loc.clone(),
                        }));
                    }
                }
            } else {
                while *idx < lines.len() {
                    let t = lines[*idx].1.trim().trim_end_matches('.').trim();
                    if t.eq_ignore_ascii_case("END-PERFORM") {
                        *idx += 1;
                        break;
                    }
                    body.extend(parse_cobol_stmt(path, lines, idx, para_names)?);
                }
            }

            return Ok(vec![LangStmt::ForC {
                init: Some(Box::new(LangStmt::Assign {
                    target: LangAssignTarget::Var(var.clone()),
                    op: None,
                    value: start,
                    loc: loc.clone(),
                })),
                cond: Some(LangExpr::Unary(UnaryOp::Not, Box::new(until_cond))),
                update: Some(Box::new(LangStmt::Assign {
                    target: LangAssignTarget::Var(var),
                    op: Some(BinaryOp::Add),
                    value: step,
                    loc,
                })),
                body,
            }]);
        }
    }

    // `PERFORM UNTIL cond ... END-PERFORM`
    if let Some(up) = toks
        .iter()
        .position(|t| matches!(&t.kind, CTokKind::Word(w) if w == "UNTIL"))
    {
        let until_cond = parse_cobol_cond(path, line_no, &toks[up + 1..])?;
        let mut body = Vec::new();
        if up > 1 {
            if let CTokKind::Word(pname) = &toks[1].kind {
                body.push(LangStmt::Expr(LangExpr::Call {
                    callee: norm_cobol_ident(pname),
                    args: Vec::new(),
                    loc,
                }));
            }
        } else {
            while *idx < lines.len() {
                let t = lines[*idx].1.trim().trim_end_matches('.').trim();
                if t.eq_ignore_ascii_case("END-PERFORM") {
                    *idx += 1;
                    break;
                }
                body.extend(parse_cobol_stmt(path, lines, idx, para_names)?);
            }
        }
        return Ok(vec![LangStmt::While {
            cond: LangExpr::Unary(UnaryOp::Not, Box::new(until_cond)),
            body,
        }]);
    }

    // `PERFORM PARA-NAME [N TIMES]`
    if toks.len() >= 2 {
        if let CTokKind::Word(pname) = &toks[1].kind {
            let pn = norm_cobol_ident(pname);
            let call = LangStmt::Expr(LangExpr::Call {
                callee: pn,
                args: Vec::new(),
                loc: loc.clone(),
            });
            if toks.len() >= 4
                && matches!(&toks[3].kind, CTokKind::Word(w) if w == "TIMES")
            {
                let count = cobol_atom_to_expr(&toks[2], &loc);
                return Ok(vec![LangStmt::ForRange {
                    var: format!("__times_{line_no}"),
                    start: LangExpr::Int64(1),
                    end: count,
                    inclusive: true,
                    step: None,
                    body: vec![call],
                }]);
            }
            return Ok(vec![call]);
        }
    }

    Ok(Vec::new())
}

// ============================================================================
// COBOL Condition & Arithmetic Expression Parsers
// ============================================================================

fn parse_cobol_cond(path: &Path, line_no: usize, toks: &[CTok]) -> CompilerResult<LangExpr> {
    // Split on top-level `OR` then `AND`
    if let Some(pos) = find_top_word(toks, "OR") {
        let l = parse_cobol_cond(path, line_no, &toks[..pos])?;
        let r = parse_cobol_cond(path, line_no, &toks[pos + 1..])?;
        return Ok(LangExpr::Logical(LogicalOp::Or, Box::new(l), Box::new(r)));
    }
    if let Some(pos) = find_top_word(toks, "AND") {
        let l = parse_cobol_cond(path, line_no, &toks[..pos])?;
        let r = parse_cobol_cond(path, line_no, &toks[pos + 1..])?;
        return Ok(LangExpr::Logical(LogicalOp::And, Box::new(l), Box::new(r)));
    }
    if matches!(toks.first().map(|t| &t.kind), Some(CTokKind::Word(w)) if w == "NOT") {
        let inner = parse_cobol_cond(path, line_no, &toks[1..])?;
        return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(inner)));
    }

    // Find comparison operator
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < toks.len() {
        match &toks[i].kind {
            CTokKind::LParen => depth += 1,
            CTokKind::RParen => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                // `NOT =` / `NOT EQUAL [TO]`
                if matches!(&toks[i].kind, CTokKind::Word(w) if w == "NOT") && i + 1 < toks.len() {
                    if toks[i + 1].kind == CTokKind::Eq {
                        let l = parse_cobol_expr_slice(path, line_no, &toks[..i])?;
                        let r = parse_cobol_expr_slice(path, line_no, &toks[i + 2..])?;
                        return Ok(LangExpr::Binary(BinaryOp::Neq, Box::new(l), Box::new(r)));
                    }
                    if matches!(&toks[i + 1].kind, CTokKind::Word(w) if w == "EQUAL") {
                        let skip = if matches!(toks.get(i + 2).map(|t| &t.kind), Some(CTokKind::Word(w)) if w == "TO") { 3 } else { 2 };
                        let l = parse_cobol_expr_slice(path, line_no, &toks[..i])?;
                        let r = parse_cobol_expr_slice(path, line_no, &toks[i + skip..])?;
                        return Ok(LangExpr::Binary(BinaryOp::Neq, Box::new(l), Box::new(r)));
                    }
                }
                let cmp = match &toks[i].kind {
                    CTokKind::Eq => Some((BinaryOp::Eq, 1)),
                    CTokKind::Lt => Some((BinaryOp::Lt, 1)),
                    CTokKind::Le => Some((BinaryOp::Le, 1)),
                    CTokKind::Gt => Some((BinaryOp::Gt, 1)),
                    CTokKind::Ge => Some((BinaryOp::Ge, 1)),
                    CTokKind::Word(w) if w == "EQUAL" => {
                        let skip = if matches!(toks.get(i + 1).map(|t| &t.kind), Some(CTokKind::Word(x)) if x == "TO") { 2 } else { 1 };
                        Some((BinaryOp::Eq, skip))
                    }
                    CTokKind::Word(w) if w == "GREATER" => {
                        let skip = if matches!(toks.get(i + 1).map(|t| &t.kind), Some(CTokKind::Word(x)) if x == "THAN") { 2 } else { 1 };
                        Some((BinaryOp::Gt, skip))
                    }
                    CTokKind::Word(w) if w == "LESS" => {
                        let skip = if matches!(toks.get(i + 1).map(|t| &t.kind), Some(CTokKind::Word(x)) if x == "THAN") { 2 } else { 1 };
                        Some((BinaryOp::Lt, skip))
                    }
                    _ => None,
                };
                if let Some((op, skip)) = cmp {
                    let l = parse_cobol_expr_slice(path, line_no, &toks[..i])?;
                    let r = parse_cobol_expr_slice(path, line_no, &toks[i + skip..])?;
                    return Ok(LangExpr::Binary(op, Box::new(l), Box::new(r)));
                }
            }
            _ => {}
        }
        i += 1;
    }

    parse_cobol_expr_slice(path, line_no, toks)
}

fn find_top_word(toks: &[CTok], kw: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        match &t.kind {
            CTokKind::LParen => depth += 1,
            CTokKind::RParen => depth = depth.saturating_sub(1),
            CTokKind::Word(w) if depth == 0 && w == kw => return Some(i),
            _ => {}
        }
    }
    None
}

struct CExprParser<'a> {
    path: &'a Path,
    line: usize,
    toks: &'a [CTok],
    pos: usize,
}

fn parse_cobol_expr_slice(path: &Path, line: usize, toks: &[CTok]) -> CompilerResult<LangExpr> {
    let mut p = CExprParser { path, line, toks, pos: 0 };
    p.parse_add()
}

impl<'a> CExprParser<'a> {
    fn peek(&self) -> &CTokKind {
        self.toks.get(self.pos).map(|t| &t.kind).unwrap_or(&CTokKind::Eof)
    }
    fn bump(&mut self) -> CTokKind {
        let k = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        k
    }
    fn loc(&self) -> SourceLoc {
        SourceLoc::line_col(self.path, self.line, 1)
    }

    fn parse_add(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            CTokKind::Plus => Some(BinaryOp::Add),
            CTokKind::Minus => Some(BinaryOp::Sub),
            _ => None,
        } {
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_pow()?;
        while let Some(op) = match self.peek() {
            CTokKind::Star => Some(BinaryOp::Mul),
            CTokKind::Slash => Some(BinaryOp::Div),
            _ => None,
        } {
            self.bump();
            let rhs = self.parse_pow()?;
            lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self) -> CompilerResult<LangExpr> {
        let lhs = self.parse_primary()?;
        if *self.peek() == CTokKind::StarStar {
            self.bump();
            let rhs = self.parse_pow()?;
            return Ok(LangExpr::MathBinary(MathBinaryOp::Pow, Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.bump() {
            CTokKind::Int(n) => Ok(LangExpr::Int64(n)),
            CTokKind::Float(f) => Ok(LangExpr::Num(f)),
            CTokKind::Str(s) => Ok(LangExpr::Str(s)),
            CTokKind::Minus => {
                let e = self.parse_primary()?;
                Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)))
            }
            CTokKind::LParen => {
                let e = self.parse_add()?;
                if *self.peek() == CTokKind::RParen {
                    self.bump();
                }
                Ok(e)
            }
            CTokKind::Word(w) if w == "FUNCTION" => {
                let fname = match self.bump() {
                    CTokKind::Word(f) => f,
                    _ => String::new(),
                };
                let mut args = Vec::new();
                if *self.peek() == CTokKind::LParen {
                    self.bump();
                    while !matches!(self.peek(), CTokKind::RParen | CTokKind::Eof) {
                        args.push(self.parse_add()?);
                        if *self.peek() == CTokKind::Comma {
                            self.bump();
                        }
                    }
                    if *self.peek() == CTokKind::RParen {
                        self.bump();
                    }
                }
                match fname.as_str() {
                    "SQRT" if !args.is_empty() => Ok(LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0)))),
                    "ABS" if !args.is_empty() => Ok(LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.remove(0)))),
                    "MOD" | "REM" if args.len() >= 2 => Ok(LangExpr::Binary(BinaryOp::Rem, Box::new(args[0].clone()), Box::new(args[1].clone()))),
                    "MAX" if args.len() >= 2 => Ok(LangExpr::MathBinary(MathBinaryOp::Max, Box::new(args[0].clone()), Box::new(args[1].clone()))),
                    "MIN" if args.len() >= 2 => Ok(LangExpr::MathBinary(MathBinaryOp::Min, Box::new(args[0].clone()), Box::new(args[1].clone()))),
                    "GETENV" | "SOLID_ENV" if !args.is_empty() => Ok(LangExpr::Call {
                        callee: "getenv".to_string(),
                        args: vec![args.remove(0)],
                        loc,
                    }),
                    other => Ok(LangExpr::Call {
                        callee: norm_cobol_ident(other),
                        args,
                        loc,
                    }),
                }
            }
            CTokKind::Word(w) if matches!(w.as_str(), "ZERO" | "ZEROS" | "ZEROES") => Ok(LangExpr::Int64(0)),
            CTokKind::Word(w) if matches!(w.as_str(), "SPACE" | "SPACES") => Ok(LangExpr::Str(" ".to_string())),
            CTokKind::Word(w) => Ok(LangExpr::Ident(norm_cobol_ident(&w), loc)),
            _ => Ok(LangExpr::Int64(0)),
        }
    }
}

fn cobol_atom_to_expr(tok: &CTok, loc: &SourceLoc) -> LangExpr {
    match &tok.kind {
        CTokKind::Int(n) => LangExpr::Int64(*n),
        CTokKind::Float(f) => LangExpr::Num(*f),
        CTokKind::Str(s) => LangExpr::Str(s.clone()),
        CTokKind::Word(w) if matches!(w.as_str(), "ZERO" | "ZEROS" | "ZEROES") => LangExpr::Int64(0),
        CTokKind::Word(w) if matches!(w.as_str(), "SPACE" | "SPACES") => LangExpr::Str(" ".to_string()),
        CTokKind::Word(w) => LangExpr::Ident(norm_cobol_ident(w), loc.clone()),
        _ => LangExpr::Str(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_cobol_program_with_perform_varying_and_compute() {
        let src = r#"
       IDENTIFICATION DIVISION.
       PROGRAM-ID. PAYROLL-DEMO.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-I        PIC 9(4) VALUE 0.
       01 WS-TOTAL    PIC 9(8) VALUE 0.
       01 WS-BONUS    PIC 9(6)V9(2) VALUE 25.50.
       PROCEDURE DIVISION.
       MAIN-PARA.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 10
               ADD WS-I TO WS-TOTAL
           END-PERFORM.
           COMPUTE WS-BONUS = WS-TOTAL * 2 + WS-BONUS.
           DISPLAY "COBOL TOTAL = " WS-TOTAL " BONUS = " WS-BONUS.
           STOP RUN.
"#;
        let ir = compile_cobol_source(src, "payroll").expect("cobol compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
