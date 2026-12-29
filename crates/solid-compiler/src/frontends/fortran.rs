//! Solid-focused Fortran 90/95/2003/2008 frontend (`solid build --fortran` / `solid run --fortran`).
//!
//! Packaging standard: Fortran Package Manager (`fpm.toml`), recursive `**/*.f90` / `*.f95` /
//! `*.f03` / `*.f08` / `*.f` / `*.for` discovery, and sibling `solid.toml`.
//!
//! Supported Fortran idioms:
//! - Case-insensitive keywords and identifiers, `!` comments, `&` line continuation, `;` separators
//! - `program ... end program`, `module ... contains ... end module`
//! - `function` (with optional `result(...)`, `recursive`, `pure`) & `subroutine` (`call`)
//! - Derived types (`type :: Point ... end type`), constructors `Point(x, y)`, and `%` field access
//! - `integer`, `real`, `double precision`, `logical`, `character`, `dimension(...)`, `parameter`
//! - 1-based Fortran array indexing for declared arrays, `[a, b, c]` and `(/ a, b, c /)` literals
//! - `if (...) then / else if / else / end if`, single-line `if (...) stmt`, `select case`
//! - `do i = a, b [, step]`, `do while (...)`, infinite `do`, `exit`, `cycle`, `return`, `stop`
//! - `print *, ...`, `write(*, *) ...`, `//` string concatenation, `**` power, `.and.`/`.or.`/`.not.`
//! - Standard math/array/string intrinsics (`sqrt`, `abs`, `sin`, `cos`, `mod`, `min`, `max`, `size`, `len`, `trim`, etc.)

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct FortranFrontend;

const FORTRAN_EXTS: &[&str] = &["f90", "f95", "f03", "f08", "f", "for"];

impl LanguageFrontend for FortranFrontend {
    fn language(&self) -> Language {
        Language::Fortran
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

        // Native Fortran Package Manager manifest (`fpm.toml`)
        let mut fpm_name: Option<String> = None;
        let fpm_path = project_root.join("fpm.toml");
        if fpm_path.is_file() {
            watched_files.push(fpm_path.clone());
            if let Ok(raw) = std::fs::read_to_string(&fpm_path) {
                if let Ok(val) = raw.parse::<toml::Value>() {
                    if let Some(n) = val.get("name").and_then(|v| v.as_str()) {
                        if !n.trim().is_empty() {
                            fpm_name = Some(n.trim().to_string());
                        }
                    }
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(fpm_name)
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
            .unwrap_or_else(|| "fortran-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut src_files = Vec::new();
        if abs.is_file() {
            let ext = abs
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if FORTRAN_EXTS.contains(&ext.as_str()) {
                src_files.push(abs);
            }
        } else {
            collect_files_by_ext(&project_root, FORTRAN_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Fortran source files (.f90/.f95/.f03/.f08/.f/.for) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_fortran_files(&loaded)?;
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

pub fn compile_fortran_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.f90")), source.to_string())];
    let module = parse_fortran_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// Logical Line Preprocessing (Comments, `&` Continuations, `;` Splitting)
// ============================================================================

fn strip_fortran_comment(line: &str) -> String {
    let mut out = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in line.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
        } else if ch == '!' && !in_single && !in_double {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

fn split_semicolons(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in line.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if ch == ';' && !in_single && !in_double {
            let t = cur.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn preprocess_fortran_lines(src: &str) -> Vec<(usize, String)> {
    let mut merged: Vec<(usize, String)> = Vec::new();
    let mut acc = String::new();
    let mut acc_line = 0usize;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_fortran_comment(raw_line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        let continuation_body = if !acc.is_empty() {
            trimmed.strip_prefix('&').unwrap_or(trimmed).trim()
        } else {
            trimmed
        };
        if acc.is_empty() {
            acc_line = line_no;
        }
        if let Some(without_amp) = continuation_body.strip_suffix('&') {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(without_amp.trim_end());
        } else {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(continuation_body);
            for part in split_semicolons(&acc) {
                merged.push((acc_line, part));
            }
            acc.clear();
        }
    }
    if !acc.is_empty() {
        for part in split_semicolons(&acc) {
            merged.push((acc_line, part));
        }
    }
    merged
}

// ============================================================================
// Fortran Lexer (Case-Insensitive Identifiers, Dotted Operators, `**`, `//`)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum FTokKind {
    Ident(String), // always lowercase
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    ArrayOpen,  // (/
    ArrayClose, // /)
    Comma,
    Colon,
    ColonColon,
    Percent,
    Plus,
    Minus,
    Star,
    StarStar,
    Slash,
    SlashSlash,
    Eq,
    EqEq,
    SlashEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
    Not,
    Eof,
}

#[derive(Debug, Clone)]
struct FTok {
    kind: FTokKind,
    col: usize,
}

fn lex_fortran_expr(src: &str) -> Vec<FTok> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut toks = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            i += 1;
            continue;
        }
        let col = i + 1;

        // String literal `'...'` or `"..."` (doubled quotes escape themselves in Fortran)
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        s.push(quote as char);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                s.push(bytes[i] as char);
                i += 1;
            }
            toks.push(FTok {
                kind: FTokKind::Str(s),
                col,
            });
            continue;
        }

        // Dotted operators & logical literals: `.true.`, `.false.`, `.and.`, `.or.`, `.not.`, `.eq.`, etc.
        if b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' {
                let word = src[start + 1..i].to_ascii_lowercase();
                i += 1;
                let kind = match word.as_str() {
                    "true" => FTokKind::Bool(true),
                    "false" => FTokKind::Bool(false),
                    "and" => FTokKind::And,
                    "or" => FTokKind::Or,
                    "not" => FTokKind::Not,
                    "eq" | "eqv" => FTokKind::EqEq,
                    "ne" | "neqv" => FTokKind::SlashEq,
                    "lt" => FTokKind::Lt,
                    "le" => FTokKind::LtEq,
                    "gt" => FTokKind::Gt,
                    "ge" => FTokKind::GtEq,
                    other => FTokKind::Ident(other.to_string()),
                };
                toks.push(FTok { kind, col });
                continue;
            } else {
                i = start;
            }
        }

        // Numeric literal: integer or float (including Fortran `1.5d0`, `2.0e-3`, kind suffix `_8` / `_dp`)
        if b.is_ascii_digit() || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let start = i;
            let mut is_float = b == b'.';
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len()
                && bytes[i] == b'.'
                && !(i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic())
            {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_end_before_exp = i;
            if i < bytes.len() && matches!(bytes[i], b'e' | b'E' | b'd' | b'D') {
                is_float = true;
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw_num = src[start..i].replace(['d', 'D'], "e");
            // Optional Fortran kind suffix (`_8`, `_4`, `_dp`, `_real64`)
            if i < bytes.len() && bytes[i] == b'_' {
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            let _ = num_end_before_exp;
            if is_float {
                let v = raw_num.parse::<f64>().unwrap_or(0.0);
                toks.push(FTok {
                    kind: FTokKind::Float(v),
                    col,
                });
            } else {
                let v = raw_num.parse::<i64>().unwrap_or(0);
                toks.push(FTok {
                    kind: FTokKind::Int(v),
                    col,
                });
            }
            continue;
        }

        // Identifiers (case-insensitive -> lowercase)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = src[start..i].to_ascii_lowercase();
            toks.push(FTok {
                kind: FTokKind::Ident(ident),
                col,
            });
            continue;
        }

        // Two-char punctuation
        if i + 1 < bytes.len() {
            let two = &bytes[i..i + 2];
            let matched = match two {
                b"**" => Some(FTokKind::StarStar),
                b"//" => Some(FTokKind::SlashSlash),
                b"==" => Some(FTokKind::EqEq),
                b"/=" => Some(FTokKind::SlashEq),
                b"<=" => Some(FTokKind::LtEq),
                b">=" => Some(FTokKind::GtEq),
                b"::" => Some(FTokKind::ColonColon),
                b"(/" => Some(FTokKind::ArrayOpen),
                b"/)" => Some(FTokKind::ArrayClose),
                _ => None,
            };
            if let Some(kind) = matched {
                toks.push(FTok { kind, col });
                i += 2;
                continue;
            }
        }

        // Single-char punctuation
        let kind = match b {
            b'(' => Some(FTokKind::LParen),
            b')' => Some(FTokKind::RParen),
            b'[' => Some(FTokKind::LBracket),
            b']' => Some(FTokKind::RBracket),
            b',' => Some(FTokKind::Comma),
            b':' => Some(FTokKind::Colon),
            b'%' => Some(FTokKind::Percent),
            b'+' => Some(FTokKind::Plus),
            b'-' => Some(FTokKind::Minus),
            b'*' => Some(FTokKind::Star),
            b'/' => Some(FTokKind::Slash),
            b'=' => Some(FTokKind::Eq),
            b'<' => Some(FTokKind::Lt),
            b'>' => Some(FTokKind::Gt),
            _ => None,
        };
        if let Some(k) = kind {
            toks.push(FTok { kind: k, col });
        }
        i += 1;
    }

    toks.push(FTok {
        kind: FTokKind::Eof,
        col: bytes.len() + 1,
    });
    toks
}

// ============================================================================
// Top-Level File / Module / Program / Procedure Parsing
// ============================================================================

#[derive(Default)]
struct FortranCtx {
    struct_names: HashSet<String>,
    array_vars: HashSet<String>,
    return_var: Option<String>,
}

fn parse_fortran_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();
    let mut struct_names = HashSet::new();

    // Pass 1: discover derived type names across all files
    let preprocessed: Vec<(&Path, Vec<(usize, String)>)> = files
        .iter()
        .map(|(p, s)| (p.as_path(), preprocess_fortran_lines(s)))
        .collect();

    for (_, lines) in &preprocessed {
        for (_, text) in lines {
            if let Some(tname) = parse_type_header(text) {
                struct_names.insert(tname);
            }
        }
    }

    // Pass 2: parse modules, programs, derived types, functions, and subroutines
    for (path, lines) in &preprocessed {
        let mut idx = 0usize;
        while idx < lines.len() {
            let text = &lines[idx].1;
            let low = text.to_ascii_lowercase();
            let first = low.split_whitespace().next().unwrap_or("");

            if first == "module" && !low.starts_with("module procedure") {
                parse_fortran_module(path, lines, &mut idx, &struct_names, &mut module, &mut seen_fns)?;
                continue;
            }
            if first == "program" {
                let main_fn = parse_fortran_program(
                    path,
                    lines,
                    &mut idx,
                    &struct_names,
                    &mut module,
                    &mut seen_fns,
                )?;
                if seen_fns.insert(main_fn.name.clone()) {
                    module.functions.push(main_fn);
                }
                continue;
            }
            if parse_type_header(text).is_some() {
                let st = parse_fortran_type(path, lines, &mut idx)?;
                module.structs.push(st);
                continue;
            }
            if is_proc_header(&low) {
                let f = parse_fortran_proc(path, lines, &mut idx, &struct_names)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            idx += 1;
        }
    }

    Ok(module)
}

fn parse_type_header(text: &str) -> Option<String> {
    let low = text.to_ascii_lowercase();
    if !low.starts_with("type") {
        return None;
    }
    let after = low.strip_prefix("type")?;
    // Exclude variable declarations like `type(point) :: p`
    if after.trim_start().starts_with('(') {
        return None;
    }
    if !after.is_empty() && !after.starts_with(char::is_whitespace) && !after.starts_with(':') && !after.starts_with(',') {
        return None;
    }
    let rhs = if let Some((_, r)) = text.split_once("::") {
        r.trim()
    } else {
        text[4..].trim()
    };
    let name = rhs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn is_end_keyword(low: &str, kind: &str) -> bool {
    let trimmed = low.trim();
    if trimmed == "end" {
        return true;
    }
    let joined = format!("end{kind}");
    if trimmed == joined || trimmed.starts_with(&format!("{joined} ")) {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("end ") {
        let rest = rest.trim_start();
        if rest == kind || rest.starts_with(&format!("{kind} ")) {
            return true;
        }
    }
    false
}

fn is_proc_header(low: &str) -> bool {
    // Strip leading Fortran prefix specifiers: recursive, pure, elemental, or return type
    let mut rest = low.trim();
    loop {
        if let Some(r) = strip_leading_word(rest, "recursive")
            .or_else(|| strip_leading_word(rest, "pure"))
            .or_else(|| strip_leading_word(rest, "elemental"))
            .or_else(|| strip_leading_word(rest, "impure"))
        {
            rest = r;
            continue;
        }
        break;
    }
    if rest.starts_with("subroutine ") || rest.starts_with("function ") {
        return true;
    }
    // Typed function header: e.g. `integer function fib(n)` or `real(8) function norm(x)` or `double precision function f(x)`
    if let Some((_, after)) = split_fortran_type_prefix(rest) {
        let a = after.trim_start();
        if a.starts_with("function ") {
            return true;
        }
    }
    false
}

fn strip_leading_word<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(word)?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn parse_fortran_module(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    struct_names: &HashSet<String>,
    module: &mut LangModule,
    seen_fns: &mut HashSet<String>,
) -> CompilerResult<()> {
    *idx += 1; // skip `module <name>`
    let mut in_contains = false;
    let mut ctx = FortranCtx {
        struct_names: struct_names.clone(),
        ..Default::default()
    };

    while *idx < lines.len() {
        let (line_no, ref text) = lines[*idx];
        let low = text.to_ascii_lowercase();
        if is_end_keyword(&low, "module") {
            *idx += 1;
            break;
        }
        if low.trim() == "contains" {
            in_contains = true;
            *idx += 1;
            continue;
        }
        if !in_contains {
            if parse_type_header(text).is_some() {
                let st = parse_fortran_type(path, lines, idx)?;
                module.structs.push(st);
                continue;
            }
            if low.starts_with("interface") {
                *idx += 1;
                while *idx < lines.len() && !is_end_keyword(&lines[*idx].1.to_ascii_lowercase(), "interface") {
                    *idx += 1;
                }
                if *idx < lines.len() {
                    *idx += 1;
                }
                continue;
            }
            if let Some(decls) = try_parse_decl_line(path, line_no, text, &mut ctx)? {
                for d in decls {
                    if let Some(init) = d.init {
                        module.globals.push(LangGlobal {
                            name: d.name,
                            ty: Some(d.ty),
                            mutable: !d.is_parameter,
                            init,
                        });
                    }
                }
                *idx += 1;
                continue;
            }
            *idx += 1;
        } else {
            if is_proc_header(&low) {
                let f = parse_fortran_proc(path, lines, idx, struct_names)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            *idx += 1;
        }
    }
    Ok(())
}

fn parse_fortran_type(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
) -> CompilerResult<LangStruct> {
    let name = parse_type_header(&lines[*idx].1).unwrap_or_else(|| "record".to_string());
    *idx += 1;
    let mut fields = Vec::new();
    let mut dummy_ctx = FortranCtx::default();

    while *idx < lines.len() {
        let (line_no, ref text) = lines[*idx];
        let low = text.to_ascii_lowercase();
        if is_end_keyword(&low, "type") {
            *idx += 1;
            break;
        }
        if let Some(decls) = try_parse_decl_line(path, line_no, text, &mut dummy_ctx)? {
            for d in decls {
                fields.push((d.name, d.ty));
            }
        }
        *idx += 1;
    }

    Ok(LangStruct {
        name,
        fields,
        methods: Vec::new(),
        constructor: None,
    })
}

fn parse_fortran_program(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    struct_names: &HashSet<String>,
    module: &mut LangModule,
    seen_fns: &mut HashSet<String>,
) -> CompilerResult<LangFunc> {
    let start_line = lines[*idx].0;
    *idx += 1; // skip `program <name>`

    let mut ctx = FortranCtx {
        struct_names: struct_names.clone(),
        ..Default::default()
    };
    let mut body = Vec::new();

    while *idx < lines.len() {
        let (line_no, ref text) = lines[*idx];
        let low = text.to_ascii_lowercase();
        if is_end_keyword(&low, "program") {
            *idx += 1;
            break;
        }
        if low.trim() == "contains" {
            *idx += 1;
            while *idx < lines.len() {
                let inner_low = lines[*idx].1.to_ascii_lowercase();
                if is_end_keyword(&inner_low, "program") {
                    *idx += 1;
                    break;
                }
                if is_proc_header(&inner_low) {
                    let f = parse_fortran_proc(path, lines, idx, struct_names)?;
                    if seen_fns.insert(f.name.clone()) {
                        module.functions.push(f);
                    }
                    continue;
                }
                *idx += 1;
            }
            break;
        }
        if parse_type_header(text).is_some() {
            let st = parse_fortran_type(path, lines, idx)?;
            ctx.struct_names.insert(st.name.clone());
            module.structs.push(st);
            continue;
        }
        if is_ignored_spec_line(&low) {
            *idx += 1;
            continue;
        }
        if let Some(decls) = try_parse_decl_line(path, line_no, text, &mut ctx)? {
            for d in decls {
                let init = d.init.unwrap_or_else(|| default_fortran_expr(&d.ty, d.array_len));
                body.push(LangStmt::Var {
                    name: d.name,
                    ty: Some(d.ty),
                    init,
                    loc: SourceLoc::line_col(path, line_no, 1),
                });
            }
            *idx += 1;
            continue;
        }
        let stmts = parse_fortran_stmt(path, lines, idx, &mut ctx)?;
        body.extend(stmts);
    }

    Ok(LangFunc {
        name: "main".to_string(),
        receiver: None,
        params: Vec::new(),
        ret: LangType::Void,
        body,
        exported: true,
        loc: SourceLoc::line_col(path, start_line, 1),
    })
}

fn parse_fortran_proc(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    struct_names: &HashSet<String>,
) -> CompilerResult<LangFunc> {
    let (start_line, ref header) = lines[*idx];
    let low = header.to_ascii_lowercase();

    let mut rest = low.trim();
    loop {
        if let Some(r) = strip_leading_word(rest, "recursive")
            .or_else(|| strip_leading_word(rest, "pure"))
            .or_else(|| strip_leading_word(rest, "elemental"))
            .or_else(|| strip_leading_word(rest, "impure"))
        {
            rest = r;
            continue;
        }
        break;
    }

    let mut header_ret_ty: Option<LangType> = None;
    let is_subroutine;
    let after_kw = if let Some(r) = strip_leading_word(rest, "subroutine") {
        is_subroutine = true;
        r
    } else if let Some(r) = strip_leading_word(rest, "function") {
        is_subroutine = false;
        r
    } else if let Some((ty, after_ty)) = split_fortran_type_prefix(rest) {
        header_ret_ty = Some(ty);
        is_subroutine = false;
        strip_leading_word(after_ty.trim_start(), "function").unwrap_or(after_ty.trim_start())
    } else {
        is_subroutine = false;
        rest
    };

    // Parse `name(p1, p2) [result(res)]`
    let (fname_raw, after_name) = match after_kw.find('(') {
        Some(pos) => (&after_kw[..pos], &after_kw[pos..]),
        None => (after_kw, ""),
    };
    let fname = fname_raw.trim().to_ascii_lowercase();

    let mut param_names: Vec<String> = Vec::new();
    let mut after_params = after_name;
    if after_name.starts_with('(') {
        if let Some(close) = find_matching_paren(after_name, 0) {
            let inner = &after_name[1..close];
            for p in inner.split(',') {
                let pt = p.trim().to_ascii_lowercase();
                if !pt.is_empty() {
                    param_names.push(pt);
                }
            }
            after_params = &after_name[close + 1..];
        }
    }

    let mut result_var = if is_subroutine {
        None
    } else {
        Some(fname.clone())
    };
    if let Some(rpos) = after_params.find("result") {
        let after_res = &after_params[rpos + "result".len()..].trim_start();
        if after_res.starts_with('(') {
            if let Some(close) = find_matching_paren(after_res, 0) {
                let rv = after_res[1..close].trim().to_ascii_lowercase();
                if !rv.is_empty() {
                    result_var = Some(rv);
                }
            }
        }
    }

    let end_kind = if is_subroutine { "subroutine" } else { "function" };
    *idx += 1;

    let mut ctx = FortranCtx {
        struct_names: struct_names.clone(),
        array_vars: HashSet::new(),
        return_var: result_var.clone(),
    };

    let param_set: HashSet<String> = param_names.iter().cloned().collect();
    let mut param_types: HashMap<String, LangType> = HashMap::new();
    let mut ret_ty = header_ret_ty.unwrap_or(if is_subroutine {
        LangType::Void
    } else {
        LangType::F64
    });
    let mut declared_result_var = false;
    let mut body = Vec::new();

    while *idx < lines.len() {
        let (line_no, ref text) = lines[*idx];
        let llow = text.to_ascii_lowercase();
        if is_end_keyword(&llow, end_kind) {
            *idx += 1;
            break;
        }
        if is_ignored_spec_line(&llow) {
            *idx += 1;
            continue;
        }
        if let Some(decls) = try_parse_decl_line(path, line_no, text, &mut ctx)? {
            for d in decls {
                if param_set.contains(&d.name) {
                    param_types.insert(d.name, d.ty);
                } else if result_var.as_deref() == Some(d.name.as_str()) {
                    ret_ty = d.ty.clone();
                    declared_result_var = true;
                    let init = d.init.unwrap_or_else(|| default_fortran_expr(&d.ty, d.array_len));
                    body.push(LangStmt::Var {
                        name: d.name,
                        ty: Some(d.ty),
                        init,
                        loc: SourceLoc::line_col(path, line_no, 1),
                    });
                } else {
                    let init = d.init.unwrap_or_else(|| default_fortran_expr(&d.ty, d.array_len));
                    body.push(LangStmt::Var {
                        name: d.name,
                        ty: Some(d.ty),
                        init,
                        loc: SourceLoc::line_col(path, line_no, 1),
                    });
                }
            }
            *idx += 1;
            continue;
        }
        let stmts = parse_fortran_stmt(path, lines, idx, &mut ctx)?;
        body.extend(stmts);
    }

    // For Fortran functions, ensure the return variable (`result(res)` or function name) is declared and returned!
    if let Some(ref rv) = result_var {
        if !declared_result_var {
            body.insert(
                0,
                LangStmt::Var {
                    name: rv.clone(),
                    ty: Some(ret_ty.clone()),
                    init: default_fortran_expr(&ret_ty, None),
                    loc: SourceLoc::line_col(path, start_line, 1),
                },
            );
        }
        body.push(LangStmt::Return(Some(LangExpr::Ident(
            rv.clone(),
            SourceLoc::line_col(path, start_line, 1),
        ))));
    }

    let params: Vec<(String, LangType)> = param_names
        .into_iter()
        .map(|p| {
            let ty = param_types.remove(&p).unwrap_or(LangType::F64);
            (p, ty)
        })
        .collect();

    Ok(LangFunc {
        name: fname,
        receiver: None,
        params,
        ret: ret_ty,
        body,
        exported: true,
        loc: SourceLoc::line_col(path, start_line, 1),
    })
}

fn is_ignored_spec_line(low: &str) -> bool {
    let t = low.trim();
    t == "implicit none"
        || t.starts_with("implicit ")
        || t.starts_with("use ")
        || t == "public"
        || t.starts_with("public ")
        || t.starts_with("public::")
        || t == "private"
        || t.starts_with("private ")
        || t.starts_with("private::")
        || t == "save"
        || t.starts_with("intent(")
}

// ============================================================================
// Type & Variable Declarations
// ============================================================================

struct FortranDecl {
    name: String,
    ty: LangType,
    is_parameter: bool,
    array_len: Option<usize>,
    init: Option<LangExpr>,
}

fn split_fortran_type_prefix(s: &str) -> Option<(LangType, &str)> {
    let low = s.to_ascii_lowercase();
    let trimmed = low.trim_start();
    let offset = s.len() - trimmed.len();
    let orig = &s[offset..];

    if let Some(rest) = strip_leading_word(trimmed, "double") {
        if let Some(r2) = strip_leading_word(rest, "precision") {
            let consumed = trimmed.len() - r2.len();
            return Some((LangType::F64, &orig[consumed..]));
        }
    }

    for (kw, base_ty) in [
        ("integer", LangType::I64),
        ("real", LangType::F64),
        ("logical", LangType::Bool),
        ("character", LangType::Str),
        ("type", LangType::Inferred),
    ] {
        if trimmed.starts_with(kw) {
            let after_kw = &trimmed[kw.len()..];
            if !after_kw.is_empty()
                && !after_kw.starts_with(char::is_whitespace)
                && !after_kw.starts_with('(')
                && !after_kw.starts_with('*')
                && !after_kw.starts_with(',')
                && !after_kw.starts_with(':')
            {
                continue;
            }
            let mut pos = kw.len();
            let orig_after = &orig[pos..];
            let ws_len = orig_after.len() - orig_after.trim_start().len();
            let peek = &orig_after[ws_len..];

            if kw == "type" {
                if !peek.starts_with('(') {
                    return None;
                }
                let close = find_matching_paren(peek, 0)?;
                let tname = peek[1..close].trim().to_ascii_lowercase();
                pos += ws_len + close + 1;
                return Some((LangType::Named(tname), &orig[pos..]));
            }

            if peek.starts_with('(') {
                let close = find_matching_paren(peek, 0)?;
                pos += ws_len + close + 1;
            } else if peek.starts_with('*') {
                // `real*8`, `integer*4`, `character*32`, `character*(*)`
                let after_star = &peek[1..];
                let extra = if after_star.starts_with('(') {
                    find_matching_paren(after_star, 0).map(|c| c + 1).unwrap_or(0)
                } else {
                    after_star
                        .bytes()
                        .take_while(|b| b.is_ascii_digit())
                        .count()
                };
                pos += ws_len + 1 + extra;
            }
            return Some((base_ty, &orig[pos..]));
        }
    }
    None
}

fn try_parse_decl_line(
    path: &Path,
    line_no: usize,
    text: &str,
    ctx: &mut FortranCtx,
) -> CompilerResult<Option<Vec<FortranDecl>>> {
    let Some((base_ty, rest)) = split_fortran_type_prefix(text) else {
        return Ok(None);
    };
    let rest_trim = rest.trim_start();
    // Exclude typed function header (`integer function f(x)`)
    if rest_trim.to_ascii_lowercase().starts_with("function ") {
        return Ok(None);
    }

    let (attr_part, rhs) = if let Some((attrs, vars)) = split_top_level_coloncolon(rest_trim) {
        (attrs.to_ascii_lowercase(), vars.trim())
    } else {
        (String::new(), rest_trim)
    };

    if rhs.is_empty() {
        return Ok(None);
    }

    let is_parameter = attr_part.contains("parameter");
    let attr_dim = extract_dimension_len(&attr_part);
    let attr_is_array = attr_dim.is_some() || attr_part.contains("dimension") || attr_part.contains("allocatable");

    let items = split_top_level_commas(rhs);
    let mut decls = Vec::new();
    for item in items {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (lhs, init_str) = split_top_level_assign(item);
        let lhs = lhs.trim();

        // Check per-variable array bounds: `a(5)` or `a(:)`
        let (vname, var_dim, var_is_array) = if let Some(lp) = lhs.find('(') {
            let name = lhs[..lp].trim().to_ascii_lowercase();
            let dim = find_matching_paren(lhs, lp).and_then(|rp| {
                lhs[lp + 1..rp].trim().parse::<usize>().ok()
            });
            (name, dim, true)
        } else {
            (lhs.to_ascii_lowercase(), None, false)
        };

        if vname.is_empty() || !vname.bytes().next().unwrap().is_ascii_alphabetic() {
            continue;
        }

        let is_array = attr_is_array || var_is_array;
        let array_len = var_dim.or(attr_dim);
        let ty = if is_array {
            ctx.array_vars.insert(vname.clone());
            LangType::Array(Box::new(base_ty.clone()))
        } else {
            base_ty.clone()
        };

        let init = match init_str {
            Some(expr_str) => Some(parse_fortran_expr(path, line_no, expr_str.trim(), ctx)?),
            None => None,
        };

        decls.push(FortranDecl {
            name: vname,
            ty,
            is_parameter,
            array_len,
            init,
        });
    }

    if decls.is_empty() {
        Ok(None)
    } else {
        Ok(Some(decls))
    }
}

fn extract_dimension_len(attr_low: &str) -> Option<usize> {
    let pos = attr_low.find("dimension")?;
    let after = attr_low[pos + "dimension".len()..].trim_start();
    if !after.starts_with('(') {
        return None;
    }
    let close = find_matching_paren(after, 0)?;
    let inner = after[1..close].trim();
    if let Some((_, hi)) = inner.split_once(':') {
        hi.trim().parse::<usize>().ok()
    } else {
        inner.parse::<usize>().ok()
    }
}

fn default_fortran_expr(ty: &LangType, array_len: Option<usize>) -> LangExpr {
    match ty {
        LangType::I64 => LangExpr::Int64(0),
        LangType::I32 => LangExpr::Int32(0),
        LangType::F64 => LangExpr::Num(0.0),
        LangType::Bool => LangExpr::Bool(false),
        LangType::Str => LangExpr::Str(String::new()),
        LangType::Array(inner) => {
            let n = array_len.unwrap_or(0).min(4096);
            let elems = (0..n).map(|_| default_fortran_expr(inner, None)).collect();
            LangExpr::ArrayLit(elems, Some((**inner).clone()))
        }
        _ => LangExpr::Int64(0),
    }
}

// ============================================================================
// Statements
// ============================================================================

fn parse_fortran_stmt(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    ctx: &mut FortranCtx,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref text) = lines[*idx];
    let text = text.trim();
    let low = text.to_ascii_lowercase();
    let loc = SourceLoc::line_col(path, line_no, 1);

    // `print *, e1, e2`
    if low.starts_with("print") && (low.len() == 5 || low[5..].starts_with(char::is_whitespace) || low[5..].starts_with('*')) {
        *idx += 1;
        let rest = text[5..].trim();
        let after_fmt = if let Some(r) = rest.strip_prefix('*') {
            r.trim().strip_prefix(',').unwrap_or(r).trim()
        } else if let Some((_, r)) = split_first_top_level_comma(rest) {
            r.trim()
        } else {
            rest
        };
        let args = parse_print_args(path, line_no, after_fmt, ctx)?;
        return Ok(vec![LangStmt::Expr(LangExpr::Print {
            is_stderr: false,
            args,
        })]);
    }

    // `write(*, *) e1, e2`
    if low.starts_with("write") && low[5..].trim_start().starts_with('(') {
        *idx += 1;
        let lp = text.find('(').unwrap();
        let after = if let Some(rp) = find_matching_paren(text, lp) {
            text[rp + 1..].trim()
        } else {
            ""
        };
        let args = parse_print_args(path, line_no, after, ctx)?;
        return Ok(vec![LangStmt::Expr(LangExpr::Print {
            is_stderr: false,
            args,
        })]);
    }

    // `if (...) then` block OR single-line `if (...) stmt`
    if low.starts_with("if") && low[2..].trim_start().starts_with('(') {
        return parse_fortran_if(path, lines, idx, ctx);
    }

    // `do while (...)` / `do i = a, b [, step]` / infinite `do`
    if low == "do" || low.starts_with("do ") {
        return parse_fortran_do(path, lines, idx, ctx);
    }

    // `select case (expr)`
    if low.starts_with("select case") {
        return parse_fortran_select_case(path, lines, idx, ctx);
    }

    // `call sub(args...)`
    if let Some(rest) = strip_leading_word(&low, "call") {
        let orig_rest = text[text.len() - rest.len()..].trim();
        *idx += 1;
        let call_expr = if orig_rest.contains('(') {
            parse_fortran_expr(path, line_no, orig_rest, ctx)?
        } else {
            LangExpr::Call {
                callee: orig_rest.to_ascii_lowercase(),
                args: Vec::new(),
                loc,
            }
        };
        return Ok(vec![LangStmt::Expr(call_expr)]);
    }

    if low == "exit" || low.starts_with("exit ") {
        *idx += 1;
        return Ok(vec![LangStmt::Break]);
    }
    if low == "cycle" || low.starts_with("cycle ") {
        *idx += 1;
        return Ok(vec![LangStmt::Continue]);
    }
    if low == "return" || low.starts_with("return ") {
        *idx += 1;
        let ret_expr = ctx
            .return_var
            .as_ref()
            .map(|rv| LangExpr::Ident(rv.clone(), loc.clone()));
        return Ok(vec![LangStmt::Return(ret_expr)]);
    }
    if low == "stop" || low.starts_with("stop ") {
        *idx += 1;
        return Ok(vec![LangStmt::Return(None)]);
    }
    if low == "continue" {
        *idx += 1;
        return Ok(Vec::new());
    }

    // Assignment: `lhs = rhs`
    *idx += 1;
    let (lhs_str, rhs_opt) = split_top_level_assign(text);
    if let Some(rhs_str) = rhs_opt {
        let rhs = parse_fortran_expr(path, line_no, rhs_str.trim(), ctx)?;
        let lhs_expr = parse_fortran_expr(path, line_no, lhs_str.trim(), ctx)?;
        let target = expr_to_assign_target(lhs_expr, loc.clone())?;
        return Ok(vec![LangStmt::Assign {
            target,
            op: None,
            value: rhs,
            loc,
        }]);
    }

    let expr = parse_fortran_expr(path, line_no, text, ctx)?;
    Ok(vec![LangStmt::Expr(expr)])
}

fn parse_print_args(
    path: &Path,
    line_no: usize,
    raw: &str,
    ctx: &FortranCtx,
) -> CompilerResult<Vec<LangExpr>> {
    if raw.trim().is_empty() {
        return Ok(vec![LangExpr::Str(String::new())]);
    }
    let mut args = Vec::new();
    for part in split_top_level_commas(raw) {
        let t = part.trim();
        if !t.is_empty() {
            args.push(parse_fortran_expr(path, line_no, t, ctx)?);
        }
    }
    Ok(args)
}

fn parse_fortran_if(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    ctx: &mut FortranCtx,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref text) = lines[*idx];
    let lp = text.find('(').ok_or_else(|| CompilerError::Parse {
        loc: SourceLoc::line_col(path, line_no, 1),
        message: "expected '(' after if".into(),
    })?;
    let rp = find_matching_paren(text, lp).ok_or_else(|| CompilerError::Parse {
        loc: SourceLoc::line_col(path, line_no, lp + 1),
        message: "unclosed '(' in if condition".into(),
    })?;
    let cond = parse_fortran_expr(path, line_no, text[lp + 1..rp].trim(), ctx)?;
    let trailing = text[rp + 1..].trim();
    let trailing_low = trailing.to_ascii_lowercase();

    // Single-line `if (cond) stmt`
    if trailing_low != "then" {
        *idx += 1;
        let synth = vec![(line_no, trailing.to_string())];
        let mut sidx = 0usize;
        let then_body = parse_fortran_stmt(path, &synth, &mut sidx, ctx)?;
        return Ok(vec![LangStmt::If {
            cond,
            then_body,
            else_body: Vec::new(),
        }]);
    }

    // Block `if (cond) then ... [else if (c) then ...] [else ...] end if`
    *idx += 1;
    let mut branches: Vec<(LangExpr, Vec<LangStmt>)> = Vec::new();
    let mut cur_cond = cond;
    let mut cur_body = Vec::new();
    let mut else_body = Vec::new();
    let mut in_else = false;

    while *idx < lines.len() {
        let (ln, ref t) = lines[*idx];
        let low = t.to_ascii_lowercase();
        if is_end_keyword(&low, "if") {
            *idx += 1;
            break;
        }
        if low.starts_with("else if") || low.starts_with("elseif") {
            branches.push((cur_cond, cur_body));
            cur_body = Vec::new();
            let elp = t.find('(').ok_or_else(|| CompilerError::Parse {
                loc: SourceLoc::line_col(path, ln, 1),
                message: "expected '(' after else if".into(),
            })?;
            let erp = find_matching_paren(t, elp).ok_or_else(|| CompilerError::Parse {
                loc: SourceLoc::line_col(path, ln, elp + 1),
                message: "unclosed '(' in else if".into(),
            })?;
            cur_cond = parse_fortran_expr(path, ln, t[elp + 1..erp].trim(), ctx)?;
            *idx += 1;
            continue;
        }
        if low.trim() == "else" {
            branches.push((cur_cond.clone(), cur_body));
            cur_body = Vec::new();
            in_else = true;
            *idx += 1;
            continue;
        }
        let stmts = parse_fortran_stmt(path, lines, idx, ctx)?;
        if in_else {
            else_body.extend(stmts);
        } else {
            cur_body.extend(stmts);
        }
    }
    if !in_else {
        branches.push((cur_cond, cur_body));
    }

    // Fold branches right-to-left into nested `LangStmt::If`
    let mut acc = else_body;
    for (c, b) in branches.into_iter().rev() {
        acc = vec![LangStmt::If {
            cond: c,
            then_body: b,
            else_body: acc,
        }];
    }
    Ok(acc)
}

fn parse_fortran_do(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    ctx: &mut FortranCtx,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref text) = lines[*idx];
    let after_do = text[2..].trim();
    let after_low = after_do.to_ascii_lowercase();
    *idx += 1;

    let mut body = Vec::new();
    while *idx < lines.len() {
        let low = lines[*idx].1.to_ascii_lowercase();
        if is_end_keyword(&low, "do") {
            *idx += 1;
            break;
        }
        body.extend(parse_fortran_stmt(path, lines, idx, ctx)?);
    }

    // Infinite `do ... end do`
    if after_do.is_empty() {
        return Ok(vec![LangStmt::While {
            cond: LangExpr::Bool(true),
            body,
        }]);
    }

    // `do while (cond)`
    if after_low.starts_with("while") {
        let lp = after_do.find('(').ok_or_else(|| CompilerError::Parse {
            loc: SourceLoc::line_col(path, line_no, 1),
            message: "expected '(' after do while".into(),
        })?;
        let rp = find_matching_paren(after_do, lp).ok_or_else(|| CompilerError::Parse {
            loc: SourceLoc::line_col(path, line_no, lp + 1),
            message: "unclosed '(' in do while".into(),
        })?;
        let cond = parse_fortran_expr(path, line_no, after_do[lp + 1..rp].trim(), ctx)?;
        return Ok(vec![LangStmt::While { cond, body }]);
    }

    // Counted `do i = start, end [, step]`
    let (var_part, range_part) = split_top_level_assign(after_do);
    let range_str = range_part.ok_or_else(|| CompilerError::Parse {
        loc: SourceLoc::line_col(path, line_no, 1),
        message: format!("invalid Fortran do loop header: '{text}'"),
    })?;
    let var = var_part.trim().to_ascii_lowercase();
    let parts = split_top_level_commas(range_str);
    if parts.len() < 2 {
        return Err(CompilerError::Parse {
            loc: SourceLoc::line_col(path, line_no, 1),
            message: format!("expected 'do var = start, end [, step]' in '{text}'"),
        });
    }
    let start = parse_fortran_expr(path, line_no, parts[0].trim(), ctx)?;
    let end = parse_fortran_expr(path, line_no, parts[1].trim(), ctx)?;
    let step = if parts.len() >= 3 {
        Some(parse_fortran_expr(path, line_no, parts[2].trim(), ctx)?)
    } else {
        None
    };

    // Detect negative literal step (`do i = 10, 1, -1`) and lower with `ForC` (`>=`)
    let is_neg_step = matches!(&step, Some(LangExpr::Unary(UnaryOp::Neg, _)))
        || matches!(&step, Some(LangExpr::Int64(v)) if *v < 0);

    if is_neg_step {
        let loc = SourceLoc::line_col(path, line_no, 1);
        let step_expr = step.unwrap_or(LangExpr::Int64(-1));
        return Ok(vec![LangStmt::ForC {
            init: Some(Box::new(LangStmt::Assign {
                target: LangAssignTarget::Var(var.clone()),
                op: None,
                value: start,
                loc: loc.clone(),
            })),
            cond: Some(LangExpr::Binary(
                BinaryOp::Ge,
                Box::new(LangExpr::Ident(var.clone(), loc.clone())),
                Box::new(end),
            )),
            update: Some(Box::new(LangStmt::Assign {
                target: LangAssignTarget::Var(var),
                op: Some(BinaryOp::Add),
                value: step_expr,
                loc,
            })),
            body,
        }]);
    }

    Ok(vec![LangStmt::ForRange {
        var,
        start,
        end,
        inclusive: true,
        step,
        body,
    }])
}

fn parse_fortran_select_case(
    path: &Path,
    lines: &[(usize, String)],
    idx: &mut usize,
    ctx: &mut FortranCtx,
) -> CompilerResult<Vec<LangStmt>> {
    let (line_no, ref text) = lines[*idx];
    let lp = text.find('(').ok_or_else(|| CompilerError::Parse {
        loc: SourceLoc::line_col(path, line_no, 1),
        message: "expected '(' in select case".into(),
    })?;
    let rp = find_matching_paren(text, lp).ok_or_else(|| CompilerError::Parse {
        loc: SourceLoc::line_col(path, line_no, lp + 1),
        message: "unclosed '(' in select case".into(),
    })?;
    let scrutinee = parse_fortran_expr(path, line_no, text[lp + 1..rp].trim(), ctx)?;
    let loc = SourceLoc::line_col(path, line_no, 1);
    let tmp_var = format!("__select_{line_no}");
    *idx += 1;

    let mut branches: Vec<(LangExpr, Vec<LangStmt>)> = Vec::new();
    let mut default_body: Vec<LangStmt> = Vec::new();
    let mut cur_cond: Option<LangExpr> = None;
    let mut cur_body: Vec<LangStmt> = Vec::new();
    let mut in_default = false;

    while *idx < lines.len() {
        let (ln, ref t) = lines[*idx];
        let low = t.to_ascii_lowercase();
        if is_end_keyword(&low, "select") {
            *idx += 1;
            break;
        }
        if low.starts_with("case") && (low[4..].trim_start().starts_with('(') || low[4..].trim_start().starts_with("default")) {
            if in_default {
                default_body = std::mem::take(&mut cur_body);
            } else if let Some(c) = cur_cond.take() {
                branches.push((c, std::mem::take(&mut cur_body)));
            }
            let after_case = t[4..].trim();
            if after_case.to_ascii_lowercase().starts_with("default") {
                in_default = true;
            } else {
                in_default = false;
                let clp = after_case.find('(').unwrap();
                let crp = find_matching_paren(after_case, clp).unwrap_or(after_case.len() - 1);
                let items = split_top_level_commas(&after_case[clp + 1..crp]);
                let mut cond_acc: Option<LangExpr> = None;
                for it in items {
                    let it = it.trim();
                    if it.is_empty() {
                        continue;
                    }
                    let item_cond = if let Some((lo_s, hi_s)) = it.split_once(':') {
                        let lo_s = lo_s.trim();
                        let hi_s = hi_s.trim();
                        match (lo_s.is_empty(), hi_s.is_empty()) {
                            (false, false) => {
                                let lo = parse_fortran_expr(path, ln, lo_s, ctx)?;
                                let hi = parse_fortran_expr(path, ln, hi_s, ctx)?;
                                LangExpr::Logical(
                                    LogicalOp::And,
                                    Box::new(LangExpr::Binary(
                                        BinaryOp::Ge,
                                        Box::new(LangExpr::Ident(tmp_var.clone(), loc.clone())),
                                        Box::new(lo),
                                    )),
                                    Box::new(LangExpr::Binary(
                                        BinaryOp::Le,
                                        Box::new(LangExpr::Ident(tmp_var.clone(), loc.clone())),
                                        Box::new(hi),
                                    )),
                                )
                            }
                            (false, true) => {
                                let lo = parse_fortran_expr(path, ln, lo_s, ctx)?;
                                LangExpr::Binary(
                                    BinaryOp::Ge,
                                    Box::new(LangExpr::Ident(tmp_var.clone(), loc.clone())),
                                    Box::new(lo),
                                )
                            }
                            (true, false) => {
                                let hi = parse_fortran_expr(path, ln, hi_s, ctx)?;
                                LangExpr::Binary(
                                    BinaryOp::Le,
                                    Box::new(LangExpr::Ident(tmp_var.clone(), loc.clone())),
                                    Box::new(hi),
                                )
                            }
                            (true, true) => LangExpr::Bool(true),
                        }
                    } else {
                        let val = parse_fortran_expr(path, ln, it, ctx)?;
                        LangExpr::Binary(
                            BinaryOp::Eq,
                            Box::new(LangExpr::Ident(tmp_var.clone(), loc.clone())),
                            Box::new(val),
                        )
                    };
                    cond_acc = Some(match cond_acc {
                        Some(prev) => LangExpr::Logical(LogicalOp::Or, Box::new(prev), Box::new(item_cond)),
                        None => item_cond,
                    });
                }
                cur_cond = cond_acc;
            }
            *idx += 1;
            continue;
        }
        cur_body.extend(parse_fortran_stmt(path, lines, idx, ctx)?);
    }
    if in_default {
        default_body = cur_body;
    } else if let Some(c) = cur_cond {
        branches.push((c, cur_body));
    }

    let mut acc = default_body;
    for (c, b) in branches.into_iter().rev() {
        acc = vec![LangStmt::If {
            cond: c,
            then_body: b,
            else_body: acc,
        }];
    }
    let mut out = vec![LangStmt::Var {
        name: tmp_var,
        ty: None,
        init: scrutinee,
        loc,
    }];
    out.extend(acc);
    Ok(out)
}

// ============================================================================
// Expression Parser
// ============================================================================

struct FExprParser<'a> {
    path: &'a Path,
    line: usize,
    toks: Vec<FTok>,
    pos: usize,
    ctx: &'a FortranCtx,
}

fn parse_fortran_expr(
    path: &Path,
    line: usize,
    src: &str,
    ctx: &FortranCtx,
) -> CompilerResult<LangExpr> {
    let toks = lex_fortran_expr(src);
    let mut p = FExprParser {
        path,
        line,
        toks,
        pos: 0,
        ctx,
    };
    p.parse_or()
}

impl<'a> FExprParser<'a> {
    fn peek(&self) -> &FTokKind {
        self.toks
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&FTokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let col = self.toks.get(self.pos).map(|t| t.col).unwrap_or(1);
        SourceLoc::line_col(self.path, self.line, col)
    }

    fn bump(&mut self) -> FTokKind {
        let k = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        k
    }

    fn parse_or(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), FTokKind::Or) {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), FTokKind::And) {
            self.bump();
            let rhs = self.parse_not()?;
            lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> CompilerResult<LangExpr> {
        if matches!(self.peek(), FTokKind::Not) {
            self.bump();
            let e = self.parse_not()?;
            return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_concat()?;
        while let Some(op) = match self.peek() {
            FTokKind::EqEq => Some(BinaryOp::Eq),
            FTokKind::SlashEq => Some(BinaryOp::Neq),
            FTokKind::Lt => Some(BinaryOp::Lt),
            FTokKind::LtEq => Some(BinaryOp::Le),
            FTokKind::Gt => Some(BinaryOp::Gt),
            FTokKind::GtEq => Some(BinaryOp::Ge),
            _ => None,
        } {
            self.bump();
            let rhs = self.parse_concat()?;
            lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_concat(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_add()?;
        while matches!(self.peek(), FTokKind::SlashSlash) {
            self.bump();
            let rhs = self.parse_add()?;
            lhs = LangExpr::Binary(
                BinaryOp::Add,
                Box::new(LangExpr::ToString(Box::new(lhs))),
                Box::new(LangExpr::ToString(Box::new(rhs))),
            );
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            FTokKind::Plus => Some(BinaryOp::Add),
            FTokKind::Minus => Some(BinaryOp::Sub),
            _ => None,
        } {
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_unary()?;
        while let Some(op) = match self.peek() {
            FTokKind::Star => Some(BinaryOp::Mul),
            FTokKind::Slash => Some(BinaryOp::Div),
            _ => None,
        } {
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<LangExpr> {
        if matches!(self.peek(), FTokKind::Minus) {
            self.bump();
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if matches!(self.peek(), FTokKind::Plus) {
            self.bump();
            return self.parse_unary();
        }
        self.parse_pow()
    }

    fn parse_pow(&mut self) -> CompilerResult<LangExpr> {
        let lhs = self.parse_postfix()?;
        if matches!(self.peek(), FTokKind::StarStar) {
            self.bump();
            // Right-associative power (`2 ** 3 ** 2` = `2 ** 9`)
            let rhs = self.parse_unary()?;
            return Ok(LangExpr::MathBinary(
                MathBinaryOp::Pow,
                Box::new(lhs),
                Box::new(rhs),
            ));
        }
        Ok(lhs)
    }

    fn parse_postfix(&mut self) -> CompilerResult<LangExpr> {
        let mut expr = self.parse_primary()?;
        while matches!(self.peek(), FTokKind::Percent) {
            self.bump();
            let loc = self.loc();
            let field = match self.bump() {
                FTokKind::Ident(f) => f,
                other => {
                    return Err(CompilerError::Parse {
                        loc,
                        message: format!("expected field name after '%', found {other:?}"),
                    })
                }
            };
            expr = LangExpr::Field {
                object: Box::new(expr),
                field,
                loc,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.bump() {
            FTokKind::Int(v) => Ok(LangExpr::Int64(v)),
            FTokKind::Float(v) => Ok(LangExpr::Num(v)),
            FTokKind::Bool(b) => Ok(LangExpr::Bool(b)),
            FTokKind::Str(s) => Ok(LangExpr::Str(s)),
            FTokKind::LParen => {
                let inner = self.parse_or()?;
                if matches!(self.peek(), FTokKind::RParen) {
                    self.bump();
                }
                Ok(inner)
            }
            FTokKind::LBracket | FTokKind::ArrayOpen => {
                let mut elems = Vec::new();
                while !matches!(
                    self.peek(),
                    FTokKind::RBracket | FTokKind::ArrayClose | FTokKind::Eof
                ) {
                    elems.push(self.parse_or()?);
                    if matches!(self.peek(), FTokKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                if matches!(self.peek(), FTokKind::RBracket | FTokKind::ArrayClose) {
                    self.bump();
                }
                Ok(LangExpr::ArrayLit(elems, None))
            }
            FTokKind::Ident(name) => {
                if matches!(self.peek(), FTokKind::LParen) {
                    self.bump();
                    let mut args = Vec::new();
                    while !matches!(self.peek(), FTokKind::RParen | FTokKind::Eof) {
                        args.push(self.parse_or()?);
                        if matches!(self.peek(), FTokKind::Comma) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    if matches!(self.peek(), FTokKind::RParen) {
                        self.bump();
                    }

                    // Derived type constructor: `point(3.0, 4.0)`
                    if self.ctx.struct_names.contains(&name) {
                        return Ok(LangExpr::NewClass { name, args, loc });
                    }

                    // Declared Fortran array 1-based indexing: `arr(i)` -> `arr[i - 1]`
                    if self.ctx.array_vars.contains(&name) && args.len() == 1 {
                        let zero_idx = LangExpr::Binary(
                            BinaryOp::Sub,
                            Box::new(args.into_iter().next().unwrap()),
                            Box::new(LangExpr::Int64(1)),
                        );
                        return Ok(LangExpr::Index {
                            object: Box::new(LangExpr::Ident(name, loc.clone())),
                            index: Box::new(zero_idx),
                            loc,
                        });
                    }

                    // Standard Fortran intrinsics
                    if let Some(intrinsic) = lower_fortran_intrinsic(&name, &args, &loc) {
                        return Ok(intrinsic);
                    }

                    Ok(LangExpr::Call {
                        callee: name,
                        args,
                        loc,
                    })
                } else {
                    Ok(LangExpr::Ident(name, loc))
                }
            }
            other => Err(CompilerError::Parse {
                loc,
                message: format!("unexpected Fortran token: {other:?}"),
            }),
        }
    }
}

fn lower_fortran_intrinsic(name: &str, args: &[LangExpr], loc: &SourceLoc) -> Option<LangExpr> {
    let one = || args.first().cloned();
    let two = || {
        if args.len() >= 2 {
            Some((args[0].clone(), args[1].clone()))
        } else {
            None
        }
    };
    match name {
        "abs" | "iabs" | "dabs" => Some(LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(one()?))),
        "sqrt" | "dsqrt" => Some(LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(one()?))),
        "sin" | "dsin" => Some(LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(one()?))),
        "cos" | "dcos" => Some(LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(one()?))),
        "tan" | "dtan" => Some(LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(one()?))),
        "exp" | "dexp" => Some(LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(one()?))),
        "log" | "alog" | "dlog" => Some(LangExpr::MathUnary(MathUnaryOp::Log, Box::new(one()?))),
        "floor" => Some(LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(one()?))),
        "ceiling" => Some(LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(one()?))),
        "nint" | "anint" => Some(LangExpr::MathUnary(MathUnaryOp::Round, Box::new(one()?))),
        "int" | "aint" => Some(LangExpr::Cast(Box::new(one()?), LangType::I64)),
        "real" | "dble" | "float" => Some(LangExpr::Cast(Box::new(one()?), LangType::F64)),
        "mod" | "modulo" => {
            let (a, b) = two()?;
            Some(LangExpr::Binary(BinaryOp::Rem, Box::new(a), Box::new(b)))
        }
        "min" | "min0" | "amin1" | "dmin1" => {
            let (a, b) = two()?;
            Some(LangExpr::MathBinary(MathBinaryOp::Min, Box::new(a), Box::new(b)))
        }
        "max" | "max0" | "amax1" | "dmax1" => {
            let (a, b) = two()?;
            Some(LangExpr::MathBinary(MathBinaryOp::Max, Box::new(a), Box::new(b)))
        }
        "hypot" => {
            let (a, b) = two()?;
            Some(LangExpr::MathBinary(MathBinaryOp::Hypot, Box::new(a), Box::new(b)))
        }
        "size" | "len" | "len_trim" => Some(LangExpr::Len(Box::new(one()?))),
        "trim" | "adjustl" | "adjustr" => Some(LangExpr::MethodCall {
            object: Box::new(one()?),
            method: "trim".to_string(),
            args: Vec::new(),
            loc: loc.clone(),
        }),
        _ => None,
    }
}

// ============================================================================
// String Splitting Helpers (Respecting Quotes & Parentheses/Brackets)
// ============================================================================

fn find_matching_paren(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    for i in open_pos..bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
        }
    }
    None
}

fn split_top_level_coloncolon(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' || b == b'[' {
                depth += 1;
            } else if (b == b')' || b == b']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b':' && bytes[i + 1] == b':' {
                return Some((&s[..i], &s[i + 2..]));
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' || b == b'[' {
                depth += 1;
            } else if (b == b')' || b == b']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b',' {
                out.push(&s[start..i]);
                start = i + 1;
            }
        }
    }
    out.push(&s[start..]);
    out
}

fn split_first_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' || b == b'[' {
                depth += 1;
            } else if (b == b')' || b == b']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b',' {
                return Some((&s[..i], &s[i + 1..]));
            }
        }
    }
    None
}

fn split_top_level_assign(s: &str) -> (&str, Option<&str>) {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double {
            if b == b'(' || b == b'[' {
                depth += 1;
            } else if (b == b')' || b == b']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b'=' {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if !matches!(prev, b'=' | b'/' | b'<' | b'>') && next != b'=' {
                    return (&s[..i], Some(&s[i + 1..]));
                }
            }
        }
        i += 1;
    }
    (s, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_fortran_program_with_recursion_loops_and_derived_type() {
        let src = r#"
module geom
  implicit none
  type :: Point
    real(8) :: x
    real(8) :: y
  end type Point
contains
  real(8) function norm(p) result(r)
    type(Point), intent(in) :: p
    r = sqrt(p%x ** 2 + p%y ** 2)
  end function norm
end module geom

program demo
  use geom
  implicit none
  integer :: i, total = 0
  integer, dimension(4) :: arr
  type(Point) :: pt

  do i = 1, 4
    arr(i) = i * 10
    total = total + arr(i)
  end do

  pt = Point(3.0d0, 4.0d0)
  print *, "total=", total, "fib(10)=", fib(10), "norm=", norm(pt)
contains
  recursive integer function fib(n) result(res)
    integer, intent(in) :: n
    if (n <= 1) then
      res = n
    else
      res = fib(n - 1) + fib(n - 2)
    end if
  end function fib
end program demo
"#;
        let ir = compile_fortran_source(src, "demo").expect("fortran compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
