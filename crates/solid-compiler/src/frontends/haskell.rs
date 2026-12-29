//! Solid-focused Haskell frontend (`solid build --haskell` / `solid run --haskell`).
//!
//! Packaging standard: Cabal (`*.cabal`), Stack (`package.yaml` / `stack.yaml`),
//! recursive `**/*.hs` discovery, and sibling `solid.toml`.
//!
//! Supported Haskell idioms:
//! - `--` line comments and nested `{- ... -}` block comments
//! - `module ... where`, `import ...`
//! - `data Point = Point { px :: Double, py :: Double }` records & positional `data Vec = Vec Double Double`
//! - Type signatures (`fib :: Int -> Int`, `add :: Double -> Double -> Double`, `main :: IO ()`)
//! - Multi-clause pattern-matched function definitions (`fib 0 = 0`, `fib 1 = 1`, `fib n = ...`)
//! - Guards (`| n < 0 = ... | otherwise = ...`)
//! - `do` blocks (layout-sensitive indentation and `{ ... ; ... }`) with `putStrLn`, `print`, `let`
//! - `let ... in ...`, `where` local bindings, `if ... then ... else ...`, `case ... of ...`
//! - Function application by juxtaposition (`f x y`), `$` operator, `++` string concat, `^`/`**` power
//! - Infix backtick calls (``a `mod` b``, ``a `div` b``, ``a `rem` b``)
//! - Prelude builtins (`show`, `abs`, `sqrt`, `sin`, `cos`, `tan`, `exp`, `log`, `floor`, `ceiling`,
//!   `round`, `min`, `max`, `mod`, `rem`, `div`, `not`, `negate`, `fromIntegral`, `length`, `head`, `null`, `even`, `odd`)

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct HaskellFrontend;

impl LanguageFrontend for HaskellFrontend {
    fn language(&self) -> Language {
        Language::Haskell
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

        // Native Cabal (*.cabal) or Hpack (package.yaml) discovery
        let mut pkg_name: Option<String> = None;
        if let Ok(entries) = std::fs::read_dir(&project_root) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("cabal") {
                    watched_files.push(p.clone());
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        for line in raw.lines() {
                            let t = line.trim();
                            if let Some(rest) = t.strip_prefix("name:") {
                                let n = rest.trim();
                                if !n.is_empty() {
                                    pkg_name = Some(n.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    if pkg_name.is_none() {
                        pkg_name = p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string());
                    }
                    break;
                }
            }
        }
        let pkg_yaml = project_root.join("package.yaml");
        if pkg_yaml.is_file() {
            watched_files.push(pkg_yaml.clone());
            if pkg_name.is_none() {
                if let Ok(raw) = std::fs::read_to_string(&pkg_yaml) {
                    for line in raw.lines() {
                        let t = line.trim();
                        if let Some(rest) = t.strip_prefix("name:") {
                            let n = rest.trim().trim_matches('"').trim_matches('\'');
                            if !n.is_empty() {
                                pkg_name = Some(n.to_string());
                                break;
                            }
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
                if abs.is_file() {
                    abs.file_stem().and_then(|s| s.to_str()).map(|s| s.to_string())
                } else {
                    project_root
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_string())
                }
            })
            .unwrap_or_else(|| "haskell-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut hs_files = Vec::new();
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("hs") {
            hs_files.push(abs);
        } else {
            collect_files_by_ext(&project_root, &["hs"], &mut hs_files);
        }
        if hs_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .hs Haskell source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&hs_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_haskell_files(&loaded)?;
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

pub fn compile_haskell_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.hs")), source.to_string())];
    let module = parse_haskell_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// Comment Stripping & Top-Level Declaration Grouping
// ============================================================================

fn strip_haskell_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            block_depth += 1;
            i += 2;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let next_after = bytes.get(i + 2).copied().unwrap_or(b'\n');
            let is_comment = !is_hs_symbol_char(next_after) || next_after == b'-';
            if is_comment {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn is_hs_symbol_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'*' | b'+' | b'.' | b'/' | b'<' | b'=' | b'>' | b'?'
            | b'@' | b'\\' | b'^' | b'|' | b'-' | b'~' | b':'
    )
}

#[derive(Debug, Clone)]
struct TopDecl {
    line: usize,
    lines: Vec<(usize, String)>, // (line_no, raw line preserving indent)
}

fn group_top_level_decls(src: &str) -> Vec<TopDecl> {
    let cleaned = strip_haskell_comments(src);
    let mut decls: Vec<TopDecl> = Vec::new();

    for (idx, raw) in cleaned.lines().enumerate() {
        let line_no = idx + 1;
        if raw.trim().is_empty() {
            continue;
        }
        let indent = raw.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
        if indent == 0 {
            decls.push(TopDecl {
                line: line_no,
                lines: vec![(line_no, raw.to_string())],
            });
        } else if let Some(last) = decls.last_mut() {
            last.lines.push((line_no, raw.to_string()));
        }
    }
    decls
}

// ============================================================================
// Haskell Expression Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum HTokKind {
    Ident(String),
    Con(String), // Uppercase constructor / type name
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Arrow,     // ->
    ColonColon,// ::
    Eq,
    Pipe,
    Dollar,    // $
    PlusPlus,  // ++
    Plus,
    Minus,
    Star,
    StarStar,  // **
    Caret,     // ^ or ^^
    Slash,
    EqEq,
    SlashEq,   // /=
    Lt,
    LtEq,
    Gt,
    GtEq,
    AmpAmp,
    PipePipe,
    BacktickOp(String), // `mod`, `div`, `rem`, etc.
    Backslash,          // \
    Dot,
    Eof,
}

#[derive(Debug, Clone)]
struct HTok {
    kind: HTokKind,
    col: usize,
}

fn lex_haskell(src: &str) -> Vec<HTok> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut toks = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        let col = i + 1;

        // String literal `"..."`
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    match bytes[i] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        other => s.push(other as char),
                    }
                } else {
                    s.push(bytes[i] as char);
                }
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            toks.push(HTok {
                kind: HTokKind::Str(s),
                col,
            });
            continue;
        }

        // Char literal `'a'` -> single-char string
        if b == b'\'' {
            i += 1;
            let mut s = String::new();
            if i < bytes.len() && bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                s.push(match bytes[i] {
                    b'n' => '\n',
                    b't' => '\t',
                    other => other as char,
                });
                i += 1;
            } else if i < bytes.len() {
                s.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            toks.push(HTok {
                kind: HTokKind::Str(s),
                col,
            });
            continue;
        }

        // Infix backtick operator `` `mod` ``
        if b == b'`' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            let op = src[start..i].trim().to_string();
            if i < bytes.len() {
                i += 1;
            }
            toks.push(HTok {
                kind: HTokKind::BacktickOp(op),
                col,
            });
            continue;
        }

        // Numbers
        if b.is_ascii_digit() {
            let start = i;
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
            if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                    i += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if is_float {
                let v = src[start..i].parse::<f64>().unwrap_or(0.0);
                toks.push(HTok {
                    kind: HTokKind::Float(v),
                    col,
                });
            } else {
                let v = src[start..i].parse::<i64>().unwrap_or(0);
                toks.push(HTok {
                    kind: HTokKind::Int(v),
                    col,
                });
            }
            continue;
        }

        // Identifiers & Constructors (note: Haskell allows `'` inside identifiers like `x'`)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'\'')
            {
                i += 1;
            }
            let raw = &src[start..i];
            let kind = match raw {
                "True" => HTokKind::Bool(true),
                "False" => HTokKind::Bool(false),
                _ => {
                    let clean = raw.replace('\'', "_prime");
                    if raw.as_bytes()[0].is_ascii_uppercase() {
                        HTokKind::Con(clean)
                    } else {
                        HTokKind::Ident(clean)
                    }
                }
            };
            toks.push(HTok { kind, col });
            continue;
        }

        // Two-char operators
        if i + 1 < bytes.len() {
            let two = &bytes[i..i + 2];
            let matched = match two {
                b"->" => Some(HTokKind::Arrow),
                b"::" => Some(HTokKind::ColonColon),
                b"++" => Some(HTokKind::PlusPlus),
                b"**" => Some(HTokKind::StarStar),
                b"^^" => Some(HTokKind::Caret),
                b"==" => Some(HTokKind::EqEq),
                b"/=" => Some(HTokKind::SlashEq),
                b"<=" => Some(HTokKind::LtEq),
                b">=" => Some(HTokKind::GtEq),
                b"&&" => Some(HTokKind::AmpAmp),
                b"||" => Some(HTokKind::PipePipe),
                _ => None,
            };
            if let Some(kind) = matched {
                toks.push(HTok { kind, col });
                i += 2;
                continue;
            }
        }

        let kind = match b {
            b'(' => Some(HTokKind::LParen),
            b')' => Some(HTokKind::RParen),
            b'[' => Some(HTokKind::LBracket),
            b']' => Some(HTokKind::RBracket),
            b'{' => Some(HTokKind::LBrace),
            b'}' => Some(HTokKind::RBrace),
            b',' => Some(HTokKind::Comma),
            b';' => Some(HTokKind::Semi),
            b'=' => Some(HTokKind::Eq),
            b'|' => Some(HTokKind::Pipe),
            b'$' => Some(HTokKind::Dollar),
            b'+' => Some(HTokKind::Plus),
            b'-' => Some(HTokKind::Minus),
            b'*' => Some(HTokKind::Star),
            b'^' => Some(HTokKind::Caret),
            b'/' => Some(HTokKind::Slash),
            b'<' => Some(HTokKind::Lt),
            b'>' => Some(HTokKind::Gt),
            b'\\' => Some(HTokKind::Backslash),
            b'.' => Some(HTokKind::Dot),
            _ => None,
        };
        if let Some(k) = kind {
            toks.push(HTok { kind: k, col });
        }
        i += 1;
    }

    toks.push(HTok {
        kind: HTokKind::Eof,
        col: bytes.len() + 1,
    });
    toks
}

// ============================================================================
// Parsing Modules, Data Types, Type Signatures, Clauses, Guards, `do` Blocks
// ============================================================================

#[derive(Debug, Clone)]
enum HsPat {
    Wild,
    Var(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
}

#[derive(Debug, Clone)]
struct HsClause {
    line: usize,
    pats: Vec<HsPat>,
    /// Either a single unguarded body, or guarded branches `[(cond_str, body_str)]`
    guards: Vec<(Option<String>, String)>,
    where_decls: Vec<(String, String)>,
    is_do: bool,
    do_lines: Vec<(usize, String)>,
}

#[derive(Default)]
struct HsCtx {
    /// Function arity & types from type signatures or definitions
    fn_arities: HashMap<String, usize>,
    /// Data constructors -> (struct_name, field_names)
    constructors: HashMap<String, (String, Vec<String>)>,
    /// Record field accessors -> struct_name
    field_accessors: HashSet<String>,
    /// IO actions (void functions)
    io_funcs: HashSet<String>,
}

fn parse_haskell_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut signatures: HashMap<String, (Vec<LangType>, LangType, bool)> = HashMap::new();
    let mut clauses_by_fn: HashMap<String, Vec<(PathBuf, HsClause)>> = HashMap::new();
    let mut fn_order: Vec<String> = Vec::new();
    let mut ctx = HsCtx::default();

    // Pass 1: parse `data`, type signatures `f :: A -> B`, and group equation clauses
    for (path, src) in files {
        let decls = group_top_level_decls(src);
        for decl in decls {
            let first = decl.lines[0].1.trim();
            if first.starts_with("module ")
                || first.starts_with("import ")
                || first.starts_with("type ")
                || first.starts_with("newtype ")
                || first.starts_with("class ")
                || first.starts_with("instance ")
                || first.starts_with("infix")
            {
                continue;
            }

            if first.starts_with("data ") {
                if let Some((st, con_name, field_names)) = parse_haskell_data(&decl) {
                    ctx.constructors
                        .insert(con_name, (st.name.clone(), field_names.clone()));
                    for f in field_names {
                        ctx.field_accessors.insert(f);
                    }
                    module.structs.push(st);
                }
                continue;
            }

            // Type signature: `name :: Type1 -> Type2 -> Ret`
            if let Some((fname, param_tys, ret_ty, is_io)) = try_parse_type_sig(&decl) {
                ctx.fn_arities.insert(fname.clone(), param_tys.len());
                if is_io {
                    ctx.io_funcs.insert(fname.clone());
                }
                signatures.insert(fname, (param_tys, ret_ty, is_io));
                continue;
            }

            // Function / value equation clause
            if let Some((fname, clause)) = parse_haskell_clause(&decl) {
                ctx.fn_arities
                    .entry(fname.clone())
                    .or_insert(clause.pats.len());
                if clause.is_do {
                    ctx.io_funcs.insert(fname.clone());
                }
                if !clauses_by_fn.contains_key(&fname) {
                    fn_order.push(fname.clone());
                }
                clauses_by_fn
                    .entry(fname)
                    .or_default()
                    .push((path.clone(), clause));
            }
        }
    }

    // Pass 2: lower each function (merging multi-clause pattern matches & guards)
    for fname in fn_order {
        let Some(entries) = clauses_by_fn.remove(&fname) else {
            continue;
        };
        let (first_path, first_clause) = &entries[0];
        let loc = SourceLoc::line_col(first_path, first_clause.line, 1);
        let (sig_params, sig_ret, sig_is_io) = signatures
            .get(&fname)
            .cloned()
            .unwrap_or_else(|| {
                let arity = first_clause.pats.len();
                let is_io = fname == "main" || first_clause.is_do;
                (
                    vec![LangType::I64; arity],
                    if is_io { LangType::Void } else { LangType::Inferred },
                    is_io,
                )
            });

        let arity = sig_params.len().max(first_clause.pats.len());

        // Zero-arg non-IO top-level constant (`greeting = "hello"`, `piVal = 3.14`)
        if arity == 0 && !sig_is_io && fname != "main" && entries.len() == 1 && !first_clause.is_do {
            let body_str = &first_clause.guards[0].1;
            let init = parse_haskell_expr(first_path, first_clause.line, body_str, &ctx)?;
            module.globals.push(LangGlobal {
                name: fname,
                ty: if sig_ret == LangType::Inferred {
                    None
                } else {
                    Some(sig_ret)
                },
                mutable: false,
                init,
            });
            continue;
        }

        // Canonical parameter names (prefer variable names from the last/catch-all clause)
        let mut param_names: Vec<String> = (0..arity).map(|i| format!("__p{i}")).collect();
        for (_, cl) in entries.iter().rev() {
            for (i, pat) in cl.pats.iter().enumerate() {
                if i < arity {
                    if let HsPat::Var(v) = pat {
                        if param_names[i].starts_with("__p") {
                            param_names[i] = v.clone();
                        }
                    }
                }
            }
        }
        let params: Vec<(String, LangType)> = param_names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let ty = sig_params.get(i).cloned().unwrap_or(LangType::I64);
                (n.clone(), ty)
            })
            .collect();

        let is_io = sig_is_io || fname == "main" || entries.iter().any(|(_, c)| c.is_do);
        let mut body = Vec::new();

        if entries.len() == 1 && entries[0].1.is_do {
            let (p, cl) = &entries[0];
            for (wname, wexpr) in &cl.where_decls {
                let e = parse_haskell_expr(p, cl.line, wexpr, &ctx)?;
                body.push(LangStmt::Var {
                    name: wname.clone(),
                    ty: None,
                    init: e,
                    loc: loc.clone(),
                });
            }
            body.extend(parse_do_block(p, &cl.do_lines, &ctx)?);
        } else {
            // Build statement sequence for 1 or more pattern-matched / guarded clauses
            for (p, cl) in &entries {
                let cl_loc = SourceLoc::line_col(p, cl.line, 1);
                let mut pat_conds: Vec<LangExpr> = Vec::new();
                let mut pat_binds: Vec<LangStmt> = Vec::new();

                for (i, pat) in cl.pats.iter().enumerate() {
                    if i >= param_names.len() {
                        break;
                    }
                    let pname = &param_names[i];
                    match pat {
                        HsPat::Wild => {}
                        HsPat::Var(v) => {
                            if v != pname {
                                pat_binds.push(LangStmt::Var {
                                    name: v.clone(),
                                    ty: None,
                                    init: LangExpr::Ident(pname.clone(), cl_loc.clone()),
                                    loc: cl_loc.clone(),
                                });
                            }
                        }
                        HsPat::Int(n) => {
                            pat_conds.push(LangExpr::Binary(
                                BinaryOp::Eq,
                                Box::new(LangExpr::Ident(pname.clone(), cl_loc.clone())),
                                Box::new(LangExpr::Int64(*n)),
                            ));
                        }
                        HsPat::Float(f) => {
                            pat_conds.push(LangExpr::Binary(
                                BinaryOp::Eq,
                                Box::new(LangExpr::Ident(pname.clone(), cl_loc.clone())),
                                Box::new(LangExpr::Num(*f)),
                            ));
                        }
                        HsPat::Bool(b) => {
                            pat_conds.push(LangExpr::Binary(
                                BinaryOp::Eq,
                                Box::new(LangExpr::Ident(pname.clone(), cl_loc.clone())),
                                Box::new(LangExpr::Bool(*b)),
                            ));
                        }
                        HsPat::Str(s) => {
                            pat_conds.push(LangExpr::Binary(
                                BinaryOp::Eq,
                                Box::new(LangExpr::Ident(pname.clone(), cl_loc.clone())),
                                Box::new(LangExpr::Str(s.clone())),
                            ));
                        }
                    }
                }

                let mut clause_stmts = pat_binds;
                for (wname, wexpr) in &cl.where_decls {
                    let e = parse_haskell_expr(p, cl.line, wexpr, &ctx)?;
                    clause_stmts.push(LangStmt::Var {
                        name: wname.clone(),
                        ty: None,
                        init: e,
                        loc: cl_loc.clone(),
                    });
                }

                if cl.is_do {
                    clause_stmts.extend(parse_do_block(p, &cl.do_lines, &ctx)?);
                    if is_io {
                        clause_stmts.push(LangStmt::Return(None));
                    }
                } else {
                    for (guard_opt, rhs_str) in &cl.guards {
                        let rhs_stmts = if is_io {
                            let e = parse_haskell_expr(p, cl.line, rhs_str, &ctx)?;
                            vec![LangStmt::Expr(e), LangStmt::Return(None)]
                        } else {
                            let e = parse_haskell_expr(p, cl.line, rhs_str, &ctx)?;
                            vec![LangStmt::Return(Some(e))]
                        };
                        if let Some(g_str) = guard_opt {
                            let g_trim = g_str.trim();
                            if g_trim == "otherwise" || g_trim == "True" {
                                clause_stmts.extend(rhs_stmts);
                            } else {
                                let g_expr = parse_haskell_expr(p, cl.line, g_trim, &ctx)?;
                                clause_stmts.push(LangStmt::If {
                                    cond: g_expr,
                                    then_body: rhs_stmts,
                                    else_body: Vec::new(),
                                });
                            }
                        } else {
                            clause_stmts.extend(rhs_stmts);
                        }
                    }
                }

                if pat_conds.is_empty() {
                    body.extend(clause_stmts);
                } else {
                    let cond = pat_conds
                        .into_iter()
                        .reduce(|a, b| LangExpr::Logical(LogicalOp::And, Box::new(a), Box::new(b)))
                        .unwrap();
                    body.push(LangStmt::If {
                        cond,
                        then_body: clause_stmts,
                        else_body: Vec::new(),
                    });
                }
            }
        }

        let ret_ty = if is_io {
            LangType::Void
        } else if sig_ret == LangType::Inferred {
            infer_haskell_return_type(&body)
        } else {
            sig_ret
        };

        module.functions.push(LangFunc {
            name: fname,
            receiver: None,
            params,
            ret: ret_ty,
            body,
            exported: true,
            loc,
        });
    }

    Ok(module)
}

fn infer_haskell_return_type(stmts: &[LangStmt]) -> LangType {
    for s in stmts {
        match s {
            LangStmt::Return(Some(e)) => {
                return match e {
                    LangExpr::Str(_) | LangExpr::ToString(_) => LangType::Str,
                    LangExpr::Bool(_) => LangType::Bool,
                    LangExpr::Num(_) | LangExpr::MathUnary(_, _) => LangType::F64,
                    LangExpr::Int64(_) => LangType::I64,
                    _ => LangType::I64,
                };
            }
            LangStmt::If { then_body, else_body, .. } => {
                let t = infer_haskell_return_type(then_body);
                if t != LangType::Inferred {
                    return t;
                }
                let e = infer_haskell_return_type(else_body);
                if e != LangType::Inferred {
                    return e;
                }
            }
            _ => {}
        }
    }
    LangType::I64
}

fn parse_haskell_data(decl: &TopDecl) -> Option<(LangStruct, String, Vec<String>)> {
    let joined: String = decl
        .lines
        .iter()
        .map(|(_, l)| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    let after_data = joined.strip_prefix("data ")?.trim();
    let (lhs, rhs_full) = after_data.split_once('=')?;
    let type_name = lhs.split_whitespace().next()?.to_string();
    let rhs = match rhs_full.find("deriving") {
        Some(pos) => rhs_full[..pos].trim(),
        None => rhs_full.trim(),
    };

    // Record syntax: `Point { px :: Double, py :: Double }`
    if let (Some(lb), Some(rb)) = (rhs.find('{'), rhs.rfind('}')) {
        let con_name = rhs[..lb].trim().to_string();
        let inner = &rhs[lb + 1..rb];
        let mut fields = Vec::new();
        let mut field_names = Vec::new();
        for part in split_hs_top_level(inner, ',') {
            if let Some((fnames, ftype)) = part.split_once("::") {
                let ty = parse_hs_type(ftype.trim());
                for fnm in fnames.split(',') {
                    let clean = fnm.trim().replace('\'', "_prime");
                    if !clean.is_empty() {
                        field_names.push(clean.clone());
                        fields.push((clean, ty.clone()));
                    }
                }
            }
        }
        return Some((
            LangStruct {
                name: type_name,
                fields,
                methods: Vec::new(),
                constructor: None,
            },
            con_name,
            field_names,
        ));
    }

    // Positional syntax: `Vec2 Double Double`
    let mut parts = rhs.split_whitespace();
    let con_name = parts.next()?.to_string();
    let mut fields = Vec::new();
    let mut field_names = Vec::new();
    for (i, tstr) in parts.enumerate() {
        let fname = format!("f{i}");
        field_names.push(fname.clone());
        fields.push((fname, parse_hs_type(tstr)));
    }
    Some((
        LangStruct {
            name: type_name,
            fields,
            methods: Vec::new(),
            constructor: None,
        },
        con_name,
        field_names,
    ))
}

fn try_parse_type_sig(decl: &TopDecl) -> Option<(String, Vec<LangType>, LangType, bool)> {
    let joined: String = decl
        .lines
        .iter()
        .map(|(_, l)| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    let (lhs, rhs) = split_hs_coloncolon(&joined)?;
    let fname = lhs.trim();
    if fname.is_empty()
        || fname.contains(' ')
        || !fname.bytes().next().unwrap().is_ascii_alphabetic()
    {
        return None;
    }
    // Strip optional typeclass constraints `Num a => ...`
    let rhs = match rhs.find("=>") {
        Some(pos) => rhs[pos + 2..].trim(),
        None => rhs.trim(),
    };
    let parts = split_hs_arrows(rhs);
    if parts.is_empty() {
        return None;
    }
    let last = parts.last().unwrap().trim();
    let is_io = last.starts_with("IO ") || last == "IO()" || last == "IO ()";
    let ret = if is_io {
        LangType::Void
    } else {
        parse_hs_type(last)
    };
    let params = parts[..parts.len() - 1]
        .iter()
        .map(|p| parse_hs_type(p.trim()))
        .collect();
    Some((fname.replace('\'', "_prime"), params, ret, is_io))
}

fn parse_hs_type(raw: &str) -> LangType {
    let t = raw.trim().trim_matches('(').trim_matches(')').trim();
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        if inner.trim() == "Char" {
            return LangType::Str;
        }
        return LangType::Array(Box::new(parse_hs_type(inner)));
    }
    match t {
        "Int" | "Integer" | "Int64" | "Word" => LangType::I64,
        "Int32" => LangType::I32,
        "Double" | "Float" => LangType::F64,
        "Bool" => LangType::Bool,
        "String" | "Char" | "Text" => LangType::Str,
        "()" | "IO ()" | "IO()" => LangType::Void,
        other => {
            if other.starts_with("IO ") {
                LangType::Void
            } else if other.bytes().next().map(|b| b.is_ascii_uppercase()).unwrap_or(false) {
                LangType::Named(other.to_string())
            } else {
                // Polymorphic type variable like `a` -> default numeric `I64`
                LangType::I64
            }
        }
    }
}

fn parse_haskell_clause(decl: &TopDecl) -> Option<(String, HsClause)> {
    // Split optional `where` sub-block at the bottom of the declaration
    let mut main_lines: Vec<(usize, String)> = Vec::new();
    let mut where_lines: Vec<(usize, String)> = Vec::new();
    let mut in_where = false;

    for (ln, line) in &decl.lines {
        let t = line.trim();
        if !in_where && (t == "where" || t.starts_with("where ")) {
            in_where = true;
            if let Some(rest) = t.strip_prefix("where ") {
                let r = rest.trim();
                if !r.is_empty() {
                    where_lines.push((*ln, r.to_string()));
                }
            }
            continue;
        }
        if in_where {
            where_lines.push((*ln, t.to_string()));
        } else {
            main_lines.push((*ln, line.clone()));
        }
    }

    let mut where_decls = Vec::new();
    for (_, wl) in &where_lines {
        if let Some((lhs, rhs)) = split_hs_top_eq(wl) {
            let name = lhs.trim().replace('\'', "_prime");
            if !name.is_empty() && !name.contains(' ') {
                where_decls.push((name, rhs.trim().to_string()));
            }
        }
    }

    if main_lines.is_empty() {
        return None;
    }

    let first_line = main_lines[0].1.trim();

    // Check guarded multi-line clause:
    //   classify n
    //     | n < 0 = "negative"
    //     | otherwise = "positive"
    let has_guards = main_lines
        .iter()
        .any(|(_, l)| l.trim_start().starts_with('|'))
        || (split_hs_top_eq(first_line).is_none()
            && main_lines.len() > 1
            && main_lines[1].1.trim_start().starts_with('|'));

    if has_guards {
        // Header is either all of line 0 or before first `|`
        let (hdr_part, inline_guard) = match first_line.find('|') {
            Some(pos) => (first_line[..pos].trim(), Some(first_line[pos..].trim())),
            None => (first_line, None),
        };
        let (fname, pats) = parse_clause_head(hdr_part)?;
        let mut guards = Vec::new();
        let mut guard_lines: Vec<String> = Vec::new();
        if let Some(ig) = inline_guard {
            guard_lines.push(ig.to_string());
        }
        for (_, l) in main_lines.iter().skip(1) {
            guard_lines.push(l.trim().to_string());
        }
        for gl in guard_lines {
            let gl = gl.trim();
            if let Some(after_pipe) = gl.strip_prefix('|') {
                if let Some((cond, rhs)) = split_hs_top_eq(after_pipe) {
                    guards.push((Some(cond.trim().to_string()), rhs.trim().to_string()));
                }
            }
        }
        return Some((
            fname,
            HsClause {
                line: decl.line,
                pats,
                guards,
                where_decls,
                is_do: false,
                do_lines: Vec::new(),
            },
        ));
    }

    // Standard `head = body` (possibly `head = do\n  stmt1\n  stmt2`)
    let (lhs, rhs_first) = split_hs_top_eq(first_line)?;
    let (fname, pats) = parse_clause_head(lhs.trim())?;
    let rhs_trim = rhs_first.trim();

    if rhs_trim == "do" || rhs_trim.starts_with("do ") || rhs_trim.starts_with("do{") {
        let mut do_lines = Vec::new();
        let after_do = rhs_trim.strip_prefix("do").unwrap_or("").trim();
        if !after_do.is_empty() {
            let stripped = after_do
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .unwrap_or(after_do);
            for part in split_hs_top_level(stripped, ';') {
                let pt = part.trim();
                if !pt.is_empty() {
                    do_lines.push((main_lines[0].0, pt.to_string()));
                }
            }
        }
        for (ln, l) in main_lines.iter().skip(1) {
            let t = l.trim();
            if !t.is_empty() {
                do_lines.push((*ln, t.to_string()));
            }
        }
        return Some((
            fname,
            HsClause {
                line: decl.line,
                pats,
                guards: Vec::new(),
                where_decls,
                is_do: true,
                do_lines,
            },
        ));
    }

    // Single expression (possibly spanning continuation lines)
    let mut rhs_full = rhs_trim.to_string();
    for (_, l) in main_lines.iter().skip(1) {
        rhs_full.push(' ');
        rhs_full.push_str(l.trim());
    }
    Some((
        fname,
        HsClause {
            line: decl.line,
            pats,
            guards: vec![(None, rhs_full.trim().to_string())],
            where_decls,
            is_do: false,
            do_lines: Vec::new(),
        },
    ))
}

fn parse_clause_head(head: &str) -> Option<(String, Vec<HsPat>)> {
    let toks = lex_haskell(head);
    if toks.is_empty() {
        return None;
    }
    let fname = match &toks[0].kind {
        HTokKind::Ident(n) => n.clone(),
        _ => return None,
    };
    let mut pats = Vec::new();
    let mut i = 1usize;
    while i < toks.len() && toks[i].kind != HTokKind::Eof {
        match &toks[i].kind {
            HTokKind::Ident(v) if v == "_" => {
                pats.push(HsPat::Wild);
                i += 1;
            }
            HTokKind::Ident(v) => {
                pats.push(HsPat::Var(v.clone()));
                i += 1;
            }
            HTokKind::Int(n) => {
                pats.push(HsPat::Int(*n));
                i += 1;
            }
            HTokKind::Float(f) => {
                pats.push(HsPat::Float(*f));
                i += 1;
            }
            HTokKind::Bool(b) => {
                pats.push(HsPat::Bool(*b));
                i += 1;
            }
            HTokKind::Str(s) => {
                pats.push(HsPat::Str(s.clone()));
                i += 1;
            }
            HTokKind::LParen => {
                // Handle negative number pattern `(-1)` or parenthesized variable `(x)`
                i += 1;
                if i + 1 < toks.len() && toks[i].kind == HTokKind::Minus {
                    i += 1;
                    if let HTokKind::Int(n) = toks[i].kind {
                        pats.push(HsPat::Int(-n));
                        i += 1;
                    } else if let HTokKind::Float(f) = toks[i].kind {
                        pats.push(HsPat::Float(-f));
                        i += 1;
                    }
                } else if i < toks.len() {
                    if let HTokKind::Ident(v) = &toks[i].kind {
                        pats.push(if v == "_" {
                            HsPat::Wild
                        } else {
                            HsPat::Var(v.clone())
                        });
                        i += 1;
                    }
                }
                while i < toks.len() && toks[i].kind != HTokKind::RParen {
                    i += 1;
                }
                if i < toks.len() {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    Some((fname, pats))
}

fn parse_do_block(
    path: &Path,
    do_lines: &[(usize, String)],
    ctx: &HsCtx,
) -> CompilerResult<Vec<LangStmt>> {
    let mut stmts = Vec::new();
    for (ln, line) in do_lines {
        let t = line.trim();
        if t.is_empty() || t == "return ()" || t == "pure ()" {
            continue;
        }
        let loc = SourceLoc::line_col(path, *ln, 1);

        // `let x = expr` inside `do`
        if let Some(rest) = t.strip_prefix("let ") {
            for binding in split_hs_top_level(rest, ';') {
                if let Some((lhs, rhs)) = split_hs_top_eq(binding) {
                    let vname = lhs.trim().replace('\'', "_prime");
                    let init = parse_haskell_expr(path, *ln, rhs.trim(), ctx)?;
                    stmts.push(LangStmt::Var {
                        name: vname,
                        ty: None,
                        init,
                        loc: loc.clone(),
                    });
                }
            }
            continue;
        }

        // `x <- expr` monadic bind inside `do`
        if let Some((lhs, rhs)) = t.split_once("<-") {
            let vname = lhs.trim().replace('\'', "_prime");
            let init = parse_haskell_expr(path, *ln, rhs.trim(), ctx)?;
            stmts.push(LangStmt::Var {
                name: vname,
                ty: None,
                init,
                loc,
            });
            continue;
        }

        let expr = parse_haskell_expr(path, *ln, t, ctx)?;
        stmts.push(LangStmt::Expr(expr));
    }
    Ok(stmts)
}

// ============================================================================
// Expression Parser (Haskell Precedence + Function Application + `$` + `let/in` + `if/then/else` + `case/of`)
// ============================================================================

struct HExprParser<'a> {
    path: &'a Path,
    line: usize,
    toks: Vec<HTok>,
    pos: usize,
    ctx: &'a HsCtx,
}

fn parse_haskell_expr(
    path: &Path,
    line: usize,
    src: &str,
    ctx: &HsCtx,
) -> CompilerResult<LangExpr> {
    let toks = lex_haskell(src);
    let mut p = HExprParser {
        path,
        line,
        toks,
        pos: 0,
        ctx,
    };
    p.parse_dollar()
}

impl<'a> HExprParser<'a> {
    fn peek(&self) -> &HTokKind {
        self.toks
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&HTokKind::Eof)
    }

    fn peek_ident(&self, kw: &str) -> bool {
        matches!(self.peek(), HTokKind::Ident(s) if s == kw)
    }

    fn loc(&self) -> SourceLoc {
        let col = self.toks.get(self.pos).map(|t| t.col).unwrap_or(1);
        SourceLoc::line_col(self.path, self.line, col)
    }

    fn bump(&mut self) -> HTokKind {
        let k = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        k
    }

    /// `$` right-associative lowest-precedence application (`putStrLn $ "hi " ++ name`)
    fn parse_dollar(&mut self) -> CompilerResult<LangExpr> {
        if self.peek_ident("if") {
            return self.parse_if_expr();
        }
        if self.peek_ident("let") {
            return self.parse_let_in_expr();
        }
        if self.peek_ident("case") {
            return self.parse_case_expr();
        }
        let lhs = self.parse_or()?;
        if matches!(self.peek(), HTokKind::Dollar) {
            let loc = self.loc();
            self.bump();
            let rhs = self.parse_dollar()?;
            return Ok(apply_haskell_call(lhs, vec![rhs], &loc, self.ctx));
        }
        Ok(lhs)
    }

    fn parse_if_expr(&mut self) -> CompilerResult<LangExpr> {
        self.bump(); // `if`
        let cond = self.parse_dollar()?;
        if self.peek_ident("then") {
            self.bump();
        }
        let then_e = self.parse_dollar()?;
        if self.peek_ident("else") {
            self.bump();
        }
        let else_e = self.parse_dollar()?;
        Ok(LangExpr::Ternary(
            Box::new(cond),
            Box::new(then_e),
            Box::new(else_e),
        ))
    }

    fn parse_let_in_expr(&mut self) -> CompilerResult<LangExpr> {
        self.bump(); // `let`
        // Collect simple `name = expr` bindings until `in`
        let mut bindings: Vec<(String, LangExpr)> = Vec::new();
        while !self.peek_ident("in") && !matches!(self.peek(), HTokKind::Eof) {
            let name = match self.bump() {
                HTokKind::Ident(n) => n,
                _ => break,
            };
            if matches!(self.peek(), HTokKind::Eq) {
                self.bump();
            }
            let val = self.parse_or()?;
            bindings.push((name, val));
            if matches!(self.peek(), HTokKind::Semi) {
                self.bump();
            }
        }
        if self.peek_ident("in") {
            self.bump();
        }
        let mut body = self.parse_dollar()?;
        // Inline `let` bindings cleanly into the body expression (right-to-left)
        for (name, val) in bindings.into_iter().rev() {
            body = subst_ident_expr(body, &name, &val);
        }
        Ok(body)
    }

    fn parse_case_expr(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        self.bump(); // `case`
        let scrutinee = self.parse_or()?;
        if self.peek_ident("of") {
            self.bump();
        }
        if matches!(self.peek(), HTokKind::LBrace) {
            self.bump();
        }
        let mut arms: Vec<(Option<LangExpr>, LangExpr)> = Vec::new();
        while !matches!(self.peek(), HTokKind::RBrace | HTokKind::Eof | HTokKind::RParen) {
            let pat_cond = match self.peek().clone() {
                HTokKind::Ident(ref s) if s == "_" => {
                    self.bump();
                    None
                }
                HTokKind::Int(n) => {
                    self.bump();
                    Some(LangExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(scrutinee.clone()),
                        Box::new(LangExpr::Int64(n)),
                    ))
                }
                HTokKind::Bool(b) => {
                    self.bump();
                    Some(LangExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(scrutinee.clone()),
                        Box::new(LangExpr::Bool(b)),
                    ))
                }
                HTokKind::Str(s) => {
                    self.bump();
                    Some(LangExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(scrutinee.clone()),
                        Box::new(LangExpr::Str(s)),
                    ))
                }
                HTokKind::Ident(_) => {
                    self.bump();
                    None
                }
                _ => break,
            };
            if matches!(self.peek(), HTokKind::Arrow) {
                self.bump();
            }
            let arm_expr = self.parse_dollar()?;
            arms.push((pat_cond, arm_expr));
            if matches!(self.peek(), HTokKind::Semi) {
                self.bump();
            }
        }
        if matches!(self.peek(), HTokKind::RBrace) {
            self.bump();
        }
        let mut acc = LangExpr::Int64(0);
        for (cond_opt, expr) in arms.into_iter().rev() {
            acc = match cond_opt {
                Some(c) => LangExpr::Ternary(Box::new(c), Box::new(expr), Box::new(acc)),
                None => expr,
            };
        }
        let _ = loc;
        Ok(acc)
    }

    fn parse_or(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), HTokKind::PipePipe) {
            self.bump();
            let rhs = self.parse_and()?;
            lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_cmp()?;
        while matches!(self.peek(), HTokKind::AmpAmp) {
            self.bump();
            let rhs = self.parse_cmp()?;
            lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_concat()?;
        while let Some(op) = match self.peek() {
            HTokKind::EqEq => Some(BinaryOp::Eq),
            HTokKind::SlashEq => Some(BinaryOp::Neq),
            HTokKind::Lt => Some(BinaryOp::Lt),
            HTokKind::LtEq => Some(BinaryOp::Le),
            HTokKind::Gt => Some(BinaryOp::Gt),
            HTokKind::GtEq => Some(BinaryOp::Ge),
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
        while matches!(self.peek(), HTokKind::PlusPlus) {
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
            HTokKind::Plus => Some(BinaryOp::Add),
            HTokKind::Minus => Some(BinaryOp::Sub),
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
        loop {
            match self.peek().clone() {
                HTokKind::Star => {
                    self.bump();
                    let rhs = self.parse_pow()?;
                    lhs = LangExpr::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs));
                }
                HTokKind::Slash => {
                    self.bump();
                    let rhs = self.parse_pow()?;
                    lhs = LangExpr::Binary(
                        BinaryOp::Div,
                        Box::new(LangExpr::Cast(Box::new(lhs), LangType::F64)),
                        Box::new(LangExpr::Cast(Box::new(rhs), LangType::F64)),
                    );
                }
                HTokKind::BacktickOp(op) => {
                    let loc = self.loc();
                    self.bump();
                    let rhs = self.parse_pow()?;
                    lhs = match op.as_str() {
                        "mod" | "rem" => {
                            LangExpr::Binary(BinaryOp::Rem, Box::new(lhs), Box::new(rhs))
                        }
                        "div" | "quot" => {
                            LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs))
                        }
                        other => LangExpr::Call {
                            callee: other.to_string(),
                            args: vec![lhs, rhs],
                            loc,
                        },
                    };
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_pow(&mut self) -> CompilerResult<LangExpr> {
        let lhs = self.parse_unary()?;
        if matches!(self.peek(), HTokKind::Caret | HTokKind::StarStar) {
            self.bump();
            let rhs = self.parse_pow()?;
            return Ok(LangExpr::MathBinary(
                MathBinaryOp::Pow,
                Box::new(lhs),
                Box::new(rhs),
            ));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<LangExpr> {
        if matches!(self.peek(), HTokKind::Minus) {
            self.bump();
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        self.parse_app()
    }

    /// Haskell juxtaposition application: `f a b c`
    fn parse_app(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        let head = self.parse_atom()?;
        let mut args = Vec::new();
        while self.can_start_atom() {
            args.push(self.parse_atom()?);
        }
        if args.is_empty() {
            Ok(head)
        } else {
            Ok(apply_haskell_call(head, args, &loc, self.ctx))
        }
    }

    fn can_start_atom(&self) -> bool {
        match self.peek() {
            HTokKind::Ident(s) => !matches!(
                s.as_str(),
                "then" | "else" | "in" | "of" | "where" | "do" | "let" | "if" | "case"
            ),
            HTokKind::Con(_)
            | HTokKind::Int(_)
            | HTokKind::Float(_)
            | HTokKind::Bool(_)
            | HTokKind::Str(_)
            | HTokKind::LParen
            | HTokKind::LBracket => true,
            _ => false,
        }
    }

    fn parse_atom(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.bump() {
            HTokKind::Int(v) => Ok(LangExpr::Int64(v)),
            HTokKind::Float(v) => Ok(LangExpr::Num(v)),
            HTokKind::Bool(b) => Ok(LangExpr::Bool(b)),
            HTokKind::Str(s) => Ok(LangExpr::Str(s)),
            HTokKind::Ident(name) => Ok(LangExpr::Ident(name, loc)),
            HTokKind::Con(name) => Ok(LangExpr::Ident(name, loc)),
            HTokKind::LParen => {
                if matches!(self.peek(), HTokKind::RParen) {
                    self.bump();
                    return Ok(LangExpr::Int64(0));
                }
                let first = self.parse_dollar()?;
                if matches!(self.peek(), HTokKind::Comma) {
                    let mut elems = vec![first];
                    while matches!(self.peek(), HTokKind::Comma) {
                        self.bump();
                        elems.push(self.parse_dollar()?);
                    }
                    if matches!(self.peek(), HTokKind::RParen) {
                        self.bump();
                    }
                    return Ok(LangExpr::TupleLit(elems));
                }
                if matches!(self.peek(), HTokKind::RParen) {
                    self.bump();
                }
                Ok(first)
            }
            HTokKind::LBracket => {
                let mut elems = Vec::new();
                while !matches!(self.peek(), HTokKind::RBracket | HTokKind::Eof) {
                    elems.push(self.parse_dollar()?);
                    if matches!(self.peek(), HTokKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                if matches!(self.peek(), HTokKind::RBracket) {
                    self.bump();
                }
                Ok(LangExpr::ArrayLit(elems, None))
            }
            other => Err(CompilerError::Parse {
                loc,
                message: format!("unexpected Haskell token: {other:?}"),
            }),
        }
    }
}

fn apply_haskell_call(
    head: LangExpr,
    args: Vec<LangExpr>,
    loc: &SourceLoc,
    ctx: &HsCtx,
) -> LangExpr {
    if let LangExpr::Ident(name, _) = head {
        // Record constructor (`Point 3.0 4.0`)
        if let Some((struct_name, _)) = ctx.constructors.get(&name) {
            return LangExpr::NewClass {
                name: struct_name.clone(),
                args,
                loc: loc.clone(),
            };
        }
        // Record field accessor (`px pt` -> `pt.px`)
        if ctx.field_accessors.contains(&name) && args.len() == 1 {
            return LangExpr::Field {
                object: Box::new(args.into_iter().next().unwrap()),
                field: name,
                loc: loc.clone(),
            };
        }
        // Standard Prelude & IO builtins
        match name.as_str() {
            "putStrLn" | "putStr" | "print" => {
                return LangExpr::Print {
                    is_stderr: false,
                    args,
                };
            }
            "show" if args.len() == 1 => {
                return LangExpr::ToString(Box::new(args.into_iter().next().unwrap()));
            }
            "not" if args.len() == 1 => {
                return LangExpr::Unary(UnaryOp::Not, Box::new(args.into_iter().next().unwrap()));
            }
            "negate" if args.len() == 1 => {
                return LangExpr::Unary(UnaryOp::Neg, Box::new(args.into_iter().next().unwrap()));
            }
            "abs" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.into_iter().next().unwrap()));
            }
            "sqrt" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.into_iter().next().unwrap()));
            }
            "sin" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.into_iter().next().unwrap()));
            }
            "cos" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.into_iter().next().unwrap()));
            }
            "tan" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(args.into_iter().next().unwrap()));
            }
            "exp" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.into_iter().next().unwrap()));
            }
            "log" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.into_iter().next().unwrap()));
            }
            "floor" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(args.into_iter().next().unwrap()));
            }
            "ceiling" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(args.into_iter().next().unwrap()));
            }
            "round" if args.len() == 1 => {
                return LangExpr::MathUnary(MathUnaryOp::Round, Box::new(args.into_iter().next().unwrap()));
            }
            "fromIntegral" | "realToFrac" if args.len() == 1 => {
                return LangExpr::Cast(Box::new(args.into_iter().next().unwrap()), LangType::F64);
            }
            "truncate" if args.len() == 1 => {
                return LangExpr::Cast(Box::new(args.into_iter().next().unwrap()), LangType::I64);
            }
            "min" if args.len() == 2 => {
                let mut it = args.into_iter();
                return LangExpr::MathBinary(
                    MathBinaryOp::Min,
                    Box::new(it.next().unwrap()),
                    Box::new(it.next().unwrap()),
                );
            }
            "max" if args.len() == 2 => {
                let mut it = args.into_iter();
                return LangExpr::MathBinary(
                    MathBinaryOp::Max,
                    Box::new(it.next().unwrap()),
                    Box::new(it.next().unwrap()),
                );
            }
            "mod" | "rem" if args.len() == 2 => {
                let mut it = args.into_iter();
                return LangExpr::Binary(
                    BinaryOp::Rem,
                    Box::new(it.next().unwrap()),
                    Box::new(it.next().unwrap()),
                );
            }
            "div" | "quot" if args.len() == 2 => {
                let mut it = args.into_iter();
                return LangExpr::Binary(
                    BinaryOp::Div,
                    Box::new(it.next().unwrap()),
                    Box::new(it.next().unwrap()),
                );
            }
            "length" if args.len() == 1 => {
                return LangExpr::Len(Box::new(args.into_iter().next().unwrap()));
            }
            "null" if args.len() == 1 => {
                return LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(LangExpr::Len(Box::new(args.into_iter().next().unwrap()))),
                    Box::new(LangExpr::Int64(0)),
                );
            }
            "head" if args.len() == 1 => {
                return LangExpr::Index {
                    object: Box::new(args.into_iter().next().unwrap()),
                    index: Box::new(LangExpr::Int64(0)),
                    loc: loc.clone(),
                };
            }
            "even" if args.len() == 1 => {
                return LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(LangExpr::Binary(
                        BinaryOp::Rem,
                        Box::new(args.into_iter().next().unwrap()),
                        Box::new(LangExpr::Int64(2)),
                    )),
                    Box::new(LangExpr::Int64(0)),
                );
            }
            "odd" if args.len() == 1 => {
                return LangExpr::Binary(
                    BinaryOp::Neq,
                    Box::new(LangExpr::Binary(
                        BinaryOp::Rem,
                        Box::new(args.into_iter().next().unwrap()),
                        Box::new(LangExpr::Int64(2)),
                    )),
                    Box::new(LangExpr::Int64(0)),
                );
            }
            "id" if args.len() == 1 => return args.into_iter().next().unwrap(),
            "const" if args.len() == 2 => return args.into_iter().next().unwrap(),
            _ => {
                return LangExpr::Call {
                    callee: name,
                    args,
                    loc: loc.clone(),
                };
            }
        }
    }
    head
}

fn subst_ident_expr(expr: LangExpr, target: &str, replacement: &LangExpr) -> LangExpr {
    match expr {
        LangExpr::Ident(ref n, _) if n == target => replacement.clone(),
        LangExpr::Unary(op, e) => {
            LangExpr::Unary(op, Box::new(subst_ident_expr(*e, target, replacement)))
        }
        LangExpr::Binary(op, l, r) => LangExpr::Binary(
            op,
            Box::new(subst_ident_expr(*l, target, replacement)),
            Box::new(subst_ident_expr(*r, target, replacement)),
        ),
        LangExpr::Logical(op, l, r) => LangExpr::Logical(
            op,
            Box::new(subst_ident_expr(*l, target, replacement)),
            Box::new(subst_ident_expr(*r, target, replacement)),
        ),
        LangExpr::Ternary(c, t, e) => LangExpr::Ternary(
            Box::new(subst_ident_expr(*c, target, replacement)),
            Box::new(subst_ident_expr(*t, target, replacement)),
            Box::new(subst_ident_expr(*e, target, replacement)),
        ),
        LangExpr::Call { callee, args, loc } => LangExpr::Call {
            callee,
            args: args
                .into_iter()
                .map(|a| subst_ident_expr(a, target, replacement))
                .collect(),
            loc,
        },
        LangExpr::Field { object, field, loc } => LangExpr::Field {
            object: Box::new(subst_ident_expr(*object, target, replacement)),
            field,
            loc,
        },
        LangExpr::Index { object, index, loc } => LangExpr::Index {
            object: Box::new(subst_ident_expr(*object, target, replacement)),
            index: Box::new(subst_ident_expr(*index, target, replacement)),
            loc,
        },
        LangExpr::Print { is_stderr, args } => LangExpr::Print {
            is_stderr,
            args: args
                .into_iter()
                .map(|a| subst_ident_expr(a, target, replacement))
                .collect(),
        },
        LangExpr::ToString(e) => {
            LangExpr::ToString(Box::new(subst_ident_expr(*e, target, replacement)))
        }
        LangExpr::Cast(e, ty) => {
            LangExpr::Cast(Box::new(subst_ident_expr(*e, target, replacement)), ty)
        }
        LangExpr::Len(e) => LangExpr::Len(Box::new(subst_ident_expr(*e, target, replacement))),
        LangExpr::MathUnary(op, e) => {
            LangExpr::MathUnary(op, Box::new(subst_ident_expr(*e, target, replacement)))
        }
        LangExpr::MathBinary(op, l, r) => LangExpr::MathBinary(
            op,
            Box::new(subst_ident_expr(*l, target, replacement)),
            Box::new(subst_ident_expr(*r, target, replacement)),
        ),
        LangExpr::NewClass { name, args, loc } => LangExpr::NewClass {
            name,
            args: args
                .into_iter()
                .map(|a| subst_ident_expr(a, target, replacement))
                .collect(),
            loc,
        },
        LangExpr::ArrayLit(elems, hint) => LangExpr::ArrayLit(
            elems
                .into_iter()
                .map(|a| subst_ident_expr(a, target, replacement))
                .collect(),
            hint,
        ),
        other => other,
    }
}

// ============================================================================
// String Splitting Helpers
// ============================================================================

fn split_hs_coloncolon(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_str = !in_str;
        } else if !in_str {
            if matches!(b, b'(' | b'[' | b'{') {
                depth += 1;
            } else if matches!(b, b')' | b']' | b'}') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b':' && bytes[i + 1] == b':' {
                return Some((&s[..i], &s[i + 2..]));
            }
        }
        i += 1;
    }
    None
}

fn split_hs_arrows(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if matches!(b, b')' | b']' | b'}') && depth > 0 {
            depth -= 1;
        } else if depth == 0 && b == b'-' && bytes[i + 1] == b'>' {
            out.push(&s[start..i]);
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

fn split_hs_top_eq(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_str = !in_str;
        } else if !in_str {
            if matches!(b, b'(' | b'[' | b'{') {
                depth += 1;
            } else if matches!(b, b')' | b']' | b'}') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == b'=' {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if !matches!(prev, b'=' | b'/' | b'<' | b'>') && !matches!(next, b'=' | b'>') {
                    return Some((&s[..i], &s[i + 1..]));
                }
            }
        }
        i += 1;
    }
    None
}

fn split_hs_top_level(s: &str, delim: char) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_str = !in_str;
        } else if !in_str {
            if matches!(b, b'(' | b'[' | b'{') {
                depth += 1;
            } else if matches!(b, b')' | b']' | b'}') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && b == delim as u8 {
                out.push(&s[start..i]);
                start = i + 1;
            }
        }
    }
    out.push(&s[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_haskell_pattern_matching_guards_records_and_do() {
        let src = r#"
module Main where

data Point = Point { px :: Double, py :: Double } deriving (Show)

fib :: Int -> Int
fib 0 = 0
fib 1 = 1
fib n = fib (n - 1) + fib (n - 2)

classify :: Int -> String
classify n
  | n < 0     = "negative"
  | n == 0    = "zero"
  | otherwise = "positive"

norm :: Point -> Double
norm p = sqrt (px p ^ 2 + py p ^ 2)

main :: IO ()
main = do
  let pt = Point 3.0 4.0
  let ans = let a = fib 10 in a + 0
  putStrLn $ "fib(10)=" ++ show ans ++ " classify(5)=" ++ classify 5 ++ " norm=" ++ show (norm pt)
"#;
        let ir = compile_haskell_source(src, "Main").expect("haskell compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
