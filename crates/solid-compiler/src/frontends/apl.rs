//! Solid-focused APL ("A Programming Language") frontend (`solid build --apl` / `solid run --apl`).
//!
//! Packaging standard: APL scripts & workspaces (`*.apl`, `*.aplf`, `*.apln`, `*.dyalog`,
//! optional sibling `solid.toml`).
//!
//! Supported authentic APL idioms:
//! - True right-to-left evaluation order (`2 × 3 + 4` = `14`, overridden by `(...)`)
//! - Lamp comments `⍝ ...` to end of line, diamond `⋄` statement separators
//! - High-minus negative literals (`¯5`, `¯3.14`), `'...'` strings (doubled `''` escapes)
//! - Numeric strand vectors (`1 2 3 4 5`) and `[1, 2, 3]`, 1-based indexing `v[i]`
//! - Assignment (`x ← expr` / `x <- expr`), Quad output (`⎕ ← expr`), implicit top-level expression output
//! - Direct functions (dfns) `{ ... }` with `⍵` (right arg), `⍺` (left arg), `∇` (self-recursion), and guards (`cond : result`)
//! - Primitives: `+`, `-`/`−`, `×`, `÷`, `*` (power/exp), `⍟` (log), `|` (abs/mod), `⌈` (ceil/max), `⌊` (floor/min),
//!   `○` (pi/sin/cos/tan), `!` (factorial), `=`, `≠`, `<`, `≤`, `>`, `≥`, `∧`, `∨`, `∼`/`~`,
//!   `⍳` (iota `1..n`), `⍴`/`≢` (tally/length), `,` (catenate), `⊃`/`↑` (first)
//! - Reductions: `+/` (sum), `×/` (product), `⌈/` (max), `⌊/` (min)

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct AplFrontend;

const APL_EXTS: &[&str] = &["apl", "aplf", "apln", "dyalog"];

impl LanguageFrontend for AplFrontend {
    fn language(&self) -> Language {
        Language::Apl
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

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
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
            .unwrap_or_else(|| "apl-app".to_string());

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
            if APL_EXTS.contains(&ext.as_str()) {
                src_files.push(abs);
            }
        } else {
            collect_files_by_ext(&project_root, APL_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no APL source files (.apl/.aplf/.apln/.dyalog) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_apl_files(&loaded)?;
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

pub fn compile_apl_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.apl")), source.to_string())];
    let module = parse_apl_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// APL Unicode Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum AplTokKind {
    Ident(String),
    Omega,   // ⍵
    Alpha,   // ⍺
    Del,     // ∇ (recursive self-reference in dfn)
    Quad,    // ⎕ (stdout/stdin)
    Num(f64),
    Str(String),
    Assign,  // ← or <-
    Colon,   // : (guard separator)
    Diamond, // ⋄
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Slash,   // / (reduce operator)
    // APL primitive glyphs
    Plus,    // +
    Minus,   // - or −
    Times,   // ×
    Divide,  // ÷
    Star,    // *
    Log,     // ⍟
    Stile,   // |
    Ceil,    // ⌈
    Floor,   // ⌊
    Circle,  // ○
    Bang,    // !
    Eq,      // =
    Neq,     // ≠
    Lt,      // <
    Le,      // ≤
    Gt,      // >
    Ge,      // ≥
    And,     // ∧
    Or,      // ∨
    Not,     // ∼ or ~
    Iota,    // ⍳
    Rho,     // ⍴
    Tally,   // ≢
    First,   // ⊃ or ↑
    Eof,
}

#[derive(Debug, Clone)]
struct AplTok {
    kind: AplTokKind,
    line: usize,
    col: usize,
}

fn lex_apl(src: &str) -> Vec<AplTok> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\n' {
            toks.push(AplTok {
                kind: AplTokKind::Diamond,
                line,
                col,
            });
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        // APL lamp comment `⍝` to end of line
        if ch == '⍝' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        let start_col = col;

        // String literal `'...'` (doubled `''` escapes `'`) or `"..."`
        if ch == '\'' || ch == '"' {
            let quote = ch;
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < chars.len() {
                if chars[i] == quote {
                    if i + 1 < chars.len() && chars[i + 1] == quote {
                        s.push(quote);
                        i += 2;
                        col += 2;
                        continue;
                    }
                    i += 1;
                    col += 1;
                    break;
                }
                s.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(AplTok {
                kind: AplTokKind::Str(s),
                line,
                col: start_col,
            });
            continue;
        }

        // Numbers (including APL high-minus `¯5`, `¯3.14`, scientific `1e5`, `1e¯3`)
        if ch.is_ascii_digit()
            || (ch == '¯' && i + 1 < chars.len() && (chars[i + 1].is_ascii_digit() || chars[i + 1] == '.'))
            || (ch == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let mut num_s = String::new();
            if ch == '¯' {
                num_s.push('-');
                i += 1;
                col += 1;
            }
            while i < chars.len() && chars[i].is_ascii_digit() {
                num_s.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i < chars.len() && chars[i] == '.' {
                num_s.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num_s.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                num_s.push('e');
                i += 1;
                col += 1;
                if i < chars.len() && (chars[i] == '¯' || chars[i] == '-' || chars[i] == '+') {
                    num_s.push(if chars[i] == '¯' { '-' } else { chars[i] });
                    i += 1;
                    col += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num_s.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            let v = num_s.parse::<f64>().unwrap_or(0.0);
            toks.push(AplTok {
                kind: AplTokKind::Num(v),
                line,
                col: start_col,
            });
            continue;
        }

        // ASCII fallback assignment `<-`
        if ch == '<' && i + 1 < chars.len() && chars[i + 1] == '-' {
            toks.push(AplTok {
                kind: AplTokKind::Assign,
                line,
                col: start_col,
            });
            i += 2;
            col += 2;
            continue;
        }
        // ASCII fallbacks `<=`, `>=`, `!=`
        if ch == '<' && i + 1 < chars.len() && chars[i + 1] == '=' {
            toks.push(AplTok { kind: AplTokKind::Le, line, col: start_col });
            i += 2; col += 2; continue;
        }
        if ch == '>' && i + 1 < chars.len() && chars[i + 1] == '=' {
            toks.push(AplTok { kind: AplTokKind::Ge, line, col: start_col });
            i += 2; col += 2; continue;
        }
        if ch == '!' && i + 1 < chars.len() && chars[i + 1] == '=' {
            toks.push(AplTok { kind: AplTokKind::Neq, line, col: start_col });
            i += 2; col += 2; continue;
        }

        // Single-char APL glyphs & punctuation
        let glyph = match ch {
            '⍵' => Some(AplTokKind::Omega),
            '⍺' => Some(AplTokKind::Alpha),
            '∇' => Some(AplTokKind::Del),
            '⎕' => Some(AplTokKind::Quad),
            '←' => Some(AplTokKind::Assign),
            ':' => Some(AplTokKind::Colon),
            '⋄' | ';' => Some(AplTokKind::Diamond),
            '(' => Some(AplTokKind::LParen),
            ')' => Some(AplTokKind::RParen),
            '[' => Some(AplTokKind::LBracket),
            ']' => Some(AplTokKind::RBracket),
            '{' => Some(AplTokKind::LBrace),
            '}' => Some(AplTokKind::RBrace),
            ',' => Some(AplTokKind::Comma),
            '/' => Some(AplTokKind::Slash),
            '+' => Some(AplTokKind::Plus),
            '-' | '−' => Some(AplTokKind::Minus),
            '×' => Some(AplTokKind::Times),
            '÷' => Some(AplTokKind::Divide),
            '*' => Some(AplTokKind::Star),
            '⍟' => Some(AplTokKind::Log),
            '|' => Some(AplTokKind::Stile),
            '⌈' => Some(AplTokKind::Ceil),
            '⌊' => Some(AplTokKind::Floor),
            '○' => Some(AplTokKind::Circle),
            '!' => Some(AplTokKind::Bang),
            '=' => Some(AplTokKind::Eq),
            '≠' => Some(AplTokKind::Neq),
            '<' => Some(AplTokKind::Lt),
            '≤' => Some(AplTokKind::Le),
            '>' => Some(AplTokKind::Gt),
            '≥' => Some(AplTokKind::Ge),
            '∧' => Some(AplTokKind::And),
            '∨' => Some(AplTokKind::Or),
            '∼' | '~' => Some(AplTokKind::Not),
            '⍳' => Some(AplTokKind::Iota),
            '⍴' => Some(AplTokKind::Rho),
            '≢' => Some(AplTokKind::Tally),
            '⊃' | '↑' => Some(AplTokKind::First),
            _ => None,
        };
        if let Some(kind) = glyph {
            toks.push(AplTok {
                kind,
                line,
                col: start_col,
            });
            i += 1;
            col += 1;
            continue;
        }

        // Identifiers (`[A-Za-z_∆⍙][A-Za-z0-9_∆⍙]*`)
        if ch.is_ascii_alphabetic() || ch == '_' || ch == '∆' || ch == '⍙' {
            let mut ident = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '_'
                    || chars[i] == '∆'
                    || chars[i] == '⍙')
            {
                let c = chars[i];
                if c == '∆' {
                    ident.push_str("_delta");
                } else if c == '⍙' {
                    ident.push_str("_udelta");
                } else {
                    ident.push(c);
                }
                i += 1;
                col += 1;
            }
            toks.push(AplTok {
                kind: AplTokKind::Ident(ident),
                line,
                col: start_col,
            });
            continue;
        }

        i += 1;
        col += 1;
    }

    toks.push(AplTok {
        kind: AplTokKind::Eof,
        line,
        col,
    });
    toks
}

// ============================================================================
// APL Parser & Right-to-Left Expression Lowering
// ============================================================================

#[derive(Default)]
struct AplCtx {
    /// Defined dfn arities: name -> true if dyadic (uses `⍺`), false if monadic (only `⍵`)
    dfns: HashMap<String, bool>,
    /// Variables declared in current scope
    vars: HashSet<String>,
    /// Current dfn name (for `∇` self-recursion)
    current_dfn: Option<(String, bool)>,
    /// Which builtin APL runtime helpers are needed
    need_iota: bool,
    need_sum: bool,
    need_prod: bool,
    need_max_reduce: bool,
    need_min_reduce: bool,
    need_fact: bool,
}

fn parse_apl_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut main_body: Vec<LangStmt> = Vec::new();
    let mut ctx = AplCtx::default();

    for (path, src) in files {
        let toks = lex_apl(src);
        let stmts = split_top_level_apl_stmts(&toks);

        // Pass 1: discover dfn definitions (`name ← { ... }`) in this file
        for stmt in &stmts {
            if stmt.len() >= 4
                && matches!(stmt[0].kind, AplTokKind::Ident(_))
                && stmt[1].kind == AplTokKind::Assign
                && stmt[2].kind == AplTokKind::LBrace
                && stmt.last().map(|t| &t.kind) == Some(&AplTokKind::RBrace)
            {
                if let AplTokKind::Ident(ref name) = stmt[0].kind {
                    let inner = &stmt[3..stmt.len() - 1];
                    let is_dyadic = inner.iter().any(|t| t.kind == AplTokKind::Alpha);
                    ctx.dfns.insert(name.clone(), is_dyadic);
                }
            }
        }

        // Pass 2: compile dfns and top-level executable statements
        for stmt in &stmts {
            if stmt.is_empty() {
                continue;
            }
            let loc = SourceLoc::line_col(path, stmt[0].line, stmt[0].col);

            // Dfn definition: `name ← { ... }`
            if stmt.len() >= 4
                && matches!(stmt[0].kind, AplTokKind::Ident(_))
                && stmt[1].kind == AplTokKind::Assign
                && stmt[2].kind == AplTokKind::LBrace
                && stmt.last().map(|t| &t.kind) == Some(&AplTokKind::RBrace)
            {
                if let AplTokKind::Ident(ref name) = stmt[0].kind {
                    let inner = &stmt[3..stmt.len() - 1];
                    let is_dyadic = *ctx.dfns.get(name).unwrap_or(&false);
                    let f = compile_apl_dfn(path, name, is_dyadic, inner, &mut ctx)?;
                    module.functions.push(f);
                    continue;
                }
            }

            // Quad output: `⎕ ← expr`
            if stmt.len() >= 3
                && stmt[0].kind == AplTokKind::Quad
                && stmt[1].kind == AplTokKind::Assign
            {
                let expr = parse_apl_expr(path, &stmt[2..], &mut ctx)?;
                main_body.push(LangStmt::Expr(LangExpr::Print {
                    is_stderr: false,
                    args: vec![expr],
                }));
                continue;
            }

            // Variable assignment: `x ← expr`
            if stmt.len() >= 3
                && matches!(stmt[0].kind, AplTokKind::Ident(_))
                && stmt[1].kind == AplTokKind::Assign
            {
                if let AplTokKind::Ident(ref vname) = stmt[0].kind {
                    let expr = parse_apl_expr(path, &stmt[2..], &mut ctx)?;
                    if ctx.vars.insert(vname.clone()) {
                        main_body.push(LangStmt::Var {
                            name: vname.clone(),
                            ty: None,
                            init: expr,
                            loc,
                        });
                    } else {
                        main_body.push(LangStmt::Assign {
                            target: LangAssignTarget::Var(vname.clone()),
                            op: None,
                            value: expr,
                            loc,
                        });
                    }
                    continue;
                }
            }

            // Bare top-level APL expression: evaluate and implicitly display result!
            let expr = parse_apl_expr(path, stmt, &mut ctx)?;
            main_body.push(LangStmt::Expr(LangExpr::Print {
                is_stderr: false,
                args: vec![expr],
            }));
        }
    }

    // Synthesize any referenced APL runtime helper functions (`⍳`, `+/`, `×/`, `⌈/`, `⌊/`, `!`)
    let helper_loc = SourceLoc::line_col(Path::new("<apl-prelude>"), 1, 1);
    if ctx.need_iota {
        module.functions.push(synth_apl_iota(helper_loc.clone()));
    }
    if ctx.need_sum {
        module.functions.push(synth_apl_reduce("__apl_sum", BinaryOp::Add, 0.0, false, helper_loc.clone()));
    }
    if ctx.need_prod {
        module.functions.push(synth_apl_reduce("__apl_prod", BinaryOp::Mul, 1.0, false, helper_loc.clone()));
    }
    if ctx.need_max_reduce {
        module.functions.push(synth_apl_minmax("__apl_max", true, helper_loc.clone()));
    }
    if ctx.need_min_reduce {
        module.functions.push(synth_apl_minmax("__apl_min", false, helper_loc.clone()));
    }
    if ctx.need_fact {
        module.functions.push(synth_apl_fact(helper_loc.clone()));
    }

    let main_loc = files
        .first()
        .map(|(p, _)| SourceLoc::line_col(p, 1, 1))
        .unwrap_or(helper_loc);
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

fn split_top_level_apl_stmts(toks: &[AplTok]) -> Vec<Vec<AplTok>> {
    let mut stmts = Vec::new();
    let mut cur = Vec::new();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;

    for t in toks {
        match t.kind {
            AplTokKind::Eof => break,
            AplTokKind::LBrace => {
                brace_depth += 1;
                cur.push(t.clone());
            }
            AplTokKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                cur.push(t.clone());
            }
            AplTokKind::LParen => {
                paren_depth += 1;
                cur.push(t.clone());
            }
            AplTokKind::RParen => {
                paren_depth = paren_depth.saturating_sub(1);
                cur.push(t.clone());
            }
            AplTokKind::LBracket => {
                bracket_depth += 1;
                cur.push(t.clone());
            }
            AplTokKind::RBracket => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(t.clone());
            }
            AplTokKind::Diamond if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                if !cur.is_empty() {
                    stmts.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(t.clone()),
        }
    }
    if !cur.is_empty() {
        stmts.push(cur);
    }
    stmts
}

fn compile_apl_dfn(
    path: &Path,
    name: &str,
    is_dyadic: bool,
    inner: &[AplTok],
    ctx: &mut AplCtx,
) -> CompilerResult<LangFunc> {
    let loc = inner
        .first()
        .map(|t| SourceLoc::line_col(path, t.line, t.col))
        .unwrap_or_else(|| SourceLoc::line_col(path, 1, 1));

    let prev_dfn = ctx.current_dfn.replace((name.to_string(), is_dyadic));
    let prev_vars = std::mem::take(&mut ctx.vars);

    let sub_stmts = split_top_level_apl_stmts(inner);
    let mut body = Vec::new();
    let total = sub_stmts.len();

    for (idx, st) in sub_stmts.iter().enumerate() {
        if st.is_empty() {
            continue;
        }
        let st_loc = SourceLoc::line_col(path, st[0].line, st[0].col);

        // APL guard: `cond : result`
        if let Some(colon_pos) = find_top_level_colon(st) {
            let cond = parse_apl_expr(path, &st[..colon_pos], ctx)?;
            let res = parse_apl_expr(path, &st[colon_pos + 1..], ctx)?;
            body.push(LangStmt::If {
                cond,
                then_body: vec![LangStmt::Return(Some(res))],
                else_body: Vec::new(),
            });
            continue;
        }

        // Local assignment inside dfn: `x ← expr`
        if st.len() >= 3
            && matches!(st[0].kind, AplTokKind::Ident(_))
            && st[1].kind == AplTokKind::Assign
        {
            if let AplTokKind::Ident(ref vname) = st[0].kind {
                let expr = parse_apl_expr(path, &st[2..], ctx)?;
                if ctx.vars.insert(vname.clone()) {
                    body.push(LangStmt::Var {
                        name: vname.clone(),
                        ty: None,
                        init: expr,
                        loc: st_loc,
                    });
                } else {
                    body.push(LangStmt::Assign {
                        target: LangAssignTarget::Var(vname.clone()),
                        op: None,
                        value: expr,
                        loc: st_loc,
                    });
                }
                continue;
            }
        }

        // Quad output inside dfn
        if st.len() >= 3 && st[0].kind == AplTokKind::Quad && st[1].kind == AplTokKind::Assign {
            let expr = parse_apl_expr(path, &st[2..], ctx)?;
            body.push(LangStmt::Expr(LangExpr::Print {
                is_stderr: false,
                args: vec![expr],
            }));
            continue;
        }

        let expr = parse_apl_expr(path, st, ctx)?;
        if idx + 1 == total {
            body.push(LangStmt::Return(Some(expr)));
        } else {
            body.push(LangStmt::Expr(expr));
        }
    }

    ctx.current_dfn = prev_dfn;
    ctx.vars = prev_vars;

    let params = if is_dyadic {
        vec![
            ("__apl_alpha".to_string(), LangType::F64),
            ("__apl_omega".to_string(), LangType::F64),
        ]
    } else {
        vec![("__apl_omega".to_string(), LangType::F64)]
    };

    Ok(LangFunc {
        name: name.to_string(),
        receiver: None,
        params,
        ret: LangType::F64,
        body,
        exported: true,
        loc,
    })
}

fn find_top_level_colon(toks: &[AplTok]) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        match t.kind {
            AplTokKind::LParen | AplTokKind::LBracket | AplTokKind::LBrace => depth += 1,
            AplTokKind::RParen | AplTokKind::RBracket | AplTokKind::RBrace => {
                depth = depth.saturating_sub(1)
            }
            AplTokKind::Colon if depth == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

// ============================================================================
// Right-to-Left APL Expression Parser
// ============================================================================

struct AplExprParser<'a> {
    path: &'a Path,
    toks: &'a [AplTok],
    pos: usize,
    ctx: &'a mut AplCtx,
}

fn parse_apl_expr(path: &Path, toks: &[AplTok], ctx: &mut AplCtx) -> CompilerResult<LangExpr> {
    let mut p = AplExprParser {
        path,
        toks,
        pos: 0,
        ctx,
    };
    p.parse_expr()
}

impl<'a> AplExprParser<'a> {
    fn peek(&self) -> &AplTokKind {
        self.toks
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&AplTokKind::Eof)
    }

    fn peek_at(&self, offset: usize) -> &AplTokKind {
        self.toks
            .get(self.pos + offset)
            .map(|t| &t.kind)
            .unwrap_or(&AplTokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        if let Some(t) = self.toks.get(self.pos) {
            SourceLoc::line_col(self.path, t.line, t.col)
        } else {
            SourceLoc::line_col(self.path, 1, 1)
        }
    }

    fn bump(&mut self) -> AplTokKind {
        let k = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        k
    }

    fn is_primitive_op(k: &AplTokKind) -> bool {
        matches!(
            k,
            AplTokKind::Plus
                | AplTokKind::Minus
                | AplTokKind::Times
                | AplTokKind::Divide
                | AplTokKind::Star
                | AplTokKind::Log
                | AplTokKind::Stile
                | AplTokKind::Ceil
                | AplTokKind::Floor
                | AplTokKind::Circle
                | AplTokKind::Bang
                | AplTokKind::Eq
                | AplTokKind::Neq
                | AplTokKind::Lt
                | AplTokKind::Le
                | AplTokKind::Gt
                | AplTokKind::Ge
                | AplTokKind::And
                | AplTokKind::Or
                | AplTokKind::Not
                | AplTokKind::Iota
                | AplTokKind::Rho
                | AplTokKind::Tally
                | AplTokKind::First
                | AplTokKind::Comma
        )
    }

    fn is_monadic_fn_start(&self) -> bool {
        match self.peek() {
            k if Self::is_primitive_op(k) => true,
            AplTokKind::Del => true,
            AplTokKind::Ident(name) => self.ctx.dfns.contains_key(name),
            _ => false,
        }
    }

    /// True APL right-to-left expression:
    /// - Reduction `f/ expr`
    /// - Monadic primitive / dfn `f expr`
    /// - Value (including numeric strand) optionally followed by dyadic `op expr` (right-associative!)
    fn parse_expr(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();

        // Reduction operator: `+/ expr`, `×/ expr`, `⌈/ expr`, `⌊/ expr`
        if Self::is_primitive_op(self.peek()) && *self.peek_at(1) == AplTokKind::Slash {
            let op = self.bump();
            self.bump(); // `/`
            let rhs = self.parse_expr()?;
            return self.lower_reduction(op, rhs, loc);
        }

        // Monadic call (primitive, `∇`, or defined dfn)
        if self.is_monadic_fn_start() {
            let head = self.bump();
            let rhs = self.parse_expr()?;
            return self.lower_monadic(head, rhs, loc);
        }

        // Parse left operand value (atom, parenthesized expr, array literal, or numeric strand `1 2 3`)
        let lhs = self.parse_value_or_strand()?;

        // Check if followed by a dyadic operator or dyadic dfn (right-associative!)
        if Self::is_primitive_op(self.peek()) && *self.peek_at(1) != AplTokKind::Slash {
            let op_loc = self.loc();
            let op = self.bump();
            let rhs = self.parse_expr()?;
            return self.lower_dyadic(op, lhs, rhs, op_loc);
        }

        if let AplTokKind::Ident(ref fname) = self.peek().clone() {
            if self.ctx.dfns.get(fname) == Some(&true) {
                let op_loc = self.loc();
                self.bump();
                let rhs = self.parse_expr()?;
                return Ok(LangExpr::Call {
                    callee: fname.clone(),
                    args: vec![lhs, rhs],
                    loc: op_loc,
                });
            }
        }

        if *self.peek() == AplTokKind::Del {
            if let Some((ref cur_name, true)) = self.ctx.current_dfn.clone() {
                let op_loc = self.loc();
                self.bump();
                let rhs = self.parse_expr()?;
                return Ok(LangExpr::Call {
                    callee: cur_name.clone(),
                    args: vec![lhs, rhs],
                    loc: op_loc,
                });
            }
        }

        Ok(lhs)
    }

    fn parse_value_or_strand(&mut self) -> CompilerResult<LangExpr> {
        // Numeric strand: `1 2 3 4` -> `ArrayLit([1.0, 2.0, 3.0, 4.0])`
        if matches!(self.peek(), AplTokKind::Num(_)) && matches!(self.peek_at(1), AplTokKind::Num(_)) {
            let mut elems = Vec::new();
            while let AplTokKind::Num(v) = *self.peek() {
                self.bump();
                elems.push(LangExpr::Num(v));
            }
            return Ok(LangExpr::ArrayLit(elems, Some(LangType::F64)));
        }

        let mut val = self.parse_atom()?;

        // 1-based APL indexing `v[i]` -> `v[i - 1]`
        while *self.peek() == AplTokKind::LBracket {
            let idx_loc = self.loc();
            self.bump();
            let idx_expr = self.parse_expr()?;
            if *self.peek() == AplTokKind::RBracket {
                self.bump();
            }
            let zero_based = LangExpr::Binary(
                BinaryOp::Sub,
                Box::new(idx_expr),
                Box::new(LangExpr::Num(1.0)),
            );
            val = LangExpr::Index {
                object: Box::new(val),
                index: Box::new(zero_based),
                loc: idx_loc,
            };
        }

        Ok(val)
    }

    fn parse_atom(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.bump() {
            AplTokKind::Num(v) => Ok(LangExpr::Num(v)),
            AplTokKind::Str(s) => Ok(LangExpr::Str(s)),
            AplTokKind::Omega => Ok(LangExpr::Ident("__apl_omega".to_string(), loc)),
            AplTokKind::Alpha => Ok(LangExpr::Ident("__apl_alpha".to_string(), loc)),
            AplTokKind::Ident(name) => Ok(LangExpr::Ident(name, loc)),
            AplTokKind::LParen => {
                let inner = self.parse_expr()?;
                if *self.peek() == AplTokKind::RParen {
                    self.bump();
                }
                Ok(inner)
            }
            AplTokKind::LBracket => {
                let mut elems = Vec::new();
                while !matches!(self.peek(), AplTokKind::RBracket | AplTokKind::Eof) {
                    elems.push(self.parse_expr()?);
                    if *self.peek() == AplTokKind::Comma {
                        self.bump();
                    }
                }
                if *self.peek() == AplTokKind::RBracket {
                    self.bump();
                }
                Ok(LangExpr::ArrayLit(elems, Some(LangType::F64)))
            }
            other => Err(CompilerError::Parse {
                loc,
                message: format!("unexpected APL token: {other:?}"),
            }),
        }
    }

    fn lower_reduction(&mut self, op: AplTokKind, rhs: LangExpr, loc: SourceLoc) -> CompilerResult<LangExpr> {
        match op {
            AplTokKind::Plus => {
                self.ctx.need_sum = true;
                Ok(LangExpr::Call {
                    callee: "__apl_sum".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Times => {
                self.ctx.need_prod = true;
                Ok(LangExpr::Call {
                    callee: "__apl_prod".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Ceil => {
                self.ctx.need_max_reduce = true;
                Ok(LangExpr::Call {
                    callee: "__apl_max".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Floor => {
                self.ctx.need_min_reduce = true;
                Ok(LangExpr::Call {
                    callee: "__apl_min".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            other => Err(CompilerError::Unsupported {
                loc,
                message: format!("unsupported APL reduction '{other:?}/'"),
            }),
        }
    }

    fn lower_monadic(&mut self, head: AplTokKind, rhs: LangExpr, loc: SourceLoc) -> CompilerResult<LangExpr> {
        match head {
            AplTokKind::Plus => Ok(rhs),
            AplTokKind::Minus => Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(rhs))),
            AplTokKind::Times => Ok(LangExpr::MathUnary(MathUnaryOp::Sign, Box::new(rhs))),
            AplTokKind::Divide => Ok(LangExpr::Binary(
                BinaryOp::Div,
                Box::new(LangExpr::Num(1.0)),
                Box::new(rhs),
            )),
            AplTokKind::Star => Ok(LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(rhs))),
            AplTokKind::Log => Ok(LangExpr::MathUnary(MathUnaryOp::Log, Box::new(rhs))),
            AplTokKind::Stile => Ok(LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(rhs))),
            AplTokKind::Ceil => Ok(LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(rhs))),
            AplTokKind::Floor => Ok(LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(rhs))),
            AplTokKind::Circle => Ok(LangExpr::Binary(
                BinaryOp::Mul,
                Box::new(LangExpr::Num(std::f64::consts::PI)),
                Box::new(rhs),
            )),
            AplTokKind::Bang => {
                self.ctx.need_fact = true;
                Ok(LangExpr::Call {
                    callee: "__apl_fact".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Not => Ok(LangExpr::Unary(UnaryOp::Not, Box::new(rhs))),
            AplTokKind::Iota => {
                self.ctx.need_iota = true;
                Ok(LangExpr::Call {
                    callee: "__apl_iota".to_string(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Rho | AplTokKind::Tally => Ok(LangExpr::Cast(
                Box::new(LangExpr::Len(Box::new(rhs))),
                LangType::F64,
            )),
            AplTokKind::First => Ok(LangExpr::Index {
                object: Box::new(rhs),
                index: Box::new(LangExpr::Int64(0)),
                loc,
            }),
            AplTokKind::Del => {
                let Some((ref cur_name, _)) = self.ctx.current_dfn.clone() else {
                    return Err(CompilerError::Parse {
                        loc,
                        message: "∇ used outside a dfn".into(),
                    });
                };
                Ok(LangExpr::Call {
                    callee: cur_name.clone(),
                    args: vec![rhs],
                    loc,
                })
            }
            AplTokKind::Ident(fname) => Ok(LangExpr::Call {
                callee: fname,
                args: vec![rhs],
                loc,
            }),
            other => Err(CompilerError::Unsupported {
                loc,
                message: format!("unsupported monadic APL function {other:?}"),
            }),
        }
    }

    fn lower_dyadic(
        &mut self,
        op: AplTokKind,
        lhs: LangExpr,
        rhs: LangExpr,
        loc: SourceLoc,
    ) -> CompilerResult<LangExpr> {
        match op {
            AplTokKind::Plus => Ok(LangExpr::Binary(BinaryOp::Add, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Minus => Ok(LangExpr::Binary(BinaryOp::Sub, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Times => Ok(LangExpr::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Divide => Ok(LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Star => Ok(LangExpr::MathBinary(MathBinaryOp::Pow, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Log => Ok(LangExpr::Binary(
                BinaryOp::Div,
                Box::new(LangExpr::MathUnary(MathUnaryOp::Log, Box::new(rhs))),
                Box::new(LangExpr::MathUnary(MathUnaryOp::Log, Box::new(lhs))),
            )),
            // APL residue `a | b` is `b mod a`!
            AplTokKind::Stile => Ok(LangExpr::Binary(BinaryOp::Rem, Box::new(rhs), Box::new(lhs))),
            AplTokKind::Ceil => Ok(LangExpr::MathBinary(MathBinaryOp::Max, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Floor => Ok(LangExpr::MathBinary(MathBinaryOp::Min, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Circle => {
                // `1○x` = sin(x), `2○x` = cos(x), `3○x` = tan(x)
                match lhs {
                    LangExpr::Num(n) if (n - 1.0).abs() < 1e-9 => {
                        Ok(LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(rhs)))
                    }
                    LangExpr::Num(n) if (n - 2.0).abs() < 1e-9 => {
                        Ok(LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(rhs)))
                    }
                    LangExpr::Num(n) if (n - 3.0).abs() < 1e-9 => {
                        Ok(LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(rhs)))
                    }
                    _ => Ok(LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(rhs))),
                }
            }
            AplTokKind::Eq => Ok(LangExpr::Binary(BinaryOp::Eq, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Neq => Ok(LangExpr::Binary(BinaryOp::Neq, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Lt => Ok(LangExpr::Binary(BinaryOp::Lt, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Le => Ok(LangExpr::Binary(BinaryOp::Le, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Gt => Ok(LangExpr::Binary(BinaryOp::Gt, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Ge => Ok(LangExpr::Binary(BinaryOp::Ge, Box::new(lhs), Box::new(rhs))),
            AplTokKind::And => Ok(LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Or => Ok(LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs))),
            AplTokKind::Comma => Ok(LangExpr::Binary(
                BinaryOp::Add,
                Box::new(LangExpr::ToString(Box::new(lhs))),
                Box::new(LangExpr::ToString(Box::new(rhs))),
            )),
            other => Err(CompilerError::Unsupported {
                loc,
                message: format!("unsupported dyadic APL operator {other:?}"),
            }),
        }
    }
}

// ============================================================================
// Synthesized APL Runtime Prelude Helpers (`⍳`, `+/`, `×/`, `⌈/`, `⌊/`, `!`)
// ============================================================================

fn synth_apl_iota(loc: SourceLoc) -> LangFunc {
    LangFunc {
        name: "__apl_iota".to_string(),
        receiver: None,
        params: vec![("n".to_string(), LangType::F64)],
        ret: LangType::Array(Box::new(LangType::F64)),
        body: vec![
            LangStmt::Var {
                name: "out".to_string(),
                ty: Some(LangType::Array(Box::new(LangType::F64))),
                init: LangExpr::ArrayLit(Vec::new(), Some(LangType::F64)),
                loc: loc.clone(),
            },
            LangStmt::ForRange {
                var: "i".to_string(),
                start: LangExpr::Num(1.0),
                end: LangExpr::Ident("n".to_string(), loc.clone()),
                inclusive: true,
                step: None,
                body: vec![LangStmt::Expr(LangExpr::MethodCall {
                    object: Box::new(LangExpr::Ident("out".to_string(), loc.clone())),
                    method: "push".to_string(),
                    args: vec![LangExpr::Ident("i".to_string(), loc.clone())],
                    loc: loc.clone(),
                })],
            },
            LangStmt::Return(Some(LangExpr::Ident("out".to_string(), loc.clone()))),
        ],
        exported: false,
        loc,
    }
}

fn synth_apl_reduce(
    name: &str,
    op: BinaryOp,
    identity: f64,
    _unused: bool,
    loc: SourceLoc,
) -> LangFunc {
    LangFunc {
        name: name.to_string(),
        receiver: None,
        params: vec![("v".to_string(), LangType::Array(Box::new(LangType::F64)))],
        ret: LangType::F64,
        body: vec![
            LangStmt::Var {
                name: "acc".to_string(),
                ty: Some(LangType::F64),
                init: LangExpr::Num(identity),
                loc: loc.clone(),
            },
            LangStmt::ForEach {
                var: "x".to_string(),
                iter: LangExpr::Ident("v".to_string(), loc.clone()),
                body: vec![LangStmt::Assign {
                    target: LangAssignTarget::Var("acc".to_string()),
                    op: None,
                    value: LangExpr::Binary(
                        op,
                        Box::new(LangExpr::Ident("acc".to_string(), loc.clone())),
                        Box::new(LangExpr::Ident("x".to_string(), loc.clone())),
                    ),
                    loc: loc.clone(),
                }],
            },
            LangStmt::Return(Some(LangExpr::Ident("acc".to_string(), loc.clone()))),
        ],
        exported: false,
        loc,
    }
}

fn synth_apl_minmax(name: &str, is_max: bool, loc: SourceLoc) -> LangFunc {
    let cmp = if is_max { BinaryOp::Gt } else { BinaryOp::Lt };
    LangFunc {
        name: name.to_string(),
        receiver: None,
        params: vec![("v".to_string(), LangType::Array(Box::new(LangType::F64)))],
        ret: LangType::F64,
        body: vec![
            LangStmt::Var {
                name: "best".to_string(),
                ty: Some(LangType::F64),
                init: LangExpr::Index {
                    object: Box::new(LangExpr::Ident("v".to_string(), loc.clone())),
                    index: Box::new(LangExpr::Int64(0)),
                    loc: loc.clone(),
                },
                loc: loc.clone(),
            },
            LangStmt::ForEach {
                var: "x".to_string(),
                iter: LangExpr::Ident("v".to_string(), loc.clone()),
                body: vec![LangStmt::If {
                    cond: LangExpr::Binary(
                        cmp,
                        Box::new(LangExpr::Ident("x".to_string(), loc.clone())),
                        Box::new(LangExpr::Ident("best".to_string(), loc.clone())),
                    ),
                    then_body: vec![LangStmt::Assign {
                        target: LangAssignTarget::Var("best".to_string()),
                        op: None,
                        value: LangExpr::Ident("x".to_string(), loc.clone()),
                        loc: loc.clone(),
                    }],
                    else_body: Vec::new(),
                }],
            },
            LangStmt::Return(Some(LangExpr::Ident("best".to_string(), loc.clone()))),
        ],
        exported: false,
        loc,
    }
}

fn synth_apl_fact(loc: SourceLoc) -> LangFunc {
    LangFunc {
        name: "__apl_fact".to_string(),
        receiver: None,
        params: vec![("n".to_string(), LangType::F64)],
        ret: LangType::F64,
        body: vec![
            LangStmt::Var {
                name: "acc".to_string(),
                ty: Some(LangType::F64),
                init: LangExpr::Num(1.0),
                loc: loc.clone(),
            },
            LangStmt::ForRange {
                var: "i".to_string(),
                start: LangExpr::Num(2.0),
                end: LangExpr::Ident("n".to_string(), loc.clone()),
                inclusive: true,
                step: None,
                body: vec![LangStmt::Assign {
                    target: LangAssignTarget::Var("acc".to_string()),
                    op: None,
                    value: LangExpr::Binary(
                        BinaryOp::Mul,
                        Box::new(LangExpr::Ident("acc".to_string(), loc.clone())),
                        Box::new(LangExpr::Ident("i".to_string(), loc.clone())),
                    ),
                    loc: loc.clone(),
                }],
            },
            LangStmt::Return(Some(LangExpr::Ident("acc".to_string(), loc.clone()))),
        ],
        exported: false,
        loc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_apl_iota_reductions_rtl_and_recursive_dfn() {
        let src = r#"
⍝ Classic APL demo: right-to-left evaluation, reductions, iota, and recursive dfn!
fib ← {
  ⍵ ≤ 1 : ⍵
  (∇ ⍵ - 1) + (∇ ⍵ - 2)
}

v ← 10 20 30 40
avg ← (+/ v) ÷ ≢ v
⎕ ← 'rtl 2×3+4 = ' , 2 × 3 + 4
⎕ ← '+/⍳10 = ' , +/ ⍳ 10
⎕ ← '×/⍳6 = ' , ×/ ⍳ 6
⎕ ← 'avg = ' , avg
⎕ ← 'fib 10 = ' , fib 10
"#;
        let ir = compile_apl_source(src, "demo").expect("apl compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
