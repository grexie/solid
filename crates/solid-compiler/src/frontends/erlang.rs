//! Solid-focused Erlang frontend (`solid build --erlang` / `solid run --erlang`).
//!
//! Packaging standard: Erlang source modules & rebar3 projects (`*.erl`, `*.escript`,
//! `rebar.config`, optional sibling `solid.toml`).
//!
//! Supported authentic Erlang idioms:
//! - Module attributes: `-module(name).`, `-export([fn/arity, ...]).`, `-define(MACRO, val).`
//! - Multi-clause pattern-matching functions with `when` guards (`fib(0) -> 0; fib(1) -> 1; fib(N) when N > 1 -> ... .`)
//! - `case Expr of Pat [when Guard] -> Body; ... end` and `if Guard -> Body; true -> Body end`
//! - Variable bindings (`X = Expr`), lists (`[1, 2, 3]`, `++`), tuples (`{A, B}`), atoms, strings
//! - Operators: `+`, `-`, `*`, `/`, `div`, `rem`, `==`, `/=`, `=:=`, `=/=`, `<`, `=<`, `>`, `>=`,
//!   `andalso`, `orelse`, `not`, `and`, `or`, `band`, `bor`, `bxor`, `bsl`, `bsr`
//! - Standard builtins: `io:format/1,2`, `lists:sum/1`, `lists:seq/2`, `lists:reverse/1`,
//!   `length/1`, `hd/1`, `abs/1`, `max/2`, `min/2`, `trunc/1`, `round/1`, `math:sqrt/1`, `math:pow/2`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct ErlangFrontend;

const ERLANG_EXTS: &[&str] = &["erl", "escript"];

impl LanguageFrontend for ErlangFrontend {
    fn language(&self) -> Language {
        Language::Erlang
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
            if ERLANG_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, ERLANG_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Erlang source files (.erl/.escript) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let mod_name = loaded.iter().find_map(|(_, s)| extract_erlang_module_name(s));
        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(mod_name)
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
            .unwrap_or_else(|| "erlang-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_erlang_files(&loaded)?;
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

pub fn compile_erlang_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.erl")), source.to_string())];
    let module = parse_erlang_files(&loaded)?;
    lower_lang_module(module)
}

fn extract_erlang_module_name(src: &str) -> Option<String> {
    for line in src.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("-module(") {
            if let Some(end) = rest.find(')') {
                let name = rest[..end].trim().trim_matches('\'');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

// ============================================================================
// Erlang Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum ETokKind {
    Atom(String),   // lowercase identifier or 'quoted atom'
    Var(String),    // Uppercase or _var
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Dot,
    Colon,
    Pipe,
    Arrow,          // ->
    Plus,
    PlusPlus,
    Minus,
    Star,
    Slash,
    Assign,         // =
    Eq,             // == or =:=
    Neq,            // /= or =/=
    Lt,
    Le,             // =<
    Gt,
    Ge,             // >=
    Question,       // ?MACRO
    Eof,
}

#[derive(Debug, Clone)]
struct ETok {
    kind: ETokKind,
    line: usize,
    col: usize,
}

fn lex_erlang(src: &str) -> Vec<ETok> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

    // Skip escript shebang `#!...`
    if chars.len() >= 2 && chars[0] == '#' && chars[1] == '!' {
        while i < chars.len() && chars[i] != '\n' {
            i += 1;
        }
    }

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\n' {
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
        if ch == '%' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        let sc = col;
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    col += 1;
                    match chars[i] {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        other => s.push(other),
                    }
                    i += 1;
                    col += 1;
                } else {
                    if chars[i] == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    s.push(chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() {
                i += 1;
                col += 1;
            }
            toks.push(ETok { kind: ETokKind::Str(s), line, col: sc });
            continue;
        }

        if ch == '\'' {
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '\'' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    col += 1;
                    s.push(chars[i]);
                    i += 1;
                    col += 1;
                } else {
                    s.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            if i < chars.len() {
                i += 1;
                col += 1;
            }
            toks.push(ETok { kind: ETokKind::Atom(s), line, col: sc });
            continue;
        }

        if ch.is_ascii_digit() {
            let mut num = String::new();
            let mut is_float = false;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
                if chars[i] != '_' {
                    num.push(chars[i]);
                }
                i += 1;
                col += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                num.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
                    if chars[i] != '_' {
                        num.push(chars[i]);
                    }
                    i += 1;
                    col += 1;
                }
            }
            if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                is_float = true;
                num.push('e');
                i += 1;
                col += 1;
                if i < chars.len() && (chars[i] == '+' || chars[i] == '-') {
                    num.push(chars[i]);
                    i += 1;
                    col += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            let kind = if is_float {
                ETokKind::Float(num.parse::<f64>().unwrap_or(0.0))
            } else {
                ETokKind::Int(num.parse::<i64>().unwrap_or(0))
            };
            toks.push(ETok { kind, line, col: sc });
            continue;
        }

        if ch.is_ascii_lowercase() {
            let mut id = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '@')
            {
                id.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(ETok { kind: ETokKind::Atom(id), line, col: sc });
            continue;
        }

        if ch.is_ascii_uppercase() || ch == '_' {
            let mut id = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '@')
            {
                id.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(ETok { kind: ETokKind::Var(id), line, col: sc });
            continue;
        }

        // Multi-char operators
        let next = chars.get(i + 1).copied();
        let next2 = chars.get(i + 2).copied();
        if ch == '=' && next == Some(':') && next2 == Some('=') {
            toks.push(ETok { kind: ETokKind::Eq, line, col: sc });
            i += 3;
            col += 3;
            continue;
        }
        if ch == '=' && next == Some('/') && next2 == Some('=') {
            toks.push(ETok { kind: ETokKind::Neq, line, col: sc });
            i += 3;
            col += 3;
            continue;
        }
        let two = match (ch, next) {
            ('-', Some('>')) => Some(ETokKind::Arrow),
            ('+', Some('+')) => Some(ETokKind::PlusPlus),
            ('=', Some('=')) => Some(ETokKind::Eq),
            ('/', Some('=')) => Some(ETokKind::Neq),
            ('=', Some('<')) => Some(ETokKind::Le),
            ('>', Some('=')) => Some(ETokKind::Ge),
            _ => None,
        };
        if let Some(k) = two {
            toks.push(ETok { kind: k, line, col: sc });
            i += 2;
            col += 2;
            continue;
        }

        let one = match ch {
            '(' => Some(ETokKind::LParen),
            ')' => Some(ETokKind::RParen),
            '[' => Some(ETokKind::LBracket),
            ']' => Some(ETokKind::RBracket),
            '{' => Some(ETokKind::LBrace),
            '}' => Some(ETokKind::RBrace),
            ',' => Some(ETokKind::Comma),
            ';' => Some(ETokKind::Semi),
            '.' => Some(ETokKind::Dot),
            ':' => Some(ETokKind::Colon),
            '|' => Some(ETokKind::Pipe),
            '+' => Some(ETokKind::Plus),
            '-' => Some(ETokKind::Minus),
            '*' => Some(ETokKind::Star),
            '/' => Some(ETokKind::Slash),
            '=' => Some(ETokKind::Assign),
            '<' => Some(ETokKind::Lt),
            '>' => Some(ETokKind::Gt),
            '?' => Some(ETokKind::Question),
            _ => None,
        };
        if let Some(k) = one {
            toks.push(ETok { kind: k, line, col: sc });
        }
        i += 1;
        col += 1;
    }

    toks.push(ETok { kind: ETokKind::Eof, line, col });
    toks
}

// ============================================================================
// Erlang Parser & Lowering to LangModule
// ============================================================================

#[derive(Debug, Clone)]
enum ErlPat {
    Wildcard,
    Var(String),
    Num(f64),
    Bool(bool),
    Str(String),
}

#[derive(Debug, Clone)]
struct ErlClause {
    pats: Vec<ErlPat>,
    guard: Option<LangExpr>,
    body: Vec<LangStmt>,
    ret_expr: LangExpr,
    loc: SourceLoc,
}

struct ErlParser {
    file: PathBuf,
    toks: Vec<ETok>,
    pos: usize,
    module_name: String,
    exports: HashSet<String>,
    macros: HashMap<String, LangExpr>,
    /// Tracks local variable names already declared in current clause/function
    locals: HashSet<String>,
    helper_seq: usize,
}

impl ErlParser {
    fn new(file: PathBuf, toks: Vec<ETok>) -> Self {
        Self {
            file,
            toks,
            pos: 0,
            module_name: String::new(),
            exports: HashSet::new(),
            macros: HashMap::new(),
            locals: HashSet::new(),
            helper_seq: 0,
        }
    }

    fn peek(&self) -> &ETokKind {
        self.toks
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&ETokKind::Eof)
    }

    fn peek_at(&self, off: usize) -> &ETokKind {
        self.toks
            .get(self.pos + off)
            .map(|t| &t.kind)
            .unwrap_or(&ETokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let t = self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap());
        SourceLoc {
            file: self.file.clone(),
            line: t.line,
            col: t.col,
        }
    }

    fn bump(&mut self) -> ETok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(ETok {
            kind: ETokKind::Eof,
            line: 1,
            col: 1,
        });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, k: &ETokKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    fn is_atom(&self, s: &str) -> bool {
        matches!(self.peek(), ETokKind::Atom(a) if a == s)
    }

    fn eat_atom(&mut self, s: &str) -> bool {
        if self.is_atom(s) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn parse_all(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        let mut grouped: Vec<(String, usize, Vec<ErlClause>)> = Vec::new();

        while !matches!(self.peek(), ETokKind::Eof) {
            if matches!(self.peek(), ETokKind::Minus) {
                self.parse_attribute()?;
                continue;
            }
            if let ETokKind::Atom(fn_name) = self.peek().clone() {
                let mut clauses = Vec::new();
                loop {
                    let loc = self.loc();
                    // Consume function name
                    let cur_name = match self.peek().clone() {
                        ETokKind::Atom(a) => {
                            self.bump();
                            a
                        }
                        _ => break,
                    };
                    if cur_name != fn_name {
                        // Unexpected name mismatch, skip to dot
                        while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
                            self.bump();
                        }
                        self.eat(&ETokKind::Dot);
                        break;
                    }
                    self.eat(&ETokKind::LParen);
                    let mut pats = Vec::new();
                    self.locals.clear();
                    if !matches!(self.peek(), ETokKind::RParen | ETokKind::Eof) {
                        loop {
                            let p = self.parse_pat()?;
                            if let ErlPat::Var(ref v) = p {
                                self.locals.insert(v.clone());
                            }
                            pats.push(p);
                            if !self.eat(&ETokKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.eat(&ETokKind::RParen);

                    let guard = if self.eat_atom("when") {
                        Some(self.parse_guard()?)
                    } else {
                        None
                    };

                    self.eat(&ETokKind::Arrow);
                    let (body, ret_expr) = self.parse_body_until_clause_end()?;
                    clauses.push(ErlClause {
                        pats,
                        guard,
                        body,
                        ret_expr,
                        loc,
                    });

                    if self.eat(&ETokKind::Semi) {
                        continue;
                    }
                    self.eat(&ETokKind::Dot);
                    break;
                }
                if !clauses.is_empty() {
                    let arity = clauses[0].pats.len();
                    grouped.push((fn_name, arity, clauses));
                }
            } else {
                self.bump();
            }
        }

        // Lower each function group into a LangFunc
        for (name, arity, clauses) in grouped {
            let exported = name == "main" || self.exports.contains(&name);
            let loc = clauses[0].loc.clone();

            // Infer return type from clauses
            let ret_ty = if name == "main" {
                LangType::Void
            } else {
                infer_clauses_ret_type(&clauses)
            };

            // Choose clean parameter names
            let mut params = Vec::new();
            for idx in 0..arity {
                let pname = clauses
                    .iter()
                    .find_map(|c| match c.pats.get(idx) {
                        Some(ErlPat::Var(v)) => Some(format!("__p{idx}_{}", v.to_ascii_lowercase())),
                        _ => None,
                    })
                    .unwrap_or_else(|| format!("__p{idx}"));
                let pty = infer_param_type(&clauses, idx);
                params.push((pname, pty));
            }

            let mut body_stmts = Vec::new();
            let single_unconditional = clauses.len() == 1
                && clauses[0].guard.is_none()
                && clauses[0]
                    .pats
                    .iter()
                    .all(|p| matches!(p, ErlPat::Var(_) | ErlPat::Wildcard));

            if single_unconditional {
                let cl = &clauses[0];
                for (idx, pat) in cl.pats.iter().enumerate() {
                    if let ErlPat::Var(v) = pat {
                        body_stmts.push(LangStmt::Var {
                            name: erl_var_name(v),
                            ty: None,
                            init: LangExpr::Ident(params[idx].0.clone(), loc.clone()),
                            loc: loc.clone(),
                        });
                    }
                }
                body_stmts.extend(cl.body.clone());
                if ret_ty == LangType::Void {
                    if !matches!(cl.ret_expr, LangExpr::Null) {
                        body_stmts.push(LangStmt::Expr(cl.ret_expr.clone()));
                    }
                } else {
                    body_stmts.push(LangStmt::Return(Some(cl.ret_expr.clone())));
                }
            } else {
                for cl in &clauses {
                    let mut conds: Vec<LangExpr> = Vec::new();
                    let mut bindings: Vec<LangStmt> = Vec::new();
                    for (idx, pat) in cl.pats.iter().enumerate() {
                        let pexpr = LangExpr::Ident(params[idx].0.clone(), cl.loc.clone());
                        match pat {
                            ErlPat::Wildcard => {}
                            ErlPat::Var(v) => {
                                bindings.push(LangStmt::Var {
                                    name: erl_var_name(v),
                                    ty: None,
                                    init: pexpr,
                                    loc: cl.loc.clone(),
                                });
                            }
                            ErlPat::Num(n) => {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(pexpr),
                                    Box::new(LangExpr::Num(*n)),
                                ));
                            }
                            ErlPat::Bool(b) => {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(pexpr),
                                    Box::new(LangExpr::Bool(*b)),
                                ));
                            }
                            ErlPat::Str(s) => {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(pexpr),
                                    Box::new(LangExpr::Str(s.clone())),
                                ));
                            }
                        }
                    }

                    // Build clause action body
                    let mut then_stmts = bindings;
                    let mut exec_stmts = cl.body.clone();
                    if ret_ty == LangType::Void {
                        if !matches!(cl.ret_expr, LangExpr::Null) {
                            exec_stmts.push(LangStmt::Expr(cl.ret_expr.clone()));
                        }
                        exec_stmts.push(LangStmt::Return(None));
                    } else {
                        exec_stmts.push(LangStmt::Return(Some(cl.ret_expr.clone())));
                    }

                    if let Some(g) = &cl.guard {
                        then_stmts.push(LangStmt::If {
                            cond: g.clone(),
                            then_body: exec_stmts,
                            else_body: Vec::new(),
                        });
                    } else {
                        then_stmts.extend(exec_stmts);
                    }

                    if conds.is_empty() {
                        body_stmts.extend(then_stmts);
                    } else {
                        let mut it = conds.into_iter();
                        let mut cond = it.next().unwrap();
                        for c in it {
                            cond = LangExpr::Logical(LogicalOp::And, Box::new(cond), Box::new(c));
                        }
                        body_stmts.push(LangStmt::If {
                            cond,
                            then_body: then_stmts,
                            else_body: Vec::new(),
                        });
                    }
                }
                // Fallback default return so Wasm validator always sees a return value
                if ret_ty != LangType::Void {
                    body_stmts.push(LangStmt::Return(Some(default_lang_expr(&ret_ty))));
                }
            }

            module.functions.push(LangFunc {
                name,
                receiver: None,
                params,
                ret: ret_ty,
                body: body_stmts,
                exported,
                loc,
            });
        }

        // Ensure `main` exists if `start/0` was defined
        let has_main = module.functions.iter().any(|f| f.name == "main");
        if !has_main && module.functions.iter().any(|f| f.name == "start") {
            let loc = SourceLoc {
                file: self.file.clone(),
                line: 1,
                col: 1,
            };
            module.functions.push(LangFunc {
                name: "main".to_string(),
                receiver: None,
                params: Vec::new(),
                ret: LangType::Void,
                body: vec![LangStmt::Expr(LangExpr::Call {
                    callee: "start".to_string(),
                    args: Vec::new(),
                    loc: loc.clone(),
                })],
                exported: true,
                loc,
            });
        }

        Ok(())
    }

    fn parse_attribute(&mut self) -> CompilerResult<()> {
        self.eat(&ETokKind::Minus);
        let attr = match self.peek().clone() {
            ETokKind::Atom(a) => {
                self.bump();
                a
            }
            _ => {
                while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
                    self.bump();
                }
                self.eat(&ETokKind::Dot);
                return Ok(());
            }
        };

        if attr == "module" {
            self.eat(&ETokKind::LParen);
            if let ETokKind::Atom(m) = self.peek().clone() {
                self.module_name = m;
                self.bump();
            }
            while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
                self.bump();
            }
            self.eat(&ETokKind::Dot);
            return Ok(());
        }

        if attr == "export" {
            self.eat(&ETokKind::LParen);
            self.eat(&ETokKind::LBracket);
            while !matches!(self.peek(), ETokKind::RBracket | ETokKind::Dot | ETokKind::Eof) {
                if let ETokKind::Atom(fname) = self.peek().clone() {
                    self.exports.insert(fname);
                    self.bump();
                    if self.eat(&ETokKind::Slash) {
                        self.bump(); // arity
                    }
                    self.eat(&ETokKind::Comma);
                } else {
                    self.bump();
                }
            }
            while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
                self.bump();
            }
            self.eat(&ETokKind::Dot);
            return Ok(());
        }

        if attr == "define" {
            self.eat(&ETokKind::LParen);
            let mname = match self.peek().clone() {
                ETokKind::Var(v) | ETokKind::Atom(v) => {
                    self.bump();
                    v
                }
                _ => String::new(),
            };
            if self.eat(&ETokKind::Comma) && !mname.is_empty() {
                let expr = self.parse_expr()?;
                self.macros.insert(mname, expr);
            }
            while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
                self.bump();
            }
            self.eat(&ETokKind::Dot);
            return Ok(());
        }

        while !matches!(self.peek(), ETokKind::Dot | ETokKind::Eof) {
            self.bump();
        }
        self.eat(&ETokKind::Dot);
        Ok(())
    }

    fn parse_pat(&mut self) -> CompilerResult<ErlPat> {
        match self.peek().clone() {
            ETokKind::Var(v) => {
                self.bump();
                if v.starts_with('_') {
                    Ok(ErlPat::Wildcard)
                } else {
                    Ok(ErlPat::Var(v))
                }
            }
            ETokKind::Int(n) => {
                self.bump();
                Ok(ErlPat::Num(n as f64))
            }
            ETokKind::Float(f) => {
                self.bump();
                Ok(ErlPat::Num(f))
            }
            ETokKind::Minus => {
                self.bump();
                match self.peek().clone() {
                    ETokKind::Int(n) => {
                        self.bump();
                        Ok(ErlPat::Num(-(n as f64)))
                    }
                    ETokKind::Float(f) => {
                        self.bump();
                        Ok(ErlPat::Num(-f))
                    }
                    _ => Ok(ErlPat::Wildcard),
                }
            }
            ETokKind::Str(s) => {
                self.bump();
                Ok(ErlPat::Str(s))
            }
            ETokKind::Atom(a) => {
                self.bump();
                if a == "true" {
                    Ok(ErlPat::Bool(true))
                } else if a == "false" {
                    Ok(ErlPat::Bool(false))
                } else {
                    Ok(ErlPat::Str(a))
                }
            }
            _ => {
                self.bump();
                Ok(ErlPat::Wildcard)
            }
        }
    }

    fn parse_guard(&mut self) -> CompilerResult<LangExpr> {
        let mut expr = self.parse_expr()?;
        while matches!(self.peek(), ETokKind::Comma | ETokKind::Semi) {
            let op = if self.eat(&ETokKind::Comma) {
                LogicalOp::And
            } else {
                self.bump();
                LogicalOp::Or
            };
            let rhs = self.parse_expr()?;
            expr = LangExpr::Logical(op, Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }

    fn parse_body_until_clause_end(&mut self) -> CompilerResult<(Vec<LangStmt>, LangExpr)> {
        let mut stmts = Vec::new();
        let mut last_expr = LangExpr::Null;
        loop {
            if matches!(self.peek(), ETokKind::Semi | ETokKind::Dot | ETokKind::Eof)
                || self.is_atom("end")
            {
                break;
            }
            let loc = self.loc();
            // Variable binding `X = Expr`
            if let ETokKind::Var(v) = self.peek().clone() {
                if matches!(self.peek_at(1), ETokKind::Assign) {
                    self.bump();
                    self.bump();
                    let val = self.parse_expr()?;
                    let ename = erl_var_name(&v);
                    if self.locals.insert(v.clone()) {
                        stmts.push(LangStmt::Var {
                            name: ename.clone(),
                            ty: None,
                            init: val,
                            loc: loc.clone(),
                        });
                    } else {
                        stmts.push(LangStmt::Assign {
                            target: LangAssignTarget::Var(ename.clone()),
                            op: None,
                            value: val,
                            loc: loc.clone(),
                        });
                    }
                    last_expr = LangExpr::Ident(ename, loc);
                    if !self.eat(&ETokKind::Comma) {
                        break;
                    }
                    continue;
                }
            }

            let e = self.parse_expr()?;
            if self.eat(&ETokKind::Comma) {
                stmts.push(LangStmt::Expr(e));
            } else {
                last_expr = e;
                break;
            }
        }
        Ok((stmts, last_expr))
    }

    fn parse_expr(&mut self) -> CompilerResult<LangExpr> {
        self.parse_orelse()
    }

    fn parse_orelse(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_andalso()?;
        while self.is_atom("orelse") || self.is_atom("or") {
            self.bump();
            let rhs = self.parse_andalso()?;
            lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_andalso(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_cmp()?;
        while self.is_atom("andalso") || self.is_atom("and") {
            self.bump();
            let rhs = self.parse_cmp()?;
            lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                ETokKind::Eq => Some(BinaryOp::Eq),
                ETokKind::Neq => Some(BinaryOp::Neq),
                ETokKind::Lt => Some(BinaryOp::Lt),
                ETokKind::Le => Some(BinaryOp::Le),
                ETokKind::Gt => Some(BinaryOp::Gt),
                ETokKind::Ge => Some(BinaryOp::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let rhs = self.parse_add()?;
                lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                ETokKind::Plus | ETokKind::PlusPlus => Some(BinaryOp::Add),
                ETokKind::Minus => Some(BinaryOp::Sub),
                ETokKind::Atom(a) if a == "bor" => Some(BinaryOp::BitOr),
                ETokKind::Atom(a) if a == "bxor" => Some(BinaryOp::BitXor),
                _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let rhs = self.parse_mul()?;
                lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                ETokKind::Star => Some(BinaryOp::Mul),
                ETokKind::Slash => Some(BinaryOp::Div),
                ETokKind::Atom(a) if a == "div" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::MathUnary(
                        MathUnaryOp::Trunc,
                        Box::new(LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs))),
                    );
                    continue;
                }
                ETokKind::Atom(a) if a == "rem" => Some(BinaryOp::Rem),
                ETokKind::Atom(a) if a == "band" => Some(BinaryOp::BitAnd),
                ETokKind::Atom(a) if a == "bsl" => Some(BinaryOp::Shl),
                ETokKind::Atom(a) if a == "bsr" => Some(BinaryOp::Shr),
                _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let rhs = self.parse_unary()?;
                lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<LangExpr> {
        if self.eat(&ETokKind::Minus) {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if self.eat(&ETokKind::Plus) {
            return self.parse_unary();
        }
        if self.eat_atom("not") {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();

        if self.eat_atom("case") {
            return self.parse_case_expr(loc);
        }
        if self.eat_atom("if") {
            return self.parse_if_expr(loc);
        }
        if self.eat(&ETokKind::Question) {
            if let ETokKind::Var(m) | ETokKind::Atom(m) = self.peek().clone() {
                self.bump();
                if let Some(val) = self.macros.get(&m) {
                    return Ok(val.clone());
                }
            }
            return Ok(LangExpr::Num(0.0));
        }

        match self.peek().clone() {
            ETokKind::Int(n) => {
                self.bump();
                Ok(LangExpr::Num(n as f64))
            }
            ETokKind::Float(f) => {
                self.bump();
                Ok(LangExpr::Num(f))
            }
            ETokKind::Str(s) => {
                self.bump();
                Ok(LangExpr::Str(s))
            }
            ETokKind::LParen => {
                self.bump();
                let e = self.parse_expr()?;
                self.eat(&ETokKind::RParen);
                Ok(e)
            }
            ETokKind::LBracket => {
                self.bump();
                let mut elems = Vec::new();
                if !matches!(self.peek(), ETokKind::RBracket | ETokKind::Eof) {
                    loop {
                        elems.push(self.parse_expr()?);
                        if !self.eat(&ETokKind::Comma) {
                            break;
                        }
                    }
                }
                self.eat(&ETokKind::RBracket);
                Ok(LangExpr::ArrayLit(elems, None))
            }
            ETokKind::LBrace => {
                self.bump();
                let mut elems = Vec::new();
                if !matches!(self.peek(), ETokKind::RBrace | ETokKind::Eof) {
                    loop {
                        elems.push(self.parse_expr()?);
                        if !self.eat(&ETokKind::Comma) {
                            break;
                        }
                    }
                }
                self.eat(&ETokKind::RBrace);
                Ok(LangExpr::TupleLit(elems))
            }
            ETokKind::Var(v) => {
                self.bump();
                Ok(LangExpr::Ident(erl_var_name(&v), loc))
            }
            ETokKind::Atom(a) => {
                self.bump();
                if a == "true" {
                    return Ok(LangExpr::Bool(true));
                }
                if a == "false" {
                    return Ok(LangExpr::Bool(false));
                }
                // Module-qualified call `mod:fn(args)`
                if self.eat(&ETokKind::Colon) {
                    let fname = match self.peek().clone() {
                        ETokKind::Atom(f) => {
                            self.bump();
                            f
                        }
                        _ => String::new(),
                    };
                    let args = self.parse_arg_list()?;
                    return Ok(self.lower_remote_call(&a, &fname, args, loc));
                }
                // Local function call `fn(args)`
                if matches!(self.peek(), ETokKind::LParen) {
                    let args = self.parse_arg_list()?;
                    return Ok(self.lower_local_call(&a, args, loc));
                }
                // Bare atom as string literal
                Ok(LangExpr::Str(a))
            }
            _ => {
                self.bump();
                Ok(LangExpr::Num(0.0))
            }
        }
    }

    fn parse_arg_list(&mut self) -> CompilerResult<Vec<LangExpr>> {
        let mut args = Vec::new();
        if self.eat(&ETokKind::LParen) {
            if !matches!(self.peek(), ETokKind::RParen | ETokKind::Eof) {
                loop {
                    args.push(self.parse_expr()?);
                    if !self.eat(&ETokKind::Comma) {
                        break;
                    }
                }
            }
            self.eat(&ETokKind::RParen);
        }
        Ok(args)
    }

    fn parse_case_expr(&mut self, loc: SourceLoc) -> CompilerResult<LangExpr> {
        let scrut = self.parse_expr()?;
        self.eat_atom("of");
        let mut arms: Vec<(ErlPat, Option<LangExpr>, LangExpr)> = Vec::new();
        while !self.is_atom("end") && !matches!(self.peek(), ETokKind::Eof) {
            let pat = self.parse_pat()?;
            let guard = if self.eat_atom("when") {
                Some(self.parse_guard()?)
            } else {
                None
            };
            self.eat(&ETokKind::Arrow);
            let (_stmts, val) = self.parse_body_until_clause_end()?;
            arms.push((pat, guard, val));
            self.eat(&ETokKind::Semi);
        }
        self.eat_atom("end");

        let mut acc = LangExpr::Num(0.0);
        for (pat, guard, val) in arms.into_iter().rev() {
            let pat_cond = match pat {
                ErlPat::Wildcard | ErlPat::Var(_) => None,
                ErlPat::Num(n) => Some(LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(scrut.clone()),
                    Box::new(LangExpr::Num(n)),
                )),
                ErlPat::Bool(b) => Some(LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(scrut.clone()),
                    Box::new(LangExpr::Bool(b)),
                )),
                ErlPat::Str(s) => Some(LangExpr::Binary(
                    BinaryOp::Eq,
                    Box::new(scrut.clone()),
                    Box::new(LangExpr::Str(s)),
                )),
            };
            let cond = match (pat_cond, guard) {
                (Some(p), Some(g)) => Some(LangExpr::Logical(LogicalOp::And, Box::new(p), Box::new(g))),
                (Some(p), None) => Some(p),
                (None, Some(g)) => Some(g),
                (None, None) => None,
            };
            if let Some(c) = cond {
                acc = LangExpr::Ternary(Box::new(c), Box::new(val), Box::new(acc));
            } else {
                acc = val;
            }
        }
        let _ = loc;
        Ok(acc)
    }

    fn parse_if_expr(&mut self, _loc: SourceLoc) -> CompilerResult<LangExpr> {
        let mut arms: Vec<(LangExpr, LangExpr)> = Vec::new();
        while !self.is_atom("end") && !matches!(self.peek(), ETokKind::Eof) {
            let cond = self.parse_guard()?;
            self.eat(&ETokKind::Arrow);
            let (_stmts, val) = self.parse_body_until_clause_end()?;
            arms.push((cond, val));
            self.eat(&ETokKind::Semi);
        }
        self.eat_atom("end");

        let mut acc = LangExpr::Num(0.0);
        for (cond, val) in arms.into_iter().rev() {
            if matches!(cond, LangExpr::Bool(true)) {
                acc = val;
            } else {
                acc = LangExpr::Ternary(Box::new(cond), Box::new(val), Box::new(acc));
            }
        }
        Ok(acc)
    }

    fn lower_local_call(&mut self, name: &str, mut args: Vec<LangExpr>, loc: SourceLoc) -> LangExpr {
        match name {
            "abs" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.remove(0))),
            "trunc" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Trunc, Box::new(args.remove(0))),
            "round" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Round, Box::new(args.remove(0))),
            "floor" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(args.remove(0))),
            "ceil" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(args.remove(0))),
            "max" if args.len() == 2 => {
                let b = args.pop().unwrap();
                let a = args.pop().unwrap();
                LangExpr::MathBinary(MathBinaryOp::Max, Box::new(a), Box::new(b))
            }
            "min" if args.len() == 2 => {
                let b = args.pop().unwrap();
                let a = args.pop().unwrap();
                LangExpr::MathBinary(MathBinaryOp::Min, Box::new(a), Box::new(b))
            }
            "length" if args.len() == 1 => LangExpr::Len(Box::new(args.remove(0))),
            "hd" if args.len() == 1 => LangExpr::Index {
                object: Box::new(args.remove(0)),
                index: Box::new(LangExpr::Num(0.0)),
                loc,
            },
            "integer_to_list" | "float_to_list" if args.len() == 1 => {
                LangExpr::ToString(Box::new(args.remove(0)))
            }
            _ => LangExpr::Call {
                callee: name.to_string(),
                args,
                loc,
            },
        }
    }

    fn lower_remote_call(
        &mut self,
        mod_name: &str,
        fn_name: &str,
        mut args: Vec<LangExpr>,
        loc: SourceLoc,
    ) -> LangExpr {
        if mod_name == "io" && (fn_name == "format" || fn_name == "fwrite") {
            let fmt = match args.first() {
                Some(LangExpr::Str(s)) => s.clone(),
                Some(other) => {
                    return LangExpr::Print {
                        is_stderr: false,
                        args: vec![other.clone()],
                    };
                }
                None => return LangExpr::Print { is_stderr: false, args: Vec::new() },
            };
            let fmt_args = match args.get(1) {
                Some(LangExpr::ArrayLit(elems, _)) => elems.clone(),
                _ => Vec::new(),
            };
            let formatted = expand_erlang_format(&fmt, &fmt_args);
            return LangExpr::Print {
                is_stderr: false,
                args: vec![formatted],
            };
        }
        if mod_name == "math" {
            return match fn_name {
                "sqrt" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0))),
                "sin" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.remove(0))),
                "cos" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.remove(0))),
                "tan" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(args.remove(0))),
                "exp" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.remove(0))),
                "log" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.remove(0))),
                "pow" if args.len() == 2 => {
                    let b = args.pop().unwrap();
                    let a = args.pop().unwrap();
                    LangExpr::MathBinary(MathBinaryOp::Pow, Box::new(a), Box::new(b))
                }
                "pi" => LangExpr::Num(std::f64::consts::PI),
                _ => LangExpr::Call {
                    callee: fn_name.to_string(),
                    args,
                    loc,
                },
            };
        }
        if mod_name == "lists" {
            return match fn_name {
                "sum" if args.len() == 1 => LangExpr::Call {
                    callee: "__erl_lists_sum".to_string(),
                    args,
                    loc,
                },
                "seq" if args.len() == 2 => LangExpr::Call {
                    callee: "__erl_lists_seq".to_string(),
                    args,
                    loc,
                },
                "max" if args.len() == 1 => LangExpr::Call {
                    callee: "__erl_lists_max".to_string(),
                    args,
                    loc,
                },
                "min" if args.len() == 1 => LangExpr::Call {
                    callee: "__erl_lists_min".to_string(),
                    args,
                    loc,
                },
                "reverse" if args.len() == 1 => LangExpr::MethodCall {
                    object: Box::new(args.remove(0)),
                    method: "reverse".to_string(),
                    args: Vec::new(),
                    loc,
                },
                _ => LangExpr::Call {
                    callee: fn_name.to_string(),
                    args,
                    loc,
                },
            };
        }
        let _ = &mut self.helper_seq;
        LangExpr::Call {
            callee: fn_name.to_string(),
            args,
            loc,
        }
    }
}

fn expand_erlang_format(fmt: &str, args: &[LangExpr]) -> LangExpr {
    // Strip trailing `~n` because LangExpr::Print adds a newline
    let trimmed = fmt.strip_suffix("~n").unwrap_or(fmt);
    let chars: Vec<char> = trimmed.chars().collect();
    let mut parts: Vec<LangExpr> = Vec::new();
    let mut lit = String::new();
    let mut arg_i = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '~' && i + 1 < chars.len() {
            i += 1;
            // Skip optional width/precision digits like `~.2f`
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.' || chars[i] == '-') {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            match chars[i] {
                'n' => lit.push('\n'),
                '~' => lit.push('~'),
                'p' | 'w' | 's' | 'B' | 'b' | 'f' | 'e' | 'g' | 'c' | 'P' | 'W' => {
                    if !lit.is_empty() {
                        parts.push(LangExpr::Str(std::mem::take(&mut lit)));
                    }
                    if let Some(a) = args.get(arg_i) {
                        parts.push(LangExpr::ToString(Box::new(a.clone())));
                        arg_i += 1;
                    }
                }
                other => lit.push(other),
            }
            i += 1;
        } else {
            lit.push(chars[i]);
            i += 1;
        }
    }
    if !lit.is_empty() || parts.is_empty() {
        parts.push(LangExpr::Str(lit));
    }
    let mut it = parts.into_iter();
    let mut acc = it.next().unwrap();
    for p in it {
        acc = LangExpr::Binary(BinaryOp::Add, Box::new(acc), Box::new(p));
    }
    acc
}

fn erl_var_name(v: &str) -> String {
    format!("v_{}", v.to_ascii_lowercase())
}

fn infer_expr_type(e: &LangExpr) -> LangType {
    match e {
        LangExpr::Str(_) => LangType::Str,
        LangExpr::Bool(_) | LangExpr::Logical(_, _, _) => LangType::Bool,
        LangExpr::ArrayLit(_, _) => LangType::Array(Box::new(LangType::F64)),
        LangExpr::Print { .. } | LangExpr::Null => LangType::Void,
        LangExpr::Ternary(_, t, el) => {
            let tt = infer_expr_type(t);
            if tt != LangType::Inferred { tt } else { infer_expr_type(el) }
        }
        LangExpr::Binary(BinaryOp::Eq | BinaryOp::Neq | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge, _, _) => {
            LangType::Bool
        }
        LangExpr::Binary(BinaryOp::Add, l, r)
            if infer_expr_type(l) == LangType::Str || infer_expr_type(r) == LangType::Str =>
        {
            LangType::Str
        }
        LangExpr::Num(_)
        | LangExpr::Int64(_)
        | LangExpr::Int32(_)
        | LangExpr::Binary(_, _, _)
        | LangExpr::Unary(UnaryOp::Neg, _)
        | LangExpr::MathUnary(_, _)
        | LangExpr::MathBinary(_, _, _)
        | LangExpr::Len(_) => LangType::F64,
        _ => LangType::Inferred,
    }
}

fn infer_clauses_ret_type(clauses: &[ErlClause]) -> LangType {
    for c in clauses {
        let t = infer_expr_type(&c.ret_expr);
        if t != LangType::Inferred {
            return t;
        }
    }
    LangType::F64
}

fn infer_param_type(clauses: &[ErlClause], idx: usize) -> LangType {
    for c in clauses {
        match c.pats.get(idx) {
            Some(ErlPat::Str(_)) => return LangType::Str,
            Some(ErlPat::Bool(_)) => return LangType::Bool,
            Some(ErlPat::Num(_)) => return LangType::F64,
            _ => {}
        }
    }
    LangType::F64
}

fn default_lang_expr(ty: &LangType) -> LangExpr {
    match ty {
        LangType::Str => LangExpr::Str(String::new()),
        LangType::Bool => LangExpr::Bool(false),
        LangType::Array(_) => LangExpr::ArrayLit(Vec::new(), Some(LangType::F64)),
        _ => LangExpr::Num(0.0),
    }
}

fn inject_erlang_helpers(module: &mut LangModule) {
    let loc = SourceLoc {
        file: PathBuf::from("<erlang-stdlib>"),
        line: 1,
        col: 1,
    };
    // lists:seq(A, B) -> [A, A+1, ..., B]
    module.functions.push(LangFunc {
        name: "__erl_lists_seq".to_string(),
        receiver: None,
        params: vec![("a".into(), LangType::F64), ("b".into(), LangType::F64)],
        ret: LangType::Array(Box::new(LangType::F64)),
        body: vec![
            LangStmt::Var {
                name: "out".into(),
                ty: Some(LangType::Array(Box::new(LangType::F64))),
                init: LangExpr::ArrayLit(Vec::new(), Some(LangType::F64)),
                loc: loc.clone(),
            },
            LangStmt::Var {
                name: "i".into(),
                ty: Some(LangType::F64),
                init: LangExpr::Ident("a".into(), loc.clone()),
                loc: loc.clone(),
            },
            LangStmt::While {
                cond: LangExpr::Binary(
                    BinaryOp::Le,
                    Box::new(LangExpr::Ident("i".into(), loc.clone())),
                    Box::new(LangExpr::Ident("b".into(), loc.clone())),
                ),
                body: vec![
                    LangStmt::Expr(LangExpr::MethodCall {
                        object: Box::new(LangExpr::Ident("out".into(), loc.clone())),
                        method: "push".into(),
                        args: vec![LangExpr::Ident("i".into(), loc.clone())],
                        loc: loc.clone(),
                    }),
                    LangStmt::Assign {
                        target: LangAssignTarget::Var("i".into()),
                        op: Some(BinaryOp::Add),
                        value: LangExpr::Num(1.0),
                        loc: loc.clone(),
                    },
                ],
            },
            LangStmt::Return(Some(LangExpr::Ident("out".into(), loc.clone()))),
        ],
        exported: false,
        loc: loc.clone(),
    });

    // lists:sum(L) -> f64
    module.functions.push(LangFunc {
        name: "__erl_lists_sum".to_string(),
        receiver: None,
        params: vec![("xs".into(), LangType::Array(Box::new(LangType::F64)))],
        ret: LangType::F64,
        body: vec![
            LangStmt::Var {
                name: "acc".into(),
                ty: Some(LangType::F64),
                init: LangExpr::Num(0.0),
                loc: loc.clone(),
            },
            LangStmt::ForEach {
                var: "x".into(),
                iter: LangExpr::Ident("xs".into(), loc.clone()),
                body: vec![LangStmt::Assign {
                    target: LangAssignTarget::Var("acc".into()),
                    op: Some(BinaryOp::Add),
                    value: LangExpr::Ident("x".into(), loc.clone()),
                    loc: loc.clone(),
                }],
            },
            LangStmt::Return(Some(LangExpr::Ident("acc".into(), loc.clone()))),
        ],
        exported: false,
        loc: loc.clone(),
    });

    // lists:max(L) / lists:min(L)
    for (fname, op) in [
        ("__erl_lists_max", MathBinaryOp::Max),
        ("__erl_lists_min", MathBinaryOp::Min),
    ] {
        module.functions.push(LangFunc {
            name: fname.to_string(),
            receiver: None,
            params: vec![("xs".into(), LangType::Array(Box::new(LangType::F64)))],
            ret: LangType::F64,
            body: vec![
                LangStmt::Var {
                    name: "acc".into(),
                    ty: Some(LangType::F64),
                    init: LangExpr::Index {
                        object: Box::new(LangExpr::Ident("xs".into(), loc.clone())),
                        index: Box::new(LangExpr::Num(0.0)),
                        loc: loc.clone(),
                    },
                    loc: loc.clone(),
                },
                LangStmt::ForEach {
                    var: "x".into(),
                    iter: LangExpr::Ident("xs".into(), loc.clone()),
                    body: vec![LangStmt::Assign {
                        target: LangAssignTarget::Var("acc".into()),
                        op: None,
                        value: LangExpr::MathBinary(
                            op,
                            Box::new(LangExpr::Ident("acc".into(), loc.clone())),
                            Box::new(LangExpr::Ident("x".into(), loc.clone())),
                        ),
                        loc: loc.clone(),
                    }],
                },
                LangStmt::Return(Some(LangExpr::Ident("acc".into(), loc.clone()))),
            ],
            exported: false,
            loc: loc.clone(),
        });
    }
}

fn parse_erlang_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    inject_erlang_helpers(&mut module);
    for (path, src) in files {
        let toks = lex_erlang(src);
        let mut p = ErlParser::new(path.clone(), toks);
        p.parse_all(&mut module)?;
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_erlang_pattern_matching_guards_and_lists() {
        let src = r#"
-module(demo).
-export([main/0, fib/1]).

fib(0) -> 0;
fib(1) -> 1;
fib(N) when N > 1 -> fib(N - 1) + fib(N - 2).

classify(X) when X < 0 -> "neg";
classify(0) -> "zero";
classify(_) -> "pos".

main() ->
    S = lists:sum(lists:seq(1, 10)),
    io:format("Erlang OK! sum=~p fib(10)=~p classify(7)=~s~n", [S, fib(10), classify(7)]).
"#;
        let ir = compile_erlang_source(src, "demo").expect("erlang compile");
        assert!(ir.main_func.is_some());
        assert!(ir.functions.iter().any(|f| f.name == "fib"));
        assert!(ir.functions.iter().any(|f| f.name == "classify"));
    }
}
