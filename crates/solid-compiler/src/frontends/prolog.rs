//! Solid-focused Prolog frontend (`solid build --prolog` / `solid run --prolog`).
//!
//! Packaging standard: ISO / SWI-Prolog source files (`*.pl`, `*.pro`, `*.prolog`,
//! optional sibling `solid.toml`).
//!
//! Supported authentic Prolog idioms:
//! - Line comments `% ...` and block comments `/* ... */`
//! - Facts (`parent(alice, bob).`) and rules (`grandparent(X, Z) :- parent(X, Y), parent(Y, Z).`)
//! - Recursive functional-mode predicates with pattern matching & arithmetic guards
//!   (`fib(0, 0). fib(1, 1). fib(N, R) :- N > 1, N1 is N - 1, N2 is N - 2, fib(N1, R1), fib(N2, R2), R is R1 + R2.`)
//! - Ground relational queries with unification over known facts (`grandparent(alice, charlie)`)
//! - Arithmetic evaluation (`is`), comparisons (`>`, `<`, `>=`, `=<`, `=:=`, `=\=`, `=`, `\=`, `==`, `\==`)
//! - Cut (`!`), `true`, `fail`/`false`, conditional `(Cond -> Then ; Else)`
//! - Output builtins: `write/1`, `writeln/1`, `nl/0`, `format/2`
//! - Entry directives: `:- initialization(main).` or `?- goal.` or `main :- ... .`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct PrologFrontend;

const PROLOG_EXTS: &[&str] = &["pl", "pro", "prolog"];

impl LanguageFrontend for PrologFrontend {
    fn language(&self) -> Language {
        Language::Prolog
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
            if PROLOG_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, PROLOG_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Prolog source files (.pl/.pro/.prolog) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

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
            .unwrap_or_else(|| "prolog-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_prolog_files(&loaded)?;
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

pub fn compile_prolog_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.pl")), source.to_string())];
    let module = parse_prolog_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// Prolog Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum PlTokKind {
    Atom(String),
    Var(String),
    Num(f64),
    Str(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    Neck,       // :-
    Query,      // ?-
    Arrow,      // ->
    Cut,        // !
    Plus,
    Minus,
    Star,
    StarStar,
    Slash,
    SlashSlash,
    Eq,         // = or == or =:=
    Neq,        // \= or \== or =\=
    Lt,
    Le,         // =<
    Gt,
    Ge,         // >=
    NotOp,      // \+
    Eof,
}

#[derive(Debug, Clone)]
struct PlTok {
    kind: PlTokKind,
    line: usize,
    col: usize,
}

fn lex_prolog(src: &str) -> Vec<PlTok> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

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
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            col += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }

        let sc = col;
        if ch == '\'' || ch == '"' {
            let q = ch;
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != q {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    col += 1;
                    match chars[i] {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        '\\' => s.push('\\'),
                        other => s.push(other),
                    }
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
            let kind = if q == '"' {
                PlTokKind::Str(s)
            } else {
                PlTokKind::Atom(s)
            };
            toks.push(PlTok { kind, line, col: sc });
            continue;
        }

        if ch.is_ascii_digit() {
            let mut num = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                num.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                num.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            toks.push(PlTok {
                kind: PlTokKind::Num(num.parse::<f64>().unwrap_or(0.0)),
                line,
                col: sc,
            });
            continue;
        }

        if ch.is_ascii_lowercase() {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(PlTok { kind: PlTokKind::Atom(id), line, col: sc });
            continue;
        }

        if ch.is_ascii_uppercase() || ch == '_' {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(PlTok { kind: PlTokKind::Var(id), line, col: sc });
            continue;
        }

        let n1 = chars.get(i + 1).copied();
        let n2 = chars.get(i + 2).copied();
        if ch == '=' && n1 == Some(':') && n2 == Some('=') {
            toks.push(PlTok { kind: PlTokKind::Eq, line, col: sc });
            i += 3;
            col += 3;
            continue;
        }
        if (ch == '=' && n1 == Some('\\') && n2 == Some('='))
            || (ch == '\\' && n1 == Some('=') && n2 == Some('='))
        {
            toks.push(PlTok { kind: PlTokKind::Neq, line, col: sc });
            i += 3;
            col += 3;
            continue;
        }

        let two = match (ch, n1) {
            (':', Some('-')) => Some(PlTokKind::Neck),
            ('?', Some('-')) => Some(PlTokKind::Query),
            ('-', Some('>')) => Some(PlTokKind::Arrow),
            ('*', Some('*')) => Some(PlTokKind::StarStar),
            ('/', Some('/')) => Some(PlTokKind::SlashSlash),
            ('=', Some('=')) => Some(PlTokKind::Eq),
            ('\\', Some('=')) => Some(PlTokKind::Neq),
            ('=', Some('<')) => Some(PlTokKind::Le),
            ('>', Some('=')) => Some(PlTokKind::Ge),
            ('\\', Some('+')) => Some(PlTokKind::NotOp),
            _ => None,
        };
        if let Some(k) = two {
            toks.push(PlTok { kind: k, line, col: sc });
            i += 2;
            col += 2;
            continue;
        }

        let one = match ch {
            '(' => Some(PlTokKind::LParen),
            ')' => Some(PlTokKind::RParen),
            '[' => Some(PlTokKind::LBracket),
            ']' => Some(PlTokKind::RBracket),
            ',' => Some(PlTokKind::Comma),
            ';' => Some(PlTokKind::Semi),
            '.' => Some(PlTokKind::Dot),
            '!' => Some(PlTokKind::Cut),
            '+' => Some(PlTokKind::Plus),
            '-' => Some(PlTokKind::Minus),
            '*' => Some(PlTokKind::Star),
            '/' => Some(PlTokKind::Slash),
            '=' => Some(PlTokKind::Eq),
            '<' => Some(PlTokKind::Lt),
            '>' => Some(PlTokKind::Gt),
            _ => None,
        };
        if let Some(k) = one {
            toks.push(PlTok { kind: k, line, col: sc });
        }
        i += 1;
        col += 1;
    }

    toks.push(PlTok { kind: PlTokKind::Eof, line, col });
    toks
}

// ============================================================================
// Prolog Term & Clause AST
// ============================================================================

#[derive(Debug, Clone)]
enum PlTerm {
    Num(f64),
    Atom(String),
    Str(String),
    Var(String),
    List(Vec<PlTerm>),
    Compound(String, Vec<PlTerm>),
    Unary(UnaryOp, Box<PlTerm>),
    Binary(BinaryOp, Box<PlTerm>, Box<PlTerm>),
    DivInt(Box<PlTerm>, Box<PlTerm>),
    Pow(Box<PlTerm>, Box<PlTerm>),
    IfThenElse(Box<PlTerm>, Box<PlTerm>, Box<PlTerm>),
}

#[derive(Debug, Clone)]
struct PlClause {
    head_name: String,
    head_args: Vec<PlTerm>,
    body: Vec<PlTerm>,
    loc: SourceLoc,
}

struct PlParser {
    file: PathBuf,
    toks: Vec<PlTok>,
    pos: usize,
}

impl PlParser {
    fn new(file: PathBuf, toks: Vec<PlTok>) -> Self {
        Self { file, toks, pos: 0 }
    }

    fn peek(&self) -> &PlTokKind {
        self.toks.get(self.pos).map(|t| &t.kind).unwrap_or(&PlTokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let t = self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap());
        SourceLoc {
            file: self.file.clone(),
            line: t.line,
            col: t.col,
        }
    }

    fn bump(&mut self) -> PlTok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(PlTok {
            kind: PlTokKind::Eof,
            line: 1,
            col: 1,
        });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, k: &PlTokKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    fn parse_program(
        &mut self,
        clauses: &mut Vec<PlClause>,
        init_goals: &mut Vec<PlTerm>,
    ) -> CompilerResult<()> {
        while !matches!(self.peek(), PlTokKind::Eof) {
            let loc = self.loc();
            // Directive `:- initialization(main).` or Query `?- main.`
            if self.eat(&PlTokKind::Neck) || self.eat(&PlTokKind::Query) {
                let goals = self.parse_goal_list()?;
                self.eat(&PlTokKind::Dot);
                for g in goals {
                    if let PlTerm::Compound(ref n, ref args) = g {
                        if n == "initialization" && !args.is_empty() {
                            init_goals.push(args[0].clone());
                            continue;
                        }
                    }
                    init_goals.push(g);
                }
                continue;
            }

            let head = self.parse_term()?;
            let (head_name, head_args) = match head {
                PlTerm::Compound(n, args) => (n, args),
                PlTerm::Atom(n) => (n, Vec::new()),
                _ => {
                    while !matches!(self.peek(), PlTokKind::Dot | PlTokKind::Eof) {
                        self.bump();
                    }
                    self.eat(&PlTokKind::Dot);
                    continue;
                }
            };

            let body = if self.eat(&PlTokKind::Neck) {
                self.parse_goal_list()?
            } else {
                Vec::new()
            };
            self.eat(&PlTokKind::Dot);

            clauses.push(PlClause {
                head_name,
                head_args,
                body,
                loc,
            });
        }
        Ok(())
    }

    fn parse_goal_list(&mut self) -> CompilerResult<Vec<PlTerm>> {
        let mut goals = Vec::new();
        while !matches!(self.peek(), PlTokKind::Dot | PlTokKind::RParen | PlTokKind::Eof) {
            goals.push(self.parse_goal()?);
            if !self.eat(&PlTokKind::Comma) {
                break;
            }
        }
        Ok(goals)
    }

    fn parse_goal(&mut self) -> CompilerResult<PlTerm> {
        let first = self.parse_term()?;
        if self.eat(&PlTokKind::Arrow) {
            let then_g = self.parse_term()?;
            let else_g = if self.eat(&PlTokKind::Semi) {
                self.parse_term()?
            } else {
                PlTerm::Atom("true".to_string())
            };
            return Ok(PlTerm::IfThenElse(
                Box::new(first),
                Box::new(then_g),
                Box::new(else_g),
            ));
        }
        Ok(first)
    }

    fn parse_term(&mut self) -> CompilerResult<PlTerm> {
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> CompilerResult<PlTerm> {
        let mut lhs = self.parse_add()?;
        loop {
            if matches!(self.peek(), PlTokKind::Atom(a) if a == "is") {
                self.bump();
                let rhs = self.parse_add()?;
                lhs = PlTerm::Compound("is".to_string(), vec![lhs, rhs]);
                continue;
            }
            let op = match self.peek() {
                PlTokKind::Eq => Some(BinaryOp::Eq),
                PlTokKind::Neq => Some(BinaryOp::Neq),
                PlTokKind::Lt => Some(BinaryOp::Lt),
                PlTokKind::Le => Some(BinaryOp::Le),
                PlTokKind::Gt => Some(BinaryOp::Gt),
                PlTokKind::Ge => Some(BinaryOp::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let rhs = self.parse_add()?;
                lhs = PlTerm::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> CompilerResult<PlTerm> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                PlTokKind::Plus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = PlTerm::Binary(BinaryOp::Add, Box::new(lhs), Box::new(rhs));
                }
                PlTokKind::Minus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = PlTerm::Binary(BinaryOp::Sub, Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> CompilerResult<PlTerm> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                PlTokKind::Star => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = PlTerm::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs));
                }
                PlTokKind::Slash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = PlTerm::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs));
                }
                PlTokKind::SlashSlash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = PlTerm::DivInt(Box::new(lhs), Box::new(rhs));
                }
                PlTokKind::Atom(a) if a == "mod" || a == "rem" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = PlTerm::Binary(BinaryOp::Rem, Box::new(lhs), Box::new(rhs));
                }
                PlTokKind::StarStar => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = PlTerm::Pow(Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<PlTerm> {
        if self.eat(&PlTokKind::Minus) {
            let e = self.parse_unary()?;
            return Ok(PlTerm::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if self.eat(&PlTokKind::NotOp) {
            let e = self.parse_unary()?;
            return Ok(PlTerm::Unary(UnaryOp::Not, Box::new(e)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> CompilerResult<PlTerm> {
        match self.peek().clone() {
            PlTokKind::Num(v) => {
                self.bump();
                Ok(PlTerm::Num(v))
            }
            PlTokKind::Str(s) => {
                self.bump();
                Ok(PlTerm::Str(s))
            }
            PlTokKind::Var(v) => {
                self.bump();
                Ok(PlTerm::Var(v))
            }
            PlTokKind::Cut => {
                self.bump();
                Ok(PlTerm::Atom("!".to_string()))
            }
            PlTokKind::Atom(a) => {
                self.bump();
                if self.eat(&PlTokKind::LParen) {
                    let mut args = Vec::new();
                    if !matches!(self.peek(), PlTokKind::RParen | PlTokKind::Eof) {
                        loop {
                            args.push(self.parse_term()?);
                            if !self.eat(&PlTokKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.eat(&PlTokKind::RParen);
                    Ok(PlTerm::Compound(a, args))
                } else {
                    Ok(PlTerm::Atom(a))
                }
            }
            PlTokKind::LParen => {
                self.bump();
                let g = self.parse_goal()?;
                self.eat(&PlTokKind::RParen);
                Ok(g)
            }
            PlTokKind::LBracket => {
                self.bump();
                let mut elems = Vec::new();
                if !matches!(self.peek(), PlTokKind::RBracket | PlTokKind::Eof) {
                    loop {
                        elems.push(self.parse_term()?);
                        if !self.eat(&PlTokKind::Comma) {
                            break;
                        }
                    }
                }
                self.eat(&PlTokKind::RBracket);
                Ok(PlTerm::List(elems))
            }
            _ => {
                self.bump();
                Ok(PlTerm::Atom("true".to_string()))
            }
        }
    }
}

// ============================================================================
// Prolog Lowering to LangModule
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum PredKind {
    Action0,    // 0-ary procedure (e.g. main)
    Functional, // arity >= 2, last arg is output
    Relation,   // ground facts / boolean relation
}

struct PlLowerer {
    pred_kinds: HashMap<(String, usize), PredKind>,
    pred_ret_types: HashMap<(String, usize), LangType>,
    ground_facts: HashMap<(String, usize), Vec<Vec<PlTerm>>>,
}

fn pl_var(v: &str) -> String {
    format!("v_{}", v.to_ascii_lowercase())
}

fn infer_term_type(t: &PlTerm) -> LangType {
    match t {
        PlTerm::Num(_)
        | PlTerm::Unary(UnaryOp::Neg, _)
        | PlTerm::Binary(BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem, _, _)
        | PlTerm::DivInt(_, _)
        | PlTerm::Pow(_, _) => LangType::F64,
        PlTerm::Str(_) | PlTerm::Atom(_) => LangType::Str,
        PlTerm::List(_) => LangType::Array(Box::new(LangType::F64)),
        _ => LangType::F64,
    }
}

impl PlLowerer {
    fn term_to_expr(&self, t: &PlTerm, loc: &SourceLoc) -> LangExpr {
        match t {
            PlTerm::Num(v) => LangExpr::Num(*v),
            PlTerm::Str(s) => LangExpr::Str(s.clone()),
            PlTerm::Atom(a) => {
                if a == "true" {
                    LangExpr::Bool(true)
                } else if a == "false" || a == "fail" {
                    LangExpr::Bool(false)
                } else {
                    LangExpr::Str(a.clone())
                }
            }
            PlTerm::Var(v) => LangExpr::Ident(pl_var(v), loc.clone()),
            PlTerm::List(elems) => LangExpr::ArrayLit(
                elems.iter().map(|e| self.term_to_expr(e, loc)).collect(),
                None,
            ),
            PlTerm::Unary(op, inner) => LangExpr::Unary(*op, Box::new(self.term_to_expr(inner, loc))),
            PlTerm::Binary(op, l, r) => LangExpr::Binary(
                *op,
                Box::new(self.term_to_expr(l, loc)),
                Box::new(self.term_to_expr(r, loc)),
            ),
            PlTerm::DivInt(l, r) => LangExpr::MathUnary(
                MathUnaryOp::Trunc,
                Box::new(LangExpr::Binary(
                    BinaryOp::Div,
                    Box::new(self.term_to_expr(l, loc)),
                    Box::new(self.term_to_expr(r, loc)),
                )),
            ),
            PlTerm::Pow(l, r) => LangExpr::MathBinary(
                MathBinaryOp::Pow,
                Box::new(self.term_to_expr(l, loc)),
                Box::new(self.term_to_expr(r, loc)),
            ),
            PlTerm::Compound(name, args) => {
                match (name.as_str(), args.len()) {
                    ("abs", 1) => LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(self.term_to_expr(&args[0], loc))),
                    ("sqrt", 1) => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(self.term_to_expr(&args[0], loc))),
                    ("floor", 1) => LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(self.term_to_expr(&args[0], loc))),
                    ("ceiling", 1) => LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(self.term_to_expr(&args[0], loc))),
                    ("max", 2) => LangExpr::MathBinary(
                        MathBinaryOp::Max,
                        Box::new(self.term_to_expr(&args[0], loc)),
                        Box::new(self.term_to_expr(&args[1], loc)),
                    ),
                    ("min", 2) => LangExpr::MathBinary(
                        MathBinaryOp::Min,
                        Box::new(self.term_to_expr(&args[0], loc)),
                        Box::new(self.term_to_expr(&args[1], loc)),
                    ),
                    _ => LangExpr::Call {
                        callee: name.clone(),
                        args: args.iter().map(|a| self.term_to_expr(a, loc)).collect(),
                        loc: loc.clone(),
                    },
                }
            }
            PlTerm::IfThenElse(c, th, el) => LangExpr::Ternary(
                Box::new(self.term_to_expr(c, loc)),
                Box::new(self.term_to_expr(th, loc)),
                Box::new(self.term_to_expr(el, loc)),
            ),
        }
    }

    fn lower_goals(
        &self,
        goals: &[PlTerm],
        bound: &mut HashSet<String>,
        loc: &SourceLoc,
        ret_on_fail: Option<LangExpr>,
    ) -> Vec<LangStmt> {
        let mut stmts = Vec::new();
        let mut write_buf: Vec<LangExpr> = Vec::new();

        let flush_writes = |buf: &mut Vec<LangExpr>, out: &mut Vec<LangStmt>| {
            if !buf.is_empty() {
                let mut it = buf.drain(..).map(|e| LangExpr::ToString(Box::new(e)));
                let mut acc = it.next().unwrap();
                for p in it {
                    acc = LangExpr::Binary(BinaryOp::Add, Box::new(acc), Box::new(p));
                }
                out.push(LangStmt::Expr(LangExpr::Print {
                    is_stderr: false,
                    args: vec![acc],
                }));
            }
        };

        for g in goals {
            match g {
                PlTerm::Atom(a) if a == "!" || a == "true" => continue,
                PlTerm::Atom(a) if a == "nl" => {
                    if write_buf.is_empty() {
                        stmts.push(LangStmt::Expr(LangExpr::Print {
                            is_stderr: false,
                            args: vec![LangExpr::Str(String::new())],
                        }));
                    } else {
                        flush_writes(&mut write_buf, &mut stmts);
                    }
                    continue;
                }
                PlTerm::Atom(a) if a == "fail" || a == "false" => {
                    flush_writes(&mut write_buf, &mut stmts);
                    stmts.push(LangStmt::Return(ret_on_fail.clone()));
                    continue;
                }
                PlTerm::Compound(name, args) if name == "write" && args.len() == 1 => {
                    write_buf.push(self.term_to_expr(&args[0], loc));
                    continue;
                }
                PlTerm::Compound(name, args) if name == "writeln" && args.len() == 1 => {
                    write_buf.push(self.term_to_expr(&args[0], loc));
                    flush_writes(&mut write_buf, &mut stmts);
                    continue;
                }
                PlTerm::Compound(name, args) if name == "format" && !args.is_empty() => {
                    flush_writes(&mut write_buf, &mut stmts);
                    let fmt = match &args[0] {
                        PlTerm::Atom(s) | PlTerm::Str(s) => s.clone(),
                        _ => String::new(),
                    };
                    let fargs: Vec<LangExpr> = match args.get(1) {
                        Some(PlTerm::List(es)) => es.iter().map(|e| self.term_to_expr(e, loc)).collect(),
                        _ => Vec::new(),
                    };
                    let msg = expand_prolog_format(&fmt, &fargs);
                    stmts.push(LangStmt::Expr(LangExpr::Print {
                        is_stderr: false,
                        args: vec![msg],
                    }));
                    continue;
                }
                _ => {
                    flush_writes(&mut write_buf, &mut stmts);
                }
            }

            match g {
                // `X is Expr`
                PlTerm::Compound(name, args) if name == "is" && args.len() == 2 => {
                    if let PlTerm::Var(v) = &args[0] {
                        let rhs = self.term_to_expr(&args[1], loc);
                        let vn = pl_var(v);
                        if bound.insert(v.clone()) {
                            stmts.push(LangStmt::Var {
                                name: vn,
                                ty: None,
                                init: rhs,
                                loc: loc.clone(),
                            });
                        } else {
                            stmts.push(LangStmt::Assign {
                                target: LangAssignTarget::Var(vn),
                                op: None,
                                value: rhs,
                                loc: loc.clone(),
                            });
                        }
                    }
                }
                // `X = Expr` unification when X is unbound
                PlTerm::Binary(BinaryOp::Eq, l, r) => {
                    if let PlTerm::Var(v) = l.as_ref() {
                        if !bound.contains(v) {
                            let rhs = self.term_to_expr(r, loc);
                            bound.insert(v.clone());
                            stmts.push(LangStmt::Var {
                                name: pl_var(v),
                                ty: None,
                                init: rhs,
                                loc: loc.clone(),
                            });
                            continue;
                        }
                    }
                    let cond = self.term_to_expr(g, loc);
                    if let Some(fail_val) = &ret_on_fail {
                        stmts.push(LangStmt::If {
                            cond: LangExpr::Unary(UnaryOp::Not, Box::new(cond)),
                            then_body: vec![LangStmt::Return(Some(fail_val.clone()))],
                            else_body: Vec::new(),
                        });
                    }
                }
                // Guard comparisons `N > 1`, `N =< 10`, etc.
                PlTerm::Binary(
                    BinaryOp::Gt | BinaryOp::Ge | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Neq,
                    _,
                    _,
                ) => {
                    let cond = self.term_to_expr(g, loc);
                    if let Some(fail_val) = &ret_on_fail {
                        stmts.push(LangStmt::If {
                            cond: LangExpr::Unary(UnaryOp::Not, Box::new(cond)),
                            then_body: vec![LangStmt::Return(Some(fail_val.clone()))],
                            else_body: Vec::new(),
                        });
                    }
                }
                // `(Cond -> Then ; Else)`
                PlTerm::IfThenElse(cond_t, then_t, else_t) => {
                    let cond = self.goal_to_bool_expr(cond_t, loc);
                    // Cleanly hoist `(Cond -> Var = A ; Var = B)` into a single typed ternary var binding!
                    if let (
                        PlTerm::Binary(BinaryOp::Eq, tl, tr),
                        PlTerm::Binary(BinaryOp::Eq, el, er),
                    ) = (then_t.as_ref(), else_t.as_ref())
                    {
                        if let (PlTerm::Var(tv), PlTerm::Var(ev)) = (tl.as_ref(), el.as_ref()) {
                            if tv == ev {
                                let ternary = LangExpr::Ternary(
                                    Box::new(cond),
                                    Box::new(self.term_to_expr(tr, loc)),
                                    Box::new(self.term_to_expr(er, loc)),
                                );
                                let vn = pl_var(tv);
                                if bound.insert(tv.clone()) {
                                    stmts.push(LangStmt::Var {
                                        name: vn,
                                        ty: None,
                                        init: ternary,
                                        loc: loc.clone(),
                                    });
                                } else {
                                    stmts.push(LangStmt::Assign {
                                        target: LangAssignTarget::Var(vn),
                                        op: None,
                                        value: ternary,
                                        loc: loc.clone(),
                                    });
                                }
                                continue;
                            }
                        }
                    }
                    let mut b1 = bound.clone();
                    let mut b2 = bound.clone();
                    let then_body = self.lower_goals(&[(**then_t).clone()], &mut b1, loc, ret_on_fail.clone());
                    let else_body = self.lower_goals(&[(**else_t).clone()], &mut b2, loc, ret_on_fail.clone());
                    stmts.push(LangStmt::If {
                        cond,
                        then_body,
                        else_body,
                    });
                }
                // Predicate call `p(in..., Out)` or `rel(a, b)`
                PlTerm::Compound(name, args) => {
                    let key = (name.clone(), args.len());
                    if matches!(self.pred_kinds.get(&key), Some(PredKind::Functional)) {
                        let out_arg = args.last().unwrap();
                        let in_args: Vec<LangExpr> = args[..args.len() - 1]
                            .iter()
                            .map(|a| self.term_to_expr(a, loc))
                            .collect();
                        let call = LangExpr::Call {
                            callee: name.clone(),
                            args: in_args,
                            loc: loc.clone(),
                        };
                        if let PlTerm::Var(v) = out_arg {
                            let vn = pl_var(v);
                            if bound.insert(v.clone()) {
                                stmts.push(LangStmt::Var {
                                    name: vn,
                                    ty: None,
                                    init: call,
                                    loc: loc.clone(),
                                });
                            } else {
                                stmts.push(LangStmt::Assign {
                                    target: LangAssignTarget::Var(vn),
                                    op: None,
                                    value: call,
                                    loc: loc.clone(),
                                });
                            }
                        } else {
                            stmts.push(LangStmt::Expr(call));
                        }
                    } else if matches!(self.pred_kinds.get(&key), Some(PredKind::Relation)) {
                        let call = LangExpr::Call {
                            callee: format!("{name}__rel"),
                            args: args.iter().map(|a| self.term_to_expr(a, loc)).collect(),
                            loc: loc.clone(),
                        };
                        if let Some(fail_val) = &ret_on_fail {
                            stmts.push(LangStmt::If {
                                cond: LangExpr::Unary(UnaryOp::Not, Box::new(call)),
                                then_body: vec![LangStmt::Return(Some(fail_val.clone()))],
                                else_body: Vec::new(),
                            });
                        } else {
                            stmts.push(LangStmt::Expr(call));
                        }
                    } else {
                        stmts.push(LangStmt::Expr(LangExpr::Call {
                            callee: name.clone(),
                            args: args.iter().map(|a| self.term_to_expr(a, loc)).collect(),
                            loc: loc.clone(),
                        }));
                    }
                }
                PlTerm::Atom(name) => {
                    stmts.push(LangStmt::Expr(LangExpr::Call {
                        callee: name.clone(),
                        args: Vec::new(),
                        loc: loc.clone(),
                    }));
                }
                _ => {}
            }
        }
        flush_writes(&mut write_buf, &mut stmts);
        stmts
    }

    fn goal_to_bool_expr(&self, g: &PlTerm, loc: &SourceLoc) -> LangExpr {
        match g {
            PlTerm::Compound(name, args) => {
                let key = (name.clone(), args.len());
                if matches!(self.pred_kinds.get(&key), Some(PredKind::Relation)) {
                    return LangExpr::Call {
                        callee: format!("{name}__rel"),
                        args: args.iter().map(|a| self.term_to_expr(a, loc)).collect(),
                        loc: loc.clone(),
                    };
                }
                self.term_to_expr(g, loc)
            }
            _ => self.term_to_expr(g, loc),
        }
    }
}

fn expand_prolog_format(fmt: &str, args: &[LangExpr]) -> LangExpr {
    let trimmed = fmt.strip_suffix("~n").unwrap_or(fmt);
    let chars: Vec<char> = trimmed.chars().collect();
    let mut parts: Vec<LangExpr> = Vec::new();
    let mut lit = String::new();
    let mut arg_i = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '~' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => lit.push('\n'),
                '~' => lit.push('~'),
                'w' | 'p' | 'q' | 'd' | 'f' | 's' | 'a' => {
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

fn classify_predicate(clauses: &[PlClause], arity: usize) -> (PredKind, LangType) {
    if arity == 0 {
        return (PredKind::Action0, LangType::Void);
    }
    if arity == 1 {
        return (PredKind::Relation, LangType::Bool);
    }
    // Check if predicate is functional (last arg computed by `is` or numeric/string constant across clauses)
    // vs pure ground atom relation (`parent(alice, bob). parent(bob, charlie).`)
    let all_ground_atom_facts = clauses.iter().all(|c| {
        c.body.is_empty()
            && c.head_args
                .iter()
                .all(|a| matches!(a, PlTerm::Atom(_) | PlTerm::Str(_)))
    });
    if all_ground_atom_facts {
        return (PredKind::Relation, LangType::Bool);
    }
    let has_arithmetic_or_num_out = clauses.iter().any(|c| {
        matches!(c.head_args.last(), Some(PlTerm::Num(_)))
            || c.body.iter().any(|g| matches!(g, PlTerm::Compound(n, _) if n == "is"))
    });
    if has_arithmetic_or_num_out {
        return (PredKind::Functional, LangType::F64);
    }
    // Check if rule has only relational calls without computing last arg via `is`
    let has_rule_only_rel = clauses.iter().all(|c| {
        !c.body.is_empty()
            && !c.body.iter().any(|g| matches!(g, PlTerm::Compound(n, _) if n == "is"))
    });
    if has_rule_only_rel {
        return (PredKind::Relation, LangType::Bool);
    }
    let ret = clauses
        .iter()
        .find_map(|c| c.head_args.last().map(infer_term_type))
        .unwrap_or(LangType::F64);
    (PredKind::Functional, ret)
}

fn parse_prolog_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut clauses = Vec::new();
    let mut init_goals = Vec::new();
    for (path, src) in files {
        let toks = lex_prolog(src);
        let mut p = PlParser::new(path.clone(), toks);
        p.parse_program(&mut clauses, &mut init_goals)?;
    }

    // Group clauses by (name, arity) preserving source order
    let mut order: Vec<(String, usize)> = Vec::new();
    let mut grouped: HashMap<(String, usize), Vec<PlClause>> = HashMap::new();
    for c in clauses {
        let key = (c.head_name.clone(), c.head_args.len());
        if !grouped.contains_key(&key) {
            order.push(key.clone());
        }
        grouped.entry(key).or_default().push(c);
    }

    let mut pred_kinds = HashMap::new();
    let mut pred_ret_types = HashMap::new();
    let mut ground_facts: HashMap<(String, usize), Vec<Vec<PlTerm>>> = HashMap::new();

    for key in &order {
        let cls = &grouped[key];
        let (kind, ret) = classify_predicate(cls, key.1);
        pred_kinds.insert(key.clone(), kind.clone());
        pred_ret_types.insert(key.clone(), ret);
        if kind == PredKind::Relation {
            let facts: Vec<Vec<PlTerm>> = cls
                .iter()
                .filter(|c| c.body.is_empty())
                .map(|c| c.head_args.clone())
                .collect();
            if !facts.is_empty() {
                ground_facts.insert(key.clone(), facts);
            }
        }
    }

    let lowerer = PlLowerer {
        pred_kinds: pred_kinds.clone(),
        pred_ret_types: pred_ret_types.clone(),
        ground_facts: ground_facts.clone(),
    };

    let mut module = LangModule::new();

    for key in &order {
        let (ref name, arity) = *key;
        let cls = &grouped[key];
        let kind = &pred_kinds[key];
        let loc = cls[0].loc.clone();

        match kind {
            PredKind::Action0 => {
                let mut bound = HashSet::new();
                let mut body = Vec::new();
                for c in cls {
                    body.extend(lowerer.lower_goals(&c.body, &mut bound, &c.loc, None));
                }
                module.functions.push(LangFunc {
                    name: name.clone(),
                    receiver: None,
                    params: Vec::new(),
                    ret: LangType::Void,
                    body,
                    exported: name == "main",
                    loc,
                });
            }
            PredKind::Functional => {
                let in_arity = arity - 1;
                let ret_ty = pred_ret_types[key].clone();
                let mut params = Vec::new();
                for idx in 0..in_arity {
                    let pty = cls
                        .iter()
                        .find_map(|c| match c.head_args.get(idx) {
                            Some(PlTerm::Str(_) | PlTerm::Atom(_)) => Some(LangType::Str),
                            Some(PlTerm::Num(_)) => Some(LangType::F64),
                            _ => None,
                        })
                        .unwrap_or(LangType::F64);
                    params.push((format!("__a{idx}"), pty));
                }

                let mut fn_body = Vec::new();
                for c in cls {
                    let mut conds: Vec<LangExpr> = Vec::new();
                    let mut bindings: Vec<LangStmt> = Vec::new();
                    let mut bound = HashSet::new();

                    for idx in 0..in_arity {
                        let param_expr = LangExpr::Ident(params[idx].0.clone(), c.loc.clone());
                        match &c.head_args[idx] {
                            PlTerm::Var(v) if !v.starts_with('_') => {
                                bound.insert(v.clone());
                                bindings.push(LangStmt::Var {
                                    name: pl_var(v),
                                    ty: None,
                                    init: param_expr,
                                    loc: c.loc.clone(),
                                });
                            }
                            PlTerm::Var(_) => {}
                            lit => {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(param_expr),
                                    Box::new(lowerer.term_to_expr(lit, &c.loc)),
                                ));
                            }
                        }
                    }

                    // Partition leading pure guards vs execution body
                    let mut guard_exprs = Vec::new();
                    let mut exec_goals = Vec::new();
                    let mut in_guards = true;
                    for g in &c.body {
                        if in_guards
                            && matches!(
                                g,
                                PlTerm::Binary(
                                    BinaryOp::Gt
                                        | BinaryOp::Ge
                                        | BinaryOp::Lt
                                        | BinaryOp::Le
                                        | BinaryOp::Neq,
                                    _,
                                    _
                                )
                            )
                        {
                            guard_exprs.push(lowerer.term_to_expr(g, &c.loc));
                        } else {
                            in_guards = false;
                            exec_goals.push(g.clone());
                        }
                    }

                    let mut exec_stmts = lowerer.lower_goals(&exec_goals, &mut bound, &c.loc, None);
                    let out_expr = lowerer.term_to_expr(c.head_args.last().unwrap(), &c.loc);
                    exec_stmts.push(LangStmt::Return(Some(out_expr)));

                    let mut clause_stmts = bindings;
                    if guard_exprs.is_empty() {
                        clause_stmts.extend(exec_stmts);
                    } else {
                        let mut it = guard_exprs.into_iter();
                        let mut gcond = it.next().unwrap();
                        for g in it {
                            gcond = LangExpr::Logical(LogicalOp::And, Box::new(gcond), Box::new(g));
                        }
                        clause_stmts.push(LangStmt::If {
                            cond: gcond,
                            then_body: exec_stmts,
                            else_body: Vec::new(),
                        });
                    }

                    if conds.is_empty() {
                        fn_body.extend(clause_stmts);
                    } else {
                        let mut it = conds.into_iter();
                        let mut hcond = it.next().unwrap();
                        for hc in it {
                            hcond = LangExpr::Logical(LogicalOp::And, Box::new(hcond), Box::new(hc));
                        }
                        fn_body.push(LangStmt::If {
                            cond: hcond,
                            then_body: clause_stmts,
                            else_body: Vec::new(),
                        });
                    }
                }
                let fallback = match ret_ty {
                    LangType::Str => LangExpr::Str(String::new()),
                    LangType::Bool => LangExpr::Bool(false),
                    _ => LangExpr::Num(0.0),
                };
                fn_body.push(LangStmt::Return(Some(fallback)));

                module.functions.push(LangFunc {
                    name: name.clone(),
                    receiver: None,
                    params,
                    ret: ret_ty,
                    body: fn_body,
                    exported: false,
                    loc,
                });
            }
            PredKind::Relation => {
                let mut params = Vec::new();
                for idx in 0..arity {
                    let pty = cls
                        .iter()
                        .find_map(|c| match c.head_args.get(idx) {
                            Some(PlTerm::Num(_)) => Some(LangType::F64),
                            Some(PlTerm::Atom(_) | PlTerm::Str(_)) => Some(LangType::Str),
                            _ => None,
                        })
                        .unwrap_or(LangType::Str);
                    params.push((format!("__r{idx}"), pty));
                }

                let mut fn_body = Vec::new();
                for c in cls {
                    if c.body.is_empty() {
                        // Ground fact check
                        let mut conds = Vec::new();
                        for idx in 0..arity {
                            if !matches!(c.head_args[idx], PlTerm::Var(_)) {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(LangExpr::Ident(params[idx].0.clone(), c.loc.clone())),
                                    Box::new(lowerer.term_to_expr(&c.head_args[idx], &c.loc)),
                                ));
                            }
                        }
                        if conds.is_empty() {
                            fn_body.push(LangStmt::Return(Some(LangExpr::Bool(true))));
                        } else {
                            let mut it = conds.into_iter();
                            let mut cond = it.next().unwrap();
                            for cc in it {
                                cond = LangExpr::Logical(LogicalOp::And, Box::new(cond), Box::new(cc));
                            }
                            fn_body.push(LangStmt::If {
                                cond,
                                then_body: vec![LangStmt::Return(Some(LangExpr::Bool(true)))],
                                else_body: Vec::new(),
                            });
                        }
                    } else {
                        // Relational rule (e.g. `grandparent(X, Z) :- parent(X, Y), parent(Y, Z).`)
                        // Unroll existential join variables over known ground facts!
                        let mut head_vars: HashMap<String, LangExpr> = HashMap::new();
                        for idx in 0..arity {
                            if let PlTerm::Var(v) = &c.head_args[idx] {
                                head_vars.insert(
                                    v.clone(),
                                    LangExpr::Ident(params[idx].0.clone(), c.loc.clone()),
                                );
                            }
                        }
                        let stmts = lower_relational_rule(
                            &c.body,
                            &head_vars,
                            &ground_facts,
                            &lowerer,
                            &c.loc,
                        );
                        fn_body.extend(stmts);
                    }
                }
                fn_body.push(LangStmt::Return(Some(LangExpr::Bool(false))));

                module.functions.push(LangFunc {
                    name: format!("{name}__rel"),
                    receiver: None,
                    params,
                    ret: LangType::Bool,
                    body: fn_body,
                    exported: false,
                    loc,
                });
            }
        }
    }

    // Ensure `main` exists if `:- initialization(goal).` or `?- goal.` was provided
    if !module.functions.iter().any(|f| f.name == "main") && !init_goals.is_empty() {
        let loc = SourceLoc {
            file: files
                .first()
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| PathBuf::from("main.pl")),
            line: 1,
            col: 1,
        };
        let mut bound = HashSet::new();
        let body = lowerer.lower_goals(&init_goals, &mut bound, &loc, None);
        module.functions.push(LangFunc {
            name: "main".to_string(),
            receiver: None,
            params: Vec::new(),
            ret: LangType::Void,
            body,
            exported: true,
            loc,
        });
    }

    Ok(module)
}

fn lower_relational_rule(
    goals: &[PlTerm],
    env: &HashMap<String, LangExpr>,
    facts: &HashMap<(String, usize), Vec<Vec<PlTerm>>>,
    lowerer: &PlLowerer,
    loc: &SourceLoc,
) -> Vec<LangStmt> {
    if goals.is_empty() {
        return vec![LangStmt::Return(Some(LangExpr::Bool(true)))];
    }
    let first = &goals[0];
    let rest = &goals[1..];

    if let PlTerm::Compound(name, args) = first {
        let key = (name.clone(), args.len());
        // Check if any variable in `args` is unbound (existential) and we have ground facts for `key`
        let has_unbound = args.iter().any(|a| match a {
            PlTerm::Var(v) => !v.starts_with('_') && !env.contains_key(v),
            _ => false,
        });
        if has_unbound {
            if let Some(fact_rows) = facts.get(&key) {
                let mut out = Vec::new();
                for row in fact_rows {
                    let mut conds = Vec::new();
                    let mut next_env = env.clone();
                    for (arg, fval) in args.iter().zip(row.iter()) {
                        let fexpr = lowerer.term_to_expr(fval, loc);
                        match arg {
                            PlTerm::Var(v) if !v.starts_with('_') => {
                                if let Some(existing) = next_env.get(v) {
                                    conds.push(LangExpr::Binary(
                                        BinaryOp::Eq,
                                        Box::new(existing.clone()),
                                        Box::new(fexpr),
                                    ));
                                } else {
                                    next_env.insert(v.clone(), fexpr);
                                }
                            }
                            PlTerm::Var(_) => {}
                            lit => {
                                conds.push(LangExpr::Binary(
                                    BinaryOp::Eq,
                                    Box::new(lowerer.term_to_expr(lit, loc)),
                                    Box::new(fexpr),
                                ));
                            }
                        }
                    }
                    let inner = lower_relational_rule(rest, &next_env, facts, lowerer, loc);
                    if conds.is_empty() {
                        out.extend(inner);
                    } else {
                        let mut it = conds.into_iter();
                        let mut c = it.next().unwrap();
                        for cc in it {
                            c = LangExpr::Logical(LogicalOp::And, Box::new(c), Box::new(cc));
                        }
                        out.push(LangStmt::If {
                            cond: c,
                            then_body: inner,
                            else_body: Vec::new(),
                        });
                    }
                }
                return out;
            }
        }
        // All arguments bound -> call `name__rel(args...)`
        let call_args: Vec<LangExpr> = args
            .iter()
            .map(|a| subst_env_term(a, env, lowerer, loc))
            .collect();
        let cond = LangExpr::Call {
            callee: format!("{name}__rel"),
            args: call_args,
            loc: loc.clone(),
        };
        let inner = lower_relational_rule(rest, env, facts, lowerer, loc);
        return vec![LangStmt::If {
            cond,
            then_body: inner,
            else_body: Vec::new(),
        }];
    }
    lower_relational_rule(rest, env, facts, lowerer, loc)
}

fn subst_env_term(
    t: &PlTerm,
    env: &HashMap<String, LangExpr>,
    lowerer: &PlLowerer,
    loc: &SourceLoc,
) -> LangExpr {
    if let PlTerm::Var(v) = t {
        if let Some(e) = env.get(v) {
            return e.clone();
        }
    }
    lowerer.term_to_expr(t, loc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_prolog_recursion_facts_and_rules() {
        let src = r#"
fib(0, 0).
fib(1, 1).
fib(N, R) :-
    N > 1,
    N1 is N - 1,
    N2 is N - 2,
    fib(N1, R1),
    fib(N2, R2),
    R is R1 + R2.

parent(alice, bob).
parent(bob, charlie).
grandparent(X, Z) :- parent(X, Y), parent(Y, Z).

main :-
    fib(10, F),
    (grandparent(alice, charlie) -> GP = 'yes' ; GP = 'no'),
    write('Prolog OK! fib(10)='), write(F),
    write(' grandparent(alice,charlie)='), writeln(GP).

:- initialization(main).
"#;
        let ir = compile_prolog_source(src, "demo").expect("prolog compile");
        assert!(ir.main_func.is_some());
        assert!(ir.functions.iter().any(|f| f.name == "fib"));
        assert!(ir.functions.iter().any(|f| f.name == "grandparent__rel"));
    }
}
