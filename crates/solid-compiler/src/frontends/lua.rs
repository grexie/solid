//! Solid-focused Lua frontend (`solid build --lua` / `solid run --lua`).
//!
//! Packaging standard: Lua scripts & modules (`*.lua`, optional sibling `solid.toml`).
//!
//! Supported authentic Lua 5.4 idioms:
//! - Single-line `--` and block `--[[ ... ]]` comments
//! - `local` and global variables, `local function name(...) ... end`, `function name(...) ... end`
//! - `if ... then ... elseif ... then ... else ... end`
//! - `while ... do ... end`, `repeat ... until ...`, numeric `for i = a, b [, step] do ... end`
//! - Generic `for i, v in ipairs(t) do ... end`
//! - 1-based Lua tables/arrays (`{3, 7, 2, 9}`, `t[1]`, `#t`, `table.insert(t, v)`)
//! - Operators: `..` (string concat), `#` (length), `~=` (not equal), `//` (floor div), `^` (power),
//!   `and`, `or`, `not`
//! - Standard library: `print`, `tostring`, `tonumber`, `math.*`, `string.upper/lower/len`, `table.insert`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct LuaFrontend;

const LUA_EXTS: &[&str] = &["lua"];

impl LanguageFrontend for LuaFrontend {
    fn language(&self) -> Language {
        Language::Lua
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
            if LUA_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, LUA_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Lua source files (.lua) found".into(),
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
            .unwrap_or_else(|| "lua-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_lua_files(&loaded)?;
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

pub fn compile_lua_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.lua")), source.to_string())];
    let module = parse_lua_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// Lua Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum LTokKind {
    Ident(String),
    Num(f64),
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
    DotDot,
    Colon,
    Hash,
    Plus,
    Minus,
    Star,
    Slash,
    SlashSlash,
    Percent,
    Caret,
    Assign,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Eof,
}

#[derive(Debug, Clone)]
struct LTok {
    kind: LTokKind,
    line: usize,
    col: usize,
}

fn lex_lua(src: &str) -> Vec<LTok> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

    // Skip shebang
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
        // Comments `--` or `--[[ ... ]]`
        if ch == '-' && chars.get(i + 1) == Some(&'-') {
            i += 2;
            col += 2;
            if chars.get(i) == Some(&'[') && chars.get(i + 1) == Some(&'[') {
                i += 2;
                col += 2;
                while i + 1 < chars.len() && !(chars[i] == ']' && chars[i + 1] == ']') {
                    if chars[i] == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            } else {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                    col += 1;
                }
            }
            continue;
        }

        let sc = col;
        if ch == '"' || ch == '\'' {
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
                        '"' => s.push('"'),
                        '\'' => s.push('\''),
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
            toks.push(LTok { kind: LTokKind::Str(s), line, col: sc });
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
            if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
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
            let v = num.parse::<f64>().unwrap_or(0.0);
            toks.push(LTok { kind: LTokKind::Num(v), line, col: sc });
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i]);
                i += 1;
                col += 1;
            }
            toks.push(LTok { kind: LTokKind::Ident(id), line, col: sc });
            continue;
        }

        let next = chars.get(i + 1).copied();
        let two = match (ch, next) {
            ('.', Some('.')) => Some(LTokKind::DotDot),
            ('/', Some('/')) => Some(LTokKind::SlashSlash),
            ('=', Some('=')) => Some(LTokKind::Eq),
            ('~', Some('=')) => Some(LTokKind::Neq),
            ('<', Some('=')) => Some(LTokKind::Le),
            ('>', Some('=')) => Some(LTokKind::Ge),
            _ => None,
        };
        if let Some(k) = two {
            toks.push(LTok { kind: k, line, col: sc });
            i += 2;
            col += 2;
            continue;
        }

        let one = match ch {
            '(' => Some(LTokKind::LParen),
            ')' => Some(LTokKind::RParen),
            '[' => Some(LTokKind::LBracket),
            ']' => Some(LTokKind::RBracket),
            '{' => Some(LTokKind::LBrace),
            '}' => Some(LTokKind::RBrace),
            ',' => Some(LTokKind::Comma),
            ';' => Some(LTokKind::Semi),
            '.' => Some(LTokKind::Dot),
            ':' => Some(LTokKind::Colon),
            '#' => Some(LTokKind::Hash),
            '+' => Some(LTokKind::Plus),
            '-' => Some(LTokKind::Minus),
            '*' => Some(LTokKind::Star),
            '/' => Some(LTokKind::Slash),
            '%' => Some(LTokKind::Percent),
            '^' => Some(LTokKind::Caret),
            '=' => Some(LTokKind::Assign),
            '<' => Some(LTokKind::Lt),
            '>' => Some(LTokKind::Gt),
            _ => None,
        };
        if let Some(k) = one {
            toks.push(LTok { kind: k, line, col: sc });
        }
        i += 1;
        col += 1;
    }

    toks.push(LTok { kind: LTokKind::Eof, line, col });
    toks
}

// ============================================================================
// Lua Parser
// ============================================================================

struct LuaParser {
    file: PathBuf,
    toks: Vec<LTok>,
    pos: usize,
    scopes: Vec<HashSet<String>>,
    functions: Vec<LangFunc>,
}

impl LuaParser {
    fn new(file: PathBuf, toks: Vec<LTok>) -> Self {
        Self {
            file,
            toks,
            pos: 0,
            scopes: vec![HashSet::new()],
            functions: Vec::new(),
        }
    }

    fn peek(&self) -> &LTokKind {
        self.toks.get(self.pos).map(|t| &t.kind).unwrap_or(&LTokKind::Eof)
    }

    fn peek_at(&self, off: usize) -> &LTokKind {
        self.toks
            .get(self.pos + off)
            .map(|t| &t.kind)
            .unwrap_or(&LTokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let t = self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap());
        SourceLoc {
            file: self.file.clone(),
            line: t.line,
            col: t.col,
        }
    }

    fn bump(&mut self) -> LTok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(LTok {
            kind: LTokKind::Eof,
            line: 1,
            col: 1,
        });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, k: &LTokKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), LTokKind::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn is_declared(&self, name: &str) -> bool {
        self.scopes.iter().rev().any(|s| s.contains(name))
    }

    fn declare(&mut self, name: &str) {
        if let Some(s) = self.scopes.last_mut() {
            s.insert(name.to_string());
        }
    }

    fn parse_block(&mut self, stop_kws: &[&str]) -> CompilerResult<Vec<LangStmt>> {
        let mut stmts = Vec::new();
        while !matches!(self.peek(), LTokKind::Eof) {
            if let LTokKind::Ident(s) = self.peek() {
                if stop_kws.contains(&s.as_str()) {
                    break;
                }
            }
            if self.eat(&LTokKind::Semi) {
                continue;
            }
            if let Some(mut s) = self.parse_stmt()? {
                stmts.append(&mut s);
            }
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> CompilerResult<Option<Vec<LangStmt>>> {
        let loc = self.loc();

        if self.eat_kw("local") {
            if self.eat_kw("function") {
                self.parse_function_def(loc)?;
                return Ok(None);
            }
            let mut names = Vec::new();
            loop {
                if let LTokKind::Ident(id) = self.peek().clone() {
                    self.bump();
                    names.push(id);
                } else {
                    break;
                }
                if !self.eat(&LTokKind::Comma) {
                    break;
                }
            }
            let mut vals = Vec::new();
            if self.eat(&LTokKind::Assign) {
                loop {
                    vals.push(self.parse_expr()?);
                    if !self.eat(&LTokKind::Comma) {
                        break;
                    }
                }
            }
            let mut out = Vec::new();
            for (idx, n) in names.into_iter().enumerate() {
                let init = vals.get(idx).cloned().unwrap_or(LangExpr::Num(0.0));
                self.declare(&n);
                out.push(LangStmt::Var {
                    name: n,
                    ty: None,
                    init,
                    loc: loc.clone(),
                });
            }
            return Ok(Some(out));
        }

        if self.eat_kw("function") {
            self.parse_function_def(loc)?;
            return Ok(None);
        }

        if self.eat_kw("if") {
            let cond = self.parse_expr()?;
            self.eat_kw("then");
            self.scopes.push(HashSet::new());
            let then_body = self.parse_block(&["elseif", "else", "end"])?;
            self.scopes.pop();
            let mut else_ifs = Vec::new();
            while self.eat_kw("elseif") {
                let c = self.parse_expr()?;
                self.eat_kw("then");
                self.scopes.push(HashSet::new());
                let b = self.parse_block(&["elseif", "else", "end"])?;
                self.scopes.pop();
                else_ifs.push((c, b));
            }
            let mut else_body = if self.eat_kw("else") {
                self.scopes.push(HashSet::new());
                let b = self.parse_block(&["end"])?;
                self.scopes.pop();
                b
            } else {
                Vec::new()
            };
            self.eat_kw("end");
            for (c, b) in else_ifs.into_iter().rev() {
                else_body = vec![LangStmt::If {
                    cond: c,
                    then_body: b,
                    else_body,
                }];
            }
            return Ok(Some(vec![LangStmt::If {
                cond,
                then_body,
                else_body,
            }]));
        }

        if self.eat_kw("while") {
            let cond = self.parse_expr()?;
            self.eat_kw("do");
            self.scopes.push(HashSet::new());
            let body = self.parse_block(&["end"])?;
            self.scopes.pop();
            self.eat_kw("end");
            return Ok(Some(vec![LangStmt::While { cond, body }]));
        }

        if self.eat_kw("repeat") {
            self.scopes.push(HashSet::new());
            let mut body = self.parse_block(&["until"])?;
            self.eat_kw("until");
            let cond = self.parse_expr()?;
            self.scopes.pop();
            body.push(LangStmt::If {
                cond,
                then_body: vec![LangStmt::Break],
                else_body: Vec::new(),
            });
            return Ok(Some(vec![LangStmt::While {
                cond: LangExpr::Bool(true),
                body,
            }]));
        }

        if self.eat_kw("for") {
            return Ok(Some(vec![self.parse_for(loc)?]));
        }

        if self.eat_kw("return") {
            if matches!(self.peek(), LTokKind::Semi | LTokKind::Eof)
                || self.is_kw("end")
                || self.is_kw("else")
                || self.is_kw("elseif")
                || self.is_kw("until")
            {
                return Ok(Some(vec![LangStmt::Return(None)]));
            }
            let val = self.parse_expr()?;
            return Ok(Some(vec![LangStmt::Return(Some(val))]));
        }

        if self.eat_kw("break") {
            return Ok(Some(vec![LangStmt::Break]));
        }

        if self.eat_kw("do") {
            self.scopes.push(HashSet::new());
            let body = self.parse_block(&["end"])?;
            self.scopes.pop();
            self.eat_kw("end");
            return Ok(Some(body));
        }

        // Assignment or expression statement
        let lhs = self.parse_expr()?;
        if self.eat(&LTokKind::Assign) {
            let rhs = self.parse_expr()?;
            if let LangExpr::Ident(ref name, _) = lhs {
                if !self.is_declared(name) {
                    self.declare(name);
                    return Ok(Some(vec![LangStmt::Var {
                        name: name.clone(),
                        ty: None,
                        init: rhs,
                        loc,
                    }]));
                }
            }
            let target = expr_to_assign_target(lhs, loc.clone())?;
            return Ok(Some(vec![LangStmt::Assign {
                target,
                op: None,
                value: rhs,
                loc,
            }]));
        }

        Ok(Some(vec![LangStmt::Expr(lhs)]))
    }

    fn parse_for(&mut self, loc: SourceLoc) -> CompilerResult<LangStmt> {
        let var1 = match self.peek().clone() {
            LTokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "i".to_string(),
        };

        // Numeric `for i = start, stop [, step] do ... end`
        if self.eat(&LTokKind::Assign) {
            let start = self.parse_expr()?;
            self.eat(&LTokKind::Comma);
            let end = self.parse_expr()?;
            let step = if self.eat(&LTokKind::Comma) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.eat_kw("do");
            self.scopes.push(HashSet::new());
            self.declare(&var1);
            let body = self.parse_block(&["end"])?;
            self.scopes.pop();
            self.eat_kw("end");
            return Ok(LangStmt::ForRange {
                var: var1,
                start,
                end,
                inclusive: true,
                step,
                body,
            });
        }

        // Generic `for i, v in ipairs(t) do ... end`
        let var2 = if self.eat(&LTokKind::Comma) {
            match self.peek().clone() {
                LTokKind::Ident(s) => {
                    self.bump();
                    Some(s)
                }
                _ => None,
            }
        } else {
            None
        };
        self.eat_kw("in");
        let iter_expr = self.parse_expr()?;
        self.eat_kw("do");
        let table_expr = match iter_expr {
            LangExpr::Call { ref callee, mut args, .. }
                if (callee == "ipairs" || callee == "pairs") && !args.is_empty() =>
            {
                args.remove(0)
            }
            other => other,
        };
        self.scopes.push(HashSet::new());
        self.declare(&var1);
        if let Some(ref v2) = var2 {
            self.declare(v2);
        }
        let mut body = self.parse_block(&["end"])?;
        self.scopes.pop();
        self.eat_kw("end");

        if let Some(v2) = var2 {
            // `for idx = 1, #t` with `local v2 = t[idx]`
            let mut wrapped = vec![LangStmt::Var {
                name: v2,
                ty: None,
                init: LangExpr::Index {
                    object: Box::new(table_expr.clone()),
                    index: Box::new(LangExpr::Binary(
                        BinaryOp::Sub,
                        Box::new(LangExpr::Ident(var1.clone(), loc.clone())),
                        Box::new(LangExpr::Num(1.0)),
                    )),
                    loc: loc.clone(),
                },
                loc: loc.clone(),
            }];
            wrapped.append(&mut body);
            Ok(LangStmt::ForRange {
                var: var1,
                start: LangExpr::Num(1.0),
                end: LangExpr::Len(Box::new(table_expr)),
                inclusive: true,
                step: None,
                body: wrapped,
            })
        } else {
            Ok(LangStmt::ForEach {
                var: var1,
                iter: table_expr,
                body,
            })
        }
    }

    fn parse_function_def(&mut self, loc: SourceLoc) -> CompilerResult<()> {
        let name = match self.peek().clone() {
            LTokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "anon".to_string(),
        };
        self.eat(&LTokKind::LParen);
        let mut params = Vec::new();
        self.scopes.push(HashSet::new());
        if !matches!(self.peek(), LTokKind::RParen | LTokKind::Eof) {
            loop {
                if let LTokKind::Ident(p) = self.peek().clone() {
                    self.bump();
                    self.declare(&p);
                    params.push((p, LangType::F64));
                } else {
                    break;
                }
                if !self.eat(&LTokKind::Comma) {
                    break;
                }
            }
        }
        self.eat(&LTokKind::RParen);
        let body = self.parse_block(&["end"])?;
        self.scopes.pop();
        self.eat_kw("end");

        let ret = infer_lua_ret_type(&body);
        let exported = name == "main";
        self.functions.push(LangFunc {
            name,
            receiver: None,
            params,
            ret,
            body,
            exported,
            loc,
        });
        Ok(())
    }

    fn parse_expr(&mut self) -> CompilerResult<LangExpr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("or") {
            let rhs = self.parse_and()?;
            lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_cmp()?;
        while self.eat_kw("and") {
            let rhs = self.parse_cmp()?;
            lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                LTokKind::Eq => Some(BinaryOp::Eq),
                LTokKind::Neq => Some(BinaryOp::Neq),
                LTokKind::Lt => Some(BinaryOp::Lt),
                LTokKind::Le => Some(BinaryOp::Le),
                LTokKind::Gt => Some(BinaryOp::Gt),
                LTokKind::Ge => Some(BinaryOp::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.bump();
                let rhs = self.parse_concat()?;
                lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_concat(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_add()?;
        while self.eat(&LTokKind::DotDot) {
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
        loop {
            let op = match self.peek() {
                LTokKind::Plus => Some(BinaryOp::Add),
                LTokKind::Minus => Some(BinaryOp::Sub),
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
            match self.peek() {
                LTokKind::Star => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs));
                }
                LTokKind::Slash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs));
                }
                LTokKind::SlashSlash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::MathUnary(
                        MathUnaryOp::Floor,
                        Box::new(LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs))),
                    );
                }
                LTokKind::Percent => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Rem, Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<LangExpr> {
        if self.eat(&LTokKind::Minus) {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if self.eat(&LTokKind::Hash) {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Len(Box::new(e)));
        }
        if self.eat_kw("not") {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)));
        }
        self.parse_pow()
    }

    fn parse_pow(&mut self) -> CompilerResult<LangExpr> {
        let base = self.parse_postfix()?;
        if self.eat(&LTokKind::Caret) {
            let exp = self.parse_unary()?;
            return Ok(LangExpr::MathBinary(
                MathBinaryOp::Pow,
                Box::new(base),
                Box::new(exp),
            ));
        }
        Ok(base)
    }

    fn parse_postfix(&mut self) -> CompilerResult<LangExpr> {
        let mut expr = self.parse_primary()?;
        loop {
            let loc = self.loc();
            if self.eat(&LTokKind::LBracket) {
                let idx = self.parse_expr()?;
                self.eat(&LTokKind::RBracket);
                // Lua tables are 1-based: t[i] -> 0-based index (i - 1)
                let zero_idx = LangExpr::Binary(
                    BinaryOp::Sub,
                    Box::new(idx),
                    Box::new(LangExpr::Num(1.0)),
                );
                expr = LangExpr::Index {
                    object: Box::new(expr),
                    index: Box::new(zero_idx),
                    loc,
                };
            } else if self.eat(&LTokKind::Dot) {
                let field = match self.peek().clone() {
                    LTokKind::Ident(s) => {
                        self.bump();
                        s
                    }
                    _ => break,
                };
                if matches!(self.peek(), LTokKind::LParen) {
                    let args = self.parse_arg_list()?;
                    expr = lower_lua_module_call(expr, &field, args, loc);
                } else if matches!(expr, LangExpr::Ident(ref m, _) if m == "math") && field == "pi" {
                    expr = LangExpr::Num(std::f64::consts::PI);
                } else {
                    expr = LangExpr::Field {
                        object: Box::new(expr),
                        field,
                        loc,
                    };
                }
            } else if matches!(self.peek(), LTokKind::LParen) {
                let args = self.parse_arg_list()?;
                if let LangExpr::Ident(callee, _) = expr {
                    expr = lower_lua_call(&callee, args, loc);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_arg_list(&mut self) -> CompilerResult<Vec<LangExpr>> {
        let mut args = Vec::new();
        if self.eat(&LTokKind::LParen) {
            if !matches!(self.peek(), LTokKind::RParen | LTokKind::Eof) {
                loop {
                    args.push(self.parse_expr()?);
                    if !self.eat(&LTokKind::Comma) {
                        break;
                    }
                }
            }
            self.eat(&LTokKind::RParen);
        }
        Ok(args)
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.peek().clone() {
            LTokKind::Num(v) => {
                self.bump();
                Ok(LangExpr::Num(v))
            }
            LTokKind::Str(s) => {
                self.bump();
                Ok(LangExpr::Str(s))
            }
            LTokKind::Ident(s) => {
                self.bump();
                match s.as_str() {
                    "true" => Ok(LangExpr::Bool(true)),
                    "false" => Ok(LangExpr::Bool(false)),
                    "nil" => Ok(LangExpr::Null),
                    _ => Ok(LangExpr::Ident(s, loc)),
                }
            }
            LTokKind::LParen => {
                self.bump();
                let e = self.parse_expr()?;
                self.eat(&LTokKind::RParen);
                Ok(e)
            }
            LTokKind::LBrace => {
                self.bump();
                let mut elems = Vec::new();
                while !matches!(self.peek(), LTokKind::RBrace | LTokKind::Eof) {
                    // Support optional `key = val` or positional element
                    if matches!(self.peek(), LTokKind::Ident(_))
                        && matches!(self.peek_at(1), LTokKind::Assign)
                    {
                        self.bump();
                        self.bump();
                    }
                    elems.push(self.parse_expr()?);
                    if !self.eat(&LTokKind::Comma) && !self.eat(&LTokKind::Semi) {
                        break;
                    }
                }
                self.eat(&LTokKind::RBrace);
                Ok(LangExpr::ArrayLit(elems, None))
            }
            _ => {
                self.bump();
                Ok(LangExpr::Num(0.0))
            }
        }
    }
}

fn lower_lua_call(callee: &str, mut args: Vec<LangExpr>, loc: SourceLoc) -> LangExpr {
    match callee {
        "print" => LangExpr::Print {
            is_stderr: false,
            args,
        },
        "tostring" if args.len() == 1 => LangExpr::ToString(Box::new(args.remove(0))),
        "tonumber" if args.len() == 1 => LangExpr::Cast(Box::new(args.remove(0)), LangType::F64),
        _ => LangExpr::Call {
            callee: callee.to_string(),
            args,
            loc,
        },
    }
}

fn lower_lua_module_call(
    obj: LangExpr,
    method: &str,
    mut args: Vec<LangExpr>,
    loc: SourceLoc,
) -> LangExpr {
    if let LangExpr::Ident(ref m, _) = obj {
        if m == "math" {
            return match method {
                "abs" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.remove(0))),
                "sqrt" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0))),
                "floor" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(args.remove(0))),
                "ceil" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(args.remove(0))),
                "sin" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.remove(0))),
                "cos" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.remove(0))),
                "tan" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(args.remove(0))),
                "exp" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.remove(0))),
                "log" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.remove(0))),
                "min" if args.len() >= 2 => {
                    let mut it = args.into_iter();
                    let mut acc = it.next().unwrap();
                    for a in it {
                        acc = LangExpr::MathBinary(MathBinaryOp::Min, Box::new(acc), Box::new(a));
                    }
                    acc
                }
                "max" if args.len() >= 2 => {
                    let mut it = args.into_iter();
                    let mut acc = it.next().unwrap();
                    for a in it {
                        acc = LangExpr::MathBinary(MathBinaryOp::Max, Box::new(acc), Box::new(a));
                    }
                    acc
                }
                _ => LangExpr::MethodCall {
                    object: Box::new(obj),
                    method: method.to_string(),
                    args,
                    loc,
                },
            };
        }
        if m == "table" && method == "insert" && args.len() == 2 {
            let val = args.pop().unwrap();
            let tbl = args.pop().unwrap();
            return LangExpr::MethodCall {
                object: Box::new(tbl),
                method: "push".to_string(),
                args: vec![val],
                loc,
            };
        }
        if m == "string" {
            return match method {
                "len" if args.len() == 1 => LangExpr::Len(Box::new(args.remove(0))),
                "upper" if args.len() == 1 => LangExpr::MethodCall {
                    object: Box::new(args.remove(0)),
                    method: "toUpperCase".to_string(),
                    args: Vec::new(),
                    loc,
                },
                "lower" if args.len() == 1 => LangExpr::MethodCall {
                    object: Box::new(args.remove(0)),
                    method: "toLowerCase".to_string(),
                    args: Vec::new(),
                    loc,
                },
                _ => LangExpr::MethodCall {
                    object: Box::new(obj),
                    method: method.to_string(),
                    args,
                    loc,
                },
            };
        }
    }
    LangExpr::MethodCall {
        object: Box::new(obj),
        method: method.to_string(),
        args,
        loc,
    }
}

fn infer_lua_expr_type(
    e: &LangExpr,
    locals: &std::collections::HashMap<String, LangType>,
) -> LangType {
    match e {
        LangExpr::Str(_) | LangExpr::FormatStr { .. } | LangExpr::ToString(_) => LangType::Str,
        LangExpr::Bool(_) => LangType::Bool,
        LangExpr::ArrayLit(_, _) => LangType::Array(Box::new(LangType::F64)),
        LangExpr::Ident(name, _) => locals.get(name).cloned().unwrap_or(LangType::F64),
        LangExpr::Binary(BinaryOp::Add, l, r) => {
            if infer_lua_expr_type(l, locals) == LangType::Str
                || infer_lua_expr_type(r, locals) == LangType::Str
            {
                LangType::Str
            } else {
                LangType::F64
            }
        }
        LangExpr::Call { callee, .. } => {
            let norm: String = callee
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            match norm.as_str() {
                "getenv"
                | "solidenv"
                | "tostring"
                | "httpmethod"
                | "httppath"
                | "httpurl"
                | "httppathwithquery"
                | "httpquerystring"
                | "httpqueryraw"
                | "httpquery"
                | "httpqueryget"
                | "httpqueryparam"
                | "httpheader"
                | "httpreqheader"
                | "httpbody"
                | "httpreqbody"
                | "httpbodyread"
                | "httpreadchunk"
                | "jsonencode"
                | "jsonstringify"
                | "jsonget"
                | "jsondecode"
                | "jsonset"
                | "jsonsetraw"
                | "httpbodyjson"
                | "httpreqjson"
                | "urlencode"
                | "urldecode"
                | "formencode"
                | "formdecode"
                | "formget"
                | "formappend"
                | "formset"
                | "httpbodyform"
                | "httpform"
                | "httpformparam"
                | "wsconnectionid"
                | "wsconnid"
                | "wsevent"
                | "wsopcode"
                | "wspath"
                | "httpget"
                | "httppost"
                | "httprequest"
                | "httpfetch"
                | "httpfetchread"
                | "httpfetchbody"
                | "httpfetchreadall"
                | "httpfetchjson"
                | "httpfetchform"
                | "httpresponseheader"
                | "httpfetchheader"
                | "wsrecv" => LangType::Str,
                "jsonhas" | "httpbodyjsonhas" | "formhas" | "httpbodyformhas" | "wssend"
                | "wssendbinary" | "wsrecvok" => LangType::Bool,
                _ => LangType::F64,
            }
        }
        _ => LangType::F64,
    }
}

fn infer_lua_ret_type_with_locals(
    stmts: &[LangStmt],
    locals: &mut std::collections::HashMap<String, LangType>,
) -> LangType {
    for s in stmts {
        match s {
            LangStmt::Var { name, init, .. } => {
                let t = infer_lua_expr_type(init, locals);
                locals.insert(name.clone(), t);
            }
            LangStmt::Return(Some(e)) => {
                return infer_lua_expr_type(e, locals);
            }
            LangStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let t = infer_lua_ret_type_with_locals(then_body, locals);
                if t != LangType::Void {
                    return t;
                }
                let e = infer_lua_ret_type_with_locals(else_body, locals);
                if e != LangType::Void {
                    return e;
                }
            }
            LangStmt::While { body, .. }
            | LangStmt::ForRange { body, .. }
            | LangStmt::ForEach { body, .. } => {
                let t = infer_lua_ret_type_with_locals(body, locals);
                if t != LangType::Void {
                    return t;
                }
            }
            _ => {}
        }
    }
    LangType::Void
}

fn infer_lua_ret_type(stmts: &[LangStmt]) -> LangType {
    let mut locals = std::collections::HashMap::new();
    infer_lua_ret_type_with_locals(stmts, &mut locals)
}

fn parse_lua_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut top_stmts = Vec::new();
    for (path, src) in files {
        let toks = lex_lua(src);
        let mut p = LuaParser::new(path.clone(), toks);
        let mut stmts = p.parse_block(&[])?;
        module.functions.extend(p.functions);
        top_stmts.append(&mut stmts);
    }

    let has_main = module.functions.iter().any(|f| f.name == "main");
    if !has_main && !top_stmts.is_empty() {
        let loc = SourceLoc {
            file: files
                .first()
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| PathBuf::from("main.lua")),
            line: 1,
            col: 1,
        };
        module.functions.push(LangFunc {
            name: "main".to_string(),
            receiver: None,
            params: Vec::new(),
            ret: LangType::Void,
            body: top_stmts,
            exported: true,
            loc,
        });
    } else {
        module.top_level_stmts = top_stmts;
    }

    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_lua_functions_loops_and_tables() {
        let src = r#"
local function fib(n)
    if n <= 1 then
        return n
    end
    return fib(n - 1) + fib(n - 2)
end

local sum = 0
for i = 1, 10 do
    sum = sum + i
end

local nums = {3, 7, 2, 9}
local mx = nums[1]
for i = 2, #nums do
    if nums[i] > mx then
        mx = nums[i]
    end
end

print("Lua OK! sum=" .. tostring(sum) .. " fib(10)=" .. tostring(fib(10)) .. " max=" .. tostring(mx))
"#;
        let ir = compile_lua_source(src, "demo").expect("lua compile");
        assert!(ir.main_func.is_some());
        assert!(ir.functions.iter().any(|f| f.name == "fib"));
    }
}
