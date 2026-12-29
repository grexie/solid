//! Solid-focused Pascal frontend (`solid build --pascal` / `solid run --pascal`).
//!
//! Packaging standard: Free Pascal / ISO Pascal programs (`*.pas`, `*.pp`, `*.dpr`,
//! optional sibling `solid.toml`).
//!
//! Supported authentic Pascal idioms (case-insensitive keywords & identifiers):
//! - `program Name;`, `uses ...;`, `const`, `type ... = record ... end;`, `var`
//! - `function Name(a, b: Integer): Integer;` (supports both `Result := ...` and `Name := ...`, plus `Exit(...)`)
//! - `procedure Name(...);`
//! - `begin ... end`, `:=`, `if ... then ... else ...`, `while ... do ...`, `repeat ... until ...`
//! - `for i := a to b do ...` and `for i := a downto b do ...`
//! - `WriteLn(...)`, `Write(...)`, `Inc`, `Dec`, `Abs`, `Sqrt`, `Sqr`, `Trunc`, `Round`, `Odd`, `Length`
//! - Operators: `=`, `<>`, `<`, `<=`, `>`, `>=`, `div`, `mod`, `and`, `or`, `not`, `shl`, `shr`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::path::{Path, PathBuf};

pub struct PascalFrontend;

const PASCAL_EXTS: &[&str] = &["pas", "pp", "dpr"];

impl LanguageFrontend for PascalFrontend {
    fn language(&self) -> Language {
        Language::Pascal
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
            if PASCAL_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, PASCAL_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Pascal source files (.pas/.pp/.dpr) found".into(),
            });
        }

        let loaded = read_files_with_watch(&src_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let prog_name = loaded.iter().find_map(|(_, s)| extract_pascal_program_name(s));
        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(prog_name)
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
            .unwrap_or_else(|| "pascal-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_pascal_files(&loaded)?;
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

pub fn compile_pascal_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.pas")), source.to_string())];
    let module = parse_pascal_files(&loaded)?;
    lower_lang_module(module)
}

fn extract_pascal_program_name(src: &str) -> Option<String> {
    for line in src.lines() {
        let t = line.trim();
        let low = t.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("program ") {
            let name = rest
                .trim()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

// ============================================================================
// Pascal Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum PTokKind {
    Ident(String), // always lowercased
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    Dot,
    DotDot,
    Assign, // :=
    Plus,
    Minus,
    Star,
    Slash,
    Eq,
    Neq,    // <>
    Lt,
    Le,
    Gt,
    Ge,
    Eof,
}

#[derive(Debug, Clone)]
struct PTok {
    kind: PTokKind,
    line: usize,
    col: usize,
}

fn lex_pascal(src: &str) -> Vec<PTok> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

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
        // Comments `{ ... }`, `(* ... *)`, `// ...`
        if ch == '{' {
            i += 1;
            col += 1;
            while i < chars.len() && chars[i] != '}' {
                if chars[i] == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if i < chars.len() {
                i += 1;
                col += 1;
            }
            continue;
        }
        if ch == '(' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            col += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == ')') {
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
        if ch == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        let sc = col;
        if ch == '\'' {
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        s.push('\'');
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
            toks.push(PTok { kind: PTokKind::Str(s), line, col: sc });
            continue;
        }

        if ch.is_ascii_digit() {
            let mut num = String::new();
            let mut is_float = false;
            while i < chars.len() && chars[i].is_ascii_digit() {
                num.push(chars[i]);
                i += 1;
                col += 1;
            }
            if i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                num.push('.');
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    num.push(chars[i]);
                    i += 1;
                    col += 1;
                }
            }
            let kind = if is_float {
                PTokKind::Float(num.parse::<f64>().unwrap_or(0.0))
            } else {
                PTokKind::Int(num.parse::<i64>().unwrap_or(0))
            };
            toks.push(PTok { kind, line, col: sc });
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i].to_ascii_lowercase());
                i += 1;
                col += 1;
            }
            toks.push(PTok { kind: PTokKind::Ident(id), line, col: sc });
            continue;
        }

        let next = chars.get(i + 1).copied();
        let two = match (ch, next) {
            (':', Some('=')) => Some(PTokKind::Assign),
            ('<', Some('>')) => Some(PTokKind::Neq),
            ('<', Some('=')) => Some(PTokKind::Le),
            ('>', Some('=')) => Some(PTokKind::Ge),
            ('.', Some('.')) => Some(PTokKind::DotDot),
            _ => None,
        };
        if let Some(k) = two {
            toks.push(PTok { kind: k, line, col: sc });
            i += 2;
            col += 2;
            continue;
        }

        let one = match ch {
            '(' => Some(PTokKind::LParen),
            ')' => Some(PTokKind::RParen),
            '[' => Some(PTokKind::LBracket),
            ']' => Some(PTokKind::RBracket),
            ',' => Some(PTokKind::Comma),
            ';' => Some(PTokKind::Semi),
            ':' => Some(PTokKind::Colon),
            '.' => Some(PTokKind::Dot),
            '+' => Some(PTokKind::Plus),
            '-' => Some(PTokKind::Minus),
            '*' => Some(PTokKind::Star),
            '/' => Some(PTokKind::Slash),
            '=' => Some(PTokKind::Eq),
            '<' => Some(PTokKind::Lt),
            '>' => Some(PTokKind::Gt),
            _ => None,
        };
        if let Some(k) = one {
            toks.push(PTok { kind: k, line, col: sc });
        }
        i += 1;
        col += 1;
    }

    toks.push(PTok { kind: PTokKind::Eof, line, col });
    toks
}

// ============================================================================
// Pascal Parser
// ============================================================================

struct PascalParser {
    file: PathBuf,
    toks: Vec<PTok>,
    pos: usize,
    current_fn_name: Option<String>,
}

impl PascalParser {
    fn new(file: PathBuf, toks: Vec<PTok>) -> Self {
        Self {
            file,
            toks,
            pos: 0,
            current_fn_name: None,
        }
    }

    fn peek(&self) -> &PTokKind {
        self.toks.get(self.pos).map(|t| &t.kind).unwrap_or(&PTokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let t = self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap());
        SourceLoc {
            file: self.file.clone(),
            line: t.line,
            col: t.col,
        }
    }

    fn bump(&mut self) -> PTok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(PTok {
            kind: PTokKind::Eof,
            line: 1,
            col: 1,
        });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, k: &PTokKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), PTokKind::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn parse_program(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        if self.eat_kw("program") || self.eat_kw("unit") {
            while !matches!(self.peek(), PTokKind::Semi | PTokKind::Eof) {
                self.bump();
            }
            self.eat(&PTokKind::Semi);
        }

        let mut global_vars = Vec::new();
        while !matches!(self.peek(), PTokKind::Eof) {
            if self.eat_kw("uses") {
                while !matches!(self.peek(), PTokKind::Semi | PTokKind::Eof) {
                    self.bump();
                }
                self.eat(&PTokKind::Semi);
                continue;
            }
            if self.eat_kw("const") {
                self.parse_const_section(module)?;
                continue;
            }
            if self.eat_kw("type") {
                self.parse_type_section(module)?;
                continue;
            }
            if self.eat_kw("var") {
                let mut vs = self.parse_var_section()?;
                global_vars.append(&mut vs);
                continue;
            }
            if self.eat_kw("function") {
                let f = self.parse_subprogram(true)?;
                module.functions.push(f);
                continue;
            }
            if self.eat_kw("procedure") {
                let f = self.parse_subprogram(false)?;
                module.functions.push(f);
                continue;
            }
            if self.is_kw("begin") {
                let loc = self.loc();
                let mut main_body = Vec::new();
                for (vname, vty, init) in global_vars.drain(..) {
                    main_body.push(LangStmt::Var {
                        name: vname,
                        ty: Some(vty),
                        init,
                        loc: loc.clone(),
                    });
                }
                let mut stmts = self.parse_compound_stmt()?;
                main_body.append(&mut stmts);
                self.eat(&PTokKind::Dot);
                module.functions.push(LangFunc {
                    name: "main".to_string(),
                    receiver: None,
                    params: Vec::new(),
                    ret: LangType::Void,
                    body: main_body,
                    exported: true,
                    loc,
                });
                break;
            }
            self.bump();
        }
        Ok(())
    }

    fn parse_const_section(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        while let PTokKind::Ident(name) = self.peek().clone() {
            if is_pascal_section_kw(&name) {
                break;
            }
            self.bump();
            let ty = if self.eat(&PTokKind::Colon) {
                Some(self.parse_type()?)
            } else {
                None
            };
            self.eat(&PTokKind::Eq);
            let init = self.parse_expr()?;
            self.eat(&PTokKind::Semi);
            module.globals.push(LangGlobal {
                name,
                ty,
                mutable: false,
                init,
            });
        }
        Ok(())
    }

    fn parse_type_section(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        while let PTokKind::Ident(name) = self.peek().clone() {
            if is_pascal_section_kw(&name) {
                break;
            }
            self.bump();
            self.eat(&PTokKind::Eq);
            if self.eat_kw("record") {
                let mut fields = Vec::new();
                while !self.is_kw("end") && !matches!(self.peek(), PTokKind::Eof) {
                    let mut fnames = Vec::new();
                    while let PTokKind::Ident(fnm) = self.peek().clone() {
                        if fnm == "end" {
                            break;
                        }
                        self.bump();
                        fnames.push(fnm);
                        if !self.eat(&PTokKind::Comma) {
                            break;
                        }
                    }
                    self.eat(&PTokKind::Colon);
                    let fty = self.parse_type()?;
                    self.eat(&PTokKind::Semi);
                    for fnm in fnames {
                        fields.push((fnm, fty.clone()));
                    }
                }
                self.eat_kw("end");
                self.eat(&PTokKind::Semi);
                module.structs.push(LangStruct {
                    name,
                    fields,
                    methods: Vec::new(),
                    constructor: None,
                });
            } else {
                while !matches!(self.peek(), PTokKind::Semi | PTokKind::Eof) {
                    self.bump();
                }
                self.eat(&PTokKind::Semi);
            }
        }
        Ok(())
    }

    fn parse_var_section(&mut self) -> CompilerResult<Vec<(String, LangType, LangExpr)>> {
        let mut vars = Vec::new();
        while let PTokKind::Ident(first) = self.peek().clone() {
            if is_pascal_section_kw(&first) {
                break;
            }
            let mut names = Vec::new();
            loop {
                if let PTokKind::Ident(n) = self.peek().clone() {
                    self.bump();
                    names.push(n);
                } else {
                    break;
                }
                if !self.eat(&PTokKind::Comma) {
                    break;
                }
            }
            self.eat(&PTokKind::Colon);
            let ty = self.parse_type()?;
            let init = if self.eat(&PTokKind::Eq) || self.eat(&PTokKind::Assign) {
                self.parse_expr()?
            } else {
                default_pascal_init(&ty)
            };
            self.eat(&PTokKind::Semi);
            for n in names {
                vars.push((n, ty.clone(), init.clone()));
            }
        }
        Ok(vars)
    }

    fn parse_type(&mut self) -> CompilerResult<LangType> {
        if self.eat_kw("array") {
            if self.eat(&PTokKind::LBracket) {
                while !matches!(self.peek(), PTokKind::RBracket | PTokKind::Eof) {
                    self.bump();
                }
                self.eat(&PTokKind::RBracket);
            }
            self.eat_kw("of");
            let inner = self.parse_type()?;
            return Ok(LangType::Array(Box::new(inner)));
        }
        let name = match self.peek().clone() {
            PTokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "integer".to_string(),
        };
        Ok(map_pascal_type(&name))
    }

    fn parse_subprogram(&mut self, is_function: bool) -> CompilerResult<LangFunc> {
        let loc = self.loc();
        let name = match self.peek().clone() {
            PTokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "sub".to_string(),
        };
        let mut params = Vec::new();
        if self.eat(&PTokKind::LParen) {
            while !matches!(self.peek(), PTokKind::RParen | PTokKind::Eof) {
                let _ = self.eat_kw("var") || self.eat_kw("const");
                let mut pnames = Vec::new();
                loop {
                    if let PTokKind::Ident(p) = self.peek().clone() {
                        self.bump();
                        pnames.push(p);
                    } else {
                        break;
                    }
                    if !self.eat(&PTokKind::Comma) {
                        break;
                    }
                }
                self.eat(&PTokKind::Colon);
                let pty = self.parse_type()?;
                for p in pnames {
                    params.push((p, pty.clone()));
                }
                if !self.eat(&PTokKind::Semi) {
                    break;
                }
            }
            self.eat(&PTokKind::RParen);
        }

        let ret = if is_function {
            self.eat(&PTokKind::Colon);
            self.parse_type()?
        } else {
            LangType::Void
        };
        self.eat(&PTokKind::Semi);

        let mut local_vars = Vec::new();
        while self.eat_kw("var") {
            let mut vs = self.parse_var_section()?;
            local_vars.append(&mut vs);
        }

        let prev_fn = self.current_fn_name.replace(name.clone());
        let mut body = Vec::new();
        if is_function {
            body.push(LangStmt::Var {
                name: "__pascal_result".to_string(),
                ty: Some(ret.clone()),
                init: default_pascal_init(&ret),
                loc: loc.clone(),
            });
        }
        for (vname, vty, init) in local_vars {
            body.push(LangStmt::Var {
                name: vname,
                ty: Some(vty),
                init,
                loc: loc.clone(),
            });
        }
        let mut stmts = self.parse_compound_stmt()?;
        body.append(&mut stmts);
        self.eat(&PTokKind::Semi);
        self.current_fn_name = prev_fn;

        if is_function {
            body.push(LangStmt::Return(Some(LangExpr::Ident(
                "__pascal_result".to_string(),
                loc.clone(),
            ))));
        }

        Ok(LangFunc {
            name,
            receiver: None,
            params,
            ret,
            body,
            exported: false,
            loc,
        })
    }

    fn parse_compound_stmt(&mut self) -> CompilerResult<Vec<LangStmt>> {
        self.eat_kw("begin");
        let mut stmts = Vec::new();
        while !self.is_kw("end") && !matches!(self.peek(), PTokKind::Eof) {
            if self.eat(&PTokKind::Semi) {
                continue;
            }
            let s = self.parse_stmt()?;
            stmts.extend(s);
            self.eat(&PTokKind::Semi);
        }
        self.eat_kw("end");
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> CompilerResult<Vec<LangStmt>> {
        let loc = self.loc();
        if self.is_kw("begin") {
            return self.parse_compound_stmt();
        }
        if self.eat_kw("if") {
            let cond = self.parse_expr()?;
            self.eat_kw("then");
            let then_body = self.parse_stmt()?;
            let else_body = if self.eat_kw("else") {
                self.parse_stmt()?
            } else {
                Vec::new()
            };
            return Ok(vec![LangStmt::If {
                cond,
                then_body,
                else_body,
            }]);
        }
        if self.eat_kw("while") {
            let cond = self.parse_expr()?;
            self.eat_kw("do");
            let body = self.parse_stmt()?;
            return Ok(vec![LangStmt::While { cond, body }]);
        }
        if self.eat_kw("repeat") {
            let mut body = Vec::new();
            while !self.is_kw("until") && !matches!(self.peek(), PTokKind::Eof) {
                if self.eat(&PTokKind::Semi) {
                    continue;
                }
                body.extend(self.parse_stmt()?);
                self.eat(&PTokKind::Semi);
            }
            self.eat_kw("until");
            let cond = self.parse_expr()?;
            body.push(LangStmt::If {
                cond,
                then_body: vec![LangStmt::Break],
                else_body: Vec::new(),
            });
            return Ok(vec![LangStmt::While {
                cond: LangExpr::Bool(true),
                body,
            }]);
        }
        if self.eat_kw("for") {
            let var = match self.peek().clone() {
                PTokKind::Ident(s) => {
                    self.bump();
                    s
                }
                _ => "i".to_string(),
            };
            self.eat(&PTokKind::Assign);
            let start = self.parse_expr()?;
            let downto = if self.eat_kw("downto") {
                true
            } else {
                self.eat_kw("to");
                false
            };
            let end = self.parse_expr()?;
            self.eat_kw("do");
            let body = self.parse_stmt()?;
            return Ok(vec![LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: true,
                step: if downto { Some(LangExpr::Num(-1.0)) } else { None },
                body,
            }]);
        }
        if self.eat_kw("break") {
            return Ok(vec![LangStmt::Break]);
        }
        if self.eat_kw("continue") {
            return Ok(vec![LangStmt::Continue]);
        }
        if self.eat_kw("exit") {
            if self.eat(&PTokKind::LParen) {
                let v = self.parse_expr()?;
                self.eat(&PTokKind::RParen);
                return Ok(vec![LangStmt::Return(Some(v))]);
            }
            if self.current_fn_name.is_some() {
                return Ok(vec![LangStmt::Return(Some(LangExpr::Ident(
                    "__pascal_result".to_string(),
                    loc,
                )))]);
            }
            return Ok(vec![LangStmt::Return(None)]);
        }

        // WriteLn / Write / Inc / Dec / assignment / procedure call
        if let PTokKind::Ident(id) = self.peek().clone() {
            if id == "writeln" || id == "write" {
                self.bump();
                let args = self.parse_arg_list()?;
                let expr = if args.is_empty() {
                    LangExpr::Str(String::new())
                } else {
                    let mut it = args.into_iter().map(|a| LangExpr::ToString(Box::new(a)));
                    let mut acc = it.next().unwrap();
                    for part in it {
                        acc = LangExpr::Binary(BinaryOp::Add, Box::new(acc), Box::new(part));
                    }
                    acc
                };
                return Ok(vec![LangStmt::Expr(LangExpr::Print {
                    is_stderr: false,
                    args: vec![expr],
                })]);
            }
            if id == "inc" || id == "dec" {
                self.bump();
                let args = self.parse_arg_list()?;
                if let Some(target_expr) = args.first() {
                    let delta = args.get(1).cloned().unwrap_or(LangExpr::Num(1.0));
                    let target = expr_to_assign_target(target_expr.clone(), loc.clone())?;
                    return Ok(vec![LangStmt::Assign {
                        target,
                        op: Some(if id == "inc" { BinaryOp::Add } else { BinaryOp::Sub }),
                        value: delta,
                        loc,
                    }]);
                }
            }
        }

        let lhs = self.parse_expr()?;
        if self.eat(&PTokKind::Assign) {
            let rhs = self.parse_expr()?;
            if let LangExpr::Ident(ref name, _) = lhs {
                if name == "result" || self.current_fn_name.as_deref() == Some(name.as_str()) {
                    return Ok(vec![LangStmt::Assign {
                        target: LangAssignTarget::Var("__pascal_result".to_string()),
                        op: None,
                        value: rhs,
                        loc,
                    }]);
                }
            }
            let target = expr_to_assign_target(lhs, loc.clone())?;
            return Ok(vec![LangStmt::Assign {
                target,
                op: None,
                value: rhs,
                loc,
            }]);
        }

        // Bare procedure call without parentheses (`DoSomething;`)
        if let LangExpr::Ident(callee, l) = lhs {
            return Ok(vec![LangStmt::Expr(LangExpr::Call {
                callee,
                args: Vec::new(),
                loc: l,
            })]);
        }

        Ok(vec![LangStmt::Expr(lhs)])
    }

    fn parse_arg_list(&mut self) -> CompilerResult<Vec<LangExpr>> {
        let mut args = Vec::new();
        if self.eat(&PTokKind::LParen) {
            if !matches!(self.peek(), PTokKind::RParen | PTokKind::Eof) {
                loop {
                    let e = self.parse_expr()?;
                    // Optional Pascal format specifier `x:0:2`
                    while self.eat(&PTokKind::Colon) {
                        let _ = self.parse_expr()?;
                    }
                    args.push(e);
                    if !self.eat(&PTokKind::Comma) {
                        break;
                    }
                }
            }
            self.eat(&PTokKind::RParen);
        }
        Ok(args)
    }

    fn parse_expr(&mut self) -> CompilerResult<LangExpr> {
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                PTokKind::Eq => Some(BinaryOp::Eq),
                PTokKind::Neq => Some(BinaryOp::Neq),
                PTokKind::Lt => Some(BinaryOp::Lt),
                PTokKind::Le => Some(BinaryOp::Le),
                PTokKind::Gt => Some(BinaryOp::Gt),
                PTokKind::Ge => Some(BinaryOp::Ge),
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
            match self.peek() {
                PTokKind::Plus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Binary(BinaryOp::Add, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Minus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Binary(BinaryOp::Sub, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Ident(s) if s == "or" => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                PTokKind::Star => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Slash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Ident(s) if s == "div" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::MathUnary(
                        MathUnaryOp::Trunc,
                        Box::new(LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs))),
                    );
                }
                PTokKind::Ident(s) if s == "mod" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Rem, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Ident(s) if s == "and" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Ident(s) if s == "shl" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Shl, Box::new(lhs), Box::new(rhs));
                }
                PTokKind::Ident(s) if s == "shr" => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Shr, Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> CompilerResult<LangExpr> {
        if self.eat(&PTokKind::Minus) {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if self.eat(&PTokKind::Plus) {
            return self.parse_unary();
        }
        if self.eat_kw("not") {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> CompilerResult<LangExpr> {
        let mut expr = self.parse_primary()?;
        loop {
            let loc = self.loc();
            if self.eat(&PTokKind::LBracket) {
                let idx = self.parse_expr()?;
                self.eat(&PTokKind::RBracket);
                expr = LangExpr::Index {
                    object: Box::new(expr),
                    index: Box::new(idx),
                    loc,
                };
            } else if self.eat(&PTokKind::Dot) {
                if let PTokKind::Ident(f) = self.peek().clone() {
                    self.bump();
                    expr = LangExpr::Field {
                        object: Box::new(expr),
                        field: f,
                        loc,
                    };
                } else {
                    break;
                }
            } else if matches!(self.peek(), PTokKind::LParen) {
                let args = self.parse_arg_list()?;
                if let LangExpr::Ident(callee, _) = expr {
                    expr = lower_pascal_call(&callee, args, loc);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.peek().clone() {
            PTokKind::Int(n) => {
                self.bump();
                Ok(LangExpr::Num(n as f64))
            }
            PTokKind::Float(f) => {
                self.bump();
                Ok(LangExpr::Num(f))
            }
            PTokKind::Str(s) => {
                self.bump();
                Ok(LangExpr::Str(s))
            }
            PTokKind::Ident(s) => {
                self.bump();
                match s.as_str() {
                    "true" => Ok(LangExpr::Bool(true)),
                    "false" => Ok(LangExpr::Bool(false)),
                    "nil" => Ok(LangExpr::Null),
                    "pi" => Ok(LangExpr::Num(std::f64::consts::PI)),
                    _ => Ok(LangExpr::Ident(s, loc)),
                }
            }
            PTokKind::LParen => {
                self.bump();
                let e = self.parse_expr()?;
                self.eat(&PTokKind::RParen);
                Ok(e)
            }
            _ => {
                self.bump();
                Ok(LangExpr::Num(0.0))
            }
        }
    }
}

fn lower_pascal_call(callee: &str, mut args: Vec<LangExpr>, loc: SourceLoc) -> LangExpr {
    match callee {
        "abs" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.remove(0))),
        "sqrt" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0))),
        "sqr" if args.len() == 1 => {
            let a = args.remove(0);
            LangExpr::Binary(BinaryOp::Mul, Box::new(a.clone()), Box::new(a))
        }
        "trunc" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Trunc, Box::new(args.remove(0))),
        "round" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Round, Box::new(args.remove(0))),
        "sin" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.remove(0))),
        "cos" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.remove(0))),
        "exp" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.remove(0))),
        "ln" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.remove(0))),
        "odd" if args.len() == 1 => LangExpr::Binary(
            BinaryOp::Neq,
            Box::new(LangExpr::Binary(
                BinaryOp::Rem,
                Box::new(args.remove(0)),
                Box::new(LangExpr::Num(2.0)),
            )),
            Box::new(LangExpr::Num(0.0)),
        ),
        "length" if args.len() == 1 => LangExpr::Len(Box::new(args.remove(0))),
        "inttostr" | "floattostr" if args.len() == 1 => LangExpr::ToString(Box::new(args.remove(0))),
        _ => LangExpr::Call {
            callee: callee.to_string(),
            args,
            loc,
        },
    }
}

fn is_pascal_section_kw(s: &str) -> bool {
    matches!(
        s,
        "uses" | "const" | "type" | "var" | "function" | "procedure" | "begin" | "end" | "implementation"
    )
}

fn map_pascal_type(s: &str) -> LangType {
    match s {
        "integer" | "longint" | "int64" | "smallint" | "byte" | "word" | "cardinal" | "real"
        | "double" | "single" | "extended" => LangType::F64,
        "boolean" => LangType::Bool,
        "string" | "ansistring" | "shortstring" | "char" => LangType::Str,
        other => LangType::Named(other.to_string()),
    }
}

fn default_pascal_init(ty: &LangType) -> LangExpr {
    match ty {
        LangType::Str => LangExpr::Str(String::new()),
        LangType::Bool => LangExpr::Bool(false),
        LangType::Array(elem) => LangExpr::ArrayLit(Vec::new(), Some((**elem).clone())),
        _ => LangExpr::Num(0.0),
    }
}

fn parse_pascal_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    for (path, src) in files {
        let toks = lex_pascal(src);
        let mut p = PascalParser::new(path.clone(), toks);
        p.parse_program(&mut module)?;
    }
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_pascal_program_functions_and_loops() {
        let src = r#"
program Demo;

function Fib(n: Integer): Integer;
begin
  if n <= 1 then
    Fib := n
  else
    Fib := Fib(n - 1) + Fib(n - 2);
end;

var
  i, total: Integer;
begin
  total := 0;
  for i := 1 to 10 do
    total := total + i;
  WriteLn('Pascal OK! sum(1..10)=', total, ' fib(10)=', Fib(10));
end.
"#;
        let ir = compile_pascal_source(src, "demo").expect("pascal compile");
        assert!(ir.main_func.is_some());
        assert!(ir.functions.iter().any(|f| f.name == "fib"));
    }
}
