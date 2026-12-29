//! Solid-focused Ada frontend (`solid build --ada` / `solid run --ada`).
//!
//! Packaging standard: Ada / GNAT projects (`*.adb`, `*.ads`, `*.ada`, `*.gpr`,
//! optional sibling `solid.toml`).
//!
//! Supported authentic Ada idioms (case-insensitive keywords & identifiers):
//! - `with ...;`, `use ...;`
//! - `procedure Name [(params)] is <decls> begin <stmts> end [Name];`
//! - `function Name [(params)] return Type is <decls> begin <stmts> end [Name];`
//! - Nested subprograms hoisted cleanly to module functions
//! - Variable & constant declarations (`X, Y : Integer := 0;`, `Pi : constant Float := 3.14;`)
//! - `type Name is record ... end record;`
//! - `if ... then ... elsif ... then ... else ... end if;`
//! - `for I in [reverse] A .. B loop ... end loop;`, `while Cond loop ... end loop;`, `loop ... exit [when Cond]; ... end loop;`
//! - `case X is when ... => ... when others => ... end case;`
//! - `Put_Line`, `Put`, `New_Line`, `Ada.Text_IO.Put_Line`, `&` string concatenation
//! - Ada attributes: `Integer'Image(X)`, `Float'Image(X)`, `Arr'Length`
//! - Operators: `:=`, `=`, `/=`, `<`, `<=`, `>`, `>=`, `**`, `mod`, `rem`, `and`, `and then`, `or`, `or else`, `not`, `abs`

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::collect_files_by_ext;
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, LogicalOp, MathBinaryOp, MathUnaryOp, UnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::path::{Path, PathBuf};

pub struct AdaFrontend;

const ADA_EXTS: &[&str] = &["adb", "ads", "ada"];

impl LanguageFrontend for AdaFrontend {
    fn language(&self) -> Language {
        Language::Ada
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
            if ADA_EXTS.contains(&ext.as_str()) {
                src_files.push(abs.clone());
            }
        } else {
            collect_files_by_ext(&project_root, ADA_EXTS, &mut src_files);
        }
        if src_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no Ada source files (.adb/.ads/.ada) found".into(),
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
            .unwrap_or_else(|| "ada-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let module = parse_ada_files(&loaded)?;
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

pub fn compile_ada_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.adb")), source.to_string())];
    let module = parse_ada_files(&loaded)?;
    lower_lang_module(module)
}

// ============================================================================
// Ada Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum ATokKind {
    Ident(String), // lowercased
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    Comma,
    Semi,
    Colon,
    Dot,
    DotDot,
    Tick,       // '
    Arrow,      // =>
    Assign,     // :=
    Amp,        // &
    Pipe,       // |
    Plus,
    Minus,
    Star,
    StarStar,   // **
    Slash,
    Eq,
    Neq,        // /=
    Lt,
    Le,
    Gt,
    Ge,
    Eof,
}

#[derive(Debug, Clone)]
struct ATok {
    kind: ATokKind,
    line: usize,
    col: usize,
}

fn lex_ada(src: &str) -> Vec<ATok> {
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
        // Ada comment `-- ...`
        if ch == '-' && chars.get(i + 1) == Some(&'-') {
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
            while i < chars.len() {
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
                        s.push('"');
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
            toks.push(ATok { kind: ATokKind::Str(s), line, col: sc });
            continue;
        }

        // Character literal `'c'` when NOT preceded by identifier (which would be attribute `Integer'Image`)
        if ch == '\''
            && !matches!(toks.last().map(|t| &t.kind), Some(ATokKind::Ident(_) | ATokKind::RParen))
            && i + 2 < chars.len()
            && chars[i + 2] == '\''
        {
            toks.push(ATok {
                kind: ATokKind::Str(chars[i + 1].to_string()),
                line,
                col: sc,
            });
            i += 3;
            col += 3;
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
            let kind = if is_float {
                ATokKind::Float(num.parse::<f64>().unwrap_or(0.0))
            } else {
                ATokKind::Int(num.parse::<i64>().unwrap_or(0))
            };
            toks.push(ATok { kind, line, col: sc });
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut id = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                id.push(chars[i].to_ascii_lowercase());
                i += 1;
                col += 1;
            }
            toks.push(ATok { kind: ATokKind::Ident(id), line, col: sc });
            continue;
        }

        let next = chars.get(i + 1).copied();
        let two = match (ch, next) {
            (':', Some('=')) => Some(ATokKind::Assign),
            ('/', Some('=')) => Some(ATokKind::Neq),
            ('<', Some('=')) => Some(ATokKind::Le),
            ('>', Some('=')) => Some(ATokKind::Ge),
            ('=', Some('>')) => Some(ATokKind::Arrow),
            ('.', Some('.')) => Some(ATokKind::DotDot),
            ('*', Some('*')) => Some(ATokKind::StarStar),
            _ => None,
        };
        if let Some(k) = two {
            toks.push(ATok { kind: k, line, col: sc });
            i += 2;
            col += 2;
            continue;
        }

        let one = match ch {
            '(' => Some(ATokKind::LParen),
            ')' => Some(ATokKind::RParen),
            ',' => Some(ATokKind::Comma),
            ';' => Some(ATokKind::Semi),
            ':' => Some(ATokKind::Colon),
            '.' => Some(ATokKind::Dot),
            '\'' => Some(ATokKind::Tick),
            '&' => Some(ATokKind::Amp),
            '|' => Some(ATokKind::Pipe),
            '+' => Some(ATokKind::Plus),
            '-' => Some(ATokKind::Minus),
            '*' => Some(ATokKind::Star),
            '/' => Some(ATokKind::Slash),
            '=' => Some(ATokKind::Eq),
            '<' => Some(ATokKind::Lt),
            '>' => Some(ATokKind::Gt),
            _ => None,
        };
        if let Some(k) = one {
            toks.push(ATok { kind: k, line, col: sc });
        }
        i += 1;
        col += 1;
    }

    toks.push(ATok { kind: ATokKind::Eof, line, col });
    toks
}

// ============================================================================
// Ada Parser
// ============================================================================

struct AdaParser {
    file: PathBuf,
    toks: Vec<ATok>,
    pos: usize,
    entry_candidates: Vec<String>,
}

impl AdaParser {
    fn new(file: PathBuf, toks: Vec<ATok>) -> Self {
        Self {
            file,
            toks,
            pos: 0,
            entry_candidates: Vec::new(),
        }
    }

    fn peek(&self) -> &ATokKind {
        self.toks.get(self.pos).map(|t| &t.kind).unwrap_or(&ATokKind::Eof)
    }

    fn loc(&self) -> SourceLoc {
        let t = self.toks.get(self.pos).unwrap_or_else(|| self.toks.last().unwrap());
        SourceLoc {
            file: self.file.clone(),
            line: t.line,
            col: t.col,
        }
    }

    fn bump(&mut self) -> ATok {
        let t = self.toks.get(self.pos).cloned().unwrap_or(ATok {
            kind: ATokKind::Eof,
            line: 1,
            col: 1,
        });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, k: &ATokKind) -> bool {
        if self.peek() == k {
            self.bump();
            true
        } else {
            false
        }
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), ATokKind::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn parse_unit(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        while !matches!(self.peek(), ATokKind::Eof) {
            if self.eat_kw("with") || self.eat_kw("use") || self.eat_kw("pragma") {
                while !matches!(self.peek(), ATokKind::Semi | ATokKind::Eof) {
                    self.bump();
                }
                self.eat(&ATokKind::Semi);
                continue;
            }
            if self.eat_kw("procedure") {
                if let Some(f) = self.parse_subprogram(false, module, true)? {
                    module.functions.push(f);
                }
                continue;
            }
            if self.eat_kw("function") {
                if let Some(f) = self.parse_subprogram(true, module, false)? {
                    module.functions.push(f);
                }
                continue;
            }
            self.bump();
        }
        Ok(())
    }

    fn parse_subprogram(
        &mut self,
        is_function: bool,
        module: &mut LangModule,
        is_top_level_proc: bool,
    ) -> CompilerResult<Option<LangFunc>> {
        let loc = self.loc();
        let name = match self.peek().clone() {
            ATokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "sub".to_string(),
        };

        let mut params = Vec::new();
        if self.eat(&ATokKind::LParen) {
            while !matches!(self.peek(), ATokKind::RParen | ATokKind::Eof) {
                let mut pnames = Vec::new();
                loop {
                    if let ATokKind::Ident(p) = self.peek().clone() {
                        self.bump();
                        pnames.push(p);
                    } else {
                        break;
                    }
                    if !self.eat(&ATokKind::Comma) {
                        break;
                    }
                }
                self.eat(&ATokKind::Colon);
                // Optional mode `in`, `out`, `in out`
                let _ = self.eat_kw("in");
                let _ = self.eat_kw("out");
                let pty = self.parse_type()?;
                if self.eat(&ATokKind::Assign) {
                    let _ = self.parse_expr()?;
                }
                for p in pnames {
                    params.push((p, pty.clone()));
                }
                if !self.eat(&ATokKind::Semi) {
                    break;
                }
            }
            self.eat(&ATokKind::RParen);
        }

        let ret = if is_function {
            self.eat_kw("return");
            self.parse_type()?
        } else {
            LangType::Void
        };

        // Forward declaration (`procedure Foo;`)
        if self.eat(&ATokKind::Semi) {
            return Ok(None);
        }

        self.eat_kw("is");
        let mut local_vars = Vec::new();

        // Declarative part until `begin`
        while !self.is_kw("begin") && !matches!(self.peek(), ATokKind::Eof) {
            if self.eat_kw("procedure") {
                if let Some(nested) = self.parse_subprogram(false, module, false)? {
                    module.functions.push(nested);
                }
                continue;
            }
            if self.eat_kw("function") {
                if let Some(nested) = self.parse_subprogram(true, module, false)? {
                    module.functions.push(nested);
                }
                continue;
            }
            if self.eat_kw("type") {
                self.parse_type_decl(module)?;
                continue;
            }
            if self.eat_kw("use") || self.eat_kw("pragma") || self.eat_kw("subtype") {
                while !matches!(self.peek(), ATokKind::Semi | ATokKind::Eof) {
                    self.bump();
                }
                self.eat(&ATokKind::Semi);
                continue;
            }
            if matches!(self.peek(), ATokKind::Ident(_)) {
                let mut names = Vec::new();
                loop {
                    if let ATokKind::Ident(n) = self.peek().clone() {
                        self.bump();
                        names.push(n);
                    } else {
                        break;
                    }
                    if !self.eat(&ATokKind::Comma) {
                        break;
                    }
                }
                if self.eat(&ATokKind::Colon) {
                    let _ = self.eat_kw("constant");
                    let vty = self.parse_type()?;
                    let init = if self.eat(&ATokKind::Assign) {
                        self.parse_expr()?
                    } else {
                        default_ada_init(&vty)
                    };
                    self.eat(&ATokKind::Semi);
                    for n in names {
                        local_vars.push((n, vty.clone(), init.clone()));
                    }
                    continue;
                }
            }
            self.bump();
        }

        self.eat_kw("begin");
        let mut body = Vec::new();
        for (vname, vty, init) in local_vars {
            body.push(LangStmt::Var {
                name: vname,
                ty: Some(vty),
                init,
                loc: loc.clone(),
            });
        }
        let mut stmts = self.parse_stmts(&["end"])?;
        body.append(&mut stmts);
        self.eat_kw("end");
        if matches!(self.peek(), ATokKind::Ident(_)) {
            self.bump();
        }
        self.eat(&ATokKind::Semi);

        if is_top_level_proc && params.is_empty() {
            self.entry_candidates.push(name.clone());
        }

        let exported = name == "main";
        Ok(Some(LangFunc {
            name,
            receiver: None,
            params,
            ret,
            body,
            exported,
            loc,
        }))
    }

    fn parse_type_decl(&mut self, module: &mut LangModule) -> CompilerResult<()> {
        let name = match self.peek().clone() {
            ATokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => {
                while !matches!(self.peek(), ATokKind::Semi | ATokKind::Eof) {
                    self.bump();
                }
                self.eat(&ATokKind::Semi);
                return Ok(());
            }
        };
        self.eat_kw("is");
        if self.eat_kw("record") {
            let mut fields = Vec::new();
            while !self.is_kw("end") && !matches!(self.peek(), ATokKind::Eof) {
                let mut fnames = Vec::new();
                while let ATokKind::Ident(fnm) = self.peek().clone() {
                    if fnm == "end" {
                        break;
                    }
                    self.bump();
                    fnames.push(fnm);
                    if !self.eat(&ATokKind::Comma) {
                        break;
                    }
                }
                self.eat(&ATokKind::Colon);
                let fty = self.parse_type()?;
                if self.eat(&ATokKind::Assign) {
                    let _ = self.parse_expr()?;
                }
                self.eat(&ATokKind::Semi);
                for fnm in fnames {
                    fields.push((fnm, fty.clone()));
                }
            }
            self.eat_kw("end");
            self.eat_kw("record");
            self.eat(&ATokKind::Semi);
            module.structs.push(LangStruct {
                name,
                fields,
                methods: Vec::new(),
                constructor: None,
            });
        } else {
            while !matches!(self.peek(), ATokKind::Semi | ATokKind::Eof) {
                self.bump();
            }
            self.eat(&ATokKind::Semi);
        }
        Ok(())
    }

    fn parse_type(&mut self) -> CompilerResult<LangType> {
        if self.eat_kw("array") {
            if self.eat(&ATokKind::LParen) {
                while !matches!(self.peek(), ATokKind::RParen | ATokKind::Eof) {
                    self.bump();
                }
                self.eat(&ATokKind::RParen);
            }
            self.eat_kw("of");
            let inner = self.parse_type()?;
            return Ok(LangType::Array(Box::new(inner)));
        }
        let mut name = match self.peek().clone() {
            ATokKind::Ident(s) => {
                self.bump();
                s
            }
            _ => "integer".to_string(),
        };
        // Skip optional range constraint `(1 .. 10)` or `range 1 .. 10`
        while self.eat(&ATokKind::Dot) {
            if let ATokKind::Ident(s) = self.peek().clone() {
                self.bump();
                name = s;
            }
        }
        if self.eat(&ATokKind::LParen) {
            let mut depth = 1;
            while depth > 0 && !matches!(self.peek(), ATokKind::Eof) {
                if self.eat(&ATokKind::LParen) {
                    depth += 1;
                } else if self.eat(&ATokKind::RParen) {
                    depth -= 1;
                } else {
                    self.bump();
                }
            }
        }
        Ok(map_ada_type(&name))
    }

    fn parse_stmts(&mut self, stop_kws: &[&str]) -> CompilerResult<Vec<LangStmt>> {
        let mut stmts = Vec::new();
        while !matches!(self.peek(), ATokKind::Eof) {
            if let ATokKind::Ident(s) = self.peek() {
                if stop_kws.contains(&s.as_str()) {
                    break;
                }
            }
            if self.eat(&ATokKind::Semi) {
                continue;
            }
            if let Some(s) = self.parse_stmt()? {
                stmts.push(s);
            }
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> CompilerResult<Option<LangStmt>> {
        let loc = self.loc();

        if self.eat_kw("null") {
            self.eat(&ATokKind::Semi);
            return Ok(None);
        }

        if self.eat_kw("if") {
            let cond = self.parse_expr()?;
            self.eat_kw("then");
            let then_body = self.parse_stmts(&["elsif", "else", "end"])?;
            let mut elsifs = Vec::new();
            while self.eat_kw("elsif") {
                let c = self.parse_expr()?;
                self.eat_kw("then");
                let b = self.parse_stmts(&["elsif", "else", "end"])?;
                elsifs.push((c, b));
            }
            let mut else_body = if self.eat_kw("else") {
                self.parse_stmts(&["end"])?
            } else {
                Vec::new()
            };
            self.eat_kw("end");
            self.eat_kw("if");
            self.eat(&ATokKind::Semi);
            for (c, b) in elsifs.into_iter().rev() {
                else_body = vec![LangStmt::If {
                    cond: c,
                    then_body: b,
                    else_body,
                }];
            }
            return Ok(Some(LangStmt::If {
                cond,
                then_body,
                else_body,
            }));
        }

        if self.eat_kw("for") {
            let var = match self.peek().clone() {
                ATokKind::Ident(s) => {
                    self.bump();
                    s
                }
                _ => "i".to_string(),
            };
            self.eat_kw("in");
            let rev = self.eat_kw("reverse");
            let first = self.parse_expr()?;
            self.eat(&ATokKind::DotDot);
            let second = self.parse_expr()?;
            self.eat_kw("loop");
            let body = self.parse_stmts(&["end"])?;
            self.eat_kw("end");
            self.eat_kw("loop");
            self.eat(&ATokKind::Semi);
            return Ok(Some(LangStmt::ForRange {
                var,
                start: if rev { second.clone() } else { first.clone() },
                end: if rev { first } else { second },
                inclusive: true,
                step: if rev { Some(LangExpr::Num(-1.0)) } else { None },
                body,
            }));
        }

        if self.eat_kw("while") {
            let cond = self.parse_expr()?;
            self.eat_kw("loop");
            let body = self.parse_stmts(&["end"])?;
            self.eat_kw("end");
            self.eat_kw("loop");
            self.eat(&ATokKind::Semi);
            return Ok(Some(LangStmt::While { cond, body }));
        }

        if self.eat_kw("loop") {
            let body = self.parse_stmts(&["end"])?;
            self.eat_kw("end");
            self.eat_kw("loop");
            self.eat(&ATokKind::Semi);
            return Ok(Some(LangStmt::While {
                cond: LangExpr::Bool(true),
                body,
            }));
        }

        if self.eat_kw("exit") {
            let cond = if self.eat_kw("when") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.eat(&ATokKind::Semi);
            if let Some(c) = cond {
                return Ok(Some(LangStmt::If {
                    cond: c,
                    then_body: vec![LangStmt::Break],
                    else_body: Vec::new(),
                }));
            }
            return Ok(Some(LangStmt::Break));
        }

        if self.eat_kw("return") {
            if self.eat(&ATokKind::Semi) {
                return Ok(Some(LangStmt::Return(None)));
            }
            let e = self.parse_expr()?;
            self.eat(&ATokKind::Semi);
            return Ok(Some(LangStmt::Return(Some(e))));
        }

        if self.eat_kw("case") {
            let scrut = self.parse_expr()?;
            self.eat_kw("is");
            let mut arms: Vec<(Option<Vec<LangExpr>>, Vec<LangStmt>)> = Vec::new();
            while self.eat_kw("when") {
                let conds = if self.eat_kw("others") {
                    None
                } else {
                    let mut vs = Vec::new();
                    loop {
                        vs.push(self.parse_expr()?);
                        if !self.eat(&ATokKind::Pipe) {
                            break;
                        }
                    }
                    Some(vs)
                };
                self.eat(&ATokKind::Arrow);
                let body = self.parse_stmts(&["when", "end"])?;
                arms.push((conds, body));
            }
            self.eat_kw("end");
            self.eat_kw("case");
            self.eat(&ATokKind::Semi);

            let mut else_body = Vec::new();
            for (conds, body) in arms.into_iter().rev() {
                if let Some(vs) = conds {
                    let mut it = vs.into_iter().map(|v| {
                        LangExpr::Binary(BinaryOp::Eq, Box::new(scrut.clone()), Box::new(v))
                    });
                    let mut c = it.next().unwrap();
                    for other in it {
                        c = LangExpr::Logical(LogicalOp::Or, Box::new(c), Box::new(other));
                    }
                    else_body = vec![LangStmt::If {
                        cond: c,
                        then_body: body,
                        else_body,
                    }];
                } else {
                    else_body = body;
                }
            }
            return Ok(else_body.into_iter().next());
        }

        // Assignment or procedure call
        let lhs = self.parse_expr()?;
        if self.eat(&ATokKind::Assign) {
            let rhs = self.parse_expr()?;
            self.eat(&ATokKind::Semi);
            let target = expr_to_assign_target(lhs, loc.clone())?;
            return Ok(Some(LangStmt::Assign {
                target,
                op: None,
                value: rhs,
                loc,
            }));
        }
        self.eat(&ATokKind::Semi);

        if let LangExpr::Ident(callee, l) = lhs {
            if callee == "new_line" {
                return Ok(Some(LangStmt::Expr(LangExpr::Print {
                    is_stderr: false,
                    args: vec![LangExpr::Str(String::new())],
                })));
            }
            return Ok(Some(LangStmt::Expr(LangExpr::Call {
                callee,
                args: Vec::new(),
                loc: l,
            })));
        }

        Ok(Some(LangStmt::Expr(lhs)))
    }

    fn parse_expr(&mut self) -> CompilerResult<LangExpr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_and()?;
        while self.eat_kw("or") {
            let _ = self.eat_kw("else");
            let rhs = self.parse_and()?;
            lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_cmp()?;
        while self.eat_kw("and") {
            let _ = self.eat_kw("then");
            let rhs = self.parse_cmp()?;
            lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> CompilerResult<LangExpr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                ATokKind::Eq => Some(BinaryOp::Eq),
                ATokKind::Neq => Some(BinaryOp::Neq),
                ATokKind::Lt => Some(BinaryOp::Lt),
                ATokKind::Le => Some(BinaryOp::Le),
                ATokKind::Gt => Some(BinaryOp::Gt),
                ATokKind::Ge => Some(BinaryOp::Ge),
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
                ATokKind::Plus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Binary(BinaryOp::Add, Box::new(lhs), Box::new(rhs));
                }
                ATokKind::Minus => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Binary(BinaryOp::Sub, Box::new(lhs), Box::new(rhs));
                }
                ATokKind::Amp => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = LangExpr::Binary(
                        BinaryOp::Add,
                        Box::new(LangExpr::ToString(Box::new(lhs))),
                        Box::new(LangExpr::ToString(Box::new(rhs))),
                    );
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
                ATokKind::Star => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Mul, Box::new(lhs), Box::new(rhs));
                }
                ATokKind::Slash => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = LangExpr::Binary(BinaryOp::Div, Box::new(lhs), Box::new(rhs));
                }
                ATokKind::Ident(s) if s == "mod" || s == "rem" => {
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
        if self.eat(&ATokKind::Minus) {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)));
        }
        if self.eat(&ATokKind::Plus) {
            return self.parse_unary();
        }
        if self.eat_kw("not") {
            let e = self.parse_unary()?;
            return Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)));
        }
        if self.eat_kw("abs") {
            let e = self.parse_unary()?;
            return Ok(LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(e)));
        }
        self.parse_pow()
    }

    fn parse_pow(&mut self) -> CompilerResult<LangExpr> {
        let base = self.parse_postfix()?;
        if self.eat(&ATokKind::StarStar) {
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
            // Ada attribute `Integer'Image(X)` or `Arr'Length`
            if self.eat(&ATokKind::Tick) {
                let attr = match self.peek().clone() {
                    ATokKind::Ident(s) => {
                        self.bump();
                        s
                    }
                    _ => break,
                };
                if attr == "image" && matches!(self.peek(), ATokKind::LParen) {
                    let mut args = self.parse_arg_list()?;
                    if let Some(a) = args.pop() {
                        expr = LangExpr::ToString(Box::new(a));
                    }
                } else if attr == "length" {
                    expr = LangExpr::Len(Box::new(expr));
                } else if attr == "max" && matches!(self.peek(), ATokKind::LParen) {
                    let mut args = self.parse_arg_list()?;
                    if args.len() == 2 {
                        let b = args.pop().unwrap();
                        let a = args.pop().unwrap();
                        expr = LangExpr::MathBinary(MathBinaryOp::Max, Box::new(a), Box::new(b));
                    }
                } else if attr == "min" && matches!(self.peek(), ATokKind::LParen) {
                    let mut args = self.parse_arg_list()?;
                    if args.len() == 2 {
                        let b = args.pop().unwrap();
                        let a = args.pop().unwrap();
                        expr = LangExpr::MathBinary(MathBinaryOp::Min, Box::new(a), Box::new(b));
                    }
                }
                continue;
            }
            if self.eat(&ATokKind::Dot) {
                if let ATokKind::Ident(f) = self.peek().clone() {
                    self.bump();
                    // Qualified package path like `Ada.Text_IO.Put_Line(...)`
                    if f == "text_io" || f == "integer_text_io" || f == "float_text_io" || f == "put_line" || f == "put" || f == "new_line" {
                        expr = LangExpr::Ident(f, loc);
                    } else {
                        expr = LangExpr::Field {
                            object: Box::new(expr),
                            field: f,
                            loc,
                        };
                    }
                } else {
                    break;
                }
                continue;
            }
            if matches!(self.peek(), ATokKind::LParen) {
                let args = self.parse_arg_list()?;
                if let LangExpr::Ident(callee, _) = expr {
                    expr = lower_ada_call(&callee, args, loc);
                } else {
                    break;
                }
                continue;
            }
            break;
        }
        Ok(expr)
    }

    fn parse_arg_list(&mut self) -> CompilerResult<Vec<LangExpr>> {
        let mut args = Vec::new();
        if self.eat(&ATokKind::LParen) {
            if !matches!(self.peek(), ATokKind::RParen | ATokKind::Eof) {
                loop {
                    let e = self.parse_expr()?;
                    // Optional named parameter `Item => Expr`
                    if self.eat(&ATokKind::Arrow) {
                        args.push(self.parse_expr()?);
                    } else {
                        args.push(e);
                    }
                    if !self.eat(&ATokKind::Comma) {
                        break;
                    }
                }
            }
            self.eat(&ATokKind::RParen);
        }
        Ok(args)
    }

    fn parse_primary(&mut self) -> CompilerResult<LangExpr> {
        let loc = self.loc();
        match self.peek().clone() {
            ATokKind::Int(n) => {
                self.bump();
                Ok(LangExpr::Num(n as f64))
            }
            ATokKind::Float(f) => {
                self.bump();
                Ok(LangExpr::Num(f))
            }
            ATokKind::Str(s) => {
                self.bump();
                Ok(LangExpr::Str(s))
            }
            ATokKind::Ident(s) => {
                self.bump();
                match s.as_str() {
                    "true" => Ok(LangExpr::Bool(true)),
                    "false" => Ok(LangExpr::Bool(false)),
                    "null" => Ok(LangExpr::Null),
                    _ => Ok(LangExpr::Ident(s, loc)),
                }
            }
            ATokKind::LParen => {
                self.bump();
                let first = self.parse_expr()?;
                if self.eat(&ATokKind::Comma) {
                    let mut elems = vec![first];
                    loop {
                        elems.push(self.parse_expr()?);
                        if !self.eat(&ATokKind::Comma) {
                            break;
                        }
                    }
                    self.eat(&ATokKind::RParen);
                    return Ok(LangExpr::ArrayLit(elems, None));
                }
                self.eat(&ATokKind::RParen);
                Ok(first)
            }
            _ => {
                self.bump();
                Ok(LangExpr::Num(0.0))
            }
        }
    }
}

fn lower_ada_call(callee: &str, mut args: Vec<LangExpr>, loc: SourceLoc) -> LangExpr {
    match callee {
        "put_line" | "put" => LangExpr::Print {
            is_stderr: false,
            args,
        },
        "new_line" => LangExpr::Print {
            is_stderr: false,
            args: vec![LangExpr::Str(String::new())],
        },
        "float" | "long_float" | "integer" | "natural" | "positive" if args.len() == 1 => {
            LangExpr::Cast(Box::new(args.remove(0)), LangType::F64)
        }
        "sqrt" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0))),
        "sin" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.remove(0))),
        "cos" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.remove(0))),
        "tan" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(args.remove(0))),
        "exp" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.remove(0))),
        "log" if args.len() == 1 => LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.remove(0))),
        _ => LangExpr::Call {
            callee: callee.to_string(),
            args,
            loc,
        },
    }
}

fn map_ada_type(s: &str) -> LangType {
    match s {
        "integer" | "natural" | "positive" | "long_integer" | "short_integer" | "float"
        | "long_float" | "duration" => LangType::F64,
        "boolean" => LangType::Bool,
        "string" | "unbounded_string" | "character" => LangType::Str,
        other => LangType::Named(other.to_string()),
    }
}

fn default_ada_init(ty: &LangType) -> LangExpr {
    match ty {
        LangType::Str => LangExpr::Str(String::new()),
        LangType::Bool => LangExpr::Bool(false),
        LangType::Array(elem) => LangExpr::ArrayLit(Vec::new(), Some((**elem).clone())),
        _ => LangType::F64_zero(),
    }
}

trait ZeroHelper {
    fn f64_zero() -> LangExpr {
        LangExpr::Num(0.0)
    }
}

impl LangType {
    #[allow(non_snake_case)]
    fn F64_zero() -> LangExpr {
        LangExpr::Num(0.0)
    }
}

fn parse_ada_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut entry_candidates = Vec::new();
    for (path, src) in files {
        let toks = lex_ada(src);
        let mut p = AdaParser::new(path.clone(), toks);
        p.parse_unit(&mut module)?;
        entry_candidates.extend(p.entry_candidates);
    }

    // If top-level procedure wasn't named `main` (e.g. `procedure Hello is ...`), wrap it in `main`
    if !module.functions.iter().any(|f| f.name == "main") {
        if let Some(entry) = entry_candidates.first() {
            let loc = SourceLoc {
                file: files
                    .first()
                    .map(|(p, _)| p.clone())
                    .unwrap_or_else(|| PathBuf::from("main.adb")),
                line: 1,
                col: 1,
            };
            module.functions.push(LangFunc {
                name: "main".to_string(),
                receiver: None,
                params: Vec::new(),
                ret: LangType::Void,
                body: vec![LangStmt::Expr(LangExpr::Call {
                    callee: entry.clone(),
                    args: Vec::new(),
                    loc: loc.clone(),
                })],
                exported: true,
                loc,
            });
        }
    }

    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_ada_procedures_nested_functions_and_loops() {
        let src = r#"
with Ada.Text_IO; use Ada.Text_IO;

procedure Main is
   function Fib(N : Integer) return Integer is
   begin
      if N <= 1 then
         return N;
      else
         return Fib(N - 1) + Fib(N - 2);
      end if;
   end Fib;

   Sum : Integer := 0;
begin
   for I in 1 .. 10 loop
      Sum := Sum + I;
   end loop;
   Put_Line("Ada OK! sum(1..10)=" & Integer'Image(Sum) & " fib(10)=" & Integer'Image(Fib(10)));
end Main;
"#;
        let ir = compile_ada_source(src, "main").expect("ada compile");
        assert!(ir.main_func.is_some());
        assert!(ir.functions.iter().any(|f| f.name == "fib"));
    }
}
