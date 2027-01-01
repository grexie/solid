//! Shared lexical, project-discovery, and canonical IR-building utilities used by
//! Solid's pure-Rust language frontends (`rust`, `go`, `c`, `cpp`, `swift`, `java`, `python`, `cs`, `vb`).

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::ir::*;
use crate::types::{
    align_up, ClassId, FieldLayout, FnParam, FnSig, FuncId, GlobalId, IrType, ObjectField,
    ObjectType,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

// ============================================================================
// Reusable Lexer for Brace-Based Languages (Rust, Go, C, C++, Swift, Java, C#)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum TokKind {
    Ident(String),
    Number(f64, bool), // (value, is_float_literal)
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    ColonColon,
    Semi,
    Dot,
    Arrow,    // ->
    FatArrow, // =>
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PlusPlus,
    MinusMinus,
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Bang,
    AmpAmp,
    PipePipe,
    Amp,
    Pipe,
    Caret,
    Shl,
    Shr,
    ColonEq, // := (Go)
    Question,
    DotDot,   // .. (Rust)
    DotDotEq, // ..= (Rust)
    DotDotDot, // ... (Swift)
    Hash,
    At,
    Newline,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokKind,
    pub line: usize,
    pub col: usize,
}

pub fn lex_brace_lang(src: &str, emit_newlines: bool) -> Vec<Token> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut toks = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            if emit_newlines {
                toks.push(Token {
                    kind: TokKind::Newline,
                    line,
                    col,
                });
            }
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            col += 1;
            continue;
        }
        // Line comment `//`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            col += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
                col += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            col += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            col += 2;
            continue;
        }
        let start_line = line;
        let start_col = col;

        // String literal `"..."` or backtick raw string `` `...` ``
        if b == b'"' || b == b'`' {
            let quote = b;
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' && quote == b'"' && i + 1 < bytes.len() {
                    i += 1;
                    col += 1;
                    match bytes[i] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'r' => s.push('\r'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        b'0' => s.push('\0'),
                        b'(' => {
                            // Preserve Swift string interpolation `\(...)`
                            s.push('\\');
                            s.push('(');
                        }
                        other => s.push(other as char),
                    }
                } else {
                    if bytes[i] == b'\n' {
                        line += 1;
                        col = 0;
                    }
                    s.push(bytes[i] as char);
                }
                i += 1;
                col += 1;
            }
            if i < bytes.len() {
                i += 1;
                col += 1;
            }
            toks.push(Token {
                kind: TokKind::Str(s),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Char literal `'a'`
        if b == b'\'' {
            i += 1;
            col += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    col += 1;
                    match bytes[i] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        other => s.push(other as char),
                    }
                } else {
                    s.push(bytes[i] as char);
                }
                i += 1;
                col += 1;
            }
            if i < bytes.len() {
                i += 1;
                col += 1;
            }
            toks.push(Token {
                kind: TokKind::Str(s),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Number literal
        if b.is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                col += 2;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
                let raw = src[start + 2..i].replace('_', "");
                let val = u64::from_str_radix(&raw, 16).unwrap_or(0) as f64;
                toks.push(Token {
                    kind: TokKind::Number(val, false),
                    line: start_line,
                    col: start_col,
                });
                continue;
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
                col += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                col += 1;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                    col += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                col += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                    col += 1;
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
            }
            let num_end = i;
            // Skip optional numeric type suffix (f64, i32, u32, L, f, d, etc.)
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                if bytes[i] == b'f' || bytes[i] == b'F' || bytes[i] == b'd' || bytes[i] == b'D' {
                    is_float = true;
                }
                i += 1;
                col += 1;
            }
            let raw = src[start..num_end].replace('_', "");
            let val = raw.parse::<f64>().unwrap_or(0.0);
            toks.push(Token {
                kind: TokKind::Number(val, is_float),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
                i += 1;
                col += 1;
            }
            toks.push(Token {
                kind: TokKind::Ident(src[start..i].to_string()),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Multi-char punctuation
        let b2 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b3 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        let (kind, adv) = match (b, b2, b3) {
            (b'.', b'.', b'.') => (TokKind::DotDotDot, 3),
            (b'.', b'.', b'=') => (TokKind::DotDotEq, 3),
            (b'.', b'.', _) => (TokKind::DotDot, 2),
            (b':', b':', _) => (TokKind::ColonColon, 2),
            (b':', b'=', _) => (TokKind::ColonEq, 2),
            (b'-', b'>', _) => (TokKind::Arrow, 2),
            (b'=', b'>', _) => (TokKind::FatArrow, 2),
            (b'=', b'=', _) => (TokKind::EqEq, 2),
            (b'!', b'=', _) => (TokKind::BangEq, 2),
            (b'<', b'=', _) => (TokKind::LtEq, 2),
            (b'>', b'=', _) => (TokKind::GtEq, 2),
            (b'<', b'<', _) => (TokKind::Shl, 2),
            (b'>', b'>', _) => (TokKind::Shr, 2),
            (b'&', b'&', _) => (TokKind::AmpAmp, 2),
            (b'|', b'|', _) => (TokKind::PipePipe, 2),
            (b'+', b'+', _) => (TokKind::PlusPlus, 2),
            (b'-', b'-', _) => (TokKind::MinusMinus, 2),
            (b'+', b'=', _) => (TokKind::PlusEq, 2),
            (b'-', b'=', _) => (TokKind::MinusEq, 2),
            (b'*', b'=', _) => (TokKind::StarEq, 2),
            (b'/', b'=', _) => (TokKind::SlashEq, 2),
            (b'(', _, _) => (TokKind::LParen, 1),
            (b')', _, _) => (TokKind::RParen, 1),
            (b'{', _, _) => (TokKind::LBrace, 1),
            (b'}', _, _) => (TokKind::RBrace, 1),
            (b'[', _, _) => (TokKind::LBracket, 1),
            (b']', _, _) => (TokKind::RBracket, 1),
            (b',', _, _) => (TokKind::Comma, 1),
            (b':', _, _) => (TokKind::Colon, 1),
            (b';', _, _) => (TokKind::Semi, 1),
            (b'.', _, _) => (TokKind::Dot, 1),
            (b'+', _, _) => (TokKind::Plus, 1),
            (b'-', _, _) => (TokKind::Minus, 1),
            (b'*', _, _) => (TokKind::Star, 1),
            (b'/', _, _) => (TokKind::Slash, 1),
            (b'%', _, _) => (TokKind::Percent, 1),
            (b'=', _, _) => (TokKind::Eq, 1),
            (b'<', _, _) => (TokKind::Lt, 1),
            (b'>', _, _) => (TokKind::Gt, 1),
            (b'!', _, _) => (TokKind::Bang, 1),
            (b'&', _, _) => (TokKind::Amp, 1),
            (b'|', _, _) => (TokKind::Pipe, 1),
            (b'^', _, _) => (TokKind::Caret, 1),
            (b'?', _, _) => (TokKind::Question, 1),
            (b'#', _, _) => (TokKind::Hash, 1),
            (b'@', _, _) => (TokKind::At, 1),
            _ => {
                i += 1;
                col += 1;
                continue;
            }
        };
        toks.push(Token {
            kind,
            line: start_line,
            col: start_col,
        });
        i += adv;
        col += adv;
    }

    toks.push(Token {
        kind: TokKind::Eof,
        line,
        col,
    });
    toks
}

/// Cursor over a token slice with helper methods for recursive-descent parsers.
pub struct TokenCursor {
    pub file: PathBuf,
    pub toks: Vec<Token>,
    pub pos: usize,
}

impl TokenCursor {
    pub fn new(file: PathBuf, toks: Vec<Token>) -> Self {
        Self { file, toks, pos: 0 }
    }

    pub fn peek(&self) -> &TokKind {
        self.toks
            .get(self.pos)
            .map(|t| &t.kind)
            .unwrap_or(&TokKind::Eof)
    }

    pub fn peek_n(&self, n: usize) -> &TokKind {
        self.toks
            .get(self.pos + n)
            .map(|t| &t.kind)
            .unwrap_or(&TokKind::Eof)
    }

    pub fn loc(&self) -> SourceLoc {
        let t = self
            .toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .unwrap();
        SourceLoc::line_col(&self.file, t.line, t.col)
    }

    pub fn bump(&mut self) -> Token {
        let t = self
            .toks
            .get(self.pos)
            .cloned()
            .unwrap_or(Token {
                kind: TokKind::Eof,
                line: 1,
                col: 1,
            });
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    pub fn eat(&mut self, kind: &TokKind) -> bool {
        if self.peek() == kind {
            self.bump();
            true
        } else {
            false
        }
    }

    pub fn eat_kw(&mut self, kw: &str) -> bool {
        if matches!(self.peek(), TokKind::Ident(s) if s == kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), TokKind::Ident(s) if s == kw)
    }

    pub fn expect(&mut self, kind: &TokKind) -> CompilerResult<()> {
        if self.peek() == kind {
            self.bump();
            Ok(())
        } else {
            Err(CompilerError::Parse {
                loc: self.loc(),
                message: format!("expected {:?}, got {:?}", kind, self.peek()),
            })
        }
    }

    pub fn expect_ident(&mut self) -> CompilerResult<String> {
        match self.bump().kind {
            TokKind::Ident(s) => Ok(s),
            other => Err(CompilerError::Parse {
                loc: self.loc(),
                message: format!("expected identifier, got {:?}", other),
            }),
        }
    }

    pub fn skip_newlines(&mut self) {
        while matches!(self.peek(), TokKind::Newline) {
            self.bump();
        }
    }

    pub fn skip_balanced(&mut self, open: &TokKind, close: &TokKind) {
        if !self.eat(open) {
            return;
        }
        let mut depth = 1usize;
        while !matches!(self.peek(), TokKind::Eof) && depth > 0 {
            if self.peek() == open {
                depth += 1;
            } else if self.peek() == close {
                depth -= 1;
            }
            self.bump();
        }
    }
}

// ============================================================================
// Shared Canonical IR Program Builder (for all non-TS frontends)
// ============================================================================

#[derive(Debug, Clone)]
pub struct StructDef {
    pub name: String,
    pub class_id: ClassId,
    pub fields: Vec<(String, IrType, u32)>, // (name, ty, offset)
    pub total_size: u32,
    pub methods: HashMap<String, (FuncId, FnSig)>,
    pub constructor: Option<FuncId>,
}

pub struct IrBuilder {
    pub globals: Vec<IrGlobal>,
    pub global_map: HashMap<String, (GlobalId, IrType)>,
    pub structs: HashMap<String, StructDef>,
    pub struct_by_id: Vec<String>,
    pub functions: Vec<IrFunction>,
    pub fn_map: HashMap<String, (FuncId, FnSig)>,
    pub init_stmts: Vec<IrStmt>,
    pub main_func: Option<FuncId>,
    pub exports: Vec<IrExport>,
    pub wasi_usage: WasiUsage,

    // Active function local scopes
    pub locals: Vec<(String, IrType)>,
    pub scopes: Vec<HashMap<String, (u32, IrType)>>,
    pub param_count: u32,
    pub cur_ret_ty: IrType,
}

impl IrBuilder {
    pub fn new() -> Self {
        Self {
            globals: Vec::new(),
            global_map: HashMap::new(),
            structs: HashMap::new(),
            struct_by_id: Vec::new(),
            functions: Vec::new(),
            fn_map: HashMap::new(),
            init_stmts: Vec::new(),
            main_func: None,
            exports: Vec::new(),
            wasi_usage: WasiUsage::default(),
            locals: Vec::new(),
            scopes: vec![HashMap::new()],
            param_count: 0,
            cur_ret_ty: IrType::Void,
        }
    }

    pub fn register_struct(
        &mut self,
        name: String,
        raw_fields: Vec<(String, IrType)>,
    ) -> ClassId {
        let cid = self.struct_by_id.len();
        let mut fields = Vec::new();
        let mut offset = 4u32; // offset 0..4 is class_id header
        for (fname, fty) in raw_fields {
            let (sz, al) = fty.mem_size_align();
            offset = align_up(offset, al);
            fields.push((fname, fty, offset));
            offset += sz;
        }
        let total_size = align_up(offset.max(8), 8);
        self.struct_by_id.push(name.clone());
        self.structs.insert(
            name.clone(),
            StructDef {
                name,
                class_id: cid,
                fields,
                total_size,
                methods: HashMap::new(),
                constructor: None,
            },
        );
        cid
    }

    pub fn declare_function(
        &mut self,
        name: String,
        params: Vec<(String, IrType)>,
        ret: IrType,
        exported: bool,
    ) -> FuncId {
        let fid = self.functions.len();
        let sig = FnSig {
            params: params
                .iter()
                .map(|(n, t)| FnParam {
                    name: n.clone(),
                    ty: t.clone(),
                    optional: false,
                })
                .collect(),
            ret: Box::new(ret.clone()),
        };
        self.functions.push(IrFunction {
            id: fid,
            name: name.clone(),
            params,
            ret,
            locals: Vec::new(),
            body: Vec::new(),
            is_closure: false,
            env_layout: None,
        });
        self.fn_map.insert(name.clone(), (fid, sig.clone()));
        if exported && name != "main" {
            self.exports.push(IrExport {
                name,
                func_id: fid,
                sig,
            });
        }
        fid
    }

    pub fn begin_fn(&mut self, fid: FuncId) {
        let f = &self.functions[fid];
        self.param_count = f.params.len() as u32;
        self.cur_ret_ty = f.ret.clone();
        self.locals = Vec::new();
        self.scopes = vec![HashMap::new()];
        for (i, (pname, pty)) in f.params.iter().enumerate() {
            self.scopes[0].insert(pname.clone(), (i as u32, pty.clone()));
        }
    }

    pub fn end_fn(&mut self, fid: FuncId, body: Vec<IrStmt>) {
        self.functions[fid].locals = std::mem::take(&mut self.locals);
        self.functions[fid].body = body;
        self.scopes = vec![HashMap::new()];
        self.param_count = 0;
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    pub fn alloc_local(&mut self, name: &str, ty: IrType) -> u32 {
        let idx = self.param_count + self.locals.len() as u32;
        self.locals.push((name.to_string(), ty.clone()));
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.to_string(), (idx, ty));
        }
        idx
    }

    pub fn lookup_local(&self, name: &str) -> Option<(u32, IrType)> {
        for sc in self.scopes.iter().rev() {
            if let Some(v) = sc.get(name) {
                return Some(v.clone());
            }
        }
        None
    }

    pub fn declare_global(&mut self, name: String, ty: IrType, mutable: bool) -> GlobalId {
        let gid = self.globals.len();
        self.globals.push(IrGlobal {
            id: gid,
            name: name.clone(),
            ty: ty.clone(),
            mutable,
        });
        self.global_map.insert(name, (gid, ty));
        gid
    }

    /// Coerces numeric values cleanly between `f64`, `i64`, and `i32` when mixing literals/variables.
    pub fn coerce_numeric(&self, expr: IrExpr, target: &IrType) -> IrExpr {
        if expr.ty == *target {
            return expr;
        }
        let is_num = |t: &IrType| matches!(t, IrType::Number | IrType::BigInt | IrType::Int32);
        if is_num(&expr.ty) && is_num(target) {
            return IrExpr::new(
                target.clone(),
                IrExprKind::CastNumber {
                    expr: Box::new(expr),
                    target: target.clone(),
                },
            );
        }
        expr
    }

    /// Promotes a binary operation's operands to a common numeric type (f64 > i64 > i32) or string concat.
    pub fn make_binary(&self, op: BinaryOp, left: IrExpr, right: IrExpr) -> IrExpr {
        if op == BinaryOp::Add && (left.ty.is_string_like() || right.ty.is_string_like()) {
            let ls = if left.ty.is_string_like() {
                left
            } else {
                IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(left)))
            };
            let rs = if right.ty.is_string_like() {
                right
            } else {
                IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(right)))
            };
            return IrExpr::new(
                IrType::String,
                IrExprKind::StringConcat(Box::new(ls), Box::new(rs)),
            );
        }
        let common = if left.ty == IrType::Number || right.ty == IrType::Number {
            IrType::Number
        } else if left.ty == IrType::BigInt || right.ty == IrType::BigInt {
            IrType::BigInt
        } else {
            left.ty.widen()
        };
        let l = self.coerce_numeric(left, &common);
        let r = self.coerce_numeric(right, &common);
        let res_ty = match op {
            BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => IrType::Boolean,
            _ => common,
        };
        IrExpr::new(
            res_ty,
            IrExprKind::Binary {
                op,
                left: Box::new(l),
                right: Box::new(r),
            },
        )
    }

    pub fn build_struct_lit(
        &self,
        struct_name: &str,
        inits: Vec<(String, IrExpr)>,
    ) -> Option<IrExpr> {
        let sdef = self.structs.get(struct_name)?;
        let mut fields_out = Vec::new();
        // Class header tag at offset 0
        fields_out.push((
            0u32,
            IrType::Int32,
            IrExpr::new(IrType::Int32, IrExprKind::Int32((sdef.class_id as i32) + 1)),
        ));
        let mut map: HashMap<String, IrExpr> = inits.into_iter().collect();
        let mut layout_fields = vec![FieldLayout {
            name: "__class_id".into(),
            ty: IrType::Int32,
            offset: 0,
            size: 4,
        }];
        for (fname, fty, foff) in &sdef.fields {
            let (sz, _) = fty.mem_size_align();
            layout_fields.push(FieldLayout {
                name: fname.clone(),
                ty: fty.clone(),
                offset: *foff,
                size: sz,
            });
            let val = map
                .remove(fname)
                .map(|e| self.coerce_numeric(e, fty))
                .unwrap_or_else(|| default_ir_value(fty));
            fields_out.push((*foff, fty.clone(), val));
        }
        Some(IrExpr::new(
            IrType::Class(sdef.class_id),
            IrExprKind::ObjectLit {
                layout: crate::types::StructLayout {
                    fields: layout_fields,
                    total_size: sdef.total_size,
                },
                fields: fields_out,
            },
        ))
    }

    pub fn lookup_struct_field(&self, cid: ClassId, fname: &str) -> Option<(u32, IrType)> {
        let sname = self.struct_by_id.get(cid)?;
        let sdef = self.structs.get(sname)?;
        sdef.fields
            .iter()
            .find(|(n, _, _)| n == fname)
            .map(|(_, t, o)| (*o, t.clone()))
    }

    pub fn lookup_struct_method(&self, cid: ClassId, mname: &str) -> Option<(FuncId, FnSig)> {
        let sname = self.struct_by_id.get(cid)?;
        let sdef = self.structs.get(sname)?;
        sdef.methods.get(mname).cloned()
    }

    pub fn finish(self) -> IrProgram {
        let mut classes = Vec::with_capacity(self.struct_by_id.len());
        for sname in &self.struct_by_id {
            let sdef = &self.structs[sname];
            classes.push(IrClass {
                id: sdef.class_id,
                name: sdef.name.clone(),
                parent: None,
                fields: sdef
                    .fields
                    .iter()
                    .map(|(n, t, o)| FieldLayout {
                        name: n.clone(),
                        ty: t.clone(),
                        offset: *o,
                        size: t.mem_size_align().0,
                    })
                    .collect(),
                total_size: sdef.total_size,
                constructor: sdef.constructor,
                methods: sdef
                    .methods
                    .iter()
                    .map(|(k, (fid, _))| (k.clone(), *fid))
                    .collect(),
            });
        }
        let mut prog = IrProgram {
            globals: self.globals,
            classes,
            functions: self.functions,
            init_stmts: self.init_stmts,
            main_func: self.main_func,
            exports: self.exports,
            wasi_usage: self.wasi_usage,
        };
        if prog.find_http_handler().is_some() {
            prog.wasi_usage.http_handler = true;
        }
        prog
    }
}

pub fn default_ir_value(ty: &IrType) -> IrExpr {
    match ty {
        IrType::Number => IrExpr::new(IrType::Number, IrExprKind::Number(0.0)),
        IrType::BigInt => IrExpr::new(IrType::BigInt, IrExprKind::BigInt(0)),
        IrType::Int32 => IrExpr::new(IrType::Int32, IrExprKind::Int32(0)),
        IrType::Boolean => IrExpr::new(IrType::Boolean, IrExprKind::Bool(false)),
        IrType::String => IrExpr::new(IrType::String, IrExprKind::String(String::new())),
        _ => IrExpr::new(ty.clone(), IrExprKind::Null),
    }
}

/// Recursively collects files matching any of `exts` under `dir`, skipping build/cache folders.
pub fn collect_files_by_ext(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(
                fname,
                "target"
                    | "build"
                    | ".gradle"
                    | "bin"
                    | "obj"
                    | ".build"
                    | "node_modules"
                    | ".git"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | "dist"
            ) {
                continue;
            }
            collect_files_by_ext(&p, exts, out);
        } else if p.is_file() {
            if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if exts.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                    out.push(p);
                }
            }
        }
    }
}

/// Helper for canonicalizing project root / input cleanly.
pub fn resolve_project_root_and_files(
    input: &Path,
    exts: &[&str],
) -> CompilerResult<(PathBuf, Vec<PathBuf>)> {
    let abs = if input.exists() {
        std::fs::canonicalize(input).unwrap_or_else(|_| input.to_path_buf())
    } else {
        return Err(CompilerError::Resolve {
            specifier: input.display().to_string(),
            from: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            reason: "input path does not exist".to_string(),
        });
    };
    if abs.is_file() {
        let root = abs
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Ok((root, vec![abs]))
    } else {
        let mut files = Vec::new();
        collect_files_by_ext(&abs, exts, &mut files);
        Ok((abs, files))
    }
}

/// Convenience helper for mapping simple ObjectType fields if needed.
#[allow(dead_code)]
pub fn make_simple_object_type(fields: Vec<(String, IrType)>) -> IrType {
    IrType::Object(ObjectType {
        fields: fields
            .into_iter()
            .map(|(name, ty)| {
                (
                    name.clone(),
                    ObjectField {
                        name,
                        ty,
                        optional: false,
                        readonly: false,
                    },
                )
            })
            .collect::<BTreeMap<_, _>>(),
    })
}
