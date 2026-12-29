//! Solid-focused Zig frontend (`solid build --zig` / `solid run --zig`).
//!
//! Packaging standard: Zig Package Manager (`build.zig.zon`, `build.zig`, `src/main.zig`),
//! standalone `*.zig` files, and sibling `solid.toml`.
//!
//! Supported Zig idioms:
//! - `const std = @import("std");`, `pub fn main() !void`, `pub fn f(a: i64) i64`
//! - `const Point = struct { x: f64, y: f64, pub fn norm(self: Point) f64 { ... } };`
//! - Struct literals `Point{ .x = 3.0, .y = 4.0 }`, array literals `[_]i64{ 1, 2, 3 }`
//! - `const` / `var` with Zig primitive types (`i64`, `i32`, `u64`, `usize`, `f64`, `f32`, `bool`, `[]const u8`, `!void`)
//! - `std.debug.print("sum = {}\n", .{total})` and `stdout.print(...)`
//! - `if (...) { ... } else { ... }`, `while (cond) : (update) { ... }`, `for (0..10) |i| { ... }`, `for (arr) |item| { ... }`
//! - Builtins `@sqrt`, `@abs`, `@sin`, `@cos`, `@tan`, `@exp`, `@log`, `@floor`, `@ceil`, `@round`, `@floatFromInt`, `@intFromFloat`, `@as`, `@mod`, `@rem`, `@min`, `@max`

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor};
use crate::frontends::lang_ast::*;
use crate::ir::{BinaryOp, MathBinaryOp, MathUnaryOp};
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct ZigFrontend;

impl LanguageFrontend for ZigFrontend {
    fn language(&self) -> Language {
        Language::Zig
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

        // Native Zig Package Manager manifest (`build.zig.zon`)
        let mut zon_name: Option<String> = None;
        let zon_path = project_root.join("build.zig.zon");
        if zon_path.is_file() {
            watched_files.push(zon_path.clone());
            if let Ok(raw) = std::fs::read_to_string(&zon_path) {
                for line in raw.lines() {
                    if line.contains(".name") {
                        if let Some(q1) = line.find('"') {
                            if let Some(q2) = line[q1 + 1..].find('"') {
                                zon_name = Some(line[q1 + 1..q1 + 1 + q2].to_string());
                            }
                        }
                    }
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(zon_name)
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
            .unwrap_or_else(|| "zig-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut zig_files = Vec::new();
        if abs.is_file() && abs.extension().and_then(|s| s.to_str()) == Some("zig") {
            zig_files.push(abs);
        } else {
            collect_files_by_ext(&project_root, &["zig"], &mut zig_files);
            zig_files.retain(|p| p.file_name().and_then(|s| s.to_str()) != Some("build.zig"));
        }
        if zig_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .zig source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&zig_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_zig_files(&loaded)?;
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

pub fn compile_zig_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.zig")), source.to_string())];
    let module = parse_zig_files(&loaded)?;
    lower_lang_module(module)
}

fn parse_zig_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, src) in files {
        let toks = lex_brace_lang(src, false);
        let mut cur = TokenCursor::new(path.clone(), toks);

        while !matches!(cur.peek(), TokKind::Eof) {
            let is_pub = cur.eat_kw("pub");
            if cur.eat_kw("fn") {
                let f = parse_zig_fn(&mut cur, None, is_pub)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            if cur.eat_kw("const") || cur.eat_kw("var") {
                let name = cur.expect_ident()?;
                let ty = if cur.eat(&TokKind::Colon) {
                    Some(parse_zig_type(&mut cur)?)
                } else {
                    None
                };
                cur.expect(&TokKind::Eq)?;

                // `const std = @import("std");` -> skip
                if matches!(cur.peek(), TokKind::At) {
                    if let TokKind::Ident(ref b) = *cur.peek_n(1) {
                        if b == "import" {
                            while !matches!(cur.peek(), TokKind::Semi | TokKind::Eof) {
                                cur.bump();
                            }
                            cur.eat(&TokKind::Semi);
                            continue;
                        }
                    }
                }

                // `const Point = struct { ... };`
                if cur.eat_kw("struct") {
                    let st = parse_zig_struct(&mut cur, name)?;
                    cur.eat(&TokKind::Semi);
                    module.structs.push(st);
                    continue;
                }

                let init = parse_zig_expr(&mut cur)?;
                cur.eat(&TokKind::Semi);
                module.globals.push(LangGlobal {
                    name,
                    ty,
                    mutable: true,
                    init,
                });
                continue;
            }
            cur.bump();
        }
    }

    Ok(module)
}

fn parse_zig_struct(cur: &mut TokenCursor, sname: String) -> CompilerResult<LangStruct> {
    cur.expect(&TokKind::LBrace)?;
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        let is_pub = cur.eat_kw("pub");
        if cur.eat_kw("fn") {
            methods.push(parse_zig_fn(cur, Some(&sname), is_pub)?);
            continue;
        }
        if let TokKind::Ident(_) = cur.peek() {
            let fname = cur.expect_ident()?;
            cur.expect(&TokKind::Colon)?;
            let fty = parse_zig_type(cur)?;
            if cur.eat(&TokKind::Eq) {
                let _ = parse_zig_expr(cur);
            }
            cur.eat(&TokKind::Comma);
            fields.push((fname, fty));
            continue;
        }
        cur.bump();
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(LangStruct {
        name: sname,
        fields,
        methods,
        constructor: None,
    })
}

fn parse_zig_fn(
    cur: &mut TokenCursor,
    receiver_struct: Option<&str>,
    _is_pub: bool,
) -> CompilerResult<LangFunc> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    let mut receiver: Option<(String, String)> = None;
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        let pname = cur.expect_ident()?;
        cur.expect(&TokKind::Colon)?;
        let pty = parse_zig_type(cur)?;
        if receiver_struct.is_some() && pname == "self" {
            receiver = Some(("this".to_string(), receiver_struct.unwrap().to_string()));
        } else {
            params.push((pname, pty));
        }
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    let ret = parse_zig_type(cur)?;
    let body = parse_zig_block(cur)?;

    Ok(LangFunc {
        name,
        receiver,
        params,
        ret,
        body,
        exported: receiver_struct.is_none(),
        loc,
    })
}

fn parse_zig_type(cur: &mut TokenCursor) -> CompilerResult<LangType> {
    // Error union `!void` / `!i64`
    cur.eat(&TokKind::Bang);
    // Pointer `*T` or `*const T`
    cur.eat(&TokKind::Star);
    cur.eat_kw("const");

    // Slice `[]const u8` or array `[N]T` / `[_]T`
    if cur.eat(&TokKind::LBracket) {
        while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
            cur.bump();
        }
        cur.expect(&TokKind::RBracket)?;
        let is_const = cur.eat_kw("const");
        let elem = parse_zig_type(cur)?;
        if is_const && elem == LangType::I64 {
            // `[]const u8` -> string!
            return Ok(LangType::Str);
        }
        return Ok(LangType::Array(Box::new(elem)));
    }

    let name = cur.expect_ident()?;
    Ok(match name.as_str() {
        "u8" | "i8" | "i16" | "u16" | "i32" | "u32" | "i64" | "u64" | "isize" | "usize"
        | "comptime_int" => LangType::I64,
        "f32" | "f64" | "comptime_float" => LangType::F64,
        "bool" => LangType::Bool,
        "void" => LangType::Void,
        other => LangType::Named(other.to_string()),
    })
}

fn parse_zig_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        stmts.extend(parse_zig_stmt(cur)?);
        cur.eat(&TokKind::Semi);
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn parse_zig_stmt(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    let loc = cur.loc();
    if cur.eat_kw("const") || cur.eat_kw("var") {
        let name = cur.expect_ident()?;
        let ty = if cur.eat(&TokKind::Colon) {
            Some(parse_zig_type(cur)?)
        } else {
            None
        };
        cur.expect(&TokKind::Eq)?;
        let init = parse_zig_expr(cur)?;
        cur.eat(&TokKind::Semi);
        return Ok(vec![LangStmt::Var { name, ty, init, loc }]);
    }
    if cur.eat_kw("return") {
        if matches!(cur.peek(), TokKind::Semi | TokKind::RBrace | TokKind::Eof) {
            cur.eat(&TokKind::Semi);
            return Ok(vec![LangStmt::Return(None)]);
        }
        let e = parse_zig_expr(cur)?;
        cur.eat(&TokKind::Semi);
        return Ok(vec![LangStmt::Return(Some(e))]);
    }
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_zig_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        let then_body = if matches!(cur.peek(), TokKind::LBrace) {
            parse_zig_block(cur)?
        } else {
            parse_zig_stmt(cur)?
        };
        let else_body = if cur.eat_kw("else") {
            if matches!(cur.peek(), TokKind::LBrace) {
                parse_zig_block(cur)?
            } else {
                parse_zig_stmt(cur)?
            }
        } else {
            Vec::new()
        };
        return Ok(vec![LangStmt::If { cond, then_body, else_body }]);
    }
    if cur.eat_kw("while") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_zig_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        // Optional Zig continue expression `: (i += 1)`
        let update = if cur.eat(&TokKind::Colon) {
            cur.expect(&TokKind::LParen)?;
            let u = parse_zig_stmt(cur)?;
            cur.expect(&TokKind::RParen)?;
            u
        } else {
            Vec::new()
        };
        let mut body = parse_zig_block(cur)?;
        body.extend(update);
        return Ok(vec![LangStmt::While { cond, body }]);
    }
    if cur.eat_kw("for") {
        cur.expect(&TokKind::LParen)?;
        let start = parse_zig_expr(cur)?;
        let range_end = if cur.eat(&TokKind::DotDot) {
            Some(parse_zig_expr(cur)?)
        } else {
            None
        };
        cur.expect(&TokKind::RParen)?;
        cur.expect(&TokKind::Pipe)?;
        let var = cur.expect_ident()?;
        cur.expect(&TokKind::Pipe)?;
        let body = parse_zig_block(cur)?;
        if let Some(end) = range_end {
            return Ok(vec![LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: false,
                step: None,
                body,
            }]);
        }
        return Ok(vec![LangStmt::ForEach { var, iter: start, body }]);
    }
    if cur.eat_kw("break") {
        cur.eat(&TokKind::Semi);
        return Ok(vec![LangStmt::Break]);
    }
    if cur.eat_kw("continue") {
        cur.eat(&TokKind::Semi);
        return Ok(vec![LangStmt::Continue]);
    }

    // Ignore `const _ = ...` or `_ = expr;`
    if matches!(cur.peek(), TokKind::Ident(s) if s == "_") && matches!(cur.peek_n(1), TokKind::Eq) {
        cur.bump();
        cur.bump();
        let _ = parse_zig_expr(cur)?;
        cur.eat(&TokKind::Semi);
        return Ok(Vec::new());
    }

    let expr = parse_zig_expr(cur)?;
    let assign_op = match cur.peek() {
        TokKind::Eq => Some(None),
        TokKind::PlusEq => Some(Some(BinaryOp::Add)),
        TokKind::MinusEq => Some(Some(BinaryOp::Sub)),
        TokKind::StarEq => Some(Some(BinaryOp::Mul)),
        TokKind::SlashEq => Some(Some(BinaryOp::Div)),
        _ => None,
    };
    if let Some(op) = assign_op {
        cur.bump();
        let value = parse_zig_expr(cur)?;
        cur.eat(&TokKind::Semi);
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(vec![LangStmt::Assign { target, op, value, loc }]);
    }
    cur.eat(&TokKind::Semi);
    Ok(vec![LangStmt::Expr(expr)])
}

fn parse_zig_expr(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    cur.eat_kw("try");
    let loc = cur.loc();

    // Zig `if (c) a else b` expression
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_zig_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        let t = parse_zig_expr(cur)?;
        cur.eat_kw("else");
        let e = parse_zig_expr(cur)?;
        return Ok(LangExpr::Ternary(Box::new(cond), Box::new(t), Box::new(e)));
    }

    // Zig array literal `[_]i64{ 1, 2, 3 }`
    if matches!(cur.peek(), TokKind::LBracket) {
        let save = cur.pos;
        cur.bump();
        while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
            cur.bump();
        }
        if cur.eat(&TokKind::RBracket) {
            if let Ok(elem_ty) = parse_zig_type(cur) {
                if cur.eat(&TokKind::LBrace) {
                    let mut elems = Vec::new();
                    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                        elems.push(parse_zig_expr(cur)?);
                        if !cur.eat(&TokKind::Comma) {
                            break;
                        }
                    }
                    cur.expect(&TokKind::RBrace)?;
                    return Ok(LangExpr::ArrayLit(elems, Some(elem_ty)));
                }
            }
        }
        cur.pos = save;
    }

    // Zig struct literal `Point{ .x = 3.0, .y = 4.0 }`
    if let TokKind::Ident(ref name) = cur.peek().clone() {
        if matches!(cur.peek_n(1), TokKind::LBrace) && name.as_bytes()[0].is_ascii_uppercase() {
            let sname = cur.expect_ident()?;
            cur.expect(&TokKind::LBrace)?;
            let mut fields = Vec::new();
            while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                cur.eat(&TokKind::Dot);
                let fname = cur.expect_ident()?;
                cur.expect(&TokKind::Eq)?;
                let fval = parse_zig_expr(cur)?;
                fields.push((fname, fval));
                if !cur.eat(&TokKind::Comma) {
                    break;
                }
            }
            cur.expect(&TokKind::RBrace)?;
            return Ok(LangExpr::StructLit {
                name: sname,
                fields,
                loc,
            });
        }
    }

    // Zig `std.debug.print("fmt", .{ args... })` or `<writer>.print("fmt", .{ args... })`
    if let Some(print_expr) = try_parse_zig_print(cur)? {
        return Ok(print_expr);
    }

    // Zig builtins `@sqrt(x)`, `@floatFromInt(x)`, `@as(f64, x)`, `@abs(x)`, `@mod(a, b)`, etc.
    if let Some(builtin_expr) = try_parse_zig_builtin(cur)? {
        return Ok(builtin_expr);
    }

    // Fallback to shared brace expression parser (handling nested Zig builtins/calls if present)
    let expr = parse_brace_expr(cur, false)?;
    Ok(rewrite_zig_expr(expr))
}

fn try_parse_zig_print(cur: &mut TokenCursor) -> CompilerResult<Option<LangExpr>> {
    let save = cur.pos;
    // Match `std.debug.print(` or `<ident>.print(`
    let mut parts = Vec::new();
    while let TokKind::Ident(s) = cur.peek().clone() {
        parts.push(s);
        cur.bump();
        if !cur.eat(&TokKind::Dot) {
            break;
        }
    }
    if parts.last().map(|s| s.as_str()) == Some("print") && cur.eat(&TokKind::LParen) {
        let fmt = match cur.bump().kind {
            TokKind::Str(s) => s,
            _ => {
                cur.pos = save;
                return Ok(None);
            }
        };
        let mut args = Vec::new();
        if cur.eat(&TokKind::Comma) {
            cur.eat(&TokKind::Dot);
            if cur.eat(&TokKind::LBrace) {
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    args.push(parse_zig_expr(cur)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RBrace)?;
            }
        }
        cur.expect(&TokKind::RParen)?;
        let cleaned = fmt
            .trim_end_matches('\n')
            .replace("{d}", "{}")
            .replace("{s}", "{}")
            .replace("{any}", "{}")
            .replace("{:.2}", "{}");
        let mut all = vec![LangExpr::Str(cleaned)];
        all.extend(args);
        return Ok(Some(build_fmt_print(false, all)));
    }
    cur.pos = save;
    Ok(None)
}

fn try_parse_zig_builtin(cur: &mut TokenCursor) -> CompilerResult<Option<LangExpr>> {
    if !matches!(cur.peek(), TokKind::At) {
        return Ok(None);
    }
    let save = cur.pos;
    cur.bump(); // `@`
    let bname = match cur.bump().kind {
        TokKind::Ident(s) => s,
        _ => {
            cur.pos = save;
            return Ok(None);
        }
    };
    if !cur.eat(&TokKind::LParen) {
        cur.pos = save;
        return Ok(None);
    }
    if bname == "as" {
        let ty = parse_zig_type(cur)?;
        cur.eat(&TokKind::Comma);
        let e = parse_zig_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        return Ok(Some(LangExpr::Cast(Box::new(e), ty)));
    }
    let mut args = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        args.push(parse_zig_expr(cur)?);
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    let expr = match bname.as_str() {
        "sqrt" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Sqrt, Box::new(args.remove(0))),
        "abs" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Abs, Box::new(args.remove(0))),
        "sin" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Sin, Box::new(args.remove(0))),
        "cos" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Cos, Box::new(args.remove(0))),
        "tan" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Tan, Box::new(args.remove(0))),
        "exp" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Exp, Box::new(args.remove(0))),
        "log" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Log, Box::new(args.remove(0))),
        "floor" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Floor, Box::new(args.remove(0))),
        "ceil" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Ceil, Box::new(args.remove(0))),
        "round" if !args.is_empty() => LangExpr::MathUnary(MathUnaryOp::Round, Box::new(args.remove(0))),
        "floatFromInt" if !args.is_empty() => LangExpr::Cast(Box::new(args.remove(0)), LangType::F64),
        "intFromFloat" if !args.is_empty() => LangExpr::Cast(Box::new(args.remove(0)), LangType::I64),
        "mod" | "rem" if args.len() >= 2 => LangExpr::Binary(BinaryOp::Rem, Box::new(args[0].clone()), Box::new(args[1].clone())),
        "divTrunc" | "divFloor" if args.len() >= 2 => LangExpr::Binary(BinaryOp::Div, Box::new(args[0].clone()), Box::new(args[1].clone())),
        "min" if args.len() >= 2 => LangExpr::MathBinary(MathBinaryOp::Min, Box::new(args[0].clone()), Box::new(args[1].clone())),
        "max" if args.len() >= 2 => LangExpr::MathBinary(MathBinaryOp::Max, Box::new(args[0].clone()), Box::new(args[1].clone())),
        _ => {
            if !args.is_empty() {
                args.remove(0)
            } else {
                LangExpr::Int64(0)
            }
        }
    };
    Ok(Some(expr))
}

fn rewrite_zig_expr(expr: LangExpr) -> LangExpr {
    match expr {
        LangExpr::Field { object, field, .. } if field == "len" => {
            LangExpr::Len(Box::new(rewrite_zig_expr(*object)))
        }
        LangExpr::Binary(op, l, r) => LangExpr::Binary(
            op,
            Box::new(rewrite_zig_expr(*l)),
            Box::new(rewrite_zig_expr(*r)),
        ),
        LangExpr::Unary(op, e) => LangExpr::Unary(op, Box::new(rewrite_zig_expr(*e))),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_zig_structs_loops_builtins_and_debug_print() {
        let src = r#"
const std = @import("std");

const Point = struct {
    x: f64,
    y: f64,

    pub fn norm(self: Point) f64 {
        return @sqrt(self.x * self.x + self.y * self.y);
    }
};

pub fn fib(n: i64) i64 {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}

pub fn main() !void {
    var total: i64 = 0;
    for (1..11) |i| {
        total += i;
    }
    const pt = Point{ .x = 3.0, .y = 4.0 };
    std.debug.print("sum={} fib(10)={} norm={}\n", .{ total, fib(10), pt.norm() });
}
"#;
        let ir = compile_zig_source(src, "main").expect("zig compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
