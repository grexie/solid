//! Solid-focused Kotlin frontend (`solid build --kotlin` / `solid run --kotlin`).
//!
//! Packaging standard: Gradle (`settings.gradle.kts`, `build.gradle.kts`, `src/main/kotlin/**/*.kt`),
//! Maven (`pom.xml`), standalone `*.kt` files, and sibling `solid.toml`.
//!
//! Supported Kotlin idioms:
//! - `data class Point(val x: Double, val y: Double)` & `class` with primary constructor + methods
//! - `fun name(a: Int, b: Int): Int { ... }` and single-expression `fun sq(x: Double): Double = x * x`
//! - `val` / `var` declarations, string templates (`"Hello $name, sum = ${a + b}"`)
//! - `if / else if / else`, `when (x) { ... }`, `for (i in 1..10)`, `for (i in 0 until 10)`, `for (x in list)`, `while`
//! - `println(...)`, `print(...)`, `listOf(...)`, `mutableListOf(...)`, `arrayOf(...)`

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use crate::frontends::ir_builder::{collect_files_by_ext, lex_brace_lang, TokKind, TokenCursor};
use crate::frontends::lang_ast::*;
use crate::ir::BinaryOp;
use crate::manifest::load_sibling_solid_toml;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct KotlinFrontend;

impl LanguageFrontend for KotlinFrontend {
    fn language(&self) -> Language {
        Language::Kotlin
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

        let mut gradle_name: Option<String> = None;
        for cfg in ["settings.gradle.kts", "settings.gradle", "build.gradle.kts"] {
            let p = project_root.join(cfg);
            if p.is_file() {
                watched_files.push(p.clone());
                if gradle_name.is_none() {
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        for line in raw.lines() {
                            if line.contains("rootProject.name") {
                                if let Some(q1) = line.find('"') {
                                    if let Some(q2) = line[q1 + 1..].find('"') {
                                        gradle_name = Some(line[q1 + 1..q1 + 1 + q2].to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let artifact_name = req
            .name_override
            .map(|s| s.to_string())
            .or(gradle_name)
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
            .unwrap_or_else(|| "kotlin-app".to_string());

        let sib = project_root.join("solid.toml");
        if sib.is_file() {
            watched_files.push(sib);
        }
        let manifest = load_sibling_solid_toml(&project_root, &artifact_name)?;

        let mut kt_files = Vec::new();
        if abs.is_file() {
            let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext == "kt" || ext == "kts" {
                kt_files.push(abs);
            }
        } else {
            collect_files_by_ext(&project_root, &["kt"], &mut kt_files);
        }
        if kt_files.is_empty() {
            return Err(CompilerError::Resolve {
                specifier: req.input.display().to_string(),
                from: project_root,
                reason: "no .kt Kotlin source files found".into(),
            });
        }

        let loaded = read_files_with_watch(&kt_files)?;
        for (p, _) in &loaded {
            watched_files.push(p.clone());
        }

        let module = parse_kotlin_files(&loaded)?;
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

pub fn compile_kotlin_source(source: &str, name: &str) -> CompilerResult<crate::ir::IrProgram> {
    let loaded = vec![(PathBuf::from(format!("{name}.kt")), source.to_string())];
    let module = parse_kotlin_files(&loaded)?;
    lower_lang_module(module)
}

/// Desugars Kotlin string templates (`"Hello $name, sum = ${a + b}"`) into concatenation expressions
/// before lexing so `lex_brace_lang` handles them cleanly.
fn preprocess_kotlin_templates(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Preserve line comments `//`
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(bytes[i] as char);
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut raw_str = String::new();
            let mut has_template = false;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    raw_str.push('\\');
                    raw_str.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if bytes[i] == b'$'
                    && i + 1 < bytes.len()
                    && (bytes[i + 1] == b'{' || bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
                {
                    has_template = true;
                }
                raw_str.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            if !has_template {
                out.push('"');
                out.push_str(&raw_str);
                out.push('"');
            } else {
                out.push('(');
                let parts = split_kotlin_template(&raw_str);
                for (pi, (is_expr, chunk)) in parts.into_iter().enumerate() {
                    if pi > 0 {
                        out.push_str(" + ");
                    }
                    if is_expr {
                        out.push('(');
                        out.push_str(&chunk);
                        out.push(')');
                    } else {
                        out.push('"');
                        out.push_str(&chunk);
                        out.push('"');
                    }
                }
                out.push(')');
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn split_kotlin_template(s: &str) -> Vec<(bool, String)> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            lit.push('\\');
            lit.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{' {
                if !lit.is_empty() {
                    parts.push((false, std::mem::take(&mut lit)));
                }
                i += 2;
                let start = i;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                parts.push((true, s[start..i].to_string()));
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' {
                if !lit.is_empty() {
                    parts.push((false, std::mem::take(&mut lit)));
                }
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                parts.push((true, s[start..i].to_string()));
                continue;
            }
        }
        lit.push(bytes[i] as char);
        i += 1;
    }
    if !lit.is_empty() || parts.is_empty() {
        parts.push((false, lit));
    }
    parts
}

fn parse_kotlin_files(files: &[(PathBuf, String)]) -> CompilerResult<LangModule> {
    let mut module = LangModule::new();
    let mut seen_fns = HashSet::new();

    for (path, raw_src) in files {
        let src = preprocess_kotlin_templates(raw_src);
        let toks = lex_brace_lang(&src, true);
        let mut cur = TokenCursor::new(path.clone(), toks);

        while !matches!(cur.peek(), TokKind::Eof) {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::Eof) {
                break;
            }
            if cur.eat_kw("package") || cur.eat_kw("import") {
                while !matches!(cur.peek(), TokKind::Newline | TokKind::Semi | TokKind::Eof) {
                    cur.bump();
                }
                cur.eat(&TokKind::Semi);
                continue;
            }
            while cur.eat_kw("public")
                || cur.eat_kw("private")
                || cur.eat_kw("internal")
                || cur.eat_kw("open")
                || cur.eat_kw("final")
                || cur.eat_kw("override")
                || cur.eat_kw("inline")
                || cur.eat_kw("const")
            {}

            let is_data = cur.eat_kw("data");
            if is_data || cur.eat_kw("class") {
                if is_data {
                    cur.eat_kw("class");
                }
                let st = parse_kotlin_class(&mut cur)?;
                module.structs.push(st);
                continue;
            }
            let _ = cur.eat_kw("suspend");
            if cur.eat_kw("fun") {
                let f = parse_kotlin_fn(&mut cur, None)?;
                if seen_fns.insert(f.name.clone()) {
                    module.functions.push(f);
                }
                continue;
            }
            if cur.eat_kw("val") || cur.eat_kw("var") {
                let name = cur.expect_ident()?;
                let ty = if cur.eat(&TokKind::Colon) {
                    Some(parse_kotlin_type(&mut cur)?)
                } else {
                    None
                };
                cur.expect(&TokKind::Eq)?;
                let init = parse_kotlin_expr(&mut cur)?;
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

fn parse_kotlin_class(cur: &mut TokenCursor) -> CompilerResult<LangStruct> {
    let sname = cur.expect_ident()?;
    let mut fields = Vec::new();
    let mut methods = Vec::new();

    if cur.eat(&TokKind::LParen) {
        while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
            cur.skip_newlines();
            cur.eat_kw("val");
            cur.eat_kw("var");
            let fname = cur.expect_ident()?;
            cur.expect(&TokKind::Colon)?;
            let fty = parse_kotlin_type(cur)?;
            if cur.eat(&TokKind::Eq) {
                let _ = parse_kotlin_expr(cur);
            }
            fields.push((fname, fty));
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        cur.expect(&TokKind::RParen)?;
    }

    if cur.eat(&TokKind::Colon) {
        while !matches!(cur.peek(), TokKind::LBrace | TokKind::Newline | TokKind::Eof) {
            cur.bump();
        }
    }

    if cur.eat(&TokKind::LBrace) {
        while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::RBrace) {
                break;
            }
            while cur.eat_kw("public")
                || cur.eat_kw("private")
                || cur.eat_kw("override")
                || cur.eat_kw("suspend")
            {}
            if cur.eat_kw("val") || cur.eat_kw("var") {
                let fname = cur.expect_ident()?;
                let fty = if cur.eat(&TokKind::Colon) {
                    parse_kotlin_type(cur)?
                } else {
                    LangType::F64
                };
                if cur.eat(&TokKind::Eq) {
                    let _ = parse_kotlin_expr(cur);
                }
                fields.push((fname, fty));
            } else if cur.eat_kw("fun") {
                methods.push(parse_kotlin_fn(cur, Some(&sname))?);
            } else {
                cur.bump();
            }
            cur.skip_newlines();
        }
        cur.expect(&TokKind::RBrace)?;
    }

    Ok(LangStruct {
        name: sname,
        fields,
        methods,
        constructor: None,
    })
}

fn parse_kotlin_fn(cur: &mut TokenCursor, receiver_struct: Option<&str>) -> CompilerResult<LangFunc> {
    let loc = cur.loc();
    let name = cur.expect_ident()?;
    cur.expect(&TokKind::LParen)?;
    let mut params = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        cur.skip_newlines();
        let pname = cur.expect_ident()?;
        cur.expect(&TokKind::Colon)?;
        let pty = parse_kotlin_type(cur)?;
        if cur.eat(&TokKind::Eq) {
            let _ = parse_kotlin_expr(cur);
        }
        // Skip `args: Array<String>` on `main(args: Array<String>)`
        if name == "main" && pname == "args" {
            // Omit `args` param so canonical `main()` has 0 args
        } else {
            params.push((pname, pty));
        }
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    let ret = if cur.eat(&TokKind::Colon) {
        parse_kotlin_type(cur)?
    } else {
        LangType::Void
    };

    cur.skip_newlines();
    let body = if cur.eat(&TokKind::Eq) {
        let e = parse_kotlin_expr(cur)?;
        cur.eat(&TokKind::Semi);
        vec![LangStmt::Return(Some(e))]
    } else {
        parse_kotlin_block(cur)?
    };

    Ok(LangFunc {
        name,
        receiver: receiver_struct.map(|s| ("this".to_string(), s.to_string())),
        params,
        ret,
        body,
        exported: receiver_struct.is_none(),
        loc,
    })
}

fn parse_kotlin_type(cur: &mut TokenCursor) -> CompilerResult<LangType> {
    let base = cur.expect_ident()?;
    let mut ty = match base.as_str() {
        "Int" | "Long" | "Short" | "Byte" => LangType::I64,
        "Double" | "Float" => LangType::F64,
        "Boolean" => LangType::Bool,
        "String" | "Char" => LangType::Str,
        "Unit" => LangType::Void,
        "IntArray" | "LongArray" => LangType::Array(Box::new(LangType::I64)),
        "DoubleArray" | "FloatArray" => LangType::Array(Box::new(LangType::F64)),
        "List" | "MutableList" | "Array" | "ArrayList" => {
            if cur.eat(&TokKind::Lt) {
                let inner = parse_kotlin_type(cur)?;
                cur.eat(&TokKind::Gt);
                LangType::Array(Box::new(inner))
            } else {
                LangType::Array(Box::new(LangType::F64))
            }
        }
        other => LangType::Named(other.to_string()),
    };
    if cur.eat(&TokKind::Question) {
        // Nullable suffix `?`
        let _ = &mut ty;
    }
    Ok(ty)
}

fn parse_kotlin_block(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    cur.expect(&TokKind::LBrace)?;
    let mut stmts = Vec::new();
    while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
        cur.skip_newlines();
        if matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            break;
        }
        stmts.extend(parse_kotlin_stmt(cur)?);
        cur.eat(&TokKind::Semi);
        cur.skip_newlines();
    }
    cur.expect(&TokKind::RBrace)?;
    Ok(stmts)
}

fn parse_kotlin_stmt(cur: &mut TokenCursor) -> CompilerResult<Vec<LangStmt>> {
    let loc = cur.loc();
    if cur.eat_kw("val") || cur.eat_kw("var") {
        let name = cur.expect_ident()?;
        let ty = if cur.eat(&TokKind::Colon) {
            Some(parse_kotlin_type(cur)?)
        } else {
            None
        };
        cur.expect(&TokKind::Eq)?;
        let init = parse_kotlin_expr(cur)?;
        return Ok(vec![LangStmt::Var { name, ty, init, loc }]);
    }
    if cur.eat_kw("return") {
        if matches!(cur.peek(), TokKind::Newline | TokKind::Semi | TokKind::RBrace | TokKind::Eof) {
            return Ok(vec![LangStmt::Return(None)]);
        }
        let e = parse_kotlin_expr(cur)?;
        return Ok(vec![LangStmt::Return(Some(e))]);
    }
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_kotlin_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        cur.skip_newlines();
        let then_body = if matches!(cur.peek(), TokKind::LBrace) {
            parse_kotlin_block(cur)?
        } else {
            parse_kotlin_stmt(cur)?
        };
        cur.skip_newlines();
        let else_body = if cur.eat_kw("else") {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::LBrace) {
                parse_kotlin_block(cur)?
            } else {
                parse_kotlin_stmt(cur)?
            }
        } else {
            Vec::new()
        };
        return Ok(vec![LangStmt::If { cond, then_body, else_body }]);
    }
    if cur.eat_kw("when") {
        cur.expect(&TokKind::LParen)?;
        let scrut = parse_kotlin_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        cur.skip_newlines();
        cur.expect(&TokKind::LBrace)?;
        let tmp = format!("__when_{}", loc.line);
        let mut branches = Vec::new();
        let mut else_body = Vec::new();
        while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
            cur.skip_newlines();
            if matches!(cur.peek(), TokKind::RBrace) {
                break;
            }
            if cur.eat_kw("else") {
                cur.expect(&TokKind::Arrow)?;
                cur.skip_newlines();
                else_body = if matches!(cur.peek(), TokKind::LBrace) {
                    parse_kotlin_block(cur)?
                } else {
                    parse_kotlin_stmt(cur)?
                };
            } else {
                let val = parse_kotlin_expr(cur)?;
                cur.expect(&TokKind::Arrow)?;
                cur.skip_newlines();
                let body = if matches!(cur.peek(), TokKind::LBrace) {
                    parse_kotlin_block(cur)?
                } else {
                    parse_kotlin_stmt(cur)?
                };
                branches.push((
                    LangExpr::Binary(
                        BinaryOp::Eq,
                        Box::new(LangExpr::Ident(tmp.clone(), loc.clone())),
                        Box::new(val),
                    ),
                    body,
                ));
            }
            cur.eat(&TokKind::Semi);
            cur.skip_newlines();
        }
        cur.expect(&TokKind::RBrace)?;
        let mut acc = else_body;
        for (c, b) in branches.into_iter().rev() {
            acc = vec![LangStmt::If { cond: c, then_body: b, else_body: acc }];
        }
        let mut out = vec![LangStmt::Var { name: tmp, ty: None, init: scrut, loc }];
        out.extend(acc);
        return Ok(out);
    }
    if cur.eat_kw("while") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_kotlin_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        cur.skip_newlines();
        let body = parse_kotlin_block(cur)?;
        return Ok(vec![LangStmt::While { cond, body }]);
    }
    if cur.eat_kw("for") {
        cur.expect(&TokKind::LParen)?;
        let var = cur.expect_ident()?;
        cur.eat_kw("in");
        let start = parse_kotlin_expr(cur)?;
        if cur.eat(&TokKind::DotDot) {
            let end = parse_kotlin_expr(cur)?;
            let step = if cur.eat_kw("step") {
                Some(parse_kotlin_expr(cur)?)
            } else {
                None
            };
            cur.expect(&TokKind::RParen)?;
            cur.skip_newlines();
            let body = parse_kotlin_block(cur)?;
            return Ok(vec![LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: true,
                step,
                body,
            }]);
        } else if cur.eat_kw("until") {
            let end = parse_kotlin_expr(cur)?;
            let step = if cur.eat_kw("step") {
                Some(parse_kotlin_expr(cur)?)
            } else {
                None
            };
            cur.expect(&TokKind::RParen)?;
            cur.skip_newlines();
            let body = parse_kotlin_block(cur)?;
            return Ok(vec![LangStmt::ForRange {
                var,
                start,
                end,
                inclusive: false,
                step,
                body,
            }]);
        } else {
            cur.expect(&TokKind::RParen)?;
            cur.skip_newlines();
            let body = parse_kotlin_block(cur)?;
            return Ok(vec![LangStmt::ForEach { var, iter: start, body }]);
        }
    }
    if cur.eat_kw("break") {
        return Ok(vec![LangStmt::Break]);
    }
    if cur.eat_kw("continue") {
        return Ok(vec![LangStmt::Continue]);
    }

    let expr = parse_kotlin_expr(cur)?;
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
        let value = parse_kotlin_expr(cur)?;
        let target = expr_to_assign_target(expr, loc.clone())?;
        return Ok(vec![LangStmt::Assign { target, op, value, loc }]);
    }

    Ok(vec![LangStmt::Expr(expr)])
}

fn parse_kotlin_expr(cur: &mut TokenCursor) -> CompilerResult<LangExpr> {
    if cur.eat_kw("if") {
        cur.expect(&TokKind::LParen)?;
        let cond = parse_kotlin_expr(cur)?;
        cur.expect(&TokKind::RParen)?;
        let t = parse_kotlin_expr(cur)?;
        cur.eat_kw("else");
        let e = parse_kotlin_expr(cur)?;
        return Ok(LangExpr::Ternary(Box::new(cond), Box::new(t), Box::new(e)));
    }
    let expr = parse_brace_expr(cur, false)?;
    Ok(rewrite_kotlin_expr(expr))
}

fn rewrite_kotlin_expr(expr: LangExpr) -> LangExpr {
    match expr {
        LangExpr::Call { callee, args, loc } => {
            let args: Vec<LangExpr> = args.into_iter().map(rewrite_kotlin_expr).collect();
            match callee.as_str() {
                "listOf" | "mutableListOf" | "arrayOf" | "intArrayOf" | "doubleArrayOf" => {
                    LangExpr::ArrayLit(args, None)
                }
                _ => LangExpr::Call { callee, args, loc },
            }
        }
        LangExpr::Field { object, field, loc: _ } if field == "size" => {
            LangExpr::Len(Box::new(rewrite_kotlin_expr(*object)))
        }
        LangExpr::Binary(op, l, r) => LangExpr::Binary(
            op,
            Box::new(rewrite_kotlin_expr(*l)),
            Box::new(rewrite_kotlin_expr(*r)),
        ),
        LangExpr::Unary(op, e) => LangExpr::Unary(op, Box::new(rewrite_kotlin_expr(*e))),
        LangExpr::Print { is_stderr, args } => LangExpr::Print {
            is_stderr,
            args: args.into_iter().map(rewrite_kotlin_expr).collect(),
        },
        LangExpr::MethodCall { object, method, args, loc } => LangExpr::MethodCall {
            object: Box::new(rewrite_kotlin_expr(*object)),
            method,
            args: args.into_iter().map(rewrite_kotlin_expr).collect(),
            loc,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_ir_to_wasm;

    #[test]
    fn compiles_kotlin_data_class_templates_ranges_and_when() {
        let src = r#"
data class Point(val x: Double, val y: Double) {
    fun norm(): Double = sqrt(x * x + y * y)
}

fun fib(n: Int): Int {
    if (n <= 1) return n
    return fib(n - 1) + fib(n - 2)
}

fun main() {
    var sum = 0
    for (i in 1..10) {
        sum += i
    }
    val pt = Point(3.0, 4.0)
    println("sum=$sum fib(10)=${fib(10)} norm=${pt.norm()}")
}
"#;
        let ir = compile_kotlin_source(src, "Main").expect("kotlin compile");
        let wasm = compile_ir_to_wasm(&ir).expect("wasm codegen");
        wasmparser::validate(&wasm).expect("valid wasm");
    }
}
