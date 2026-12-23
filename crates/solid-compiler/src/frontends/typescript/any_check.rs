use crate::error::{CompilerError, CompilerResult, SourceLoc};
use oxc_ast::ast::*;
use std::path::Path;

/// Recursively inspects a parsed TypeScript module and rejects any explicit `any` type
/// annotation, assertion, generic argument, interface field, or type alias.
pub fn reject_explicit_any(program: &Program<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    for stmt in &program.body {
        check_stmt(stmt, file, source)?;
    }
    Ok(())
}

fn err_any(file: &Path, source: &str, offset: u32, detail: &str) -> CompilerError {
    CompilerError::AnyNotSupported {
        loc: SourceLoc::from_offset(file, source, offset),
        detail: detail.to_string(),
    }
}

fn check_ts_type(ty: &TSType<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    match ty {
        TSType::TSAnyKeyword(kw) => Err(err_any(
            file,
            source,
            kw.span.start,
            "explicit 'any' type annotation is forbidden",
        )),
        TSType::TSArrayType(arr) => check_ts_type(&arr.element_type, file, source),
        TSType::TSUnionType(u) => {
            for t in &u.types {
                check_ts_type(t, file, source)?;
            }
            Ok(())
        }
        TSType::TSIntersectionType(i) => {
            for t in &i.types {
                check_ts_type(t, file, source)?;
            }
            Ok(())
        }
        TSType::TSParenthesizedType(p) => check_ts_type(&p.type_annotation, file, source),
        TSType::TSTypeReference(r) => {
            if let Some(args) = &r.type_arguments {
                for t in &args.params {
                    check_ts_type(t, file, source)?;
                }
            }
            Ok(())
        }
        TSType::TSTypeLiteral(lit) => {
            for m in &lit.members {
                check_ts_signature(m, file, source)?;
            }
            Ok(())
        }
        TSType::TSTupleType(tup) => {
            for el in &tup.element_types {
                match el {
                    TSTupleElement::TSOptionalType(opt) => {
                        check_ts_type(&opt.type_annotation, file, source)?;
                    }
                    TSTupleElement::TSRestType(rest) => {
                        check_ts_type(&rest.type_annotation, file, source)?;
                    }
                    other => {
                        if let Some(t) = other.as_ts_type() {
                            check_ts_type(t, file, source)?;
                        }
                    }
                }
            }
            Ok(())
        }
        TSType::TSNamedTupleMember(m) => match &m.element_type {
            TSTupleElement::TSOptionalType(opt) => {
                check_ts_type(&opt.type_annotation, file, source)
            }
            TSTupleElement::TSRestType(rest) => check_ts_type(&rest.type_annotation, file, source),
            other => {
                if let Some(t) = other.as_ts_type() {
                    check_ts_type(t, file, source)
                } else {
                    Ok(())
                }
            }
        },
        TSType::TSFunctionType(f) => {
            check_type_params(f.type_parameters.as_deref(), file, source)?;
            check_formal_params(&f.params, file, source)?;
            check_ts_type(&f.return_type.type_annotation, file, source)
        }
        TSType::TSConstructorType(c) => {
            check_type_params(c.type_parameters.as_deref(), file, source)?;
            check_formal_params(&c.params, file, source)?;
            check_ts_type(&c.return_type.type_annotation, file, source)
        }
        TSType::TSConditionalType(c) => {
            check_ts_type(&c.check_type, file, source)?;
            check_ts_type(&c.extends_type, file, source)?;
            check_ts_type(&c.true_type, file, source)?;
            check_ts_type(&c.false_type, file, source)
        }
        TSType::TSIndexedAccessType(ia) => {
            check_ts_type(&ia.object_type, file, source)?;
            check_ts_type(&ia.index_type, file, source)
        }
        TSType::TSTypeOperatorType(op) => check_ts_type(&op.type_annotation, file, source),
        TSType::TSMappedType(m) => {
            check_ts_type(&m.constraint, file, source)?;
            if let Some(nt) = &m.name_type {
                check_ts_type(nt, file, source)?;
            }
            if let Some(ta) = &m.type_annotation {
                check_ts_type(ta, file, source)?;
            }
            Ok(())
        }
        TSType::TSTemplateLiteralType(tl) => {
            for t in &tl.types {
                check_ts_type(t, file, source)?;
            }
            Ok(())
        }
        TSType::TSTypePredicate(p) => {
            if let Some(ta) = &p.type_annotation {
                check_ts_type(&ta.type_annotation, file, source)?;
            }
            Ok(())
        }
        TSType::TSImportType(im) => {
            if let Some(args) = &im.type_arguments {
                for t in &args.params {
                    check_ts_type(t, file, source)?;
                }
            }
            Ok(())
        }
        TSType::JSDocNullableType(n) => check_ts_type(&n.type_annotation, file, source),
        TSType::JSDocNonNullableType(n) => check_ts_type(&n.type_annotation, file, source),
        _ => Ok(()),
    }
}

fn check_ts_signature(sig: &TSSignature<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    match sig {
        TSSignature::TSPropertySignature(p) => {
            if let Some(ta) = &p.type_annotation {
                check_ts_type(&ta.type_annotation, file, source)?;
            }
            Ok(())
        }
        TSSignature::TSMethodSignature(m) => {
            check_type_params(m.type_parameters.as_deref(), file, source)?;
            check_formal_params(&m.params, file, source)?;
            if let Some(rt) = &m.return_type {
                check_ts_type(&rt.type_annotation, file, source)?;
            }
            Ok(())
        }
        TSSignature::TSCallSignatureDeclaration(c) => {
            check_type_params(c.type_parameters.as_deref(), file, source)?;
            check_formal_params(&c.params, file, source)?;
            if let Some(rt) = &c.return_type {
                check_ts_type(&rt.type_annotation, file, source)?;
            }
            Ok(())
        }
        TSSignature::TSConstructSignatureDeclaration(c) => {
            check_type_params(c.type_parameters.as_deref(), file, source)?;
            check_formal_params(&c.params, file, source)?;
            if let Some(rt) = &c.return_type {
                check_ts_type(&rt.type_annotation, file, source)?;
            }
            Ok(())
        }
        TSSignature::TSIndexSignature(idx) => {
            check_ts_type(&idx.parameter.type_annotation.type_annotation, file, source)?;
            check_ts_type(&idx.type_annotation.type_annotation, file, source)
        }
    }
}

fn check_type_params(
    tp: Option<&TSTypeParameterDeclaration<'_>>,
    file: &Path,
    source: &str,
) -> CompilerResult<()> {
    if let Some(tp) = tp {
        for p in &tp.params {
            if let Some(c) = &p.constraint {
                check_ts_type(c, file, source)?;
            }
            if let Some(d) = &p.default {
                check_ts_type(d, file, source)?;
            }
        }
    }
    Ok(())
}

fn check_formal_params(
    params: &FormalParameters<'_>,
    file: &Path,
    source: &str,
) -> CompilerResult<()> {
    for p in &params.items {
        if let Some(ta) = &p.type_annotation {
            check_ts_type(&ta.type_annotation, file, source)?;
        }
        if let Some(init) = &p.initializer {
            check_expr(init, file, source)?;
        }
    }
    if let Some(rest) = &params.rest {
        if let Some(ta) = &rest.type_annotation {
            check_ts_type(&ta.type_annotation, file, source)?;
        }
    }
    Ok(())
}

fn check_stmt(stmt: &Statement<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    match stmt {
        Statement::BlockStatement(b) => {
            for s in &b.body {
                check_stmt(s, file, source)?;
            }
            Ok(())
        }
        Statement::VariableDeclaration(v) => check_var_decl(v, file, source),
        Statement::FunctionDeclaration(f) => check_function(f, file, source),
        Statement::ClassDeclaration(c) => check_class(c, file, source),
        Statement::TSTypeAliasDeclaration(a) => {
            check_type_params(a.type_parameters.as_deref(), file, source)?;
            check_ts_type(&a.type_annotation, file, source)
        }
        Statement::TSInterfaceDeclaration(i) => {
            check_type_params(i.type_parameters.as_deref(), file, source)?;
            for ext in &i.extends {
                if let Some(args) = &ext.type_arguments {
                    for t in &args.params {
                        check_ts_type(t, file, source)?;
                    }
                }
            }
            for sig in &i.body.body {
                check_ts_signature(sig, file, source)?;
            }
            Ok(())
        }
        Statement::ExpressionStatement(e) => check_expr(&e.expression, file, source),
        Statement::ReturnStatement(r) => {
            if let Some(arg) = &r.argument {
                check_expr(arg, file, source)?;
            }
            Ok(())
        }
        Statement::IfStatement(i) => {
            check_expr(&i.test, file, source)?;
            check_stmt(&i.consequent, file, source)?;
            if let Some(alt) = &i.alternate {
                check_stmt(alt, file, source)?;
            }
            Ok(())
        }
        Statement::WhileStatement(w) => {
            check_expr(&w.test, file, source)?;
            check_stmt(&w.body, file, source)
        }
        Statement::DoWhileStatement(w) => {
            check_stmt(&w.body, file, source)?;
            check_expr(&w.test, file, source)
        }
        Statement::ForStatement(f) => {
            if let Some(init) = &f.init {
                match init {
                    ForStatementInit::VariableDeclaration(v) => check_var_decl(v, file, source)?,
                    other => {
                        if let Some(e) = other.as_expression() {
                            check_expr(e, file, source)?;
                        }
                    }
                }
            }
            if let Some(t) = &f.test {
                check_expr(t, file, source)?;
            }
            if let Some(u) = &f.update {
                check_expr(u, file, source)?;
            }
            check_stmt(&f.body, file, source)
        }
        Statement::ForOfStatement(f) => {
            if let ForStatementLeft::VariableDeclaration(v) = &f.left {
                check_var_decl(v, file, source)?;
            }
            check_expr(&f.right, file, source)?;
            check_stmt(&f.body, file, source)
        }
        Statement::ForInStatement(f) => {
            if let ForStatementLeft::VariableDeclaration(v) = &f.left {
                check_var_decl(v, file, source)?;
            }
            check_expr(&f.right, file, source)?;
            check_stmt(&f.body, file, source)
        }
        Statement::SwitchStatement(s) => {
            check_expr(&s.discriminant, file, source)?;
            for case in &s.cases {
                if let Some(t) = &case.test {
                    check_expr(t, file, source)?;
                }
                for st in &case.consequent {
                    check_stmt(st, file, source)?;
                }
            }
            Ok(())
        }
        Statement::LabeledStatement(l) => check_stmt(&l.body, file, source),
        Statement::ThrowStatement(t) => check_expr(&t.argument, file, source),
        Statement::TryStatement(t) => {
            for s in &t.block.body {
                check_stmt(s, file, source)?;
            }
            if let Some(h) = &t.handler {
                if let Some(param) = &h.param {
                    if let Some(ta) = &param.type_annotation {
                        check_ts_type(&ta.type_annotation, file, source)?;
                    }
                }
                for s in &h.body.body {
                    check_stmt(s, file, source)?;
                }
            }
            if let Some(f) = &t.finalizer {
                for s in &f.body {
                    check_stmt(s, file, source)?;
                }
            }
            Ok(())
        }
        Statement::ExportDeclaration(e) => check_decl(&e.declaration, file, source),
        Statement::ExportDefaultDeclaration(e) => match &e.declaration {
            ExportDefaultDeclarationKind::FunctionDeclaration(f) => check_function(f, file, source),
            ExportDefaultDeclarationKind::ClassDeclaration(c) => check_class(c, file, source),
            ExportDefaultDeclarationKind::TSInterfaceDeclaration(i) => {
                check_type_params(i.type_parameters.as_deref(), file, source)?;
                for sig in &i.body.body {
                    check_ts_signature(sig, file, source)?;
                }
                Ok(())
            }
            other => {
                if let Some(expr) = other.as_expression() {
                    check_expr(expr, file, source)?;
                }
                Ok(())
            }
        },
        _ => Ok(()),
    }
}

fn check_decl(decl: &Declaration<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    match decl {
        Declaration::VariableDeclaration(v) => check_var_decl(v, file, source),
        Declaration::FunctionDeclaration(f) => check_function(f, file, source),
        Declaration::ClassDeclaration(c) => check_class(c, file, source),
        Declaration::TSTypeAliasDeclaration(a) => {
            check_type_params(a.type_parameters.as_deref(), file, source)?;
            check_ts_type(&a.type_annotation, file, source)
        }
        Declaration::TSInterfaceDeclaration(i) => {
            check_type_params(i.type_parameters.as_deref(), file, source)?;
            for ext in &i.extends {
                if let Some(args) = &ext.type_arguments {
                    for t in &args.params {
                        check_ts_type(t, file, source)?;
                    }
                }
            }
            for sig in &i.body.body {
                check_ts_signature(sig, file, source)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_var_decl(v: &VariableDeclaration<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    for d in &v.declarations {
        if let Some(ta) = &d.type_annotation {
            check_ts_type(&ta.type_annotation, file, source)?;
        }
        if let Some(init) = &d.init {
            check_expr(init, file, source)?;
        }
    }
    Ok(())
}

fn check_function(f: &Function<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    check_type_params(f.type_parameters.as_deref(), file, source)?;
    check_formal_params(&f.params, file, source)?;
    if let Some(rt) = &f.return_type {
        check_ts_type(&rt.type_annotation, file, source)?;
    }
    if let Some(body) = &f.body {
        for s in &body.statements {
            check_stmt(s, file, source)?;
        }
    }
    Ok(())
}

fn check_class(c: &Class<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    check_type_params(c.type_parameters.as_deref(), file, source)?;
    if let Some(h) = &c.heritage {
        if let Some(args) = &h.type_arguments {
            for t in &args.params {
                check_ts_type(t, file, source)?;
            }
        }
    }
    for imp in &c.implements {
        if let Some(args) = &imp.type_arguments {
            for t in &args.params {
                check_ts_type(t, file, source)?;
            }
        }
    }
    for el in &c.body.body {
        match el {
            ClassElement::PropertyDefinition(p) => {
                if let Some(ta) = &p.type_annotation {
                    check_ts_type(&ta.type_annotation, file, source)?;
                }
                if let Some(v) = &p.value {
                    check_expr(v, file, source)?;
                }
            }
            ClassElement::MethodDefinition(m) => check_function(&m.value, file, source)?,
            ClassElement::AccessorProperty(a) => {
                if let Some(ta) = &a.type_annotation {
                    check_ts_type(&ta.type_annotation, file, source)?;
                }
                if let Some(v) = &a.value {
                    check_expr(v, file, source)?;
                }
            }
            ClassElement::StaticBlock(sb) => {
                for s in &sb.body {
                    check_stmt(s, file, source)?;
                }
            }
            ClassElement::TSIndexSignature(idx) => {
                check_ts_type(&idx.parameter.type_annotation.type_annotation, file, source)?;
                check_ts_type(&idx.type_annotation.type_annotation, file, source)?;
            }
        }
    }
    Ok(())
}

fn check_expr(expr: &Expression<'_>, file: &Path, source: &str) -> CompilerResult<()> {
    match expr {
        Expression::TSAsExpression(a) => {
            check_ts_type(&a.type_annotation, file, source)?;
            check_expr(&a.expression, file, source)
        }
        Expression::TSTypeAssertion(a) => {
            check_ts_type(&a.type_annotation, file, source)?;
            check_expr(&a.expression, file, source)
        }
        Expression::TSSatisfiesExpression(a) => {
            check_ts_type(&a.type_annotation, file, source)?;
            check_expr(&a.expression, file, source)
        }
        Expression::TSNonNullExpression(a) => check_expr(&a.expression, file, source),
        Expression::TSInstantiationExpression(a) => {
            for t in &a.type_arguments.params {
                check_ts_type(t, file, source)?;
            }
            check_expr(&a.expression, file, source)
        }
        Expression::ArrowFunctionExpression(af) => {
            check_type_params(af.type_parameters.as_deref(), file, source)?;
            check_formal_params(&af.params, file, source)?;
            if let Some(rt) = &af.return_type {
                check_ts_type(&rt.type_annotation, file, source)?;
            }
            match &af.body {
                ArrowFunctionBody::FunctionBody(b) => {
                    for s in &b.statements {
                        check_stmt(s, file, source)?;
                    }
                    Ok(())
                }
                other => {
                    if let Some(e) = other.as_expression() {
                        check_expr(e, file, source)?;
                    }
                    Ok(())
                }
            }
        }
        Expression::FunctionExpression(f) => check_function(f, file, source),
        Expression::ClassExpression(c) => check_class(c, file, source),
        Expression::CallExpression(c) => {
            if let Some(ta) = &c.type_arguments {
                for t in &ta.params {
                    check_ts_type(t, file, source)?;
                }
            }
            check_expr(&c.callee, file, source)?;
            for arg in &c.arguments {
                if let Some(e) = arg.as_expression() {
                    check_expr(e, file, source)?;
                } else if let Argument::SpreadElement(sp) = arg {
                    check_expr(&sp.argument, file, source)?;
                }
            }
            Ok(())
        }
        Expression::NewExpression(n) => {
            if let Some(ta) = &n.type_arguments {
                for t in &ta.params {
                    check_ts_type(t, file, source)?;
                }
            }
            check_expr(&n.callee, file, source)?;
            for arg in &n.arguments {
                if let Some(e) = arg.as_expression() {
                    check_expr(e, file, source)?;
                }
            }
            Ok(())
        }
        Expression::BinaryExpression(b) => {
            check_expr(&b.left, file, source)?;
            check_expr(&b.right, file, source)
        }
        Expression::LogicalExpression(l) => {
            check_expr(&l.left, file, source)?;
            check_expr(&l.right, file, source)
        }
        Expression::UnaryExpression(u) => check_expr(&u.argument, file, source),
        Expression::ConditionalExpression(c) => {
            check_expr(&c.test, file, source)?;
            check_expr(&c.consequent, file, source)?;
            check_expr(&c.alternate, file, source)
        }
        Expression::AssignmentExpression(a) => check_expr(&a.right, file, source),
        Expression::SequenceExpression(s) => {
            for e in &s.expressions {
                check_expr(e, file, source)?;
            }
            Ok(())
        }
        Expression::ParenthesizedExpression(p) => check_expr(&p.expression, file, source),
        Expression::ArrayExpression(a) => {
            for el in &a.elements {
                match el {
                    ArrayExpressionElement::SpreadElement(sp) => {
                        check_expr(&sp.argument, file, source)?
                    }
                    other => {
                        if let Some(e) = other.as_expression() {
                            check_expr(e, file, source)?;
                        }
                    }
                }
            }
            Ok(())
        }
        Expression::ObjectExpression(o) => {
            for prop in &o.properties {
                match prop {
                    ObjectPropertyKind::ObjectProperty(p) => check_expr(&p.value, file, source)?,
                    ObjectPropertyKind::MethodProperty(m) => {
                        check_function(&m.value, file, source)?;
                    }
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        check_expr(&sp.argument, file, source)?
                    }
                }
            }
            Ok(())
        }
        Expression::TemplateLiteral(t) => {
            for e in &t.expressions {
                check_expr(e, file, source)?;
            }
            Ok(())
        }
        Expression::StaticMemberExpression(m) => check_expr(&m.object, file, source),
        Expression::ComputedMemberExpression(m) => {
            check_expr(&m.object, file, source)?;
            check_expr(&m.expression, file, source)
        }
        Expression::ChainExpression(c) => match &c.expression {
            ChainElement::CallExpression(call) => {
                check_expr(&call.callee, file, source)?;
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        check_expr(e, file, source)?;
                    }
                }
                Ok(())
            }
            ChainElement::StaticMemberExpression(m) => check_expr(&m.object, file, source),
            ChainElement::ComputedMemberExpression(m) => {
                check_expr(&m.object, file, source)?;
                check_expr(&m.expression, file, source)
            }
            _ => Ok(()),
        },
        Expression::AwaitExpression(a) => check_expr(&a.argument, file, source),
        _ => Ok(()),
    }
}
