//! Shared language-neutral high-level AST (`LangModule`) and lowering pass to canonical `IrProgram`.
//!
//! Each Solid-focused language frontend (`rust`, `go`, `c`, `cpp`, `swift`, `java`, `python`, `cs`, `vb`)
//! handles its own modern packaging standard (`Cargo.toml`, `go.mod`, `CMakeLists.txt`, `Package.swift`,
//! Gradle `build.gradle.kts`, `pyproject.toml`, `.csproj`, `.vbproj`), module/import resolution,
//! and idiomatic syntax parsing, producing a `LangModule` lowered cleanly into `IrProgram`.

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontends::ir_builder::{default_ir_value, IrBuilder};
use crate::ir::*;
use crate::types::{FnParam, FnSig, IrType};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct LangModule {
    pub structs: Vec<LangStruct>,
    pub globals: Vec<LangGlobal>,
    pub functions: Vec<LangFunc>,
    pub top_level_stmts: Vec<LangStmt>,
}

impl LangModule {
    pub fn new() -> Self {
        Self {
            structs: Vec::new(),
            globals: Vec::new(),
            functions: Vec::new(),
            top_level_stmts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LangStruct {
    pub name: String,
    pub fields: Vec<(String, LangType)>,
    pub methods: Vec<LangFunc>,
    pub constructor: Option<LangFunc>,
}

#[derive(Debug, Clone)]
pub struct LangGlobal {
    pub name: String,
    pub ty: Option<LangType>,
    pub mutable: bool,
    pub init: LangExpr,
}

#[derive(Debug, Clone)]
pub struct LangFunc {
    pub name: String,
    pub receiver: Option<(String, String)>, // (param_name, struct_name)
    pub params: Vec<(String, LangType)>,
    pub ret: LangType,
    pub body: Vec<LangStmt>,
    pub exported: bool,
    pub loc: SourceLoc,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LangType {
    F64,
    I64,
    I32,
    Bool,
    Str,
    Void,
    Array(Box<LangType>),
    Tuple(Vec<LangType>),
    Named(String),
    Inferred,
}

#[derive(Debug, Clone)]
pub enum LangStmt {
    Var {
        name: String,
        ty: Option<LangType>,
        init: LangExpr,
        loc: SourceLoc,
    },
    Assign {
        target: LangAssignTarget,
        op: Option<BinaryOp>,
        value: LangExpr,
        loc: SourceLoc,
    },
    Expr(LangExpr),
    Return(Option<LangExpr>),
    If {
        cond: LangExpr,
        then_body: Vec<LangStmt>,
        else_body: Vec<LangStmt>,
    },
    While {
        cond: LangExpr,
        body: Vec<LangStmt>,
    },
    ForRange {
        var: String,
        start: LangExpr,
        end: LangExpr,
        inclusive: bool,
        step: Option<LangExpr>,
        body: Vec<LangStmt>,
    },
    ForC {
        init: Option<Box<LangStmt>>,
        cond: Option<LangExpr>,
        update: Option<Box<LangStmt>>,
        body: Vec<LangStmt>,
    },
    ForEach {
        var: String,
        iter: LangExpr,
        body: Vec<LangStmt>,
    },
    Seq(Vec<LangStmt>),
    Scoped(Vec<LangStmt>),
    Break,
    Continue,
}

#[derive(Debug, Clone)]
pub enum LangAssignTarget {
    Var(String),
    Field(LangExpr, String),
    Index(LangExpr, LangExpr),
}

#[derive(Debug, Clone)]
pub enum LangExpr {
    Num(f64),
    Int64(i64),
    Int32(i32),
    Bool(bool),
    Str(String),
    Null,
    Ident(String, SourceLoc),
    Unary(UnaryOp, Box<LangExpr>),
    Binary(BinaryOp, Box<LangExpr>, Box<LangExpr>),
    Logical(LogicalOp, Box<LangExpr>, Box<LangExpr>),
    Ternary(Box<LangExpr>, Box<LangExpr>, Box<LangExpr>),
    Call {
        callee: String,
        args: Vec<LangExpr>,
        loc: SourceLoc,
    },
    MethodCall {
        object: Box<LangExpr>,
        method: String,
        args: Vec<LangExpr>,
        loc: SourceLoc,
    },
    Field {
        object: Box<LangExpr>,
        field: String,
        loc: SourceLoc,
    },
    Index {
        object: Box<LangExpr>,
        index: Box<LangExpr>,
        loc: SourceLoc,
    },
    ArrayLit(Vec<LangExpr>, Option<LangType>),
    TupleLit(Vec<LangExpr>),
    StructLit {
        name: String,
        fields: Vec<(String, LangExpr)>,
        loc: SourceLoc,
    },
    NewClass {
        name: String,
        args: Vec<LangExpr>,
        loc: SourceLoc,
    },
    Print {
        is_stderr: bool,
        args: Vec<LangExpr>,
    },
    FormatStr {
        template: String,
        args: Vec<LangExpr>,
    },
    Cast(Box<LangExpr>, LangType),
    Len(Box<LangExpr>),
    MathUnary(MathUnaryOp, Box<LangExpr>),
    MathBinary(MathBinaryOp, Box<LangExpr>, Box<LangExpr>),
    ToString(Box<LangExpr>),
}

/// Lowers a `LangModule` produced by any Solid language frontend into the canonical `IrProgram`.
pub fn lower_lang_module(module: LangModule) -> CompilerResult<IrProgram> {
    let mut b = IrBuilder::new();
    let mut struct_name_to_id: HashMap<String, usize> = HashMap::new();

    // Pass 1: Pre-register all struct/class names so self/cross references resolve cleanly
    for s in &module.structs {
        let cid = b.struct_by_id.len();
        struct_name_to_id.insert(s.name.clone(), cid);
        b.struct_by_id.push(s.name.clone());
    }

    // Pass 2: Register struct layouts
    for s in &module.structs {
        let cid = struct_name_to_id[&s.name];
        let mut fields = Vec::new();
        let mut offset = 4u32;
        for (fname, flt) in &s.fields {
            let fty = resolve_lang_type(flt, &struct_name_to_id);
            let (sz, al) = fty.mem_size_align();
            offset = crate::types::align_up(offset, al);
            fields.push((fname.clone(), fty, offset));
            offset += sz;
        }
        let total_size = crate::types::align_up(offset.max(8), 8);
        b.structs.insert(
            s.name.clone(),
            crate::frontends::ir_builder::StructDef {
                name: s.name.clone(),
                class_id: cid,
                fields,
                total_size,
                methods: HashMap::new(),
                constructor: None,
            },
        );
    }

    // Pass 3: Declare all struct constructors, struct methods, and free/receiver functions
    let mut ctor_fids: Vec<(String, usize, LangFunc)> = Vec::new();
    let mut method_fids: Vec<(String, usize, LangFunc)> = Vec::new();

    for s in &module.structs {
        let cid = struct_name_to_id[&s.name];
        if let Some(ctor) = &s.constructor {
            let mut params = vec![("this".to_string(), IrType::Class(cid))];
            for (pn, pt) in &ctor.params {
                params.push((pn.clone(), resolve_lang_type(pt, &struct_name_to_id)));
            }
            let fid = b.declare_function(format!("{}::new", s.name), params, IrType::Void, false);
            b.structs.get_mut(&s.name).unwrap().constructor = Some(fid);
            ctor_fids.push((s.name.clone(), fid, ctor.clone()));
        }
        for m in &s.methods {
            let self_name = m
                .receiver
                .as_ref()
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| "this".to_string());
            let mut params = vec![(self_name, IrType::Class(cid))];
            let mut sig_params = Vec::new();
            for (pn, pt) in &m.params {
                let ir_t = resolve_lang_type(pt, &struct_name_to_id);
                params.push((pn.clone(), ir_t.clone()));
                sig_params.push(FnParam {
                    name: pn.clone(),
                    ty: ir_t,
                    optional: false,
                });
            }
            let ret = resolve_lang_type(&m.ret, &struct_name_to_id);
            let fid = b.declare_function(
                format!("{}.{}", s.name, m.name),
                params,
                ret.clone(),
                false,
            );
            b.structs.get_mut(&s.name).unwrap().methods.insert(
                m.name.clone(),
                (
                    fid,
                    FnSig {
                        params: sig_params,
                        ret: Box::new(ret),
                    },
                ),
            );
            method_fids.push((s.name.clone(), fid, m.clone()));
        }
    }

    let mut fn_entries: Vec<(usize, LangFunc)> = Vec::new();
    for f in &module.functions {
        if let Some((ref recv_name, ref struct_name)) = f.receiver {
            if let Some(&cid) = struct_name_to_id.get(struct_name) {
                let mut params = vec![(recv_name.clone(), IrType::Class(cid))];
                let mut sig_params = Vec::new();
                for (pn, pt) in &f.params {
                    let ir_t = resolve_lang_type(pt, &struct_name_to_id);
                    params.push((pn.clone(), ir_t.clone()));
                    sig_params.push(FnParam {
                        name: pn.clone(),
                        ty: ir_t,
                        optional: false,
                    });
                }
                let ret = resolve_lang_type(&f.ret, &struct_name_to_id);
                let fid = b.declare_function(
                    format!("{struct_name}.{}", f.name),
                    params,
                    ret.clone(),
                    false,
                );
                if let Some(sdef) = b.structs.get_mut(struct_name) {
                    sdef.methods.insert(
                        f.name.clone(),
                        (
                            fid,
                            FnSig {
                                params: sig_params,
                                ret: Box::new(ret),
                            },
                        ),
                    );
                }
                method_fids.push((struct_name.clone(), fid, f.clone()));
                continue;
            }
        }
        let params: Vec<(String, IrType)> = f
            .params
            .iter()
            .map(|(n, t)| (n.clone(), resolve_lang_type(t, &struct_name_to_id)))
            .collect();
        let ret = resolve_lang_type(&f.ret, &struct_name_to_id);
        let fid = b.declare_function(f.name.clone(), params, ret, f.exported);
        if (f.name == "main" || f.name == "Main") && b.functions[fid].params.is_empty() {
            b.main_func = Some(fid);
        }
        fn_entries.push((fid, f.clone()));
    }

    // Pass 4: Lower globals & top-level statements
    for g in &module.globals {
        let init = lower_expr(&mut b, &g.init, &struct_name_to_id)?;
        let ty = g
            .ty
            .as_ref()
            .map(|t| resolve_lang_type(t, &struct_name_to_id))
            .filter(|t| !matches!(t, IrType::Void))
            .unwrap_or_else(|| init.ty.widen());
        let val = b.coerce_numeric(init, &ty);
        let gid = b.declare_global(g.name.clone(), ty.clone(), g.mutable);
        b.init_stmts.push(IrStmt::SetGlobal {
            global: gid,
            ty,
            value: val,
        });
    }
    for stmt in &module.top_level_stmts {
        let lowered = lower_stmt(&mut b, stmt, &struct_name_to_id)?;
        b.init_stmts.extend(lowered);
    }

    // Pass 5: Lower constructors, methods, and free functions
    for (_sname, fid, ctor) in ctor_fids {
        b.begin_fn(fid);
        let mut body = Vec::new();
        for s in &ctor.body {
            body.extend(lower_stmt(&mut b, s, &struct_name_to_id)?);
        }
        b.end_fn(fid, body);
    }
    for (_sname, fid, m) in method_fids {
        b.begin_fn(fid);
        let mut body = Vec::new();
        for s in &m.body {
            body.extend(lower_stmt(&mut b, s, &struct_name_to_id)?);
        }
        b.end_fn(fid, body);
    }
    for (fid, f) in fn_entries {
        b.begin_fn(fid);
        let mut body = Vec::new();
        for s in &f.body {
            body.extend(lower_stmt(&mut b, s, &struct_name_to_id)?);
        }
        b.end_fn(fid, body);
    }

    Ok(b.finish())
}

fn resolve_lang_type(lt: &LangType, structs: &HashMap<String, usize>) -> IrType {
    match lt {
        LangType::F64 => IrType::Number,
        LangType::I64 => IrType::BigInt,
        LangType::I32 => IrType::Int32,
        LangType::Bool => IrType::Boolean,
        LangType::Str => IrType::String,
        LangType::Void | LangType::Inferred => IrType::Void,
        LangType::Array(inner) => IrType::Array(Box::new(resolve_lang_type(inner, structs))),
        LangType::Tuple(els) => {
            IrType::Tuple(els.iter().map(|e| resolve_lang_type(e, structs)).collect())
        }
        LangType::Named(name) => {
            if let Some(&cid) = structs.get(name) {
                IrType::Class(cid)
            } else {
                IrType::Number
            }
        }
    }
}

fn lower_stmt(
    b: &mut IrBuilder,
    stmt: &LangStmt,
    structs: &HashMap<String, usize>,
) -> CompilerResult<Vec<IrStmt>> {
    match stmt {
        LangStmt::Var {
            name, ty, init, ..
        } => {
            let mut val = lower_expr(b, init, structs)?;
            let var_ty = match ty {
                Some(lt) if *lt != LangType::Inferred => {
                    let t = resolve_lang_type(lt, structs);
                    if let IrType::Class(cid) = t {
                        if !matches!(val.ty, IrType::Class(_)) {
                            if let Some(sname) = structs
                                .iter()
                                .find(|(_, &id)| id == cid)
                                .map(|(n, _)| n.clone())
                            {
                                if let Some(lit) = b.build_struct_lit(&sname, vec![]) {
                                    val = lit;
                                }
                            }
                        }
                    } else {
                        val = b.coerce_numeric(val, &t);
                    }
                    t
                }
                _ => val.ty.widen(),
            };
            let loc = b.alloc_local(name, var_ty.clone());
            Ok(vec![IrStmt::Let {
                local: loc,
                ty: var_ty,
                init: val,
            }])
        }
        LangStmt::Assign {
            target,
            op,
            value,
            loc,
        } => {
            let rhs = lower_expr(b, value, structs)?;
            match target {
                LangAssignTarget::Var(name) => {
                    if let Some((idx, vty)) = b.lookup_local(name) {
                        let new_val = if let Some(bop) = op {
                            let cur = IrExpr::new(vty.clone(), IrExprKind::LocalGet(idx));
                            let bin = b.make_binary(*bop, cur, rhs);
                            b.coerce_numeric(bin, &vty)
                        } else {
                            b.coerce_numeric(rhs, &vty)
                        };
                        return Ok(vec![IrStmt::Expr(IrExpr::new(
                            vty,
                            IrExprKind::LocalSet(idx, Box::new(new_val)),
                        ))]);
                    }
                    if let Some(&(gid, ref gty)) = b.global_map.get(name) {
                        let gty = gty.clone();
                        let new_val = if let Some(bop) = op {
                            let cur = IrExpr::new(gty.clone(), IrExprKind::GlobalGet(gid));
                            let bin = b.make_binary(*bop, cur, rhs);
                            b.coerce_numeric(bin, &gty)
                        } else {
                            b.coerce_numeric(rhs, &gty)
                        };
                        return Ok(vec![IrStmt::SetGlobal {
                            global: gid,
                            ty: gty,
                            value: new_val,
                        }]);
                    }
                    // Implicit variable creation (Python / VB style assignment to new local)
                    let vty = rhs.ty.widen();
                    let idx = b.alloc_local(name, vty.clone());
                    Ok(vec![IrStmt::Let {
                        local: idx,
                        ty: vty,
                        init: rhs,
                    }])
                }
                LangAssignTarget::Field(obj_e, fname) => {
                    let obj = lower_expr(b, obj_e, structs)?;
                    let IrType::Class(cid) = obj.ty else {
                        return Err(CompilerError::Type {
                            loc: loc.clone(),
                            message: format!("cannot assign field '{fname}' on non-struct"),
                        });
                    };
                    let Some((foff, fty)) = b.lookup_struct_field(cid, fname) else {
                        return Err(CompilerError::Type {
                            loc: loc.clone(),
                            message: format!("field '{fname}' not found"),
                        });
                    };
                    let new_val = if let Some(bop) = op {
                        let cur = IrExpr::new(
                            fty.clone(),
                            IrExprKind::FieldGet {
                                object: Box::new(obj.clone()),
                                offset: foff,
                            },
                        );
                        let bin = b.make_binary(*bop, cur, rhs);
                        b.coerce_numeric(bin, &fty)
                    } else {
                        b.coerce_numeric(rhs, &fty)
                    };
                    Ok(vec![IrStmt::Expr(IrExpr::new(
                        fty,
                        IrExprKind::FieldSet {
                            object: Box::new(obj),
                            offset: foff,
                            value: Box::new(new_val),
                        },
                    ))])
                }
                LangAssignTarget::Index(arr_e, idx_e) => {
                    let arr = lower_expr(b, arr_e, structs)?;
                    let idx = lower_expr(b, idx_e, structs)?;
                    let IrType::Array(et) = arr.ty.clone() else {
                        return Err(CompilerError::Type {
                            loc: loc.clone(),
                            message: "indexed assignment expects array/slice/list".into(),
                        });
                    };
                    let new_val = if let Some(bop) = op {
                        let cur = IrExpr::new(
                            (*et).clone(),
                            IrExprKind::ArrayGet {
                                array: Box::new(arr.clone()),
                                index: Box::new(idx.clone()),
                                elem_ty: (*et).clone(),
                            },
                        );
                        let bin = b.make_binary(*bop, cur, rhs);
                        b.coerce_numeric(bin, &et)
                    } else {
                        b.coerce_numeric(rhs, &et)
                    };
                    Ok(vec![IrStmt::Expr(IrExpr::new(
                        (*et).clone(),
                        IrExprKind::ArraySet {
                            array: Box::new(arr),
                            index: Box::new(idx),
                            value: Box::new(new_val),
                            elem_ty: *et,
                        },
                    ))])
                }
            }
        }
        LangStmt::Expr(e) => Ok(vec![IrStmt::Expr(lower_expr(b, e, structs)?)]),
        LangStmt::Return(opt) => {
            if let Some(e) = opt {
                let lowered = lower_expr(b, e, structs)?;
                let coerced = b.coerce_numeric(lowered, &b.cur_ret_ty);
                Ok(vec![IrStmt::Return(Some(coerced))])
            } else {
                Ok(vec![IrStmt::Return(None)])
            }
        }
        LangStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            let c = lower_expr(b, cond, structs)?;
            b.push_scope();
            let mut tb = Vec::new();
            for s in then_body {
                tb.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();
            b.push_scope();
            let mut eb = Vec::new();
            for s in else_body {
                eb.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();
            Ok(vec![IrStmt::If {
                cond: c,
                then_body: tb,
                else_body: eb,
            }])
        }
        LangStmt::While { cond, body } => {
            let c = lower_expr(b, cond, structs)?;
            b.push_scope();
            let mut bd = Vec::new();
            for s in body {
                bd.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();
            Ok(vec![IrStmt::While {
                label: None,
                cond: c,
                body: bd,
            }])
        }
        LangStmt::ForRange {
            var,
            start,
            end,
            inclusive,
            step,
            body,
        } => {
            let st = lower_expr(b, start, structs)?;
            let en = lower_expr(b, end, structs)?;
            let ty = if st.ty == IrType::Number || en.ty == IrType::Number {
                IrType::Number
            } else {
                st.ty.widen()
            };
            let st_c = b.coerce_numeric(st, &ty);
            let en_c = b.coerce_numeric(en, &ty);
            let step_e = match step {
                Some(sp) => {
                    let e = lower_expr(b, sp, structs)?;
                    b.coerce_numeric(e, &ty)
                }
                None => match ty {
                    IrType::BigInt => IrExpr::new(IrType::BigInt, IrExprKind::BigInt(1)),
                    IrType::Int32 => IrExpr::new(IrType::Int32, IrExprKind::Int32(1)),
                    _ => IrExpr::new(IrType::Number, IrExprKind::Number(1.0)),
                },
            };

            b.push_scope();
            let vloc = b.alloc_local(var, ty.clone());
            let end_loc = b.alloc_local("__end", ty.clone());
            let mut bd = Vec::new();
            for s in body {
                bd.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();

            let cmp_op = if *inclusive { BinaryOp::Le } else { BinaryOp::Lt };
            Ok(vec![IrStmt::For {
                label: None,
                init: Some(Box::new(IrStmt::Block(vec![
                    IrStmt::Let {
                        local: vloc,
                        ty: ty.clone(),
                        init: st_c,
                    },
                    IrStmt::Let {
                        local: end_loc,
                        ty: ty.clone(),
                        init: en_c,
                    },
                ]))),
                cond: Some(IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: cmp_op,
                        left: Box::new(IrExpr::new(ty.clone(), IrExprKind::LocalGet(vloc))),
                        right: Box::new(IrExpr::new(ty.clone(), IrExprKind::LocalGet(end_loc))),
                    },
                )),
                update: Some(IrExpr::new(
                    ty.clone(),
                    IrExprKind::LocalSet(
                        vloc,
                        Box::new(IrExpr::new(
                            ty.clone(),
                            IrExprKind::Binary {
                                op: BinaryOp::Add,
                                left: Box::new(IrExpr::new(ty, IrExprKind::LocalGet(vloc))),
                                right: Box::new(step_e),
                            },
                        )),
                    ),
                )),
                body: bd,
            }])
        }
        LangStmt::ForC {
            init,
            cond,
            update,
            body,
        } => {
            b.push_scope();
            let init_s = match init {
                Some(i) => Some(Box::new(IrStmt::Block(lower_stmt(b, i, structs)?))),
                None => None,
            };
            let cond_e = match cond {
                Some(c) => Some(lower_expr(b, c, structs)?),
                None => None,
            };
            let mut bd = Vec::new();
            for s in body {
                bd.extend(lower_stmt(b, s, structs)?);
            }
            if let Some(u) = update {
                let u_stmts = lower_stmt(b, u, structs)?;
                // Put update as For update expr if single Expr, else append to loop
                if u_stmts.len() == 1 {
                    if let IrStmt::Expr(ue) = &u_stmts[0] {
                        b.pop_scope();
                        return Ok(vec![IrStmt::For {
                            label: None,
                            init: init_s,
                            cond: cond_e,
                            update: Some(ue.clone()),
                            body: bd,
                        }]);
                    }
                }
                bd.extend(u_stmts);
            }
            b.pop_scope();
            Ok(vec![IrStmt::For {
                label: None,
                init: init_s,
                cond: cond_e,
                update: None,
                body: bd,
            }])
        }
        LangStmt::ForEach { var, iter, body } => {
            let it = lower_expr(b, iter, structs)?;
            let elem_ty = match &it.ty {
                IrType::Array(et) => (**et).clone(),
                _ => IrType::Number,
            };
            b.push_scope();
            let arr_loc = b.alloc_local("__arr", it.ty.clone());
            let len_loc = b.alloc_local("__len", IrType::Number);
            let idx_loc = b.alloc_local("__idx", IrType::Number);
            let var_loc = b.alloc_local(var, elem_ty.clone());
            let mut bd = vec![IrStmt::Let {
                local: var_loc,
                ty: elem_ty.clone(),
                init: IrExpr::new(
                    elem_ty.clone(),
                    IrExprKind::ArrayGet {
                        array: Box::new(IrExpr::new(it.ty.clone(), IrExprKind::LocalGet(arr_loc))),
                        index: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                        elem_ty,
                    },
                ),
            }];
            for s in body {
                bd.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();
            Ok(vec![IrStmt::For {
                label: None,
                init: Some(Box::new(IrStmt::Block(vec![
                    IrStmt::Let {
                        local: arr_loc,
                        ty: it.ty.clone(),
                        init: it,
                    },
                    IrStmt::Let {
                        local: len_loc,
                        ty: IrType::Number,
                        init: IrExpr::new(
                            IrType::Number,
                            IrExprKind::ArrayLen(Box::new(IrExpr::new(
                                IrType::Int32,
                                IrExprKind::LocalGet(arr_loc),
                            ))),
                        ),
                    },
                    IrStmt::Let {
                        local: idx_loc,
                        ty: IrType::Number,
                        init: IrExpr::new(IrType::Number, IrExprKind::Number(0.0)),
                    },
                ]))),
                cond: Some(IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Lt,
                        left: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(len_loc))),
                    },
                )),
                update: Some(IrExpr::new(
                    IrType::Number,
                    IrExprKind::LocalSet(
                        idx_loc,
                        Box::new(IrExpr::new(
                            IrType::Number,
                            IrExprKind::Binary {
                                op: BinaryOp::Add,
                                left: Box::new(IrExpr::new(
                                    IrType::Number,
                                    IrExprKind::LocalGet(idx_loc),
                                )),
                                right: Box::new(IrExpr::new(
                                    IrType::Number,
                                    IrExprKind::Number(1.0),
                                )),
                            },
                        )),
                    ),
                )),
                body: bd,
            }])
        }
        LangStmt::Seq(stmts) => {
            let mut out = Vec::new();
            for s in stmts {
                out.extend(lower_stmt(b, s, structs)?);
            }
            Ok(out)
        }
        LangStmt::Scoped(stmts) => {
            b.push_scope();
            let mut out = Vec::new();
            for s in stmts {
                out.extend(lower_stmt(b, s, structs)?);
            }
            b.pop_scope();
            Ok(vec![IrStmt::Block(out)])
        }
        LangStmt::Break => Ok(vec![IrStmt::Break(None)]),
        LangStmt::Continue => Ok(vec![IrStmt::Continue(None)]),
    }
}

fn lower_expr(
    b: &mut IrBuilder,
    expr: &LangExpr,
    structs: &HashMap<String, usize>,
) -> CompilerResult<IrExpr> {
    match expr {
        LangExpr::Num(n) => Ok(IrExpr::new(IrType::Number, IrExprKind::Number(*n))),
        LangExpr::Int64(n) => Ok(IrExpr::new(IrType::BigInt, IrExprKind::BigInt(*n))),
        LangExpr::Int32(n) => Ok(IrExpr::new(IrType::Int32, IrExprKind::Int32(*n))),
        LangExpr::Bool(v) => Ok(IrExpr::new(IrType::Boolean, IrExprKind::Bool(*v))),
        LangExpr::Str(s) => Ok(IrExpr::new(IrType::String, IrExprKind::String(s.clone()))),
        LangExpr::Null => Ok(IrExpr::new(IrType::Null, IrExprKind::Null)),
        LangExpr::Ident(name, loc) => {
            if let Some((idx, ty)) = b.lookup_local(name) {
                return Ok(IrExpr::new(ty, IrExprKind::LocalGet(idx)));
            }
            if let Some(&(gid, ref ty)) = b.global_map.get(name) {
                return Ok(IrExpr::new(ty.clone(), IrExprKind::GlobalGet(gid)));
            }
            // Implicit `this.field` inside class methods (Java/C++/C#/Swift/VB!)
            if let Some((this_idx, IrType::Class(cid))) = b.lookup_local("this") {
                if let Some((foff, fty)) = b.lookup_struct_field(cid, name) {
                    return Ok(IrExpr::new(
                        fty,
                        IrExprKind::FieldGet {
                            object: Box::new(IrExpr::new(
                                IrType::Class(cid),
                                IrExprKind::LocalGet(this_idx),
                            )),
                            offset: foff,
                        },
                    ));
                }
            }
            Err(CompilerError::Type {
                loc: loc.clone(),
                message: format!("undefined identifier '{name}'"),
            })
        }
        LangExpr::Unary(op, inner) => {
            let e = lower_expr(b, inner, structs)?;
            let ty = if *op == UnaryOp::Not {
                IrType::Boolean
            } else {
                e.ty.widen()
            };
            Ok(IrExpr::new(
                ty,
                IrExprKind::Unary {
                    op: *op,
                    expr: Box::new(e),
                },
            ))
        }
        LangExpr::Binary(op, l, r) => {
            let le = lower_expr(b, l, structs)?;
            let re = lower_expr(b, r, structs)?;
            Ok(b.make_binary(*op, le, re))
        }
        LangExpr::Logical(op, l, r) => {
            let le = lower_expr(b, l, structs)?;
            let re = lower_expr(b, r, structs)?;
            Ok(IrExpr::new(
                IrType::Boolean,
                IrExprKind::Logical {
                    op: *op,
                    left: Box::new(le),
                    right: Box::new(re),
                },
            ))
        }
        LangExpr::Ternary(c, t, e) => {
            let ce = lower_expr(b, c, structs)?;
            let te = lower_expr(b, t, structs)?;
            let ee = lower_expr(b, e, structs)?;
            let ty = if te.ty == IrType::Number || ee.ty == IrType::Number {
                IrType::Number
            } else {
                te.ty.widen()
            };
            let tc = b.coerce_numeric(te, &ty);
            let ec = b.coerce_numeric(ee, &ty);
            Ok(IrExpr::new(
                ty,
                IrExprKind::Conditional {
                    cond: Box::new(ce),
                    then_expr: Box::new(tc),
                    else_expr: Box::new(ec),
                },
            ))
        }
        LangExpr::Call { callee, args, loc } => {
            // Check if calling a struct constructor directly (e.g. Python `Point(1, 2)` or Swift `Point(x: 1, y: 2)`)
            if let Some(sdef) = b.structs.get(callee).cloned() {
                if let Some(ctor_fid) = sdef.constructor {
                    let ctor_params = b.functions[ctor_fid].params.clone();
                    let mut lowered_args = Vec::new();
                    for (i, a) in args.iter().enumerate() {
                        let e = lower_expr(b, a, structs)?;
                        let target = ctor_params
                            .get(i + 1)
                            .map(|(_, t)| t.clone())
                            .unwrap_or_else(|| e.ty.clone());
                        lowered_args.push(b.coerce_numeric(e, &target));
                    }
                    return Ok(IrExpr::new(
                        IrType::Class(sdef.class_id),
                        IrExprKind::NewClass {
                            class_id: sdef.class_id,
                            args: lowered_args,
                        },
                    ));
                }
                let mut field_inits = Vec::new();
                for (i, a) in args.iter().enumerate() {
                    if let Some((fname, _, _)) = sdef.fields.get(i) {
                        field_inits.push((fname.clone(), lower_expr(b, a, structs)?));
                    }
                }
                if let Some(lit) = b.build_struct_lit(callee, field_inits) {
                    return Ok(lit);
                }
            }

            // Builtin environment lookup (`solid_env(key)` / `getenv(key)`).
            if (callee.eq_ignore_ascii_case("solid_env")
                || callee.eq_ignore_ascii_case("getenv")
                || callee.eq_ignore_ascii_case("get_env"))
                && args.len() == 1
            {
                let key = lower_expr(b, &args[0], structs)?;
                let key_str = if matches!(key.ty, IrType::String) {
                    key
                } else {
                    IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(key)))
                };
                b.wasi_usage.env = true;
                return Ok(IrExpr::new(
                    IrType::String,
                    IrExprKind::ProcessEnvGet(Box::new(key_str)),
                ));
            }

            // Universal Solid HTTP, Streaming, Outbound HTTP, Inbound/Outbound WebSocket,
            // JSON encode/decode & Form encode/decode builtins (available in all 21 lang_ast languages).
            if let Some(builtin_expr) = try_lower_solid_net_builtin(b, callee, args, structs)? {
                return Ok(builtin_expr);
            }

            if let Some((fid, sig)) = b.fn_map.get(callee).cloned() {
                let mut lowered_args = Vec::new();
                for (i, p) in sig.params.iter().enumerate() {
                    if let Some(a) = args.get(i) {
                        let e = lower_expr(b, a, structs)?;
                        lowered_args.push(b.coerce_numeric(e, &p.ty));
                    } else {
                        lowered_args.push(default_ir_value(&p.ty));
                    }
                }
                return Ok(IrExpr::new(
                    (*sig.ret).clone(),
                    IrExprKind::Call {
                        func: fid,
                        args: lowered_args,
                    },
                ));
            }
            // Implicit `this.method(...)` inside class methods
            if let Some((this_idx, IrType::Class(cid))) = b.lookup_local("this") {
                if let Some((fid, sig)) = b.lookup_struct_method(cid, callee) {
                    let mut lowered_args =
                        vec![IrExpr::new(IrType::Class(cid), IrExprKind::LocalGet(this_idx))];
                    for (i, p) in sig.params.iter().enumerate() {
                        if let Some(a) = args.get(i) {
                            let e = lower_expr(b, a, structs)?;
                            lowered_args.push(b.coerce_numeric(e, &p.ty));
                        }
                    }
                    return Ok(IrExpr::new(
                        (*sig.ret).clone(),
                        IrExprKind::Call {
                            func: fid,
                            args: lowered_args,
                        },
                    ));
                }
            }
            Err(CompilerError::Type {
                loc: loc.clone(),
                message: format!("undefined function '{callee}'"),
            })
        }
        LangExpr::MethodCall {
            object,
            method,
            args,
            loc,
        } => {
            let obj = lower_expr(b, object, structs)?;
            if let IrType::Class(cid) = obj.ty {
                if let Some((fid, sig)) = b.lookup_struct_method(cid, method) {
                    let mut lowered_args = vec![obj];
                    for (i, p) in sig.params.iter().enumerate() {
                        if let Some(a) = args.get(i) {
                            let e = lower_expr(b, a, structs)?;
                            lowered_args.push(b.coerce_numeric(e, &p.ty));
                        }
                    }
                    return Ok(IrExpr::new(
                        (*sig.ret).clone(),
                        IrExprKind::Call {
                            func: fid,
                            args: lowered_args,
                        },
                    ));
                }
            }
            // Array/List/Vec methods across languages (`push`, `append`, `Add`, `len`, `length`, `Count`, `size`)
            if let IrType::Array(elem_ty) = obj.ty.clone() {
                match method.as_str() {
                    "push" | "append" | "push_back" | "add" | "Add" => {
                        if let Some(a) = args.first() {
                            let val = lower_expr(b, a, structs)?;
                            let vc = b.coerce_numeric(val, &elem_ty);
                            return Ok(IrExpr::new(
                                IrType::Number,
                                IrExprKind::ArrayPush {
                                    array: Box::new(obj),
                                    value: Box::new(vc),
                                    elem_ty: *elem_ty,
                                },
                            ));
                        }
                    }
                    "pop" | "pop_back" => {
                        return Ok(IrExpr::new(
                            (*elem_ty).clone(),
                            IrExprKind::ArrayPop {
                                array: Box::new(obj),
                                elem_ty: *elem_ty,
                            },
                        ));
                    }
                    "len" | "length" | "size" | "Count" | "count" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::ArrayLen(Box::new(obj)),
                        ));
                    }
                    _ => {}
                }
            }
            // String methods across languages
            if obj.ty.is_string_like() {
                match method.as_str() {
                    "len" | "length" | "Length" | "count" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::StringLen(Box::new(obj)),
                        ));
                    }
                    "to_uppercase" | "toUpperCase" | "ToUpper" | "upper" | "uppercased" => {
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::StringTransform {
                                s: Box::new(obj),
                                op: StringTransformOp::ToUpper,
                            },
                        ));
                    }
                    "to_lowercase" | "toLowerCase" | "ToLower" | "lower" | "lowercased" => {
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::StringTransform {
                                s: Box::new(obj),
                                op: StringTransformOp::ToLower,
                            },
                        ));
                    }
                    "trim" | "Trim" | "strip" => {
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::StringTransform {
                                s: Box::new(obj),
                                op: StringTransformOp::Trim,
                            },
                        ));
                    }
                    "to_string" | "to_owned" | "as_str" | "clone" | "ToString" => {
                        return Ok(obj);
                    }
                    _ => {}
                }
            }
            // Numeric methods across languages (Rust `.sqrt()`, `.abs()`, `.floor()`, `.powi()`, `.min()`, `.max()`, `.to_string()`, etc.)
            if obj.ty.is_number_like() {
                let num_obj = b.coerce_numeric(obj.clone(), &IrType::Number);
                match method.as_str() {
                    "sqrt" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Sqrt, Box::new(num_obj)),
                        ));
                    }
                    "isqrt" => {
                        let sq = IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Sqrt, Box::new(num_obj)),
                        );
                        let fl = IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Floor, Box::new(sq)),
                        );
                        return Ok(b.coerce_numeric(fl, &obj.ty));
                    }
                    "abs" | "wrapping_abs" | "saturating_abs" => {
                        let res = IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Abs, Box::new(num_obj)),
                        );
                        return Ok(b.coerce_numeric(res, &obj.ty));
                    }
                    "floor" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Floor, Box::new(num_obj)),
                        ));
                    }
                    "ceil" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Ceil, Box::new(num_obj)),
                        ));
                    }
                    "round" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Round, Box::new(num_obj)),
                        ));
                    }
                    "trunc" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Trunc, Box::new(num_obj)),
                        ));
                    }
                    "signum" => {
                        let res = IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Sign, Box::new(num_obj)),
                        );
                        return Ok(b.coerce_numeric(res, &obj.ty));
                    }
                    "sin" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Sin, Box::new(num_obj)),
                        ));
                    }
                    "cos" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Cos, Box::new(num_obj)),
                        ));
                    }
                    "tan" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Tan, Box::new(num_obj)),
                        ));
                    }
                    "exp" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Exp, Box::new(num_obj)),
                        ));
                    }
                    "ln" | "log" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Log, Box::new(num_obj)),
                        ));
                    }
                    "leading_zeros" => {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::MathUnary(MathUnaryOp::Clz32, Box::new(num_obj)),
                        ));
                    }
                    "pow" | "powi" | "powf" | "wrapping_pow" | "saturating_pow" => {
                        if let Some(a) = args.first() {
                            let rhs = lower_expr(b, a, structs)?;
                            let rhs_num = b.coerce_numeric(rhs, &IrType::Number);
                            let res = IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Pow, Box::new(num_obj), Box::new(rhs_num)),
                            );
                            return Ok(b.coerce_numeric(res, &obj.ty));
                        }
                    }
                    "min" => {
                        if let Some(a) = args.first() {
                            let rhs = lower_expr(b, a, structs)?;
                            let rhs_num = b.coerce_numeric(rhs, &IrType::Number);
                            let res = IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Min, Box::new(num_obj), Box::new(rhs_num)),
                            );
                            return Ok(b.coerce_numeric(res, &obj.ty));
                        }
                    }
                    "max" => {
                        if let Some(a) = args.first() {
                            let rhs = lower_expr(b, a, structs)?;
                            let rhs_num = b.coerce_numeric(rhs, &IrType::Number);
                            let res = IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Max, Box::new(num_obj), Box::new(rhs_num)),
                            );
                            return Ok(b.coerce_numeric(res, &obj.ty));
                        }
                    }
                    "hypot" => {
                        if let Some(a) = args.first() {
                            let rhs = lower_expr(b, a, structs)?;
                            let rhs_num = b.coerce_numeric(rhs, &IrType::Number);
                            return Ok(IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Hypot, Box::new(num_obj), Box::new(rhs_num)),
                            ));
                        }
                    }
                    "clamp" => {
                        if args.len() >= 2 {
                            let lo_raw = lower_expr(b, &args[0], structs)?;
                            let hi_raw = lower_expr(b, &args[1], structs)?;
                            let lo = b.coerce_numeric(lo_raw, &IrType::Number);
                            let hi = b.coerce_numeric(hi_raw, &IrType::Number);
                            let clamped_lo = IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Max, Box::new(num_obj), Box::new(lo)),
                            );
                            let res = IrExpr::new(
                                IrType::Number,
                                IrExprKind::MathBinary(MathBinaryOp::Min, Box::new(clamped_lo), Box::new(hi)),
                            );
                            return Ok(b.coerce_numeric(res, &obj.ty));
                        }
                    }
                    "clone" | "to_owned" => {
                        return Ok(obj);
                    }
                    "to_string" | "toString" | "ToString" => {
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::ToString(Box::new(obj)),
                        ));
                    }
                    _ => {}
                }
            }
            Err(CompilerError::Type {
                loc: loc.clone(),
                message: format!(
                    "method '{method}' not found on type '{}'",
                    obj.ty.display_name()
                ),
            })
        }
        LangExpr::Field { object, field, loc } => {
            let obj = lower_expr(b, object, structs)?;
            if matches!(field.as_str(), "length" | "Length" | "Count" | "count") {
                if matches!(obj.ty, IrType::Array(_)) {
                    return Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ArrayLen(Box::new(obj)),
                    ));
                }
                if obj.ty.is_string_like() {
                    return Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::StringLen(Box::new(obj)),
                    ));
                }
            }
            if let IrType::Class(cid) = obj.ty {
                if let Some((foff, fty)) = b.lookup_struct_field(cid, field) {
                    return Ok(IrExpr::new(
                        fty,
                        IrExprKind::FieldGet {
                            object: Box::new(obj),
                            offset: foff,
                        },
                    ));
                }
            }
            Err(CompilerError::Type {
                loc: loc.clone(),
                message: format!(
                    "field '{field}' not found on type '{}'",
                    obj.ty.display_name()
                ),
            })
        }
        LangExpr::Index { object, index, loc } => {
            let obj = lower_expr(b, object, structs)?;
            let idx = lower_expr(b, index, structs)?;
            match obj.ty.clone() {
                IrType::Array(et) => Ok(IrExpr::new(
                    (*et).clone(),
                    IrExprKind::ArrayGet {
                        array: Box::new(obj),
                        index: Box::new(idx),
                        elem_ty: *et,
                    },
                )),
                IrType::String => Ok(IrExpr::new(
                    IrType::String,
                    IrExprKind::StringCharAt {
                        s: Box::new(obj),
                        index: Box::new(idx),
                    },
                )),
                other => Err(CompilerError::Type {
                    loc: loc.clone(),
                    message: format!("cannot index type '{}'", other.display_name()),
                }),
            }
        }
        LangExpr::ArrayLit(elems, hint) => {
            let mut lowered = Vec::new();
            for e in elems {
                lowered.push(lower_expr(b, e, structs)?);
            }
            let et = hint
                .as_ref()
                .map(|h| resolve_lang_type(h, structs))
                .or_else(|| lowered.first().map(|e| e.ty.widen()))
                .unwrap_or(IrType::Number);
            let coerced: Vec<IrExpr> = lowered
                .into_iter()
                .map(|e| b.coerce_numeric(e, &et))
                .collect();
            Ok(IrExpr::new(
                IrType::Array(Box::new(et.clone())),
                IrExprKind::ArrayLit {
                    elem_ty: et,
                    elements: coerced,
                },
            ))
        }
        LangExpr::TupleLit(elems) => {
            let mut lowered = Vec::new();
            let mut tys = Vec::new();
            for e in elems {
                let le = lower_expr(b, e, structs)?;
                tys.push(le.ty.widen());
                lowered.push(le);
            }
            let layout = IrType::tuple_layout(&tys);
            let fields = layout
                .fields
                .iter()
                .zip(lowered)
                .map(|(fl, e)| (fl.offset, fl.ty.clone(), e))
                .collect();
            Ok(IrExpr::new(
                IrType::Tuple(tys),
                IrExprKind::ObjectLit { layout, fields },
            ))
        }
        LangExpr::StructLit { name, fields, loc } => {
            let mut inits = Vec::new();
            for (k, v) in fields {
                inits.push((k.clone(), lower_expr(b, v, structs)?));
            }
            b.build_struct_lit(name, inits)
                .ok_or_else(|| CompilerError::Type {
                    loc: loc.clone(),
                    message: format!("unknown struct/class '{name}'"),
                })
        }
        LangExpr::NewClass { name, args, loc } => {
            let Some(sdef) = b.structs.get(name).cloned() else {
                return Err(CompilerError::Type {
                    loc: loc.clone(),
                    message: format!("unknown class '{name}'"),
                });
            };
            if let Some(ctor_fid) = sdef.constructor {
                let ctor_params = b.functions[ctor_fid].params.clone();
                let mut lowered_args = Vec::new();
                for (i, a) in args.iter().enumerate() {
                    let e = lower_expr(b, a, structs)?;
                    let target = ctor_params
                        .get(i + 1)
                        .map(|(_, t)| t.clone())
                        .unwrap_or_else(|| e.ty.clone());
                    lowered_args.push(b.coerce_numeric(e, &target));
                }
                return Ok(IrExpr::new(
                    IrType::Class(sdef.class_id),
                    IrExprKind::NewClass {
                        class_id: sdef.class_id,
                        args: lowered_args,
                    },
                ));
            }
            let mut field_inits = Vec::new();
            for (i, a) in args.iter().enumerate() {
                if let Some((fname, _, _)) = sdef.fields.get(i) {
                    field_inits.push((fname.clone(), lower_expr(b, a, structs)?));
                }
            }
            Ok(b.build_struct_lit(name, field_inits).unwrap())
        }
        LangExpr::Print { is_stderr, args } => {
            if *is_stderr {
                b.wasi_usage.stderr = true;
            } else {
                b.wasi_usage.stdout = true;
            }
            let mut lowered = Vec::new();
            for a in args {
                lowered.push(lower_expr(b, a, structs)?);
            }
            Ok(IrExpr::new(
                IrType::Void,
                IrExprKind::ConsoleLog {
                    is_stderr: *is_stderr,
                    args: lowered,
                },
            ))
        }
        LangExpr::FormatStr { template, args } => {
            // Supports `{}` (Rust/C#), `%d`/`%f`/`%s`/`%v`/`%g` (C/C++/Go/Java)
            let mut lowered_args = Vec::new();
            for a in args {
                lowered_args.push(lower_expr(b, a, structs)?);
            }
            let mut acc: Option<IrExpr> = None;
            let push_part = |acc: &mut Option<IrExpr>, part: IrExpr| {
                *acc = Some(match acc.take() {
                    None => part,
                    Some(prev) => IrExpr::new(
                        IrType::String,
                        IrExprKind::StringConcat(Box::new(prev), Box::new(part)),
                    ),
                });
            };
            let chars: Vec<char> = template.chars().collect();
            let mut i = 0;
            let mut arg_idx = 0;
            let mut lit = String::new();
            while i < chars.len() {
                let is_brace = chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '}';
                let is_fmt = chars[i] == '%'
                    && i + 1 < chars.len()
                    && matches!(
                        chars[i + 1],
                        'd' | 'i' | 'f' | 'g' | 's' | 'v' | 'l' | '.' | '0'..='9'
                    );
                if is_brace || is_fmt {
                    if !lit.is_empty() {
                        push_part(
                            &mut acc,
                            IrExpr::new(
                                IrType::String,
                                IrExprKind::String(std::mem::take(&mut lit)),
                            ),
                        );
                    }
                    if is_brace {
                        i += 2;
                    } else {
                        i += 1;
                        while i < chars.len()
                            && matches!(chars[i], '.' | '0'..='9' | 'l' | '-' | '+')
                        {
                            i += 1;
                        }
                        if i < chars.len() {
                            i += 1;
                        }
                    }
                    if let Some(a) = lowered_args.get(arg_idx).cloned() {
                        arg_idx += 1;
                        let s = if a.ty.is_string_like() {
                            a
                        } else {
                            IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(a)))
                        };
                        push_part(&mut acc, s);
                    }
                } else {
                    lit.push(chars[i]);
                    i += 1;
                }
            }
            if !lit.is_empty() || acc.is_none() {
                push_part(
                    &mut acc,
                    IrExpr::new(IrType::String, IrExprKind::String(lit)),
                );
            }
            Ok(acc.unwrap())
        }
        LangExpr::Cast(inner, target) => {
            let e = lower_expr(b, inner, structs)?;
            let t = resolve_lang_type(target, structs);
            Ok(b.coerce_numeric(e, &t))
        }
        LangExpr::Len(inner) => {
            let e = lower_expr(b, inner, structs)?;
            if e.ty.is_string_like() {
                Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::StringLen(Box::new(e)),
                ))
            } else {
                Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::ArrayLen(Box::new(e)),
                ))
            }
        }
        LangExpr::MathUnary(op, inner) => {
            let e = lower_expr(b, inner, structs)?;
            let f = b.coerce_numeric(e, &IrType::Number);
            Ok(IrExpr::new(
                IrType::Number,
                IrExprKind::MathUnary(*op, Box::new(f)),
            ))
        }
        LangExpr::MathBinary(op, a, c) => {
            let la = lower_expr(b, a, structs)?;
            let ea = b.coerce_numeric(la, &IrType::Number);
            let lc = lower_expr(b, c, structs)?;
            let ec = b.coerce_numeric(lc, &IrType::Number);
            Ok(IrExpr::new(
                IrType::Number,
                IrExprKind::MathBinary(*op, Box::new(ea), Box::new(ec)),
            ))
        }
        LangExpr::ToString(inner) => {
            let e = lower_expr(b, inner, structs)?;
            Ok(IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(e))))
        }
    }
}

/// Shared expression parser for C-like / Rust / Go / Swift / Java / C# expressions!
pub fn parse_brace_expr(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    parse_ternary(cur, allow_struct_lit)
}

fn parse_ternary(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let cond = parse_or(cur, allow_struct_lit)?;
    if cur.eat(&TokKind::Question) {
        let then_e = parse_ternary(cur, allow_struct_lit)?;
        cur.expect(&TokKind::Colon)?;
        let else_e = parse_ternary(cur, allow_struct_lit)?;
        Ok(LangExpr::Ternary(
            Box::new(cond),
            Box::new(then_e),
            Box::new(else_e),
        ))
    } else {
        Ok(cond)
    }
}

fn parse_or(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_and(cur, allow_struct_lit)?;
    while cur.eat(&TokKind::PipePipe) {
        let rhs = parse_and(cur, allow_struct_lit)?;
        lhs = LangExpr::Logical(LogicalOp::Or, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_and(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_eq(cur, allow_struct_lit)?;
    while cur.eat(&TokKind::AmpAmp) {
        let rhs = parse_eq(cur, allow_struct_lit)?;
        lhs = LangExpr::Logical(LogicalOp::And, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_eq(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_rel(cur, allow_struct_lit)?;
    loop {
        let op = match cur.peek() {
            TokKind::EqEq => BinaryOp::Eq,
            TokKind::BangEq => BinaryOp::Neq,
            _ => break,
        };
        cur.bump();
        let rhs = parse_rel(cur, allow_struct_lit)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_rel(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_add(cur, allow_struct_lit)?;
    loop {
        let op = match cur.peek() {
            TokKind::Lt => BinaryOp::Lt,
            TokKind::LtEq => BinaryOp::Le,
            TokKind::Gt => BinaryOp::Gt,
            TokKind::GtEq => BinaryOp::Ge,
            _ => break,
        };
        cur.bump();
        let rhs = parse_add(cur, allow_struct_lit)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_add(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_mul(cur, allow_struct_lit)?;
    loop {
        let op = match cur.peek() {
            TokKind::Plus => BinaryOp::Add,
            TokKind::Minus => BinaryOp::Sub,
            _ => break,
        };
        cur.bump();
        let rhs = parse_mul(cur, allow_struct_lit)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_mul(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut lhs = parse_unary(cur, allow_struct_lit)?;
    loop {
        let op = match cur.peek() {
            TokKind::Star => BinaryOp::Mul,
            TokKind::Slash => BinaryOp::Div,
            TokKind::Percent => BinaryOp::Rem,
            _ => break,
        };
        cur.bump();
        let rhs = parse_unary(cur, allow_struct_lit)?;
        lhs = LangExpr::Binary(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_unary(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    match cur.peek() {
        TokKind::Minus => {
            cur.bump();
            let e = parse_unary(cur, allow_struct_lit)?;
            Ok(LangExpr::Unary(UnaryOp::Neg, Box::new(e)))
        }
        TokKind::Bang => {
            cur.bump();
            let e = parse_unary(cur, allow_struct_lit)?;
            Ok(LangExpr::Unary(UnaryOp::Not, Box::new(e)))
        }
        // Dereference / reference in Rust/Go/C/C++ (`&x`, `&mut x`, `*x`) -> transparent value/ptr
        TokKind::Amp => {
            cur.bump();
            cur.eat_kw("mut");
            parse_unary(cur, allow_struct_lit)
        }
        TokKind::Star => {
            cur.bump();
            parse_unary(cur, allow_struct_lit)
        }
        // Prefix `await expr`, `co_await expr`, `try await expr` (C#, Swift, C++, Kotlin)
        TokKind::Ident(s) if matches!(s.as_str(), "await" | "co_await") => {
            cur.bump();
            parse_unary(cur, allow_struct_lit)
        }
        TokKind::Ident(s) if s == "try" => {
            cur.bump();
            cur.eat(&TokKind::Question);
            cur.eat(&TokKind::Bang);
            parse_unary(cur, allow_struct_lit)
        }
        _ => parse_postfix(cur, allow_struct_lit),
    }
}

fn parse_postfix(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let mut expr = parse_primary(cur, allow_struct_lit)?;
    loop {
        match cur.peek() {
            TokKind::Dot | TokKind::Arrow => {
                cur.bump();
                let loc = cur.loc();
                let field = cur.expect_ident()?;
                // Rust postfix `.await` -> transparent async unwrap
                if field == "await" && !matches!(cur.peek(), TokKind::LParen) {
                    continue;
                }
                if cur.eat(&TokKind::LParen) {
                    let args = parse_arg_list(cur)?;
                    // Recognize `Math.sqrt`, `math.Sqrt`, `Console.WriteLine`, `fmt.Println`, `System.out.println`
                    if let Some(special) = try_lower_dotted_builtin(&expr, &field, &args) {
                        expr = special;
                    } else {
                        expr = LangExpr::MethodCall {
                            object: Box::new(expr),
                            method: field,
                            args,
                            loc,
                        };
                    }
                } else if field == "out" && matches!(&expr, LangExpr::Ident(s, _) if s == "System")
                {
                    expr = LangExpr::Ident("System.out".to_string(), loc);
                } else if field == "err" && matches!(&expr, LangExpr::Ident(s, _) if s == "System")
                {
                    expr = LangExpr::Ident("System.err".to_string(), loc);
                } else {
                    expr = LangExpr::Field {
                        object: Box::new(expr),
                        field,
                        loc,
                    };
                }
            }
            TokKind::LBracket => {
                let loc = cur.loc();
                cur.bump();
                let idx = parse_brace_expr(cur, true)?;
                cur.expect(&TokKind::RBracket)?;
                expr = LangExpr::Index {
                    object: Box::new(expr),
                    index: Box::new(idx),
                    loc,
                };
            }
            // Rust `x as f64`
            TokKind::Ident(s) if s == "as" => {
                cur.bump();
                let target = parse_simple_type_name(cur)?;
                expr = LangExpr::Cast(Box::new(expr), target);
            }
            _ => break,
        }
    }
    Ok(expr)
}

fn parse_primary(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
    allow_struct_lit: bool,
) -> CompilerResult<LangExpr> {
    use crate::frontends::ir_builder::TokKind;
    let loc = cur.loc();
    match cur.peek().clone() {
        TokKind::Number(n, _) => {
            cur.bump();
            Ok(LangExpr::Num(n))
        }
        TokKind::Str(s) => {
            cur.bump();
            if s.contains("\\(") {
                return expand_swift_interp_string(&s, loc);
            }
            Ok(LangExpr::Str(s))
        }
        TokKind::LParen => {
            cur.bump();
            let e = parse_brace_expr(cur, true)?;
            if cur.eat(&TokKind::Comma) {
                let mut els = vec![e];
                while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
                    els.push(parse_brace_expr(cur, true)?);
                    if !cur.eat(&TokKind::Comma) {
                        break;
                    }
                }
                cur.expect(&TokKind::RParen)?;
                Ok(LangExpr::TupleLit(els))
            } else {
                cur.expect(&TokKind::RParen)?;
                Ok(e)
            }
        }
        TokKind::LBracket => {
            cur.bump();
            let mut els = Vec::new();
            while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
                els.push(parse_brace_expr(cur, true)?);
                if !cur.eat(&TokKind::Comma) {
                    break;
                }
            }
            cur.expect(&TokKind::RBracket)?;
            Ok(LangExpr::ArrayLit(els, None))
        }
        TokKind::Ident(s) => {
            cur.bump();
            if s == "$" {
                if let TokKind::Str(raw) = cur.peek().clone() {
                    cur.bump();
                    return expand_brace_interp_string(&raw, loc);
                }
            }
            match s.as_str() {
                "true" => return Ok(LangExpr::Bool(true)),
                "false" => return Ok(LangExpr::Bool(false)),
                "null" | "nil" | "nullptr" => return Ok(LangExpr::Null),
                "self" | "this" => return Ok(LangExpr::Ident("this".to_string(), loc)),
                "new" => {
                    let cname = cur.expect_ident()?;
                    // Handle generic `new List<double>()` -> empty ArrayLit
                    if cur.eat(&TokKind::Lt) {
                        let et = parse_simple_type_name(cur)?;
                        cur.eat(&TokKind::Gt);
                        if cur.eat(&TokKind::LParen) {
                            let _ = parse_arg_list(cur)?;
                        }
                        if matches!(cname.as_str(), "List" | "ArrayList" | "Vec") {
                            let mut els = Vec::new();
                            if cur.eat(&TokKind::LBrace) {
                                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                                    els.push(parse_brace_expr(cur, true)?);
                                    if !cur.eat(&TokKind::Comma) {
                                        break;
                                    }
                                }
                                cur.expect(&TokKind::RBrace)?;
                            }
                            return Ok(LangExpr::ArrayLit(els, Some(et)));
                        }
                    }
                    // Handle `new double[] { 1, 2 }`
                    if cur.eat(&TokKind::LBracket) {
                        let _ = cur.eat(&TokKind::RBracket);
                        let mut els = Vec::new();
                        if cur.eat(&TokKind::LBrace) {
                            while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                                els.push(parse_brace_expr(cur, true)?);
                                if !cur.eat(&TokKind::Comma) {
                                    break;
                                }
                            }
                            cur.expect(&TokKind::RBrace)?;
                        }
                        let et = map_type_name(&cname);
                        return Ok(LangExpr::ArrayLit(els, Some(et)));
                    }
                    cur.expect(&TokKind::LParen)?;
                    let args = parse_arg_list(cur)?;
                    return Ok(LangExpr::NewClass {
                        name: cname,
                        args,
                        loc,
                    });
                }
                _ => {}
            }

            // Rust macro call: `println!(...)`, `eprintln!(...)`, `format!(...)`, `vec![...]`
            if cur.eat(&TokKind::Bang) {
                if s == "vec" && cur.eat(&TokKind::LBracket) {
                    let mut els = Vec::new();
                    while !matches!(cur.peek(), TokKind::RBracket | TokKind::Eof) {
                        els.push(parse_brace_expr(cur, true)?);
                        if !cur.eat(&TokKind::Comma) {
                            break;
                        }
                    }
                    cur.expect(&TokKind::RBracket)?;
                    return Ok(LangExpr::ArrayLit(els, None));
                }
                cur.expect(&TokKind::LParen)?;
                let args = parse_arg_list(cur)?;
                return match s.as_str() {
                    "println" | "print" => Ok(build_fmt_print(false, args)),
                    "eprintln" | "eprint" => Ok(build_fmt_print(true, args)),
                    "format" => Ok(build_fmt_str(args)),
                    _ => Ok(LangExpr::Call {
                        callee: s,
                        args,
                        loc,
                    }),
                };
            }

            // Path / static call: `Foo::bar(...)`, `std::cout`, `String::from(...)`, `Vec::new()`
            if cur.eat(&TokKind::ColonColon) {
                let member = cur.expect_ident()?;
                if s == "std" && (member == "cout" || member == "cerr") {
                    let is_err = member == "cerr";
                    let mut parts = Vec::new();
                    while cur.eat(&TokKind::Shl) {
                        // Check `std::endl`
                        if cur.is_kw("std")
                            && matches!(cur.peek_n(1), TokKind::ColonColon)
                            && matches!(cur.peek_n(2), TokKind::Ident(e) if e == "endl")
                        {
                            cur.bump();
                            cur.bump();
                            cur.bump();
                            continue;
                        }
                        if cur.eat_kw("endl") {
                            continue;
                        }
                        parts.push(parse_add(cur, allow_struct_lit)?);
                    }
                    // Concatenate streamed parts without extra spaces (matching C++ cout)
                    let mut acc: Option<LangExpr> = None;
                    for p in parts {
                        let ps = LangExpr::ToString(Box::new(p));
                        acc = Some(match acc {
                            None => ps,
                            Some(prev) => LangExpr::Binary(BinaryOp::Add, Box::new(prev), Box::new(ps)),
                        });
                    }
                    let msg = acc.unwrap_or_else(|| LangExpr::Str(String::new()));
                    return Ok(LangExpr::Print {
                        is_stderr: is_err,
                        args: vec![msg],
                    });
                }
                if cur.eat(&TokKind::LParen) {
                    let args = parse_arg_list(cur)?;
                    if s == "String" && member == "from" {
                        return Ok(args
                            .into_iter()
                            .next()
                            .unwrap_or_else(|| LangExpr::Str(String::new())));
                    }
                    if s == "Vec" && member == "new" {
                        return Ok(LangExpr::ArrayLit(vec![], None));
                    }
                    return Ok(LangExpr::Call {
                        callee: format!("{s}.{member}"),
                        args,
                        loc,
                    });
                }
                return Ok(LangExpr::Ident(format!("{s}::{member}"), loc));
            }

            // Function / builtin call
            if cur.eat(&TokKind::LParen) {
                let args = parse_arg_list(cur)?;
                return match s.as_str() {
                    "print" | "println" | "puts" => Ok(LangExpr::Print {
                        is_stderr: false,
                        args,
                    }),
                    "printf" => Ok(build_fmt_print(false, args)),
                    "len" => Ok(LangExpr::Len(Box::new(
                        args.into_iter().next().unwrap_or(LangExpr::Num(0.0)),
                    ))),
                    "sqrt" => Ok(LangExpr::MathUnary(
                        MathUnaryOp::Sqrt,
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                    )),
                    "fabs" | "abs" => Ok(LangExpr::MathUnary(
                        MathUnaryOp::Abs,
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                    )),
                    "floor" => Ok(LangExpr::MathUnary(
                        MathUnaryOp::Floor,
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                    )),
                    "ceil" => Ok(LangExpr::MathUnary(
                        MathUnaryOp::Ceil,
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                    )),
                    "pow" => {
                        let mut it = args.into_iter();
                        Ok(LangExpr::MathBinary(
                            MathBinaryOp::Pow,
                            Box::new(it.next().unwrap_or(LangExpr::Num(0.0))),
                            Box::new(it.next().unwrap_or(LangExpr::Num(1.0))),
                        ))
                    }
                    "float64" | "float32" | "Double" | "Float" => Ok(LangExpr::Cast(
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                        LangType::F64,
                    )),
                    "int" | "int64" | "uint" | "uint64" | "Int" => Ok(LangExpr::Cast(
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                        LangType::I64,
                    )),
                    "int32" | "uint32" | "Int32" => Ok(LangExpr::Cast(
                        Box::new(args.into_iter().next().unwrap_or(LangExpr::Num(0.0))),
                        LangType::I32,
                    )),
                    "append" if args.len() >= 2 => {
                        let mut it = args.into_iter();
                        let arr = it.next().unwrap();
                        let val = it.next().unwrap();
                        // Go `append(s, v)` mutates and returns slice
                        Ok(LangExpr::MethodCall {
                            object: Box::new(arr),
                            method: "push".to_string(),
                            args: vec![val],
                            loc,
                        })
                    }
                    _ => Ok(LangExpr::Call {
                        callee: s,
                        args,
                        loc,
                    }),
                };
            }

            // Struct literal: `Point { x: 1.0, y: 2.0 }` (Rust / Go)
            if allow_struct_lit
                && matches!(cur.peek(), TokKind::LBrace)
                && s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
            {
                cur.bump();
                let mut fields = Vec::new();
                while !matches!(cur.peek(), TokKind::RBrace | TokKind::Eof) {
                    cur.skip_newlines();
                    if matches!(cur.peek(), TokKind::RBrace) {
                        break;
                    }
                    let fname = cur.expect_ident()?;
                    cur.expect(&TokKind::Colon)?;
                    let val = parse_brace_expr(cur, true)?;
                    fields.push((fname, val));
                    cur.eat(&TokKind::Comma);
                    cur.skip_newlines();
                }
                cur.expect(&TokKind::RBrace)?;
                return Ok(LangExpr::StructLit {
                    name: s,
                    fields,
                    loc,
                });
            }

            Ok(LangExpr::Ident(s, loc))
        }
        other => Err(CompilerError::Parse {
            loc,
            message: format!("unexpected token in expression: {:?}", other),
        }),
    }
}

pub fn parse_arg_list(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
) -> CompilerResult<Vec<LangExpr>> {
    use crate::frontends::ir_builder::TokKind;
    let mut args = Vec::new();
    while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
        // Support Swift labeled arguments `foo(x: 1, y: 2)`
        if matches!(cur.peek(), TokKind::Ident(_)) && matches!(cur.peek_n(1), TokKind::Colon) {
            cur.bump();
            cur.bump();
        }
        args.push(parse_brace_expr(cur, true)?);
        if !cur.eat(&TokKind::Comma) {
            break;
        }
    }
    cur.expect(&TokKind::RParen)?;
    Ok(args)
}

fn try_lower_dotted_builtin(
    obj: &LangExpr,
    method: &str,
    args: &[LangExpr],
) -> Option<LangExpr> {
    let LangExpr::Ident(name, _) = obj else {
        return None;
    };
    match (name.as_str(), method) {
        ("fmt", "Println" | "Print")
        | ("System.out", "println" | "print")
        | ("Console", "WriteLine" | "Write") => Some(LangExpr::Print {
            is_stderr: false,
            args: args.to_vec(),
        }),
        ("fmt", "Printf") | ("System.out", "printf") => {
            Some(build_fmt_print(false, args.to_vec()))
        }
        ("fmt", "Sprintf") => Some(build_fmt_str(args.to_vec())),
        ("System.err", "println" | "print") => Some(LangExpr::Print {
            is_stderr: true,
            args: args.to_vec(),
        }),
        ("Math" | "math", m) => {
            let m_low = m.to_ascii_lowercase();
            let u = match m_low.as_str() {
                "abs" => Some(MathUnaryOp::Abs),
                "sqrt" => Some(MathUnaryOp::Sqrt),
                "floor" => Some(MathUnaryOp::Floor),
                "ceil" | "ceiling" => Some(MathUnaryOp::Ceil),
                "round" => Some(MathUnaryOp::Round),
                "sin" => Some(MathUnaryOp::Sin),
                "cos" => Some(MathUnaryOp::Cos),
                "tan" => Some(MathUnaryOp::Tan),
                "exp" => Some(MathUnaryOp::Exp),
                "log" => Some(MathUnaryOp::Log),
                _ => None,
            };
            if let Some(op) = u {
                return Some(LangExpr::MathUnary(
                    op,
                    Box::new(args.first().cloned().unwrap_or(LangExpr::Num(0.0))),
                ));
            }
            let b = match m_low.as_str() {
                "min" => Some(MathBinaryOp::Min),
                "max" => Some(MathBinaryOp::Max),
                "pow" => Some(MathBinaryOp::Pow),
                "hypot" => Some(MathBinaryOp::Hypot),
                _ => None,
            };
            b.map(|op| {
                LangExpr::MathBinary(
                    op,
                    Box::new(args.first().cloned().unwrap_or(LangExpr::Num(0.0))),
                    Box::new(args.get(1).cloned().unwrap_or(LangExpr::Num(0.0))),
                )
            })
        }
        _ => None,
    }
}

pub fn build_fmt_print(is_stderr: bool, args: Vec<LangExpr>) -> LangExpr {
    if args.len() >= 2 {
        if let LangExpr::Str(tpl) = &args[0] {
            let trimmed = tpl.trim_end_matches('\n').to_string();
            return LangExpr::Print {
                is_stderr,
                args: vec![LangExpr::FormatStr {
                    template: trimmed,
                    args: args[1..].to_vec(),
                }],
            };
        }
    }
    if args.len() == 1 {
        if let LangExpr::Str(tpl) = &args[0] {
            return LangExpr::Print {
                is_stderr,
                args: vec![LangExpr::Str(tpl.trim_end_matches('\n').to_string())],
            };
        }
    }
    LangExpr::Print { is_stderr, args }
}

pub fn build_fmt_str(args: Vec<LangExpr>) -> LangExpr {
    if let Some(LangExpr::Str(tpl)) = args.first() {
        return LangExpr::FormatStr {
            template: tpl.clone(),
            args: args[1..].to_vec(),
        };
    }
    args.into_iter()
        .next()
        .unwrap_or_else(|| LangExpr::Str(String::new()))
}

pub fn map_type_name(raw: &str) -> LangType {
    match raw {
        "f64" | "f32" | "float64" | "float32" | "double" | "float" | "Double" | "Float"
        | "number" | "decimal" => LangType::F64,
        "i64" | "u64" | "isize" | "usize" | "int64" | "uint64" | "long" | "Long" | "Int64"
        | "int" | "i32" | "u32" | "i16" | "u16" | "i8" | "u8" | "int32" | "Int" | "Integer"
        | "short" | "byte" => LangType::F64, // Unified f64 numeric ABI across Solid languages
        "bool" | "boolean" | "Bool" | "Boolean" => LangType::Bool,
        "String" | "str" | "string" | "char" => LangType::Str,
        "void" | "Void" | "None" | "()" | "Task" | "ValueTask" | "Unit" => LangType::Void,
        other => LangType::Named(other.to_string()),
    }
}

pub fn parse_simple_type_name(
    cur: &mut crate::frontends::ir_builder::TokenCursor,
) -> CompilerResult<LangType> {
    use crate::frontends::ir_builder::TokKind;
    // Skip reference/pointer/const prefixes (`&`, `&mut`, `*`, `const`, `std::`)
    while matches!(cur.peek(), TokKind::Amp | TokKind::Star)
        || cur.is_kw("mut")
        || cur.is_kw("const")
        || cur.is_kw("unsigned")
        || cur.is_kw("signed")
        || cur.is_kw("struct")
    {
        cur.bump();
    }
    // Slice / Array `[T]` (Swift) or `[]T` (Go)
    if cur.eat(&TokKind::LBracket) {
        if cur.eat(&TokKind::RBracket) {
            let elem = parse_simple_type_name(cur)?;
            return Ok(LangType::Array(Box::new(elem)));
        }
        let elem = parse_simple_type_name(cur)?;
        cur.expect(&TokKind::RBracket)?;
        return Ok(LangType::Array(Box::new(elem)));
    }
    // Tuple `()`
    if cur.eat(&TokKind::LParen) {
        if cur.eat(&TokKind::RParen) {
            return Ok(LangType::Void);
        }
        let mut els = Vec::new();
        while !matches!(cur.peek(), TokKind::RParen | TokKind::Eof) {
            els.push(parse_simple_type_name(cur)?);
            if !cur.eat(&TokKind::Comma) {
                break;
            }
        }
        cur.expect(&TokKind::RParen)?;
        return Ok(LangType::Tuple(els));
    }

    let mut name = cur.expect_ident()?;
    while cur.eat(&TokKind::ColonColon) || cur.eat(&TokKind::Dot) {
        name = cur.expect_ident()?;
    }
    // Generic `Vec<T>`, `vector<T>`, `List<T>`, `ArrayList<T>`, `Option<T>`
    let mut base = if cur.eat(&TokKind::Lt) {
        let inner = parse_simple_type_name(cur)?;
        while cur.eat(&TokKind::Comma) {
            let _ = parse_simple_type_name(cur)?;
        }
        cur.eat(&TokKind::Gt);
        if matches!(name.as_str(), "Vec" | "vector" | "List" | "ArrayList" | "Array") {
            LangType::Array(Box::new(inner))
        } else {
            inner
        }
    } else {
        map_type_name(&name)
    };

    // Suffix pointer `*` (C/C++) or array `[]` (Java/C#)
    while cur.eat(&TokKind::Star) {
        if name == "char" {
            base = LangType::Str;
        }
    }
    while cur.eat(&TokKind::LBracket) {
        cur.expect(&TokKind::RBracket)?;
        base = LangType::Array(Box::new(base));
    }
    // Optional `?` (Swift/C#)
    cur.eat(&TokKind::Question);
    Ok(base)
}

/// Helper to load a list of source files and return canonical paths for watch mode.
pub fn read_files_with_watch(paths: &[PathBuf]) -> CompilerResult<Vec<(PathBuf, String)>> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let src = std::fs::read_to_string(p).map_err(|e| CompilerError::Resolve {
            specifier: p.display().to_string(),
            from: p.parent().unwrap_or(p).to_path_buf(),
            reason: format!("failed to read source file: {e}"),
        })?;
        out.push((p.clone(), src));
    }
    Ok(out)
}

pub fn expr_to_assign_target(
    expr: LangExpr,
    loc: crate::error::SourceLoc,
) -> CompilerResult<LangAssignTarget> {
    match expr {
        LangExpr::Ident(n, _) => Ok(LangAssignTarget::Var(n)),
        LangExpr::Field { object, field, .. } => Ok(LangAssignTarget::Field(*object, field)),
        LangExpr::Index { object, index, .. } => Ok(LangAssignTarget::Index(*object, *index)),
        _ => Err(CompilerError::Parse {
            loc,
            message: "invalid assignment target".into(),
        }),
    }
}

pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    Some(xml[s..s + e].trim().to_string())
}

pub fn extract_xml_attr_all(xml: &str, tag: &str, attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let pat = format!("<{tag}");
    let mut rest = xml;
    while let Some(i) = rest.find(&pat) {
        rest = &rest[i + pat.len()..];
        let end = rest.find('>').unwrap_or(rest.len());
        let chunk = &rest[..end];
        let ap = format!("{attr}=\"");
        if let Some(a) = chunk.find(&ap) {
            let after = &chunk[a + ap.len()..];
            if let Some(q) = after.find('"') {
                out.push(after[..q].to_string());
            }
        }
        rest = &rest[end..];
    }
    out
}

fn expand_brace_interp_string(
    raw: &str,
    loc: crate::error::SourceLoc,
) -> CompilerResult<LangExpr> {
    let mut parts: Vec<LangExpr> = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut lit = String::new();
    while i < chars.len() {
        if chars[i] == '{' {
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                lit.push('{');
                i += 2;
                continue;
            }
            if !lit.is_empty() {
                parts.push(LangExpr::Str(std::mem::take(&mut lit)));
            }
            i += 1;
            let mut depth = 1usize;
            let mut expr_src = String::new();
            while i < chars.len() && depth > 0 {
                if chars[i] == '{' {
                    depth += 1;
                    expr_src.push(chars[i]);
                } else if chars[i] == '}' {
                    depth -= 1;
                    if depth > 0 {
                        expr_src.push(chars[i]);
                    }
                } else {
                    expr_src.push(chars[i]);
                }
                i += 1;
            }
            let toks = crate::frontends::ir_builder::lex_brace_lang(&expr_src, false);
            let mut sub = crate::frontends::ir_builder::TokenCursor::new(loc.file.clone(), toks);
            parts.push(parse_brace_expr(&mut sub, false)?);
        } else if chars[i] == '}' && i + 1 < chars.len() && chars[i + 1] == '}' {
            lit.push('}');
            i += 2;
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
    Ok(acc)
}

fn expand_swift_interp_string(
    raw: &str,
    loc: crate::error::SourceLoc,
) -> CompilerResult<LangExpr> {
    let mut parts: Vec<LangExpr> = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut lit = String::new();
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '(' {
            if !lit.is_empty() {
                parts.push(LangExpr::Str(std::mem::take(&mut lit)));
            }
            i += 2;
            let mut depth = 1usize;
            let mut expr_src = String::new();
            while i < chars.len() && depth > 0 {
                if chars[i] == '(' {
                    depth += 1;
                    expr_src.push(chars[i]);
                } else if chars[i] == ')' {
                    depth -= 1;
                    if depth > 0 {
                        expr_src.push(chars[i]);
                    }
                } else {
                    expr_src.push(chars[i]);
                }
                i += 1;
            }
            let toks = crate::frontends::ir_builder::lex_brace_lang(&expr_src, false);
            let mut sub = crate::frontends::ir_builder::TokenCursor::new(loc.file.clone(), toks);
            parts.push(parse_brace_expr(&mut sub, false)?);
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
    Ok(acc)
}

/// Lowers Solid's universal HTTP (inbound streaming, headers, query, status), Outbound HTTP,
/// Inbound/Outbound WebSocket, RFC-8259 JSON encode/decode, and URL/Form encode/decode builtins
/// across all `lang_ast` language frontends (case-, underscore-, and hyphen-insensitive).
fn try_lower_solid_net_builtin(
    b: &mut IrBuilder,
    callee: &str,
    args: &[LangExpr],
    structs: &HashMap<String, usize>,
) -> CompilerResult<Option<IrExpr>> {
    let norm: String = callee
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let as_str = |e: IrExpr| -> IrExpr {
        if matches!(e.ty, IrType::String) {
            e
        } else {
            IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(e)))
        }
    };
    let as_num = |e: IrExpr| -> IrExpr {
        if matches!(e.ty, IrType::Number) {
            e
        } else {
            IrExpr::new(
                IrType::Number,
                IrExprKind::CastNumber {
                    expr: Box::new(e),
                    target: IrType::Number,
                },
            )
        }
    };
    let empty_str = || IrExpr::new(IrType::String, IrExprKind::String(String::new()));
    let str_lit = |s: &str| IrExpr::new(IrType::String, IrExprKind::String(s.to_string()));

    let res = match norm.as_str() {
        // ---- Inbound HTTP Request ----
        "httpmethod" | "httpreqmethod" | "reqmethod" if args.is_empty() => {
            IrExpr::new(IrType::String, IrExprKind::HttpMethod)
        }
        "httppath" | "httpreqpath" | "reqpath" if args.is_empty() => {
            IrExpr::new(IrType::String, IrExprKind::HttpPath)
        }
        "httpurl" | "httppathwithquery" | "requrl" if args.is_empty() => {
            IrExpr::new(IrType::String, IrExprKind::HttpPathWithQuery)
        }
        "httpquerystring" | "httpqueryraw" | "reqquerystring" if args.is_empty() => {
            IrExpr::new(IrType::String, IrExprKind::HttpQueryRaw)
        }
        "httpquery" | "httpqueryget" | "httpqueryparam" | "reqquery" if args.len() == 1 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::String, IrExprKind::HttpQueryGet(Box::new(k)))
        }
        "httpheader" | "httpreqheader" | "reqheader" if args.len() == 1 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::String, IrExprKind::HttpReqHeader(Box::new(k)))
        }
        "httpbody" | "httpreqbody" | "reqbody" if args.len() <= 1 => {
            IrExpr::new(IrType::String, IrExprKind::HttpReqBody)
        }
        "newline" if args.len() <= 1 => str_lit("\n"),
        "chr" | "achar" if args.len() == 1 => {
            match &args[0] {
                LangExpr::Int64(10) | LangExpr::Int32(10) => str_lit("\n"),
                LangExpr::Int64(13) | LangExpr::Int32(13) => str_lit("\r"),
                LangExpr::Int64(9) | LangExpr::Int32(9) => str_lit("\t"),
                LangExpr::Int64(c) if (32..=126).contains(c) => {
                    str_lit(&((*c as u8 as char).to_string()))
                }
                LangExpr::Int32(c) if (32..=126).contains(c) => {
                    str_lit(&((*c as u8 as char).to_string()))
                }
                LangExpr::Num(f) if (*f as i64) == 10 => str_lit("\n"),
                LangExpr::Num(f) if (*f as i64) == 13 => str_lit("\r"),
                LangExpr::Num(f) if (*f as i64) == 9 => str_lit("\t"),
                LangExpr::Num(f) if (32..=126).contains(&(*f as i64)) => {
                    str_lit(&((*f as u8 as char).to_string()))
                }
                _ => str_lit("\n"),
            }
        }
        "httpbodyread" | "httpreadchunk" | "httpreqbodyread" | "reqreadchunk"
            if args.len() <= 1 =>
        {
            let max = if let Some(a) = args.first() {
                lower_expr(b, a, structs)?
            } else {
                IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
            };
            IrExpr::new(IrType::String, IrExprKind::HttpReqBodyRead(Box::new(max)))
        }

        // ---- Inbound HTTP Response & Streaming ----
        "httpsetstatus" | "httpstatus" | "resstatus" if args.len() == 1 => {
            let code = lower_expr(b, &args[0], structs)?;
            IrExpr::new(IrType::Void, IrExprKind::HttpRespSetStatus(Box::new(code)))
        }
        "httpsetheader" | "resheader" | "ressetheader" if args.len() == 2 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            let v = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(k),
                    value: Box::new(v),
                    append: false,
                },
            )
        }
        "httpaddheader" | "httpappendheader" | "resappendheader" if args.len() == 2 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            let v = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(k),
                    value: Box::new(v),
                    append: true,
                },
            )
        }
        "httpwrite" | "httpwritechunk" | "reswrite" | "httpsend" if args.len() == 1 => {
            let chunk = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(chunk)))
        }
        "httpwritejson" | "httpsendjson" | "resjson" if args.len() == 1 => {
            let v = lower_expr(b, &args[0], structs)?;
            IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespWriteJson {
                    value: Box::new(v),
                    raw_if_json_str: true,
                },
            )
        }
        "httpwriteform" | "httpsendform" | "resform" if args.len() == 1 => {
            let s = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::Void, IrExprKind::HttpRespWriteForm(Box::new(s)))
        }
        "httpwriteformfield" | "resformfield" if args.len() == 2 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            let v = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespWriteFormField {
                    key: Box::new(k),
                    value: Box::new(v),
                },
            )
        }

        // ---- JSON Encode / Decode (Strings & HTTP Body Streams) ----
        "jsonencode" | "jsonstringify" if args.len() == 1 => {
            let v = lower_expr(b, &args[0], structs)?;
            IrExpr::new(IrType::String, IrExprKind::JsonEncode(Box::new(v)))
        }
        "jsonget" | "jsondecode" if args.len() == 2 => {
            let j = as_str(lower_expr(b, &args[0], structs)?);
            let p = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::JsonGet {
                    json: Box::new(j),
                    path: Box::new(p),
                },
            )
        }
        "jsonhas" if args.len() == 2 => {
            let j = as_str(lower_expr(b, &args[0], structs)?);
            let p = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::JsonHas {
                    json: Box::new(j),
                    path: Box::new(p),
                },
            )
        }
        "jsongetnum" | "jsongetnumber" if args.len() == 2 => {
            let j = as_str(lower_expr(b, &args[0], structs)?);
            let p = as_str(lower_expr(b, &args[1], structs)?);
            let raw = IrExpr::new(
                IrType::String,
                IrExprKind::JsonGet {
                    json: Box::new(j),
                    path: Box::new(p),
                },
            );
            IrExpr::new(IrType::Number, IrExprKind::ParseFloat(Box::new(raw)))
        }
        "jsonlen" | "jsonarraylen" if (1..=2).contains(&args.len()) => {
            let j = as_str(lower_expr(b, &args[0], structs)?);
            let p = if let Some(a) = args.get(1) {
                as_str(lower_expr(b, a, structs)?)
            } else {
                empty_str()
            };
            let len_i32 = IrExpr::new(
                IrType::Int32,
                IrExprKind::JsonLen {
                    json: Box::new(j),
                    path: Box::new(p),
                },
            );
            as_num(len_i32)
        }
        "jsonset" if args.len() == 3 => {
            let o = as_str(lower_expr(b, &args[0], structs)?);
            let k = as_str(lower_expr(b, &args[1], structs)?);
            let v = lower_expr(b, &args[2], structs)?;
            IrExpr::new(
                IrType::String,
                IrExprKind::JsonSet {
                    obj: Box::new(o),
                    key: Box::new(k),
                    value: Box::new(v),
                    raw: false,
                },
            )
        }
        "jsonsetraw" if args.len() == 3 => {
            let o = as_str(lower_expr(b, &args[0], structs)?);
            let k = as_str(lower_expr(b, &args[1], structs)?);
            let v = as_str(lower_expr(b, &args[2], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::JsonSet {
                    obj: Box::new(o),
                    key: Box::new(k),
                    value: Box::new(v),
                    raw: true,
                },
            )
        }
        "httpbodyjson" | "httpreqjson" | "reqjson" if args.len() == 1 => {
            let p = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::JsonGet {
                    json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    path: Box::new(p),
                },
            )
        }
        "httpbodyjsonhas" | "httpreqjsonhas" if args.len() == 1 => {
            let p = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::JsonHas {
                    json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    path: Box::new(p),
                },
            )
        }
        "httpbodyjsonnum" | "httpreqjsonnum" if args.len() == 1 => {
            let p = as_str(lower_expr(b, &args[0], structs)?);
            let raw = IrExpr::new(
                IrType::String,
                IrExprKind::JsonGet {
                    json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    path: Box::new(p),
                },
            );
            IrExpr::new(IrType::Number, IrExprKind::ParseFloat(Box::new(raw)))
        }
        "httpbodyjsonlen" if args.len() <= 1 => {
            let p = if let Some(a) = args.first() {
                as_str(lower_expr(b, a, structs)?)
            } else {
                empty_str()
            };
            let len_i32 = IrExpr::new(
                IrType::Int32,
                IrExprKind::JsonLen {
                    json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    path: Box::new(p),
                },
            );
            as_num(len_i32)
        }

        // ---- URL / Form Parameter Encode & Decode (Strings & HTTP Body Streams) ----
        "urlencode" | "formencode" | "encodeuricomponent" if args.len() == 1 => {
            let s = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::String, IrExprKind::UrlEncode(Box::new(s)))
        }
        "urldecode" | "formdecode" | "decodeuricomponent" if args.len() == 1 => {
            let s = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::String, IrExprKind::UrlDecode(Box::new(s)))
        }
        "formget" if args.len() == 2 => {
            let form = as_str(lower_expr(b, &args[0], structs)?);
            let key = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::FormGet {
                    form: Box::new(form),
                    key: Box::new(key),
                },
            )
        }
        "formhas" if args.len() == 2 => {
            let form = as_str(lower_expr(b, &args[0], structs)?);
            let key = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::FormHas {
                    form: Box::new(form),
                    key: Box::new(key),
                },
            )
        }
        "formappend" | "formset" if args.len() == 3 => {
            let form = as_str(lower_expr(b, &args[0], structs)?);
            let key = as_str(lower_expr(b, &args[1], structs)?);
            let val = as_str(lower_expr(b, &args[2], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::FormAppend {
                    form: Box::new(form),
                    key: Box::new(key),
                    value: Box::new(val),
                },
            )
        }
        "httpbodyform" | "httpform" | "httpformparam" | "reqform" if args.len() == 1 => {
            let key = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::FormGet {
                    form: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    key: Box::new(key),
                },
            )
        }
        "httpbodyformhas" | "httpformhas" if args.len() == 1 => {
            let key = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::FormHas {
                    form: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpReqBody)),
                    key: Box::new(key),
                },
            )
        }

        // ---- Inbound WebSocket Helpers ----
        "wsconnectionid" | "wsconnid" if args.is_empty() => IrExpr::new(
            IrType::String,
            IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-connection-id"))),
        ),
        "wsevent" if args.is_empty() => IrExpr::new(
            IrType::String,
            IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-event"))),
        ),
        "wsopcode" if args.is_empty() => IrExpr::new(
            IrType::String,
            IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-opcode"))),
        ),
        "wspath" if args.is_empty() => IrExpr::new(
            IrType::String,
            IrExprKind::HttpReqHeader(Box::new(str_lit("x-solid-ws-path"))),
        ),
        "wssetkey" if args.len() == 1 => {
            let k = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(str_lit("x-solid-ws-key")),
                    value: Box::new(k),
                    append: false,
                },
            )
        }
        "wsbroadcast" if args.len() <= 1 => {
            let mut steps = vec![IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(str_lit("x-solid-ws-broadcast")),
                    value: Box::new(str_lit("true")),
                    append: false,
                },
            )];
            if let Some(msg_arg) = args.first() {
                let msg = as_str(lower_expr(b, msg_arg, structs)?);
                steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
            }
            IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))
        }
        "wssendto" if (1..=2).contains(&args.len()) => {
            let target = as_str(lower_expr(b, &args[0], structs)?);
            let mut steps = vec![IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(str_lit("x-solid-ws-target-conn")),
                    value: Box::new(target),
                    append: false,
                },
            )];
            if let Some(msg_arg) = args.get(1) {
                let msg = as_str(lower_expr(b, msg_arg, structs)?);
                steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
            }
            IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))
        }
        "wssendtokey" if (1..=2).contains(&args.len()) => {
            let key = as_str(lower_expr(b, &args[0], structs)?);
            let mut steps = vec![IrExpr::new(
                IrType::Void,
                IrExprKind::HttpRespSetHeader {
                    name: Box::new(str_lit("x-solid-ws-target-key")),
                    value: Box::new(key),
                    append: false,
                },
            )];
            if let Some(msg_arg) = args.get(1) {
                let msg = as_str(lower_expr(b, msg_arg, structs)?);
                steps.push(IrExpr::new(IrType::Void, IrExprKind::HttpRespWrite(Box::new(msg))));
            }
            IrExpr::new(IrType::Void, IrExprKind::Sequence(steps))
        }

        // ---- Outbound HTTP Client (`wasi:http/outgoing-handler@0.2.0`) ----
        "httpget" | "fetch" if (1..=2).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let headers = if let Some(h) = args.get(1) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("GET")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(empty_str()),
                },
            )
        }
        "httphead" if (1..=2).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let headers = if let Some(h) = args.get(1) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("HEAD")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(empty_str()),
                },
            )
        }
        "httpdelete" if (1..=2).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let headers = if let Some(h) = args.get(1) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("DELETE")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(empty_str()),
                },
            )
        }
        "httppost" if (2..=3).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let body = as_str(lower_expr(b, &args[1], structs)?);
            let headers = if let Some(h) = args.get(2) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("POST")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(body),
                },
            )
        }
        "httpput" if (2..=3).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let body = as_str(lower_expr(b, &args[1], structs)?);
            let headers = if let Some(h) = args.get(2) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("PUT")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(body),
                },
            )
        }
        "httppatch" if (2..=3).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let body = as_str(lower_expr(b, &args[1], structs)?);
            let headers = if let Some(h) = args.get(2) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(str_lit("PATCH")),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(body),
                },
            )
        }
        "httpresponseok" | "httpfetchok" if args.is_empty() => {
            b.wasi_usage.http_client = true;
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::Logical {
                    op: LogicalOp::And,
                    left: Box::new(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Ge,
                            left: Box::new(IrExpr::new(IrType::Int32, IrExprKind::HttpFetchStatus)),
                            right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(200))),
                        },
                    )),
                    right: Box::new(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Lt,
                            left: Box::new(IrExpr::new(IrType::Int32, IrExprKind::HttpFetchStatus)),
                            right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(300))),
                        },
                    )),
                },
            )
        }
        "httprequest" | "httpfetch" if (2..=4).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let method = as_str(lower_expr(b, &args[0], structs)?);
            let url = as_str(lower_expr(b, &args[1], structs)?);
            let headers = if let Some(h) = args.get(2) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            let body = if let Some(bd) = args.get(3) {
                as_str(lower_expr(b, bd, structs)?)
            } else {
                empty_str()
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::HttpFetchAll {
                    method: Box::new(method),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(body),
                },
            )
        }
        "httpfetchopen" if (2..=4).contains(&args.len()) => {
            b.wasi_usage.http_client = true;
            let method = as_str(lower_expr(b, &args[0], structs)?);
            let url = as_str(lower_expr(b, &args[1], structs)?);
            let headers = if let Some(h) = args.get(2) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            let body = if let Some(bd) = args.get(3) {
                as_str(lower_expr(b, bd, structs)?)
            } else {
                empty_str()
            };
            let st = IrExpr::new(
                IrType::Int32,
                IrExprKind::HttpFetchOpen {
                    method: Box::new(method),
                    url: Box::new(url),
                    headers: Box::new(headers),
                    body: Box::new(body),
                },
            );
            as_num(st)
        }
        "httpfetchread" if args.len() <= 1 => {
            b.wasi_usage.http_client = true;
            let max = if let Some(a) = args.first() {
                lower_expr(b, a, structs)?
            } else {
                IrExpr::new(IrType::Int32, IrExprKind::Int32(16384))
            };
            IrExpr::new(IrType::String, IrExprKind::HttpFetchRead(Box::new(max)))
        }
        "httpfetchbody" | "httpfetchreadall" if args.is_empty() => {
            b.wasi_usage.http_client = true;
            IrExpr::new(IrType::String, IrExprKind::HttpFetchReadAll)
        }
        "httpfetchjson" if args.len() == 1 => {
            b.wasi_usage.http_client = true;
            let p = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::JsonGet {
                    json: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpFetchReadAll)),
                    path: Box::new(p),
                },
            )
        }
        "httpfetchform" if args.len() == 1 => {
            b.wasi_usage.http_client = true;
            let k = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(
                IrType::String,
                IrExprKind::FormGet {
                    form: Box::new(IrExpr::new(IrType::String, IrExprKind::HttpFetchReadAll)),
                    key: Box::new(k),
                },
            )
        }
        "httpfetchclose" if args.is_empty() => {
            b.wasi_usage.http_client = true;
            IrExpr::new(IrType::Void, IrExprKind::HttpFetchClose)
        }
        "httpresponsestatus" | "httpfetchstatus" if args.is_empty() => {
            b.wasi_usage.http_client = true;
            as_num(IrExpr::new(IrType::Int32, IrExprKind::HttpFetchStatus))
        }
        "httpresponseheader" | "httpfetchheader" if args.len() == 1 => {
            b.wasi_usage.http_client = true;
            let name = as_str(lower_expr(b, &args[0], structs)?);
            IrExpr::new(IrType::String, IrExprKind::HttpFetchHeader(Box::new(name)))
        }

        // ---- Outbound WebSocket Client (`solid:net/websocket@0.1.0`) ----
        "wsconnect" if (1..=2).contains(&args.len()) => {
            b.wasi_usage.ws_client = true;
            let url = as_str(lower_expr(b, &args[0], structs)?);
            let headers = if let Some(h) = args.get(1) {
                as_str(lower_expr(b, h, structs)?)
            } else {
                empty_str()
            };
            let h = IrExpr::new(
                IrType::Int32,
                IrExprKind::WsConnect {
                    url: Box::new(url),
                    headers: Box::new(headers),
                },
            );
            as_num(h)
        }
        "wssend" if args.len() == 2 => {
            b.wasi_usage.ws_client = true;
            let handle = lower_expr(b, &args[0], structs)?;
            let message = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::WsSend {
                    handle: Box::new(handle),
                    message: Box::new(message),
                    is_binary: false,
                },
            )
        }
        "wssendbinary" if args.len() == 2 => {
            b.wasi_usage.ws_client = true;
            let handle = lower_expr(b, &args[0], structs)?;
            let message = as_str(lower_expr(b, &args[1], structs)?);
            IrExpr::new(
                IrType::Boolean,
                IrExprKind::WsSend {
                    handle: Box::new(handle),
                    message: Box::new(message),
                    is_binary: true,
                },
            )
        }
        "wsrecv" if (1..=2).contains(&args.len()) => {
            b.wasi_usage.ws_client = true;
            let handle = lower_expr(b, &args[0], structs)?;
            let timeout = if let Some(t) = args.get(1) {
                lower_expr(b, t, structs)?
            } else {
                IrExpr::new(IrType::Int32, IrExprKind::Int32(5000))
            };
            IrExpr::new(
                IrType::String,
                IrExprKind::WsRecv {
                    handle: Box::new(handle),
                    timeout_ms: Box::new(timeout),
                },
            )
        }
        "wsrecvok" if args.is_empty() => {
            b.wasi_usage.ws_client = true;
            IrExpr::new(IrType::Boolean, IrExprKind::WsRecvOk)
        }
        "wsclose" if args.len() == 1 => {
            b.wasi_usage.ws_client = true;
            let handle = lower_expr(b, &args[0], structs)?;
            IrExpr::new(IrType::Void, IrExprKind::WsClose(Box::new(handle)))
        }
        _ => return Ok(None),
    };

    Ok(Some(res))
}
